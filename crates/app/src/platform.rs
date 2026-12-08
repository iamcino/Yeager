//! Windows-only platform glue: the system tray (icon + context menu), the
//! window/taskbar icon, and rounded window corners (a round-rect window
//! region, plus the DWM round preference). The system backdrop stays off
//! (`DWMSBT_NONE`) so the corner cut shows the desktop.

use crate::{MainWindow, Theme};
use common::lang::tr;
use common::t;
use muda::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use slint::{ComponentHandle, Model, Weak};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::WindowsAndMessaging::{IsZoomed, SM_CXICON, SM_CXSMICON};

/// Resource id of the application icon embedded by `build.rs`.
const ICON_RESOURCE: u16 = 1;

/// The tray icon and the menu items we react to by id.
pub struct TrayState {
    tray: TrayIcon,
    toggle: CheckMenuItem,
    engine: MenuItem,
    tcp: MenuItem,
    dns: MenuItem,
    open: MenuItem,
    update: MenuItem,
    quit: MenuItem,
    /// What the menu and tooltip last showed, to update them on change.
    shown: RefCell<Option<Shown>>,
    /// What the icon last showed: lit in this accent while on, and whether it
    /// carries the update badge. Kept apart from `shown` because setting the
    /// icon fails while the taskbar is not up yet (start with Windows), and
    /// must then be retried until it sticks.
    icon: RefCell<Option<(Option<slint::Color>, bool)>>,
    /// When setting the icon last failed, to retry once a second, not every tick.
    icon_failed: Cell<Option<Instant>>,
}

/// The state the tray reflects: on/off, theme, and every menu text (which
/// already carry the language).
#[derive(PartialEq)]
struct Shown {
    active: bool,
    /// The UI accent, which the tray icon's rim lights up in while on.
    accent: slint::Color,
    /// A newer version is out.
    update: bool,
    dark: bool,
    texts: [String; 7],
}

/// Builds the tray icon and starts a timer that pumps tray + menu events into
/// the UI. The returned value must be kept alive for the tray to exist.
pub fn setup(ui: &MainWindow) -> Option<Rc<TrayState>> {
    // Texts are filled in by `pump`, in the current language. Like EasyKey's:
    // the switch on top with a check mark, then what is running (each opens
    // its page), then the window, updates and quit.
    let toggle = CheckMenuItem::new("", true, false, None);
    let engine = MenuItem::new("", true, None);
    let tcp = MenuItem::new("", true, None);
    let dns = MenuItem::new("", true, None);
    let open = MenuItem::new("", true, None);
    let update = MenuItem::new("", true, None);
    let quit = MenuItem::new("", true, None);

    let menu = Menu::new();
    menu.append_items(&[
        &toggle,
        &PredefinedMenuItem::separator(),
        &engine,
        &tcp,
        &dns,
        &PredefinedMenuItem::separator(),
        &open,
        &update,
        &PredefinedMenuItem::separator(),
        &quit,
    ])
    .ok()?;

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        // Left click opens the window; the menu belongs to the right click.
        .with_menu_on_left_click(false)
        .with_tooltip("Yeager")
        .with_icon(tray_icon(None, false))
        .build()
        .ok()?;

    let state = Rc::new(TrayState { tray, toggle, engine, tcp, dns, open, update, quit, shown: RefCell::new(None), icon: RefCell::new(None), icon_failed: Cell::new(None) });

    // Poll the tray/menu channels on the UI thread.
    let w = ui.as_weak();
    let st = state.clone();
    let timer = Box::leak(Box::new(slint::Timer::default()));
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(30), move || {
        pump(&w, &st);
    });

    Some(state)
}

fn pump(w: &Weak<MainWindow>, st: &TrayState) {
    let Some(ui) = w.upgrade() else { return };

    // Drain everything queued since the last tick, not just one event.
    while let Ok(ev) = MenuEvent::receiver().try_recv() {
        let open_page = |page| {
            show(&ui);
            ui.set_page(page);
        };
        if ev.id() == st.toggle.id() {
            let next = !ui.get_engine_active();
            ui.invoke_toggle_engine(next);
        } else if ev.id() == st.engine.id() {
            open_page(2);
        } else if ev.id() == st.tcp.id() {
            open_page(3);
        } else if ev.id() == st.dns.id() {
            open_page(4);
        } else if ev.id() == st.open.id() {
            show(&ui);
        } else if ev.id() == st.update.id() {
            // Offer the version a check found, or look for one.
            show(&ui);
            if ui.get_update_version().is_empty() {
                ui.set_page(1);
                ui.invoke_check_update();
            } else {
                ui.set_update_dialog(1);
            }
        } else if ev.id() == st.quit.id() {
            let _ = slint::quit_event_loop();
        }
    }
    while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
        match ev {
            TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. }
            | TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } => show(&ui),
            _ => {}
        }
    }

    // Keep the menu, tooltip and icon in step with the app.
    let now = shown(&ui);

    // The rim lights up in the accent while Yeager is on, so it is noticed in
    // the tray, and a green arrow shows when an update is out. Only recorded
    // once Windows took it: at logon the taskbar may not exist yet, and the
    // tray re-adds whatever icon it last accepted when the taskbar appears.
    let icon = (now.active.then_some(now.accent), now.update);
    let retry = st.icon_failed.get().is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
    if *st.icon.borrow() != Some(icon) && retry {
        if st.tray.set_icon(Some(tray_icon(icon.0, icon.1))).is_ok() {
            *st.icon.borrow_mut() = Some(icon);
            st.icon_failed.set(None);
        } else {
            st.icon_failed.set(Some(Instant::now()));
        }
    }

    let last = st.shown.borrow_mut().take();
    if last.as_ref() != Some(&now) {
        if last.as_ref().map(|l| l.dark) != Some(now.dark) {
            set_menu_theme(now.dark);
        }
        let [toggle, engine, tcp, dns, open, update, quit] = &now.texts;
        // A click flips the check itself; put it back to the real state.
        st.toggle.set_checked(now.active);
        st.toggle.set_text(toggle);
        st.engine.set_text(engine);
        st.tcp.set_text(tcp);
        st.dns.set_text(dns);
        st.open.set_text(open);
        st.update.set_text(update);
        st.quit.set_text(quit);
        let mut tip = format!("Yeager · {}", ui.get_engine_status());
        if !ui.get_update_version().is_empty() {
            tip += &t!(" · có bản {}", " · version {} is out", ui.get_update_version());
        }
        let _ = st.tray.set_tooltip(Some(tip));
    } else if st.toggle.is_checked() != now.active {
        st.toggle.set_checked(now.active);
    }
    *st.shown.borrow_mut() = Some(now);
}

/// What the tray should show now, in the current language.
fn shown(ui: &MainWindow) -> Shown {
    let active = ui.get_engine_active();
    let scope = if ui.get_scope() == 0 {
        tr("Toàn bộ", "All").to_string()
    } else {
        t!("{} tên miền", "{} domains", ui.get_hosts().row_count())
    };
    let engine = if active { scope } else { tr("Tắt", "Off").to_string() };
    let tcp = if ui.get_tcp_enabled() { ui.get_congestion().to_uppercase() } else { tr("Tắt", "Off").to_string() };
    let dns = if ui.get_doh_enabled() { ui.get_dns_status().to_string() } else { tr("Tắt", "Off").to_string() };
    let update = ui.get_update_version();
    Shown {
        active,
        accent: ui.global::<Theme>().get_accent(),
        update: !update.is_empty(),
        dark: ui.get_dark(),
        texts: [
            tr("Bật Yeager", "Yeager on").to_string(),
            format!("Engine: {engine}"),
            format!("TCP: {tcp}"),
            format!("DNS: {dns}"),
            tr("Mở Yeager…", "Open Yeager…").to_string(),
            if update.is_empty() {
                tr("Kiểm tra cập nhật…", "Check for updates…").to_string()
            } else {
                t!("↑ Cập nhật lên {}", "↑ Update to {}", update)
            },
            tr("Thoát Yeager", "Quit Yeager").to_string(),
        ],
    }
}

/// Makes Windows draw the tray menu dark or light to match the app, the way
/// EasyKey does: Explorer's dark menus come from two undocumented uxtheme
/// exports (by ordinal), there since Windows 10 1903.
fn set_menu_theme(dark: bool) {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    const SET_PREFERRED_APP_MODE: usize = 135;
    const FLUSH_MENU_THEMES: usize = 136;
    const FORCE_DARK: i32 = 2;
    const FORCE_LIGHT: i32 = 3;
    let name: Vec<u16> = "uxtheme.dll\0".encode_utf16().collect();
    // SAFETY: uxtheme stays loaded for the life of the process; the ordinals
    // have had these signatures since they were added, and are checked for
    // presence before the calls.
    unsafe {
        let uxtheme = LoadLibraryW(name.as_ptr());
        if uxtheme.is_null() {
            return;
        }
        let set = GetProcAddress(uxtheme, SET_PREFERRED_APP_MODE as *const u8);
        let flush = GetProcAddress(uxtheme, FLUSH_MENU_THEMES as *const u8);
        if let (Some(set), Some(flush)) = (set, flush) {
            let set: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(set);
            let flush: unsafe extern "system" fn() = std::mem::transmute(flush);
            set(if dark { FORCE_DARK } else { FORCE_LIGHT });
            flush();
        }
    }
}

/// Brings the window back from the tray (or from minimized) to the front.
pub fn show(ui: &MainWindow) {
    let _ = ui.show();
    ui.window().set_minimized(false);
    crate::ensure_valid_window_size(ui);
    apply_window_chrome(ui);
    use slint::winit_030::WinitWindowAccessor;
    ui.window().with_winit_window(|win| win.focus_window());
}

/// The tray icon at the small-icon size for the current DPI, with its rim lit
/// and its wing recoloured in `glow` while Yeager is on, and a small green
/// arrow top right when `update` is out.
///
/// `tray.bin` (from `tools/make_icons.py`) holds the icon rendered natively at
/// each tray size, so Windows never has to scale it: a little-endian u32
/// count, then per size a u32 size, `size * size * 4` RGBA bytes, a
/// `size * size` rim mask and a `size * size` wing mask.
fn tray_icon(glow: Option<slint::Color>, update: bool) -> Icon {
    const BIN: &[u8] = include_bytes!("../../../assets/icons/tray.bin");
    let want = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForSystem()) }.max(16) as usize;
    let u32_at = |i: usize| u32::from_le_bytes([BIN[i], BIN[i + 1], BIN[i + 2], BIN[i + 3]]) as usize;

    // The smallest size at least as big as wanted, else the biggest there is.
    let mut pick = None;
    let mut at = 4;
    for _ in 0..u32_at(0) {
        let size = u32_at(at);
        let entry = (size, at + 4);
        if pick.is_none_or(|(best, _)| (best < want && size > best) || (size >= want && size < best)) {
            pick = Some(entry);
        }
        at += 4 + size * size * 6;
    }
    let (size, at) = pick.expect("tray.bin has icons");
    let mut rgba = BIN[at..at + size * size * 4].to_vec();
    if let Some(c) = glow {
        let wing = &BIN[at + size * size * 5..at + size * size * 6];
        recolor_wing(&mut rgba, wing, size, c);
        let mask = &BIN[at + size * size * 4..at + size * size * 5];
        for (px, &m) in rgba.chunks_exact_mut(4).zip(mask) {
            let a = m as u32;
            let mix = |base: u8, glow: u8| ((base as u32 * (255 - a) + glow as u32 * a) / 255) as u8;
            px[0] = mix(px[0], c.red());
            px[1] = mix(px[1], c.green());
            px[2] = mix(px[2], c.blue());
            px[3] = px[3].max(m);
        }
    }
    if update {
        update_badge(&mut rgba, size);
    }
    Icon::from_rgba(rgba, size as u32, size as u32).expect("tray icon")
}

/// The wing's ombre runs from the accent at its root to this near-white at its
/// tip, along the line (110,410) -> (410,110) of the 512 px logo
/// (`assets/logo/yeager.svg`). The icon art is drawn with `LOGO_ACCENT`.
const WING_TIP: [f32; 3] = [0xf3 as f32, 0xf1 as f32, 0xea as f32];
const LOGO_ACCENT: [f32; 3] = [0x2f as f32, 0x7b as f32, 0xff as f32];

/// Repaints the wing with the ombre starting from `accent` instead of the
/// logo's blue. Each pixel is `a * wing + (1 - a) * tile`, so adding
/// `a * (new - old)` swaps the wing colour and keeps the anti-aliased edge.
fn recolor_wing(rgba: &mut [u8], wing: &[u8], size: usize, accent: slint::Color) {
    let accent = [accent.red() as f32, accent.green() as f32, accent.blue() as f32];
    let scale = 512.0 / size as f32;
    for (i, (px, &m)) in rgba.chunks_exact_mut(4).zip(wing).enumerate() {
        if m == 0 {
            continue;
        }
        let x = ((i % size) as f32 + 0.5) * scale;
        let y = ((i / size) as f32 + 0.5) * scale;
        let t = (((x - 110.0) + (410.0 - y)) / 600.0).clamp(0.0, 1.0);
        let a = m as f32 / 255.0;
        for k in 0..3 {
            let old = LOGO_ACCENT[k] + (WING_TIP[k] - LOGO_ACCENT[k]) * t;
            let new = accent[k] + (WING_TIP[k] - accent[k]) * t;
            px[k] = (px[k] as f32 + a * (new - old)).round().clamp(0.0, 255.0) as u8;
        }
    }
}

/// Paints a small green up arrow over the top-right corner of a `size` x `size`
/// RGBA icon, with a soft green glow around it so it stands out on both light
/// and dark taskbars. Drawn per size (4x4 supersampled) so it stays sharp at
/// every DPI.
fn update_badge(rgba: &mut [u8], size: usize) {
    const CORE: [f32; 3] = [0x5c as f32, 0xf2 as f32, 0x7e as f32];
    const GLOW: [f32; 3] = [0x34 as f32, 0xc7 as f32, 0x59 as f32];
    // An up arrow in a unit box: head, then shaft.
    const ARROW: [(f32, f32); 7] =
        [(0.5, 0.0), (1.0, 0.5), (0.7, 0.5), (0.7, 1.0), (0.3, 1.0), (0.3, 0.5), (0.0, 0.5)];
    let n = size as f32;
    // About a fifth of the icon, but never under 6 px or it stops reading as
    // an arrow at 16 px.
    let box_size = (n / 5.0).max(6.0);
    let glow = (box_size * 0.4).max(1.5);
    let (left, top) = (n - box_size - glow * 0.6, glow * 0.6);
    let pts: Vec<(f32, f32)> = ARROW.iter().map(|&(x, y)| (left + x * box_size, top + y * box_size)).collect();

    let inside = |x: f32, y: f32| {
        let mut odd = false;
        for i in 0..pts.len() {
            let (a, b) = (pts[i], pts[(i + 1) % pts.len()]);
            if (a.1 > y) != (b.1 > y) && x < a.0 + (y - a.1) * (b.0 - a.0) / (b.1 - a.1) {
                odd = !odd;
            }
        }
        odd
    };
    let distance = |x: f32, y: f32| {
        (0..pts.len())
            .map(|i| {
                let (a, b) = (pts[i], pts[(i + 1) % pts.len()]);
                let (dx, dy) = (b.0 - a.0, b.1 - a.1);
                let t = (((x - a.0) * dx + (y - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
                let (px, py) = (a.0 + t * dx - x, a.1 + t * dy - y);
                (px * px + py * py).sqrt()
            })
            .fold(f32::MAX, f32::min)
    };

    let blend = |p: &mut [u8], color: [f32; 3], cover: f32| {
        for i in 0..3 {
            p[i] = (p[i] as f32 * (1.0 - cover) + color[i] * cover).round() as u8;
        }
        p[3] = (p[3] as f32 + (255.0 - p[3] as f32) * cover).round() as u8;
    };
    for py in 0..size {
        for px in 0..size {
            let (mut fill, mut halo) = (0.0f32, 0.0f32);
            for sy in 0..4 {
                for sx in 0..4 {
                    let (x, y) = (px as f32 + (sx as f32 + 0.5) / 4.0, py as f32 + (sy as f32 + 0.5) / 4.0);
                    if inside(x, y) {
                        fill += 1.0 / 16.0;
                    } else {
                        let d = distance(x, y);
                        if d < glow {
                            halo += 0.75 * (1.0 - d / glow).powi(2) / 16.0;
                        }
                    }
                }
            }
            if fill + halo == 0.0 {
                continue;
            }
            let p = &mut rgba[(py * size + px) * 4..][..4];
            blend(p, GLOW, halo);
            blend(p, CORE, fill);
        }
    }
}

/// Returns the native handle of the Slint window, once it has been created.
fn hwnd(ui: &MainWindow) -> Option<HWND> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use slint::winit_030::WinitWindowAccessor;
    ui.window()
        .with_winit_window(|win| match win.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get() as HWND),
            _ => None,
        })
        .flatten()
}

/// Selects the winit backend with the Windows 11 round corner preference set
/// at HWND creation, so DWM reads `DWMWCP_ROUND` from the first frame on
/// hosts where DWM rounds windows at all. The window region applied by
/// `apply_window_chrome` is what makes the corners round everywhere, including
/// hosts where DWM rounds nothing (no hardware GPU: VMs, basic display
/// adapters). `SLINT_BACKEND` still picks the renderer. Must run before the
/// first Slint component is created; on failure Slint falls back to its default.
pub fn select_backend() {
    use slint::winit_030::winit::platform::windows::{CornerPreference, WindowAttributesExtWindows};
    let _ = slint::BackendSelector::new()
        .with_winit_window_attributes_hook(|attrs| attrs.with_corner_preference(CornerPreference::Round))
        .select();
}

/// Applies the window chrome as soon as the winit window exists. Slint creates
/// the HWND lazily once the event loop runs, so at the first `ui.show()` there
/// is no HWND yet and a direct `apply_window_chrome` call is a no-op.
pub fn apply_window_chrome_when_ready(ui: &MainWindow) {
    use slint::winit_030::WinitWindowAccessor;
    apply_window_chrome(ui);
    let w = ui.as_weak();
    let _ = slint::spawn_local(async move {
        let Some(ui) = w.upgrade() else { return };
        if ui.window().winit_window().await.is_ok() {
            apply_window_chrome(&ui);
        }
    });
}

/// Sets the title-bar/taskbar icons from the embedded `.ico` at the sizes
/// Windows asks for at this window's DPI, then rounds the corners: a
/// round-rect window region (kept in step with size and DPI by a subclass),
/// plus the DWM round preference and no system backdrop. Does nothing until
/// the HWND exists; see `apply_window_chrome_when_ready`.
pub fn apply_window_chrome(ui: &MainWindow) {
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWCP_ROUND, DWMWA_BORDER_COLOR, DWMWA_COLOR_NONE, DWMWA_SYSTEMBACKDROP_TYPE,
        DWMWA_WINDOW_CORNER_PREFERENCE,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::SetWindowSubclass;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        LoadImageW, SendMessageW, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, WM_SETICON,
    };

    let Some(hwnd) = hwnd(ui) else { return };
    unsafe {
        let dpi = GetDpiForWindow(hwnd);
        let module = GetModuleHandleW(std::ptr::null());
        for (kind, metric) in [(ICON_SMALL, SM_CXSMICON), (ICON_BIG, SM_CXICON)] {
            let size = GetSystemMetricsForDpi(metric, dpi);
            let icon = LoadImageW(module, ICON_RESOURCE as usize as *const u16, IMAGE_ICON, size, size, LR_DEFAULTCOLOR);
            if !icon.is_null() {
                SendMessageW(hwnd, WM_SETICON, kind as usize, icon as isize);
            }
        }

        // The subclass keeps the region in step with every size and DPI
        // change. The same id updates in place when chrome is applied again
        // (tray show); DefSubclassProc keeps winit's proc in the chain.
        let _ = SetWindowSubclass(hwnd, Some(corners_subclass_proc), CORNERS_SUBCLASS_ID, 0);

        // Slint creates the winit window with `transparent: true`, and winit
        // then enables blur-behind with an empty region, which makes DWM
        // compose the window with its alpha. The background is opaque, so
        // turn that off and let DWM treat it as a normal opaque window.
        disable_blur_behind(hwnd);

        let round = DWMWCP_ROUND;
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &round as *const _ as *const _,
            std::mem::size_of_val(&round) as u32,
        );
        let border_color = DWMWA_COLOR_NONE;
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR as u32,
            &border_color as *const _ as *const _,
            std::mem::size_of_val(&border_color) as u32,
        );
        // No system backdrop: a backdrop material (Mica) would paint behind
        // the corner cut. DWMSBT_NONE leaves the desktop showing there.
        let backdrop = DWMSBT_NONE;
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE as u32,
            &backdrop as *const _ as *const _,
            std::mem::size_of_val(&backdrop) as u32,
        );

        update_corner_region(hwnd, true);
    }
}

/// `DWM_BLURBEHIND` flags. `DWM_BB_ENABLE` alone, with `fEnable` false, clears
/// the blur-behind state winit installed for a transparent window.
const DWM_BB_ENABLE: u32 = 1;

#[repr(C, packed(1))]
struct BlurBehind {
    dw_flags: u32,
    f_enable: i32,
    h_rgn_blur: isize,
    f_transition_on_maximized: i32,
}

fn blur_behind_off() -> (u32, i32) {
    (DWM_BB_ENABLE, 0)
}

fn disable_blur_behind(hwnd: HWND) {
    // Edition 2024 requires the extern block itself to be unsafe.
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmEnableBlurBehindWindow(hwnd: HWND, blur: *const BlurBehind) -> i32;
    }
    let (flags, enable) = blur_behind_off();
    let blur = BlurBehind {
        dw_flags: flags,
        f_enable: enable,
        h_rgn_blur: 0,
        f_transition_on_maximized: 0,
    };
    unsafe {
        let _ = DwmEnableBlurBehindWindow(hwnd, &blur);
    }
}

const CORNERS_SUBCLASS_ID: usize = 0x5947_1234;

/// `DWM_SYSTEMBACKDROP_TYPE::DWMSBT_NONE`. Mica stays off.
const DWMSBT_NONE: i32 = 1;

/// Corner radius in device-independent pixels. Matches the Windows 11 window
/// radius (`DWMWCP_ROUND`) and `Theme.r-window`, so the region cut follows the
/// arc of the 1px shell border Slint draws.
const CORNER_RADIUS_DIP: i32 = 8;

/// What the current window region was built for, to rebuild it only when the
/// window size, DPI or maximized state actually changed. `SetWindowRgn` itself
/// sends `WM_WINDOWPOSCHANGED`, so this also stops the update re-entering.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct RegionKey {
    width: i32,
    height: i32,
    dpi: u32,
    zoomed: bool,
}

thread_local! {
    static REGION_KEY: Cell<Option<RegionKey>> = const { Cell::new(None) };
}

/// The `CreateRoundRectRgn` arguments for a window of this size, or `None`
/// when the window gets no region (maximized: square against the screen edge,
/// like every Windows 11 window; or not a real size yet). The right/bottom
/// bounds are exclusive in GDI regions, hence `+ 1`; the last two arguments
/// are the corner ellipse diameter.
fn corner_region_args(key: RegionKey) -> Option<(i32, i32, i32, i32, i32, i32)> {
    if key.zoomed || key.width <= 0 || key.height <= 0 {
        return None;
    }
    let dpi = if key.dpi == 0 { 96 } else { key.dpi };
    let radius = (CORNER_RADIUS_DIP * dpi as i32 + 48) / 96;
    let diameter = (radius * 2).min(key.width).min(key.height);
    Some((0, 0, key.width + 1, key.height + 1, diameter, diameter))
}

/// Clips the window to a round rect matching its current size and DPI.
/// The region is in window coordinates; the window has no non-client area
/// (winit returns 0 from `WM_NCCALCSIZE`), so it equals the client area.
/// Minimized windows keep their region untouched. `force` rebuilds even when
/// nothing changed (chrome re-applied after a show).
unsafe fn update_corner_region(hwnd: HWND, force: bool) {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{CreateRoundRectRgn, DeleteObject, SetWindowRgn};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowRect, IsIconic};

    unsafe {
        if IsIconic(hwnd) != 0 {
            return;
        }
        let mut rect: RECT = std::mem::zeroed();
        if GetWindowRect(hwnd, &mut rect) == 0 {
            return;
        }
        let key = RegionKey {
            width: rect.right - rect.left,
            height: rect.bottom - rect.top,
            dpi: GetDpiForWindow(hwnd),
            zoomed: IsZoomed(hwnd) != 0,
        };
        if !force && REGION_KEY.with(|k| k.get()) == Some(key) {
            return;
        }
        // Record first: SetWindowRgn below re-enters through WM_WINDOWPOSCHANGED.
        REGION_KEY.with(|k| k.set(Some(key)));
        match corner_region_args(key) {
            Some((l, t, r, b, w, h)) => {
                let rgn = CreateRoundRectRgn(l, t, r, b, w, h);
                if rgn.is_null() {
                    REGION_KEY.with(|k| k.set(None));
                    return;
                }
                // On success the system owns the region and frees it when
                // it is replaced or the window is destroyed; it must not be
                // deleted here. Only a failed call leaves it ours to free.
                if SetWindowRgn(hwnd, rgn, 1) == 0 {
                    DeleteObject(rgn);
                    REGION_KEY.with(|k| k.set(None));
                }
            }
            None => {
                SetWindowRgn(hwnd, std::ptr::null_mut(), 1);
            }
        }
    }
}

/// Computes the client rectangle for a `WM_NCCALCSIZE` (`wParam == 0`) query.
///
/// Frameless windows keep the full window rect as client area. When maximized
/// (`zoomed`), Windows extends the window rect past the monitor edges for the
/// invisible resize border, so we clamp it to the monitor's `rcWork`.
fn nccalc_client_rect(
    rect: windows_sys::Win32::Foundation::RECT,
    zoomed: bool,
    work_area: Option<windows_sys::Win32::Foundation::RECT>,
) -> windows_sys::Win32::Foundation::RECT {
    if rect.right <= rect.left || rect.bottom <= rect.top {
        return rect;
    }
    if zoomed
        && let Some(work) = work_area
        && work.right > work.left
        && work.bottom > work.top
    {
        return windows_sys::Win32::Foundation::RECT {
            left: rect.left.max(work.left),
            top: rect.top.max(work.top),
            right: rect.right.min(work.right),
            bottom: rect.bottom.min(work.bottom),
        };
    }
    rect
}

unsafe extern "system" fn corners_subclass_proc(
    hwnd: HWND,
    umsg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
    _uidsubclass: usize,
    _dwrefdata: usize,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONULL, MONITORINFO, MonitorFromRect,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        WM_DPICHANGED, WM_NCACTIVATE, WM_NCCALCSIZE, WM_NCPAINT, WM_WINDOWPOSCHANGED,
    };

    // SetWindowRgn disables DWM modern NC composition while WS_CAPTION stays set,
    // so DefWindowProc would paint a classic GDI caption/frame over the client area.
    // Client rect already equals window rect, so suppress NC paint, NC activation
    // repaint, and the undocumented NCUAH caption/frame draw messages.
    const WM_NCUAHDRAWCAPTION: u32 = 0x00AE;
    const WM_NCUAHDRAWFRAME: u32 = 0x00AF;
    if umsg == WM_NCPAINT || umsg == WM_NCUAHDRAWCAPTION || umsg == WM_NCUAHDRAWFRAME {
        return 0;
    }
    if umsg == WM_NCACTIVATE {
        return 1;
    }

    // winit 0.30.13 only returns 0 for WM_NCCALCSIZE when wparam != 0; wparam == 0
    // falls through to DefWindowProc, which carves a native caption strip.
    if umsg == WM_NCCALCSIZE && wparam == 0 {
        if lparam != 0 {
            let rect = unsafe { &mut *(lparam as *mut RECT) };
            let zoomed = unsafe { IsZoomed(hwnd) } != 0;
            let work_area = if zoomed {
                let monitor = unsafe { MonitorFromRect(rect, MONITOR_DEFAULTTONULL) };
                if !monitor.is_null() {
                    let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
                    info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
                    if unsafe { GetMonitorInfoW(monitor, &mut info) } != 0 {
                        Some(info.rcWork)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            *rect = nccalc_client_rect(*rect, zoomed, work_area);
        }
        return 0;
    }

    // Let winit handle the message first (it resizes on DPI change), then
    // bring the region in line with the result.
    let result = unsafe { windows_sys::Win32::UI::Shell::DefSubclassProc(hwnd, umsg, wparam, lparam) };
    if umsg == WM_WINDOWPOSCHANGED || umsg == WM_DPICHANGED {
        unsafe { update_corner_region(hwnd, false) };
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(width: i32, height: i32, dpi: u32, zoomed: bool) -> RegionKey {
        RegionKey { width, height, dpi, zoomed }
    }

    #[test]
    fn region_is_round_rect_over_whole_window_at_96_dpi() {
        // 8px radius -> 16px ellipse; exclusive right/bottom bounds.
        assert_eq!(corner_region_args(key(860, 600, 96, false)), Some((0, 0, 861, 601, 16, 16)));
    }

    #[test]
    fn region_radius_scales_with_dpi() {
        assert_eq!(corner_region_args(key(1290, 900, 144, false)).map(|a| a.4), Some(24));
        assert_eq!(corner_region_args(key(1720, 1200, 192, false)).map(|a| a.4), Some(32));
        // 125%: 8 * 1.25 = 10px radius.
        assert_eq!(corner_region_args(key(1075, 750, 120, false)).map(|a| a.4), Some(20));
    }

    #[test]
    fn region_treats_unknown_dpi_as_96() {
        assert_eq!(corner_region_args(key(860, 600, 0, false)), corner_region_args(key(860, 600, 96, false)));
    }

    #[test]
    fn maximized_or_empty_window_gets_no_region() {
        assert_eq!(corner_region_args(key(1920, 1040, 96, true)), None);
        assert_eq!(corner_region_args(key(0, 600, 96, false)), None);
        assert_eq!(corner_region_args(key(860, -1, 96, false)), None);
    }

    #[test]
    fn region_ellipse_never_exceeds_window() {
        let args = corner_region_args(key(10, 6, 192, false)).unwrap();
        assert_eq!((args.4, args.5), (6, 6));
    }

    #[test]
    fn corner_radius_matches_windows_11_round() {
        assert_eq!(CORNER_RADIUS_DIP, 8);
    }

    #[test]
    fn dwm_corner_preference_round_is_two() {
        use windows_sys::Win32::Graphics::Dwm::DWMWCP_ROUND;
        assert_eq!(DWMWCP_ROUND, 2);
    }

    #[test]
    fn dwm_color_none_is_expected() {
        use windows_sys::Win32::Graphics::Dwm::DWMWA_COLOR_NONE;
        assert_eq!(DWMWA_COLOR_NONE, 0xFFFFFFFE);
    }

    #[test]
    fn subclass_id_is_nonzero() {
        assert_ne!(CORNERS_SUBCLASS_ID, 0);
    }

    #[test]
    fn dwm_attribute_ids_match_documented_values() {
        use windows_sys::Win32::Graphics::Dwm::{
            DWMWA_BORDER_COLOR, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_WINDOW_CORNER_PREFERENCE,
        };
        assert_eq!(DWMWA_WINDOW_CORNER_PREFERENCE, 33);
        assert_eq!(DWMWA_BORDER_COLOR, 34);
        assert_eq!(DWMWA_SYSTEMBACKDROP_TYPE, 38);
    }

    #[test]
    fn backdrop_none_is_one() {
        assert_eq!(DWMSBT_NONE, 1);
    }

    #[test]
    fn blur_behind_disable_uses_enable_flag_cleared() {
        // DWM_BB_ENABLE is 1. fEnable false is 0, so only that flag is named
        // and the blur effect is turned off.
        assert_eq!(DWM_BB_ENABLE, 1);
        assert_eq!(blur_behind_off().0, DWM_BB_ENABLE);
        assert_eq!(blur_behind_off().1, 0);
    }

    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> windows_sys::Win32::Foundation::RECT {
        windows_sys::Win32::Foundation::RECT { left, top, right, bottom }
    }

    fn assert_rect_eq(
        a: windows_sys::Win32::Foundation::RECT,
        b: windows_sys::Win32::Foundation::RECT,
    ) {
        assert_eq!((a.left, a.top, a.right, a.bottom), (b.left, b.top, b.right, b.bottom));
    }

    #[test]
    fn nccalc_normal_rect_unchanged() {
        let r = rect(100, 120, 960, 720);
        let work = rect(0, 0, 1920, 1040);
        assert_rect_eq(nccalc_client_rect(r, false, Some(work)), r);
        assert_rect_eq(nccalc_client_rect(r, false, None), r);
    }

    #[test]
    fn nccalc_zoomed_clamps_to_work_area() {
        let r = rect(-8, -8, 1928, 1048);
        let work = rect(0, 0, 1920, 1040);
        assert_rect_eq(nccalc_client_rect(r, true, Some(work)), work);
    }

    #[test]
    fn nccalc_zoomed_without_monitor_info_unchanged() {
        let r = rect(-8, -8, 1928, 1048);
        assert_rect_eq(nccalc_client_rect(r, true, None), r);
    }

    #[test]
    fn nccalc_degenerate_rect_unchanged() {
        let work = rect(0, 0, 1920, 1040);
        let zero_w = rect(100, 100, 100, 500);
        let inverted_h = rect(100, 500, 500, 400);
        assert_rect_eq(nccalc_client_rect(zero_w, true, Some(work)), zero_w);
        assert_rect_eq(nccalc_client_rect(inverted_h, true, Some(work)), inverted_h);
    }
}

/// Marks a running Yeager in this logon session.
const INSTANCE_MUTEX: &str = "Local\\Yeager_SingleInstance_Mutex";
/// Set by a second launch to ask the running Yeager to show its window.
const SHOW_EVENT: &str = "Local\\Yeager_Show";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Holds the single-instance mutex and the show-request event for the process
/// lifetime.
pub struct SingleInstanceGuard {
    mutex: windows_sys::Win32::Foundation::HANDLE,
    show: windows_sys::Win32::Foundation::HANDLE,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        for h in [self.mutex, self.show] {
            if !h.is_null() {
                unsafe { CloseHandle(h) };
            }
        }
    }
}

pub enum SingleInstanceDecision {
    /// Proceed running as the unique instance.
    Proceed(SingleInstanceGuard),
    /// Another instance was asked to show its window; exit immediately.
    AlreadyRunning,
}

/// Makes sure only one Yeager runs per logon session.
///
/// A second launch asks the running instance to show its window and exits.
/// Nothing is ever killed: a killed Yeager leaves its TCP and DNS changes
/// behind. Started by an update (`updated`), the previous exe still holds the
/// mutex while it exits, so wait for it instead of handing over to it.
pub fn ensure_single_instance(updated: bool) -> SingleInstanceDecision {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::{CreateEventW, CreateMutexW, SetEvent};
    use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};

    // The event first, so a launch racing our startup still finds it; it stays
    // set until `watch_show_requests` picks it up.
    let show_name = wide(SHOW_EVENT);
    let show = unsafe { CreateEventW(std::ptr::null(), 0, 0, show_name.as_ptr()) };

    let mutex_name = wide(INSTANCE_MUTEX);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mutex = loop {
        let h = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
        if h.is_null() || unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
            break h;
        }
        if updated {
            if Instant::now() >= deadline {
                // The old exe hangs on its way out: run anyway rather than
                // leave no Yeager after the update.
                break h;
            }
            unsafe { CloseHandle(h) };
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        unsafe {
            CloseHandle(h);
            if !show.is_null() {
                // We were just launched by the user, so we may pass the
                // foreground on to the running instance.
                AllowSetForegroundWindow(ASFW_ANY);
                SetEvent(show);
                CloseHandle(show);
            }
        }
        return SingleInstanceDecision::AlreadyRunning;
    };

    SingleInstanceDecision::Proceed(SingleInstanceGuard { mutex, show })
}

/// Shows the window whenever a second launch asks for it.
pub fn watch_show_requests(ui: &MainWindow, guard: &SingleInstanceGuard) {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    if guard.show.is_null() {
        return;
    }
    // The guard outlives the UI loop, so the handle stays valid for the timer.
    let event = guard.show as usize;
    let w = ui.as_weak();
    let timer = Box::leak(Box::new(slint::Timer::default()));
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
        if unsafe { WaitForSingleObject(event as _, 0) } == WAIT_OBJECT_0
            && let Some(ui) = w.upgrade()
        {
            show(&ui);
        }
    });
}

/// Queries the Windows build number (e.g. 22000 for Win11 RTM, 22631 for Win11 23H2, 19045 for Win10 22H2).
/// Returns 0 if unable to query.
pub fn get_windows_build() -> u32 {
    #[repr(C)]
    struct OsVersionInfoExW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
        w_service_pack_major: u16,
        w_service_pack_minor: u16,
        w_suite_mask: u16,
        w_product_type: u8,
        w_reserved: u8,
    }
    type RtlGetVersionFn = unsafe extern "system" fn(*mut OsVersionInfoExW) -> i32;

    unsafe {
        let ntdll = windows_sys::Win32::System::LibraryLoader::GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        if !ntdll.is_null() {
            let proc = windows_sys::Win32::System::LibraryLoader::GetProcAddress(ntdll, c"RtlGetVersion".as_ptr().cast());
            if let Some(func) = proc {
                let rtl_get_version: RtlGetVersionFn = std::mem::transmute(func);
                let mut info: OsVersionInfoExW = std::mem::zeroed();
                info.dw_os_version_info_size = std::mem::size_of::<OsVersionInfoExW>() as u32;
                if rtl_get_version(&mut info) == 0 {
                    return info.dw_build_number;
                }
            }
        }
    }
    0
}

/// Displays an informative error dialog and blocks execution if running on unsupported Windows (e.g. Windows 10).
pub fn show_unsupported_os_dialog(build: u32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let title = wide("Yeager - Unsupported Windows Version");
    let msg = wide(&format!(
        "Yeager requires Windows 11 or Windows Server 2022+ (build 20348 or newer).

\
        Detected build: {build}.

\
        Yeager's native DNS-over-HTTPS (DoH) engine and transport architecture require Windows 11.
\
        Windows 10 is not supported.

\
        Any previous network or TCP settings have been safely restored to Windows defaults."
    ));
    unsafe {
        MessageBoxW(std::ptr::null_mut(), msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}
