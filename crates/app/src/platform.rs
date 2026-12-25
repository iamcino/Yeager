//! Windows-only platform glue: the system tray (icon + context menu), the
//! window/taskbar icon, and rounded window corners (a round-rect window
//! region, plus the DWM round preference). The system backdrop stays off
//! (`DWMSBT_NONE`) except for glass, which gets the kit's `ClearGlass`
//! ([`apply_backdrop`]).

use crate::{MainWindow, Material, Theme, WindowFrame};
use common::lang::tr;
use common::t;
use muda::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use slint::{ComponentHandle, Model, Weak};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// The tray icon and the menu items we react to by id.
pub struct TrayState {
    tray: TrayIcon,
    toggle: CheckMenuItem,
    pause: Submenu,
    pause_short: MenuItem,
    pause_long: MenuItem,
    engine: MenuItem,
    tcp: MenuItem,
    dns: MenuItem,
    open: MenuItem,
    update: MenuItem,
    quit: MenuItem,
    /// What the menu and tooltip last showed, to update them on change.
    shown: RefCell<Option<Shown>>,
    /// What the icon last showed. Kept apart from `shown` because setting the icon fails while
    /// the taskbar is not up yet (start with Windows), and must then be
    /// retried until it sticks.
    icon: RefCell<Option<TrayLook>>,
    /// When setting the icon last failed, to retry later, not at every change.
    icon_failed: Cell<Option<Instant>>,
    /// The material and taskbar the window's own icon was last drawn for.
    window_icon: Cell<Option<(i32, bool)>>,
    /// The material the shortcuts were last given.
    shortcuts: Cell<Option<i32>>,
}

/// What the tray icon shows: the material of its wing, whether Yeager is on,
/// the update badge, and whether the taskbar it sits on is light.
type TrayLook = (i32, bool, bool, bool);

/// How often the taskbar colour is read again, so the icon follows a switch
/// between light and dark Windows mode within a couple of seconds.
const TASKBAR_POLL: Duration = Duration::from_secs(2);

/// The state the tray reflects: on/off, theme, and every menu text (which
/// already carry the language).
#[derive(PartialEq)]
struct Shown {
    active: bool,
    /// A newer version is out.
    update: bool,
    dark: bool,
    /// There is something to pause.
    can_pause: bool,
    texts: [String; 10],
}

/// Builds the tray icon and starts a timer that pumps tray + menu events into
/// the UI. The returned value must be kept alive for the tray to exist.
pub fn setup(ui: &MainWindow) -> Option<Rc<TrayState>> {
    // Texts are filled in by `pump`, in the current language. Like EasyKey's:
    // the switch on top with a check mark, then what is running (each opens
    // its page), then the window, updates and quit.
    let toggle = CheckMenuItem::new("", true, false, None);
    let pause_short = MenuItem::new("", true, None);
    let pause_long = MenuItem::new("", true, None);
    let pause = Submenu::new("", true);
    pause.append_items(&[&pause_short, &pause_long]).ok()?;
    let engine = MenuItem::new("", true, None);
    let tcp = MenuItem::new("", true, None);
    let dns = MenuItem::new("", true, None);
    let open = MenuItem::new("", true, None);
    let update = MenuItem::new("", true, None);
    let quit = MenuItem::new("", true, None);

    let menu = Menu::new();
    menu.append_items(&[
        &toggle,
        &pause,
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
        .with_icon(tray_icon(ui, false, false, cino_ui::windows::taskbar_prefers_light())?)
        .build()
        .ok()?;

    let state = Rc::new(TrayState {
        tray,
        toggle,
        pause,
        pause_short,
        pause_long,
        engine,
        tcp,
        dns,
        open,
        update,
        quit,
        shown: RefCell::new(None),
        icon: RefCell::new(None),
        icon_failed: Cell::new(None),
        window_icon: Cell::new(None),
        shortcuts: Cell::new(None),
    });

    // Clicks arrive as events, so nothing runs while nobody touches the tray.
    TRAY.set(Some((ui.as_weak(), state.clone())));
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(|ev: MenuEvent| {
        let _ = slint::invoke_from_event_loop(move || with_tray(|ui, st| picked(ui, st, &ev)));
    })));
    TrayIconEvent::set_event_handler(Some(|ev: TrayIconEvent| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. }
        | TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } = ev
        {
            let _ = slint::invoke_from_event_loop(|| with_tray(|ui, _| show(ui)));
        }
    }));
    ui.on_tray_changed(|| with_tray(refresh));
    // What sends no event: the taskbar's colour, and an icon Windows refused.
    let timer = Box::leak(Box::new(slint::Timer::default()));
    timer.start(slint::TimerMode::Repeated, TASKBAR_POLL, || with_tray(refresh));
    with_tray(refresh);

    Some(state)
}

thread_local! {
    /// The tray belongs to the UI thread; its events find it here.
    static TRAY: RefCell<Option<(Weak<MainWindow>, Rc<TrayState>)>> = const { RefCell::new(None) };
}

fn with_tray(act: impl FnOnce(&MainWindow, &TrayState)) {
    let tray = TRAY.with_borrow(|t| t.as_ref().and_then(|(w, st)| Some((w.upgrade()?, st.clone()))));
    if let Some((ui, st)) = tray {
        act(&ui, &st);
    }
}

/// A menu item was clicked.
fn picked(ui: &MainWindow, st: &TrayState, ev: &MenuEvent) {
    let open_page = |page| {
        show(ui);
        ui.set_page(page);
    };
    if ev.id() == st.toggle.id() {
        let next = !ui.get_engine_active();
        ui.invoke_toggle_engine(next);
    } else if ev.id() == st.pause_short.id() {
        crate::start_pause(ui, 5);
    } else if ev.id() == st.pause_long.id() {
        crate::start_pause(ui, 60);
    } else if ev.id() == st.engine.id() {
        open_page(2);
    } else if ev.id() == st.tcp.id() {
        open_page(3);
    } else if ev.id() == st.dns.id() {
        open_page(4);
    } else if ev.id() == st.open.id() {
        show(ui);
    } else if ev.id() == st.update.id() {
        // Offer the version a check found, or look for one.
        show(ui);
        // From the tray, no button opened the dialog: the kit's focus
        // return must not pick the last one pressed in the window.
        ui.invoke_forget_opener();
        if ui.get_update_version().is_empty() {
            ui.set_page(1);
            ui.invoke_check_update();
        } else {
            ui.set_update_dialog(1);
        }
    } else if ev.id() == st.quit.id() {
        let _ = slint::quit_event_loop();
    }
    // A click flips the check itself, whatever comes of it.
    refresh(ui, st);
}

/// Keeps the menu, tooltip and icon in step with the app.
fn refresh(ui: &MainWindow, st: &TrayState) {
    let now = shown(ui);

    // The wing has the colours of its material while Yeager is on and is grey
    // while it is off; a dot with an arrow shows when an update is out. Only recorded
    // once Windows took it: at logon the taskbar may not exist yet, and the
    // tray re-adds whatever icon it last accepted when the taskbar appears.
    let light = cino_ui::windows::taskbar_prefers_light();
    let kind = ui.global::<Material>().get_kind();
    let icon = (kind, now.active, now.update, light);
    let retry = st.icon_failed.get().is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
    if *st.icon.borrow() != Some(icon) && retry {
        let drawn = tray_icon(ui, now.active, now.update, light);
        if drawn.is_some_and(|i| st.tray.set_icon(Some(i)).is_ok()) {
            *st.icon.borrow_mut() = Some(icon);
            st.icon_failed.set(None);
        } else {
            st.icon_failed.set(Some(Instant::now()));
        }
    }

    if st.window_icon.get() != Some((kind, light)) && set_window_icon(ui, light) {
        st.window_icon.set(Some((kind, light)));
    }
    if st.shortcuts.replace(Some(kind)) != Some(kind) {
        crate::shortcuts::follow(kind);
    }

    let last = st.shown.borrow_mut().take();
    if last.as_ref() != Some(&now) {
        if last.as_ref().map(|l| l.dark) != Some(now.dark) {
            cino_ui::windows::set_menu_theme(now.dark);
        }
        let [toggle, engine, tcp, dns, open, update, quit, pause, pause_short, pause_long] = &now.texts;
        // A click flips the check itself; put it back to the real state.
        st.toggle.set_checked(now.active);
        st.toggle.set_text(toggle);
        st.pause.set_text(pause);
        st.pause.set_enabled(now.can_pause);
        st.pause_short.set_text(pause_short);
        st.pause_long.set_text(pause_long);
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
    let paused = ui.get_paused_left();
    Shown {
        active,
        update: !update.is_empty(),
        dark: ui.get_dark(),
        can_pause: paused.is_empty() && (active || (ui.get_blocklist_enabled() && ui.get_dns_local())),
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
            if paused.is_empty() {
                tr("Tạm dừng", "Pause").to_string()
            } else {
                t!("Đang tạm dừng, còn {paused}", "Paused, {paused} left")
            },
            tr("5 phút", "5 minutes").to_string(),
            tr("1 giờ", "1 hour").to_string(),
        ],
    }
}


/// The DWM backdrop for the material: what is behind the window, blurred,
/// through glass, and none otherwise or when Windows asks for less
/// transparency or more contrast.
fn backdrop_for(ui: &MainWindow) -> cino_ui::windows::BackdropMode {
    use cino_ui::windows::BackdropMode;
    let theme = ui.global::<Theme>();
    let frame = ui.get_frame();
    let glass = ui.global::<Material>().get_kind() == crate::look::GLASS
        && !theme.get_reduced_transparency()
        && !theme.get_high_contrast();
    if glass && (!frame.native || frame.smooth) { BackdropMode::ClearGlass } else { BackdropMode::None }
}

/// Applies [`backdrop_for`] to the window. Call after a change of material,
/// transparency or light/dark. The ground turns see-through only once the
/// blur is really there, so text never lies on a bare desktop.
pub fn apply_backdrop(ui: &MainWindow) {
    let mode = backdrop_for(ui);
    let applied = cino_ui::windows::set_window_backdrop(ui.window(), mode, ui.global::<Theme>().get_dark()).is_ok();
    ui.global::<Material>().set_see_through(applied && ui.get_frame().native && mode == cino_ui::windows::BackdropMode::ClearGlass);
}

/// One native binding for the lifetime of the window. Geometry and visual state
/// are supplied by the kit, while the brand remains an app action.
pub fn bind_frame(ui: &MainWindow) -> slint::Timer {
    // Glass gets its backdrop with the first native frame state: until then it
    // is not known whether DWM rounds the corners.
    let backdrop = backdrop_for(ui);
    let backdrop_pending = Cell::new(true);
    let config = cino_ui::windows::FrameConfig {
        radius: ui.global::<Theme>().get_r_window() as i32,
        // All of this row drags the window, so nothing in it is clickable but
        // the caption buttons, at Windows' 40px.
        caption_height: 40,
        button_height: 40,
        // Smooth DWM corners on Windows 11 with a real GPU, the GDI region elsewhere.
        corners: cino_ui::windows::CornerMode::Auto,
        backdrop,
        dark: ui.global::<Theme>().get_dark(),
        ..Default::default()
    };
    let was_active = Cell::new(false);
    cino_ui::windows::bind_frame(ui, config, move |ui, config, state| {
        ui.set_frame(WindowFrame {
            native: state.native,
            active: state.active,
            maximized: state.maximized,
            resizable: config.resizable,
            minimize: config.minimize,
            maximize: config.maximize,
            radius: config.radius as f32,
            caption_height: config.caption_height as f32,
            button_width: config.button_width as f32,
            button_height: config.button_height as f32,
            hover_hit: state.hover_hit,
            pressed_hit: state.pressed_hit,
            smooth: state.smooth,
        });
        if state.native && backdrop_pending.replace(false) {
            let w = ui.as_weak();
            slint::Timer::single_shot(Duration::ZERO, move || {
                if let Some(ui) = w.upgrade() {
                    apply_backdrop(&ui);
                }
            });
        }
        if state.native && state.active && !was_active.replace(true) {
            let w = ui.as_weak();
            slint::Timer::single_shot(Duration::ZERO, move || {
                if let Some(ui) = w.upgrade() {
                    crate::ensure_valid_window_size(&ui);
                }
            });
        } else if !state.active {
            was_active.set(false);
        }
    })
}

/// Windows' Open or Save dialog for a settings file, over the window `owner`.
/// Blocks until it closes, so it is called off the UI thread. `None` if the
/// user cancels.
pub fn pick_settings_file(owner: isize, save: bool) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR,
        OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let filter = wide(tr("Cài đặt Yeager (*.json)\0*.json\0", "Yeager settings (*.json)\0*.json\0"));
    let extension = wide("json");
    let mut file = vec![0u16; 4096];
    if save {
        let name = wide("yeager-settings.json");
        file[..name.len()].copy_from_slice(&name);
    }
    // SAFETY: every pointer is to a buffer that outlives the call, and all
    // other fields are valid as zero.
    let picked = unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner as _;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file.as_mut_ptr();
        ofn.nMaxFile = file.len() as u32;
        ofn.lpstrDefExt = extension.as_ptr();
        ofn.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_HIDEREADONLY | OFN_PATHMUSTEXIST;
        if save {
            ofn.Flags |= OFN_OVERWRITEPROMPT;
            GetSaveFileNameW(&mut ofn)
        } else {
            ofn.Flags |= OFN_FILEMUSTEXIST;
            GetOpenFileNameW(&mut ofn)
        }
    };
    let len = file.iter().position(|&c| c == 0)?;
    (picked != 0).then(|| std::ffi::OsString::from_wide(&file[..len]).into())
}

thread_local! {
    static WINDOW_FAILED: Cell<bool> = const { Cell::new(false) };
}

/// Whether the window could not be opened from the tray.
pub fn window_failed() -> bool {
    WINDOW_FAILED.get()
}

const RENDERER: &str = "SLINT_BACKEND";

/// Has the next Yeager started from here draw on the CPU. False if a renderer
/// was named already: then there is nothing left to try.
pub fn choose_cpu() -> bool {
    if std::env::var_os(RENDERER).is_some() {
        return false;
    }
    // SAFETY: Windows guards its environment itself; only Unix needs a single
    // thread here.
    unsafe { std::env::set_var(RENDERER, "winit-software") };
    true
}

/// Chooses what draws the window: Direct3D 12, or the CPU where that does not
/// start. An open graphics card takes about 90 MB, so a Yeager that starts in
/// the tray opens it with the window. Whether it works shows only then; see
/// the end of `main`.
pub fn select_backend(to_tray: bool) {
    if to_tray && std::env::var_os(RENDERER).is_none() {
        let card = cino_ui::windows::graphics_when_shown();
        if slint::BackendSelector::new().backend_name("winit".into()).require_wgpu_30(card).select().is_ok() {
            return;
        }
    }
    cino_ui::windows::select_backend();
}

/// Brings the window back from the tray (or from minimized) to the front.
/// The retained kit binding owns the native region across show/resize events.
pub fn show(ui: &MainWindow) {
    if ui.show().is_err() {
        WINDOW_FAILED.set(true);
        let _ = slint::quit_event_loop();
        return;
    }
    if let Some(hwnd) = cino_ui::window::win32_handle(ui.window()) {
        restore_and_focus_hwnd(hwnd as windows_sys::Win32::Foundation::HWND);
    }
    ui.window().set_minimized(false);
    crate::ensure_valid_window_size(ui);
    use slint::winit_030::WinitWindowAccessor;
    ui.window().with_winit_window(|win| win.focus_window());
    // Re-check size after Windows completes the restore transition so a
    // frameless window never stays stuck at collapsed iconic bounds.
    let w = ui.as_weak();
    slint::Timer::single_shot(Duration::from_millis(50), move || {
        if let Some(ui) = w.upgrade() {
            crate::ensure_valid_window_size(&ui);
        }
    });
}

/// Restores an iconic/hidden Win32 window and brings it to the foreground,
/// handling Windows' foreground-lock and UIPI restrictions (Yeager runs
/// elevated, so bare `SetForegroundWindow` from a tray click often fails).
fn restore_and_focus_hwnd(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, HWND_NOTOPMOST,
        HWND_TOPMOST, IsIconic, IsWindow, IsWindowVisible, SW_RESTORE, SW_SHOW, SWP_NOMOVE,
        SWP_NOSIZE, SWP_SHOWWINDOW, SetForegroundWindow, SetWindowPos, ShowWindow,
    };

    unsafe {
        if hwnd.is_null() || IsWindow(hwnd) == 0 {
            return;
        }
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        } else if IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_SHOW);
        }

        BringWindowToTop(hwnd);
        if SetForegroundWindow(hwnd) != 0 {
            return;
        }

        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let fg_tid = if fg.is_null() {
            0
        } else {
            GetWindowThreadProcessId(fg, std::ptr::null_mut())
        };
        let attached = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        BringWindowToTop(hwnd);
        let focused = SetForegroundWindow(hwnd) != 0;
        if attached {
            AttachThreadInput(cur_tid, fg_tid, 0);
        }

        if !focused {
            let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW;
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, flags);
            SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, flags);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// The wing at the small-icon size for the current DPI, with the Windows 11
/// update dot (blue, white up arrow, cut out of the icon) top right when
/// `update` is out.
fn tray_icon(ui: &MainWindow, on: bool, update: bool, light_taskbar: bool) -> Option<Icon> {
    let mut wing = crate::look::tray_wing(ui, cino_ui::windows::tray_icon_size(), light_taskbar, on)?;
    if update {
        cino_ui::tray::paint_update_dot(&mut wing.rgba, wing.side, cino_ui::tray::DOT_BLUE);
    }
    Icon::from_rgba(wing.rgba, wing.side as u32, wing.side as u32).ok()
}

/// Gives the title bar, the taskbar button and Alt+Tab the wing in the current
/// material. The shortcuts follow in `shortcuts.rs`; the exe and the installer
/// keep the icon of their release.
/// False while there is no window to set it on.
fn set_window_icon(ui: &MainWindow, light_taskbar: bool) -> bool {
    use slint::winit_030::winit::{platform::windows::WindowExtWindows, window::Icon};
    use slint::winit_030::WinitWindowAccessor;
    let icon = |side| {
        let wing = crate::look::window_wing(ui, side, light_taskbar)?;
        Icon::from_rgba(wing.rgba, wing.side as u32, wing.side as u32).ok()
    };
    ui.window()
        .with_winit_window(|win| {
            let scale = win.scale_factor();
            win.set_window_icon(icon((16.0 * scale).round() as usize));
            win.set_taskbar_icon(icon((32.0 * scale).round() as usize));
        })
        .is_some()
}

/// Acceptance probe for the kit's fail-open contract: with
/// `YEAGER_CHROME_FORCE_ERROR` set, force the DWM rejection path once. The
/// result is discarded, so the window stays up and the normal chrome still
/// applies afterwards.
pub fn chrome_error_probe() {
    if std::env::var_os("YEAGER_CHROME_FORCE_ERROR").is_some() {
        let _ = cino_ui::windows::apply_window_chrome(1);
    }
}

/// Marks a running Yeager in this logon session.
pub const INSTANCE_MUTEX: &str = "Local\\Yeager_SingleInstance_Mutex";
/// Set by a second launch to ask the running Yeager to show its window.
const SHOW_EVENT: &str = "Local\\Yeager_Show";
/// Set by the setup to have the running Yeager put Windows back and close.
pub const QUIT_EVENT: &str = "Local\\Yeager_Quit";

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
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

    if guard.show.is_null() {
        return;
    }
    // The guard outlives the UI loop, and the thread ends with the program.
    let event = guard.show as usize;
    let w = ui.as_weak();
    std::thread::spawn(move || {
        // SAFETY: the handle is open for as long as the guard lives.
        while unsafe { WaitForSingleObject(event as _, INFINITE) } == WAIT_OBJECT_0 {
            if w.upgrade_in_event_loop(|ui| show(&ui)).is_err() {
                break;
            }
        }
    });
}

/// Closes Yeager when the setup asks for it, the way the tray's Exit does.
pub fn watch_quit_requests() {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};
    let name = wide(QUIT_EVENT);
    // SAFETY: a NUL-terminated name; the event lives as long as the program.
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) } as usize;
    if event != 0 {
        std::thread::spawn(move || {
            // SAFETY: the handle is never closed.
            if unsafe { WaitForSingleObject(event as _, INFINITE) } == WAIT_OBJECT_0 {
                let _ = slint::invoke_from_event_loop(|| {
                    let _ = slint::quit_event_loop();
                });
            }
        });
    }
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

#[cfg(test)]
mod tests {
    #[test]
    fn chrome_fails_open_without_a_live_hwnd() {
        // Missing HWND (early call) and a bogus HWND (forced DWM rejection)
        // both return Err; neither aborts the process.
        assert!(cino_ui::windows::apply_window_chrome(0).is_err());
        assert!(cino_ui::windows::apply_window_chrome(1).is_err());
    }
}
