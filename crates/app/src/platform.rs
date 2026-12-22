//! Windows-only platform glue: the system tray (icon + context menu), the
//! window/taskbar icon, and rounded window corners (a round-rect window
//! region, plus the DWM round preference). The system backdrop stays off
//! (`DWMSBT_NONE`) under Cinder; Liquid Glass gets the kit's `ClearGlass`
//! backdrop and Cinder's frosted background gets Mica ([`apply_backdrop`]).

use crate::{MainWindow, Theme, WindowFrame};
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
    /// What the icon last showed: lit in this accent while on, whether it
    /// carries the update badge, and whether it was drawn for a light
    /// taskbar. Kept apart from `shown` because setting the icon fails while
    /// the taskbar is not up yet (start with Windows), and must then be
    /// retried until it sticks.
    icon: RefCell<Option<TrayLook>>,
    /// When setting the icon last failed, to retry once a second, not every tick.
    icon_failed: Cell<Option<Instant>>,
    /// Whether the taskbar is light (Windows mode under Personalisation >
    /// Colours), and when that was last read: once every [`TASKBAR_POLL`],
    /// not every 30 ms tick.
    taskbar_light: Cell<bool>,
    taskbar_read: Cell<Instant>,
}

/// What the tray icon shows: the accent its rim and wing light up in while
/// Yeager is on, the update badge, and the taskbar it sits on.
type TrayLook = (Option<slint::Color>, bool, bool);

/// How often the taskbar colour is read again, so the icon follows a switch
/// between light and dark Windows mode within a couple of seconds.
const TASKBAR_POLL: Duration = Duration::from_secs(2);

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
        .with_icon(tray_icon(None, false, cino_ui::windows::taskbar_prefers_light()))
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
        taskbar_light: Cell::new(cino_ui::windows::taskbar_prefers_light()),
        taskbar_read: Cell::new(Instant::now()),
    });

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
        } else if ev.id() == st.pause_short.id() {
            crate::start_pause(&ui, 5);
        } else if ev.id() == st.pause_long.id() {
            crate::start_pause(&ui, 60);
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
    if st.taskbar_read.get().elapsed() >= TASKBAR_POLL {
        st.taskbar_light.set(cino_ui::windows::taskbar_prefers_light());
        st.taskbar_read.set(Instant::now());
    }
    let icon = (now.active.then_some(now.accent), now.update, st.taskbar_light.get());
    let retry = st.icon_failed.get().is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
    if *st.icon.borrow() != Some(icon) && retry {
        if st.tray.set_icon(Some(tray_icon(icon.0, icon.1, icon.2))).is_ok() {
            *st.icon.borrow_mut() = Some(icon);
            st.icon_failed.set(None);
        } else {
            st.icon_failed.set(Some(Instant::now()));
        }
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
        accent: ui.global::<Theme>().get_accent(),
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


/// The DWM backdrop for the saved theme: `ClearGlass` under Liquid Glass,
/// Mica under Cinder with the frosted background on a DWM-rounded frame, none
/// otherwise (and whenever Windows asks for less transparency). Sets
/// `Theme.mica-active` only once Mica is really behind the window, so Cinder
/// never turns see-through on a frame without it.
fn backdrop_for(ui: &MainWindow) -> (cino_ui::windows::BackdropMode, bool) {
    use cino_ui::windows::BackdropMode;
    let theme = ui.global::<Theme>();
    let reduce = theme.get_reduced_transparency();
    let frame = ui.get_frame();
    let want_mica = theme.get_family() == 0 && theme.get_frosted() && !reduce && frame.native && frame.smooth;
    let want_glass = theme.get_family() == 1 && !reduce && (!frame.native || frame.smooth);
    let mode = if want_glass {
        BackdropMode::ClearGlass
    } else if want_mica {
        BackdropMode::Mica
    } else {
        BackdropMode::None
    };
    (mode, want_mica)
}

/// Applies [`backdrop_for`] to the window. Call after a theme, frosted or
/// (while Mica is on, since Mica takes its tint when applied) light/dark change.
pub fn apply_backdrop(ui: &MainWindow) {
    let (mode, want_mica) = backdrop_for(ui);
    let theme = ui.global::<Theme>();
    let applied = cino_ui::windows::set_window_backdrop(ui.window(), mode, theme.get_dark()).is_ok();
    theme.set_mica_active(want_mica && applied);
}

/// One native binding for the lifetime of the window. Geometry and visual state
/// are supplied by the kit, while the brand remains an app action.
pub fn bind_frame(ui: &MainWindow) -> slint::Timer {
    // Liquid Glass starts on its backdrop from the first frame. Mica waits for
    // the first native frame state: it needs to know DWM rounds the corners.
    let (backdrop, _) = backdrop_for(ui);
    let mica_pending = Cell::new({
        let theme = ui.global::<Theme>();
        theme.get_family() == 0 && theme.get_frosted()
    });
    let config = cino_ui::windows::FrameConfig {
        radius: ui.global::<Theme>().get_r_window() as i32,
        // Unified title row: the caption strip is as tall as the sidebar's brand
        // block, the caption buttons keep the Windows 40px hit size.
        caption_height: 52,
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
        if state.native && mica_pending.replace(false) {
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

/// Brings the window back from the tray (or from minimized) to the front.
/// The retained kit binding owns the native region across show/resize events.
pub fn show(ui: &MainWindow) {
    let _ = ui.show();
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

/// The tray icon at the small-icon size for the current DPI, with its rim lit
/// and its wing recoloured in `glow` while Yeager is on, and the Windows 11
/// update dot (blue, white up arrow, cut out of the icon) top right when
/// `update` is out. On a light taskbar the kit swaps the
/// graphite tile for a light one and the wing's light tip for a dark one, as
/// the in-app logo does in light mode.
fn tray_icon(glow: Option<slint::Color>, update: bool, light_taskbar: bool) -> Icon {
    const BIN: &[u8] = include_bytes!("../../../assets/icons/tray.bin");
    let art = cino_ui::tray::TrayArt::parse(BIN).expect("tray.bin has icons");
    let frame = art.pick(cino_ui::windows::tray_icon_size());
    let look = cino_ui::tray::Look {
        accent: glow.map(|c| [c.red(), c.green(), c.blue()]),
        recolor: cino_ui::tray::Recolor::Ombre {
            from: [0x2f, 0x7b, 0xff],
            tip: [0xf3, 0xf1, 0xea],
            start: (100.0, 440.0),
            end: (450.0, 90.0),
        },
        badge: update,
    };
    let taskbar = cino_ui::tray::Taskbar::from_light(light_taskbar);
    let badge = cino_ui::tray::Badge::Dot { fill: cino_ui::tray::DOT_BLUE };
    let rgba = frame.render_badged(&look, taskbar, badge);
    Icon::from_rgba(rgba, frame.size as u32, frame.size as u32).expect("tray icon")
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
