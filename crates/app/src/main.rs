#![cfg_attr(windows, windows_subsystem = "windows")]

//! Yeager application: Slint UI, system-tray lifecycle and orchestration of the
//! `erwin` (TCP + config) and `hange` (DoH) engines. See the Technical Design
//! Document for the role of each crate.

slint::include_modules!();

mod backup;
mod blocklist;
#[cfg(windows)]
mod portal;
mod pause;
mod site_check;
mod engine;
mod license;
mod look;
mod road;
#[cfg(windows)]
mod platform;
#[cfg(windows)]
mod shortcuts;
#[cfg_attr(not(windows), allow(dead_code))]
mod setup;
mod signature;
mod split_dns;
mod stats;
mod swap;
mod unzip;
mod updater;
use common::lang::{self, tr};
use common::{t, Config, Congestion, DohProvider, Language, Scope, TransportProfile};
use erwin::config;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a running Yeager looks for a new release.
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// How long the network must be quiet after a change before TCP "Auto"
/// measures it (Wi-Fi sign-in, DHCP, a VPN coming up).
const NETWORK_SETTLE: Duration = Duration::from_secs(10);
/// How soon a failed look at the public address for Client Subnet is repeated.
const SUBNET_RETRY: Duration = Duration::from_secs(2 * 60);
/// While the backup answers for the user's own DNS server, how often to look
/// whether that server has moved to another address.
const OWN_SERVER_EVERY: Duration = Duration::from_secs(10 * 60);
/// An engine that stops on a fault starts itself again, but not twice within
/// this long.
const FAULT_RESTART_EVERY: Duration = Duration::from_secs(10 * 60);
/// How often the network card on the home page looks up the addresses again
/// while the window shows.
/// Settings, which shows the addresses.
const SETTINGS_PAGE: i32 = 1;
const NETWORK_REFRESH: Duration = Duration::from_secs(10 * 60);
/// How long the domain sheets wait after the last edit before writing config.json.
const DOMAIN_SAVE_DEBOUNCE: Duration = Duration::from_millis(500);

thread_local! {
    static UI_CFG: RefCell<Option<Rc<RefCell<Config>>>> = const { RefCell::new(None) };
}

/// Runs a blocking operation off the UI thread and reports the result through a
/// closure back on the UI thread.
fn spawn<T: Send + 'static>(
    ui: Weak<MainWindow>,
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(MainWindow, T) + Send + 'static,
) {
    std::thread::spawn(move || {
        let result = work();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui.upgrade() {
                done(ui, result);
            }
        });
    });
}

/// [`spawn`] for switching DNS on, off or to another provider: one after the
/// other, in the order they were asked for, so a quick off and on cannot end
/// the wrong way round.
fn spawn_dns<T: Send + 'static>(
    ui: Weak<MainWindow>,
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(MainWindow, T) + Send + 'static,
) {
    static LAST: Mutex<Option<std::sync::mpsc::Receiver<()>>> = Mutex::new(None);
    let (finished, next) = std::sync::mpsc::channel::<()>();
    let before = LAST.lock().unwrap_or_else(|e| e.into_inner()).replace(next);
    spawn(
        ui,
        move || {
            // An error means the one before has ended, also by a panic.
            let _ = before.map(|b| b.recv());
            let result = work();
            drop(finished);
            result
        },
        done,
    );
}

fn scope_from_index(i: i32) -> Scope {
    match i {
        1 => Scope::HostList,
        _ => Scope::All,
    }
}

fn congestion_from_index(i: i32) -> Congestion {
    match i {
        1 => Congestion::Bbr2,
        2 => Congestion::Cubic,
        3 => Congestion::Ctcp,
        _ => Congestion::Auto,
    }
}

fn congestion_index(c: Congestion) -> i32 {
    match c {
        Congestion::Auto => 0,
        Congestion::Bbr2 => 1,
        Congestion::Cubic => 2,
        Congestion::Ctcp => 3,
    }
}

/// The DNS page's rows: the built-in providers, then the user's own server.
const DNS_ROWS: [DohProvider; DohProvider::ALL.len() + 1] = {
    let mut rows = [DohProvider::Custom; DohProvider::ALL.len() + 1];
    let mut i = 0;
    while i < DohProvider::ALL.len() {
        rows[i] = DohProvider::ALL[i];
        i += 1;
    }
    rows
};

/// The DNS provider row selected on the DNS page: -1 is Auto, then
/// [`DNS_ROWS`] in order.
fn provider_index(cfg: &Config) -> i32 {
    if cfg.doh_auto {
        -1
    } else {
        DNS_ROWS.iter().position(|&p| p == cfg.doh_provider).unwrap_or(0) as i32
    }
}

fn dns_choice(cfg: &Config) -> hange::Choice {
    if cfg.doh_auto {
        hange::Choice::Auto
    } else {
        hange::Choice::Fixed(cfg.doh_provider)
    }
}

fn dns_options(cfg: &Config) -> hange::Options {
    hange::Options {
        ecs_enabled: cfg.dns_ecs_enabled,
        prefer_ipv4: cfg.dns_prefer_ipv4,
        dns_split_enabled: cfg.dns_split_enabled,
        dns_split_lan_enabled: cfg.dns_split_lan_enabled,
        dns_split_netbird_enabled: cfg.dns_split_netbird_enabled,
        dns_split_tailscale_enabled: cfg.dns_split_tailscale_enabled,
        dns_lan_custom_server: cfg.dns_lan_custom_server.clone(),
    }
}

fn choice_label(choice: hange::Choice) -> &'static str {
    match choice {
        hange::Choice::Fixed(p) => p.label(),
        hange::Choice::Auto => tr("Tự động", "Auto"),
    }
}

fn apply_config_to_ui(ui: &MainWindow, cfg: &Config) {
    ui.set_scope(match cfg.scope {
        Scope::All => 0,
        Scope::HostList => 1,
    });
    ui.set_congestion_sel(congestion_index(cfg.congestion));
    ui.set_tcp_enabled(cfg.tcp_enabled);
    ui.set_low_latency(cfg.low_latency);
    ui.set_doh_enabled(cfg.doh_enabled);
    ui.set_doh_provider(provider_index(cfg));
    ui.set_doh_http3(cfg.doh_http3);
    ui.set_dns_ecs(cfg.dns_ecs_enabled);
    show_custom_dns(ui, cfg);
    ui.set_blocklist_enabled(cfg.blocklist_enabled);
    ui.set_blocklist_tif(cfg.blocklist_tif);
    ui.set_blocklist_index(blocklist::index(cfg));
    set_blocklist_options(ui);
    set_allowed_domains(ui);
    ui.set_dns_prefer_ipv4(cfg.dns_prefer_ipv4);
    ui.set_dns_split_enabled(cfg.dns_split_enabled);
    ui.set_dns_split_lan_enabled(cfg.dns_split_lan_enabled);
    ui.set_dns_split_netbird_enabled(cfg.dns_split_netbird_enabled);
    ui.set_dns_split_tailscale_enabled(cfg.dns_split_tailscale_enabled);
    ui.set_dns_lan_custom_server(cfg.dns_lan_custom_server.as_deref().unwrap_or("").into());
    ui.set_dns_lan_custom_error("".into());
    ui.set_split_upgrade_prompt(split_dns::should_show_upgrade_prompt(cfg));
    refresh_split_dns_status(ui, cfg);
    set_hosts(ui, cfg);
    ui.set_game_protection(cfg.compatibility_mode_enabled);
    set_excluded_domains(ui, cfg);
    set_site_ways(ui, cfg);
    show_skipped_apps(ui, cfg);
    ui.set_transport_profile(transport_profile_index(cfg.transport_profile));
    ui.set_connect_on_launch(cfg.connect_on_launch);
    ui.set_launch_login(cfg.launch_at_login);
    ui.set_check_updates(cfg.check_updates);
}

/// The saved settings, with the user's own DNS server made known to the rest
/// of Yeager.
fn load_config() -> Config {
    let mut cfg = config::load();
    cfg.doh_custom = cfg.doh_custom.as_ref().and_then(|c| c.checked());
    match &cfg.doh_custom {
        Some(custom) => common::doh::set_custom(custom),
        None if cfg.doh_provider == DohProvider::Custom => cfg.doh_provider = DohProvider::default(),
        None => {}
    }
    cfg
}

/// Where `bootstrap!` keeps the Appearance choices: `%APPDATA%\Yeager\appearance.ini`.
const APP_ID: &str = "Yeager";

/// Gives Windows back what Yeager changed: TCP, DNS and the logon task.
fn put_windows_back() {
    load_config(); // so the user's own DNS server is recognised
    let _ = erwin::restore();
    let _ = erwin::latency::restore();
    hange::clean_up_leftovers();
    let _ = erwin::set_launch_at_login(false, &Default::default());
}

fn main() -> Result<(), slint::PlatformError> {
    // Run by an uninstaller from before 1.11 after it has closed the app: put back what Yeager
    // changed in Windows (TCP, DNS, the logon task) and exit without a window.
    if std::env::args().any(|a| a == "--cleanup") {
        put_windows_back();
        return Ok(());
    }

    // The second process hange starts: puts Windows' DNS back should this
    // Yeager end without doing so.
    let mut args = std::env::args().skip_while(|a| a != hange::rule::GUARD_ARG).skip(1);
    if let Some(pid) = args.next().and_then(|a| a.parse().ok()) {
        hange::rule::guard(pid);
        return Ok(());
    }

    #[cfg(windows)]
    {
        let build = platform::get_windows_build();
        if build > 0 && build < 20348 {
            // Safety: if the user upgraded to a version requiring Win11 while having
            // active configurations or backups from a previous Yeager run, restore them cleanly.
            put_windows_back();
            platform::show_unsupported_os_dialog(build);
            return Ok(());
        }
    }

    // The setup and the uninstaller are this exe too.
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let name = std::env::current_exe().ok().and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned()));
        if let Some(job) = setup::asked(&name.unwrap_or_default(), &args) {
            std::process::exit(setup::run(job));
        }
    }

    // Started by an update: the previous exe is on its way out.
    let updated = std::env::args().any(|a| a == updater::UPDATED_ARG);
    let resume = std::env::args().any(|a| a == updater::CONNECT_ARG);
    let to_tray = std::env::args().any(|a| a == erwin::TRAY_ARG);
    updater::finish_previous_update(updated);

    #[cfg(windows)]
    let instance_guard = match platform::ensure_single_instance(updated) {
        platform::SingleInstanceDecision::Proceed(guard) => guard,
        platform::SingleInstanceDecision::AlreadyRunning => return Ok(()),
    };

    #[cfg(windows)]
    cino_ui::windows::select_backend();
    let ui = MainWindow::new()?;
    // Cino-UI wiring shared with the other apps on the kit: loads and saves
    // the Appearance choices and follows Windows' transparency, contrast
    // theme, text size and, on Auto, its dark mode and
    // language. Before the window size below, which depends on the text size. Keep `kit` alive while the window runs.
    let kit = cino_ui::bootstrap!(ui, APP_ID);
    let cfg = Rc::new(RefCell::new(load_config()));
    UI_CFG.with(|c| *c.borrow_mut() = Some(cfg.clone()));
    look::bind(&ui, &cfg);
    road::bind(&ui.global::<RouteArt>());
    let _drops = cino_ui::bind_drops!(ui, Drops);
    let size = cfg.borrow().window_size;
    if let Some([width, height]) = size {
        let (min_w, min_h) = (ui.get_min_width_px(), ui.get_min_height_px());
        ui.window().set_size(slint::LogicalSize::new((width as f32).max(min_w), (height as f32).max(min_h)));
    }
    ensure_valid_window_size(&ui);
    lang::set(if ui.global::<Lang>().get_english() { Language::En } else { Language::Vi });

    apply_config_to_ui(&ui, &cfg.borrow());
    // Load the blocklist on disk and keep it fresh (does nothing while off).
    blocklist::apply(&cfg.borrow());
    license::bind(&ui);
    ui.set_version(env!("CARGO_PKG_VERSION").into());
    // Put back TCP settings a crashed run may have left behind.
    let _ = erwin::restore();
    ui.set_congestion(provider_label(erwin::current_provider()).into());

    #[cfg(windows)]
    let tray = platform::setup(&ui);
    #[cfg(windows)]
    platform::watch_show_requests(&ui, &instance_guard);
    #[cfg(windows)]
    platform::watch_quit_requests();
    #[cfg(windows)]
    let has_tray = tray.is_some();
    #[cfg(not(windows))]
    let has_tray = false;

    // --- Window chrome ---
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_close_window(move || {
            if let Some(ui) = w.upgrade() {
                remember_window_size(&ui, &mut cfg.borrow_mut());
            }
            // Hide to tray instead of quitting; the tray's Thoát exits. Without
            // a tray there is no way back to a hidden window, so quit.
            if !has_tray {
                let _ = slint::quit_event_loop();
            } else if let Some(ui) = w.upgrade() {
                let _ = ui.window().hide();
            }
        });
    }
    {
        let w = ui.as_weak();
        ui.on_drag_window(move || {
            if let Some(ui) = w.upgrade() {
                cino_ui::window::drag(ui.window());
            }
        });
    }
    {
        let w = ui.as_weak();
        ui.on_resize_window(move |edge| {
            if let Some(ui) = w.upgrade() {
                cino_ui::window::resize(ui.window(), edge);
            }
        });
    }
    {
        let w = ui.as_weak();
        ui.on_minimize_window(move || {
            if let Some(ui) = w.upgrade() {
                cino_ui::window::minimize(ui.window());
            }
        });
    }

    {
        let w = ui.as_weak();
        ui.on_maximize_window(move || {
            if let Some(ui) = w.upgrade() {
                ui.window().set_maximized(!ui.window().is_maximized());
            }
        });
    }
    // Native close (caption, Alt+F4 and system menu) follows the same tray policy
    // as the Slint keyboard callback, including saving restored window geometry.
    {
        let w = ui.as_weak();
        ui.window().on_close_requested(move || {
            if let Some(ui) = w.upgrade() {
                ui.invoke_close_window();
            }
            slint::CloseRequestResponse::KeepWindowShown
        });
    }

    // --- Engine toggle ---
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_toggle_engine(move |active| {
            let Some(ui) = w.upgrade() else { return };
            // Switching by hand ends a pause; ad blocking comes back with it.
            if pause::end() {
                show_pause(&ui, &cfg.borrow());
            }
            if active {
                // The engine needs real IPs, so DoH comes first: turn it on if
                // the user had it off, and start the engine once it is applied.
                if !cfg.borrow().doh_enabled {
                    cfg.borrow_mut().doh_enabled = true;
                    config::save(&cfg.borrow());
                    ui.set_doh_enabled(true);
                }
                ui.set_engine_active(true);
                ui.set_engine_status(tr("Đang bật DoH…", "Starting DoH…").into());
                let snapshot = cfg.borrow().clone();
                if hange::is_enabled() {
                    start_engine(&ui, &snapshot);
                } else {
                    let (choice, http3, opts) = (dns_choice(&snapshot), snapshot.doh_http3, dns_options(&snapshot));
                    enable_doh_then(&ui, w.clone(), choice, http3, opts, move |ui, _, ok| {
                        // Switched off again while DoH was coming up.
                        if !ui.get_engine_active() {
                            return;
                        }
                        if ok {
                            start_engine(ui, &snapshot);
                        } else {
                            ui.set_engine_active(false);
                            ui.set_engine_status(tr("Lỗi", "Error").into());
                            ui.set_log(t!("{} Engine chưa bật vì cần DoH.", "{} The engine needs DoH, so it stayed off.", ui.get_log()).into());
                        }
                    });
                }
            } else {
                // DoH stays as the user set it: it works on its own.
                engine::stop();
                ui.set_engine_active(false);
                ui.set_engine_status(tr("Đang tắt", "Off").into());
                ui.set_log(tr("Đã tắt engine. DNS mã hóa vẫn giữ nguyên.", "Engine off. Encrypted DNS stays on.").into());
            }
        });
    }

    // --- Scope ---
    {
        let cfg = cfg.clone();
        let w = ui.as_weak();
        ui.on_set_scope(move |i| {
            cfg.borrow_mut().scope = scope_from_index(i);
            config::save(&cfg.borrow());
            if let Some(ui) = w.upgrade() {
                ui.set_scope(i);
                restart_engine_if_active(&ui, &cfg.borrow());
            }
        });
    }
    {
        let cfg = cfg.clone();
        let w = ui.as_weak();
        ui.on_set_transport_profile(move |i| {
            let profile = TransportProfile::ALL.get(i as usize).copied().unwrap_or_default();
            cfg.borrow_mut().transport_profile = profile;
            config::save(&cfg.borrow());
            if let Some(ui) = w.upgrade() {
                ui.set_transport_profile(transport_profile_index(profile));
                restart_engine_if_active(&ui, &cfg.borrow());
            }
        });
    }
    {
        let cfg = cfg.clone();
        let w = ui.as_weak();
        ui.on_forget_site_way(move |site| {
            let Some(ui) = w.upgrade() else { return };
            cfg.borrow_mut().site_profiles.remove(site.as_str());
            config::save(&cfg.borrow());
            engine::set_site_profiles(&cfg.borrow().site_profiles);
            set_site_ways(&ui, &cfg.borrow());
        });
    }
    // --- Compatibility Mode ---
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_game_protection(move |on| {
            let Some(ui) = w.upgrade() else { return };
            cfg.borrow_mut().compatibility_mode_enabled = on;
            config::save(&cfg.borrow());
            ui.set_game_protection(on);
            apply_lists(&cfg.borrow());
        });
    }
    // --- Domain list sheet (Custom exclusions / Selected hosts) ---
    // Edits change `cfg`, the UI and the running engine at once (hot reload,
    // open connections are kept); the file is written 500 ms after the last
    // edit, and right away when the sheet closes.
    let domain_save = Rc::new(slint::Timer::default());
    let domains_changed = Rc::new(Cell::new(false));
    let schedule_domain_save = {
        let timer = domain_save.clone();
        let cfg = cfg.clone();
        let changed = domains_changed.clone();
        move || {
            changed.set(true);
            let cfg = cfg.clone();
            timer.start(slint::TimerMode::SingleShot, DOMAIN_SAVE_DEBOUNCE, move || config::save(&cfg.borrow()));
        }
    };
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        let schedule = schedule_domain_save.clone();
        ui.on_domain_add(move |sheet, text| {
            let Some(ui) = w.upgrade() else { return };
            if sheet == APP_SHEET {
                let Some(app) = levi::apps::normalize_app(&text) else {
                    ui.set_domain_highlight("".into());
                    ui.set_domain_error(tr("Nhập tên file của ứng dụng, ví dụ discord.exe.", "Type the file name of an app, for example discord.exe.").into());
                    return;
                };
                ui.set_domain_highlight(app.as_str().into());
                if cfg.borrow().skipped_apps.contains(&app) {
                    ui.set_domain_error(t!("{app} đã có trong danh sách.", "{app} is already in the list.").into());
                    return;
                }
                cfg.borrow_mut().skipped_apps.push(app);
                ui.set_domain_error("".into());
                show_skipped_apps(&ui, &cfg.borrow());
                schedule();
                return;
            }
            let Some(domain) = common::domain::normalize_domain(&text) else {
                ui.set_domain_highlight("".into());
                ui.set_domain_error(if text.trim().is_empty() {
                    tr("Nhập một tên miền, ví dụ example.com.", "Type a domain, for example example.com.").into()
                } else {
                    t!("\"{}\" không phải tên miền hợp lệ.", "\"{}\" is not a valid domain.", text.trim()).into()
                });
                return;
            };
            ui.set_domain_highlight(domain.as_str().into());
            if sheet == ALLOW_SHEET {
                if blocklist::allowed().contains(&domain) {
                    ui.set_domain_error(t!("{domain} đã có trong danh sách.", "{domain} is already in the list.").into());
                } else {
                    show_allow_edit(&ui, &cfg.borrow(), blocklist::allow(&domain));
                }
                return;
            }
            {
                let mut cfg = cfg.borrow_mut();
                let list = domain_list(&mut cfg, sheet);
                if list.contains(&domain) {
                    ui.set_domain_error(t!("{domain} đã có trong danh sách.", "{domain} is already in the list.").into());
                    return;
                }
                list.push(domain.clone());
            }
            ui.set_domain_error("".into());
            set_domain_lists(&ui, &cfg.borrow());
            apply_lists(&cfg.borrow());
            schedule();
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        let schedule = schedule_domain_save.clone();
        ui.on_domain_remove(move |sheet, domain| {
            let Some(ui) = w.upgrade() else { return };
            if sheet == APP_SHEET {
                cfg.borrow_mut().skipped_apps.retain(|a| a != domain.as_str());
                ui.set_domain_error("".into());
                ui.set_domain_highlight("".into());
                show_skipped_apps(&ui, &cfg.borrow());
                schedule();
                return;
            }
            if sheet == ALLOW_SHEET {
                ui.set_domain_highlight("".into());
                show_allow_edit(&ui, &cfg.borrow(), blocklist::disallow(&domain));
                return;
            }
            {
                let mut cfg = cfg.borrow_mut();
                let list = domain_list(&mut cfg, sheet);
                let before = list.len();
                list.retain(|d| d != domain.as_str());
                if list.len() == before {
                    return;
                }
            }
            ui.set_domain_error("".into());
            ui.set_domain_highlight("".into());
            set_domain_lists(&ui, &cfg.borrow());
            apply_lists(&cfg.borrow());
            schedule();
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        let changed = domains_changed.clone();
        let timer = domain_save.clone();
        ui.on_domain_import(move |kind| {
            let Some(ui) = w.upgrade() else { return };
            let added = common::domain::merge_domains(&mut cfg.borrow_mut().selected_hosts, &suggested_domains(&kind));
            // Imports are saved at once (no debounce).
            timer.stop();
            config::save(&cfg.borrow());
            apply_lists(&cfg.borrow());
            changed.set(true);
            ui.set_domain_highlight("".into());
            ui.set_domain_error("".into());
            set_domain_lists(&ui, &cfg.borrow());
            ui.set_log(t!("Đã nhập {added} tên miền.", "Imported {added} domains.").into());
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        let changed = domains_changed.clone();
        let timer = domain_save.clone();
        ui.on_domain_sheet_closed(move || {
            let Some(ui) = w.upgrade() else { return };
            ui.set_domain_error("".into());
            ui.set_domain_highlight("".into());
            if changed.replace(false) {
                timer.stop();
                config::save(&cfg.borrow());
            }
        });
    }

    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_look_for_apps(move || {
            let skipped = cfg.borrow().skipped_apps.clone();
            spawn(w.clone(), levi::apps::online, move |ui, apps| {
                let rows: Vec<OnlineApp> = apps
                    .iter()
                    .filter(|a| !skipped.contains(&a.to_lowercase()))
                    .take(APPS_OFFERED)
                    .map(|a| OnlineApp { name: a.into(), label: button_name(a).into() })
                    .collect();
                ui.set_online_apps(ModelRc::new(VecModel::from(rows)));
            });
        });
    }

    // --- TCP congestion ---
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_congestion(move |i| {
            let Some(ui) = w.upgrade() else { return };
            // A diagnosis switches algorithms itself and puts the old one
            // back at the end, which would undo this choice.
            if ui.get_diag_running() {
                ui.set_congestion_sel(congestion_index(cfg.borrow().congestion));
                ui.set_log(tr("Đang chẩn đoán, chọn thuật toán sau khi xong.", "Diagnosing, pick an algorithm when it is done.").into());
                return;
            }
            cfg.borrow_mut().congestion = congestion_from_index(i);
            set_tcp_enabled(&ui, &cfg, true);
            apply_congestion(&ui, w.clone(), cfg.borrow().congestion);
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_tcp_enabled(move |on| {
            let Some(ui) = w.upgrade() else { return };
            set_tcp_enabled(&ui, &cfg, on);
            if on {
                apply_congestion(&ui, w.clone(), cfg.borrow().congestion);
            } else {
                ui.set_log(tr("Đang trả TCP về như trước khi bật…", "Putting TCP back as it was…").into());
                restore_tcp(w.clone(), tr("Đã tắt tối ưu TCP, Windows dùng lại thiết lập cũ.", "TCP tuning off, Windows uses its previous settings."));
            }
        });
    }
    // The ISP found while Yeager was off (see "ISP" below).
    let isp_before: Arc<Mutex<String>> = Arc::default();
    {
        let w = ui.as_weak();
        let isp_before = isp_before.clone();
        let cancelled: Arc<AtomicBool> = Arc::default();
        {
            let w = ui.as_weak();
            let cancelled = cancelled.clone();
            ui.on_cancel_diagnose(move || {
                let Some(ui) = w.upgrade() else { return };
                cancelled.store(true, Ordering::SeqCst);
                erwin::cancel_diagnose();
                ui.set_diag_status(tr("Đang dừng…", "Stopping…").into());
            });
        }
        ui.on_run_diagnose(move || {
            let Some(ui) = w.upgrade() else { return };
            ui.set_diag_progress(0.0);
            ui.set_diag_running(true);
            forget_diagnosis(&ui);
            cancelled.store(false, Ordering::SeqCst);
            let cancelled = cancelled.clone();
            let progress = w.clone();
            let isp_before = isp_before.clone();
            spawn(
                w.clone(),
                move || {
                    erwin::diagnose(|part, msg| {
                        let w = progress.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = w.upgrade() {
                                ui.set_diag_progress(part);
                                ui.set_diag_status(msg.into());
                            }
                        });
                    })
                },
                move |ui, res| {
                    ui.set_diag_running(false);
                    match res {
                        Ok(report) => {
                            if let Some(found) = &report.isp {
                                note_isp(&ui, &isp_before, found);
                            }
                            ui.set_diag_results(ModelRc::new(VecModel::from(lane_results(&report.trials))));
                            ui.set_diag_pick(congestion_index(report.best.choice));
                            ui.set_diag_pick_label(report.best.choice.label().into());
                            let mut reason = report.best.reason.as_str();
                            if let Some(b) = &report.bufferbloat {
                                // The grade has its own row, so the reason drops the
                                // sentence erwin appends for it.
                                let text = b.describe();
                                reason = without_grade(reason, &text);
                                ui.set_diag_grade(b.grade.letter().into());
                                // The row already says "Bufferbloat" and the grade.
                                let detail = text.split_once(": ").map_or(text.as_str(), |(_, rest)| rest);
                                ui.set_diag_grade_text(capitalize(detail).into());
                            }
                            ui.set_diag_status(capitalize(reason).into());
                            ui.set_log(t!("Chẩn đoán xong: đề xuất {}.", "Diagnosis done: {} suggested.", report.best.choice.label()).into());
                        }
                        Err(_) if cancelled.load(Ordering::SeqCst) => ui.set_diag_status(
                            tr("Đã hủy chẩn đoán, thiết lập TCP vẫn như trước", "Diagnosis cancelled, TCP settings are as they were").into(),
                        ),
                        Err(e) => ui.set_diag_status(t!("Lỗi: {e}", "Error: {e}").into()),
                    }
                },
            );
        });
    }
    tcp_health_callbacks(&ui);
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_apply_recommendation(move || {
            let Some(ui) = w.upgrade() else { return };
            let i = ui.get_diag_pick();
            if i < 0 {
                return;
            }
            cfg.borrow_mut().congestion = congestion_from_index(i);
            ui.set_congestion_sel(i);
            set_tcp_enabled(&ui, &cfg, true);
            apply_congestion(&ui, w.clone(), cfg.borrow().congestion);
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_low_latency(move |on| {
            let Some(ui) = w.upgrade() else { return };
            cfg.borrow_mut().low_latency = on;
            config::save(&cfg.borrow());
            ui.set_low_latency(on);
            ui.set_latency_busy(true);
            if on {
                ui.set_log(tr("Đang bật độ trễ thấp, mạng sẽ ngắt vài giây…", "Turning low latency on, the network drops for a few seconds…").into());
                spawn(w.clone(), erwin::latency::apply, move |ui, res| {
                    ui.set_latency_busy(false);
                    match res {
                        Ok(applied) => ui.set_log(if applied.not_restarted.is_empty() {
                            t!(
                                "Đã bật độ trễ thấp trên {}. Khởi động lại máy để bỏ giới hạn mạng khi phát media.",
                                "Low latency is on for {}. Restart Windows to lift media network throttling.",
                                applied.adapters.join(", ")
                            )
                        } else {
                            t!(
                                "Đã bật độ trễ thấp trên {}; {} cần khởi động lại máy để có hiệu lực.",
                                "Low latency is on for {}; {} needs a Windows restart to take effect.",
                                applied.adapters.join(", "),
                                applied.not_restarted.join(", ")
                            )
                        }
                        .into()),
                        Err(e) => {
                            // Switch off, which also puts back anything half-applied.
                            ui.invoke_set_low_latency(false);
                            ui.set_log(t!("Không bật được độ trễ thấp: {e}", "Could not turn low latency on: {e}").into());
                        }
                    }
                });
            } else {
                ui.set_log(tr("Đang trả thiết lập mạng về như cũ…", "Putting the network settings back…").into());
                spawn(w.clone(), erwin::latency::restore, |ui, res| {
                    ui.set_latency_busy(false);
                    ui.set_log(match res {
                        Ok(_) => tr("Đã tắt độ trễ thấp, Windows dùng lại thiết lập cũ.", "Low latency off, Windows uses its previous settings.").into(),
                        Err(e) => t!("Không khôi phục hết được: {e}", "Could not restore everything: {e}").into(),
                    });
                });
            }
        });
    }
    {
        let w = ui.as_weak();
        ui.on_run_latency_check(move || {
            let Some(ui) = w.upgrade() else { return };
            ui.set_latency_busy(true);
            ui.set_latency_status(tr("Đang ping trong khoảng 10 giây…", "Pinging for about 10 seconds…").into());
            spawn(w.clone(), erwin::latency::check, |ui, res| {
                ui.set_latency_busy(false);
                ui.set_latency_status(match res {
                    Ok((_, verdict)) => verdict.into(),
                    Err(e) => t!("Lỗi: {e}", "Error: {e}").into(),
                });
            });
        });
    }
    ui.on_open_repo(|site| {
        let url = if site == 1 { GITLAB_URL } else { REPO_URL };
        // Handed to the shell so the browser does not inherit admin rights.
        let _ = common::process::hidden("explorer").arg(url).spawn();
    });
    // The network card: addresses looked up on demand and every few minutes
    // while the window shows.
    let network_at: Rc<Cell<Option<Instant>>> = Rc::default();
    {
        let w = ui.as_weak();
        let network_at = network_at.clone();
        ui.on_refresh_network(move || {
            if let Some(ui) = w.upgrade() {
                network_at.set(Some(Instant::now()));
                refresh_network(&ui);
            }
        });
    }
    // DNS latency, shown on the home and DNS pages while the window shows.
    let dns_stats = Arc::new(Mutex::new(DnsStats::default()));
    let dns_stats_timer = slint::Timer::default();
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        // TCP "Auto" fits the network it was measured on: measure again once a
        // change has settled, also while the window is hidden.
        let mut network_seen = hange::network_generation();
        let mut network_changed_at: Option<Instant> = None;
        // A Wi-Fi with a sign-in page is looked for sooner: nothing works there.
        #[cfg(windows)]
        let mut joined_at = Some(Instant::now());
        let mut subnet = SubnetLookup::default();
        let mut own_server_at: Option<Instant> = None;
        dns_stats_timer.start(slint::TimerMode::Repeated, Duration::from_secs(2), move || {
            if let Some(ui) = w.upgrade() {
                tick_pause(&ui, &cfg.borrow());
            }
            let network = hange::network_generation();
            if network != network_seen {
                network_seen = network;
                network_changed_at = Some(Instant::now());
                subnet.network_changed();
                #[cfg(windows)]
                {
                    joined_at = network_changed_at;
                }
            }
            #[cfg(windows)]
            if joined_at.is_some_and(|at| at.elapsed() >= Duration::from_secs(4))
                && let Some(ui) = w.upgrade()
            {
                joined_at = None;
                portal::look(&ui, &cfg.borrow());
            }
            if network_changed_at.is_some_and(|at| at.elapsed() >= NETWORK_SETTLE) {
                if let Some(ui) = w.upgrade().filter(|ui| !ui.get_diag_running() && !ui.get_latency_busy()) {
                    network_changed_at = None;
                    if ui.get_diag_pick() >= 0 {
                        forget_diagnosis(&ui);
                        ui.set_diag_status(diagnosis_intro().into());
                    }
                    let auto = cfg.borrow().tcp_enabled && cfg.borrow().congestion == Congestion::Auto;
                    if auto {
                        recheck_congestion(&ui);
                    }
                }
            }
            // The user's own server stopped answering: it may have moved.
            if hange::status().is_some_and(|s| s.on_backup)
                && own_server_at.is_none_or(|at| at.elapsed() >= OWN_SERVER_EVERY)
                && let Some(ui) = w.upgrade()
            {
                own_server_at = Some(Instant::now());
                refresh_custom_dns(&ui, &cfg.borrow());
            }
            if let Some(ui) = w.upgrade()
                && subnet.due(&cfg.borrow())
            {
                subnet.look(&ui);
            }
            note_stats();
            // Checked while hidden too, so the tray does not show a stopped engine as on.
            if let Some(ui) = w.upgrade() {
                show_engine_fault(&ui);
            }
            if let Some(ui) = w.upgrade().filter(|ui| ui.window().is_visible()) {
                refresh_dns_stats(&ui, &cfg.borrow(), &dns_stats);
                refresh_split_dns_status(&ui, &cfg.borrow());
                refresh_engine_stats(&ui);
                if let Some(running) = hange::stub_running_now() {
                    ui.set_dns_local(running);
                }
                if ui.get_page() == BLOCKLIST_PAGE {
                    refresh_blocklist(&ui);
                }
                if ui.get_page() == SETTINGS_PAGE && network_at.get().is_none_or(|at| at.elapsed() >= NETWORK_REFRESH) {
                    network_at.set(Some(Instant::now()));
                    refresh_network(&ui);
                }
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        #[cfg(windows)]
        ui.on_portal_sign_in({
            let w = w.clone();
            move || {
                if let Some(ui) = w.upgrade() {
                    portal::sign_in(&ui);
                }
            }
        });
        ui.on_reset_tcp(move || {
            let Some(ui) = w.upgrade() else { return };
            set_tcp_enabled(&ui, &cfg, false);
            // Low latency is part of what Yeager changed, so it goes back too.
            let latency = ui.get_low_latency() || erwin::latency::is_active();
            if latency {
                cfg.borrow_mut().low_latency = false;
                config::save(&cfg.borrow());
                ui.set_low_latency(false);
                ui.set_latency_busy(true);
            }
            ui.set_log(if latency {
                tr("Đang khôi phục mặc định Windows, mạng sẽ ngắt vài giây…", "Restoring Windows defaults, the network drops for a few seconds…")
            } else {
                tr("Đang khôi phục mặc định Windows…", "Restoring Windows defaults…")
            }
            .into());
            spawn(
                w.clone(),
                move || {
                    let tcp = erwin::reset_defaults().map(|_| provider_label(erwin::current_provider()));
                    let latency = if latency { erwin::latency::restore().map(|_| ()) } else { Ok(()) };
                    (tcp, latency)
                },
                move |ui, (tcp, low)| {
                    if latency {
                        ui.set_latency_busy(false);
                    }
                    match (tcp, low) {
                        (Ok(p), Ok(())) => {
                            ui.set_log(if latency {
                                t!(
                                    "Đã khôi phục mặc định Windows ({}) và tắt độ trễ thấp.",
                                    "Windows defaults restored ({}) and low latency off.",
                                    p.to_uppercase()
                                )
                            } else {
                                t!("Đã khôi phục mặc định Windows ({}).", "Windows defaults restored ({}).", p.to_uppercase())
                            }
                            .into());
                            ui.set_congestion(p.into());
                        }
                        (Ok(p), Err(e)) => {
                            ui.set_congestion(p.into());
                            ui.set_log(t!("Không khôi phục hết được: {e}", "Could not restore everything: {e}").into());
                        }
                        (Err(e), _) => ui.set_log(t!("Lỗi: {e}", "Error: {e}").into()),
                    }
                },
            );
        });
    }

    // --- DNS ---
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_doh(move |on| {
            cfg.borrow_mut().doh_enabled = on;
            config::save(&cfg.borrow());
            let Some(ui) = w.upgrade() else { return };
            if on {
                let c = cfg.borrow();
                enable_doh(&ui, w.clone(), dns_choice(&c), c.doh_http3, dns_options(&c));
            } else if ui.get_engine_active() {
                // The engine cannot run without DoH, so it goes too.
                engine::stop();
                ui.set_engine_active(false);
                ui.set_engine_status(tr("Đang tắt", "Off").into());
                restore_doh(&ui, w.clone(), tr("Đã tắt DNS mã hóa và engine (engine cần DoH).", "Encrypted DNS and the engine are off (the engine needs DoH)."));
            } else {
                restore_doh(&ui, w.clone(), tr("Đã tắt DNS mã hóa.", "Encrypted DNS off."));
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_doh_provider(move |i| {
            {
                let mut cfg = cfg.borrow_mut();
                cfg.doh_auto = i < 0;
                if let Some(&p) = usize::try_from(i).ok().and_then(|i| DNS_ROWS.get(i)) {
                    cfg.doh_provider = p;
                }
                config::save(&cfg);
            }
            if let Some(ui) = w.upgrade() {
                let c = cfg.borrow();
                ui.set_doh_provider(provider_index(&c));
                ui.set_dns_ecs(c.dns_ecs_enabled);
                if c.doh_enabled {
                    enable_doh(&ui, w.clone(), dns_choice(&c), c.doh_http3, dns_options(&c));
                }
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_doh_http3(move |on| {
            cfg.borrow_mut().doh_http3 = on;
            config::save(&cfg.borrow());
            let Some(ui) = w.upgrade() else { return };
            ui.set_doh_http3(on);
            if hange::is_enabled() {
                enable_doh(&ui, w.clone(), dns_choice(&cfg.borrow()), on, dns_options(&cfg.borrow()));
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_dns_ecs(move |on| {
            // ECS only reaches providers that use it (Google); the choice of
            // provider stays the user's.
            {
                let mut cfg = cfg.borrow_mut();
                cfg.dns_ecs_enabled = on;
                config::save(&cfg);
            }
            if let Some(ui) = w.upgrade() {
                ui.set_dns_ecs(on);
            }
            hange::set_options(dns_options(&cfg.borrow()));
        });
    }
    // --- Ad blocking (HaGeZi lists in the DNS engine) ---
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_blocklist_toggled(move |on| {
            let mut c = cfg.borrow_mut();
            c.blocklist_enabled = on;
            config::save(&c);
            blocklist::apply(&c);
            if let Some(ui) = w.upgrade() {
                ui.set_blocklist_enabled(on);
                refresh_blocklist(&ui);
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_blocklist_selected(move |i| {
            let mut c = cfg.borrow_mut();
            if blocklist::select(&mut c, i) {
                config::save(&c);
                blocklist::apply(&c);
            }
            if let Some(ui) = w.upgrade() {
                ui.set_blocklist_index(blocklist::index(&c));
                refresh_blocklist(&ui);
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_blocklist_tif_toggled(move |on| {
            let mut c = cfg.borrow_mut();
            c.blocklist_tif = on;
            config::save(&c);
            blocklist::apply(&c);
            if let Some(ui) = w.upgrade() {
                ui.set_blocklist_tif(on);
                refresh_blocklist(&ui);
            }
        });
    }
    {
        let w = ui.as_weak();
        ui.on_blocklist_update_now(move || {
            hange::blocklist::update_now();
            if let Some(ui) = w.upgrade() {
                ui.set_blocklist_busy(true);
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_unblock(move |name| {
            let Some(ui) = w.upgrade() else { return };
            unblock(&ui, &cfg.borrow(), &name);
        });
        let w = ui.as_weak();
        ui.on_clear_blocked(move || {
            hange::blocklist::clear_recent();
            if let Some(ui) = w.upgrade() {
                refresh_blocklist(&ui);
            }
        });
    }
    site_check_callbacks(&ui, &cfg);
    custom_dns_callback(&ui);
    {
        // Read again on opening: the file may have been edited by hand.
        let w = ui.as_weak();
        ui.on_blocklist_edit_allow(move || {
            if let Some(ui) = w.upgrade() {
                set_allowed_domains(&ui);
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_dns_split(move |on| {
            let snapshot = {
                let mut c = cfg.borrow_mut();
                c.dns_split_enabled = on;
                c.dns_split_upgrade_prompt_dismissed = true;
                config::save(&c);
                c.clone()
            };
            if let Some(ui) = w.upgrade() {
                ui.set_dns_split_enabled(on);
                ui.set_split_upgrade_prompt(false);
            }
            let snapshot_done = snapshot.clone();
            spawn(
                w.clone(),
                move || {
                    if on {
                        if hange::is_enabled() {
                            hange::set_split_config_from_common(&snapshot, hange::stub_listeners());
                            hange::start_split_tick();
                        }
                    } else {
                        hange::disable_split();
                    }
                },
                move |ui, ()| {
                    refresh_split_dns_status(&ui, &snapshot_done);
                },
            );
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_dns_split_lan(move |on| {
            let snapshot = {
                let mut c = cfg.borrow_mut();
                c.dns_split_lan_enabled = on;
                config::save(&c);
                c.clone()
            };
            if let Some(ui) = w.upgrade() {
                ui.set_dns_split_lan_enabled(on);
            }
            push_split_config_live(snapshot);
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_dns_split_netbird(move |on| {
            let snapshot = {
                let mut c = cfg.borrow_mut();
                c.dns_split_netbird_enabled = on;
                config::save(&c);
                c.clone()
            };
            if let Some(ui) = w.upgrade() {
                ui.set_dns_split_netbird_enabled(on);
            }
            push_split_config_live(snapshot);
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_dns_split_tailscale(move |on| {
            let snapshot = {
                let mut c = cfg.borrow_mut();
                c.dns_split_tailscale_enabled = on;
                config::save(&c);
                c.clone()
            };
            if let Some(ui) = w.upgrade() {
                ui.set_dns_split_tailscale_enabled(on);
            }
            push_split_config_live(snapshot);
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_save_dns_lan_custom(move |raw| {
            let Some(ui) = w.upgrade() else { return };
            let listeners = hange::stub_listeners();
            match split_dns::validate_custom_server_input(&raw, &listeners) {
                Err(err) => {
                    ui.set_dns_lan_custom_error(err.message().into());
                }
                Ok(None) => {
                    let snapshot = {
                        let mut c = cfg.borrow_mut();
                        c.dns_lan_custom_server = None;
                        config::save(&c);
                        c.clone()
                    };
                    ui.set_dns_lan_custom_server("".into());
                    ui.set_dns_lan_custom_error("".into());
                    push_split_config_live(snapshot);
                }
                Ok(Some(ip)) => {
                    ui.set_dns_lan_custom_error(tr("Đang kiểm tra máy chủ DNS…", "Probing DNS server...").into());
                    spawn(
                        w.clone(),
                        move || hange::detect::probe_dns(ip, 800),
                        move |ui, ok| {
                            if !ok {
                                ui.set_dns_lan_custom_error(
                                    split_dns::CustomServerError::ProbeFailed.message().into(),
                                );
                                return;
                            }
                            let s = ip.to_string();
                            let snapshot = UI_CFG.with(|cell| {
                                cell.borrow().as_ref().map(|cfg_rc| {
                                    let mut c = cfg_rc.borrow_mut();
                                    c.dns_lan_custom_server = Some(s.clone());
                                    config::save(&c);
                                    c.clone()
                                })
                            });
                            ui.set_dns_lan_custom_server(s.into());
                            ui.set_dns_lan_custom_error("".into());
                            if let Some(snapshot) = snapshot {
                                push_split_config_live(snapshot);
                            }
                        },
                    );
                }
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_dismiss_split_upgrade_prompt(move || {
            split_dns::dismiss_upgrade_prompt(&mut cfg.borrow_mut());
            config::save(&cfg.borrow());
            if let Some(ui) = w.upgrade() {
                ui.set_split_upgrade_prompt(false);
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_enable_split_from_prompt(move || {
            let snapshot = {
                let mut c = cfg.borrow_mut();
                split_dns::enable_from_upgrade_prompt(&mut c);
                config::save(&c);
                c.clone()
            };
            if let Some(ui) = w.upgrade() {
                ui.set_dns_split_enabled(true);
                ui.set_split_upgrade_prompt(false);
            }
            let snapshot_done = snapshot.clone();
            spawn(
                w.clone(),
                move || {
                    if hange::is_enabled() {
                        hange::set_split_config_from_common(&snapshot, hange::stub_listeners());
                        hange::start_split_tick();
                    }
                },
                move |ui, ()| {
                    refresh_split_dns_status(&ui, &snapshot_done);
                },
            );
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_dns_prefer_ipv4(move |on| {
            cfg.borrow_mut().dns_prefer_ipv4 = on;
            config::save(&cfg.borrow());
            if let Some(ui) = w.upgrade() {
                ui.set_dns_prefer_ipv4(on);
            }
            hange::set_options(dns_options(&cfg.borrow()));
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_test_dns(move || {
            let Some(ui) = w.upgrade() else { return };
            let provider = {
                let c = cfg.borrow();
                hange::system_provider_with_options(dns_choice(&c), dns_options(&c))
            };
            ui.set_log(tr("Đang kiểm tra DNS mã hóa…", "Checking encrypted DNS…").into());
            spawn(
                w.clone(),
                // Reaching the resolver from the app proves little on its own;
                // when DNS is on, also check that Windows itself goes through it.
                move || {
                    let (ip, transport) = hange::resolve(provider, "discord.com")?;
                    let ifaces = if hange::is_enabled() { hange::verify_system(provider)? } else { Vec::new() };
                    // Without the stub the test went straight out, but Windows
                    // resolves through its own DoH: report what Windows uses.
                    let transport = if hange::is_enabled() && !hange::stub_running() { None } else { transport };
                    Ok::<_, common::Error>((ip, transport, ifaces))
                },
                move |ui, res| match res {
                    Ok((ip, transport, ifaces)) => {
                        let via = transport.map_or("DoH Windows", hange::Transport::label);
                        let provider = hange::status().map_or(provider, |s| s.provider);
                        ui.set_dns_status(format!("OK · {} · {via} · discord.com → {ip}", provider.label()).into());
                        ui.set_log(if ifaces.is_empty() {
                            t!("Máy chủ {} phản hồi tốt qua {via}.", "{} answers fine over {via}.", provider.label())
                        } else {
                            t!(
                                "Windows đang dùng DNS mã hóa {} ({via}) trên {}.",
                                "Windows uses encrypted DNS {} ({via}) on {}.",
                                provider.label(),
                                ifaces.join(", ")
                            )
                        }.into());
                    }
                    Err(e) => {
                        ui.set_dns_status(tr("Thất bại", "Failed").into());
                        ui.set_log(t!("DoH lỗi: {e}", "DoH error: {e}").into());
                    }
                },
            );
        });
    }

    // --- Launch options ---
    {
        let cfg = cfg.clone();
        ui.on_set_connect_on_launch(move |on| {
            cfg.borrow_mut().connect_on_launch = on;
            config::save(&cfg.borrow());
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_launch_login(move |on| {
            cfg.borrow_mut().launch_at_login = on;
            config::save(&cfg.borrow());
            let exe = std::env::current_exe().unwrap_or_default();
            let Some(ui) = w.upgrade() else { return };
            match erwin::set_launch_at_login(on, &exe) {
                Ok(()) => ui.set_log(if on {
                    tr("Đã bật khởi động cùng Windows.", "Start with Windows is on.")
                } else {
                    tr("Đã tắt khởi động cùng Windows.", "Start with Windows is off.")
                }
                .into()),
                Err(e) => ui.set_log(format!("{e}").into()),
            }
        });
    }

    // --- Appearance ---
    // `bootstrap!` saves the choices; Rust follows them outside the window.
    {
        let w = ui.as_weak();
        ui.on_backdrop_changed(move || {
            #[cfg(windows)]
            if let Some(ui) = w.upgrade() {
                platform::apply_backdrop(&ui);
            }
            #[cfg(not(windows))]
            let _ = &w;
        });
    }
    {
        let w = ui.as_weak();
        ui.on_min_size_changed(move || {
            if let Some(ui) = w.upgrade() {
                ensure_valid_window_size(&ui);
            }
        });
    }
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_language_changed(move |english| {
            lang::set(if english { Language::En } else { Language::Vi });
            if let Some(ui) = w.upgrade() {
                refresh_texts(&ui, &cfg.borrow());
            }
        });
    }

    // --- ISP ---
    // Looked up once at start, then again only by Diagnose. The value from
    // before Yeager was turned on comes back when it is turned off, so
    // toggling never costs a request.
    {
        let w = ui.as_weak();
        let isp_before = isp_before.clone();
        slint::Timer::single_shot(Duration::from_secs(5), move || {
            // The network may still be coming up at sign-in, so try a few times.
            let lookup = || {
                let mut tries = 0;
                loop {
                    match erwin::probe::isp() {
                        Err(_) if tries < 2 => {
                            tries += 1;
                            std::thread::sleep(Duration::from_secs(20));
                        }
                        res => return res,
                    }
                }
            };
            spawn(w, lookup, move |ui, res| {
                match res {
                    Ok(found) => note_isp(&ui, &isp_before, &found),
                    Err(e) => ui.set_log(e.to_string().into()),
                }
            });
        });
    }
    {
        let w = ui.as_weak();
        let isp_before = isp_before.clone();
        ui.on_engine_switched(move |active| {
            let Some(ui) = w.upgrade() else { return };
            let before = isp_before.lock().unwrap().clone();
            if !active && !before.is_empty() {
                ui.set_isp(before.into());
            }
        });
    }

    // --- Updates ---
    // Set once a new exe is in place: Yeager quits, puts Windows back, then
    // starts it (with the engine back on if it was on).
    let restart: Arc<Mutex<Option<updater::Restart>>> = Arc::default();
    ui.set_update_status(t!("Phiên bản hiện tại {}", "Current version {}", updater::current()).into());
    {
        let w = ui.as_weak();
        ui.on_check_update(move || {
            if let Some(ui) = w.upgrade() {
                check_for_update(&ui, w.clone(), None);
            }
        });
    }
    {
        let w = ui.as_weak();
        let restart = restart.clone();
        ui.on_install_update(move || {
            let Some(ui) = w.upgrade() else { return };
            let version = ui.get_update_version().to_string();
            if version.is_empty() {
                return;
            }
            ui.set_update_progress(0.0);
            ui.set_update_size("".into());
            ui.set_update_dialog(2);
            ui.set_update_busy(true);
            ui.set_log(t!("Đang tải Yeager {version}…", "Downloading Yeager {version}…").into());
            let restart = restart.clone();
            let told = w.clone();
            let on = move |done: usize, all: usize| {
                let _ = told.upgrade_in_event_loop(move |ui| {
                    let mb = |bytes: usize| {
                        let text = format!("{:.1}", bytes as f64 / 1e6);
                        if ui.get_english() { text } else { text.replace('.', ",") }
                    };
                    ui.set_update_progress(done as f32 / all.max(1) as f32);
                    ui.set_update_size(format!("{} / {} MB", mb(done), mb(all)).into());
                });
            };
            let wanted = version.clone();
            spawn(w.clone(), move || updater::download_and_install(&wanted, &on), move |ui, res| {
                ui.set_update_busy(false);
                match res {
                    Ok(exe) => {
                        *restart.lock().unwrap() = Some(updater::Restart { exe, connect: ui.get_engine_active(), version });
                        ui.set_log(tr("Đã tải xong, đang khởi động lại…", "Downloaded, restarting…").into());
                        let _ = slint::quit_event_loop();
                    }
                    Err(failure) => {
                        ui.set_update_error(failure.message().into());
                        ui.set_update_dialog(3);
                        ui.set_log(tr("Chưa cập nhật được.", "The update did not finish.").into());
                    }
                }
            });
        });
    }
    backup_callbacks(&ui, &cfg, &restart);
    {
        let w = ui.as_weak();
        ui.on_open_release_notes(move || {
            if let Some(ui) = w.upgrade() {
                updater::open_url(&updater::notes_url(&ui.get_update_version()));
            }
        });
    }
    ui.on_open_download_page(|| updater::open_url(updater::releases_page()));
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_set_check_updates(move |on| {
            cfg.borrow_mut().check_updates = on;
            config::save(&cfg.borrow());
            if let Some(ui) = w.upgrade() {
                ui.set_check_updates(on);
            }
        });
    }
    // The update did not start and this exe is back: say so, and offer it again.
    if let Some((version, why)) = updater::brought_back(std::env::args()) {
        ui.set_update_version(version.into());
        ui.set_update_error(why.into());
        ui.set_update_dialog(3);
    }
    // Check quietly a little after start, once DNS has settled, then every
    // few hours. A new version only shows on Home, in the tray and in
    // Settings; nothing is installed without asking.
    let quiet_check = {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        move || {
            if let Some(ui) = w.upgrade()
                && cfg.borrow().check_updates {
                check_for_update(&ui, w.clone(), Some(0));
            }
        }
    };
    slint::Timer::single_shot(Duration::from_secs(10), quiet_check.clone());
    let update_timer = slint::Timer::default();
    update_timer.start(slint::TimerMode::Repeated, UPDATE_CHECK_INTERVAL, quiet_check);

    // Auto-connect on launch (which brings DoH up first), or DoH alone if
    // that is all the user keeps on. Otherwise undo DNS settings a crashed
    // run may have left pointing at a stub that is no longer there.
    let (connect, doh) = (cfg.borrow().connect_on_launch, cfg.borrow().doh_enabled);
    if connect || resume {
        ui.invoke_toggle_engine(true);
    } else if doh {
        let c = cfg.borrow();
        enable_doh(&ui, ui.as_weak(), dns_choice(&c), c.doh_http3, dns_options(&c));
    } else {
        std::thread::spawn(hange::clean_up_leftovers);
    }
    // The addresses of the user's own DNS server may have changed since.
    refresh_custom_dns(&ui, &cfg.borrow());
    // TCP tuning stands on its own: it follows its own switch, not the engine.
    if cfg.borrow().tcp_enabled {
        apply_congestion(&ui, ui.as_weak(), cfg.borrow().congestion);
    }
    // Low-latency settings outlive the app; only put them back if the switch
    // is off but some are still in place (e.g. a config reset).
    if !cfg.borrow().low_latency && erwin::latency::is_active() {
        std::thread::spawn(erwin::latency::restore);
    }

    // At sign-in Yeager stays in the tray until it is asked for.
    if !(to_tray && has_tray) {
        ui.show()?;
        ensure_valid_window_size(&ui);
    }
    // The logon task of a version before this one opens the window.
    #[cfg(windows)]
    if updated && cfg.borrow().launch_at_login {
        std::thread::spawn(|| erwin::set_launch_at_login(true, &std::env::current_exe().unwrap_or_default()));
    }
    #[cfg(windows)]
    let frame_binding = platform::bind_frame(&ui);
    #[cfg(windows)]
    platform::chrome_error_probe();

    // `ui.run()` would end as soon as the window hides to the tray, taking the
    // tray with it. Run until the tray's Thoát (or close without a tray) quits.
    // An error ends the program too, but not before Windows has its settings back.
    let ran = slint::run_event_loop_until_quit();
    note_stats();
    STATS.with_borrow_mut(|s| {
        if let Some(s) = s {
            s.save();
        }
    });
    // A domain edit still waiting for its debounced save.
    if domain_save.running() {
        domain_save.stop();
        config::save(&cfg.borrow());
    }
    remember_window_size(&ui, &mut cfg.borrow_mut());
    drop(kit);
    let _ = ui.hide();
    #[cfg(windows)]
    drop(frame_binding);
    #[cfg(windows)]
    drop(tray);

    engine::stop();
    // Do not wait for a running TCP diagnosis to finish before exiting.
    erwin::cancel_diagnose();
    let _ = erwin::restore();
    hange::disable();
    drop(update_timer);
    let restart = restart.lock().unwrap().take();
    if let Some(next) = restart {
        updater::restart(&next);
        return Ok(());
    }
    ran
}

/// Finds the public IPv4 address whose /24 goes out as EDNS Client Subnet: only
/// while that option is on and Google may answer, once per network.
#[derive(Default)]
struct SubnetLookup {
    /// When to look next, `None` once it is known for this network.
    at: Arc<Mutex<Option<Instant>>>,
    started: bool,
}

impl SubnetLookup {
    fn network_changed(&mut self) {
        if self.started {
            *self.at.lock().unwrap() = Some(Instant::now() + NETWORK_SETTLE);
        }
    }

    fn due(&mut self, cfg: &Config) -> bool {
        let used = cfg.doh_enabled && cfg.dns_ecs_enabled && (cfg.doh_auto || cfg.doh_provider == DohProvider::Google);
        if !used {
            // Switched on again later, it looks again.
            self.started = false;
            return false;
        }
        if !self.started {
            self.started = true;
            *self.at.lock().unwrap() = Some(Instant::now());
        }
        self.at.lock().unwrap().is_some_and(|at| Instant::now() >= at)
    }

    fn look(&mut self, ui: &MainWindow) {
        let again = Instant::now() + SUBNET_RETRY;
        *self.at.lock().unwrap() = Some(again);
        let at = self.at.clone();
        spawn(
            ui.as_weak(),
            || erwin::probe::public_ip(false).ok(),
            move |_, found| {
                if let Some(std::net::IpAddr::V4(ip)) = found {
                    hange::set_ecs_ip(Some(ip));
                    // A network joined meanwhile has set its own time.
                    let mut at = at.lock().unwrap();
                    if *at == Some(again) {
                        *at = None;
                    }
                }
            },
        );
    }
}

/// Looks up the local and public addresses for the network card off the UI
/// thread.
fn refresh_network(ui: &MainWindow) {
    if ui.get_net_busy() {
        return;
    }
    ui.set_net_busy(true);
    let lookup = || {
        // Without a local route over a family there is nothing to ask
        // Cloudflare, and on IPv4-only networks the attempt could stall.
        let lookup = |ipv6: bool| {
            let local = erwin::probe::local_ip(ipv6);
            (local, local.and_then(|_| erwin::probe::public_ip(ipv6).ok()))
        };
        let v6 = std::thread::spawn(move || lookup(true));
        let v4 = lookup(false);
        (v4, v6.join().unwrap_or_default())
    };
    spawn(ui.as_weak(), lookup, |ui, ((local4, public4), (local6, public6))| {
        let show = |ip: Option<std::net::IpAddr>, none: &str| ip.map_or_else(|| none.to_string(), |ip| ip.to_string());
        let none = tr("Không có", "None");
        if let Some(std::net::IpAddr::V4(v4)) = public4 {
            hange::set_ecs_ip(Some(v4));
        }
        ui.set_net_local4(show(local4, none).into());
        ui.set_net_public4(show(public4, if local4.is_some() { tr("Không lấy được", "Unavailable") } else { none }).into());
        ui.set_net_local6(show(local6, tr("Không có (chỉ IPv4)", "None (IPv4 only)")).into());
        ui.set_net_public6(show(public6, if local6.is_some() { tr("Không lấy được", "Unavailable") } else { tr("Mạng chỉ có IPv4", "IPv4-only network") }).into());
        ui.set_net_busy(false);
    });
}

/// Ensures the native window enforces the minimum logical size and recovers
/// from collapsed/minimized-restore dimensions (e.g. 276x45 on frameless Win32).
pub(crate) fn ensure_valid_window_size(ui: &MainWindow) {
    use slint::winit_030::{winit::dpi::LogicalSize as WinitLogicalSize, WinitWindowAccessor};
    let (min_w, min_h) = (ui.get_min_width_px(), ui.get_min_height_px());
    let _ = ui.window().with_winit_window(|win| {
        win.set_min_inner_size(Some(WinitLogicalSize::new(min_w as f64, min_h as f64)));
    });
    if !ui.window().is_minimized() {
        let size = ui.window().size().to_logical(ui.window().scale_factor());
        if size.width < min_w || size.height < min_h {
            ui.window().set_size(slint::LogicalSize::new(920.0_f32.max(min_w), 640.0_f32.max(min_h)));
        }
    }
}

/// Saves the window size, so the next start opens at the size the user left.
fn remember_window_size(ui: &MainWindow, cfg: &mut Config) {
    if !ui.window().is_visible() || ui.window().is_minimized() {
        return;
    }
    let size = ui.window().size().to_logical(ui.window().scale_factor());
    if size.width < ui.get_min_width_px() || size.height < ui.get_min_height_px() {
        return;
    }
    let size = Some([size.width.round() as u32, size.height.round() as u32]);
    if cfg.window_size != size {
        cfg.window_size = size;
        config::save(cfg);
    }
}

/// Shows the ISP a lookup found, and keeps it as the value to return to when
/// Yeager is turned off if it was found while Yeager was off.
fn note_isp(ui: &MainWindow, before: &Mutex<String>, found: &erwin::probe::Isp) {
    let name = found.name();
    if !ui.get_engine_active() {
        *before.lock().unwrap() = name.clone();
    }
    if ui.get_isp() != name.as_str() {
        ui.set_isp(name.as_str().into());
        ui.set_log(t!("Nhà mạng: {name} (AS{}).", "ISP: {name} (AS{}).", found.asn).into());
    }
}

/// Looks for a newer release off the UI thread. A quiet check only notes what
/// it finds; otherwise the result shows under "Check for updates" and a newer
/// version is offered at once. `quiet` counts the quiet checks in a row that
/// reached neither site; the next one comes sooner than usual.
fn check_for_update(ui: &MainWindow, w: Weak<MainWindow>, quiet: Option<usize>) {
    let (tries, quiet) = (quiet.unwrap_or_default(), quiet.is_some());
    if ui.get_update_busy() {
        return;
    }
    if !quiet {
        ui.set_update_busy(true);
        ui.set_update_status(tr("Đang kiểm tra bản mới…", "Checking for updates…").into());
    }
    spawn(w.clone(), updater::latest, move |ui, res| {
        if !quiet {
            ui.set_update_busy(false);
        }
        match res {
            Ok(latest) if updater::is_newer(&latest) => {
                if ui.get_update_version() != latest.as_str() {
                    ui.set_log(t!("Đã có Yeager {latest}.", "Yeager {latest} is available.").into());
                }
                ui.set_update_version(latest.as_str().into());
                ui.set_update_status(t!("Phiên bản hiện tại {}", "Current version {}", updater::current()).into());
                if !quiet {
                    ui.set_update_dialog(1);
                }
            }
            Ok(_) if !quiet => {
                ui.set_update_status(t!("Yeager đã là bản mới nhất ({})", "Yeager is up to date ({})", updater::current()).into());
            }
            Err(_) if !quiet => {
                ui.set_update_status(
                    tr(
                        "Chưa kiểm tra được bản mới. Kiểm tra kết nối mạng rồi thử lại",
                        "Could not check for updates. Check the network connection and try again",
                    )
                    .into(),
                );
            }
            Err(_) => {
                if let Some(wait) = updater::RETRY_CHECK.get(tries) {
                    slint::Timer::single_shot(*wait, move || {
                        let mut wanted = false;
                        with_config(|cfg| wanted = cfg.check_updates);
                        if let Some(ui) = w.upgrade().filter(|_| wanted) {
                            check_for_update(&ui, w.clone(), Some(tries + 1));
                        }
                    });
                }
            }
            Ok(_) => {}
        }
    });
}

fn enable_doh(ui: &MainWindow, w: Weak<MainWindow>, choice: hange::Choice, http3: bool, opts: hange::Options) {
    enable_doh_then(ui, w, choice, http3, opts, |_, _, _| {});
}

/// Applies DoH off the UI thread, then calls `then` on the UI thread with
/// whether it worked.
fn enable_doh_then(
    ui: &MainWindow,
    w: Weak<MainWindow>,
    choice: hange::Choice,
    http3: bool,
    opts: hange::Options,
    then: impl FnOnce(&MainWindow, Weak<MainWindow>, bool) + Send + 'static,
) {
    ui.set_log(tr("Đang bật DNS mã hóa…", "Turning encrypted DNS on…").into());
    let weak = w.clone();
    spawn_dns(w, move || hange::enable_with_options(choice, http3, opts), move |ui, res| {
        let ok = res.is_ok();
        show_doh_result(&ui, choice, http3, res);
        then(&ui, weak, ok);
    });
}

fn show_doh_result(ui: &MainWindow, choice: hange::Choice, http3: bool, res: common::Result<hange::Applied>) {
    match res {
        Ok(applied) => {
            ui.set_dns_local(applied.stub);
            let mode = if applied.stub { tr("DNS cục bộ", "local DNS") } else { "DoH Windows" };
            ui.set_dns_status(format!("{} ({mode})", choice_label(choice)).into());
            if applied.interfaces.is_empty() {
                ui.set_log(tr("Chưa có mạng. DNS mã hóa sẽ tự chạy khi máy vào mạng.", "No network yet. Encrypted DNS starts by itself once there is one.").into());
                return;
            }
            ui.set_log(
                t!(
                    "Đã bật DNS mã hóa {} ({mode}) trên {}.{}",
                    "Encrypted DNS {} ({mode}) is on for {}.{}",
                    choice_label(choice),
                    applied.interfaces.join(", "),
                    if applied.stub || !http3 {
                        ""
                    } else {
                        tr(" Cổng 53 đang bận nên dùng DoH của Windows.", " Port 53 is busy, so Windows' own DoH is used.")
                    }
                )
                .into(),
            );
        }
        Err(e) => {
            ui.set_dns_status(tr("Lỗi", "Error").into());
            ui.set_log(t!("DNS lỗi: {e}", "DNS error: {e}").into());
        }
    }
}

/// Starts the engine once DoH is in place. TCP tuning is separate (erwin).
fn start_engine(ui: &MainWindow, cfg: &Config) {
    ui.set_log(tr("Đang bật engine…", "Starting the engine…").into());
    match engine::start(cfg) {
        Ok(()) => {
            ui.set_engine_active(true);
            ui.set_engine_status(tr("Đang bật", "On").into());
            ui.set_log(tr("Yeager đang chạy (DoH + engine).", "Yeager is running (DoH + engine).").into());
        }
        Err(e) => {
            ui.set_engine_active(false);
            ui.set_engine_status(tr("Lỗi", "Error").into());
            ui.set_log(t!("Không bật được engine: {e}", "Could not start the engine: {e}").into());
        }
    }
}

fn restore_doh(ui: &MainWindow, w: Weak<MainWindow>, done_log: &'static str) {
    ui.set_log(tr("Đang khôi phục DNS…", "Restoring DNS…").into());
    spawn_dns(w, hange::disable, move |ui, ()| {
        ui.set_dns_local(false);
        ui.set_dns_status(tr("Đã tắt", "Off").into());
        ui.set_log(done_log.into());
    });
}

fn tone_index(tone: split_dns::BadgeTone) -> i32 {
    match tone {
        split_dns::BadgeTone::Neutral => 0,
        split_dns::BadgeTone::Ok => 1,
        split_dns::BadgeTone::Warn => 2,
    }
}

fn refresh_split_dns_status(ui: &MainWindow, cfg: &Config) {
    let status = hange::split_status();
    let derived = split_dns::derive_split_ui_state(status.as_ref(), cfg.dns_split_enabled);
    ui.set_split_lan_badge(derived.lan.text.into());
    ui.set_split_lan_tone(tone_index(derived.lan.tone));
    ui.set_split_netbird_badge(derived.netbird.text.into());
    ui.set_split_netbird_tone(tone_index(derived.netbird.tone));
    ui.set_split_tailscale_badge(derived.tailscale.text.into());
    ui.set_split_tailscale_tone(tone_index(derived.tailscale.tone));
    ui.set_split_deferral_banner(derived.deferral_banner);
    ui.set_split_stub_less(derived.stub_less);
    ui.set_dns_lan_custom_placeholder(derived.lan_placeholder.into());
}

fn push_split_config_live(cfg: Config) {
    if cfg.dns_split_enabled && hange::is_enabled() {
        hange::set_split_config_from_common(&cfg, hange::stub_listeners());
    }
}

fn apply_congestion(ui: &MainWindow, w: Weak<MainWindow>, choice: Congestion) {
    ui.set_log(t!("Đang áp dụng {}…", "Applying {}…", choice.label()).into());
    spawn(
        w,
        move || erwin::apply_congestion(choice),
        |ui, res| match res {
            // A newer switch or choice came in meanwhile; it reports itself.
            Ok(applied) if applied.superseded => {}
            Ok(applied) => {
                let p = applied.provider.to_uppercase();
                ui.set_log(if applied.bbr2_unsupported {
                    t!(
                        "Windows này chưa có BBRv2 (cần Windows 11 22H2 trở lên), đang dùng {p}.",
                        "This Windows has no BBRv2 (needs Windows 11 22H2 or later), using {p}."
                    )
                    .into()
                } else if let Some(reason) = applied.auto_reason {
                    t!("Tự động chọn {p}: {reason}.", "Automatically picked {p}: {reason}.").into()
                } else {
                    t!("Đã áp dụng: {p}", "Applied: {p}").into()
                });
                ui.set_congestion(applied.provider.into());
            }
            Err(e) => ui.set_log(t!("Lỗi: {e}", "Error: {e}").into()),
        },
    );
}

/// Lets TCP "Auto" measure the network the PC has just moved to. Says
/// something only if that changed the algorithm.
fn recheck_congestion(ui: &MainWindow) {
    spawn(ui.as_weak(), erwin::recheck_auto, |ui, res| {
        let Ok(Some(applied)) = res else { return };
        if ui.get_congestion() == applied.provider.as_str() {
            return;
        }
        let p = applied.provider.to_uppercase();
        ui.set_log(match applied.auto_reason.filter(|_| !applied.bbr2_unsupported) {
            Some(reason) => t!("Mạng đã đổi, tự động chọn {p}: {reason}.", "The network changed, automatically picked {p}: {reason}.").into(),
            None => t!("Mạng đã đổi, đang dùng {p}.", "The network changed, using {p}.").into(),
        });
        ui.set_congestion(applied.provider.into());
    });
}

/// The TCP health panel: check, set to Windows' defaults, and undo that.
/// Each runs `netsh` off the UI thread.
fn tcp_health_callbacks(ui: &MainWindow) {
    ui.set_tcp_health_undo(erwin::health::has_backup());
    let run = |ui: &MainWindow, work: fn() -> common::Result<Vec<erwin::health::Item>>, done: &'static str, done_en: &'static str| {
        ui.set_tcp_health_busy(true);
        spawn(ui.as_weak(), work, move |ui, res| {
            ui.set_tcp_health_busy(false);
            ui.set_tcp_health_undo(erwin::health::has_backup());
            match res {
                Ok(items) => show_tcp_health(&ui, &items, tr(done, done_en)),
                Err(e) => ui.set_tcp_health_status(t!("Lỗi: {e}", "Error: {e}").into()),
            }
        });
    };
    let w = ui.as_weak();
    ui.on_check_tcp_health(move || {
        let Some(ui) = w.upgrade() else { return };
        run(&ui, erwin::health::check, "", "");
    });
    let w = ui.as_weak();
    ui.on_fix_tcp_health(move || {
        let Some(ui) = w.upgrade() else { return };
        run(&ui, erwin::health::fix, "Đã đặt về mặc định của Windows. ", "Set to the Windows defaults. ");
    });
    let w = ui.as_weak();
    ui.on_undo_tcp_health(move || {
        let Some(ui) = w.upgrade() else { return };
        run(
            &ui,
            || erwin::health::restore().and_then(|_| erwin::health::check()),
            "Đã trả lại thiết lập trước khi sửa. ",
            "Put back the settings from before the fix. ",
        );
    });
}

fn show_tcp_health(ui: &MainWindow, items: &[erwin::health::Item], lead: &str) {
    let problems = items.iter().filter(|i| !i.ok()).count();
    let verdict = match problems {
        0 => tr("Không có thiết lập nào làm chậm mạng", "Nothing here slows the connection down").to_string(),
        1 => tr("1 thiết lập làm chậm mạng, có thể sửa về mặc định", "1 setting slows the connection down and can be set to default").to_string(),
        n => t!("{n} thiết lập làm chậm mạng, có thể sửa về mặc định", "{n} settings slow the connection down and can be set to default"),
    };
    ui.set_tcp_health_status(format!("{lead}{verdict}").into());
    ui.set_tcp_health_fixable(problems > 0);
    let rows: Vec<TcpHealthItem> = items
        .iter()
        .map(|i| TcpHealthItem {
            name: i.name.clone().into(),
            value: i.value.clone().into(),
            problem: i.problem.clone().unwrap_or_default().into(),
        })
        .collect();
    ui.set_tcp_health(ModelRc::new(VecModel::from(rows)));
}

/// The ad blocking page's index in `page`.
const BLOCKLIST_PAGE: i32 = 7;

/// List names in the app's language.
fn set_blocklist_options(ui: &MainWindow) {
    let names: Vec<SharedString> = blocklist::options().into_iter().map(Into::into).collect();
    ui.set_blocklist_options(ModelRc::new(VecModel::from(names)));
}

/// Status line, busy flag and blocked count from the engine.
fn refresh_blocklist(ui: &MainWindow) {
    let s = hange::blocklist::status();
    ui.set_blocklist_busy(s.busy);
    let status = blocklist::status_text(&s, blocklist::age(&s)) + &blocklist::bypass_text(&s, hange::rule::bypass());
    ui.set_blocklist_status(status.into());
    ui.set_blocklist_blocked(blocklist::blocked_text(&s, STATS.with_borrow(|s| s.as_ref().map_or(0, |s| s.week(this_day())[6].1.ads))).into());
    // Set only when it changed, so a button under the pointer is not rebuilt
    // every two seconds.
    thread_local!(static SHOWN: RefCell<Vec<(String, String, String)>> = const { RefCell::new(Vec::new()) });
    let rows = blocklist::recent_rows();
    if SHOWN.with(|shown| *shown.borrow() != rows) {
        let items: Vec<BlockedItem> =
            rows.iter().map(|(name, short, note)| BlockedItem { name: name.into(), short: short.into(), note: note.into() }).collect();
        ui.set_blocked_recent(ModelRc::new(VecModel::from(items)));
        SHOWN.with(|shown| *shown.borrow_mut() = rows);
    }
}

/// Re-renders the status texts Rust set, after a language switch. The labels
/// in the .slint files follow `Lang` on their own.
fn refresh_texts(ui: &MainWindow, cfg: &Config) {
    set_blocklist_options(ui);
    refresh_blocklist(ui);
    ui.set_engine_status(if ui.get_engine_active() { tr("Đang bật", "On") } else { tr("Đang tắt", "Off") }.into());
    if !cfg.doh_enabled {
        ui.set_dns_status(tr("Đã tắt", "Off").into());
    } else if hange::is_enabled() {
        let mode = if hange::stub_running() { tr("DNS cục bộ", "local DNS") } else { "DoH Windows" };
        ui.set_dns_status(format!("{} ({mode})", choice_label(dns_choice(cfg))).into());
    }
    if !ui.get_diag_running() && ui.get_diag_pick() < 0 {
        ui.set_diag_status(diagnosis_intro().into());
    }
    if !ui.get_update_busy() {
        ui.set_update_status(t!("Phiên bản hiện tại {}", "Current version {}", updater::current()).into());
    }
    ui.set_log(tr("Đã chuyển sang tiếng Việt.", "Switched to English.").into());
}

const REPO_URL: &str = "https://github.com/iamcino/Yeager";
const GITLAB_URL: &str = "https://gitlab.com/cino-group/yeager";

/// Latency of each DNS provider, for the home and DNS pages.
///
/// The provider the local DNS is using is never probed: its route and
/// latency come from the queries it already answers. The others are measured
/// with one small query per address and transport, only when the DNS page is
/// open (at most every two minutes), or every five minutes for the home page when
/// the local DNS is off.
#[derive(Default)]
struct DnsStats {
    /// Per [`DNS_ROWS`]: not measured, no answer, or the quickest route.
    measured: [Option<Option<hange::Stat>>; DNS_ROWS.len()],
    measured_at: Option<std::time::Instant>,
    measuring: bool,
    /// Whether the backup was answering at the last refresh.
    on_backup: bool,
}

const DNS_PAGE: i32 = 4;

fn refresh_dns_stats(ui: &MainWindow, cfg: &Config, stats: &Arc<Mutex<DnsStats>>) {
    let live = hange::status();
    let mut st = stats.lock().unwrap();

    let on_dns_page = ui.get_page() == DNS_PAGE;
    let every = Duration::from_secs(if on_dns_page { 120 } else { 300 });
    let due = st.measured_at.is_none_or(|at| at.elapsed() >= every);
    let wanted: Vec<DohProvider> = if on_dns_page {
        let set = cfg.doh_custom.is_some();
        DNS_ROWS.into_iter().filter(|&p| set || p != DohProvider::Custom).filter(|&p| live.is_none_or(|s| s.provider != p || s.stat.is_none())).collect()
    } else if live.is_none() {
        vec![hange::system_provider_with_options(dns_choice(cfg), dns_options(cfg))]
    } else {
        Vec::new()
    };
    if due && !st.measuring && !wanted.is_empty() {
        st.measuring = true;
        // Windows' own DoH (local DNS off) speaks HTTP/2 only.
        let http3 = cfg.doh_http3;
        let stats = stats.clone();
        spawn(
            ui.as_weak(),
            move || wanted.into_iter().map(|p| (p, hange::measure(p, http3))).collect::<Vec<_>>(),
            move |ui, results| {
                {
                    let mut st = stats.lock().unwrap();
                    for (p, stat) in results {
                        if let Some(i) = DNS_ROWS.iter().position(|&q| q == p) {
                            st.measured[i] = Some(stat);
                        }
                    }
                    st.measured_at = Some(std::time::Instant::now());
                    st.measuring = false;
                }
                show_dns_stats(&ui, hange::status(), &stats.lock().unwrap(), None);
            },
        );
    }
    show_dns_stats(ui, live, &st, Some(cfg));
    st.on_backup = live.is_some_and(|s| s.on_backup);
}

/// Puts `stats` on screen. With `cfg`, also says when the backup provider
/// takes over or gives way.
fn show_dns_stats(ui: &MainWindow, live: Option<hange::PoolStatus>, stats: &DnsStats, cfg: Option<&Config>) {
    let route = |stat: hange::Stat| format!("{} · {} ms", stat.transport.label(), stat.rtt.as_millis());
    let rows: Vec<SharedString> = DNS_ROWS
        .iter()
        .zip(&stats.measured)
        .map(|(&p, measured)| {
            let stat = live.filter(|s| s.provider == p).and_then(|s| s.stat).or(measured.flatten());
            match (stat, measured) {
                (Some(stat), _) => route(stat),
                (None, Some(None)) => tr("không phản hồi", "no answer").to_string(),
                _ => "—".to_string(),
            }
            .into()
        })
        .collect();
    ui.set_dns_stats(ModelRc::new(VecModel::from(rows)));

    let times: Vec<i32> = DNS_ROWS
        .iter()
        .zip(&stats.measured)
        .map(|(&p, measured)| match (live.filter(|s| s.provider == p).and_then(|s| s.stat).or(measured.flatten()), measured) {
            (Some(stat), _) => stat.rtt.as_millis().min(9999) as i32,
            (None, Some(None)) => -2,
            _ => -1,
        })
        .collect();
    ui.set_dns_ms(ModelRc::new(VecModel::from(times)));

    let in_use = live.and_then(|s| Some((s.provider, s.stat?)));
    ui.set_dns_auto_detail(match in_use.filter(|_| ui.get_doh_provider() < 0) {
        Some((p, stat)) => t!("Đang dùng {} · {}", "Using {} · {}", p.label(), route(stat)),
        None => tr("Cloudflare hoặc Google, bên nào nhanh hơn", "Cloudflare or Google, whichever is faster").to_string(),
    }
    .into());

    let home = in_use.or_else(|| {
        let provider = hange::system_provider_with_options(dns_choice(cfg?), dns_options(cfg?));
        let i = DNS_ROWS.iter().position(|&p| p == provider)?;
        Some((DNS_ROWS[i], stats.measured[i].flatten()?))
    });
    if let Some((p, stat)) = home {
        // Home names the chosen provider, or the one that answers when it
        // differs: Auto, or the backup in use.
        let chosen = usize::try_from(ui.get_doh_provider()).ok().and_then(|i| DNS_ROWS.get(i).copied());
        ui.set_dns_answers(DNS_ROWS.iter().position(|&q| q == p).map_or(-1, |i| i as i32));
        ui.set_dns_via(if chosen == Some(p) { "" } else { p.label() }.into());
        ui.set_dns_ping(format!("{} ms", stat.rtt.as_millis()).into());
    }

    if let (Some(cfg), Some(live)) = (cfg, live) {
        if live.on_backup && !stats.on_backup {
            let chosen = cfg.doh_provider;
            let mut text = t!("{} không phản hồi, tạm dùng {}", "{} is not answering, using {} for now", chosen.label(), live.provider.label());
            if let Some((vi, en)) = chosen.filters() {
                text += &t!(" (không chặn {})", " ({} not blocked)", tr(vi, en));
            }
            ui.set_dns_status(text.clone().into());
            ui.set_log(text.into());
        } else if !live.on_backup && stats.on_backup {
            ui.set_dns_status(format!("{} ({})", choice_label(dns_choice(cfg)), tr("DNS cục bộ", "local DNS")).into());
            ui.set_log(t!("{} đã phản hồi trở lại.", "{} is answering again.", cfg.doh_provider.label()).into());
        }
    }
}

/// Puts back the TCP settings Yeager changed.
fn restore_tcp(w: Weak<MainWindow>, done_log: &'static str) {
    spawn(
        w,
        || erwin::restore().map(|_| provider_label(erwin::current_provider())),
        move |ui, res| match res {
            Ok(p) => {
                ui.set_congestion(p.into());
                ui.set_log(done_log.into());
            }
            Err(e) => ui.set_log(t!("Không khôi phục được TCP: {e}", "Could not restore TCP: {e}").into()),
        },
    );
}

fn set_tcp_enabled(ui: &MainWindow, cfg: &RefCell<Config>, on: bool) {
    cfg.borrow_mut().tcp_enabled = on;
    config::save(&cfg.borrow());
    ui.set_tcp_enabled(on);
}


/// Takes the last diagnosis off the TCP page: another one starts, or it was
/// measured on a network the PC has left.
fn forget_diagnosis(ui: &MainWindow) {
    ui.set_diag_pick(-1);
    ui.set_diag_grade("".into());
    ui.set_diag_results(ModelRc::default());
}

fn diagnosis_intro() -> &'static str {
    tr(
        "So sánh CUBIC, CTCP và BBRv2 bằng tải lên thử (khoảng 40 giây, tối đa ~90 MB)",
        "Compares CUBIC, CTCP and BBRv2 with test uploads (about 40 seconds, up to ~90 MB)",
    )
}

/// What each lane of the TCP page reached in a diagnosis, in the order of
/// [`congestion_index`]. Auto is not measured and keeps its own note.
fn lane_results(trials: &[erwin::Trial]) -> Vec<LaneResult> {
    [Congestion::Auto, Congestion::Bbr2, Congestion::Cubic, Congestion::Ctcp]
        .map(|lane| match trials.iter().find(|t| t.choice == lane) {
            Some(t) => LaneResult {
                kind: 1,
                mbps: t.upload.mbps() as f32,
                lag: t.loaded.median_ms().map_or(-1, |ms| ms as i32),
            },
            None => LaneResult { kind: if lane == Congestion::Auto { 0 } else { 2 }, mbps: 0.0, lag: -1 },
        })
        .to_vec()
}

/// The diagnosis reason without the bufferbloat sentence erwin appends to it
/// (`"{reason}. {grade}."`); unchanged if it does not end that way.
fn without_grade<'a>(reason: &'a str, grade_text: &str) -> &'a str {
    reason.strip_suffix(&format!(". {grade_text}.")).unwrap_or(reason)
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

/// The provider name for the UI, or "?" when `netsh` could not be read.
fn provider_label(provider: Option<String>) -> String {
    provider.unwrap_or_else(|| "?".into())
}

fn set_hosts(ui: &MainWindow, cfg: &Config) {
    let hosts: Vec<SharedString> = cfg.selected_hosts.iter().map(SharedString::from).collect();
    ui.set_hosts(ModelRc::new(VecModel::from(hosts)));
}

fn set_excluded_domains(ui: &MainWindow, cfg: &Config) {
    let domains: Vec<SharedString> = cfg.custom_excluded_domains.iter().map(SharedString::from).collect();
    ui.set_excluded_domains(ModelRc::new(VecModel::from(domains)));
}

fn set_domain_lists(ui: &MainWindow, cfg: &Config) {
    set_hosts(ui, cfg);
    set_excluded_domains(ui, cfg);
}

/// Stops blocking `name`, from "Recently blocked" or the site check.
fn unblock(ui: &MainWindow, cfg: &Config, name: &str) -> bool {
    let res = if blocklist::allowed().iter().any(|d| d == name) { Ok(()) } else { blocklist::allow(name) };
    let ok = res.is_ok();
    ui.set_log(match &res {
        Ok(()) => t!("Đã bỏ chặn {name}. Tải lại trang sau ít giây.", "{name} is unblocked. Reload the page in a few seconds.").into(),
        Err(e) => t!("Không lưu được danh sách: {e}", "Could not save the list: {e}").into(),
    });
    set_allowed_domains(ui);
    blocklist::apply(cfg);
    ok
}

/// Turns Yeager off for `minutes`: the engine and ad blocking. Encrypted DNS
/// and TCP tuning stay, they do not break sites.
#[cfg_attr(not(windows), allow(dead_code))]
fn start_pause(ui: &MainWindow, minutes: u64) {
    let engine_was_on = ui.get_engine_active();
    if engine_was_on {
        ui.invoke_toggle_engine(false);
    }
    pause::start(Duration::from_secs(minutes * 60), engine_was_on);
    UI_CFG.with(|c| {
        if let Some(cfg) = c.borrow().as_ref() {
            show_pause(ui, &cfg.borrow());
        }
    });
    ui.set_log(t!("Tạm dừng {minutes} phút, sau đó tự bật lại.", "Paused for {minutes} minutes, then back on by itself.").into());
}

/// Brings the window and ad blocking in line with [`pause`].
fn show_pause(ui: &MainWindow, cfg: &Config) {
    let left = pause::left();
    ui.set_paused_left(left.map(pause::text).unwrap_or_default().into());
    blocklist::set_paused(left.is_some());
    blocklist::apply(cfg);
    refresh_blocklist(ui);
}

/// Counts a pause down and switches back on when it is over.
fn tick_pause(ui: &MainWindow, cfg: &Config) {
    if let Some(left) = pause::left() {
        ui.set_paused_left(pause::text(left).into());
    } else if let Some(engine_was_on) = pause::finished() {
        show_pause(ui, cfg);
        ui.set_log(tr("Hết giờ tạm dừng, Yeager đã bật lại.", "The pause is over, Yeager is back on.").into());
        if engine_was_on {
            // After this borrow of the config ends: the callback writes it.
            let w = ui.as_weak();
            slint::Timer::single_shot(Duration::ZERO, move || {
                if let Some(ui) = w.upgrade() {
                    ui.invoke_toggle_engine(true);
                }
            });
        }
    }
}

fn show_custom_dns(ui: &MainWindow, cfg: &Config) {
    ui.set_custom_dns_url(cfg.doh_custom.as_ref().map(|c| c.url.as_str()).unwrap_or_default().into());
    ui.set_custom_dns_name(cfg.doh_custom.as_ref().map(|c| c.host()).unwrap_or_default().into());
}

/// Saves `custom` as the user's own server and, if it is the one in use,
/// points Windows at it.
fn save_custom_dns(ui: &MainWindow, cfg: &mut Config, custom: common::doh::CustomDoh) {
    common::doh::set_custom(&custom);
    cfg.doh_custom = Some(custom);
    config::save(cfg);
    show_custom_dns(ui, cfg);
    if cfg.doh_enabled && !cfg.doh_auto && cfg.doh_provider == DohProvider::Custom {
        enable_doh(ui, ui.as_weak(), dns_choice(cfg), cfg.doh_http3, dns_options(cfg));
    }
}

/// "Your own server" on the DNS page: test the address, then use it.
fn custom_dns_callback(ui: &MainWindow) {
    let w = ui.as_weak();
    ui.on_set_custom_dns(move |url| {
        let Some(ui) = w.upgrade() else { return };
        if ui.get_custom_dns_busy() {
            return;
        }
        ui.set_custom_dns_busy(true);
        ui.set_custom_dns_error("".into());
        spawn(w.clone(), move || hange::find_custom(&url), |ui, res| {
            ui.set_custom_dns_busy(false);
            match res {
                Ok(custom) => {
                    ui.set_custom_dns_editing(false);
                    with_config(|cfg| {
                        cfg.doh_auto = false;
                        cfg.doh_provider = DohProvider::Custom;
                        save_custom_dns(&ui, cfg, custom);
                        ui.set_doh_provider(provider_index(cfg));
                    });
                }
                Err(e) => ui.set_custom_dns_error(e.to_string().into()),
            }
        });
    });
}

/// Runs `f` on the settings, from a callback that cannot hold them.
fn with_config(f: impl FnOnce(&mut Config)) {
    let cfg = UI_CFG.with(|c| c.borrow().clone());
    if let Some(cfg) = cfg {
        f(&mut cfg.borrow_mut());
    }
}

/// Looks up the addresses of the user's own server again and moves to them
/// if they changed. Does nothing while another provider is in use.
fn refresh_custom_dns(ui: &MainWindow, cfg: &Config) {
    if cfg.doh_auto || cfg.doh_provider != DohProvider::Custom {
        return;
    }
    let Some(saved) = cfg.doh_custom.clone() else { return };
    let url = saved.url.clone();
    spawn(ui.as_weak(), move || hange::find_custom(&url), move |ui, res| {
        let Ok(found) = res else { return };
        // The same addresses in another order are the same server.
        let known = found.servers.iter().all(|s| saved.servers.contains(s));
        with_config(|cfg| {
            if !known && cfg.doh_custom.as_ref() == Some(&saved) {
                save_custom_dns(&ui, cfg, found);
            }
        });
    });
}

/// Export and import of the settings, on the General page.
fn backup_callbacks(ui: &MainWindow, cfg: &Rc<RefCell<Config>>, restart: &Arc<Mutex<Option<updater::Restart>>>) {
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        ui.on_export_settings(move || {
            let Some(ui) = w.upgrade() else { return };
            ui.set_backup_busy(true);
            let (owner, cfg) = (platform_window(&ui), cfg.borrow().clone());
            spawn(
                w.clone(),
                move || pick_settings_file(owner, true).map(|path| backup::export(&path, &cfg).map(|()| path)),
                |ui, res| {
                    ui.set_backup_busy(false);
                    let text = match res {
                        None => return,
                        Some(Ok(path)) => t!("Đã lưu {}", "Saved {}", path.file_name().unwrap_or_default().to_string_lossy()),
                        Some(Err(e)) => t!("Không lưu được: {e}", "Could not save: {e}"),
                    };
                    ui.set_backup_status(text.clone().into());
                    ui.set_log(text.into());
                },
            );
        });
    }
    let w = ui.as_weak();
    let cfg = cfg.clone();
    let restart = restart.clone();
    ui.on_import_settings(move || {
        let Some(ui) = w.upgrade() else { return };
        ui.set_backup_busy(true);
        let (owner, current) = (platform_window(&ui), cfg.borrow().clone());
        let restart = restart.clone();
        spawn(
            w.clone(),
            move || {
                pick_settings_file(owner, false).map(|path| {
                    let imported = backup::read(&path, &current)?;
                    imported.save(&current)?;
                    Ok::<_, common::Error>(imported.config)
                })
            },
            move |ui, res| {
                ui.set_backup_busy(false);
                match res {
                    None => {}
                    Some(Ok(imported)) => {
                        // Also in memory: closing saves the settings again.
                        with_config(|cfg| *cfg = imported);
                        if let Ok(exe) = std::env::current_exe() {
                            *restart.lock().unwrap() = Some(updater::Restart {
                                exe: swap::Swapped { path: exe, old: None },
                                connect: ui.get_engine_active(),
                                version: String::new(),
                            });
                        }
                        let _ = slint::quit_event_loop();
                    }
                    Some(Err(e)) => ui.set_backup_status(t!("Không nhập được: {e}", "Could not import: {e}").into()),
                }
            },
        );
    });
}

/// The main window's handle as a number, so it can go to another thread.
fn platform_window(ui: &MainWindow) -> isize {
    #[cfg(windows)]
    return cino_ui::window::win32_handle(ui.window()).map_or(0, |h| h as isize);
    #[cfg(not(windows))]
    {
        let _ = ui;
        0
    }
}

/// Windows' own file dialog. Blocks until it closes; `None` if cancelled.
fn pick_settings_file(owner: isize, save: bool) -> Option<PathBuf> {
    #[cfg(windows)]
    return platform::pick_settings_file(owner, save);
    #[cfg(not(windows))]
    {
        let _ = (owner, save);
        None
    }
}

/// "This site won't open": run the check, then apply its suggestion.
fn site_check_callbacks(ui: &MainWindow, cfg: &Rc<RefCell<Config>>) {
    let pending = Arc::new(Mutex::new(None::<(String, site_check::Fix)>));
    {
        let w = ui.as_weak();
        let cfg = cfg.clone();
        let pending = pending.clone();
        ui.on_check_site(move |text| {
            let Some(ui) = w.upgrade() else { return };
            if ui.get_site_busy() {
                return;
            }
            *pending.lock().unwrap() = None;
            ui.set_site_fix_label("".into());
            ui.set_site_ok(false);
            let Some(domain) = common::domain::normalize_domain(&text) else {
                ui.set_site_title(tr("Tên trang chưa đúng", "That is not a site name").into());
                ui.set_site_text(tr("Nhập một tên miền, ví dụ example.com.", "Type a domain, for example example.com.").into());
                return;
            };
            ui.set_site_name(domain.as_str().into());
            ui.set_site_title("".into());
            ui.set_site_busy(true);
            let state = site_check::State::of(&cfg.borrow(), ui.get_engine_active(), &domain);
            let pending = pending.clone();
            let name = domain.clone();
            let sites = cfg.borrow().site_profiles.clone();
            let progress = w.clone();
            spawn(
                w.clone(),
                move || {
                    let erwin::site::Visit { outcome, offers_http3 } = erwin::site::visit(&name);
                    // Asked after the lookup: a cloaked host is only known then.
                    let blocked = outcome == erwin::site::Outcome::Nulled && hange::blocklist::is_blocking(&name);
                    let way = (outcome == erwin::site::Outcome::Cut && state.can_try_ways())
                        .then(|| {
                            let _ = progress.upgrade_in_event_loop(|ui| {
                                ui.set_site_title(tr("Kết nối bị cắt, đang thử cách khác", "The connection is cut, trying other ways").into());
                                ui.set_site_text(tr("Có thể mất đến nửa phút.", "This can take half a minute.").into());
                            });
                            site_check::find_way(|profile| {
                                let mut trial = sites.clone();
                                trial.extend(profile.map(|p| (name.clone(), p)));
                                engine::set_site_profiles(&trial);
                                erwin::site::check(&name)
                            })
                        })
                        .flatten();
                    // Worth knowing where a browser would use it, or when nothing else is open.
                    let stuck = outcome == erwin::site::Outcome::Cut && way.is_none() && state.can_try_ways();
                    let http3 = site_check::Http3::of((offers_http3 || stuck).then(|| hange::http3::reaches(&name)).flatten());
                    (outcome, blocked, way, http3)
                },
                move |ui, (outcome, blocked, way, http3)| {
                    let r = match way {
                        Some((way, erwin::site::Outcome::Answered(..500))) => {
                            with_config(|cfg| remember_way(&ui, cfg, &domain, way));
                            site_check::found(&domain, way)
                        }
                        // It was reached, and has a problem of its own.
                        Some((_, answered)) => site_check::report(&domain, blocked, answered, http3, state),
                        None => site_check::report(&domain, blocked, outcome, http3, state),
                    };
                    // Ends the trials.
                    with_config(|cfg| engine::set_site_profiles(&cfg.site_profiles));
                    ui.set_site_busy(false);
                    ui.set_site_ok(r.ok);
                    ui.set_site_title(r.title.into());
                    ui.set_site_text(r.text.into());
                    ui.set_site_fix_label(r.fix.map(|f| f.label()).unwrap_or_default().into());
                    *pending.lock().unwrap() = r.fix.map(|f| (domain, f));
                },
            );
        });
    }
    let w = ui.as_weak();
    let cfg = cfg.clone();
    ui.on_fix_site(move || {
        let Some(ui) = w.upgrade() else { return };
        let Some((domain, fix)) = pending.lock().unwrap().take() else { return };
        ui.set_site_fix_label("".into());
        match fix {
            site_check::Fix::OpenDns => {
                ui.set_page(4);
                return;
            }
            site_check::Fix::Unblock => {
                if !unblock(&ui, &cfg.borrow(), &domain) {
                    return;
                }
            }
            site_check::Fix::TurnOn => ui.invoke_toggle_engine(true),
            site_check::Fix::UseAuto => ui.invoke_set_transport_profile(transport_profile_index(TransportProfile::Auto)),
            site_check::Fix::PickSite => {
                {
                    let mut cfg = cfg.borrow_mut();
                    if !cfg.selected_hosts.contains(&domain) {
                        cfg.selected_hosts.push(domain);
                    }
                    config::save(&cfg);
                }
                set_domain_lists(&ui, &cfg.borrow());
                apply_lists(&cfg.borrow());
            }
        }
        ui.set_site_title(tr("Đã đổi", "Done").into());
        ui.set_site_text(tr("Chờ ít giây rồi bấm Kiểm tra để thử lại.", "Wait a few seconds, then press Check to try again.").into());
    });
}

/// Keeps the way that opened `domain`, for that site only.
fn remember_way(ui: &MainWindow, cfg: &mut Config, domain: &str, way: site_check::Way) {
    match way {
        site_check::Way::Now => return,
        site_check::Way::Straight => {
            cfg.site_profiles.remove(domain);
            if !cfg.custom_excluded_domains.iter().any(|d| d == domain) {
                cfg.custom_excluded_domains.push(domain.to_string());
            }
        }
        _ => {
            if let Some(profile) = way.profile() {
                cfg.site_profiles.insert(domain.to_string(), profile);
            }
        }
    }
    config::save(cfg);
    set_domain_lists(ui, cfg);
    set_site_ways(ui, cfg);
    apply_lists(cfg);
}

/// The sites with a way of their own, on the Engine page.
fn set_site_ways(ui: &MainWindow, cfg: &Config) {
    let rows: Vec<SiteWay> = cfg
        .site_profiles
        .iter()
        .map(|(site, &profile)| SiteWay { site: site.into(), profile: transport_profile_index(profile) })
        .collect();
    ui.set_site_ways(ModelRc::new(VecModel::from(rows)));
}

/// The sheet of programs that go around the engine.
const APP_SHEET: i32 = 4;
/// How many running programs that sheet offers.
const APPS_OFFERED: usize = 9;

/// The name of a program on a button: no `.exe`, and cut when long.
fn button_name(app: &str) -> String {
    const MAX: usize = 15;
    let stem = app.rsplit_once('.').map_or(app, |(stem, _)| stem);
    if stem.chars().count() <= MAX {
        return stem.into();
    }
    stem.chars().take(MAX - 1).chain(['…']).collect()
}

/// Shows the skipped programs and tells the engine about them.
fn show_skipped_apps(ui: &MainWindow, cfg: &Config) {
    let rows: Vec<SharedString> = cfg.skipped_apps.iter().map(Into::into).collect();
    ui.set_skipped_apps(ModelRc::new(VecModel::from(rows)));
    levi::set_skipped_apps(&cfg.skipped_apps);
    // One just added need not be offered again.
    let offered: Vec<OnlineApp> = ui.get_online_apps().iter().filter(|a| !cfg.skipped_apps.contains(&a.name.to_lowercase())).collect();
    ui.set_online_apps(ModelRc::new(VecModel::from(offered)));
}

/// The domain sheet of ad blocking's allow list, kept in `allow.txt`.
const ALLOW_SHEET: i32 = 3;

fn set_allowed_domains(ui: &MainWindow) {
    let rows: Vec<slint::SharedString> = blocklist::allowed().into_iter().map(Into::into).collect();
    ui.set_allowed_domains(ModelRc::new(VecModel::from(rows)));
}

/// Shows the outcome of an allow list edit and wakes the engine to read it.
fn show_allow_edit(ui: &MainWindow, cfg: &Config, res: std::io::Result<()>) {
    ui.set_domain_error(match res {
        Ok(()) => "".into(),
        Err(e) => t!("Không lưu được danh sách: {e}", "Could not save the list: {e}").into(),
    });
    set_allowed_domains(ui);
    blocklist::apply(cfg);
}

/// The list a domain sheet edits: 1 Custom exclusions, 2 Selected hosts.
fn domain_list(cfg: &mut Config, sheet: i32) -> &mut Vec<String> {
    if sheet == 1 { &mut cfg.custom_excluded_domains } else { &mut cfg.selected_hosts }
}

/// The suggestions the Selected hosts sheet imports: "steam", "game", "remote" or "all".
fn suggested_domains(kind: &str) -> Vec<&'static str> {
    match kind {
        "steam" => levi::STEAM_ECOSYSTEM_DOMAINS.to_vec(),
        "remote" => levi::REMOTE_TOOL_DOMAINS.to_vec(),
        "game" => levi::GAME_PLATFORM_DOMAINS.to_vec(),
        _ => {
            let mut all = levi::GAME_PLATFORM_DOMAINS.to_vec();
            for d in levi::REMOTE_TOOL_DOMAINS {
                if !all.contains(d) {
                    all.push(d);
                }
            }
            all
        }
    }
}

fn transport_profile_index(profile: TransportProfile) -> i32 {
    TransportProfile::ALL.iter().position(|&p| p == profile).unwrap_or(0) as i32
}

/// Turns the engine switch off when Levi stopped by itself after a fault,
/// and says why in the log.
fn show_engine_fault(ui: &MainWindow) {
    let Some(reason) = engine::stopped_on_fault() else { return };
    // Once is a mishap: carry on. Again soon after, something is wrong.
    thread_local!(static RESTARTED: Cell<Option<Instant>> = const { Cell::new(None) });
    if RESTARTED.get().is_none_or(|at| at.elapsed() >= FAULT_RESTART_EVERY) {
        RESTARTED.set(Some(Instant::now()));
        let mut cfg = None;
        with_config(|c| cfg = Some(c.clone()));
        if cfg.is_some_and(|cfg| engine::start(&cfg).is_ok()) {
            ui.set_log(tr("Engine gặp lỗi và đã tự bật lại.", "The engine hit an error and started itself again.").into());
            return;
        }
    }
    ui.set_engine_active(false);
    ui.set_engine_status(tr("Lỗi", "Error").into());
    let lead = tr(
        "Engine gặp lỗi nên đã tự dừng. Kết nối vẫn chạy bình thường, chỉ không qua engine. Bật lại engine để dùng tiếp.",
        "The engine hit an error and stopped itself. Connections still work, just without the engine. Turn the engine on again to keep using it.",
    );
    let text = if reason.is_empty() { lead.to_string() } else { t!("{lead} Chi tiết: {reason}", "{lead} Details: {reason}") };
    ui.set_log(text.into());
}

thread_local! {
    /// Read and written on the UI thread alone.
    static STATS: RefCell<Option<stats::Stats>> = const { RefCell::new(None) };
}

fn this_day() -> i64 {
    let (year, month, day) = look::today();
    stats::day_number(year, month, day)
}

/// Adds what the engine and ad blocking did since the last call to today.
fn note_stats() {
    let (_, kept, stopped) = engine::get_telemetry();
    let totals = stats::Counts {
        kept: kept as u64,
        stopped: stopped as u64,
        straight: levi::total_untouched() as u64,
        ads: hange::blocklist::status().blocked_session,
    };
    STATS.with_borrow_mut(|s| {
        s.get_or_insert_with(|| stats::Stats::load(stats::Stats::default_path())).note(this_day(), totals);
    });
}

fn refresh_engine_stats(ui: &MainWindow) {
    let Some(week) = STATS.with_borrow(|s| s.as_ref().map(|s| s.week(this_day()))) else { return };
    let small = |n: u64| i32::try_from(n).unwrap_or(i32::MAX);
    let rows: Vec<DayStat> = week
        .iter()
        .map(|&(weekday, c)| DayStat { weekday, kept: small(c.kept), stopped: small(c.stopped), straight: small(c.straight), ads: small(c.ads) })
        .collect();
    // A model set anew draws the bars again: only when something changed.
    if ui.get_week().iter().eq(rows.iter().cloned()) {
        return;
    }
    let today = week[week.len() - 1].1;
    let sum = |f: fn(&stats::Counts) -> u64| small(week.iter().map(|(_, c)| f(c)).sum());
    ui.set_week_total(DayStat { weekday: 0, kept: sum(|c| c.kept), stopped: sum(|c| c.stopped), straight: sum(|c| c.straight), ads: sum(|c| c.ads) });
    ui.set_stats_stabilized(small(today.kept));
    ui.set_stats_rst_silenced(small(today.stopped));
    ui.set_stats_untouched(small(today.straight));
    ui.set_week(ModelRc::new(VecModel::from(rows)));
}

/// Hands the domain lists and the Compatibility Mode switch to the engine.
/// A running engine applies them to new connections without a restart and
/// keeps the open ones; a stopped engine reads them again when it starts.
fn apply_lists(cfg: &Config) {
    levi::update_lists(&cfg.selected_hosts, &cfg.custom_excluded_domains, cfg.compatibility_mode_enabled);
}

/// The engine reads the scope and transport profile when it starts, so
/// restart it to apply a change made while it is running.
fn restart_engine_if_active(ui: &MainWindow, cfg: &Config) {
    if !ui.get_engine_active() {
        return;
    }
    engine::stop();
    if let Err(e) = engine::start(cfg) {
        ui.set_engine_active(false);
        ui.set_engine_status(tr("Lỗi", "Error").into());
        ui.set_log(t!("Không bật lại được: {e}", "Could not restart: {e}").into());
    }
}

#[cfg(test)]
mod tests {
    use super::{lane_results, without_grade, SubnetLookup};
    use common::Congestion;
    use erwin::probe::{LinkStats, Transfer};

    #[test]
    fn the_public_address_is_looked_up_only_where_client_subnet_is_used() {
        let mut cfg = common::Config { doh_enabled: true, doh_auto: false, doh_provider: common::DohProvider::Google, ..Default::default() };
        cfg.dns_ecs_enabled = false;
        let mut lookup = SubnetLookup::default();
        assert!(!lookup.due(&cfg));
        cfg.dns_ecs_enabled = true;
        assert!(lookup.due(&cfg));
        // Found: nothing more to ask on this network.
        *lookup.at.lock().unwrap() = None;
        assert!(!lookup.due(&cfg));
        cfg.doh_provider = common::DohProvider::Quad9;
        assert!(!lookup.due(&cfg));
    }

    #[test]
    fn every_lane_says_what_it_reached() {
        let cubic = erwin::Trial {
            choice: Congestion::Cubic,
            upload: Transfer { bytes: 5_000_000, elapsed: std::time::Duration::from_secs(4) },
            idle: LinkStats::default(),
            loaded: LinkStats::default(),
        };
        let lanes = lane_results(&[cubic]);
        // Auto keeps its note, CUBIC was measured, the other two were not.
        assert_eq!(lanes.iter().map(|l| l.kind).collect::<Vec<_>>(), [0, 2, 1, 2]);
        assert_eq!((lanes[2].mbps, lanes[2].lag), (10.0, -1));
    }

    #[test]
    fn diagnosis_reason_drops_the_grade_sentence() {
        let grade = "Bufferbloat hạng B: trễ tăng 40 ms khi tải lên (12 → 52 ms)";
        let reason = format!("mạng ổn định (CUBIC 92 Mbps). {grade}.");
        assert_eq!(without_grade(&reason, grade), "mạng ổn định (CUBIC 92 Mbps)");
        // A reason erwin did not append a grade to stays as it is.
        assert_eq!(without_grade("mất gói (BBRv2 80 Mbps)", grade), "mất gói (BBRv2 80 Mbps)");
    }
}
