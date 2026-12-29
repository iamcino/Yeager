//! Headless screenshots of Yeager's screens, for the README and the landing
//! page: every screen in light/dark x vi/en, drawn by Slint's software
//! renderer through `cino_ui::render` (no window, no display, runs on Linux).
//!
//! `yeager-shots <dir> [--hover X,Y] [--screens dns,home] [--material porcelain|glass|paper|ink|wool|lacquer|cinder|classic]
//!  [--size 920x640] [--scale 1.5]` writes
//! `<screen>-<light|dark>-<vi|en>.png` plus a `<png>.json` sidecar each.
//! Cinder by default: with no wallpaper behind it, Liquid Glass renders on
//! flat grey.
//!
//! The values are sample data, not a live machine: no real IP address or
//! domain list ever lands in a picture.

slint::include_modules!();

#[path = "../../app/src/road.rs"]
mod road;

use std::path::{Path, PathBuf};

/// Screen name and its `page` index in app.slint.
const SCREENS: &[(&str, i32)] = &[
    ("home", 0),
    ("engine", 2),
    ("tcp", 3),
    ("dns", 4),
    ("adblock", 7),
    ("general", 1),
    ("appearance", 5),
    ("license", 6),
    ("site", 8),
];

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = PathBuf::from(
        args.first()
            .filter(|a| !a.starts_with("--"))
            .cloned()
            .unwrap_or_else(|| "shots".into()),
    );
    let screens = arg(&args, "--screens").unwrap_or_else(|| "dns".into());
    const MATERIALS: [&str; 8] = ["porcelain", "glass", "paper", "ink", "wool", "lacquer", "cinder", "classic"];
    let material = arg(&args, "--material")
        .and_then(|m| MATERIALS.iter().position(|n| *n == m))
        .unwrap_or(0) as i32;
    let (width, height) = arg(&args, "--size")
        .and_then(|s| {
            s.split_once('x')
                .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
        })
        .unwrap_or((920, 640));
    let scale: f32 = arg(&args, "--scale")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1.5);
    std::fs::create_dir_all(&dir)?;

    cino_ui::render::init()?;
    let meta = cino_ui::render::Meta {
        app: "yeager".into(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        commit: std::env::var("GITHUB_SHA")
            .ok()
            .or_else(git_head)
            .unwrap_or_default(),
        ..Default::default()
    };
    for screen in screens.split(',') {
        if screen != "setup" && !SCREENS.iter().any(|(n, _)| *n == screen) {
            return Err(format!("unknown screen {screen}").into());
        }
        let page = SCREENS.iter().find(|(n, _)| *n == screen).map_or(0, |(_, p)| *p);
        for v in cino_ui::render::VARIANTS {
            if arg(&args, "--only").is_some_and(|o| !v.file_name("").contains(&o)) {
                continue;
            }
            if screen == "setup" {
                setup(&args, &dir, v, material, scale)?;
                continue;
            }
            let ui = MainWindow::new()?;
            let theme = ui.global::<Theme>();
            cino_ui::bind_materials!(ui.global::<Material>());
            road::bind(&ui.global::<RouteArt>());
            // A still shows where things end: no snow caught halfway.
            ui.global::<Motion>()
                .set_reduced(arg(&args, "--film").is_none());
            ui.global::<Theme>().set_classic(material == 7);
            
            ui.global::<Material>().set_kind(material % 7);
            if material == 4 || material == 5 {
                ui.set_season(material);
                ui.global::<Material>().set_season(material);
            }
            theme.set_dark(v.dark);
            ui.global::<Lang>().set_english(v.english);
            sample(&ui, page);
            match arg(&args, "--state").as_deref() {
                Some("update") => {
                    ui.set_update_version("9.9.9".into());
                    ui.set_update_dialog(arg(&args, "--step").and_then(|s| s.parse().ok()).unwrap_or(1));
                    ui.set_update_progress(0.55);
                    ui.set_update_size("3,9 / 7,1 MB".into());
                    ui.set_update_error(if v.english { "The download page did not answer." } else { "Trang tải về không trả lời." }.into());
                }
                Some("measuring") => {
                    ui.set_diag_running(true);
                    ui.set_diag_progress(3.0 / 7.0);
                    ui.set_diag_status(if v.english { "Testing BBRv2 (round 1/2): upload…" } else { "Đang đo BBRv2 (lượt 1/2): tải lên…" }.into());
                }
                Some("measured") => {
                    let lane = |kind, mbps, lag| LaneResult { kind, mbps, lag };
                    ui.set_diag_results(slint::ModelRc::new(slint::VecModel::from(vec![
                        lane(0, 0.0, -1),
                        lane(1, 94.2, 31),
                        lane(1, 8.84, 74),
                        lane(2, 0.0, -1),
                    ])));
                    ui.set_diag_pick(1);
                    ui.set_diag_pick_label("BBRv2".into());
                }
                Some("available") => ui.set_update_version("9.9.9".into()),
                Some("large-available") => {
                    ui.set_update_version("9.9.9".into());
                    theme.set_text_scale(1.5);
                }
                Some("portal") => ui.set_portal_dialog(true),
                Some("domains") => ui.set_domain_sheet(1),
                Some("apps") => {
                    let names = |list: &[&str]| slint::ModelRc::new(slint::VecModel::from(list.iter().map(|n| (*n).into()).collect::<Vec<slint::SharedString>>()));
                    ui.set_skipped_apps(names(&["valorant.exe", "zoom.exe"]));
                    let online = ["chrome", "Discord", "OneDrive", "Spotify", "steamwebhelper", "Telegram", "WINWORD"].map(|n| OnlineApp { name: n.into(), label: n.into() });
                    ui.set_online_apps(slint::ModelRc::from(online.as_slice()));
                    ui.set_domain_sheet(4);
                }
                Some("large") => theme.set_text_scale(1.5),
                Some("contrast") => theme.set_high_contrast(true),
                Some("compact") => theme.set_compact(true),
                _ => {}
            }
            ui.set_engine_active(!args.iter().any(|a| a == "--off"));
            ui.show()?;
            // `--hover X,Y`: the pointer rests there.
            if let Some((x, y)) = arg(&args, "--hover").as_deref().and_then(|at| at.split_once(',')) {
                let position = slint::LogicalPosition::new(x.parse()?, y.parse()?);
                // The window has its size once it was drawn.
                cino_ui::render::render(ui.window(), width, height, scale, std::time::Duration::ZERO)?;
                ui.window().dispatch_event(slint::platform::WindowEvent::PointerMoved { position });
            }
            // `--click X,Y`: one press there.
            if let Some((x, y)) = arg(&args, "--click").as_deref().and_then(|at| at.split_once(',')) {
                use slint::platform::{PointerEventButton::Left as button, WindowEvent::{PointerMoved, PointerPressed, PointerReleased}};
                let position = slint::LogicalPosition::new(x.parse()?, y.parse()?);
                cino_ui::render::render(ui.window(), width, height, scale, std::time::Duration::ZERO)?;
                ui.window().dispatch_event(PointerMoved { position });
                ui.window().dispatch_event(PointerPressed { position, button });
                ui.window().dispatch_event(PointerReleased { position, button });
            }
            // Switching the language changes `log`, which pops the status
            // toast for 3 s: let it time out and fade before the shot.
            let end = std::time::Instant::now() + std::time::Duration::from_millis(3600);
            while std::time::Instant::now() < end {
                slint::platform::update_timers_and_animations();
                std::thread::sleep(std::time::Duration::from_millis(16));
            }
            if let Some(at) = arg(&args, "--film") {
                film(&ui, &dir, &v.file_name(screen), &at, (width, height), scale)?;
                ui.hide()?;
                continue;
            }
            let path = dir.join(v.file_name(screen));
            let mut m = meta.with(v, width, height, scale);
            m.screen = screen.into();
            cino_ui::render::save(ui.window(), Path::new(&path), &m)?;
            println!("{}", path.display());
            ui.hide()?;
        }
    }
    Ok(())
}

/// The setup window. `--step start|upgrade|working|updating|done|updated|failed|remove|removing|removed`,
/// with `--progress 0.5` for the two that work.
fn setup(args: &[String], dir: &Path, v: cino_ui::render::Variant, material: i32, scale: f32) -> Result<(), Box<dyn std::error::Error>> {
    let ui = SetupWindow::new()?;
    cino_ui::bind_materials!(ui.global::<Material>());
    road::bind(&ui.global::<RouteArt>());
    ui.global::<Motion>().set_reduced(true);
    ui.global::<Theme>().set_classic(material == 7);
    ui.global::<Material>().set_kind(material % 7);
    if material == 4 || material == 5 {
        ui.set_season(material);
        ui.global::<Material>().set_season(material);
    }
    let theme = ui.global::<Theme>();
    theme.set_dark(v.dark);
    match arg(args, "--state").as_deref() {
        Some("large") => theme.set_text_scale(1.5),
        Some("contrast") => theme.set_high_contrast(true),
        _ => {}
    }
    ui.global::<Lang>().set_english(v.english);
    let step = arg(args, "--step").unwrap_or_else(|| "start".into());
    ui.set_keeps(matches!(step.as_str(), "upgrade" | "updating" | "updated"));
    ui.set_version("9.9.9".into());
    ui.set_error(if v.english { "Files could not be written. Check disk space and antivirus software." } else { "Chưa ghi được tệp. Hãy kiểm tra dung lượng ổ đĩa và phần mềm diệt virus." }.into());
    ui.set_progress(arg(args, "--progress").and_then(|p| p.parse().ok()).unwrap_or(0.5));
    ui.set_state(match step.as_str() {
        "upgrade" => SetupState::Upgrade,
        "working" | "updating" => SetupState::Working,
        "done" | "updated" => SetupState::Done,
        "failed" => SetupState::Failed,
        "remove" => SetupState::Remove,
        "removing" => SetupState::Removing,
        "removed" => SetupState::Removed,
        _ => SetupState::Start,
    });
    ui.show()?;
    // `--reel`: the whole way, 25 pictures a second.
    if args.iter().any(|a| a == "--reel") {
        use std::time::{Duration, Instant};
        ui.global::<Motion>().set_reduced(false);
        let start = Instant::now();
        let mut frames = Vec::new();
        let mut clicked = false;
        while start.elapsed() < Duration::from_millis(6200) {
            let t = start.elapsed().as_secs_f32() - 0.9;
            if t >= 0.0 && !clicked {
                ui.set_progress(0.0);
                ui.set_state(if step == "remove" { SetupState::Removing } else { SetupState::Working });
                clicked = true;
            }
            if clicked { ui.set_progress((t / 2.8).min(1.0)); }
            if t > 3.0 { ui.set_state(if step == "remove" { SetupState::Removed } else { SetupState::Done }); }
            frames.push((start.elapsed().as_millis(), cino_ui::render::render(ui.window(), 920, 640, scale, Duration::ZERO)?));
            std::thread::sleep(Duration::from_millis(12));
        }
        for (ms, buf) in frames {
            std::fs::write(dir.join(format!("{ms:05}.png")), cino_ui::render::encode_png(&buf))?;
        }
        return Ok(());
    }
    let buf = cino_ui::render::render(ui.window(), 920, 640, scale, std::time::Duration::from_millis(400))?;
    std::fs::write(dir.join(v.file_name(&format!("setup-{step}"))), cino_ui::render::encode_png(&buf))?;
    ui.hide()?;
    Ok(())
}

/// `--film X,Y`: presses there (logical pixels) and saves frames of what
/// follows as `<shot>-<milliseconds>.png`, to look at how a material moves.
/// The engine follows the switch, as it does in the app.
fn film(
    ui: &MainWindow,
    dir: &Path,
    name: &str,
    at: &str,
    (width, height): (u32, u32),
    scale: f32,
) -> Result<(), Box<dyn std::error::Error>> {
    use slint::platform::{PointerEventButton, WindowEvent};
    use std::time::{Duration, Instant};
    let (x, y) = at.split_once(',').ok_or("--film needs X,Y")?;
    let position = slint::LogicalPosition::new(x.parse()?, y.parse()?);
    let button = PointerEventButton::Left;
    let weak = ui.as_weak();
    ui.on_toggle_engine(move |on| {
        if let Some(ui) = weak.upgrade() {
            ui.set_engine_active(on);
        }
    });
    let stem = name.trim_end_matches(".png");
    // Written at the end: encoding takes longer than drawing.
    let mut frames = Vec::new();
    let shoot = || cino_ui::render::render(ui.window(), width, height, scale, Duration::ZERO);
    frames.push((0, shoot()?));
    let window = ui.window();
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed { position, button });
    let start = Instant::now();
    let mut held = true;
    while start.elapsed() < Duration::from_millis(1900) {
        if held && start.elapsed() > Duration::from_millis(120) {
            window.dispatch_event(WindowEvent::PointerReleased { position, button });
            held = false;
        }
        let ms = start.elapsed().as_millis() + 1;
        frames.push((ms, shoot()?));
        std::thread::sleep(Duration::from_millis(10));
    }
    for (ms, buf) in frames {
        std::fs::write(
            dir.join(format!("{stem}-{ms:05}.png")),
            cino_ui::render::encode_png(&buf),
        )?;
    }
    Ok(())
}

/// The commit the shots are taken from, for the sidecar.
fn git_head() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// A tidy, running Yeager: engine on, encrypted DNS on, split DNS finding
/// the router. Strings stay in the UI's own `Lang.t` defaults where they can.
fn sample(ui: &MainWindow, page: i32) {
    ui.set_page(page);
    ui.set_engine_active(true);
    ui.set_doh_enabled(true);
    ui.set_blocklist_enabled(true);
    ui.set_dns_local(true);
    let times = [12, 21, 38, 34, 46, 57, -1];
    ui.set_dns_ms(slint::ModelRc::from(times.as_slice()));
    ui.set_dns_prefer_ipv4(true);
    ui.set_split_lan_badge(if ui.get_english() {
        "Active".into()
    } else {
        "Đang dùng".into()
    });
    ui.set_split_lan_tone(1);
    ui.set_stats_stabilized(1284);
    ui.set_stats_rst_silenced(37);
    ui.set_stats_untouched(5216);
    let day = |weekday, kept, stopped, straight, ads| DayStat { weekday, kept, stopped, straight, ads };
    let week = [
        day(1, 903, 12, 3120, 1840),
        day(2, 1530, 41, 4987, 2911),
        day(3, 1174, 9, 4102, 2245),
        day(4, 0, 0, 0, 0),
        day(5, 1866, 58, 6034, 3307),
        day(6, 2417, 22, 7750, 4120),
        day(0, 1284, 37, 5216, 2068),
    ];
    let sum = |f: fn(&DayStat) -> i32| week.iter().map(f).sum();
    ui.set_week_total(day(0, sum(|d| d.kept), sum(|d| d.stopped), sum(|d| d.straight), sum(|d| d.ads)));
    ui.set_week(slint::ModelRc::from(week.as_slice()));
    // Documentation ranges only (RFC 1918, RFC 5737, RFC 3849): never a
    // real address in a picture.
    ui.set_isp("AS64500 Example Net".into());
    ui.set_net_local4("192.168.1.20".into());
    ui.set_net_public4("203.0.113.45".into());
    ui.set_net_local6("fe80::1c2d:3e4f".into());
    ui.set_net_public6("2001:db8::45".into());
}
