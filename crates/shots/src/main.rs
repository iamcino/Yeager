//! Headless screenshots of Yeager's screens, for the README and the landing
//! page: every screen in light/dark x vi/en, drawn by Slint's software
//! renderer through `cino_ui::render` (no window, no display, runs on Linux).
//!
//! `yeager-shots <dir> [--hover X,Y] [--screens dns,home] [--material porcelain|glass|paper|ink|wool|lacquer|cinder]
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
    const MATERIALS: [&str; 7] = ["porcelain", "glass", "paper", "ink", "wool", "lacquer", "cinder"];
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
        let Some(&(_, page)) = SCREENS.iter().find(|(n, _)| *n == screen) else {
            return Err(format!("unknown screen {screen}").into());
        };
        for v in cino_ui::render::VARIANTS {
            if arg(&args, "--only").is_some_and(|o| !v.file_name("").contains(&o)) {
                continue;
            }
            let ui = MainWindow::new()?;
            let theme = ui.global::<Theme>();
            cino_ui::bind_materials!(ui.global::<Material>());
            road::bind(&ui);
            // A still shows where things end: no snow caught halfway.
            ui.global::<Motion>()
                .set_reduced(arg(&args, "--film").is_none());
            ui.global::<Material>().set_kind(material);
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
                    ui.set_update_dialog(1);
                }
                Some("portal") => ui.set_portal_dialog(true),
                Some("domains") => ui.set_domain_sheet(1),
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
    // Documentation ranges only (RFC 1918, RFC 5737, RFC 3849): never a
    // real address in a picture.
    ui.set_isp("AS64500 Example Net".into());
    ui.set_net_local4("192.168.1.20".into());
    ui.set_net_public4("203.0.113.45".into());
    ui.set_net_local6("fe80::1c2d:3e4f".into());
    ui.set_net_public6("2001:db8::45".into());
}
