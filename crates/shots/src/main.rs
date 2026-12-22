//! Headless screenshots of Yeager's screens, for the README and the landing
//! page: every screen in light/dark x vi/en, drawn by Slint's software
//! renderer through `cino_ui::render` (no window, no display, runs on Linux).
//!
//! `yeager-shots <dir> [--screens dns,home] [--family cinder|glass]
//!  [--size 945x600] [--scale 1.5]` writes
//! `<screen>-<light|dark>-<vi|en>.png` plus a `<png>.json` sidecar each.
//! Cinder by default: with no wallpaper behind it, Liquid Glass renders on
//! flat grey.
//!
//! The values are sample data, not a live machine: no real IP address or
//! domain list ever lands in a picture.

slint::include_modules!();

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
    let glass = arg(&args, "--family").as_deref() == Some("glass");
    let (width, height) = arg(&args, "--size")
        .and_then(|s| {
            s.split_once('x')
                .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
        })
        .unwrap_or((945, 600));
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
            let ui = MainWindow::new()?;
            let theme = ui.global::<Theme>();
            theme.set_family(if glass { 1 } else { 0 });
            theme.set_dark(v.dark);
            ui.global::<Lang>().set_english(v.english);
            sample(&ui, page);
            ui.show()?;
            // Switching the language changes `log`, which pops the status
            // toast for 3 s: let it time out and fade before the shot.
            let end = std::time::Instant::now() + std::time::Duration::from_millis(3600);
            while std::time::Instant::now() < end {
                slint::platform::update_timers_and_animations();
                std::thread::sleep(std::time::Duration::from_millis(16));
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
    ui.set_net_local4("192.168.1.20".into());
    ui.set_net_public4("203.0.113.45".into());
    ui.set_net_local6("fe80::1c2d:3e4f".into());
    ui.set_net_public6("2001:db8::45".into());
}
