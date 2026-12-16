//! TCP health check: global TCP settings that "speed up your Internet"
//! guides and tools often change, and that slow Windows down instead.
//!
//! - Receive window auto-tuning off or restricted caps every download at
//!   64 KB in flight, which on a fast or long path is a fraction of the line.
//! - Receive-Side Scaling off puts all network work on one CPU core.
//! - An initial RTO above Windows' 1 s waits longer to resend a lost SYN.
//!
//! [`fix`] puts those back to Windows' defaults with `netsh`, saving what was
//! there to `tcp-health-backup.json` first; [`restore`] puts that back if
//! the user wants the old values after all. Unlike the congestion controller
//! these are not undone on exit or uninstall: they are Windows' own defaults.
//!
//! `netsh` translates its labels and its enabled/disabled words, but not the
//! auto-tuning levels or numbers, so those are read in any language and the
//! rest only where the labels are English; anything else reads as unknown
//! and is left alone.

use crate::{config, system_tool};
use common::lang::tr;
use common::{process, t, Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Auto-tuning levels `netsh` reports, untranslated.
const LEVELS: [&str; 5] = ["normal", "restricted", "highlyrestricted", "experimental", "disabled"];
/// Windows' default initial RTO, in ms.
const DEFAULT_RTO: u32 = 1000;
/// The range `netsh` accepts for the initial RTO.
const RTO_RANGE: std::ops::RangeInclusive<u32> = 300..=65535;

/// The settings checked, as `netsh int tcp show global` reports them.
/// `None` where it cannot be told.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Global {
    autotuning: Option<String>,
    rss: Option<bool>,
    initial_rto: Option<u32>,
}

/// One setting, for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    /// As `netsh` shows it, or "?" when it could not be read.
    pub value: String,
    /// What is wrong with it, if anything; [`fix`] changes only these.
    pub problem: Option<String>,
}

impl Item {
    pub fn ok(&self) -> bool {
        self.problem.is_none()
    }
}

/// Reads the settings and says which are off from Windows' defaults in a way
/// that slows the connection.
pub fn check() -> Result<Vec<Item>> {
    Ok(items(&read()?))
}

/// The problems [`check`] finds, one sentence each, for a verdict.
pub fn problems() -> Vec<String> {
    check().map(|items| items.into_iter().filter_map(|i| i.problem).collect()).unwrap_or_default()
}

/// Whether [`fix`] saved values that [`restore`] can put back.
pub fn has_backup() -> bool {
    read_backup(&backup_path()).is_some()
}

/// Puts the settings [`check`] flags back to Windows' defaults, saving the
/// old values first. Returns the settings as they read afterwards.
pub fn fix() -> Result<Vec<Item>> {
    let _guard = crate::lock();
    let now = read()?;
    let wanted = wanted(&now);
    if wanted == Global::default() {
        return Ok(items(&now));
    }
    // Keep the oldest values: a second fix must not save the first fix's.
    let mut saved = read_backup(&backup_path()).unwrap_or_default();
    if wanted.autotuning.is_some() && saved.autotuning.is_none() {
        saved.autotuning = now.autotuning.clone();
    }
    if wanted.rss.is_some() && saved.rss.is_none() {
        saved.rss = now.rss;
    }
    if wanted.initial_rto.is_some() && saved.initial_rto.is_none() {
        saved.initial_rto = now.initial_rto;
    }
    write_backup(&backup_path(), &saved)?;

    let mut failed = None;
    for arg in args(&wanted) {
        if let Err(e) = set(&arg) {
            failed.get_or_insert(e);
        }
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(items(&read()?)),
    }
}

/// Puts back the values [`fix`] replaced. Returns whether there were any.
pub fn restore() -> Result<bool> {
    let _guard = crate::lock();
    let path = backup_path();
    let Some(saved) = read_backup(&path) else {
        let _ = std::fs::remove_file(&path);
        return Ok(false);
    };
    let mut failed = None;
    for arg in args(&saved) {
        if let Err(e) = set(&arg) {
            failed.get_or_insert(e);
        }
    }
    match failed {
        Some(e) => Err(e),
        None => {
            let _ = std::fs::remove_file(&path);
            Ok(true)
        }
    }
}

fn read() -> Result<Global> {
    let text = process::run(&system_tool("netsh"), &["int", "tcp", "show", "global"])?;
    Ok(parse_global(&text))
}

fn set(arg: &str) -> Result<()> {
    process::run(&system_tool("netsh"), &["int", "tcp", "set", "global", arg])
        .map(|_| ())
        .map_err(|e| Error::new(t!("Không đổi được thiết lập TCP ({arg}): {e}", "Could not change a TCP setting ({arg}): {e}")))
}

/// `netsh int tcp set global` arguments for the values in `g`.
fn args(g: &Global) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(level) = &g.autotuning {
        out.push(format!("autotuninglevel={level}"));
    }
    if let Some(rss) = g.rss {
        out.push(format!("rss={}", if rss { "enabled" } else { "disabled" }));
    }
    if let Some(rto) = g.initial_rto {
        out.push(format!("initialRto={rto}"));
    }
    out
}

/// The defaults to set for the settings that are off; `None` for the rest.
fn wanted(now: &Global) -> Global {
    Global {
        autotuning: now.autotuning.as_deref().filter(|&l| l != "normal").map(|_| "normal".into()),
        rss: (now.rss == Some(false)).then_some(true),
        initial_rto: now.initial_rto.filter(|&r| r > DEFAULT_RTO).map(|_| DEFAULT_RTO),
    }
}

fn items(g: &Global) -> Vec<Item> {
    let unknown = || "?".to_string();
    let autotuning = Item {
        name: tr("Tự động điều chỉnh cửa sổ nhận", "Receive window auto-tuning").into(),
        value: g.autotuning.clone().unwrap_or_else(unknown),
        problem: g.autotuning.as_deref().filter(|&l| l != "normal").map(|level| {
            t!(
                "Tự động điều chỉnh cửa sổ nhận đang ở mức \"{level}\" thay vì \"normal\": tải xuống bị giới hạn, nhất là với mạng nhanh hoặc máy chủ ở xa",
                "Receive window auto-tuning is \"{level}\" rather than \"normal\": downloads are capped, most of all on fast links or far servers"
            )
        }),
    };
    let rss = Item {
        name: "Receive-Side Scaling".into(),
        value: g.rss.map_or_else(unknown, |on| if on { "enabled" } else { "disabled" }.into()),
        problem: (g.rss == Some(false)).then(|| {
            tr(
                "Receive-Side Scaling đang tắt: mọi xử lý mạng dồn vào một nhân CPU",
                "Receive-Side Scaling is off: all network work runs on one CPU core",
            )
            .into()
        }),
    };
    let rto = Item {
        name: "Initial RTO".into(),
        value: g.initial_rto.map_or_else(unknown, |r| format!("{r} ms")),
        problem: g.initial_rto.filter(|&r| r > DEFAULT_RTO).map(|r| {
            t!(
                "Initial RTO là {r} ms thay vì {DEFAULT_RTO} ms: mở kết nối chậm hơn khi gói đầu bị mất",
                "Initial RTO is {r} ms rather than {DEFAULT_RTO} ms: connections open slower when the first packet is lost"
            )
        }),
    };
    vec![autotuning, rss, rto]
}

/// Reads `netsh int tcp show global` in any language, as far as it can.
fn parse_global(text: &str) -> Global {
    let lines: Vec<(String, String)> = text
        .lines()
        .filter_map(|l| l.rsplit_once(':'))
        .map(|(label, value)| (label.trim().to_ascii_lowercase(), value.trim().to_ascii_lowercase()))
        .filter(|(_, value)| !value.is_empty())
        .collect();
    let english = |needle: &str| lines.iter().find(|(label, _)| label.contains(needle)).map(|(_, v)| v.as_str());

    // A level other than "disabled" can only be auto-tuning. "disabled" is
    // also every other off switch in English; elsewhere those are
    // translated, so an untranslated "disabled" is auto-tuning.
    let autotuning = lines
        .iter()
        .map(|(_, v)| v.as_str())
        .find(|v| LEVELS[..4].contains(v))
        .or_else(|| english("auto-tuning").filter(|v| LEVELS.contains(v)))
        .or_else(|| {
            let translated = !lines.iter().any(|(_, v)| v == "enabled");
            let disabled = lines.iter().filter(|(_, v)| v == "disabled").count();
            (translated && disabled == 1).then_some("disabled")
        })
        .map(str::to_string);

    let rss = english("receive-side scaling").and_then(|v| match v {
        "enabled" => Some(true),
        "disabled" => Some(false),
        _ => None,
    });

    // The only number this large in the output; SYN retransmissions are 2–8.
    let initial_rto = english("initial rto")
        .and_then(|v| v.parse().ok())
        .or_else(|| lines.iter().filter_map(|(_, v)| v.parse::<u32>().ok()).find(|n| RTO_RANGE.contains(n)))
        .filter(|n| RTO_RANGE.contains(n));

    Global { autotuning, rss, initial_rto }
}

fn backup_path() -> PathBuf {
    config::dir().join("tcp-health-backup.json")
}

fn write_backup(path: &Path, g: &Global) -> Result<()> {
    let json = serde_json::to_string(g).map_err(|e| Error::new(e.to_string()))?;
    config::write_atomic(path, json.as_bytes())?;
    Ok(())
}

/// The saved values, if the file exists and holds only values `netsh` takes.
fn read_backup(path: &Path) -> Option<Global> {
    let g: Global = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let level = g.autotuning.as_deref().is_none_or(|l| LEVELS.contains(&l));
    let rto = g.initial_rto.is_none_or(|r| RTO_RANGE.contains(&r));
    (level && rto && g != Global::default()).then_some(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: &str = "\
Querying active state...

TCP Global Parameters
----------------------------------------------
Receive-Side Scaling State          : enabled
Receive Window Auto-Tuning Level    : normal
Add-On Congestion Control Provider  : default
ECN Capability                      : disabled
RFC 1323 Timestamps                 : allowed
Initial RTO                         : 1000
Receive Segment Coalescing State    : enabled
Non Sack Rtt Resiliency             : disabled
Max SYN Retransmissions             : 4
Fast Open                           : enabled
Pacing Profile                      : off
";

    const EN_TWEAKED: &str = "\
Receive-Side Scaling State          : disabled
Receive Window Auto-Tuning Level    : disabled
ECN Capability                      : enabled
Initial RTO                         : 3000
Max SYN Retransmissions             : 2
";

    const DE_TWEAKED: &str = "\
Zustand der empfangsseitigen Skalierung   : deaktiviert
Autom. Abstimmungsgrad Empfangsfenster    : disabled
ECN-Fähigkeit                             : deaktiviert
Anfängliches RTO                          : 3000
Max. SYN-Neuübertragungen                 : 2
";

    #[test]
    fn reads_netsh_in_any_language() {
        assert_eq!(
            parse_global(EN),
            Global { autotuning: Some("normal".into()), rss: Some(true), initial_rto: Some(1000) }
        );
        assert_eq!(
            parse_global(EN_TWEAKED),
            Global { autotuning: Some("disabled".into()), rss: Some(false), initial_rto: Some(3000) }
        );
        // Translated labels: the level and the number still read.
        assert_eq!(
            parse_global(DE_TWEAKED),
            Global { autotuning: Some("disabled".into()), rss: None, initial_rto: Some(3000) }
        );
        let de_restricted = DE_TWEAKED.replace(": disabled", ": highlyrestricted");
        assert_eq!(parse_global(&de_restricted).autotuning.as_deref(), Some("highlyrestricted"));
        assert_eq!(parse_global(""), Global::default());
    }

    #[test]
    fn flags_and_fixes_only_what_is_off() {
        assert!(items(&parse_global(EN)).iter().all(Item::ok));
        assert_eq!(wanted(&parse_global(EN)), Global::default());

        let tweaked = parse_global(EN_TWEAKED);
        assert_eq!(items(&tweaked).iter().filter(|i| !i.ok()).count(), 3);
        let fix = wanted(&tweaked);
        assert_eq!(args(&fix), ["autotuninglevel=normal", "rss=enabled", "initialRto=1000"]);
        // What could not be read is left alone.
        assert_eq!(wanted(&parse_global(DE_TWEAKED)).rss, None);
        // A short RTO some tools set is not flagged.
        assert!(wanted(&Global { initial_rto: Some(300), ..Global::default() }).initial_rto.is_none());
    }

    #[test]
    fn backup_rejects_junk() {
        let dir = std::env::temp_dir().join(format!("erwin-health-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tcp-health-backup.json");

        let saved = Global { autotuning: Some("disabled".into()), rss: None, initial_rto: Some(3000) };
        write_backup(&path, &saved).unwrap();
        assert_eq!(read_backup(&path), Some(saved));
        assert_eq!(args(&read_backup(&path).unwrap()), ["autotuninglevel=disabled", "initialRto=3000"]);

        std::fs::write(&path, r#"{"autotuning":"normal & calc","rss":null,"initial_rto":null}"#).unwrap();
        assert_eq!(read_backup(&path), None);
        std::fs::write(&path, r#"{"autotuning":null,"rss":null,"initial_rto":5}"#).unwrap();
        assert_eq!(read_backup(&path), None);

        let _ = std::fs::remove_dir_all(dir);
    }
}
