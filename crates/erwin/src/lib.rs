//! `erwin` — strategy engine.
//!
//! Erwin is the "brain" from the Technical Design Document: it owns the
//! persisted [`Config`] and drives the Windows TCP congestion-control template
//! to match what the user picked. TCP tuning is a signal amplifier for the
//! engine, not a packet path of its own.
//!
//! Every change is undoable: the settings Yeager touches are saved to
//! `tcp-backup.json` before the first change and put back by [`restore`] when
//! the engine stops, when the app exits, or on the next launch after a crash.
//!
//! [`Config`]: common::Config

use common::lang::tr;
use common::{process, t, Congestion, Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub mod config;
pub mod health;
pub mod latency;
pub mod probe;
pub mod site;

use probe::{LinkStats, Transfer};

/// Serialises apply/restore, which run on worker threads.
pub(crate) static LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Counts requests to change the controller (apply, restore, reset). An
/// apply that finds a newer request once it holds [`LOCK`] steps aside, so
/// switching on and off quickly ends in the state asked for last.
static GENERATION: AtomicU64 = AtomicU64::new(0);

fn next_generation() -> u64 {
    GENERATION.fetch_add(1, Ordering::SeqCst) + 1
}

/// Set by [`cancel_diagnose`]; a running [`diagnose`] stops at its next step.
static CANCEL: AtomicBool = AtomicBool::new(false);

/// Stops a running [`diagnose`] within a second or so; it then puts the
/// settings back and returns an error. Call it before [`restore`] on exit, so
/// the exit does not wait for the test to finish.
pub fn cancel_diagnose() {
    CANCEL.store(true, Ordering::SeqCst);
}

/// Congestion providers `netsh` can report. They are never localised, unlike
/// the labels next to them, so they are matched by value rather than by label.
const PROVIDERS: [&str; 6] = ["bbr2", "cubic", "ctcp", "dctcp", "newreno", "default"];
/// Pacing profiles, matched the same way.
const PACING: [&str; 4] = ["off", "initialwindow", "slowstart", "always"];

/// The TCP settings Yeager changes, as they were before it changed them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Snapshot {
    provider: String,
    pacing: String,
}

/// What [`apply_congestion`] ended up applying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// The provider Windows reports afterwards.
    pub provider: String,
    /// BBRv2 was asked for but this Windows does not have it, so CUBIC is used.
    pub bbr2_unsupported: bool,
    /// Why `Congestion::Auto` chose what it chose.
    pub auto_reason: Option<String>,
    /// A newer apply, restore or reset came in while this one was measuring,
    /// so nothing was changed; the newer request decides the state.
    pub superseded: bool,
}

/// A recommended controller and why, in words for the user.
#[derive(Debug, Clone, PartialEq)]
pub struct Pick {
    pub choice: Congestion,
    pub reason: String,
}

/// Reads the active congestion-control provider from `netsh`, or `None` if it
/// cannot be read.
pub fn current_provider() -> Option<String> {
    let text = process::run(&system_tool("netsh"), &["int", "tcp", "show", "supplemental"]).ok()?;
    find_value(&text, &PROVIDERS)
}

fn current_pacing() -> Option<String> {
    let text = process::run(&system_tool("netsh"), &["int", "tcp", "show", "global"]).ok()?;
    find_value(&text, &PACING)
}

/// The first `label : value` line whose value is one of `known`.
fn find_value(text: &str, known: &[&str]) -> Option<String> {
    text.lines()
        .filter_map(|line| line.rsplit_once(':'))
        .map(|(_, value)| value.trim().to_ascii_lowercase())
        .find(|value| known.contains(&value.as_str()))
}

/// Applies a congestion-control provider via `netsh`.
///
/// `Congestion::Auto` pings for about a second and picks with
/// [`pick_from_targets`]; if pings get no answer it uses BBRv2. Windows
/// without BBRv2 (before Windows 11 22H2) falls back to CUBIC.
pub fn apply_congestion(choice: Congestion) -> Result<Applied> {
    let generation = next_generation();
    let auto = (choice == Congestion::Auto).then(|| {
        quick_pick().unwrap_or_else(|| Pick {
            choice: Congestion::Bbr2,
            reason: tr("không đo được ping, dùng BBRv2 mặc định", "no ping answers, BBRv2 by default").into(),
        })
    });
    apply_pick(choice, auto, generation)
}

/// [`Congestion::Auto`]'s quick measurement; `None` if no ping was answered.
fn quick_pick() -> Option<Pick> {
    pick_from_targets(&probe::ping_each(8, Duration::from_millis(100)).ok()?)
}

/// Measures again for [`Congestion::Auto`] after the network changed, and
/// switches only if another algorithm now fits. `None`: nothing changed, no
/// ping was answered (still offline), or the user asked for something else
/// meanwhile.
pub fn recheck_auto() -> Result<Option<Applied>> {
    let before = GENERATION.load(Ordering::SeqCst);
    let Some(pick) = quick_pick() else { return Ok(None) };
    if current_provider().as_deref() == pick.choice.provider() {
        return Ok(None);
    }
    // Taken in one step, so a switch-off during the pings is never undone.
    let generation = before + 1;
    if GENERATION.compare_exchange(before, generation, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return Ok(None);
    }
    apply_pick(Congestion::Auto, Some(pick), generation).map(|a| (!a.superseded).then_some(a))
}

fn apply_pick(choice: Congestion, auto: Option<Pick>, generation: u64) -> Result<Applied> {
    let _guard = lock();
    if GENERATION.load(Ordering::SeqCst) != generation {
        return Ok(Applied {
            provider: current_provider().unwrap_or_default(),
            bbr2_unsupported: false,
            auto_reason: None,
            superseded: true,
        });
    }
    ensure_backup()?;

    let wanted = auto.as_ref().map_or(choice, |p| p.choice).provider().unwrap_or("bbr2");
    let set = set_provider(wanted);
    let mut bbr2_unsupported = false;
    let mut provider = current_provider();
    if wanted == "bbr2" && provider.as_deref() != Some("bbr2") {
        bbr2_unsupported = true;
        set_provider("cubic")?;
        provider = current_provider();
    } else {
        // Say why netsh refused rather than that the value could not be read.
        set?;
    }
    let provider = provider.ok_or_else(|| {
        Error::new(tr("Không đọc lại được thuật toán TCP sau khi áp dụng.", "Could not read the TCP algorithm back after applying it."))
    })?;

    // Pacing helps BBRv2; it only gets in the way of the loss-based controllers.
    let _ = set_pacing(pacing_for(&provider));

    Ok(Applied { provider, bbr2_unsupported, auto_reason: auto.map(|p| p.reason), superseded: false })
}

fn pacing_for(provider: &str) -> &'static str {
    if provider == "bbr2" { "always" } else { "off" }
}

/// Saves the current settings before Yeager's first change. A damaged saved
/// copy is replaced. Returns whether it saved a new one.
fn ensure_backup() -> Result<bool> {
    if read_snapshot(&backup_path()).is_some() {
        return Ok(false);
    }
    let snapshot = Snapshot {
        provider: current_provider().unwrap_or_else(|| "cubic".into()),
        pacing: current_pacing().unwrap_or_else(|| "off".into()),
    };
    write_snapshot(&backup_path(), &snapshot)?;
    Ok(true)
}

/// Above this share of lost echoes the link counts as lossy...
const LOSSY: f64 = 0.02;
/// ...as long as at least this many were lost: one lost echo out of a few
/// dozen is chance, and public resolvers rate-limit ICMP.
const LOSSY_MIN: u32 = 2;
/// Above this jitter (ms) the link counts as unstable, e.g. Wi-Fi or 4G.
const JITTERY_MS: f64 = 10.0;
/// Above this median round trip (ms) the path counts as long.
const FAR_MS: u32 = 100;

/// [`pick_from_targets`] for a single set of pings.
pub fn pick_from_idle(stats: &LinkStats) -> Option<Pick> {
    pick_from_targets(std::slice::from_ref(stats))
}

/// A quick guess from idle pings, one [`LinkStats`] per target: BBRv2 for
/// lossy, unstable or long paths, where it holds throughput better than
/// loss-based CUBIC; CUBIC for a clean, short path, where the two perform
/// alike and CUBIC is Windows' own default.
///
/// A target that never answers is left out (ICMP blocked there, not lost on
/// the way). Jitter and round trip are taken from the steadiest and nearest
/// target, since one server slowing its ICMP replies is not the link.
/// `None` if no echo came back at all.
pub fn pick_from_targets(targets: &[LinkStats]) -> Option<Pick> {
    let answering: Vec<&LinkStats> = targets.iter().filter(|t| !t.rtts.is_empty()).collect();
    let median = answering.iter().filter_map(|t| t.median_ms()).min()?;
    let sent: u32 = answering.iter().map(|t| t.sent).sum();
    let lost: u32 = answering.iter().map(|t| t.sent.saturating_sub(t.rtts.len() as u32)).sum();
    let loss = if sent == 0 { 0.0 } else { lost as f64 / sent as f64 };
    let jitter = answering.iter().filter_map(|t| t.jitter_ms()).min_by(f64::total_cmp).unwrap_or(0.0);
    let measured = t!(
        "ping {median} ms, dao động {jitter:.0} ms, mất gói {:.0}%",
        "ping {median} ms, jitter {jitter:.0} ms, loss {:.0}%",
        loss * 100.0
    );
    let (choice, why) = if lost >= LOSSY_MIN && loss >= LOSSY {
        (Congestion::Bbr2, tr("mạng có mất gói", "packet loss"))
    } else if jitter >= JITTERY_MS {
        (Congestion::Bbr2, tr("độ trễ dao động mạnh", "unstable latency"))
    } else if median >= FAR_MS {
        (Congestion::Bbr2, tr("đường truyền xa", "long-distance link"))
    } else {
        (Congestion::Cubic, tr("mạng ổn định", "stable link"))
    };
    Some(Pick { choice, reason: format!("{why} ({measured})") })
}

/// One controller's result in [`diagnose`].
#[derive(Debug, Clone, PartialEq)]
pub struct Trial {
    pub choice: Congestion,
    /// The test uploads of every round, added up.
    pub upload: Transfer,
    pub idle: LinkStats,
    /// Pings sent while the uploads ran: latency under load (bufferbloat).
    pub loaded: LinkStats,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub trials: Vec<Trial>,
    /// The recommendation. Its reason ends with the bufferbloat grade.
    pub best: Pick,
    /// The network the test ran over, if Cloudflare could tell.
    pub isp: Option<probe::Isp>,
    /// How much latency rose while uploading with the recommended controller.
    pub bufferbloat: Option<Bufferbloat>,
}

/// A grade for how much latency rises while the link is busy, on the scale
/// common bufferbloat tests use. A or B: calls and games stay smooth during
/// a big upload; D or F: they stutter, and only the router can fix it (SQM,
/// or QoS that limits the upload a little below the line speed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

impl Grade {
    /// The grade for a rise of `ms` over the idle round trip.
    pub fn from_rise(ms: u32) -> Grade {
        match ms {
            0..=30 => Grade::A,
            31..=60 => Grade::B,
            61..=200 => Grade::C,
            201..=400 => Grade::D,
            _ => Grade::F,
        }
    }

    pub fn letter(self) -> &'static str {
        match self {
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::F => "F",
        }
    }
}

/// Latency idle and under load, and the grade for the difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bufferbloat {
    pub grade: Grade,
    pub idle_ms: u32,
    /// `None` when the pings during the upload mostly got no answer, which
    /// grades F: the queue was so full that echoes were dropped.
    pub loaded_ms: Option<u32>,
}

impl Bufferbloat {
    /// From one trial's idle and loaded pings; `None` without idle answers.
    pub fn of(trial: &Trial) -> Option<Bufferbloat> {
        let idle_ms = trial.idle.median_ms()?;
        let loaded = &trial.loaded;
        let loaded_ms = loaded.median_ms().filter(|_| loaded.loss() < 0.5);
        let grade = match loaded_ms {
            Some(ms) => Grade::from_rise(ms.saturating_sub(idle_ms)),
            None if loaded.sent >= 4 => Grade::F,
            None => return None,
        };
        Some(Bufferbloat { grade, idle_ms, loaded_ms })
    }

    /// One sentence for the user.
    pub fn describe(&self) -> String {
        let rise = match self.loaded_ms {
            Some(ms) => t!(
                "trễ tăng {} ms khi tải lên ({} → {ms} ms)",
                "latency rises {} ms while uploading ({} → {ms} ms)",
                ms.saturating_sub(self.idle_ms),
                self.idle_ms
            ),
            None => tr("gần như mất hết ping khi tải lên", "pings were mostly lost while uploading").into(),
        };
        let advice = if self.grade >= Grade::C {
            tr(
                "; bật SQM hoặc QoS trên router (giới hạn tải lên thấp hơn tốc độ gói cước một chút) sẽ giảm giật",
                "; turning on SQM or QoS on the router (upload capped a little below the plan's speed) reduces the lag",
            )
        } else {
            ""
        };
        t!("Bufferbloat hạng {}: {rise}{advice}", "Bufferbloat grade {}: {rise}{advice}", self.grade.letter())
    }
}

/// Each test upload aims at about this long.
const TEST_TIME: Duration = Duration::from_secs(5);
/// Test uploads stay between these sizes.
const TEST_MIN_BYTES: u64 = 2_000_000;
const TEST_MAX_BYTES: u64 = 15_000_000;
/// Rounds over all controllers, the second in reverse order, so neither the
/// first nor the last slot favours one controller.
const ROUNDS: usize = 2;
/// What [`diagnose`] compares, in the order of the first round.
const ORDER: [Congestion; 3] = [Congestion::Cubic, Congestion::Ctcp, Congestion::Bbr2];

/// Compares CUBIC, CTCP and BBRv2 (if this Windows has it) by uploading, since
/// a congestion controller only paces what this PC sends; a download is paced
/// by the server. Pings run alongside each upload to catch latency under
/// load. Two rounds, the second in reverse order. Leaves the settings as it
/// found them; the caller applies the recommendation if the user wants it.
/// Takes about 40 s and up to ~90 MB of upload; [`cancel_diagnose`] stops it.
pub fn diagnose(progress: impl Fn(f32, String)) -> Result<Report> {
    CANCEL.store(false, Ordering::SeqCst);
    let _guard = lock();
    let saved_now = ensure_backup()?;
    let before = (current_provider(), current_pacing());

    let result = run_trials(&progress);

    let mut put_back = before.0.is_some();
    if let Some(provider) = &before.0 {
        put_back &= set_provider(provider).is_ok();
    }
    if let Some(pacing) = &before.1 {
        let _ = set_pacing(pacing);
    }
    // TCP tuning was off: the copy saved for this test is not Yeager's
    // change to undo later, and could undo a change the user makes later.
    if saved_now && put_back {
        let _ = std::fs::remove_file(backup_path());
    }
    result
}

fn run_trials(progress: &impl Fn(f32, String)) -> Result<Report> {
    let cancelled = || CANCEL.load(Ordering::Relaxed);
    // Getting ready counts as one part, and so does every upload.
    let part = 1.0 / (1 + ROUNDS * ORDER.len()) as f32;
    let mut done = 1;
    let check = || if cancelled() { Err(probe::cancelled()) } else { Ok(()) };

    progress(0.0, tr("Đang xác định nhà mạng…", "Detecting the ISP…").into());
    let isp = probe::isp().ok(); // also warms DNS and the route
    check()?;
    progress(0.3 * part, tr("Đang đo độ trễ khi rảnh…", "Measuring idle latency…").into());
    let idle = probe::ping_all(10, Duration::from_millis(100)).unwrap_or_default();
    check()?;
    progress(0.6 * part, tr("Đang khởi động phép đo…", "Starting the test…").into());
    let size = match probe::upload(1_000_000, Duration::from_secs(3), &CANCEL) {
        Ok(warm) => test_size(warm.mbps()),
        Err(_) => TEST_MIN_BYTES * 2,
    };

    let mut results: Vec<(Congestion, Vec<Transfer>, LinkStats)> = Vec::new();
    let mut missing: Vec<Congestion> = Vec::new();
    let mut last_error = None;
    for round in 0..ROUNDS {
        let mut sequence = ORDER;
        if round % 2 == 1 {
            sequence.reverse();
        }
        for choice in sequence {
            check()?;
            let at = done as f32 * part;
            done += 1;
            if missing.contains(&choice) {
                continue;
            }
            let provider = choice.provider().unwrap_or("cubic");
            if set_provider(provider).is_err() || current_provider().as_deref() != Some(provider) {
                missing.push(choice); // e.g. BBRv2 missing on this Windows
                continue;
            }
            let _ = set_pacing(pacing_for(provider));

            progress(at, t!(
                "Đang đo {} (lượt {}/{}): tải lên…",
                "Testing {} (round {}/{}): upload…",
                choice.label(),
                round + 1,
                ROUNDS
            ));
            let stop = AtomicBool::new(false);
            let (upload, loaded) = std::thread::scope(|s| {
                let pings = s.spawn(|| {
                    probe::ping(probe::PING_TARGETS[0].into(), u32::MAX, Duration::from_millis(200), &stop)
                });
                let upload = probe::upload(size, TEST_TIME, &CANCEL);
                stop.store(true, Ordering::Relaxed);
                let loaded = pings.join().ok().and_then(|r| r.ok()).unwrap_or_default();
                (upload, loaded)
            });
            check()?;
            let entry = match results.iter_mut().find(|(c, ..)| *c == choice) {
                Some(entry) => entry,
                None => {
                    results.push((choice, Vec::new(), LinkStats::default()));
                    results.last_mut().expect("just pushed")
                }
            };
            entry.2 = std::mem::take(&mut entry.2).merge(loaded);
            match upload {
                Ok(t) => entry.1.push(t),
                // One failed run does not sink the whole test.
                Err(e) => last_error = Some(e),
            }
        }
    }

    let trials: Vec<Trial> = results
        .into_iter()
        .filter(|(_, uploads, _)| !uploads.is_empty())
        .map(|(choice, uploads, loaded)| Trial {
            choice,
            upload: uploads.iter().fold(Transfer { bytes: 0, elapsed: Duration::ZERO }, |a, t| Transfer {
                bytes: a.bytes + t.bytes,
                elapsed: a.elapsed + t.elapsed,
            }),
            idle: idle.clone(),
            loaded,
        })
        .collect();
    let mut best = pick_best(&trials).ok_or_else(|| {
        last_error.unwrap_or_else(|| Error::new(tr("Không đo được thuật toán nào.", "No algorithm could be measured.")))
    })?;
    let bufferbloat = trials.iter().find(|t| t.choice == best.choice).and_then(Bufferbloat::of);
    if let Some(b) = &bufferbloat {
        // Shown as is today; a grade badge in the window can use `bufferbloat`.
        best.reason = format!("{}. {}.", best.reason, b.describe());
    }
    Ok(Report { trials, best, isp, bufferbloat })
}

/// Bytes for one test upload: about [`TEST_TIME`] at the warm-up speed.
fn test_size(warm_mbps: f64) -> u64 {
    let bytes = warm_mbps * 1_000_000.0 / 8.0 * TEST_TIME.as_secs_f64();
    (bytes as u64).clamp(TEST_MIN_BYTES, TEST_MAX_BYTES)
}

/// The fastest trial, unless another is nearly as fast (within 10%) with
/// clearly lower latency under load (20% or more).
pub fn pick_best(trials: &[Trial]) -> Option<Pick> {
    let mut sorted: Vec<&Trial> = trials.iter().filter(|t| t.upload.mbps() > 0.0).collect();
    sorted.sort_by(|a, b| b.upload.mbps().total_cmp(&a.upload.mbps()));
    let fastest = *sorted.first()?;
    let lag = |t: &Trial| t.loaded.median_ms().or(t.idle.median_ms());
    let calmer = sorted.iter().skip(1).find(|t| {
        t.upload.mbps() >= fastest.upload.mbps() * 0.9
            && matches!((lag(t), lag(fastest)), (Some(a), Some(b)) if (a as f64) <= b as f64 * 0.8)
    });
    let describe = |t: &Trial| {
        let lag = lag(t).map_or("?".into(), |ms| format!("{ms} ms"));
        t!(
            "{} tải lên {:.0} Mbps, trễ khi tải {lag}",
            "{} {:.0} Mbps up, {lag} under load",
            t.choice.label(),
            t.upload.mbps()
        )
    };
    Some(match calmer {
        Some(t) => Pick {
            choice: t.choice,
            reason: t!(
                "tốc độ gần bằng nhưng trễ thấp hơn: {} so với {}",
                "nearly as fast with lower latency: {} against {}",
                describe(t),
                describe(fastest)
            ),
        },
        None if sorted.len() > 1 => Pick {
            choice: fastest.choice,
            reason: t!("nhanh nhất: {} so với {}", "fastest: {} against {}", describe(fastest), describe(sorted[1])),
        },
        None => Pick { choice: fastest.choice, reason: t!("chỉ đo được {}", "only measured {}", describe(fastest)) },
    })
}

/// Puts back the settings saved before Yeager's first change. Does nothing if
/// Yeager has not changed anything. Returns whether something was restored.
pub fn restore() -> Result<bool> {
    next_generation();
    let _guard = lock();
    let path = backup_path();
    let Some(snapshot) = read_snapshot(&path) else {
        let _ = std::fs::remove_file(&path);
        return Ok(false);
    };
    set_provider(&snapshot.provider)?;
    let _ = set_pacing(&snapshot.pacing);
    let _ = std::fs::remove_file(&path);
    Ok(true)
}

/// Puts Windows' own defaults back (CUBIC, no pacing), whatever was set before
/// Yeager, and forgets the saved snapshot so nothing is restored over it later.
pub fn reset_defaults() -> Result<()> {
    next_generation();
    let _guard = lock();
    set_provider("cubic")?;
    let _ = set_pacing("off");
    let _ = std::fs::remove_file(backup_path());
    Ok(())
}

fn set_provider(provider: &str) -> Result<()> {
    process::run(
        &system_tool("netsh"),
        &["int", "tcp", "set", "supplemental", "template=internet", &format!("congestionprovider={provider}")],
    )
    .map(|_| ())
}

fn set_pacing(profile: &str) -> Result<()> {
    process::run(&system_tool("netsh"), &["int", "tcp", "set", "global", &format!("pacingprofile={profile}")]).map(|_| ())
}

/// The full path of a Windows tool in System32, so an elevated Yeager never
/// runs a look-alike `netsh.exe` placed next to its own exe (Windows looks in
/// the program's folder before System32 for a bare name).
pub(crate) fn system_tool(name: &str) -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buf = [0u16; 260];
        // SAFETY: `buf` holds the number of UTF-16 units passed.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len > 0 && len < buf.len() {
            return format!(r"{}\{name}.exe", String::from_utf16_lossy(&buf[..len]));
        }
        format!(r"C:\Windows\System32\{name}.exe")
    }
    #[cfg(not(windows))]
    {
        name.to_string()
    }
}

fn backup_path() -> PathBuf {
    config::dir().join("tcp-backup.json")
}

fn write_snapshot(path: &Path, snapshot: &Snapshot) -> Result<()> {
    let json = serde_json::to_string(snapshot).map_err(|e| Error::new(e.to_string()))?;
    config::write_atomic(path, json.as_bytes())?;
    Ok(())
}

/// The saved snapshot, if it exists and holds values `netsh` accepts.
fn read_snapshot(path: &Path) -> Option<Snapshot> {
    let snapshot: Snapshot = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    (PROVIDERS.contains(&snapshot.provider.as_str()) && PACING.contains(&snapshot.pacing.as_str()))
        .then_some(snapshot)
}

const TASK_NAME: &str = "Yeager";
/// Given by the logon task: Yeager starts in the tray, without its window.
pub const TRAY_ARG: &str = "--tray";

/// Registers or removes a logon scheduled task so the elevated app can start at
/// login (a plain Run key cannot elevate at boot).
///
/// The task runs with full rights and no prompt, so it is only created for an
/// exe in a folder that needs administrator rights to change (Program Files,
/// where the installer puts Yeager). Pointed at a portable copy in a folder
/// the user can write, any program could swap the exe and get admin rights
/// at the next sign-in.
pub fn set_launch_at_login(enabled: bool, exe: &PathBuf) -> Result<()> {
    let schtasks = system_tool("schtasks");
    if !enabled {
        let _ = process::run(&schtasks, &["/Delete", "/TN", TASK_NAME, "/F"]);
        return Ok(());
    }
    if !in_protected_folder(exe, &protected_folders()) {
        return Err(Error::new(tr(
            "Chỉ bật được khởi động cùng Windows khi Yeager được cài bằng bộ cài (trong Program Files). Bản portable không bật được để tránh bị chiếm quyền admin.",
            "Start with Windows needs Yeager installed with the installer (in Program Files). The portable copy cannot use it, so no other program can take its admin rights.",
        )));
    }
    let exe = exe.to_string_lossy();
    process::run(
        &schtasks,
        &["/Create", "/TN", TASK_NAME, "/TR", &format!("\"{exe}\" {TRAY_ARG}"), "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"],
    )
    .map(|_| ())
    .map_err(|e| Error::new(t!("Không đặt được khởi động cùng Windows: {e}", "Could not set up start with Windows: {e}")))
}

/// Program Files folders, which only administrators can change.
fn protected_folders() -> Vec<PathBuf> {
    ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain([PathBuf::from(r"C:\Program Files"), PathBuf::from(r"C:\Program Files (x86)")])
        .collect()
}

/// Whether `exe` sits under one of `folders`, compared case-insensitively
/// component by component (so `C:\Program Files Evil` does not count).
fn in_protected_folder(exe: &Path, folders: &[PathBuf]) -> bool {
    let lower = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let exe = lower(exe);
    let has_parent_dir = exe.iter().any(|c| c == "..");
    !has_parent_dir
        && folders.iter().any(|folder| {
            let folder = lower(folder);
            !folder.is_empty() && exe.len() > folder.len() && exe.starts_with(&folder)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUPPLEMENTAL_EN: &str = "\
The TCP global default template is internet

TCP Supplemental Parameters
----------------------------------------------
Minimum RTO (msec)                  : 300
Initial Congestion Window (MSS)     : 10
Congestion Control Provider         : BBR2
Enable Congestion Window Restart    : disabled
Delayed Ack Timeout (msec)          : 40
";

    const SUPPLEMENTAL_DE: &str = "\
TCP-Zusatzparameter
----------------------------------------------
Minimales RTO (ms)                       : 300
Anfängliches Überlastungsfenster (MSS)   : 4
Überlastungssteuerungsanbieter           : cubic
Überlastungsfensterneustart aktivieren   : deaktiviert
";

    const GLOBAL_EN: &str = "\
Receive-Side Scaling State          : enabled
Receive Window Auto-Tuning Level    : normal
ECN Capability                      : disabled
Pacing Profile                      : off
";

    #[test]
    fn reads_provider_in_any_language() {
        assert_eq!(find_value(SUPPLEMENTAL_EN, &PROVIDERS).as_deref(), Some("bbr2"));
        assert_eq!(find_value(SUPPLEMENTAL_DE, &PROVIDERS).as_deref(), Some("cubic"));
        assert_eq!(find_value("", &PROVIDERS), None);
    }

    #[test]
    fn reads_pacing() {
        assert_eq!(find_value(GLOBAL_EN, &PACING).as_deref(), Some("off"));
        assert_eq!(find_value(SUPPLEMENTAL_EN, &PACING), None);
    }

    fn trial(choice: Congestion, mbps: u64, lag_ms: u32) -> Trial {
        Trial {
            choice,
            upload: Transfer { bytes: mbps * 1_000_000 / 8, elapsed: Duration::from_secs(1) },
            idle: LinkStats::default(),
            loaded: LinkStats { sent: 3, rtts: vec![lag_ms; 3] },
        }
    }

    #[test]
    fn picks_from_idle_pings() {
        let clean = LinkStats { sent: 16, rtts: vec![20; 16] };
        assert_eq!(pick_from_idle(&clean).unwrap().choice, Congestion::Cubic);
        // One lost echo is chance; two or more out of a few dozen is loss.
        let one_lost = LinkStats { sent: 16, rtts: vec![20; 15] };
        assert_eq!(pick_from_idle(&one_lost).unwrap().choice, Congestion::Cubic);
        let lossy = LinkStats { sent: 16, rtts: vec![20; 14] };
        assert_eq!(pick_from_idle(&lossy).unwrap().choice, Congestion::Bbr2);
        let jittery = LinkStats { sent: 4, rtts: vec![20, 60, 20, 60] };
        assert_eq!(pick_from_idle(&jittery).unwrap().choice, Congestion::Bbr2);
        let far = LinkStats { sent: 4, rtts: vec![180; 4] };
        assert_eq!(pick_from_idle(&far).unwrap().choice, Congestion::Bbr2);
        assert_eq!(pick_from_idle(&LinkStats { sent: 8, rtts: vec![] }), None);
    }

    #[test]
    fn picks_from_each_target() {
        // A target that never answers blocks ICMP; it is not packet loss.
        let silent = LinkStats { sent: 8, rtts: vec![] };
        let clean = LinkStats { sent: 8, rtts: vec![20; 8] };
        assert_eq!(pick_from_targets(&[clean.clone(), silent]).unwrap().choice, Congestion::Cubic);
        // One target slow to answer ICMP does not make the link jittery.
        let choppy = LinkStats { sent: 8, rtts: vec![30, 90, 30, 90, 30, 90, 30, 90] };
        assert_eq!(pick_from_targets(&[clean.clone(), choppy.clone()]).unwrap().choice, Congestion::Cubic);
        assert_eq!(pick_from_targets(&[choppy.clone(), choppy]).unwrap().choice, Congestion::Bbr2);
        // Merging two targets used to read the step between them as jitter.
        let far_and_near = [LinkStats { sent: 8, rtts: vec![5; 8] }, LinkStats { sent: 8, rtts: vec![40; 8] }];
        assert_eq!(pick_from_targets(&far_and_near).unwrap().choice, Congestion::Cubic);
        assert_eq!(pick_from_targets(&[]), None);
    }

    #[test]
    fn grades_bufferbloat() {
        assert_eq!(Grade::from_rise(5), Grade::A);
        assert_eq!(Grade::from_rise(45), Grade::B);
        assert_eq!(Grade::from_rise(150), Grade::C);
        assert_eq!(Grade::from_rise(300), Grade::D);
        assert_eq!(Grade::from_rise(900), Grade::F);

        let mut t = trial(Congestion::Bbr2, 50, 65);
        t.idle = LinkStats { sent: 10, rtts: vec![20; 10] };
        let b = Bufferbloat::of(&t).unwrap();
        assert_eq!((b.grade, b.idle_ms, b.loaded_ms), (Grade::B, 20, Some(65)));
        // Echoes swallowed by a full queue are the worst case, not unknown.
        t.loaded = LinkStats { sent: 20, rtts: vec![300; 3] };
        assert_eq!(Bufferbloat::of(&t).unwrap().grade, Grade::F);
        // Nothing to compare with.
        t.idle = LinkStats::default();
        assert_eq!(Bufferbloat::of(&t), None);
    }

    #[test]
    fn sizes_test_uploads() {
        assert_eq!(test_size(0.0), TEST_MIN_BYTES);
        assert_eq!(test_size(10.0), 6_250_000);
        assert_eq!(test_size(1000.0), TEST_MAX_BYTES);
    }

    #[test]
    fn logon_task_only_from_protected_folders() {
        let pf = PathBuf::from("C:").join("Program Files");
        let folders = [pf.clone()];
        assert!(in_protected_folder(&pf.join("Yeager").join("Yeager.exe"), &folders));
        assert!(in_protected_folder(&PathBuf::from("c:").join("PROGRAM FILES").join("Yeager").join("y.exe"), &folders));
        assert!(!in_protected_folder(&PathBuf::from("C:").join("Program Files Evil").join("y.exe"), &folders));
        assert!(!in_protected_folder(&PathBuf::from("C:").join("Users").join("me").join("Downloads").join("y.exe"), &folders));
        assert!(!in_protected_folder(&pf.join("..").join("Users").join("y.exe"), &folders));
        assert!(!in_protected_folder(&pf, &folders));
    }

    #[test]
    fn picks_best_trial() {
        // Clearly faster wins.
        let t = [trial(Congestion::Cubic, 50, 40), trial(Congestion::Bbr2, 80, 40)];
        assert_eq!(pick_best(&t).unwrap().choice, Congestion::Bbr2);
        // Nearly as fast with much lower latency under load wins.
        let t = [trial(Congestion::Cubic, 100, 200), trial(Congestion::Bbr2, 95, 50)];
        assert_eq!(pick_best(&t).unwrap().choice, Congestion::Bbr2);
        // Nearly as fast but no calmer: the fastest stays.
        let t = [trial(Congestion::Cubic, 100, 50), trial(Congestion::Bbr2, 95, 48)];
        assert_eq!(pick_best(&t).unwrap().choice, Congestion::Cubic);
        assert_eq!(pick_best(&[]), None);
    }

    #[test]
    fn snapshot_round_trips_and_rejects_junk() {
        let dir = std::env::temp_dir().join(format!("erwin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tcp-backup.json");

        let snapshot = Snapshot { provider: "cubic".into(), pacing: "off".into() };
        write_snapshot(&path, &snapshot).unwrap();
        assert_eq!(read_snapshot(&path), Some(snapshot));

        std::fs::write(&path, r#"{"provider":"cubic & calc","pacing":"off"}"#).unwrap();
        assert_eq!(read_snapshot(&path), None);

        let _ = std::fs::remove_dir_all(dir);
    }
}
