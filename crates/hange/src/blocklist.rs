//! Blocks ads, trackers and (optionally) malicious domains in the local DNS
//! stub, with HaGeZi's DNS blocklists (<https://github.com/hagezi/dns-blocklists>,
//! GPL-3.0).
//!
//! The lists are downloaded to this PC, never shipped with Yeager: the user
//! picks one of the main lists, and a background thread keeps it at most a
//! day old. The list on disk is loaded first, so blocking works from the
//! first query after start; a failed download keeps the copy in use.
//!
//! Only public names are checked (the stub skips LAN, mesh and localhost
//! routes). A blocked A query gets `0.0.0.0`, AAAA gets `::`, anything else
//! an empty NOERROR, so apps give up at once instead of waiting.
//!
//! Files, under `%LOCALAPPDATA%\Yeager\blocklists\`:
//! - `<list>.txt`: the downloaded list (HaGeZi "wildcard domains" format:
//!   one domain per line, which also covers its subdomains);
//! - `meta.json`: validators and counts per list;
//! - `allow.txt`: domains the user never wants blocked, one per line.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// One of HaGeZi's main lists the user can pick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListInfo {
    /// File stem in HaGeZi's repository, also the value saved in the config.
    pub id: &'static str,
    pub label_vi: &'static str,
    pub label_en: &'static str,
}

/// The lists offered, mildest first. The UI's index is the position here.
pub const LISTS: [ListInfo; 8] = [
    ListInfo {
        id: "light",
        label_vi: "Nhẹ",
        label_en: "Light",
    },
    ListInfo {
        id: "multi",
        label_vi: "Cân bằng",
        label_en: "Normal",
    },
    ListInfo {
        id: "pro.mini",
        label_vi: "Pro rút gọn",
        label_en: "Pro mini",
    },
    ListInfo {
        id: "pro",
        label_vi: "Pro",
        label_en: "Pro",
    },
    ListInfo {
        id: "pro.plus.mini",
        label_vi: "Pro++ rút gọn",
        label_en: "Pro++ mini",
    },
    ListInfo {
        id: "pro.plus",
        label_vi: "Pro++",
        label_en: "Pro++",
    },
    ListInfo {
        id: "ultimate.mini",
        label_vi: "Ultimate rút gọn",
        label_en: "Ultimate mini",
    },
    ListInfo {
        id: "ultimate",
        label_vi: "Ultimate",
        label_en: "Ultimate",
    },
];

/// The list picked when none is saved.
pub const DEFAULT_LIST: &str = "pro";

/// HaGeZi's Threat Intelligence Feeds, mini edition: malware, phishing and
/// scam domains, merged with the main list when the user turns it on.
pub const TIF_LIST: &str = "tif.mini";

/// A list is downloaded again once it is this old.
const REFRESH_AFTER: Duration = Duration::from_secs(24 * 60 * 60);
/// After a failed download, the next try waits this long.
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
/// A network just joined gets this long to settle before the retry.
const AFTER_JOINING: Duration = Duration::from_secs(10);
/// How often the background thread looks at the clock and `allow.txt`.
const TICK: Duration = Duration::from_secs(60);
/// Larger downloads are refused (the biggest list offered is about 5.5 MB).
const MAX_BYTES: usize = 30 * 1024 * 1024;
/// A file with fewer domains is taken for a broken download.
const MIN_ENTRIES: usize = 1_000;
/// TTL of a blocked answer.
pub const BLOCKED_TTL: u32 = 300;

/// Where each list can be downloaded from, tried in order. jsDelivr serves
/// GitHub's copy from a CDN; Codeberg is HaGeZi's own mirror for when GitHub
/// is out of reach.
pub fn sources(list: &str) -> [String; 3] {
    [
        format!(
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/{list}-onlydomains.txt"
        ),
        format!(
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{list}-onlydomains.txt"
        ),
        format!(
            "https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/wildcard/{list}-onlydomains.txt"
        ),
    ]
}

/// Names that are never blocked, whatever a list says: where the lists and
/// Yeager's own updates come from, and every DoH provider Yeager can use.
fn always_allowed() -> Vec<String> {
    let mut names: Vec<String> = [
        "cdn.jsdelivr.net",
        "raw.githubusercontent.com",
        "codeberg.org",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "gitlab.com",
        "speed.cloudflare.com",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    names.extend(
        common::DohProvider::ALL
            .iter()
            .chain(&[common::DohProvider::Custom])
            .map(|p| p.server_name().to_string()),
    );
    names
}

/// What the user picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    /// One of [`LISTS`]' ids; anything else means [`DEFAULT_LIST`].
    pub list: String,
    pub tif: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            list: DEFAULT_LIST.to_string(),
            tif: false,
        }
    }
}

impl Settings {
    fn lists(&self) -> Vec<&'static str> {
        let main = LISTS
            .iter()
            .find(|l| l.id == self.list)
            .map_or(DEFAULT_LIST, |l| l.id);
        let mut out = vec![main];
        if self.tif {
            out.push(TIF_LIST);
        }
        out
    }
}

/// Where things stand, for the app to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub enabled: bool,
    /// A download is running.
    pub busy: bool,
    /// Domains in the lists in use (main list plus TIF when on).
    pub entries: usize,
    /// When the oldest list in use was downloaded, in seconds since 1970.
    pub updated_at: Option<u64>,
    /// HaGeZi's version line of the main list, such as `2026.1215.1102.33`.
    pub version: Option<String>,
    /// Why the last download failed, if it did; the lists in use stay.
    pub error: Option<String>,
    /// Queries answered as blocked since Yeager started.
    pub blocked_session: u64,
    /// Queries answered as blocked today (local midnight on Windows, UTC
    /// elsewhere).
    pub blocked_today: u64,
}

// ---- Matching ----

/// FNV-1a over the lowercase bytes of a domain without its final dot.
fn hash_name(name: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in name {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The values are already hashes: use them as they are.
#[derive(Default)]
struct PassThrough(u64);

impl Hasher for PassThrough {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 << 8) | b as u64;
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

type NameSet = HashSet<u64, BuildHasherDefault<PassThrough>>;

/// Lists merged in memory: about 10 bytes per domain.
#[derive(Default)]
pub struct Blocklist {
    blocked: NameSet,
    allowed: NameSet,
}

impl Blocklist {
    pub fn len(&self) -> usize {
        self.blocked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocked.is_empty()
    }

    fn add(set: &mut NameSet, domain: &str) {
        let d = domain.trim().trim_end_matches('.');
        let d = d.strip_prefix("*.").unwrap_or(d);
        if !d.is_empty()
            && d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            set.insert(hash_name(d.as_bytes()));
        }
    }

    pub fn block(&mut self, domain: &str) {
        Self::add(&mut self.blocked, domain);
    }

    pub fn allow(&mut self, domain: &str) {
        Self::add(&mut self.allowed, domain);
    }

    /// Whether an answer for `name` that leads through `targets` is blocked.
    fn blocks_targets(&self, name: &str, mut targets: impl Iterator<Item = String>) -> bool {
        !self.allows(name) && targets.any(|t| self.blocks(&t))
    }

    /// True if `name` or any domain above it is allowed.
    fn allows(&self, name: &str) -> bool {
        let mut rest = name.trim_end_matches('.');
        loop {
            if self.allowed.contains(&hash_name(rest.as_bytes())) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, above)) => rest = above,
                None => return false,
            }
        }
    }

    /// True if `name` or any domain above it is listed, and neither it nor
    /// any domain above it is allowed.
    pub fn blocks(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').as_bytes();
        if name.is_empty() || self.blocked.is_empty() {
            return false;
        }
        let mut listed = false;
        let mut start = 0;
        loop {
            let h = hash_name(&name[start..]);
            if self.allowed.contains(&h) {
                return false;
            }
            listed |= self.blocked.contains(&h);
            match name[start..].iter().position(|&b| b == b'.') {
                Some(dot) => start += dot + 1,
                None => return listed,
            }
        }
    }
}

/// A list file checked and read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub domains: Vec<String>,
    pub version: Option<String>,
}

/// Reads a HaGeZi list. Refuses anything without HaGeZi's title line or
/// with too few domains, so an error page or a cut-off file never replaces
/// a good list.
pub fn parse_list(text: &str) -> Result<Parsed, String> {
    let mut hagezi = false;
    let mut version = None;
    let mut domains = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(comment) = line.strip_prefix('#') {
            let c = comment.trim();
            if c.starts_with("Title:") && c.contains("HaGeZi") {
                hagezi = true;
            } else if let Some(v) = c.strip_prefix("Version:") {
                version = Some(v.trim().to_string());
            }
            continue;
        }
        if !line.is_empty() {
            domains.push(line.to_ascii_lowercase());
        }
    }
    if !hagezi {
        return Err("not a HaGeZi list".into());
    }
    if domains.len() < MIN_ENTRIES {
        return Err(format!("only {} domains", domains.len()));
    }
    Ok(Parsed { domains, version })
}

/// The user's allow list: one domain per line, `#` starts a comment.
pub fn parse_allow(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| {
            l.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|l| !l.is_empty())
        .collect()
}

// ---- Storage ----

/// What is kept about one downloaded list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListMeta {
    /// The URL the validators belong to.
    pub source: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub version: Option<String>,
    pub entries: usize,
    /// Last successful download or "not modified" answer, seconds since 1970.
    pub fetched_at: u64,
}

type Meta = HashMap<String, ListMeta>;

/// `%LOCALAPPDATA%\Yeager\blocklists`.
pub fn dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Yeager")
        .join("blocklists")
}

/// The allow list the user edits; created with a short explanation if
/// missing.
pub fn allow_path() -> PathBuf {
    let path = dir().join("allow.txt");
    if !path.exists() {
        let _ = std::fs::create_dir_all(dir());
        let _ = std::fs::write(
            &path,
            "# Tên miền không bao giờ bị chặn, mỗi dòng một tên (gồm cả tên miền con).\r\n\
             # Domains never blocked, one per line (subdomains included).\r\n\
             # example.com\r\n",
        );
    }
    path
}

fn read_meta(dir: &Path) -> Meta {
    std::fs::read(dir.join("meta.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn write_meta(dir: &Path, meta: &Meta) {
    if let Ok(bytes) = serde_json::to_vec_pretty(meta) {
        let _ = write_atomic(&dir.join("meta.json"), &bytes);
    }
}

fn list_path(dir: &Path, list: &str) -> PathBuf {
    dir.join(format!("{list}.txt"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---- Downloading ----

/// The answer to a conditional GET.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    NotModified,
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

/// A conditional HTTPS GET: `(url, etag, last_modified, max_bytes)`.
pub type FetchFn<'a> =
    &'a dyn Fn(&str, Option<&str>, Option<&str>, usize) -> Result<Fetched, String>;

/// Brings one list on disk up to date, trying each source in turn. Returns
/// true if the file changed. On failure the file on disk is untouched.
pub fn refresh_list(
    dir: &Path,
    list: &str,
    meta: &mut Meta,
    fetch: FetchFn,
) -> Result<bool, String> {
    let have_file = list_path(dir, list).exists();
    let mut last_error = String::from("no source");
    for url in sources(list) {
        let old = meta.get(list).filter(|m| m.source == url && have_file);
        let (etag, modified) = (
            old.and_then(|m| m.etag.as_deref()),
            old.and_then(|m| m.last_modified.as_deref()),
        );
        match fetch(&url, etag, modified, MAX_BYTES) {
            Ok(Fetched::NotModified) if old.is_some() => {
                if let Some(m) = meta.get_mut(list) {
                    m.fetched_at = now_secs();
                }
                return Ok(false);
            }
            Ok(Fetched::NotModified) => last_error = format!("{url}: 304 without a copy"),
            Ok(Fetched::Body {
                bytes,
                etag,
                last_modified,
            }) => {
                let text = match String::from_utf8(bytes) {
                    Ok(t) => t,
                    Err(_) => {
                        last_error = format!("{url}: not text");
                        continue;
                    }
                };
                match parse_list(&text) {
                    Ok(parsed) => {
                        write_atomic(&list_path(dir, list), text.as_bytes())
                            .map_err(|e| e.to_string())?;
                        meta.insert(
                            list.to_string(),
                            ListMeta {
                                source: url,
                                etag,
                                last_modified,
                                version: parsed.version,
                                entries: parsed.domains.len(),
                                fetched_at: now_secs(),
                            },
                        );
                        return Ok(true);
                    }
                    Err(e) => last_error = format!("{url}: {e}"),
                }
            }
            Err(e) => last_error = format!("{url}: {e}"),
        }
    }
    Err(last_error)
}

/// What [`load`] found on disk.
#[derive(Default)]
pub struct Loaded {
    /// The merged list, or `None` if no list in use could be read.
    pub list: Option<Blocklist>,
    /// Lists in use that are missing or unreadable, with the reason.
    pub bad: Vec<(&'static str, String)>,
}

/// Builds the merged list from what is on disk. A list that is missing or
/// broken is left out and named in `bad`, so one bad file never turns off
/// the blocking that the other list still gives.
pub fn load(dir: &Path, settings: &Settings, allow_file: Option<&Path>) -> Loaded {
    let mut out = Blocklist::default();
    let mut bad = Vec::new();
    let mut any = false;
    for list in settings.lists() {
        let parsed = std::fs::read_to_string(list_path(dir, list))
            .map_err(|e| e.to_string())
            .and_then(|text| parse_list(&text));
        match parsed {
            Ok(parsed) => {
                any = true;
                out.blocked.reserve(parsed.domains.len());
                for d in &parsed.domains {
                    out.block(d);
                }
            }
            Err(e) => bad.push((list, e)),
        }
    }
    if !any {
        return Loaded { list: None, bad };
    }
    for name in always_allowed() {
        out.allow(&name);
    }
    if let Some(text) = allow_file.and_then(|p| std::fs::read_to_string(p).ok()) {
        for name in parse_allow(&text) {
            out.allow(&name);
        }
    }
    Loaded {
        list: Some(out),
        bad,
    }
}

// ---- Shared state ----

static ACTIVE: RwLock<Option<Arc<Blocklist>>> = RwLock::new(None);
static ENABLED: AtomicBool = AtomicBool::new(false);
static BLOCKED_SESSION: AtomicU64 = AtomicU64::new(0);
/// (day number, count) for "blocked today".
static BLOCKED_TODAY: Mutex<(u64, u64)> = Mutex::new((0, 0));
static STATUS: Mutex<Option<Status>> = Mutex::new(None);
static WORKER: Mutex<Option<Sender<Wake>>> = Mutex::new(None);

enum Wake {
    Settings(Settings),
    UpdateNow,
    NetworkChanged,
}

fn set_active(list: Option<Blocklist>) {
    let gone = list.is_none();
    let before = std::mem::replace(&mut *ACTIVE.write().unwrap_or_else(|e| e.into_inner()), list.map(Arc::new));
    // Windows keeps a blocked answer for BLOCKED_TTL: drop it, so a site just
    // unblocked opens at once.
    if !(gone && before.is_none()) {
        crate::system::flush_cache();
    }
}

/// True if the stub should answer `name` as blocked. Counts the block.
pub fn check(name: &str) -> bool {
    if !ENABLED.load(Ordering::Relaxed) {
        return false;
    }
    let list = ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone();
    let blocked = list.is_some_and(|l| l.blocks(name));
    if blocked {
        count_block(name);
    }
    blocked
}

/// True if the answer for `name` leads through a listed host (`targets`, its
/// CNAMEs): the way trackers hide behind a name of the site itself. Allowing
/// `name` allows what it leads to. Counts the block.
pub fn check_targets(name: &str, targets: impl Iterator<Item = String>) -> bool {
    if !ENABLED.load(Ordering::Relaxed) {
        return false;
    }
    let list = ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone();
    let blocked = list.is_some_and(|l| l.blocks_targets(name, targets));
    if blocked {
        count_block(name);
    }
    blocked
}

/// A name that was blocked lately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    pub name: String,
    pub count: u32,
    pub last: Instant,
}

/// Newest first. In memory only: it is a trace of what the user visits, so
/// it is never written down and goes when Yeager closes.
static RECENT: Mutex<VecDeque<Recent>> = Mutex::new(VecDeque::new());
const MAX_RECENT: usize = 100;

fn note_recent(list: &mut VecDeque<Recent>, name: &str) {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let known = list.iter().position(|r| r.name == name).and_then(|i| list.remove(i));
    list.push_front(Recent {
        count: known.map_or(0, |r| r.count).saturating_add(1),
        name,
        last: Instant::now(),
    });
    list.truncate(MAX_RECENT);
}

/// The names blocked lately, newest first, without those allowed since.
pub fn recent() -> Vec<Recent> {
    let list = ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone();
    RECENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|r| list.as_ref().is_none_or(|l| !l.allows(&r.name)))
        .cloned()
        .collect()
}

/// Whether ad blocking is why `name` does not resolve, by its own name or by
/// where it leads. The latter is only known from an answer, which Windows
/// may be repeating from its cache for up to [`BLOCKED_TTL`].
pub fn is_blocking(name: &str) -> bool {
    if !ENABLED.load(Ordering::Relaxed) {
        return false;
    }
    let list = ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone();
    list.is_some_and(|l| l.blocks(name))
        || recent()
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case(name) && r.last.elapsed() < Duration::from_secs(BLOCKED_TTL.into()))
}

/// Forgets the names blocked lately.
pub fn clear_recent() {
    RECENT.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn count_block(name: &str) {
    note_recent(&mut RECENT.lock().unwrap_or_else(|e| e.into_inner()), name);
    BLOCKED_SESSION.fetch_add(1, Ordering::Relaxed);
    let day = today();
    let mut t = BLOCKED_TODAY.lock().unwrap_or_else(|e| e.into_inner());
    if t.0 != day {
        *t = (day, 0);
    }
    t.1 += 1;
}

/// Days since 1970 in local time where it can be read (Windows), UTC
/// elsewhere.
fn today() -> u64 {
    (now_secs() as i64 + local_offset_secs()).max(0) as u64 / 86_400
}

#[cfg(windows)]
fn local_offset_secs() -> i64 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    // SAFETY: the struct is plain data written by the call.
    let mut tz: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    let kind = unsafe { GetTimeZoneInformation(&mut tz) };
    let daylight = if kind == 2 { tz.DaylightBias } else { 0 };
    -((tz.Bias + daylight) as i64) * 60
}

#[cfg(not(windows))]
fn local_offset_secs() -> i64 {
    0
}

/// Where the blocklist stands now.
pub fn status() -> Status {
    let mut s = STATUS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();
    s.enabled = ENABLED.load(Ordering::Relaxed);
    s.blocked_session = BLOCKED_SESSION.load(Ordering::Relaxed);
    let t = *BLOCKED_TODAY.lock().unwrap_or_else(|e| e.into_inner());
    s.blocked_today = if t.0 == today() { t.1 } else { 0 };
    s
}

fn set_status(f: impl FnOnce(&mut Status)) {
    let mut guard = STATUS.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(Status::default));
}

/// Applies the user's settings: turns blocking on or off, switches list,
/// and starts the background updater the first time it is needed. Cheap
/// to call again with the same settings.
pub fn configure(settings: Settings) {
    ENABLED.store(settings.enabled, Ordering::Relaxed);
    if !settings.enabled {
        set_active(None);
    }
    let mut worker = WORKER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(tx) = worker.as_ref() {
        if tx.send(Wake::Settings(settings.clone())).is_ok() {
            return;
        }
    }
    if !settings.enabled {
        return;
    }
    let (tx, rx) = mpsc::channel();
    let _ = tx.send(Wake::Settings(settings));
    if std::thread::Builder::new()
        .name("hange-blocklist".into())
        .spawn(move || run(rx))
        .is_ok()
    {
        *worker = Some(tx);
    }
}

/// Downloads the lists in use now, whatever their age.
pub fn update_now() {
    if let Some(tx) = WORKER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.send(Wake::UpdateNow);
    }
}

/// A download that failed for want of a network is tried again soon after one
/// is joined, not an hour later.
pub(crate) fn network_changed() {
    if let Some(tx) = WORKER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.send(Wake::NetworkChanged);
    }
}

/// When the last failed download may count as tried, so that the next one
/// comes [`AFTER_JOINING`] from `now`. `None` (nothing failed) stays.
fn sooner(last_try: Option<u64>, now: u64) -> Option<u64> {
    let due = (now + AFTER_JOINING.as_secs()).saturating_sub(RETRY_AFTER.as_secs());
    last_try.map(|t| t.min(due))
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The background updater: loads what is on disk, then keeps it fresh.
fn run(rx: Receiver<Wake>) {
    let dir = dir();
    let allow = allow_path();
    let mut settings = Settings::default();
    let mut meta = read_meta(&dir);
    let mut last_try: Option<u64> = None;
    let mut allow_seen = mtime(&allow);
    let mut force = false;
    let mut reload = true;
    loop {
        if reload && settings.enabled {
            let loaded = load(&dir, &settings, Some(&allow));
            if !loaded.bad.is_empty() {
                // A file that will not load is downloaded again on the next
                // tick, not when its record says it is a day old.
                for (list, _) in &loaded.bad {
                    meta.remove(*list);
                }
                write_meta(&dir, &meta);
                last_try = None;
            }
            let error = load_error(&loaded.bad);
            publish(&settings, &meta, loaded.list.as_ref());
            set_status(|s| {
                if error.is_some() || s.error.as_deref().is_some_and(is_load_error) {
                    s.error = error;
                }
            });
            if let Some(list) = loaded.list {
                set_active(Some(list));
            }
            reload = false;
        }
        if settings.enabled {
            let now = now_secs();
            let stale = settings.lists().iter().any(|l| {
                !list_path(&dir, l).exists()
                    || meta
                        .get(*l)
                        .is_none_or(|m| now.saturating_sub(m.fetched_at) >= REFRESH_AFTER.as_secs())
            });
            let may_retry = last_try.is_none_or(|t| now.saturating_sub(t) >= RETRY_AFTER.as_secs());
            if force || (stale && may_retry) {
                force = false;
                last_try = Some(now);
                set_status(|s| s.busy = true);
                let mut changed = false;
                let mut error = None;
                for list in settings.lists() {
                    match refresh_list(&dir, list, &mut meta, &http::get) {
                        Ok(c) => changed |= c,
                        Err(e) => error = Some(e),
                    }
                }
                write_meta(&dir, &meta);
                if error.is_none() {
                    last_try = None;
                }
                set_status(|s| {
                    s.busy = false;
                    s.error = error;
                });
                reload |= changed || ACTIVE.read().unwrap_or_else(|e| e.into_inner()).is_none();
                if reload {
                    continue;
                }
                publish(&settings, &meta, None);
            }
            let seen = mtime(&allow);
            if seen != allow_seen {
                allow_seen = seen;
                reload = true;
                continue;
            }
        }
        match rx.recv_timeout(TICK) {
            Ok(Wake::Settings(new)) => {
                if new.lists() != settings.lists() || new.enabled != settings.enabled {
                    reload = true;
                    last_try = None;
                }
                settings = new;
                if !settings.enabled {
                    set_active(None);
                }
            }
            Ok(Wake::UpdateNow) => force = true,
            Ok(Wake::NetworkChanged) => last_try = sooner(last_try, now_secs()),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

const LOAD_ERROR_PREFIX: &str = "Không đọc được danh sách chặn / Could not read the block list";

/// The status line for lists that would not load, if any.
pub fn load_error(bad: &[(&str, String)]) -> Option<String> {
    let first = bad.first()?;
    Some(format!("{LOAD_ERROR_PREFIX} {}: {}", first.0, first.1))
}

/// True if `error` is the status line for a list that would not load.
pub fn is_load_error(error: &str) -> bool {
    error.starts_with(LOAD_ERROR_PREFIX)
}

/// Updates the status counts from what is loaded and on disk.
fn publish(settings: &Settings, meta: &Meta, loaded: Option<&Blocklist>) {
    let lists = settings.lists();
    let entries = loaded.map(Blocklist::len).or_else(|| {
        let active = ACTIVE.read().unwrap_or_else(|e| e.into_inner());
        active.as_ref().map(|l| l.len())
    });
    let updated_at = lists
        .iter()
        .map(|l| meta.get(*l).map(|m| m.fetched_at))
        .collect::<Option<Vec<_>>>();
    set_status(|s| {
        s.entries = entries.unwrap_or(0);
        s.updated_at = updated_at
            .and_then(|v| v.into_iter().min())
            .filter(|&t| t > 0);
        s.version = meta.get(lists[0]).and_then(|m| m.version.clone());
    });
}

// ---- HTTPS (WinHTTP: the Windows proxy and certificate store apply) ----

#[cfg(windows)]
mod http {
    use super::Fetched;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn os_error() -> String {
        std::io::Error::last_os_error().to_string()
    }

    struct Handle(*mut c_void);

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the handle came from WinHTTP and is closed once.
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    fn handle(h: *mut c_void) -> Result<Handle, String> {
        if h.is_null() {
            Err(os_error())
        } else {
            Ok(Handle(h))
        }
    }

    fn header(request: &Handle, level: u32) -> Option<String> {
        let mut buf = vec![0u16; 512];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `size` bytes.
        let ok = unsafe {
            WinHttpQueryHeaders(
                request.0,
                level,
                null(),
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                null_mut(),
            )
        };
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..size as usize / 2]))
    }

    /// A conditional GET of an `https://` URL, following redirects.
    pub fn get(
        url: &str,
        etag: Option<&str>,
        modified: Option<&str>,
        max: usize,
    ) -> Result<Fetched, String> {
        let rest = url.strip_prefix("https://").ok_or("HTTPS only")?;
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, path) = (wide(host), wide(if path.is_empty() { "/" } else { path }));
        let agent = wide("Yeager");
        let verb = wide("GET");
        let mut extra = String::new();
        if let Some(e) = etag {
            extra.push_str(&format!("If-None-Match: {e}\r\n"));
        }
        if let Some(m) = modified {
            extra.push_str(&format!("If-Modified-Since: {m}\r\n"));
        }
        let extra = wide(&extra);
        // SAFETY: every pointer passed is a NUL-terminated buffer that lives
        // for the call, and every handle is checked before it is used.
        unsafe {
            let session = handle(WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                null(),
                null(),
                0,
            ))?;
            WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 30_000);
            let connection = handle(WinHttpConnect(session.0, host.as_ptr(), 443, 0))?;
            let request = handle(WinHttpOpenRequest(
                connection.0,
                verb.as_ptr(),
                path.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            ))?;
            // gzip/deflate: a list is about a third of its size on the wire.
            let decompress: u32 = 3;
            WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_DECOMPRESSION,
                &decompress as *const u32 as *const c_void,
                4,
            );
            let (headers, len) = if extra.len() > 1 {
                (extra.as_ptr(), u32::MAX)
            } else {
                (null(), 0)
            };
            if WinHttpSendRequest(request.0, headers, len, null(), 0, 0, 0) == 0
                || WinHttpReceiveResponse(request.0, null_mut()) == 0
            {
                return Err(os_error());
            }
            let mut status: u32 = 0;
            let mut size = 4u32;
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                &mut status as *mut u32 as *mut c_void,
                &mut size,
                null_mut(),
            );
            match status {
                304 => return Ok(Fetched::NotModified),
                200 => {}
                other => return Err(format!("HTTP {other}")),
            }
            let etag = header(&request, WINHTTP_QUERY_ETAG);
            let last_modified = header(&request, WINHTTP_QUERY_LAST_MODIFIED);
            let mut bytes = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let mut read = 0u32;
                if WinHttpReadData(
                    request.0,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut read,
                ) == 0
                {
                    return Err(os_error());
                }
                if read == 0 {
                    return Ok(Fetched::Body {
                        bytes,
                        etag,
                        last_modified,
                    });
                }
                bytes.extend_from_slice(&buf[..read as usize]);
                if bytes.len() > max {
                    return Err("file too large".into());
                }
            }
        }
    }
}

/// Off Windows there is no download; this keeps `cargo test` building.
#[cfg(not(windows))]
mod http {
    use super::Fetched;

    pub fn get(
        _url: &str,
        _etag: Option<&str>,
        _modified: Option<&str>,
        _max: usize,
    ) -> Result<Fetched, String> {
        Err("Windows only".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize) -> String {
        let mut s = String::from(
            "# Title: HaGeZi's Pro DNS Blocklist\n# Version: 2026.1215.1102.33\n# Number of entries: x\n",
        );
        s.push_str("ads.example.com\ntracker.example.net\n");
        for i in 0..n {
            s.push_str(&format!("filler{i}.example.org\n"));
        }
        s
    }

    fn list_from(text: &str) -> Blocklist {
        let mut b = Blocklist::default();
        for d in parse_list(text).unwrap().domains {
            b.block(&d);
        }
        b
    }

    #[test]
    fn parses_hagezi_file_and_refuses_others() {
        let p = parse_list(&sample(MIN_ENTRIES)).unwrap();
        assert_eq!(p.version.as_deref(), Some("2026.1215.1102.33"));
        assert_eq!(p.domains.len(), MIN_ENTRIES + 2);
        assert!(parse_list("<html>rate limited</html>").is_err());
        assert!(parse_list(&sample(10)).is_err(), "cut-off file");
    }

    #[test]
    fn blocks_listed_domain_and_its_subdomains_only() {
        let b = list_from(&sample(MIN_ENTRIES));
        assert!(b.blocks("ads.example.com."));
        assert!(b.blocks("a.b.ADS.example.com"));
        assert!(!b.blocks("example.com."));
        assert!(!b.blocks("notads.example.com."));
        assert!(!b.blocks("ads.example.com.evil."), "suffix match only");
    }

    #[test]
    fn recent_names_are_counted_and_newest_first() {
        let mut list = VecDeque::new();
        for name in ["a.example.", "b.example", "A.example"] {
            note_recent(&mut list, name);
        }
        let seen: Vec<_> = list.iter().map(|r| (r.name.as_str(), r.count)).collect();
        assert_eq!(seen, [("a.example", 2), ("b.example", 1)]);
        for i in 0..200 {
            note_recent(&mut list, &format!("{i}.example"));
        }
        assert_eq!(list.len(), MAX_RECENT);
    }

    #[test]
    fn cloaked_hosts_are_blocked_unless_the_site_is_allowed() {
        let mut b = Blocklist::default();
        b.block("tracker.example");
        let via = |b: &Blocklist, name: &str, t: &str| b.blocks_targets(name, [t.to_string()].into_iter());
        assert!(via(&b, "metrics.shop.test.", "x.tracker.example."));
        assert!(!via(&b, "www.shop.test.", "cdn.example."));
        b.allow("shop.test");
        assert!(!via(&b, "metrics.shop.test.", "x.tracker.example."));
    }

    #[test]
    fn allow_list_wins_for_the_name_and_below() {
        let mut b = list_from(&sample(MIN_ENTRIES));
        b.allow("example.com");
        assert!(!b.blocks("ads.example.com."));
        let mut b = list_from(&sample(MIN_ENTRIES));
        for name in parse_allow("# comment\n  Tracker.Example.NET  # mine\n\n") {
            b.allow(&name);
        }
        assert!(!b.blocks("x.tracker.example.net."));
        assert!(b.blocks("ads.example.com."));
    }

    /// A real HaGeZi file: `HAGEZI_FILE=path cargo test -p hange real_hagezi_file -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn real_hagezi_file() {
        let text = std::fs::read_to_string(std::env::var("HAGEZI_FILE").unwrap()).unwrap();
        let started = std::time::Instant::now();
        let parsed = parse_list(&text).unwrap();
        let mut b = Blocklist::default();
        for d in &parsed.domains {
            b.block(d);
        }
        println!(
            "{} domains, version {:?}, built in {:?}",
            b.len(),
            parsed.version,
            started.elapsed()
        );
        let probe = std::time::Instant::now();
        for _ in 0..100_000 {
            std::hint::black_box(b.blocks("a.b.c.www.example.com."));
        }
        println!("lookup {:?}", probe.elapsed() / 100_000);
        assert!(b.blocks(&format!("x.{}.", parsed.domains[0])));
    }

    #[test]
    fn settings_pick_known_list_and_tif() {
        let s = Settings {
            enabled: true,
            list: "nope".into(),
            tif: true,
        };
        assert_eq!(s.lists(), vec![DEFAULT_LIST, TIF_LIST]);
        let s = Settings {
            enabled: true,
            list: "ultimate".into(),
            tif: false,
        };
        assert_eq!(s.lists(), vec!["ultimate"]);
    }

    #[test]
    fn a_new_network_brings_a_failed_download_forward() {
        let hour = RETRY_AFTER.as_secs();
        let wait = |last: Option<u64>, now: u64| sooner(last, now).map(|t| (t + hour).saturating_sub(now));
        assert_eq!(wait(Some(10_000), 10_060), Some(AFTER_JOINING.as_secs()));
        // Already due, and nothing failed: both stay as they are.
        assert_eq!(wait(Some(10_000), 10_000 + 2 * hour), Some(0));
        assert_eq!(sooner(None, 10_000), None);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("yeager-bl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn refresh_falls_back_to_next_source_and_keeps_validators() {
        let dir = temp_dir("fallback");
        let mut meta = Meta::new();
        let body = sample(MIN_ENTRIES).into_bytes();
        let calls = Mutex::new(Vec::new());
        let fetch =
            |url: &str, etag: Option<&str>, _: Option<&str>, _: usize| -> Result<Fetched, String> {
                calls
                    .lock()
                    .unwrap()
                    .push((url.to_string(), etag.map(str::to_string)));
                if url.contains("jsdelivr") {
                    Err("HTTP 503".into())
                } else {
                    Ok(Fetched::Body {
                        bytes: body.clone(),
                        etag: Some("\"v1\"".into()),
                        last_modified: None,
                    })
                }
            };
        assert_eq!(refresh_list(&dir, "pro", &mut meta, &fetch), Ok(true));
        let m = &meta["pro"];
        assert!(m.source.contains("raw.githubusercontent.com"));
        assert_eq!(m.etag.as_deref(), Some("\"v1\""));
        assert_eq!(m.entries, MIN_ENTRIES + 2);
        assert!(list_path(&dir, "pro").exists());

        // Next day: the source that answered gets the validator; 304 keeps the file.
        let not_modified =
            |url: &str, etag: Option<&str>, _: Option<&str>, _: usize| -> Result<Fetched, String> {
                if url.contains("jsdelivr") {
                    Err("down".into())
                } else {
                    assert_eq!(etag, Some("\"v1\""));
                    Ok(Fetched::NotModified)
                }
            };
        assert_eq!(
            refresh_list(&dir, "pro", &mut meta, &not_modified),
            Ok(false)
        );
        let loaded = load(
            &dir,
            &Settings {
                enabled: true,
                list: "pro".into(),
                tif: false,
            },
            None,
        )
        .list
        .unwrap();
        assert!(loaded.blocks("ads.example.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_download_keeps_the_old_list() {
        let dir = temp_dir("broken");
        let mut meta = Meta::new();
        let good = sample(MIN_ENTRIES).into_bytes();
        let ok = |_: &str, _: Option<&str>, _: Option<&str>, _: usize| -> Result<Fetched, String> {
            Ok(Fetched::Body {
                bytes: good.clone(),
                etag: None,
                last_modified: None,
            })
        };
        refresh_list(&dir, "pro", &mut meta, &ok).unwrap();
        let bad =
            |_: &str, _: Option<&str>, _: Option<&str>, _: usize| -> Result<Fetched, String> {
                Ok(Fetched::Body {
                    bytes: b"<html>error</html>".to_vec(),
                    etag: None,
                    last_modified: None,
                })
            };
        assert!(refresh_list(&dir, "pro", &mut meta, &bad).is_err());
        let text = std::fs::read_to_string(list_path(&dir, "pro")).unwrap();
        assert!(parse_list(&text).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_bad_file_keeps_the_other_list_blocking() {
        let dir = temp_dir("onebad");
        std::fs::write(list_path(&dir, "pro"), sample(MIN_ENTRIES)).unwrap();
        std::fs::write(list_path(&dir, TIF_LIST), "<html>error</html>").unwrap();
        let b = load(
            &dir,
            &Settings {
                enabled: true,
                list: "pro".into(),
                tif: true,
            },
            None,
        );
        assert!(b.list.unwrap().blocks("ads.example.com"));
        assert_eq!(b.bad.len(), 1);
        assert_eq!(b.bad[0].0, TIF_LIST);
        assert!(load_error(&b.bad).is_some_and(|e| is_load_error(&e)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_and_doh_hosts_are_never_blocked() {
        let dir = temp_dir("always");
        let mut text = sample(MIN_ENTRIES);
        text.push_str("jsdelivr.net\ndns.google\n");
        std::fs::write(list_path(&dir, "pro"), text).unwrap();
        let b = load(
            &dir,
            &Settings {
                enabled: true,
                list: "pro".into(),
                tif: false,
            },
            None,
        )
        .list
        .unwrap();
        assert!(!b.blocks("cdn.jsdelivr.net."));
        assert!(!b.blocks("dns.google."));
        assert!(b.blocks("other.jsdelivr.net."));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
