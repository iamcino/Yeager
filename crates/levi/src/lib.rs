//! Levi Native Connection Resilience Engine.
//! Provides surgical-precision TLS transport stabilization directly in user-space via WinDivert.

pub mod adaptive;
pub mod adaptive_emit;
pub mod apps;
mod driver;
pub mod engine;
pub mod hold;
pub mod packet;
pub mod raw;
pub mod tls;

use common::{Config, Scope};
use engine::ResilienceEngine;
use hold::{Holding, Ticket};
use packet::{PacketMetadata, ParsedPacket};
use raw::{SafeHandle, WinDivertAddress, WinDivertApi, WINDIVERT_LAYER_NETWORK};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Sender, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

static RUNNING: AtomicBool = AtomicBool::new(false);
static ACTIVE_PROFILE: AtomicU8 = AtomicU8::new(0); // 0 = Auto, 1 = Fast, 2 = Hardened, 3 = Observe
static RECV_THREAD: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
static WORKER_POOL: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());
static TASK_SENDER: Mutex<Option<SyncSender<ResilienceTask>>> = Mutex::new(None);
static CURRENT_HANDLE: Mutex<Option<(Arc<WinDivertApi>, SafeHandle)>> = Mutex::new(None);

#[derive(Clone, Default)]
struct RuntimePolicy {
    is_hostlist: bool,
    compat_mode: bool,
    target_hosts: HashSet<String>,
    custom_excluded: Vec<String>,
    site_profiles: Vec<(String, ResilienceProfile)>,
    skipped_apps: Vec<String>,
}

static POLICY_GENERATION: AtomicUsize = AtomicUsize::new(0);
static RUNTIME_POLICY: RwLock<Option<Arc<RuntimePolicy>>> = RwLock::new(None);

/// Hot-reloads the domain lists and Compatibility Mode flag at runtime without restarting
/// the WinDivert driver or interrupting active connections.
/// Uses an atomic generation counter + `RwLock<Option<Arc<RuntimePolicy>>>` so the capture thread
/// only takes a brief read lock and performs an O(1) `Arc::clone` when the generation changes.
pub fn update_lists(selected_hosts: &[String], custom_excluded: &[String], compat_mode: bool) {
    let mut guard = RUNTIME_POLICY.write().unwrap_or_else(|p| p.into_inner());
    let is_hostlist = guard.as_ref().map(|p| p.is_hostlist).unwrap_or(false);
    let (site_profiles, skipped_apps) = guard.as_ref().map(|p| (p.site_profiles.clone(), p.skipped_apps.clone())).unwrap_or_default();
    *guard = Some(Arc::new(RuntimePolicy {
        is_hostlist,
        compat_mode,
        target_hosts: selected_hosts.iter().map(|h| h.trim().to_lowercase()).collect(),
        custom_excluded: custom_excluded
            .iter()
            .map(|h| h.trim().to_lowercase())
            .filter(|h| !h.is_empty())
            .collect(),
        site_profiles,
        skipped_apps,
    }));
    POLICY_GENERATION.fetch_add(1, Ordering::Release);
}

/// Sites that get a profile of their own, whatever the engine's profile is.
/// Takes effect at once and lasts until the next call, across restarts of the
/// engine. A site listed here is always handled, also with picked domains only
/// or when Compatibility Mode covers it.
pub fn set_site_profiles(sites: Vec<(String, ResilienceProfile)>) {
    let mut guard = RUNTIME_POLICY.write().unwrap_or_else(|p| p.into_inner());
    let mut policy = guard.as_deref().cloned().unwrap_or_default();
    policy.site_profiles = sites.into_iter().map(|(h, p)| (h.trim().to_lowercase(), p)).collect();
    *guard = Some(Arc::new(policy));
    POLICY_GENERATION.fetch_add(1, Ordering::Release);
}

/// Programs whose connections go straight through, by file name such as
/// "discord.exe". Takes effect at once, for new connections.
pub fn set_skipped_apps(apps: &[String]) {
    let mut guard = RUNTIME_POLICY.write().unwrap_or_else(|p| p.into_inner());
    let mut policy = guard.as_deref().cloned().unwrap_or_default();
    policy.skipped_apps = apps.iter().map(|a| a.to_lowercase()).collect();
    *guard = Some(Arc::new(policy));
    POLICY_GENERATION.fetch_add(1, Ordering::Release);
}

impl RuntimePolicy {
    /// The profile set for `sni`, the closest listed domain first.
    fn site_profile(&self, sni: &str) -> Option<ResilienceProfile> {
        self.site_profiles
            .iter()
            .filter(|(host, _)| matches_host(sni, host))
            .max_by_key(|(host, _)| host.len())
            .map(|(_, profile)| *profile)
    }
}

pub static STATS_HANDSHAKES: AtomicUsize = AtomicUsize::new(0);
pub static STATS_STABILIZED: AtomicUsize = AtomicUsize::new(0);
pub static STATS_DROPPED_RSTS: AtomicUsize = AtomicUsize::new(0);
/// Of the dropped RSTs, those that came before the server had answered: the
/// sign of something between this PC and the server. The rest arrive as
/// connections close and mean nothing.
pub static STATS_ABNORMAL_RSTS: AtomicUsize = AtomicUsize::new(0);
/// RSTs inside a handshake window that were let through because their
/// TTL / Hop Limit matched the server's SYN-ACK (real server resets).
pub static STATS_SERVER_RSTS_PASSED: AtomicUsize = AtomicUsize::new(0);
/// ClientHellos that did not fit in one TCP segment.
pub static STATS_MULTI_SEGMENT_HELLOS: AtomicUsize = AtomicUsize::new(0);
/// Of those, how many had no SNI in the first segment.
pub static STATS_SNI_BEYOND_FIRST_SEGMENT: AtomicUsize = AtomicUsize::new(0);
/// Of those, how many were joined with the rest of the ClientHello.
pub static STATS_JOINED_HELLOS: AtomicUsize = AtomicUsize::new(0);
/// Split jobs sent unchanged because the worker queue was full.
pub static STATS_QUEUE_FULL: AtomicUsize = AtomicUsize::new(0);
/// WinDivertSend failures while sending crafted segments.
pub static STATS_SEND_ERRORS: AtomicUsize = AtomicUsize::new(0);

// v1.1.1 Untouched / Pass-Through Telemetry
pub static STATS_DOH_UNTOUCHED: AtomicUsize = AtomicUsize::new(0);
pub static STATS_COMPAT_UNTOUCHED: AtomicUsize = AtomicUsize::new(0);
pub static STATS_CUSTOM_UNTOUCHED: AtomicUsize = AtomicUsize::new(0);
pub static STATS_NO_SNI_UNTOUCHED: AtomicUsize = AtomicUsize::new(0);

// Backwards compatibility aliases for existing UI/API
pub static STATS_BYPASSED: AtomicUsize = AtomicUsize::new(0);
pub static STATS_GAME_PROTECTED: AtomicUsize = AtomicUsize::new(0);

/// Computes the total number of untouched connections across all categories.
pub fn total_untouched() -> usize {
    STATS_DOH_UNTOUCHED.load(Ordering::Relaxed)
        + STATS_COMPAT_UNTOUCHED.load(Ordering::Relaxed)
        + STATS_CUSTOM_UNTOUCHED.load(Ordering::Relaxed)
        + STATS_NO_SNI_UNTOUCHED.load(Ordering::Relaxed)
}

/// Encrypted DNS Resolvers (DoH) that must ALWAYS pass through raw without mutation,
/// ensuring reliable DNS queries regardless of whether Compatibility Mode is enabled.
pub const BUILTIN_DOH_DOMAINS: &[&str] = &[
    "cloudflare-dns.com",
    "dns.google",
    "dns.quad9.net",
    "one.one.one.one",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "freedns.controld.com",
    "doh.opendns.com",
];

/// Antivirus & endpoint security update domains that must ALWAYS pass through raw
/// without ClientHello splitting or RST silencing, regardless of Compatibility Mode,
/// so AV signature/product updates and integrity checks complete reliably.
pub const BUILTIN_AV_UPDATE_DOMAINS: &[&str] = &[
    "bitdefender.com",
    "bitdefender.net",
];

/// AI application authentication and API domains that must ALWAYS pass through raw
/// without ClientHello splitting or RST silencing, regardless of Compatibility Mode,
/// so AI desktop/CLI sign-in flows (including Devin Desktop's Windsurf/Codeium gate)
/// and model APIs complete reliably.
pub const BUILTIN_AI_DOMAINS: &[&str] = &[
    // OpenAI / ChatGPT
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    // Anthropic / Claude
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    // Google Gemini & Gemini Desktop (auth, RPC/signaling, push keepalive, and
    // Google APIs; never broad google.com)
    "gemini.google.com",
    "gemini.google",
    "aistudio.google.com",
    "makersuite.google.com",
    "clients6.google.com",
    "googleapis.com",
    "accounts.google.com",
    "apis.google.com",
    "mtalk.google.com",
    // Qwen
    "qwen.ai",
    "qwenlm.ai",
    "dashscope.aliyuncs.com",
    "dashscope-intl.aliyuncs.com",
    // DeepSeek
    "deepseek.com",
    // xAI
    "x.ai",
    "grok.com",
    // Mistral
    "mistral.ai",
    // GitHub Copilot (Copilot auth/API only; never broad github.com)
    "githubcopilot.com",
    "copilot.github.com",
    "copilot-proxy.githubusercontent.com",
    "copilot-telemetry.githubusercontent.com",
    // Cursor
    "cursor.sh",
    "cursor.com",
    "cursorapi.com",
    // Perplexity
    "perplexity.ai",
    "pplx.ai",
    // Poe
    "poe.com",
    // Hugging Face
    "huggingface.co",
    "hf.co",
    // Devin
    "devin.ai",
    "cognition.ai",
    "devinenterprise.com",
    "itsdev.in",
    // Windsurf / Codeium (Devin Desktop auth gate + Windsurf/Codeium APIs)
    "windsurf.com",
    "codeium.com",
    "codeiumdata.com",
    "windsurf.fedstart.com",
];

/// Remote Desktop and remote support domains in the compatibility list.
pub const REMOTE_TOOL_DOMAINS: &[&str] = &[
    "ultraviewer.net",
    "uvnc.com",
    "ultraviewer.com",
    "teamviewer.com",
    "teamviewer.de",
    "tvv.su",
    "anydesk.com",
    "anydesk.net",
    "adsk.me",
    "rustdesk.com",
    "rdp.rs",
    "parsec.app",
    "parsecgaming.com",
    "splashtop.com",
];

/// Game platforms and launcher domains in the compatibility list.
pub const GAME_PLATFORM_DOMAINS: &[&str] = &[
    "ubi.com",
    "ubisoft.com",
    "ubisoftconnect.com",
    "uplay.com",
    "ubi.li",
    "riotgames.com",
    "pvp.net",
    "leagueoflegends.com",
    "valgame.net",
    "playvalorant.com",
    "rgpub.io",
    "riotcdn.net",
    "riotcdn.com",
    "rdatasrv.net",
    "riotstatus.net",
    "riotcontent.com",
    "riotgames.net",
    "lolesports.com",
    "riot.com",
    "leagueoflegends.net",
    "vnggames.com",
    "vnggames.app",
    "vnggames.net",
    "vnggames.vn",
    "vng.games",
    "vng.app",
    "vng.com.vn",
    "vng.com",
    "vng.vn",
    "vcdn.vn",
    "zing.vn",
    "vgplay.vn",
    "vngcloud.vn",
    "vngcloud.com",
    "zalopay.vn",
    "garena.com",
    "garena.vn",
    "garenanow.com",
    "akamaihd.net",
    "leagueoflegends.co.kr",
    "battle.net",
    "blizzard.com",
    "ea.com",
    "origin.com",
    "epicgames.com",
    "epicgames.dev",
    "unrealengine.com",
    "easyanticheat.net",
    "eac-cdn.com",
    "battleye.com",
    "steampowered.com",
    "steamcommunity.com",
    "steamcontent.com",
    "steamstatic.com",
    "steamserver.net",
    "steamgames.com",
    "valvesoftware.com",
    "valve.net",
    "dota2.com",
    "easebar.com",
    "marvelrivals.com",
    "netease.com",
    "neteasegames.com",
    "163.com",
    "127.net",
    "intlgame.com",
    "proximabeta.com",
    "playdeltaforce.com",
    "levelinfinite.com",
    "gcloudsdk.com",
    "anticheatexpert.com",
    "garenacdn.com",
    "xboxlive.com",
    "playfabapi.com",
];

/// Steam ecosystem domains: targeting any of these in Scope::HostList automatically
/// protects the complete Steam ecosystem against ISP DPI RST injection (Store, Community, API, and Server networks).
/// Note: Cloud save storage buckets (GCS, S3, Azure) and content CDNs are intentionally handled
/// by [`is_cloud_storage_endpoint`] to pass through raw without packet mutation.
pub const STEAM_ECOSYSTEM_DOMAINS: &[&str] = &[
    "steampowered.com",
    "steamcommunity.com",
    "steamstatic.com",
    "steamusercontent.com",
    "steamgames.com",
    "steamserver.net",
];

/// Single-label Subject CN identifiers passed by remote tools in `SslStream.AuthenticateAsClient`
/// (e.g. UltraViewer's `RemoteControl20.dll` passes `"ultraviewer"` as the TLS SNI).
pub const BUILTIN_COMPAT_SINGLE_LABELS: &[&str] = &[
    "ultraviewer",
    "teamviewer",
    "anydesk",
    "rustdesk",
    "parsec",
    "splashtop",
];

/// Unified compatibility list: Remote Desktop tools, game platforms, and launcher services
/// that pass through raw without mutation when Compatibility Mode is enabled.
/// Note: Actively filtered game ecosystems (such as Steam store, community, and cloud save endpoints)
/// are intentionally excluded so they are always stabilized and protected against ISP middlebox RSTs.
pub const UNIFIED_COMPAT_DOMAINS: &[&str] = &[
    // Remote tools
    "ultraviewer.net",
    "uvnc.com",
    "ultraviewer.com",
    "teamviewer.com",
    "teamviewer.de",
    "tvv.su",
    "anydesk.com",
    "anydesk.net",
    "adsk.me",
    "rustdesk.com",
    "rdp.rs",
    "parsec.app",
    "parsecgaming.com",
    "splashtop.com",

    // Game platforms & Launchers
    "ubi.com",
    "ubisoft.com",
    "ubisoftconnect.com",
    "uplay.com",
    "ubi.li",
    "riotgames.com",
    "pvp.net",
    "leagueoflegends.com",
    "valgame.net",
    "playvalorant.com",
    "rgpub.io",
    "riotcdn.net",
    "riotcdn.com",
    "rdatasrv.net",
    "riotstatus.net",
    "riotcontent.com",
    "riotgames.net",
    "lolesports.com",
    "riot.com",
    "leagueoflegends.net",
    "vnggames.com",
    "vnggames.app",
    "vnggames.net",
    "vnggames.vn",
    "vng.games",
    "vng.app",
    "vng.com.vn",
    "vng.com",
    "vng.vn",
    "vcdn.vn",
    "zing.vn",
    "vgplay.vn",
    "vngcloud.vn",
    "vngcloud.com",
    "zalopay.vn",
    "garena.com",
    "garena.vn",
    "garenanow.com",
    "akamaihd.net",
    "leagueoflegends.co.kr",
    "battle.net",
    "blizzard.com",
    "ea.com",
    "origin.com",
    "epicgames.com",
    "epicgames.dev",
    "unrealengine.com",
    "easyanticheat.net",
    "eac-cdn.com",
    "battleye.com",
    "steamserver.net",
    "steamgames.com",
    "valvesoftware.com",
    "valve.net",
    "dota2.com",
    "easebar.com",
    "marvelrivals.com",
    "netease.com",
    "neteasegames.com",
    "163.com",
    "127.net",
    "intlgame.com",
    "proximabeta.com",
    "playdeltaforce.com",
    "levelinfinite.com",
    "gcloudsdk.com",
    "anticheatexpert.com",
    "garenacdn.com",
    "xboxlive.com",
    "playfabapi.com",

    // Creative & Productivity suites sensitive to TLS ClientHello fragmentation (Adobe Creative Cloud)
    "adobe.com",
    "adobe.io",
    "adobelogin.com",
    "adobesc.com",
    "typekit.net",
    "typekit.com",
    "ftcdn.net",
];

/// Reason why an outbound TLS connection was passed through raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassThroughReason {
    /// Built-in Encrypted DNS Resolver (always-on).
    Doh,
    /// Built-in Cloud Storage & Game CDN endpoints (always-on raw pass-through).
    Storage,
    /// Built-in Antivirus & endpoint security update endpoints (always-on raw pass-through).
    AvUpdate,
    /// Built-in AI application auth & API endpoints (always-on raw pass-through).
    AiApp,
    /// Built-in Compatibility Mode (remote tools, game launchers).
    Compat,
    /// User-defined custom excluded domain.
    Custom,
    /// TLS ClientHello where SNI is missing, empty, or not a valid public FQDN
    /// (e.g. direct-IP, single-label certificate CN like `"ultraviewer"`, `localhost`, or IP literal).
    NoSni,
}

/// Checks whether an extracted SNI string is a valid public FQDN (contains at least one dot,
/// has valid DNS labels of length 1..=63 with alphanumeric/hyphen characters, has alphabetic
/// characters in the final TLD label, and is not an IPv4/IPv6 literal or single-label CN).
///
/// Note on special characters & IDN:
/// - Hostnames containing `_` (e.g. `_service._tcp.example.com` or internal SMB names) intentionally
///   return `false` and fall back to [`PassThroughReason::NoSni`] (raw pass-through for safety).
/// - IDN Punycode labels (`xn--...`, e.g. `xn--bcher-kva.example.com` or `example.xn--fiqs8s`)
///   consist of ASCII alphanumeric characters and internal hyphens with alphabetic TLDs, so they are accepted.
/// - Zero heap allocation: operates strictly on borrowed byte/str iterators.
#[inline]
pub fn is_valid_fqdn_sni(sni: &str) -> bool {
    if sni.is_empty() || sni.len() > 253 || !sni.contains('.') || sni.contains(':') {
        return false;
    }

    // Explicit IP literal rejection (IPv4 all-digits/dots or parseable IpAddr)
    if sni.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || sni.parse::<std::net::IpAddr>().is_ok()
    {
        return false;
    }

    // Validate each DNS label (1..=63 chars, alphanumeric or '-', not starting/ending with '-')
    // and ensure the final TLD label contains at least one ASCII letter (RFC 1123 / RFC 6066).
    let mut last_label_has_alpha = false;
    for label in sni.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label_has_alpha = label.bytes().any(|b| b.is_ascii_alphabetic());
    }

    last_label_has_alpha
}

/// Checks whether a domain is a cloud save storage endpoint, multi-cloud bucket,
/// or high-throughput game content CDN that must always pass through raw without
/// transport mutation to prevent ingress proxy resets and TLS record fragmentation aborts.
#[inline]
pub fn is_cloud_storage_endpoint(domain: &str) -> bool {
    // Every check below is ASCII case-insensitive and allocation-free.
    // Steam Cloud storage buckets on Google Cloud Storage, AWS S3, and Azure Blob
    if starts_with_ignore_ascii_case(domain, "steamcloud")
        && (matches_host(domain, "storage.googleapis.com")
            || matches_host(domain, "amazonaws.com")
            || matches_host(domain, "blob.core.windows.net"))
    {
        return true;
    }

    // Generic Google Cloud Storage, AWS S3, and Azure Blob endpoints
    if matches_host(domain, "storage.googleapis.com")
        || matches_host(domain, "s3.amazonaws.com")
        || contains_ignore_ascii_case(domain, ".s3.dualstack.")
        || matches_host(domain, "blob.core.windows.net")
    {
        return true;
    }

    // SteamPipe game download CDN & cache (high throughput, not filtered by ISP)
    if matches_host(domain, "steamcontent.com") {
        return true;
    }

    // Riot Games patch & dynamic asset delivery CDN (high throughput, not filtered by ISP)
    if matches_host(domain, "riotcdn.net") || matches_host(domain, "riotcdn.com") {
        return true;
    }

    // VNGGames publishing API & patch delivery CDN (always raw pass-through)
    if matches_host(domain, "vnggames.app")
        || matches_host(domain, "vnggames.com")
        || matches_host(domain, "vnggames.net")
        || matches_host(domain, "cdn-apo.vnggames.com")
    {
        return true;
    }

    // NetEase / Marvel Rivals publishing API, probe, and patch delivery CDN (always raw pass-through)
    if matches_host(domain, "easebar.com")
        || matches_host(domain, "127.net")
        || matches_host(domain, "eac-cdn.com")
    {
        return true;
    }

    // Delta Force / Level Infinite / Tencent GCloud & ACE Anti-Cheat (always raw pass-through)
    if matches_host(domain, "intlgame.com")
        || matches_host(domain, "gcloudsdk.com")
        || matches_host(domain, "anticheatexpert.com")
        || matches_host(domain, "garenacdn.com")
    {
        return true;
    }

    // Adobe Creative Cloud licensing, IMS auth, and cloud storage API (always raw pass-through)
    if matches_host(domain, "adobe.io")
        || matches_host(domain, "adobelogin.com")
        || matches_host(domain, "adobe.com")
    {
        return true;
    }

    false
}

/// Evaluates whether an outbound TLS connection should pass through raw without packet mutation.
/// Centralized evaluation function used identically by the driver hot path and unit tests.
/// Zero heap allocation: operates directly on borrowed `&str` slices via case-insensitive comparisons.
#[inline]
pub fn evaluate_pass_through(
    sni: Option<&str>,
    compat_mode: bool,
    custom_excluded: &[String],
) -> Option<PassThroughReason> {
    let s = match sni {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Some(PassThroughReason::NoSni);
            }
            trimmed
        }
        None => return Some(PassThroughReason::NoSni),
    };

    if BUILTIN_DOH_DOMAINS.iter().any(|target| matches_host(s, target)) {
        return Some(PassThroughReason::Doh);
    }

    if is_cloud_storage_endpoint(s) {
        return Some(PassThroughReason::Storage);
    }

    if is_builtin_av_update(s) {
        return Some(PassThroughReason::AvUpdate);
    }

    if is_builtin_ai_app(s) {
        return Some(PassThroughReason::AiApp);
    }

    if compat_mode && is_builtin_compat(s) {
        return Some(PassThroughReason::Compat);
    }

    if custom_excluded.iter().any(|target| matches_host(s, target)) {
        return Some(PassThroughReason::Custom);
    }

    // Fallback for non-FQDN SNI values (e.g. single-label certificate CN like "ultraviewer"
    // or IPv4/IPv6 address literals passed to SslStream.AuthenticateAsClient):
    if !is_valid_fqdn_sni(s) {
        return Some(PassThroughReason::NoSni);
    }

    None
}

/// Checks whether a domain is a built-in encrypted DNS resolver or the user's
/// own (always pass-through).
#[inline]
pub fn is_builtin_doh(domain: &str) -> bool {
    BUILTIN_DOH_DOMAINS.iter().any(|target| matches_host(domain, target))
        || matches_host(domain, common::DohProvider::Custom.server_name())
}

/// Checks whether a domain is a built-in antivirus update endpoint (always pass-through).
#[inline]
pub fn is_builtin_av_update(domain: &str) -> bool {
    BUILTIN_AV_UPDATE_DOMAINS.iter().any(|target| matches_host(domain, target))
}

/// Checks whether a domain is a built-in AI application auth/API endpoint (always pass-through).
#[inline]
pub fn is_builtin_ai_app(domain: &str) -> bool {
    BUILTIN_AI_DOMAINS.iter().any(|target| matches_host(domain, target))
}

/// Checks whether a domain belongs to the unified compatibility pass-through list
/// (including single-label certificate CNs like `"ultraviewer"`).
#[inline]
pub fn is_builtin_compat(domain: &str) -> bool {
    UNIFIED_COMPAT_DOMAINS.iter().any(|target| matches_host(domain, target))
        || BUILTIN_COMPAT_SINGLE_LABELS.iter().any(|target| domain.eq_ignore_ascii_case(target))
}

/// Backwards-compatibility alias for v1.1.0 callers.
#[inline]
pub fn is_builtin_game(domain: &str) -> bool {
    is_builtin_compat(domain)
}

/// Backwards-compatibility alias for v1.1.0 callers.
#[inline]
pub fn is_builtin_bypass(domain: &str) -> bool {
    is_builtin_doh(domain)
        || is_cloud_storage_endpoint(domain)
        || is_builtin_av_update(domain)
        || is_builtin_ai_app(domain)
        || is_builtin_compat(domain)
}

/// Backwards-compatibility helper for v1.1.0 callers.
#[inline]
pub fn should_pass_through(sni: &str, compat_mode: bool, custom_excluded: &[String]) -> bool {
    evaluate_pass_through(Some(sni), compat_mode, custom_excluded).is_some()
}

/// Transport Layer Resilience & Stabilization Profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResilienceProfile {
    /// Auto-detects network conditions and adapter MTU (In-Order on tunnels, Hardened on physical).
    #[default]
    Auto,
    /// Fast: In-Order 3-Way Multi-Split (0ms added delay, optimal for gaming, streaming & VPN WireGuard tunnels).
    Fast,
    /// Hardened: Out-of-Order Multi-Split with calibrated 3.3-3.5ms jitter for resilient transport against middlebox stream disruptions.
    Hardened,
    /// Observe: Passive Telemetry & Monitoring Mode (Zero packet mutation, safe network auditing).
    Observe,
}

impl std::str::FromStr for ResilienceProfile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(ResilienceProfile::Auto),
            "fast" | "in-order" | "inorder" => Ok(ResilienceProfile::Fast),
            "hardened" | "disorder" | "anti-reassembly" => Ok(ResilienceProfile::Hardened),
            "observe" | "passive" | "monitor" => Ok(ResilienceProfile::Observe),
            _ => Err(format!("Unknown profile: '{}'. Available: auto, fast, hardened, observe", s)),
        }
    }
}

fn profile_code(profile: ResilienceProfile) -> u8 {
    match profile {
        ResilienceProfile::Auto => 0,
        ResilienceProfile::Fast => 1,
        ResilienceProfile::Hardened => 2,
        ResilienceProfile::Observe => 3,
    }
}

/// Outcome of checking an inbound RST against the handshake tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RstVerdict {
    /// Not inside a tracked handshake window: let it through.
    Pass,
    /// Inside the window, but its TTL/Hop Limit matches the server's SYN-ACK,
    /// so it almost certainly came from the real server: let it through.
    PassServerTtl,
    /// Inside the window and not attributable to the server: drop it.
    Drop,
}

#[derive(Debug, Clone, Copy)]
struct HandshakeEntry {
    at: Instant,
    /// The server's SYN-ACK for this flow, when seen.
    syn_ack: Option<SynAck>,
}

#[derive(Debug, Clone, Copy)]
struct SynAck {
    /// TTL / Hop Limit.
    ttl: u8,
    /// Sequence number of the first byte the server will send.
    first_seq: u32,
    at: Instant,
}

/// Tracks active outbound TLS handshakes to distinguish between:
/// 1. Abnormal Middlebox RST packets (injected prematurely during the handshake window).
/// 2. Legitimate Server RST packets (closing an established or non-handshake socket,
///    or refusing the handshake: recognised by the SYN-ACK's TTL / Hop Limit).
#[derive(Debug)]
pub struct HandshakeTracker {
    // Key: (remote_server_ip_16, client_port)
    active: HashMap<([u8; 16], u16), HandshakeEntry>,
    // SYN-ACK seen per flow, waiting for that flow's ClientHello.
    syn_acks: HashMap<([u8; 16], u16), SynAck>,
    last_prune: Instant,
}

impl Default for HandshakeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeTracker {
    pub const HANDSHAKE_WINDOW: Duration = Duration::from_millis(3500); // 3.5 seconds
    pub const MAX_ENTRIES: usize = 512;
    /// How long a SYN-ACK is kept while waiting for the ClientHello.
    pub const SYN_ACK_WINDOW: Duration = Duration::from_secs(10);
    pub const MAX_SYN_ACKS: usize = 4096;
    /// Largest TTL difference still treated as "same sender" (paths may
    /// change by a hop or two between the SYN-ACK and the RST).
    pub const TTL_TOLERANCE: u8 = 2;
    const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

    pub fn new() -> Self {
        Self {
            active: HashMap::with_capacity(64),
            syn_acks: HashMap::with_capacity(64),
            last_prune: Instant::now(),
        }
    }

    /// Drops expired entries at most once per second, or sooner when a map
    /// is full. Inserting therefore stays O(1) amortised even under bursts.
    fn prune(&mut self, now: Instant) {
        let full = self.active.len() >= Self::MAX_ENTRIES || self.syn_acks.len() >= Self::MAX_SYN_ACKS;
        if !full && now.duration_since(self.last_prune) < Self::PRUNE_INTERVAL {
            return;
        }
        if full && now.duration_since(self.last_prune) < Duration::from_millis(50) {
            // Already pruned very recently; a flood of spoofed SYN-ACKs must
            // not turn every packet into a full scan. Hard-cap instead.
            if self.syn_acks.len() >= Self::MAX_SYN_ACKS * 2 {
                self.syn_acks.clear();
            }
            return;
        }
        self.active
            .retain(|_, e| now.duration_since(e.at) < Self::HANDSHAKE_WINDOW);
        self.syn_acks
            .retain(|_, s| now.duration_since(s.at) < Self::SYN_ACK_WINDOW);
        self.last_prune = now;
    }

    /// Records the TTL / Hop Limit and sequence number of an inbound SYN-ACK
    /// from `server_ip` to `client_port`.
    pub fn record_syn_ack(&mut self, server_ip: [u8; 16], client_port: u16, ttl: u8, seq: u32) {
        let now = Instant::now();
        self.prune(now);
        self.syn_acks.insert((server_ip, client_port), SynAck { ttl, first_seq: seq.wrapping_add(1), at: now });
    }

    /// Records an outbound ClientHello sent to `remote_server_ip` from `client_port`.
    pub fn record_client_hello(&mut self, server_ip: [u8; 16], client_port: u16) {
        let now = Instant::now();
        self.prune(now);
        let key = (server_ip, client_port);
        let syn_ack = self.syn_acks.remove(&key).filter(|s| now.duration_since(s.at) < Self::SYN_ACK_WINDOW);
        self.active.insert(key, HandshakeEntry { at: now, syn_ack });
    }

    /// Checks whether an inbound RST from `server_ip` addressed to `client_port` arrived
    /// within the active handshake window.
    pub fn is_in_handshake_window(&mut self, server_ip: [u8; 16], client_port: u16) -> bool {
        let now = Instant::now();
        let key = (server_ip, client_port);
        if let Some(entry) = self.active.get(&key) {
            if now.duration_since(entry.at) <= Self::HANDSHAKE_WINDOW {
                return true;
            }
            self.active.remove(&key);
        }
        false
    }

    /// Decides what to do with an inbound RST carrying `rst_ttl`.
    pub fn classify_rst(&mut self, server_ip: [u8; 16], client_port: u16, rst_ttl: u8) -> RstVerdict {
        if !self.is_in_handshake_window(server_ip, client_port) {
            return RstVerdict::Pass;
        }
        match self.active.get(&(server_ip, client_port)).and_then(|e| e.syn_ack) {
            Some(syn_ack) if syn_ack.ttl.abs_diff(rst_ttl) <= Self::TTL_TOLERANCE => {
                RstVerdict::PassServerTtl
            }
            _ => RstVerdict::Drop,
        }
    }

    /// Whether an RST numbered `rst_seq` came before the server sent any data.
    /// Once it has, the numbers have moved on, so this is how a reset thrown
    /// into the handshake differs from one that follows a closed connection.
    pub fn is_before_answer(&self, server_ip: [u8; 16], client_port: u16, rst_seq: u32) -> bool {
        self.active
            .get(&(server_ip, client_port))
            .and_then(|e| e.syn_ack)
            .is_some_and(|s| s.first_seq == rst_seq)
    }
}

const DEFAULT_MIN_WORKERS: usize = 4;
const DEFAULT_MAX_WORKERS: usize = 6;
const TASK_QUEUE_CAPACITY: usize = 256;

/// Determines the optimal number of worker threads based on system logical CPU cores.
/// Clamped between 4 and 6 (sweet spot) to prevent WinDivert handle contention while handling burst concurrency.
pub fn get_optimal_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(DEFAULT_MIN_WORKERS, DEFAULT_MAX_WORKERS))
        .unwrap_or(DEFAULT_MIN_WORKERS)
}

/// Out-of-order split job handed to the worker pool.
struct ResilienceTask {
    pkt_bytes: Vec<u8>,
    meta: PacketMetadata,
    sni_split: Option<usize>,
    addr: WinDivertAddress,
    /// The packets as captured, sent instead if splitting fails.
    originals: Vec<(Vec<u8>, WinDivertAddress)>,
}

/// Default extraction directory (`%TEMP%\Yeager_bin`). The engine may use a
/// fresh `Yeager_bin-*` directory instead when this one cannot be trusted.
pub fn get_driver_dir() -> PathBuf {
    driver::default_dir()
}

/// Extracts the embedded WinDivert binaries, verifies them byte-for-byte and
/// returns the DLL path. Used by tools such as `levi_measure`; the engine
/// itself additionally keeps the verified files locked while it runs.
pub fn ensure_driver_extracted() -> Result<PathBuf, String> {
    driver::prepare().map(|locked| locked.dll_path)
}

/// Capture filters, the most selective first; WinDivert gets the first one it
/// accepts. `!impostor` keeps Levi's own crafted segments from being captured
/// again.
///
/// Outbound: packets that start a TLS ClientHello (record type 0x16, version
/// 0x03xx, handshake type 0x01), and those that end one. The end is known by
/// its last bytes: Chromium closes the extensions with an empty GREASE one
/// (`00 01 00`), and a resumed session with a binder of 32 or 48 bytes behind
/// its two lengths (`00 21 20`, `00 31 30`). Ordinary HTTPS data therefore
/// never leaves the kernel. Inbound: RSTs (for the silencer) and SYN-ACKs (to
/// learn each server's TTL / Hop Limit) from port 443.
const CAPTURE_FILTERS: [&str; 3] = [
    "(!impostor and outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0 and (\
         (tcp.PayloadLength >= 40 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) \
         or (tcp.Payload[-1] == 0x00 and tcp.Payload[-2] == 0x01 and tcp.Payload[-3] == 0x00) \
         or (tcp.Payload[-33] == 0x20 and tcp.Payload[-34] == 0x21 and tcp.Payload[-35] == 0x00) \
         or (tcp.Payload[-49] == 0x30 and tcp.Payload[-50] == 0x31 and tcp.Payload[-51] == 0x00))) \
     or (inbound and tcp.SrcPort == 443 and (tcp.Rst or (tcp.Syn and tcp.Ack)))",
    // Without the ends: a name in the second packet goes through untouched.
    "(!impostor and outbound and tcp.DstPort == 443 and tcp.PayloadLength >= 40 \
     and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) \
     or (inbound and tcp.SrcPort == 443 and (tcp.Rst or (tcp.Syn and tcp.Ack)))",
    // For a WinDivert that cannot test payload bytes.
    "(!impostor and outbound and tcp.DstPort == 443 and tcp.PayloadLength >= 40) \
     or (inbound and tcp.SrcPort == 443 and (tcp.Rst or (tcp.Syn and tcp.Ack)))",
];

/// Serialises `start*` and `stop` so two callers can never interleave
/// teardown and setup of the shared engine state.
static LIFECYCLE: Mutex<()> = Mutex::new(());

/// Last internal fault: a crash in a worker that Levi recovered from, or the
/// reason the engine stopped on its own (a crash in the capture thread).
/// Cleared on every start.
static LAST_FAULT: Mutex<Option<String>> = Mutex::new(None);

/// Number of times the engine stopped itself after an internal fault.
pub static STATS_FAULTS: AtomicUsize = AtomicUsize::new(0);

/// Returns the last internal fault since the engine started, if any. When
/// [`is_running`] turns false without the user stopping the engine, this says
/// why; Levi has then stopped capturing and passes all traffic through.
pub fn last_error() -> Option<String> {
    LAST_FAULT.lock().ok().and_then(|g| g.clone())
}

fn record_fault(msg: String) {
    STATS_FAULTS.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut g) = LAST_FAULT.lock() {
        *g = Some(msg);
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Starts the native Levi connection resilience engine with default Auto profile.
pub fn start(cfg: &Config) -> Result<(), String> {
    start_with_profile(cfg, ResilienceProfile::Auto)
}

fn open_handle(api: &WinDivertApi) -> Result<SafeHandle, String> {
    let mut refused = String::new();
    let mut accepted = None;
    for filter in CAPTURE_FILTERS {
        let filter = std::ffi::CString::new(filter).map_err(|e| e.to_string())?;
        match api.check_filter(&filter, WINDIVERT_LAYER_NETWORK) {
            Ok(_) => {
                accepted = Some(filter);
                break;
            }
            Err(e) => refused = e,
        }
    }
    let filter_cstr = accepted.ok_or(refused)?;

    let raw_handle = unsafe {
        (api.open)(
            filter_cstr.as_ptr(),
            WINDIVERT_LAYER_NETWORK,
            0, // Priority
            0, // Flags
        )
    };

    let handle = SafeHandle::from_raw(raw_handle);
    if handle.is_invalid() {
        return Err(format!(
            "Failed to open WinDivert handle (code {}). Please ensure Yeager is running as Administrator.",
            raw::last_error()
        ));
    }
    Ok(handle)
}

/// Starts the native Levi connection resilience engine with the specified transport profile.
pub fn start_with_profile(cfg: &Config, profile: ResilienceProfile) -> Result<(), String> {
    let _life = LIFECYCLE.lock().unwrap_or_else(|p| p.into_inner());
    stop_locked();

    ACTIVE_PROFILE.store(
        profile_code(profile),
        Ordering::SeqCst,
    );

    let locked = driver::prepare()?;
    let api = Arc::new(WinDivertApi::load_with_locks(&locked.dll_path, locked.locks)?);
    let handle = open_handle(&api)?;

    // Configure WinDivert queue parameters for maximum throughput and buffer capacity
    unsafe {
        (api.set_param)(handle.as_raw(), raw::WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
        (api.set_param)(handle.as_raw(), raw::WINDIVERT_PARAM_QUEUE_TIME, 2000);
        (api.set_param)(handle.as_raw(), raw::WINDIVERT_PARAM_QUEUE_SIZE, 32 * 1024 * 1024);
    }

    {
        let mut h_guard = lock(&CURRENT_HANDLE);
        *h_guard = Some((Arc::clone(&api), handle));
    }

    let initial_policy = Arc::new(RuntimePolicy {
        is_hostlist: cfg.scope == Scope::HostList,
        compat_mode: cfg.compatibility_mode_enabled,
        target_hosts: cfg
            .selected_hosts
            .iter()
            .map(|h| h.trim().to_lowercase())
            .collect(),
        custom_excluded: cfg
            .custom_excluded_domains
            .iter()
            .map(|h| h.trim().to_lowercase())
            .filter(|h| !h.is_empty())
            .collect(),
        site_profiles: RUNTIME_POLICY
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|p| p.site_profiles.clone())
            .unwrap_or_default(),
        skipped_apps: cfg.skipped_apps.iter().map(|a| a.to_lowercase()).collect(),
    });

    {
        let mut pol_guard = RUNTIME_POLICY.write().unwrap_or_else(|p| p.into_inner());
        *pol_guard = Some(Arc::clone(&initial_policy));
    }
    let local_gen = POLICY_GENERATION.fetch_add(1, Ordering::Release).wrapping_add(1);

    if let Ok(mut g) = LAST_FAULT.lock() {
        *g = None;
    }
    RUNNING.store(true, Ordering::SeqCst);

    // Bounded worker pool for out-of-order splits (Hardened, and Auto for
    // unpadded ClientHellos). Workers block on the queue and exit once every
    // sender is gone, after finishing the jobs already queued.
    let worker_count = get_optimal_worker_count();
    let (tx, rx) = sync_channel::<ResilienceTask>(TASK_QUEUE_CAPACITY);
    let rx_arc = Arc::new(Mutex::new(rx));
    let mut workers = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let rx_worker = Arc::clone(&rx_arc);
        let api_worker = Arc::clone(&api);
        let th = std::thread::spawn(move || {
            loop {
                let task = {
                    let rx_guard = match rx_worker.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    match rx_guard.recv() {
                        Ok(t) => t,
                        Err(_) => break, // every sender dropped: engine stopping
                    }
                };
                run_task(&api_worker, handle, task);
            }
        });
        workers.push(th);
    }

    {
        *lock(&WORKER_POOL) = workers;
        *lock(&TASK_SENDER) = Some(tx.clone());
    }

    // Lets a held packet go when the rest of its ClientHello does not come.
    // It ends, with nothing held back, once the capture thread is gone.
    let holding = Arc::new(Holding::default());
    let (tickets, due) = std::sync::mpsc::channel::<Ticket>();
    let releaser = {
        let (api, holding) = (Arc::clone(&api), Arc::clone(&holding));
        std::thread::spawn(move || {
            for ticket in due {
                std::thread::sleep(ticket.due.saturating_duration_since(Instant::now()));
                if let Some(held) = holding.expire(&ticket) {
                    if held.count_untouched {
                        STATS_NO_SNI_UNTOUCHED.fetch_add(1, Ordering::Relaxed);
                        STATS_BYPASSED.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = ResilienceEngine::send_raw(&api, handle, &held.pkt, &held.addr);
                }
            }
        })
    };
    lock(&WORKER_POOL).push(releaser);

    let ctx = CaptureCtx {
        api: Arc::clone(&api),
        handle,
        tx,
        holding,
        tickets,
    };
    let mut state = CaptureState {
        tracker: HandshakeTracker::new(),
        local_gen,
        policy: initial_policy,
    };

    let recv_thread = std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_loop(&ctx, &mut state);
        }));
        match outcome {
            // Fail open: never leave HTTPS diverted into a dead queue.
            Err(payload) => {
                record_fault(format!("Levi capture thread stopped: {}", panic_message(&*payload)));
                fail_open(&ctx);
            }
            // Nobody stopped the engine, so something else closed the driver
            // (another program that uses WinDivert, or its removal).
            Ok(()) if RUNNING.load(Ordering::SeqCst) => {
                record_fault("WinDivert was closed by something else".into());
                fail_open(&ctx);
            }
            Ok(()) => {}
        }
    });

    *lock(&RECV_THREAD) = Some(recv_thread);

    Ok(())
}

/// Locks a mutex, recovering the data if a previous holder panicked.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

struct CaptureCtx {
    api: Arc<WinDivertApi>,
    handle: SafeHandle,
    tx: SyncSender<ResilienceTask>,
    holding: Arc<Holding>,
    tickets: Sender<Ticket>,
}

struct CaptureState {
    tracker: HandshakeTracker,
    local_gen: usize,
    policy: Arc<RuntimePolicy>,
}

/// Runs one worker job. A panic while splitting falls back to sending the
/// original packet unchanged so the connection is not lost.
fn run_task(api: &WinDivertApi, handle: SafeHandle, task: ResilienceTask) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut addr = task.addr;
        let parsed = task.meta.to_parsed(&task.pkt_bytes);
        ResilienceEngine::fragment_and_send_multisplit(
            api,
            handle,
            &task.pkt_bytes,
            &parsed,
            task.sni_split,
            &mut addr,
        )
    }));
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            STATS_SEND_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
        Err(payload) => {
            STATS_FAULTS.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut g) = LAST_FAULT.lock() {
                *g = Some(format!("Levi worker recovered from: {}", panic_message(&*payload)));
            }
            for (pkt, addr) in &task.originals {
                let _ = ResilienceEngine::send_raw(api, handle, pkt, addr);
            }
        }
    }
}

/// Stops diverting new packets and reinjects everything already queued,
/// then marks the engine stopped. Used after an internal fault.
fn fail_open(ctx: &CaptureCtx) {
    RUNNING.store(false, Ordering::SeqCst);
    if let Some(shutdown) = ctx.api.shutdown {
        unsafe {
            shutdown(ctx.handle.as_raw(), raw::WINDIVERT_SHUTDOWN_RECV);
        }
        drain_raw(ctx);
    } else {
        // No WinDivertShutdown: closing the handle is the only way to stop
        // diverting. Take it out of CURRENT_HANDLE so stop() does not close
        // it a second time.
        let mut guard = lock(&CURRENT_HANDLE);
        if let Some((api, h)) = guard.take() {
            unsafe {
                (api.close)(h.as_raw());
            }
        }
    }
}

/// Receives until the queue is empty and reinjects every packet unchanged.
fn drain_raw(ctx: &CaptureCtx) {
    let mut buffer = vec![0u8; 65535];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;
    loop {
        let ok = unsafe {
            (ctx.api.recv)(
                ctx.handle.as_raw(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            break;
        }
        let _ = ResilienceEngine::send_raw(&ctx.api, ctx.handle, &buffer[..recv_len as usize], &addr);
    }
}

fn capture_loop(ctx: &CaptureCtx, st: &mut CaptureState) {
    let mut buffer = vec![0u8; 65535];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;

    loop {
        let res = unsafe {
            (ctx.api.recv)(
                ctx.handle.as_raw(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };

        if res == 0 {
            let err = raw::last_error();
            if err == raw::ERROR_NO_DATA
                || err == raw::ERROR_INVALID_HANDLE
                || err == raw::ERROR_OPERATION_ABORTED
            {
                // Shut down (queue drained) or handle closed.
                break;
            }
            if !RUNNING.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }

        let pkt_bytes = &buffer[..recv_len as usize];

        // Stopping: reinject what is still queued without touching it.
        if !RUNNING.load(Ordering::Relaxed) {
            let _ = ResilienceEngine::send_raw(&ctx.api, ctx.handle, pkt_bytes, &addr);
            continue;
        }

        process_packet(ctx, st, pkt_bytes, &mut addr);
    }
}

fn process_packet(ctx: &CaptureCtx, st: &mut CaptureState, pkt_bytes: &[u8], addr: &mut WinDivertAddress) {
    let api = &*ctx.api;
    let handle = ctx.handle;

    // Inbound: State-Aware RST Silencer.
    // Drops RSTs injected during the 3.5 s handshake window after a split
    // ClientHello, unless their TTL / Hop Limit matches the server's SYN-ACK
    // (then the server itself is refusing the connection and the RST must
    // reach the application immediately).
    if !addr.is_outbound() {
        if let Some(ref parsed) = ParsedPacket::parse(pkt_bytes) {
            let flags = parsed.tcp_flags;
            if (flags & packet::TCP_FLAG_RST) != 0 {
                match st.tracker.classify_rst(parsed.src_ip, parsed.dst_port, parsed.ttl) {
                    RstVerdict::Drop => {
                        STATS_DROPPED_RSTS.fetch_add(1, Ordering::Relaxed);
                        if st.tracker.is_before_answer(parsed.src_ip, parsed.dst_port, parsed.tcp_seq) {
                            STATS_ABNORMAL_RSTS.fetch_add(1, Ordering::Relaxed);
                        }
                        return;
                    }
                    RstVerdict::PassServerTtl => {
                        STATS_SERVER_RSTS_PASSED.fetch_add(1, Ordering::Relaxed);
                    }
                    RstVerdict::Pass => {}
                }
            } else if (flags & (packet::TCP_FLAG_SYN | packet::TCP_FLAG_ACK))
                == (packet::TCP_FLAG_SYN | packet::TCP_FLAG_ACK)
            {
                st.tracker.record_syn_ack(parsed.src_ip, parsed.dst_port, parsed.ttl, parsed.tcp_seq);
            }
        }
        let _ = ResilienceEngine::send_raw(api, handle, pkt_bytes, addr);
        return;
    }

    let Some(parsed) = ParsedPacket::parse(pkt_bytes) else {
        let _ = ResilienceEngine::send_raw(api, handle, pkt_bytes, addr);
        return;
    };

    // The rest of a held ClientHello, or data that only looks like it.
    if !tls::is_client_hello(parsed.payload) {
        let Some(held) = ctx.holding.take(&parsed) else {
            let _ = ResilienceEngine::send_raw(api, handle, pkt_bytes, addr);
            return;
        };
        let originals = [(held.pkt.as_slice(), held.addr), (pkt_bytes, *addr)];
        let joined = held.join(&parsed);
        match joined.as_deref().and_then(ParsedPacket::parse) {
            Some(whole) => {
                STATS_JOINED_HELLOS.fetch_add(1, Ordering::Relaxed);
                stabilize(ctx, st, joined.as_deref().unwrap_or_default(), &whole, &originals);
            }
            None => send_all(ctx, &originals),
        }
        return;
    }

    // RFC 1918 Private, CGNAT, Loopback, Link-Local & Multicast Pass-Through:
    // Keep internal network, captive portal, and router admin traffic unmodified!
    if parsed.is_private_or_local_dst() {
        let _ = ResilienceEngine::send_raw(api, handle, pkt_bytes, addr);
        return;
    }

    STATS_HANDSHAKES.fetch_add(1, Ordering::Relaxed);

    // Zero-contention check for hot-reloaded domain lists & compatibility mode:
    // Fast path is a single Acquire load; slow path (on UI config save) takes a brief
    // RwLock read guard and performs an O(1) Arc pointer clone (zero collection cloning).
    let cur_gen = POLICY_GENERATION.load(Ordering::Acquire);
    if cur_gen != st.local_gen {
        if let Ok(guard) = RUNTIME_POLICY.read()
            && let Some(ref pol) = *guard
        {
            st.policy = Arc::clone(pol);
        }
        st.local_gen = cur_gen;
    }

    // ClientHellos larger than one TCP segment (post-quantum key shares), and
    // how often their SNI is not in the first segment.
    let unfinished = tls::client_hello_record_len(parsed.payload).is_some_and(|l| l > parsed.payload.len());
    let nameless = unfinished && tls::parse_client_hello(parsed.payload).is_none_or(|inf| inf.sni.is_none());
    if unfinished {
        STATS_MULTI_SEGMENT_HELLOS.fetch_add(1, Ordering::Relaxed);
    }
    if nameless {
        STATS_SNI_BEYOND_FIRST_SEGMENT.fetch_add(1, Ordering::Relaxed);
    }

    // Observe Mode: Monitor & Telemetry only, zero packet mutation
    if ACTIVE_PROFILE.load(Ordering::Relaxed) == 3 {
        let _ = ResilienceEngine::send_raw(api, handle, pkt_bytes, addr);
        return;
    }

    if nameless && let Some(ticket) = ctx.holding.hold(pkt_bytes, &parsed, *addr, !st.policy.is_hostlist) {
        let _ = ctx.tickets.send(ticket);
        return;
    }
    stabilize(ctx, st, pkt_bytes, &parsed, &[(pkt_bytes, *addr)]);
}

fn send_all(ctx: &CaptureCtx, packets: &[(&[u8], WinDivertAddress)]) {
    for (pkt, addr) in packets {
        let _ = ResilienceEngine::send_raw(&ctx.api, ctx.handle, pkt, addr);
    }
}

/// Sends a ClientHello split the way its site needs, or unchanged.
/// `pkt_bytes` is the packet it came in, or two packets joined; `originals`
/// are the packets as captured.
fn stabilize(
    ctx: &CaptureCtx,
    st: &mut CaptureState,
    pkt_bytes: &[u8],
    parsed: &ParsedPacket,
    originals: &[(&[u8], WinDivertAddress)],
) {
    let info = tls::parse_client_hello(parsed.payload);
    let sni_opt = info.as_ref().and_then(|inf| inf.sni);
    let policy = &*st.policy;
    let site_profile = sni_opt.and_then(|s| policy.site_profile(s));

    // Observe changes nothing, and for a single site that means straight through.
    // An app to skip is skipped on every site.
    if site_profile == Some(ResilienceProfile::Observe) || apps::sent_by(&policy.skipped_apps, parsed) {
        STATS_CUSTOM_UNTOUCHED.fetch_add(1, Ordering::Relaxed);
        STATS_BYPASSED.fetch_add(1, Ordering::Relaxed);
        send_all(ctx, originals);
        return;
    }

    // Picked domains and sites with a profile of their own were named by the
    // user, so they take precedence over built-in compatibility pass-through (while DoH,
    // custom exclusions, and invalid/missing SNI still pass through).
    let wanted = site_profile.is_some()
        || policy.is_hostlist && sni_opt.is_some_and(|s| {
            policy
                .target_hosts
                .iter()
                .any(|target| matches_target_or_ecosystem(s, target))
        });

    if policy.is_hostlist && !wanted {
        send_all(ctx, originals);
        return;
    }

    // Centralized Pass-Through Evaluation (DoH, Compatibility Mode, Custom, No-SNI Fallback):
    if let Some(reason) = evaluate_pass_through(
        sni_opt,
        policy.compat_mode && !wanted,
        &policy.custom_excluded,
    ) {
        match reason {
            PassThroughReason::Doh => {
                STATS_DOH_UNTOUCHED.fetch_add(1, Ordering::Relaxed);
            }
            PassThroughReason::Storage | PassThroughReason::AvUpdate | PassThroughReason::AiApp => {
                STATS_COMPAT_UNTOUCHED.fetch_add(1, Ordering::Relaxed);
            }
            PassThroughReason::Compat => {
                STATS_COMPAT_UNTOUCHED.fetch_add(1, Ordering::Relaxed);
                STATS_GAME_PROTECTED.fetch_add(1, Ordering::Relaxed);
            }
            PassThroughReason::Custom => {
                STATS_CUSTOM_UNTOUCHED.fetch_add(1, Ordering::Relaxed);
            }
            PassThroughReason::NoSni => {
                STATS_NO_SNI_UNTOUCHED.fetch_add(1, Ordering::Relaxed);
            }
        }
        STATS_BYPASSED.fetch_add(1, Ordering::Relaxed);
        send_all(ctx, originals);
        return;
    }

    // Register handshake for state-aware RST silencer tracking ONLY when stabilizing
    st.tracker.record_client_hello(parsed.dst_ip, parsed.src_port);
    STATS_STABILIZED.fetch_add(1, Ordering::Relaxed);

    let sni_split = sni_cut_point(info.as_ref());

    // Fast, and Auto for padded ClientHellos: in-order 3-way split
    // sent inline with no added delay. Levi never rewrites the ClientHello
    // bytes themselves, only where the TCP segments begin and end.
    let mut addr = originals[0].1;
    let prof = site_profile.map_or_else(|| ACTIVE_PROFILE.load(Ordering::Relaxed), profile_code);
    if prof == 1 || (prof == 0 && tls::has_padding_extension(parsed.payload)) {
        if ResilienceEngine::fragment_and_send_multisplit_inorder(
            &ctx.api, ctx.handle, pkt_bytes, parsed, sni_split, &mut addr,
        )
        .is_err()
        {
            STATS_SEND_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }

    // Hardened, and Auto for unpadded ClientHellos (today's browsers, Steam, OpenSSL):
    // out-of-order split with 3.3-3.5 ms jitter on the worker pool, so the
    // capture thread never sleeps.
    let task = ResilienceTask {
        pkt_bytes: pkt_bytes.to_vec(),
        meta: parsed.metadata(),
        sni_split,
        addr,
        originals: originals.iter().map(|(pkt, addr)| (pkt.to_vec(), *addr)).collect(),
    };

    // Non-blocking dispatch to worker pool; fallback to raw send if queue is saturated
    if ctx.tx.try_send(task).is_err() {
        STATS_QUEUE_FULL.fetch_add(1, Ordering::Relaxed);
        send_all(ctx, originals);
    }
}

/// Where the ClientHello is cut: two bytes into the SNI (e.g. "st" | "eam...")
/// so brand names are split across TCP segments; one byte in for very short names.
fn sni_cut_point(info: Option<&tls::ClientHelloInfo<'_>>) -> Option<usize> {
    info.and_then(|inf| match (inf.sni_offset, inf.sni) {
        (Some(off), Some(sni)) if !sni.is_empty() => {
            let cut = if sni.len() > 3 { 2 } else { 1 };
            Some(off + cut)
        }
        (Some(off), _) => Some(off + 1),
        _ => None,
    })
}

/// Stops the native Levi connection resilience engine.
///
/// Teardown order matters: first stop WinDivert from queuing new packets and
/// let the capture thread reinject everything already queued, then let the
/// workers finish queued splits, and only then close the handle. Closing
/// first would drop queued packets and could let a late send hit a reused
/// handle value.
pub fn stop() {
    let _life = LIFECYCLE.lock().unwrap_or_else(|p| p.into_inner());
    stop_locked();
}

fn stop_locked() {
    RUNNING.store(false, Ordering::SeqCst);

    // Keep the handle in CURRENT_HANDLE until the threads are gone so a
    // fault path in the capture thread can still find it.
    let current = lock(&CURRENT_HANDLE).as_ref().map(|(a, h)| (Arc::clone(a), *h));

    let mut closed_early = false;
    if let Some((api, handle)) = &current {
        match api.shutdown {
            Some(shutdown) => unsafe {
                shutdown(handle.as_raw(), raw::WINDIVERT_SHUTDOWN_RECV);
            },
            None => {
                // Older DLL without WinDivertShutdown: closing is the only
                // way to unblock WinDivertRecv.
                if lock(&CURRENT_HANDLE).take().is_some() {
                    unsafe {
                        (api.close)(handle.as_raw());
                    }
                }
                closed_early = true;
            }
        }
    }

    // Capture thread drains the queue, then exits on ERROR_NO_DATA.
    if let Some(th) = lock(&RECV_THREAD).take() {
        let _ = th.join();
    }

    // Dropping the last sender lets the workers finish the queued jobs and exit.
    let _ = lock(&TASK_SENDER).take();
    let workers: Vec<_> = lock(&WORKER_POOL).drain(..).collect();
    for worker in workers {
        let _ = worker.join();
    }

    if !closed_early && let Some((api, handle)) = lock(&CURRENT_HANDLE).take() {
        unsafe {
            (api.close)(handle.as_raw());
        }
    }
    // Dropping the last Arc<WinDivertApi> releases the driver file locks.
}

/// Returns whether the native Levi engine is currently active.
pub fn is_running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

#[inline]
fn contains_ignore_ascii_case(s: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    s.as_bytes().windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Zero-allocation domain matching for hostlist scoping.
/// Matches exact domain (case-insensitive) or any subdomain (e.g. "sub.example.com" matches "example.com").
/// Prevents false positives like "evil-example.com" matching "example.com".
#[inline]
pub fn matches_host(domain: &str, target: &str) -> bool {
    if domain.eq_ignore_ascii_case(target) {
        return true;
    }
    if domain.len() > target.len() {
        let prefix_len = domain.len() - target.len();
        return domain.as_bytes()[prefix_len - 1] == b'.'
            && domain[prefix_len..].eq_ignore_ascii_case(target);
    }
    false
}

/// Matches host with ecosystem expansion for coupled platforms (e.g. Steam).
/// If the target is a core ecosystem domain, associated platform, community,
/// API, and gaming servers in the same ecosystem are automatically covered
/// without requiring the user to manually discover each individual subdomain.
/// Note: Cloud save storage buckets (GCS, S3, Azure) and content CDNs are intentionally
/// excluded from active mutation and pass through raw via [`is_cloud_storage_endpoint`].
#[inline]
pub fn matches_target_or_ecosystem(domain: &str, target: &str) -> bool {
    if matches_host(domain, target) {
        return true;
    }
    STEAM_ECOSYSTEM_DOMAINS.iter().any(|&s| target.eq_ignore_ascii_case(s))
        && STEAM_ECOSYSTEM_DOMAINS.iter().any(|&s| matches_host(domain, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_tracker_window() {
        let mut tracker = HandshakeTracker::new();
        let server_ip = [0,0,0,0,0,0,0,0,0,0,0xff,0xff,93,184,216,34];
        let client_port = 54321;

        // Record a ClientHello
        tracker.record_client_hello(server_ip, client_port);

        // Immediate RST arrival -> In window -> MUST be true
        assert!(tracker.is_in_handshake_window(server_ip, client_port));

        // Different client port -> NOT in window -> MUST be false
        assert!(!tracker.is_in_handshake_window(server_ip, 12345));

        // Different server IP -> NOT in window -> MUST be false
        let other_ip = [0,0,0,0,0,0,0,0,0,0,0xff,0xff,1,1,1,1];
        assert!(!tracker.is_in_handshake_window(other_ip, client_port));
    }

    #[test]
    fn test_resilience_profile_observe() {
        let prof = "observe".parse::<ResilienceProfile>().expect("Should parse observe");
        assert_eq!(prof, ResilienceProfile::Observe);

        let prof2 = "passive".parse::<ResilienceProfile>().expect("Should parse passive");
        assert_eq!(prof2, ResilienceProfile::Observe);
    }

    #[test]
    fn test_evaluate_pass_through_comprehensive() {
        let custom: Vec<String> = vec!["internal-company.net".to_string(), "my-custom-proxy.org".to_string()];

        // F1 & F4 & F5 (T1, T3, T8, T9): Remote tools and Game launchers with compat_mode = true
        assert_eq!(evaluate_pass_through(Some("ultraviewer"), true, &custom), Some(PassThroughReason::Compat)); // T1
        assert_eq!(evaluate_pass_through(Some("teamviewer"), true, &custom), Some(PassThroughReason::Compat));  // T3
        assert_eq!(evaluate_pass_through(Some("ultraviewer.net"), true, &custom), Some(PassThroughReason::Compat)); // T8
        assert_eq!(evaluate_pass_through(Some("connect.ultraviewer.net"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("rdp.ultraviewer.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("server.uvnc.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("master.teamviewer.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("relay.anydesk.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("relay.rustdesk.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("kessel.parsec.app"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("relay.splashtop.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("public-ubiservices.ubi.com"), true, &custom), Some(PassThroughReason::Compat)); // T9
        assert_eq!(evaluate_pass_through(Some("auth.riotgames.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("edge.rgpub.io"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("cmsassets.rgpub.io"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("dradis-prod.rdatasrv.net"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("status.riotstatus.net"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("playvalorant.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("id.zing.vn"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("gas.garena.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("am-a.akamaihd.net"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("client.battle.net"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("ext1-sin1.steamserver.net"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("cmp2-sin1.steamserver.net"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("dota2.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("api.epicgames.dev"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("marvelrivals.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("playdeltaforce.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("privacy.proximabeta.com"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("use.typekit.net"), true, &custom), Some(PassThroughReason::Compat));

        // Steam platform domains (Store, Community, API, etc.) MUST NOT be bypassed by Compatibility Mode!
        // They are actively blocked by ISP DPI in Vietnam and require transport resilience stabilization.
        assert_eq!(evaluate_pass_through(Some("steampowered.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("store.steampowered.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("api.steampowered.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("steamcommunity.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("steamstatic.com"), true, &custom), None);

        // Steam Cloud Save Storage & Game Content CDN MUST pass through raw (Reason: Storage)
        // to prevent ingress proxy resets and TLS record fragmentation aborts on Google GCS / AWS S3
        assert_eq!(evaluate_pass_through(Some("steamcloud-singapore.storage.googleapis.com"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("steamcloud-taiwan.storage.googleapis.com"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("steamcloud-hk.storage.googleapis.com"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("steamcloud-sg.s3.dualstack.ap-southeast-1.amazonaws.com"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("steamcloudsg.blob.core.windows.net"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("steamcontent.com"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("steamcloud-ord1.steamcontent.com"), true, &custom), Some(PassThroughReason::Storage));

        // Riot Games Patch & Asset CDN and VNGGames Publishing Gateway MUST pass through raw (Reason: Storage)
        assert_eq!(evaluate_pass_through(Some("riotcdn.net"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("lol.secure.dyn.riotcdn.net"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("riot-client.secure.dyn.riotcdn.net"), false, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("vn-api.vnggames.app"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("sso.vnggames.com"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("login.vnggames.com"), false, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("id.vnggames.com"), false, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("sdk.vnggames.net"), false, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("unisdk.easebar.com"), false, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("probe-x20na.easebar.com"), true, &custom), Some(PassThroughReason::Storage));
        assert_eq!(evaluate_pass_through(Some("nosdn.127.net"), false, &custom), Some(PassThroughReason::Storage));

        // F2 (T2, T4, T5, T6, T7, T12, T13): Direct IP, empty SNI, single-label, or invalid FQDN
        assert_eq!(evaluate_pass_through(None, true, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some(""), true, &custom), Some(PassThroughReason::NoSni));               // T12
        assert_eq!(evaluate_pass_through(Some("   "), true, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(None, false, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some("ultraviewer"), false, &custom), Some(PassThroughReason::NoSni));   // T2
        assert_eq!(evaluate_pass_through(Some("unknown-service"), true, &custom), Some(PassThroughReason::NoSni)); // T4
        assert_eq!(evaluate_pass_through(Some("localhost"), true, &custom), Some(PassThroughReason::NoSni));      // T5
        assert_eq!(evaluate_pass_through(Some("localhost"), false, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some("42.96.32.170"), true, &custom), Some(PassThroughReason::NoSni));   // T6
        assert_eq!(evaluate_pass_through(Some("51.222.43.134"), false, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some("2001:db8::1"), true, &custom), Some(PassThroughReason::NoSni));    // T7
        assert_eq!(evaluate_pass_through(Some("example.com."), true, &custom), Some(PassThroughReason::NoSni));   // T13
        assert_eq!(evaluate_pass_through(Some(".example.com"), true, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some("bad..domain.com"), true, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some("-bad.domain.com"), true, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some("host.123"), true, &custom), Some(PassThroughReason::NoSni));

        // Underscore hostnames (_service._tcp.example.com) intentionally fall back to NoSni pass-through
        assert_eq!(evaluate_pass_through(Some("_service._tcp.example.com"), true, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some("internal_host.local"), true, &custom), Some(PassThroughReason::NoSni));

        // Punycode IDN domains (xn--...) and mixed-case FQDNs are accepted as valid FQDNs
        assert_eq!(evaluate_pass_through(Some("xn--bcher-kva.example.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("example.xn--fiqs8s"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("Connect.UltraViewer.NET"), true, &custom), Some(PassThroughReason::Compat));
        assert_eq!(evaluate_pass_through(Some("Sub.Internal-Company.NET"), false, &custom), Some(PassThroughReason::Custom));

        // F6: DoH resolvers ALWAYS pass-through, even when compat_mode = false!
        assert_eq!(evaluate_pass_through(Some("cloudflare-dns.com"), false, &custom), Some(PassThroughReason::Doh));
        assert_eq!(evaluate_pass_through(Some("dns.google"), false, &custom), Some(PassThroughReason::Doh));
        assert_eq!(evaluate_pass_through(Some("dns.quad9.net"), false, &custom), Some(PassThroughReason::Doh));
        assert_eq!(evaluate_pass_through(Some("dns.adguard-dns.com"), false, &custom), Some(PassThroughReason::Doh));

        // F3: When compat_mode = false, game/remote domains are NOT passed through!
        assert_eq!(evaluate_pass_through(Some("connect.ultraviewer.net"), false, &custom), None);
        assert_eq!(evaluate_pass_through(Some("public-ubiservices.ubi.com"), false, &custom), None);
        assert_eq!(evaluate_pass_through(Some("auth.riotgames.com"), false, &custom), None);
        assert_eq!(evaluate_pass_through(Some("edge.rgpub.io"), false, &custom), None);
        assert_eq!(evaluate_pass_through(Some("dradis-prod.rdatasrv.net"), false, &custom), None);
        assert_eq!(evaluate_pass_through(Some("id.zing.vn"), false, &custom), None);
        assert_eq!(evaluate_pass_through(Some("am-a.akamaihd.net"), false, &custom), None);

        // Custom excluded domains pass through regardless of compat_mode
        assert_eq!(evaluate_pass_through(Some("internal-company.net"), false, &custom), Some(PassThroughReason::Custom));
        assert_eq!(evaluate_pass_through(Some("sub.internal-company.net"), false, &custom), Some(PassThroughReason::Custom));

        // F7: Standard websites that should be stabilized (None = not passed through)
        assert_eq!(evaluate_pass_through(Some("google.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("facebook.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("discord.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("youtube.com"), true, &custom), None);
    }

    #[test]
    fn every_engine_doh_provider_passes_through_raw() {
        // Hange can use any of these; Levi must never touch their ClientHello.
        for p in common::DohProvider::ALL {
            let host = p.server_name();
            assert!(is_builtin_doh(host), "{host} missing from BUILTIN_DOH_DOMAINS");
            assert_eq!(
                evaluate_pass_through(Some(host), false, &[]),
                Some(PassThroughReason::Doh),
                "{host}"
            );
        }
    }

    #[test]
    fn test_is_builtin_bypass_domains() {
        // DoH resolvers: MUST match is_builtin_doh and is_builtin_bypass, but NOT is_builtin_compat
        assert!(is_builtin_doh("cloudflare-dns.com"));
        assert!(is_builtin_doh("dns.google"));
        assert!(is_builtin_doh("dns.adguard-dns.com"));
        assert!(!is_builtin_compat("cloudflare-dns.com"));
        assert!(is_builtin_bypass("cloudflare-dns.com"));

        // Compat ecosystems & sensitive WAF endpoints: MUST match is_builtin_compat and is_builtin_bypass, but NOT is_builtin_doh
        assert!(is_builtin_compat("public-ubiservices.ubi.com"));
        assert!(is_builtin_compat("connect.ubisoft.com"));
        assert!(is_builtin_compat("connect.ultraviewer.net"));
        assert!(is_builtin_compat("master.teamviewer.com"));
        assert!(is_builtin_compat("relay.anydesk.com"));
        assert!(is_builtin_compat("relay.rustdesk.com"));
        assert!(is_builtin_compat("vn-api.vnggames.app"));
        assert!(is_builtin_compat("sso.vnggames.com"));
        assert!(is_builtin_compat("lienminh.vnggames.com"));
        assert!(is_builtin_compat("id.zing.vn"));
        assert!(is_builtin_compat("gas.garena.com"));
        assert!(is_builtin_compat("am-a.akamaihd.net"));
        assert!(!is_builtin_doh("connect.ultraviewer.net"));
        assert!(is_builtin_bypass("connect.ultraviewer.net"));

        // Target domains that should be stabilized (MUST NOT match either)
        assert!(!is_builtin_bypass("discord.com"));
        assert!(!is_builtin_bypass("google.com"));
        assert!(!is_builtin_bypass("youtube.com"));
        assert!(!is_builtin_bypass("notubi.com"));
    }

    #[test]
    fn test_steam_ecosystem_expansion_in_hostlist() {
        // When user targets steampowered.com in Scope::HostList, core Steam platform endpoints
        // (Community, Store, API, CM servers) are automatically covered.
        assert!(matches_target_or_ecosystem("community.steamstatic.com", "steampowered.com"));
        assert!(matches_target_or_ecosystem("steamcommunity.com", "steampowered.com"));
        assert!(matches_target_or_ecosystem("store.steampowered.com", "steampowered.com"));
        assert!(matches_target_or_ecosystem("api.steampowered.com", "steampowered.com"));
        assert!(matches_target_or_ecosystem("images.steamusercontent.com", "steampowered.com"));
        assert!(matches_target_or_ecosystem("api.steamgames.com", "steampowered.com"));
        assert!(matches_target_or_ecosystem("cm1.steamserver.net", "steampowered.com"));

        // Direct matching still works for non-Steam targets
        assert!(matches_target_or_ecosystem("sub.example.com", "example.com"));
        assert!(!matches_target_or_ecosystem("otherdomain.com", "example.com"));

        // Cloud save storage buckets (GCS, S3, Azure) and content CDN are intentionally NOT matched
        // as active resilience mutation targets; they pass through raw via is_cloud_storage_endpoint!
        assert!(!matches_target_or_ecosystem("steamcloud-singapore.storage.googleapis.com", "steampowered.com"));
        assert!(!matches_target_or_ecosystem("steamcloud-taiwan.storage.googleapis.com", "steampowered.com"));
        assert!(!matches_target_or_ecosystem("steamcloud-hk.storage.googleapis.com", "steampowered.com"));
        assert!(!matches_target_or_ecosystem("steamcloud-sg.s3.dualstack.ap-southeast-1.amazonaws.com", "steampowered.com"));
        assert!(!matches_target_or_ecosystem("steamcloudsg.blob.core.windows.net", "steampowered.com"));
        assert!(!matches_target_or_ecosystem("steamcontent.com", "steampowered.com"));
    }

    #[test]
    fn test_is_cloud_storage_endpoint() {
        // Multi-cloud Cloud Save Storage Buckets used by Steam
        assert!(is_cloud_storage_endpoint("steamcloud-singapore.storage.googleapis.com"));
        assert!(is_cloud_storage_endpoint("steamcloud-taiwan.storage.googleapis.com"));
        assert!(is_cloud_storage_endpoint("steamcloud-hk.storage.googleapis.com"));
        assert!(is_cloud_storage_endpoint("steamcloud-sg.s3.dualstack.ap-southeast-1.amazonaws.com"));
        assert!(is_cloud_storage_endpoint("steamcloudsg.blob.core.windows.net"));

        // Generic cloud storage endpoints
        assert!(is_cloud_storage_endpoint("storage.googleapis.com"));
        assert!(is_cloud_storage_endpoint("mybucket.storage.googleapis.com"));
        assert!(is_cloud_storage_endpoint("mybucket.s3.amazonaws.com"));
        assert!(is_cloud_storage_endpoint("mybucket.blob.core.windows.net"));

        // Steam content distribution CDN
        assert!(is_cloud_storage_endpoint("steamcontent.com"));
        assert!(is_cloud_storage_endpoint("steamcloud-ord1.steamcontent.com"));

        // Riot Games & VNGGames content distribution, patch CDN, and compliance API
        assert!(is_cloud_storage_endpoint("riotcdn.net"));
        assert!(is_cloud_storage_endpoint("lol.secure.dyn.riotcdn.net"));
        assert!(is_cloud_storage_endpoint("riot-client.secure.dyn.riotcdn.net"));
        assert!(is_cloud_storage_endpoint("riotcdn.com"));
        assert!(is_cloud_storage_endpoint("vn-api.vnggames.app"));
        assert!(is_cloud_storage_endpoint("sso.vnggames.com"));
        assert!(is_cloud_storage_endpoint("sdk.vnggames.net"));
        assert!(is_cloud_storage_endpoint("cdn-apo.vnggames.com"));
        assert!(is_cloud_storage_endpoint("unisdk.easebar.com"));
        assert!(is_cloud_storage_endpoint("x20na.gdl.easebar.com"));
        assert!(is_cloud_storage_endpoint("nosdn.127.net"));
        assert!(is_cloud_storage_endpoint("playernetwork.intlgame.com"));
        assert!(is_cloud_storage_endpoint("anticheatexpert.com"));
        assert!(is_cloud_storage_endpoint("gcloudsdk.com"));
        assert!(is_cloud_storage_endpoint("lm.licenses.adobe.com"));
        assert!(is_cloud_storage_endpoint("ims-na1.adobelogin.com"));
        assert!(is_cloud_storage_endpoint("cc-api-storage.adobe.io"));

        // Non-storage domains that must be stabilized (must NOT match)
        assert!(!is_cloud_storage_endpoint("store.steampowered.com"));
        assert!(!is_cloud_storage_endpoint("steamcommunity.com"));
        assert!(!is_cloud_storage_endpoint("discord.com"));
        assert!(!is_cloud_storage_endpoint("youtube.com"));
    }

    #[test]
    fn a_site_keeps_its_own_profile() {
        let policy = RuntimePolicy {
            site_profiles: vec![
                ("example.com".into(), ResilienceProfile::Fast),
                ("video.example.com".into(), ResilienceProfile::Hardened),
            ],
            ..RuntimePolicy::default()
        };
        assert_eq!(policy.site_profile("www.example.com"), Some(ResilienceProfile::Fast));
        assert_eq!(policy.site_profile("a.video.example.com"), Some(ResilienceProfile::Hardened));
        assert_eq!(policy.site_profile("badexample.com"), None);
    }

    #[test]
    fn test_concurrent_update_lists_and_hot_path_reads() {
        // Initialize runtime policy
        update_lists(
            &["discord.com".to_string()],
            &["alpha.internal.net".to_string()],
            true,
        );

        let writer = std::thread::spawn(|| {
            for i in 0..500 {
                let compat = i % 2 == 0;
                let custom = if compat {
                    vec!["alpha.internal.net".to_string()]
                } else {
                    vec!["beta.internal.net".to_string()]
                };
                let selected = vec![format!("host-{i}.example.com")];
                update_lists(&selected, &custom, compat);
            }
        });

        let mut readers = Vec::new();
        for _ in 0..4 {
            readers.push(std::thread::spawn(|| {
                let mut local_gen = 0usize;
                let mut active = Arc::new(RuntimePolicy::default());
                for _ in 0..2000 {
                    let cur_gen = POLICY_GENERATION.load(Ordering::Acquire);
                    if cur_gen != local_gen {
                        if let Ok(guard) = RUNTIME_POLICY.read() {
                            if let Some(ref pol) = *guard {
                                active = Arc::clone(pol);
                            }
                        }
                        local_gen = cur_gen;
                    }
                    // Verify atomic snapshot consistency: when compat_mode is true, alpha.internal.net
                    // is in custom_excluded; when false, beta.internal.net is in custom_excluded.
                    if !active.custom_excluded.is_empty() {
                        if active.compat_mode {
                            assert_eq!(
                                evaluate_pass_through(Some("alpha.internal.net"), active.compat_mode, &active.custom_excluded),
                                Some(PassThroughReason::Custom)
                            );
                            assert_eq!(
                                evaluate_pass_through(Some("ultraviewer"), active.compat_mode, &active.custom_excluded),
                                Some(PassThroughReason::Compat)
                            );
                        } else {
                            assert_eq!(
                                evaluate_pass_through(Some("beta.internal.net"), active.compat_mode, &active.custom_excluded),
                                Some(PassThroughReason::Custom)
                            );
                            assert_eq!(
                                evaluate_pass_through(Some("ultraviewer"), active.compat_mode, &active.custom_excluded),
                                Some(PassThroughReason::NoSni)
                            );
                        }
                    }
                }
            }));
        }

        writer.join().expect("Writer thread should not panic");
        for r in readers {
            r.join().expect("Reader thread should not panic");
        }
    }

    #[test]
    fn test_bitdefender_av_update_matcher_cases() {
        let custom: Vec<String> = Vec::new();

        // Exact apex matches (always-on, even with compat_mode = false)
        assert_eq!(evaluate_pass_through(Some("bitdefender.com"), false, &custom), Some(PassThroughReason::AvUpdate));
        assert_eq!(evaluate_pass_through(Some("bitdefender.net"), false, &custom), Some(PassThroughReason::AvUpdate));

        // Subdomains / update endpoints (with compat_mode = false and true)
        assert_eq!(evaluate_pass_through(Some("upgrade.bitdefender.com"), false, &custom), Some(PassThroughReason::AvUpdate));
        assert_eq!(evaluate_pass_through(Some("download.bitdefender.com"), true, &custom), Some(PassThroughReason::AvUpdate));
        assert_eq!(evaluate_pass_through(Some("lv2.bitdefender.com"), false, &custom), Some(PassThroughReason::AvUpdate));
        assert_eq!(evaluate_pass_through(Some("update.cloud.2d585.cdn.bitdefender.net"), false, &custom), Some(PassThroughReason::AvUpdate));
        assert_eq!(evaluate_pass_through(Some("connect.nimbus.bitdefender.net"), true, &custom), Some(PassThroughReason::AvUpdate));

        // Case insensitivity
        assert_eq!(evaluate_pass_through(Some("UPGRADE.BITDEFENDER.COM"), false, &custom), Some(PassThroughReason::AvUpdate));
        assert_eq!(evaluate_pass_through(Some("Update.Cloud.2D585.CDN.Bitdefender.NET"), false, &custom), Some(PassThroughReason::AvUpdate));

        // Non-matches (must NOT false-positive on suffix collisions or lookalikes)
        assert_eq!(evaluate_pass_through(Some("evil-bitdefender.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("mybitdefender.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("bitdefender.com.evil.com"), true, &custom), None);
        assert_eq!(evaluate_pass_through(Some("bitdefender.org"), true, &custom), None);

        // Helper classification invariants
        assert!(is_builtin_av_update("upgrade.bitdefender.com"));
        assert!(is_builtin_bypass("upgrade.bitdefender.com"));
        assert!(!is_builtin_compat("upgrade.bitdefender.com"));
        assert!(!is_builtin_doh("upgrade.bitdefender.com"));
    }

    #[test]
    fn test_bitdefender_flow_decision_bypasses_split_and_rst_drop() {
        use crate::adaptive::{AdaptiveMaps, ClientHello, ClientHelloAction, FlowKey, ProfileConfig};

        let custom: Vec<String> = Vec::new();
        let mut machine = AdaptiveMaps::new();
        let mut tracker = HandshakeTracker::new();
        let cfg = ProfileConfig::default();
        let now = std::time::Instant::now();

        let exempt_flow = FlowKey {
            src_ip: [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_ip: [104, 18, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 51001,
            dst_port: 443,
            family: 4,
        };
        let exempt_sni = Some("upgrade.bitdefender.com");

        // Exempt flow passes through raw (no split) even with compat_mode = false
        assert_eq!(evaluate_pass_through(exempt_sni, false, &custom), Some(PassThroughReason::AvUpdate));
        let action = machine.on_client_hello(
            &ClientHello {
                flow: exempt_flow,
                sni: exempt_sni,
                compat_mode: false,
                custom_excluded: &custom,
                seq: 100,
                payload: vec![0u8; 64],
                cuts: vec![16, 32],
            },
            &cfg,
            now,
        );
        assert_eq!(action, ClientHelloAction::SendRaw);

        // Exempt flow is NOT registered in HandshakeTracker, so inbound RSTs are not dropped
        assert!(!tracker.is_in_handshake_window(exempt_flow.dst_ip, exempt_flow.src_port));

        // Non-exempt flow is unchanged: splits and registers in HandshakeTracker
        let normal_flow = FlowKey {
            src_ip: [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_ip: [93, 184, 216, 34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 51002,
            dst_port: 443,
            family: 4,
        };
        let normal_sni = Some("example.com");
        assert_eq!(evaluate_pass_through(normal_sni, false, &custom), None);
        let normal_action = machine.on_client_hello(
            &ClientHello {
                flow: normal_flow,
                sni: normal_sni,
                compat_mode: false,
                custom_excluded: &custom,
                seq: 100,
                payload: vec![0u8; 64],
                cuts: vec![16, 32],
            },
            &cfg,
            now,
        );
        assert_eq!(normal_action, ClientHelloAction::Enqueued);
        tracker.record_client_hello(normal_flow.dst_ip, normal_flow.src_port);
        assert!(tracker.is_in_handshake_window(normal_flow.dst_ip, normal_flow.src_port));
    }

    #[test]
    fn test_builtin_av_update_list_integrity() {
        let mut seen = std::collections::HashSet::new();
        assert!(!BUILTIN_AV_UPDATE_DOMAINS.is_empty());
        for &entry in BUILTIN_AV_UPDATE_DOMAINS {
            assert!(!entry.trim().is_empty(), "empty entry in BUILTIN_AV_UPDATE_DOMAINS");
            assert_eq!(entry, entry.trim(), "untrimmed entry: {entry:?}");
            assert_eq!(entry, entry.to_ascii_lowercase(), "non-lowercase entry: {entry:?}");
            assert!(is_valid_fqdn_sni(entry), "invalid FQDN entry: {entry:?}");
            assert!(seen.insert(entry), "duplicate entry in BUILTIN_AV_UPDATE_DOMAINS: {entry:?}");
        }
    }

    #[test]
    fn test_ai_app_matcher_cases() {
        let custom: Vec<String> = Vec::new();

        // Always-on matches across all required AI providers (with compat_mode = false and true)
        let positive_cases = [
            // OpenAI / ChatGPT
            "openai.com",
            "auth.openai.com",
            "api.openai.com",
            "chatgpt.com",
            "persistent.oaistatic.com",
            "files.oaiusercontent.com",
            // Anthropic / Claude
            "anthropic.com",
            "api.anthropic.com",
            "claude.ai",
            "platform.claude.com",
            "a.claudeusercontent.com",
            // Google Gemini & Gemini Desktop
            "gemini.google.com",
            "gemini.google",
            "aistudio.google.com",
            "makersuite.google.com",
            "signaler-pa.clients6.google.com",
            "alkalimakersuite-pa.clients6.google.com",
            "generativelanguage.googleapis.com",
            "aiplatform.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "signaler-pa.googleapis.com",
            "fcm.googleapis.com",
            "clientservices.googleapis.com",
            "accounts.google.com",
            "apis.google.com",
            "oauth2.googleapis.com",
            "mtalk.google.com",
            // Qwen
            "chat.qwen.ai",
            "chat.qwenlm.ai",
            "dashscope.aliyuncs.com",
            "dashscope-intl.aliyuncs.com",
            // DeepSeek
            "chat.deepseek.com",
            "api.deepseek.com",
            // xAI
            "api.x.ai",
            "grok.com",
            // Mistral
            "api.mistral.ai",
            "chat.mistral.ai",
            // GitHub Copilot
            "api.githubcopilot.com",
            "api.individual.githubcopilot.com",
            "copilot.github.com",
            "copilot-proxy.githubusercontent.com",
            "copilot-telemetry.githubusercontent.com",
            // Cursor
            "api2.cursor.sh",
            "cursor.com",
            "api2.cursorapi.com",
            // Perplexity
            "www.perplexity.ai",
            "pplx.ai",
            // Poe
            "poe.com",
            "api.poe.com",
            // Hugging Face
            "huggingface.co",
            "api-inference.huggingface.co",
            "hf.co",
            // Devin + Windsurf/Codeium auth gate
            "app.devin.ai",
            "app.beta.devin.ai",
            "api.cognition.ai",
            "beta.devinenterprise.com",
            "staging.itsdev.in",
            "windsurf.com",
            "register.windsurf.com",
            "cdn.windsurf.com",
            "server.codeium.com",
            "inference.codeium.com",
            "windsurf-stable.codeiumdata.com",
            "windsurf.fedstart.com",
        ];

        for host in positive_cases {
            assert_eq!(
                evaluate_pass_through(Some(host), false, &custom),
                Some(PassThroughReason::AiApp),
                "expected AiApp pass-through (compat=false) for {host}"
            );
            assert_eq!(
                evaluate_pass_through(Some(host), true, &custom),
                Some(PassThroughReason::AiApp),
                "expected AiApp pass-through (compat=true) for {host}"
            );
        }

        // Case insensitivity
        assert_eq!(
            evaluate_pass_through(Some("REGISTER.WINDSURF.COM"), false, &custom),
            Some(PassThroughReason::AiApp)
        );
        assert_eq!(
            evaluate_pass_through(Some("Server.Codeium.COM"), false, &custom),
            Some(PassThroughReason::AiApp)
        );
        assert_eq!(
            evaluate_pass_through(Some("Auth.OpenAI.COM"), false, &custom),
            Some(PassThroughReason::AiApp)
        );

        // Negative cases: lookalikes, suffix collisions, wrong TLDs, and broad non-AI domains
        let negative_cases = [
            "evil-openai.com",
            "mychatgpt.com",
            "openai.com.evil.com",
            "claude.org",
            "evil-windsurf.com",
            "mycodeium.com",
            "codeium.com.attacker.net",
            "windsurf.org",
            "devin.com",
            "fake-deepseek.com",
            "not-cursor.sh",
            "fake-huggingface.co",
            "google.com",
            "www.google.com",
            "github.com",
            "gist.github.com",
            "example.com",
        ];

        for host in negative_cases {
            assert_eq!(
                evaluate_pass_through(Some(host), true, &custom),
                None,
                "expected NO pass-through for lookalike/non-AI host {host}"
            );
        }

        // Fail-open on missing / invalid SNI
        assert_eq!(evaluate_pass_through(None, false, &custom), Some(PassThroughReason::NoSni));
        assert_eq!(evaluate_pass_through(Some(""), false, &custom), Some(PassThroughReason::NoSni));

        // Helper classification invariants
        assert!(is_builtin_ai_app("register.windsurf.com"));
        assert!(is_builtin_ai_app("server.codeium.com"));
        assert!(is_builtin_bypass("register.windsurf.com"));
        assert!(!is_builtin_compat("register.windsurf.com"));
        assert!(!is_builtin_doh("register.windsurf.com"));
        assert!(!is_builtin_av_update("register.windsurf.com"));
    }

    #[test]
    fn test_ai_app_flow_decision_bypasses_split_and_rst_drop() {
        use crate::adaptive::{AdaptiveMaps, ClientHello, ClientHelloAction, FlowKey, ProfileConfig};

        let custom: Vec<String> = Vec::new();
        let mut machine = AdaptiveMaps::new();
        let mut tracker = HandshakeTracker::new();
        let cfg = ProfileConfig::default();
        let now = std::time::Instant::now();

        for (port, exempt_sni) in [
            (52001, Some("register.windsurf.com")),
            (52002, Some("server.codeium.com")),
            (52003, Some("app.devin.ai")),
        ] {
            let exempt_flow = FlowKey {
                src_ip: [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                dst_ip: [104, 18, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                src_port: port,
                dst_port: 443,
                family: 4,
            };

            assert_eq!(
                evaluate_pass_through(exempt_sni, false, &custom),
                Some(PassThroughReason::AiApp)
            );
            let action = machine.on_client_hello(
                &ClientHello {
                    flow: exempt_flow,
                    sni: exempt_sni,
                    compat_mode: false,
                    custom_excluded: &custom,
                    seq: 100,
                    payload: vec![0u8; 64],
                    cuts: vec![16, 32],
                },
                &cfg,
                now,
            );
            assert_eq!(action, ClientHelloAction::SendRaw);
            assert!(!tracker.is_in_handshake_window(exempt_flow.dst_ip, exempt_flow.src_port));
        }

        // Non-exempt flow is unchanged: splits and registers in HandshakeTracker
        let normal_flow = FlowKey {
            src_ip: [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_ip: [93, 184, 216, 34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 52004,
            dst_port: 443,
            family: 4,
        };
        let normal_sni = Some("example.com");
        assert_eq!(evaluate_pass_through(normal_sni, false, &custom), None);
        let normal_action = machine.on_client_hello(
            &ClientHello {
                flow: normal_flow,
                sni: normal_sni,
                compat_mode: false,
                custom_excluded: &custom,
                seq: 100,
                payload: vec![0u8; 64],
                cuts: vec![16, 32],
            },
            &cfg,
            now,
        );
        assert_eq!(normal_action, ClientHelloAction::Enqueued);
        tracker.record_client_hello(normal_flow.dst_ip, normal_flow.src_port);
        assert!(tracker.is_in_handshake_window(normal_flow.dst_ip, normal_flow.src_port));
    }

    #[test]
    fn test_builtin_ai_domains_list_integrity() {
        let mut seen = std::collections::HashSet::new();
        assert!(!BUILTIN_AI_DOMAINS.is_empty());
        for &entry in BUILTIN_AI_DOMAINS {
            assert!(!entry.trim().is_empty(), "empty entry in BUILTIN_AI_DOMAINS");
            assert_eq!(entry, entry.trim(), "untrimmed entry: {entry:?}");
            assert_eq!(entry, entry.to_ascii_lowercase(), "non-lowercase entry: {entry:?}");
            assert!(is_valid_fqdn_sni(entry), "invalid FQDN entry: {entry:?}");
            assert!(seen.insert(entry), "duplicate entry in BUILTIN_AI_DOMAINS: {entry:?}");
        }
    }

    #[test]
    fn rst_with_server_ttl_passes_and_injected_rst_drops() {
        let mut tracker = HandshakeTracker::new();
        let server = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 104, 16, 1, 1];
        tracker.record_syn_ack(server, 50000, 52, 1000);
        tracker.record_client_hello(server, 50000);

        // Same TTL (or within tolerance) as the SYN-ACK: the server itself reset.
        assert_eq!(tracker.classify_rst(server, 50000, 52), RstVerdict::PassServerTtl);
        assert_eq!(tracker.classify_rst(server, 50000, 50), RstVerdict::PassServerTtl);
        // Very different TTL inside the window: injected by a middlebox.
        assert_eq!(tracker.classify_rst(server, 50000, 250), RstVerdict::Drop);
        assert_eq!(tracker.classify_rst(server, 50000, 60), RstVerdict::Drop);
        // Before the server's first byte, the number is the one after its SYN-ACK.
        assert!(tracker.is_before_answer(server, 50000, 1001));
        assert!(!tracker.is_before_answer(server, 50000, 5200));
        assert!(!tracker.is_before_answer(server, 50009, 1001));

        // No SYN-ACK seen: keep the old behaviour (drop inside the window).
        tracker.record_client_hello(server, 50001);
        assert_eq!(tracker.classify_rst(server, 50001, 52), RstVerdict::Drop);

        // Untracked flow: pass.
        assert_eq!(tracker.classify_rst(server, 50002, 52), RstVerdict::Pass);
    }

    #[test]
    fn tracker_stays_bounded_under_syn_ack_flood() {
        let mut tracker = HandshakeTracker::new();
        for i in 0..(HandshakeTracker::MAX_SYN_ACKS * 3) {
            let mut ip = [0u8; 16];
            ip[12..16].copy_from_slice(&(i as u32).to_be_bytes());
            tracker.record_syn_ack(ip, (i % 60000) as u16, 64, 0);
        }
        assert!(tracker.syn_acks.len() <= HandshakeTracker::MAX_SYN_ACKS * 2);
    }

    #[test]
    fn sni_cut_point_splits_inside_the_name() {
        let info = tls::ClientHelloInfo { sni: Some("steampowered.com"), sni_offset: Some(120) };
        assert_eq!(sni_cut_point(Some(&info)), Some(122));
        let short = tls::ClientHelloInfo { sni: Some("x.y"), sni_offset: Some(120) };
        assert_eq!(sni_cut_point(Some(&short)), Some(121));
        let none = tls::ClientHelloInfo { sni: None, sni_offset: None };
        assert_eq!(sni_cut_point(Some(&none)), None);
    }

    #[test]
    fn capture_filter_only_takes_client_hellos_and_handshake_control() {
        assert!(CAPTURE_FILTERS[0].contains("tcp.Payload[0] == 0x16"));
        assert!(CAPTURE_FILTERS[0].contains("tcp.Payload[5] == 0x01"));
        assert!(CAPTURE_FILTERS[0].contains("!impostor"));
        assert!(CAPTURE_FILTERS[0].contains("tcp.Syn and tcp.Ack"));
        assert!(CAPTURE_FILTERS[2].contains("tcp.Syn and tcp.Ack"));
    }

    #[test]
    fn cloud_storage_matching_is_case_insensitive() {
        assert!(is_cloud_storage_endpoint("SteamCloud-eu.Storage.GoogleApis.com"));
        assert!(is_cloud_storage_endpoint("bucket.S3.DualStack.us-east-1.amazonaws.com"));
        assert!(!is_cloud_storage_endpoint("steamcloud.example.com"));
        assert!(!is_cloud_storage_endpoint("s3.dualstack"));
    }

    /// The UI builds its suggestion lists from REMOTE_TOOL_DOMAINS and
    /// GAME_PLATFORM_DOMAINS, while the engine checks UNIFIED_COMPAT_DOMAINS.
    /// Keep them in sync so a domain added in one place is not silently
    /// missing from the other.
    #[test]
    fn compat_lists_stay_in_sync() {
        use std::collections::BTreeSet;
        // Steam hosts that are deliberately stabilized, never passed through.
        const STEAM_ALWAYS_STABILIZED: &[&str] =
            &["steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com"];
        // Extra compat-only entries that have no UI list of their own.
        const COMPAT_ONLY: &[&str] = &[
            "adobe.com",
            "adobe.io",
            "adobelogin.com",
            "adobesc.com",
            "typekit.net",
            "typekit.com",
            "ftcdn.net",
        ];

        let ui: BTreeSet<&str> = REMOTE_TOOL_DOMAINS
            .iter()
            .chain(GAME_PLATFORM_DOMAINS.iter())
            .copied()
            .filter(|d| !STEAM_ALWAYS_STABILIZED.contains(d))
            .collect();
        let engine: BTreeSet<&str> = UNIFIED_COMPAT_DOMAINS
            .iter()
            .copied()
            .filter(|d| !COMPAT_ONLY.contains(d))
            .collect();
        assert_eq!(ui, engine);

        for d in STEAM_ALWAYS_STABILIZED {
            assert!(!UNIFIED_COMPAT_DOMAINS.contains(d), "{} must not be in the compat list", d);
        }
        let unique: BTreeSet<&str> = UNIFIED_COMPAT_DOMAINS.iter().copied().collect();
        assert_eq!(unique.len(), UNIFIED_COMPAT_DOMAINS.len(), "duplicate compat entry");
    }

    #[test]
    fn stop_without_start_is_harmless() {
        stop();
        stop();
        assert!(!is_running());
        assert_eq!(last_error(), None);
    }
}
