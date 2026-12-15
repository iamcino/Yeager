//! Shared types for the Yeager workspace.
//!
//! Every crate talks through these types so that `app`, `levi`, `erwin` and
//! `hange` stay decoupled. See the Technical Design Document for the role of
//! each crate.

use serde::{Deserialize, Serialize};
use std::fmt;

pub mod domain;
pub mod lang;
pub mod process;

pub use lang::Language;

/// Which connections the transport resilience engine (`levi`) acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Every outbound TLS connection on port 443.
    #[default]
    All,
    /// Only the hosts in the user's list (split tunneling).
    HostList,
}

impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Scope::All => lang::tr("Toàn bộ", "All"),
            Scope::HostList => lang::tr("Theo tên miền", "By domain"),
        }
    }
}

/// Transport resilience profiles for `levi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportProfile {
    /// Auto-detects network environment, defaulting to In-Order 0ms split.
    Auto,
    /// Fast: 3-way In-Order Multi-Split (0ms added delay, optimal for gaming & VPN tunnels).
    Fast,
    /// Hardened: Out-of-Order Multi-Split with calibrated jitter for enhanced stream stability.
    Hardened,
    /// Observe: passive, counts handshakes and injected resets without
    /// changing any packet. Shipped default: a fresh install (or a config
    /// missing the key) starts passive and never self-enables an active
    /// profile; Auto/Fast/Hardened stay user-selectable.
    #[default]
    Observe,
}

impl TransportProfile {
    pub const ALL: [TransportProfile; 4] = [
        TransportProfile::Auto,
        TransportProfile::Fast,
        TransportProfile::Hardened,
        TransportProfile::Observe,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TransportProfile::Auto => lang::tr("Tự động", "Auto"),
            TransportProfile::Fast => lang::tr("Tối ưu tốc độ", "Fast"),
            TransportProfile::Hardened => lang::tr("Tăng cường", "Hardened"),
            TransportProfile::Observe => lang::tr("Giám sát", "Observe"),
        }
    }
}

/// TCP congestion controller requested by the user, applied by `erwin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Congestion {
    /// Follow the engine state automatically (see the TDD §3 Erwin).
    #[default]
    Auto,
    Bbr2,
    Cubic,
    Ctcp,
}

impl Congestion {
    pub const ALL: [Congestion; 4] = [
        Congestion::Auto,
        Congestion::Bbr2,
        Congestion::Cubic,
        Congestion::Ctcp,
    ];

    /// The netsh/PowerShell provider name, or `None` for `Auto`.
    pub fn provider(self) -> Option<&'static str> {
        match self {
            Congestion::Auto => None,
            Congestion::Bbr2 => Some("bbr2"),
            Congestion::Cubic => Some("cubic"),
            Congestion::Ctcp => Some("ctcp"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Congestion::Auto => lang::tr("Tự động", "Automatic"),
            Congestion::Bbr2 => "BBRv2",
            Congestion::Cubic => "CUBIC",
            Congestion::Ctcp => "CTCP",
        }
    }
}

/// DNS over HTTPS upstream used by `hange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DohProvider {
    #[default]
    Cloudflare,
    Google,
    /// AdGuard's default (filtering) resolver: blocks ads and trackers.
    #[serde(rename = "adguard")]
    AdGuard,
}

impl DohProvider {
    pub const ALL: [DohProvider; 3] = [DohProvider::Cloudflare, DohProvider::Google, DohProvider::AdGuard];

    pub fn label(self) -> &'static str {
        match self {
            DohProvider::Cloudflare => "Cloudflare",
            DohProvider::Google => "Google",
            DohProvider::AdGuard => "AdGuard",
        }
    }

    /// Name on the resolver's TLS certificate.
    pub fn server_name(self) -> &'static str {
        match self {
            DohProvider::Cloudflare => "cloudflare-dns.com",
            DohProvider::Google => "dns.google",
            DohProvider::AdGuard => "dns.adguard-dns.com",
        }
    }

    pub fn template(self) -> &'static str {
        match self {
            DohProvider::Cloudflare => "https://cloudflare-dns.com/dns-query",
            DohProvider::Google => "https://dns.google/dns-query",
            DohProvider::AdGuard => "https://dns.adguard-dns.com/dns-query",
        }
    }

    /// Resolver addresses, IPv4 first then IPv6.
    pub fn servers(self) -> &'static [&'static str] {
        match self {
            DohProvider::Cloudflare => &[
                "1.1.1.1",
                "1.0.0.1",
                "2606:4700:4700::1111",
                "2606:4700:4700::1001",
            ],
            DohProvider::Google => &[
                "8.8.8.8",
                "8.8.4.4",
                "2001:4860:4860::8888",
                "2001:4860:4860::8844",
            ],
            DohProvider::AdGuard => &[
                "94.140.14.14",
                "94.140.15.15",
                "2a10:50c0::ad1:ff",
                "2a10:50c0::ad2:ff",
            ],
        }
    }
}

/// Persistent user configuration, stored as JSON by `erwin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub scope: Scope,
    /// Selected target hosts for `Scope::HostList` (alias `hosts` for backwards compatibility).
    #[serde(alias = "hosts")]
    pub selected_hosts: Vec<String>,
    pub congestion: Congestion,
    /// Erwin's TCP tuning, independent of the engine and DoH.
    pub tcp_enabled: bool,
    /// Erwin's low-latency settings (ACKs, throttling, adapter power saving).
    pub low_latency: bool,
    pub doh_enabled: bool,
    pub doh_provider: DohProvider,
    /// Let the local DNS use whichever of Cloudflare and Google answers
    /// faster, instead of `doh_provider`.
    pub doh_auto: bool,
    /// Run the local DNS (cache, HTTP/3) on port 53; off = Windows' own DoH only.
    pub doh_http3: bool,
    pub connect_on_launch: bool,
    pub launch_at_login: bool,
    pub dark: bool,
    /// Accent color as `#rrggbb`.
    pub accent: String,
    /// Look for a new release at start and every few hours.
    pub check_updates: bool,
    /// UI language; `None` until the user picks one, then follows Windows.
    pub language: Option<Language>,
    pub transport_profile: TransportProfile,
    /// Window size in logical pixels, as the user last left it.
    pub window_size: Option<[u32; 2]>,
    /// Whether compatibility pass-through mode for game launchers and remote tools is enabled.
    #[serde(alias = "game_protection_enabled")]
    pub compatibility_mode_enabled: bool,
    /// User-defined domains excluded from transport resilience (raw pass-through).
    pub custom_excluded_domains: Vec<String>,
    /// Attach EDNS Client Subnet (/24) and prefer ECS-capable DoH (Google) in Auto mode
    /// so CDNs route to the nearest PoP.
    pub dns_ecs_enabled: bool,
    /// Suppress AAAA (IPv6) answers on the local DNS stub to prevent stalls on broken IPv6 routes.
    pub dns_prefer_ipv4: bool,
    /// Master toggle for split DNS (LAN + mesh domains). Field-level default
    /// false so an old config missing the key deserializes to false; a fresh
    /// install (no file) gets true via [`Config::default`].
    #[serde(default)]
    pub dns_split_enabled: bool,
    /// Per-feature toggles, defaulting to true when the key is absent.
    #[serde(default = "default_true")]
    pub dns_split_lan_enabled: bool,
    #[serde(default = "default_true")]
    pub dns_split_netbird_enabled: bool,
    #[serde(default = "default_true")]
    pub dns_split_tailscale_enabled: bool,
    /// Optional override for the LAN DNS server.
    pub dns_lan_custom_server: Option<String>,
    /// Whether the one-time upgrade prompt has been dismissed.
    #[serde(default)]
    pub dns_split_upgrade_prompt_dismissed: bool,
}

/// Default for boolean fields that should be on when the key is absent.
pub fn default_true() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            scope: Scope::default(),
            selected_hosts: [
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "discordapp.net",
                "discord.media",
            ]
            .map(String::from)
            .to_vec(),
            congestion: Congestion::default(),
            tcp_enabled: true,
            low_latency: false,
            doh_enabled: true,
            doh_provider: DohProvider::default(),
            doh_auto: true,
            doh_http3: true,
            connect_on_launch: true,
            launch_at_login: false,
            dark: true,
            accent: "#0a7aff".into(),
            check_updates: true,
            language: None,
            // Observer by default: no active engine profile until the user picks one.
            transport_profile: TransportProfile::Observe,
            window_size: None,
            compatibility_mode_enabled: true,
            custom_excluded_domains: Vec::new(),
            dns_ecs_enabled: true,
            dns_prefer_ipv4: false,
            dns_split_enabled: true,
            dns_split_lan_enabled: true,
            dns_split_netbird_enabled: true,
            dns_split_tailscale_enabled: true,
            dns_lan_custom_server: None,
            dns_split_upgrade_prompt_dismissed: false,
        }
    }
}

/// Error shared across crates. Messages are user facing, in the
/// language of [`lang::current`] when they were made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backward_compatibility_serde_aliases() {
        // BC1: v1.1.0 JSON with "game_protection_enabled" reads as compatibility_mode_enabled
        let json_v110 = r#"{"game_protection_enabled": true}"#;
        let cfg: Config = serde_json::from_str(json_v110).expect("Should deserialize v1.1.0 config");
        assert!(cfg.compatibility_mode_enabled);

        // BC2: Older JSON with "hosts" reads as selected_hosts
        let json_hosts = r#"{"hosts": ["example.com", "test.org"]}"#;
        let cfg2: Config = serde_json::from_str(json_hosts).expect("Should deserialize hosts config");
        assert_eq!(cfg2.selected_hosts, vec!["example.com".to_string(), "test.org".to_string()]);

        // BC3: Empty / missing JSON uses safe defaults
        let json_empty = "{}";
        let cfg3: Config = serde_json::from_str(json_empty).expect("Should deserialize empty config");
        assert!(cfg3.compatibility_mode_enabled);
        assert!(!cfg3.selected_hosts.is_empty());

        // Split DNS: old JSON missing key -> false
        let cfg_old: Config = serde_json::from_str("{}").unwrap();
        assert!(!cfg_old.dns_split_enabled);

        // Split DNS: explicit true preserved
        let cfg_on: Config = serde_json::from_str(r#"{"dns_split_enabled": true}"#).unwrap();
        assert!(cfg_on.dns_split_enabled);

        // Sub-features default true when absent
        let cfg_sub: Config = serde_json::from_str("{}").unwrap();
        assert!(cfg_sub.dns_split_lan_enabled);
        assert!(cfg_sub.dns_split_netbird_enabled);
        assert!(cfg_sub.dns_split_tailscale_enabled);
        assert!(cfg_sub.dns_lan_custom_server.is_none());
        assert!(!cfg_sub.dns_split_upgrade_prompt_dismissed);
    }

    #[test]
    fn split_dns_default_true() {
        assert!(Config::default().dns_split_enabled);
    }

    #[test]
    fn default_transport_profile_is_observe() {
        // Fresh install must not self-enable an active engine profile.
        assert_eq!(Config::default().transport_profile, TransportProfile::Observe);
        assert_ne!(Config::default().transport_profile, TransportProfile::Auto);
        assert_ne!(Config::default().transport_profile, TransportProfile::Fast);
        assert_ne!(Config::default().transport_profile, TransportProfile::Hardened);
        assert_eq!(TransportProfile::default(), TransportProfile::Observe);

        // Old JSON missing the key deserializes to Observe.
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.transport_profile, TransportProfile::Observe);

        // Explicit choices still parse: Auto/Fast/Hardened stay selectable.
        for (json, want) in [
            ("auto", TransportProfile::Auto),
            ("fast", TransportProfile::Fast),
            ("hardened", TransportProfile::Hardened),
            ("observe", TransportProfile::Observe),
        ] {
            let cfg: Config =
                serde_json::from_str(&format!(r#"{{"transport_profile":"{json}"}}"#)).unwrap();
            assert_eq!(cfg.transport_profile, want);
        }
    }
}
