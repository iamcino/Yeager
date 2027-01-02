//! Shared types for the Yeager workspace.
//!
//! Every crate talks through these types so that `app`, `levi`, `erwin` and
//! `hange` stay decoupled. See the Technical Design Document for the role of
//! each crate.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub mod doh;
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
    /// Hardened, or Fast for a ClientHello padded to a fixed size.
    #[default]
    Auto,
    /// Fast: 3-way In-Order Multi-Split (0ms added delay, optimal for gaming & VPN tunnels).
    Fast,
    /// Hardened: Out-of-Order Multi-Split with calibrated jitter for enhanced stream stability.
    Hardened,
    /// Observe: passive, counts handshakes and injected resets without
    /// changing any packet.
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
            Congestion::Auto => lang::tr("Tự động", "Auto"),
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
    /// Quad9: Swiss non-profit, blocks known malware domains, keeps no IP addresses.
    Quad9,
    /// Control D's free unfiltered resolver (`p0`), no query logs.
    #[serde(rename = "controld")]
    ControlD,
    /// Cisco OpenDNS Standard.
    #[serde(rename = "opendns")]
    OpenDns,
    /// The server the user typed in, see [`doh`]. Stands for Cloudflare
    /// while none is set.
    Custom,
}

impl DohProvider {
    /// The built-in providers, in the order shown to the user. New providers go at the end so saved
    /// choices and UI indexes keep their meaning.
    pub const ALL: [DohProvider; 6] = [
        DohProvider::Cloudflare,
        DohProvider::Google,
        DohProvider::AdGuard,
        DohProvider::Quad9,
        DohProvider::ControlD,
        DohProvider::OpenDns,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DohProvider::Custom => doh::current().map_or(DohProvider::Cloudflare.label(), |c| c.host),
            DohProvider::Cloudflare => "Cloudflare",
            DohProvider::Google => "Google",
            DohProvider::AdGuard => "AdGuard",
            DohProvider::Quad9 => "Quad9",
            DohProvider::ControlD => "Control D",
            DohProvider::OpenDns => "OpenDNS",
        }
    }

    /// Name on the resolver's TLS certificate.
    pub fn server_name(self) -> &'static str {
        match self {
            DohProvider::Custom => doh::current().map_or(DohProvider::Cloudflare.server_name(), |c| c.host),
            DohProvider::Cloudflare => "cloudflare-dns.com",
            DohProvider::Google => "dns.google",
            DohProvider::AdGuard => "dns.adguard-dns.com",
            DohProvider::Quad9 => "dns.quad9.net",
            DohProvider::ControlD => "freedns.controld.com",
            DohProvider::OpenDns => "doh.opendns.com",
        }
    }

    pub fn template(self) -> &'static str {
        match self {
            DohProvider::Custom => doh::current().map_or(DohProvider::Cloudflare.template(), |c| c.url),
            DohProvider::Cloudflare => "https://cloudflare-dns.com/dns-query",
            DohProvider::Google => "https://dns.google/dns-query",
            DohProvider::AdGuard => "https://dns.adguard-dns.com/dns-query",
            DohProvider::Quad9 => "https://dns.quad9.net/dns-query",
            DohProvider::ControlD => "https://freedns.controld.com/p0",
            DohProvider::OpenDns => "https://doh.opendns.com/dns-query",
        }
    }

    /// The HTTP path of [`Self::template`], for example `/dns-query`.
    pub fn path(self) -> &'static str {
        let t = self.template();
        let host_at = t.find("://").map_or(0, |i| i + 3);
        t[host_at..].find('/').map_or("/", |i| &t[host_at + i..])
    }

    /// What the resolver filters on its own, if anything, so the app can say
    /// what is lost when it falls back to another provider.
    pub fn filters(self) -> Option<(&'static str, &'static str)> {
        match self {
            DohProvider::AdGuard => Some(("quảng cáo", "ads")),
            DohProvider::Quad9 => Some(("tên miền độc hại", "malicious domains")),
            _ => None,
        }
    }

    /// Resolver addresses: two IPv4, then two IPv6. The user's own server has
    /// at least one IPv4 address and maybe no IPv6 one.
    pub fn servers(self) -> &'static [&'static str] {
        match self {
            DohProvider::Custom => doh::current().map_or(DohProvider::Cloudflare.servers(), |c| c.servers),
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
            DohProvider::Quad9 => &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
            DohProvider::ControlD => &["76.76.2.0", "76.76.10.0", "2606:1a40::", "2606:1a40:1::"],
            DohProvider::OpenDns => &[
                "208.67.222.222",
                "208.67.220.220",
                "2620:119:35::35",
                "2620:119:53::53",
            ],
        }
    }
}

#[cfg(test)]
mod doh_provider_tests {
    use super::DohProvider;

    #[test]
    fn every_provider_has_two_v4_then_two_v6() {
        for p in DohProvider::ALL {
            let ips: Vec<std::net::IpAddr> = p.servers().iter().map(|s| s.parse().unwrap()).collect();
            assert_eq!(ips.len(), 4, "{p:?}");
            assert!(ips[0].is_ipv4() && ips[1].is_ipv4(), "{p:?}");
            assert!(ips[2].is_ipv6() && ips[3].is_ipv6(), "{p:?}");
            assert!(p.template().starts_with(&format!("https://{}/", p.server_name())), "{p:?}");
        }
    }

    #[test]
    fn path_comes_from_template() {
        assert_eq!(DohProvider::Cloudflare.path(), "/dns-query");
        assert_eq!(DohProvider::ControlD.path(), "/p0");
    }

    #[test]
    fn saved_names_stay_stable() {
        for (p, name) in [
            (DohProvider::Cloudflare, "\"cloudflare\""),
            (DohProvider::AdGuard, "\"adguard\""),
            (DohProvider::Quad9, "\"quad9\""),
            (DohProvider::ControlD, "\"controld\""),
            (DohProvider::OpenDns, "\"opendns\""),
        ] {
            assert_eq!(serde_json::to_string(&p).unwrap(), name);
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
    /// The user's own server, kept while another one is in use.
    pub doh_custom: Option<doh::CustomDoh>,
    /// Let the local DNS use whichever of Cloudflare and Google answers
    /// faster, instead of `doh_provider`.
    pub doh_auto: bool,
    /// Run the local DNS (cache, HTTP/3) on port 53; off = Windows' own DoH only.
    pub doh_http3: bool,
    pub connect_on_launch: bool,
    pub launch_at_login: bool,
    // The other Appearance choices (light/dark, density, language) are saved by
    // Cino-UI's `bootstrap!` in its own `appearance.ini`, as in the other
    // apps on the kit. Their old keys in config.json are ignored on load and
    // dropped on the next save.
    /// Look for a new release at start and every few hours.
    pub check_updates: bool,
    pub transport_profile: TransportProfile,
    /// The material of the window: 0 porcelain, 1 glass, 2 paper, 3 ink, 6 cinder, 7 the
    /// plain Classic look. `None`
    /// until the first start with these looks.
    pub material: Option<u8>,
    /// The colour cinder burns in: 0 orange, 1 red, 2 green, 3 blue, 4 violet.
    pub flame: u8,
    /// The accent of Classic: 1 green, 2 orange, 3 pink, 4 violet, 5 aqua, 6 blue.
    /// 0 is none picked yet, which 1.13.0 showed as blue and is aqua since.
    pub classic_accent: u8,
    /// Whether to dress up for Christmas. On until another look is picked in
    /// its season; outside it `material` shows.
    pub festive: bool,
    /// The same for Tết.
    pub tet: bool,
    /// Window size in logical pixels, as the user last left it.
    pub window_size: Option<[u32; 2]>,
    /// Whether compatibility pass-through mode for game launchers and remote tools is enabled.
    #[serde(alias = "game_protection_enabled")]
    pub compatibility_mode_enabled: bool,
    /// User-defined domains excluded from transport resilience (raw pass-through).
    pub custom_excluded_domains: Vec<String>,
    /// Programs whose connections go around the engine, by file name in lower
    /// case ("discord.exe").
    pub skipped_apps: Vec<String>,
    /// Attach EDNS Client Subnet (/24) when the provider uses it (Google), so
    /// CDNs route to the nearest PoP. Off by default for privacy.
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
    /// Block ads and trackers in the local DNS with a HaGeZi list.
    pub blocklist_enabled: bool,
    /// HaGeZi list id: light, multi, pro.mini, pro, pro.plus.mini, pro.plus,
    /// ultimate.mini or ultimate.
    pub blocklist_list: String,
    /// Also block malicious domains (HaGeZi TIF mini).
    pub blocklist_tif: bool,
    /// Sites the engine handles in their own way, found by "Site won't open?".
    pub site_profiles: BTreeMap<String, TransportProfile>,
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
            doh_custom: None,
            doh_auto: true,
            doh_http3: true,
            connect_on_launch: true,
            launch_at_login: false,
            check_updates: true,
            transport_profile: TransportProfile::default(),
            material: None,
            flame: 0,
            classic_accent: 0,
            festive: true,
            tet: true,
            window_size: None,
            compatibility_mode_enabled: true,
            custom_excluded_domains: Vec::new(),
            skipped_apps: Vec::new(),
            dns_ecs_enabled: false,
            dns_prefer_ipv4: false,
            dns_split_enabled: true,
            dns_split_lan_enabled: true,
            dns_split_netbird_enabled: true,
            dns_split_tailscale_enabled: true,
            dns_lan_custom_server: None,
            dns_split_upgrade_prompt_dismissed: false,
            blocklist_enabled: false,
            blocklist_list: "pro".to_string(),
            blocklist_tif: false,
            site_profiles: BTreeMap::new(),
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
    fn old_appearance_keys_still_load() {
        // A config saved before appearance moved to Cino-UI's appearance.ini
        // still loads; its appearance keys are ignored and the rest is kept.
        let cfg: Config = serde_json::from_str(
            r##"{"dark": false, "accent": "#34c759", "theme_family": 1, "glass_style": 2,
                "glass_icon_style": 0, "glass_opacity": 80, "frosted": true,
                "language": "en", "tcp_enabled": false}"##,
        )
        .unwrap();
        let same: Config = serde_json::from_str(r#"{"tcp_enabled": false}"#).unwrap();
        assert_eq!(cfg, same);
    }

    #[test]
    fn split_dns_default_true() {
        assert!(Config::default().dns_split_enabled);
    }
}
