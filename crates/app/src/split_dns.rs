//! Pure UI state derivation, custom-server validation, and upgrade-prompt
//! helpers for the Split DNS settings section.

use common::{Config, lang::tr};
use hange::system::{LanBadgeState, SplitDnsStatus};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeTone {
    Neutral,
    Ok,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadgeDisplay {
    pub text: String,
    pub tone: BadgeTone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitDnsUiState {
    pub lan: BadgeDisplay,
    pub netbird: BadgeDisplay,
    pub tailscale: BadgeDisplay,
    pub deferral_banner: bool,
    pub stub_less: bool,
    pub lan_placeholder: String,
}

/// Derives all Split DNS badge labels, tones, and banners from the latest
/// cached [`SplitDnsStatus`] snapshot without performing any I/O or probes.
pub fn derive_split_ui_state(status: Option<&SplitDnsStatus>, enabled: bool) -> SplitDnsUiState {
    derive_split_ui_state_with_lang(status, enabled, common::lang::is_en())
}

fn derive_split_ui_state_with_lang(
    status: Option<&SplitDnsStatus>,
    enabled: bool,
    en: bool,
) -> SplitDnsUiState {
    let t = |vi: &str, en_s: &str| -> String {
        if en { en_s.to_string() } else { vi.to_string() }
    };
    let Some(st) = status.filter(|_| enabled) else {
        return SplitDnsUiState {
            lan: BadgeDisplay {
                text: t("Không có DNS cục bộ", "No local DNS"),
                tone: BadgeTone::Neutral,
            },
            netbird: BadgeDisplay {
                text: t("Không phát hiện", "Not detected"),
                tone: BadgeTone::Neutral,
            },
            tailscale: BadgeDisplay {
                text: t("Không phát hiện", "Not detected"),
                tone: BadgeTone::Neutral,
            },
            deferral_banner: false,
            stub_less: false,
            lan_placeholder: t("Tự động", "Auto"),
        };
    };

    let lan = match st.lan.state {
        LanBadgeState::Active => {
            let ip = st.lan.ip.as_deref().unwrap_or("");
            BadgeDisplay {
                text: if ip.is_empty() {
                    t("Đang bật", "Active")
                } else {
                    format!("{} - {ip}", t("Đang bật", "Active"))
                },
                tone: BadgeTone::Ok,
            }
        }
        LanBadgeState::WarningIspDns => {
            let ip = st.lan.ip.as_deref().unwrap_or("");
            BadgeDisplay {
                text: if ip.is_empty() {
                    t("Cảnh báo - ISP DNS", "Warning - ISP DNS")
                } else {
                    format!("{} - ISP DNS {ip}", t("Cảnh báo", "Warning"))
                },
                tone: BadgeTone::Warn,
            }
        }
        LanBadgeState::NoLocalDns => BadgeDisplay {
            text: t("Không có DNS cục bộ", "No local DNS"),
            tone: BadgeTone::Neutral,
        },
    };

    let lan_placeholder = match &st.lan.ip {
        Some(ip) if !ip.is_empty() => format!("{} ({ip})", t("Tự động", "Auto")),
        _ => t("Tự động", "Auto"),
    };

    let netbird = format_mesh_badge(&st.netbird, None, en);
    let tailscale = format_mesh_badge(&st.tailscale, Some("100.100.100.100"), en);

    SplitDnsUiState {
        lan,
        netbird,
        tailscale,
        deferral_banner: st.deferral_banner,
        stub_less: st.stub_less,
        lan_placeholder,
    }
}

fn format_mesh_badge(
    mesh: &hange::system::MeshBadge,
    fallback_ip: Option<&str>,
    en: bool,
) -> BadgeDisplay {
    if !mesh.active {
        return BadgeDisplay {
            text: if en { "Not detected" } else { "Không phát hiện" }.to_string(),
            tone: BadgeTone::Neutral,
        };
    }
    let active_lbl = if en { "Active" } else { "Đang bật" };
    let dom_lbl = if en {
        if mesh.domains == 1 { "domain" } else { "domains" }
    } else {
        "tên miền"
    };
    let ip = mesh.ip.as_deref().or(fallback_ip);
    let text = match ip {
        Some(ip) if !ip.is_empty() => format!("{active_lbl} - {ip} ({} {dom_lbl})", mesh.domains),
        _ => format!("{active_lbl} ({} {dom_lbl})", mesh.domains),
    };
    BadgeDisplay {
        text,
        tone: BadgeTone::Ok,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomServerError {
    InvalidSyntaxOrReserved,
    ProbeFailed,
}

impl CustomServerError {
    pub fn message(self) -> &'static str {
        match self {
            CustomServerError::InvalidSyntaxOrReserved => tr(
                "Địa chỉ IP không hợp lệ (không dùng được loopback, 0.0.0.0 hoặc IP của stub).",
                "Invalid IP address (loopback, unspecified, and stub listener IPs are rejected).",
            ),
            CustomServerError::ProbeFailed => tr(
                "Máy chủ DNS tùy chỉnh không trả lời khi kiểm tra. Cấu hình chưa được lưu.",
                "Custom DNS server did not answer probe. Configuration unchanged.",
            ),
        }
    }
}

/// Validates a custom LAN DNS server string. Empty input means "clear override
/// (Auto)". Rejects unparsable strings, loopback, unspecified, and stub
/// listener addresses.
pub fn validate_custom_server_input(
    input: &str,
    stub_listeners: &[IpAddr],
) -> Result<Option<IpAddr>, CustomServerError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !hange::detect::validate_lan_custom_server(trimmed, stub_listeners) {
        return Err(CustomServerError::InvalidSyntaxOrReserved);
    }
    let ip = trimmed
        .parse::<IpAddr>()
        .map_err(|_| CustomServerError::InvalidSyntaxOrReserved)?;
    Ok(Some(ip))
}

/// Validates and probes `input` before mutating `cfg.dns_lan_custom_server`.
/// If validation or `probe(ip)` fails, `cfg` is left untouched.
#[cfg(test)]
pub fn apply_custom_server_with_probe<F>(
    cfg: &mut Config,
    input: &str,
    stub_listeners: &[IpAddr],
    probe: F,
) -> Result<Option<String>, CustomServerError>
where
    F: FnOnce(IpAddr) -> bool,
{
    let parsed = validate_custom_server_input(input, stub_listeners)?;
    match parsed {
        None => {
            cfg.dns_lan_custom_server = None;
            Ok(None)
        }
        Some(ip) => {
            if !probe(ip) {
                return Err(CustomServerError::ProbeFailed);
            }
            let s = ip.to_string();
            cfg.dns_lan_custom_server = Some(s.clone());
            Ok(Some(s))
        }
    }
}

/// Returns true when an upgraded install (or damaged config) defaulted Split
/// DNS to OFF and the user has not dismissed the one-time upgrade prompt yet.
pub fn should_show_upgrade_prompt(cfg: &Config) -> bool {
    !cfg.dns_split_enabled && !cfg.dns_split_upgrade_prompt_dismissed
}

pub fn dismiss_upgrade_prompt(cfg: &mut Config) {
    cfg.dns_split_upgrade_prompt_dismissed = true;
}

pub fn enable_from_upgrade_prompt(cfg: &mut Config) {
    cfg.dns_split_enabled = true;
    cfg.dns_split_upgrade_prompt_dismissed = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hange::system::{LanBadge, MeshBadge, SplitDnsStatus, TickState, tick_step};
    use hange::detect::DetectionSnapshot;

    fn sample_status() -> SplitDnsStatus {
        SplitDnsStatus {
            lan: LanBadge {
                state: LanBadgeState::NoLocalDns,
                ip: None,
            },
            netbird: MeshBadge {
                active: false,
                ip: None,
                domains: 0,
            },
            tailscale: MeshBadge {
                active: false,
                ip: None,
                domains: 0,
            },
            deferral_banner: false,
            stub_less: false,
        }
    }

    #[test]
    fn badge_lan_active_warning_and_nolocal() {
        let mut st = sample_status();
        st.lan = LanBadge {
            state: LanBadgeState::Active,
            ip: Some("192.168.1.1".to_string()),
        };
        let ui_active = derive_split_ui_state_with_lang(Some(&st), true, true);
        assert_eq!(ui_active.lan.text, "Active - 192.168.1.1");
        assert_eq!(ui_active.lan.tone, BadgeTone::Ok);
        assert_eq!(ui_active.lan_placeholder, "Auto (192.168.1.1)");

        st.lan = LanBadge {
            state: LanBadgeState::WarningIspDns,
            ip: Some("8.8.8.8".to_string()),
        };
        let ui_warn = derive_split_ui_state_with_lang(Some(&st), true, true);
        assert_eq!(ui_warn.lan.text, "Warning - ISP DNS 8.8.8.8");
        assert_eq!(ui_warn.lan.tone, BadgeTone::Warn);

        st.lan = LanBadge {
            state: LanBadgeState::NoLocalDns,
            ip: None,
        };
        let ui_none = derive_split_ui_state_with_lang(Some(&st), true, true);
        assert_eq!(ui_none.lan.text, "No local DNS");
        assert_eq!(ui_none.lan.tone, BadgeTone::Neutral);
        assert_eq!(ui_none.lan_placeholder, "Auto");
    }

    #[test]
    fn badge_netbird_and_tailscale_domain_counts() {
        let mut st = sample_status();
        st.netbird = MeshBadge {
            active: true,
            ip: Some("10.47.0.1".to_string()),
            domains: 3,
        };
        st.tailscale = MeshBadge {
            active: true,
            ip: Some("100.100.100.100".to_string()),
            domains: 2,
        };
        let ui = derive_split_ui_state_with_lang(Some(&st), true, true);
        assert_eq!(ui.netbird.text, "Active - 10.47.0.1 (3 domains)");
        assert_eq!(ui.netbird.tone, BadgeTone::Ok);
        assert_eq!(ui.tailscale.text, "Active - 100.100.100.100 (2 domains)");
        assert_eq!(ui.tailscale.tone, BadgeTone::Ok);

        let st_off = sample_status();
        let ui_off = derive_split_ui_state_with_lang(Some(&st_off), true, true);
        assert_eq!(ui_off.netbird.text, "Not detected");
        assert_eq!(ui_off.tailscale.text, "Not detected");
    }

    #[test]
    fn badge_vietnamese_labels_have_diacritics() {
        let mut st = sample_status();
        st.lan = LanBadge {
            state: LanBadgeState::Active,
            ip: Some("172.16.1.1".to_string()),
        };
        st.tailscale = MeshBadge {
            active: true,
            ip: Some("100.100.100.100".to_string()),
            domains: 2,
        };
        let ui = derive_split_ui_state_with_lang(Some(&st), true, false);
        assert_eq!(ui.lan.text, "Đang bật - 172.16.1.1");
        assert_eq!(ui.lan_placeholder, "Tự động (172.16.1.1)");
        assert_eq!(ui.netbird.text, "Không phát hiện");
        assert_eq!(ui.tailscale.text, "Đang bật - 100.100.100.100 (2 tên miền)");

        st.lan = LanBadge {
            state: LanBadgeState::WarningIspDns,
            ip: Some("8.8.8.8".to_string()),
        };
        let ui_warn = derive_split_ui_state_with_lang(Some(&st), true, false);
        assert_eq!(ui_warn.lan.text, "Cảnh báo - ISP DNS 8.8.8.8");

        let ui_off = derive_split_ui_state_with_lang(None, false, false);
        assert_eq!(ui_off.lan.text, "Không có DNS cục bộ");
        assert_eq!(ui_off.lan_placeholder, "Tự động");
    }

    #[test]
    fn badge_deferral_banner_and_stub_less() {
        let mut st = sample_status();
        st.deferral_banner = true;
        st.stub_less = true;
        let ui = derive_split_ui_state_with_lang(Some(&st), true, true);
        assert!(ui.deferral_banner);
        assert!(ui.stub_less);

        // Master toggle off hides deferral/stub-less and resets badges.
        let ui_disabled = derive_split_ui_state_with_lang(Some(&st), false, true);
        assert!(!ui_disabled.deferral_banner);
        assert!(!ui_disabled.stub_less);
        assert_eq!(ui_disabled.lan.text, "No local DNS");
    }

    #[test]
    fn custom_server_validation_and_probe_on_save() {
        let listeners: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "192.168.1.53".parse().unwrap()];
        let mut cfg = Config::default();
        cfg.dns_lan_custom_server = Some("192.168.1.2".to_string());

        // Loopback, unparsable, unspecified, and stub listeners are rejected without changing cfg.
        for bad in ["127.0.0.1", "::1", "0.0.0.0", "not-an-ip", "192.168.1.53"] {
            let err = apply_custom_server_with_probe(&mut cfg, bad, &listeners, |_| true).unwrap_err();
            assert_eq!(err, CustomServerError::InvalidSyntaxOrReserved);
            assert_eq!(cfg.dns_lan_custom_server.as_deref(), Some("192.168.1.2"));
        }

        // Failed probe rejects save and leaves config unchanged.
        let err = apply_custom_server_with_probe(&mut cfg, "192.168.1.99", &listeners, |_| false)
            .unwrap_err();
        assert_eq!(err, CustomServerError::ProbeFailed);
        assert_eq!(cfg.dns_lan_custom_server.as_deref(), Some("192.168.1.2"));

        // Successful probe saves trimmed IP.
        let saved = apply_custom_server_with_probe(&mut cfg, " 192.168.1.99 ", &listeners, |_| true)
            .unwrap();
        assert_eq!(saved.as_deref(), Some("192.168.1.99"));
        assert_eq!(cfg.dns_lan_custom_server.as_deref(), Some("192.168.1.99"));

        // Empty input clears override back to Auto.
        let cleared = apply_custom_server_with_probe(&mut cfg, "   ", &listeners, |_| true).unwrap();
        assert_eq!(cleared, None);
        assert_eq!(cfg.dns_lan_custom_server, None);
    }

    #[test]
    fn upgrade_prompt_persistence_and_fresh_default() {
        // Fresh install: split DNS ON, no prompt.
        let fresh = Config::default();
        assert!(fresh.dns_split_enabled);
        assert!(!should_show_upgrade_prompt(&fresh));

        // Upgraded install (missing dns_split_enabled key): OFF + prompt shown.
        let mut upgraded: Config = serde_json::from_str("{}").unwrap();
        assert!(!upgraded.dns_split_enabled);
        assert!(should_show_upgrade_prompt(&upgraded));

        // Dismissal persists across JSON save/load.
        dismiss_upgrade_prompt(&mut upgraded);
        assert!(!should_show_upgrade_prompt(&upgraded));
        let json = serde_json::to_string(&upgraded).unwrap();
        let reloaded: Config = serde_json::from_str(&json).unwrap();
        assert!(!should_show_upgrade_prompt(&reloaded));

        // Enabling from prompt turns split DNS on and dismisses prompt.
        let mut upgraded2: Config = serde_json::from_str("{}").unwrap();
        enable_from_upgrade_prompt(&mut upgraded2);
        assert!(upgraded2.dns_split_enabled);
        assert!(upgraded2.dns_split_upgrade_prompt_dismissed);
        assert!(!should_show_upgrade_prompt(&upgraded2));
    }

    #[test]
    fn live_apply_path_reaches_tick_state_without_restart() {
        let mut cfg = Config::default();
        cfg.dns_split_lan_enabled = true;
        cfg.dns_lan_custom_server = Some("192.168.1.7".to_string());
        let listeners: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];

        hange::set_split_config_from_common(&cfg, listeners.clone());
        let mut snap_cfg = hange::split_tick_config_snapshot().expect("config reaches tick");
        assert_eq!(snap_cfg.custom_server.as_deref(), Some("192.168.1.7"));
        assert!(snap_cfg.lan_enabled);
        snap_cfg.custom_server_probe_ok = Some(true);

        let snap = DetectionSnapshot {
            adapters: Vec::new(),
            managed_guids: Vec::new(),
            lan_snapshots: Default::default(),
            netbird: hange::detect::NetBirdDetection {
                daemon_connected: false,
                peer_domain: None,
                netbird_ip: None,
                reverse_zones: Vec::new(),
                resolvers: Vec::new(),
                domains: Vec::new(),
                route_all: false,
                l2_fallback: false,
            },
            tailscale: hange::detect::TailscaleDetection {
                backend_running: false,
                magic_dns_suffix: None,
                magic_dns_enabled: false,
                resolvers: Vec::new(),
                reverse_zones: Vec::new(),
                l2_fallback: false,
            },
            catch_all: Default::default(),
            route_all_netbird: false,
            route_all_effective: false,
            validated_lan_candidates: vec!["192.168.1.1".parse().unwrap()],
        };
        let mut state = TickState::default();
        let fx = tick_step(&mut state, snap.clone(), &snap_cfg, true);
        assert!(fx.semantic_change);
        assert_eq!(state.table.lan_resolvers, vec!["192.168.1.7".to_string()]);

        // Live sub-toggle off reaches tick state without restart.
        cfg.dns_split_lan_enabled = false;
        hange::set_split_config_from_common(&cfg, listeners);
        let snap_cfg2 = hange::split_tick_config_snapshot().expect("updated config reaches tick");
        assert!(!snap_cfg2.lan_enabled);
        let fx2 = tick_step(&mut state, snap, &snap_cfg2, true);
        assert!(fx2.semantic_change);
        assert!(state.table.lan_resolvers.is_empty());

        // Clean up global tick config left by test.
        hange::disable_split();
        assert!(hange::split_tick_config_snapshot().is_none());
    }
}
