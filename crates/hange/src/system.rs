//! Windows side: which resolvers each network adapter uses, and Windows'
//! own DNS over HTTPS settings for them.
//!
//! Everything goes through the documented IP Helper API
//! (`GetAdaptersAddresses`, `SetInterfaceDnsSettings`), the same calls the
//! Settings app makes, rather than scripting PowerShell and the registry:
//! a hidden encoded PowerShell rewriting DNS is exactly what antivirus
//! behaviour engines flag as a DNS hijacker.

use common::{DohProvider, Error, Result};
use std::net::IpAddr;

/// Points every online adapter at `local` (Yeager's loopback stub, if
/// running) followed by the provider's resolvers, each set to DoH with no
/// plaintext fallback, so that if the stub stops answering Windows falls back
/// to its own DoH instead of plaintext. Returns the adapters changed.
///
/// Every adapter is first cleared of resolvers from an earlier run, so the
/// system never mixes two providers.
pub fn apply(provider: DohProvider, local: &[&str]) -> Result<Vec<String>> {
    reset();
    let encrypted = encrypted_servers(provider, local);
    let online: Vec<_> = win::adapters()?.into_iter().filter(|a| a.online).collect();
    if online.is_empty() {
        return Err(Error::new(common::lang::tr(
            "Không tìm thấy card mạng đang có kết nối Internet.",
            "No network adapter with an Internet connection was found.",
        )));
    }
    for ipv6 in [false, true] {
        let family = |s: &&str| s.contains(':') == ipv6;
        let servers: Vec<&str> = local
            .iter()
            .chain(&encrypted)
            .copied()
            .filter(family)
            .collect();
        let doh: Vec<usize> = servers
            .iter()
            .enumerate()
            .filter(|(_, s)| !local.contains(s))
            .map(|(i, _)| i)
            .collect();
        for adapter in &online {
            let set = win::set_dns(&adapter.guid, ipv6, &servers, &doh, provider.template());
            // IPv6 may be switched off on the adapter; IPv4 must work.
            if !ipv6 {
                set.map_err(|e| {
                    Error::new(common::t!("Không đặt được DNS cho {}: {e}", "Could not set DNS on {}: {e}", adapter.name))
                })?;
            }
        }
    }
    win::flush_cache();
    Ok(online.into_iter().map(|a| a.name).collect())
}

/// Undoes [`apply`] on every adapter, connected or not, whose DNS still
/// points at one of Yeager's resolvers: back to DHCP-provided DNS.
pub fn reset() {
    let ours: Vec<IpAddr> = DohProvider::ALL
        .iter()
        .flat_map(|p| p.servers())
        .filter_map(|s| s.parse().ok())
        .collect();
    let Ok(adapters) = win::adapters() else {
        return;
    };
    for adapter in adapters
        .iter()
        .filter(|a| a.dns.iter().any(|ip| ours.contains(ip)))
    {
        for ipv6 in [false, true] {
            let _ = win::set_dns(&adapter.guid, ipv6, &[], &[], "");
        }
    }
    win::flush_cache();
}

/// Checks that Windows itself resolves through Yeager: every online adapter
/// lists only `local` and the provider's resolvers, the latter with DoH on.
/// Returns the adapters verified, or says which one is not.
pub fn verify(provider: DohProvider, local: &[&str]) -> Result<Vec<String>> {
    let encrypted = encrypted_servers(provider, local);
    let allowed: Vec<IpAddr> = local
        .iter()
        .chain(&encrypted)
        .filter_map(|s| s.parse().ok())
        .collect();
    let online: Vec<_> = win::adapters()?.into_iter().filter(|a| a.online).collect();
    if online.is_empty() {
        return Err(Error::new(common::lang::tr(
            "Không tìm thấy card mạng đang có kết nối Internet.",
            "No network adapter with an Internet connection was found.",
        )));
    }
    for adapter in &online {
        let foreign: Vec<String> = adapter
            .dns
            .iter()
            .filter(|ip| !allowed.contains(ip))
            .map(IpAddr::to_string)
            .collect();
        if adapter.dns.is_empty() || !foreign.is_empty() {
            return Err(Error::new(common::t!(
                "{} đang dùng DNS {}, không chỉ {}.",
                "{} uses DNS {}, not only {}.",
                adapter.name,
                foreign.join(", "),
                provider.label()
            )));
        }
        for ipv6 in [false, true] {
            if !adapter.dns.iter().any(|ip| ip.is_ipv6() == ipv6) {
                continue; // family not in use on this adapter
            }
            let missing = win::servers_without_doh(&adapter.guid, ipv6, &encrypted)?;
            if let Some(server) = missing.first() {
                return Err(Error::new(common::t!(
                    "{} chưa bật mã hoá cho {server}.",
                    "{} has no encryption on for {server}.",
                    adapter.name
                )));
            }
        }
    }
    Ok(online.into_iter().map(|a| a.name).collect())
}

/// With a stub in front, one resolver per address family is enough as the
/// encrypted fallback; without one, all of them.
fn encrypted_servers(provider: DohProvider, local: &[&str]) -> Vec<&'static str> {
    let servers = provider.servers();
    if local.is_empty() {
        servers.to_vec()
    } else {
        vec![servers[0], servers[2]]
    }
}

#[cfg(windows)]
mod win {
    use common::{Error, Result};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use windows_sys::core::{GUID, PWSTR};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKET_ADDRESS};

    pub struct Adapter {
        pub guid: GUID,
        pub name: String,
        /// Up and with a default gateway: actually carries traffic.
        pub online: bool,
        /// Resolvers in effect, static or from DHCP.
        pub dns: Vec<IpAddr>,
    }

    pub fn adapters() -> Result<Vec<Adapter>> {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut size = 16 * 1024u32;
        let mut buf: Vec<u64> = Vec::new(); // u64 keeps the structs aligned
        let mut status = ERROR_BUFFER_OVERFLOW;
        for _ in 0..3 {
            buf.resize((size as usize).div_ceil(8), 0);
            let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            status = unsafe {
                GetAdaptersAddresses(AF_UNSPEC as u32, flags, ptr::null(), head, &mut size)
            };
            if status != ERROR_BUFFER_OVERFLOW {
                break;
            }
        }
        if status != NO_ERROR {
            return Err(Error::new(common::t!(
                "Không đọc được danh sách card mạng (lỗi {status}).",
                "Could not read the network adapters (error {status})."
            )));
        }

        let mut list = Vec::new();
        let mut next = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while let Some(a) = unsafe { next.as_ref() } {
            next = a.Next;
            if a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let Some(guid) = parse_guid(&unsafe { cstr(a.AdapterName) }) else {
                continue;
            };
            let mut dns = Vec::new();
            let mut d = a.FirstDnsServerAddress;
            while let Some(entry) = unsafe { d.as_ref() } {
                dns.extend(unsafe { sockaddr_ip(&entry.Address) });
                d = entry.Next;
            }
            let mut has_gateway = false;
            let mut g = a.FirstGatewayAddress;
            while let Some(entry) = unsafe { g.as_ref() } {
                has_gateway |=
                    unsafe { sockaddr_ip(&entry.Address) }.is_some_and(|ip| !ip.is_unspecified());
                g = entry.Next;
            }
            list.push(Adapter {
                guid,
                name: unsafe { wstr(a.FriendlyName) },
                online: a.OperStatus == IfOperStatusUp && has_gateway,
                dns,
            });
        }
        Ok(list)
    }

    /// Sets one address family's static resolvers on an adapter; `servers`
    /// empty reverts to DHCP. Servers at the `doh` indices use `template`
    /// with DoH required (no plaintext fallback); all others have DoH off.
    pub fn set_dns(
        guid: &GUID,
        ipv6: bool,
        servers: &[&str],
        doh: &[usize],
        template: &str,
    ) -> Result<()> {
        let mut name_server = wide(&servers.join(","));
        let mut template = wide(template);
        let mut doh_settings = DNS_DOH_SERVER_SETTINGS {
            Template: template.as_mut_ptr(),
            Flags: DNS_DOH_SERVER_SETTINGS_ENABLE as u64,
        };
        let mut properties: Vec<DNS_SERVER_PROPERTY> = doh
            .iter()
            .map(|&i| DNS_SERVER_PROPERTY {
                Version: DNS_SERVER_PROPERTY_VERSION1,
                ServerIndex: i as u32,
                Type: DnsServerDohProperty,
                Property: DNS_SERVER_PROPERTY_TYPES {
                    DohSettings: &mut doh_settings,
                },
            })
            .collect();

        let mut settings: DNS_INTERFACE_SETTINGS3 = unsafe { std::mem::zeroed() };
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        settings.Flags = (DNS_SETTING_NAMESERVER
            | DNS_SETTING_DOH
            | if ipv6 { DNS_SETTING_IPV6 } else { 0 }) as u64;
        settings.NameServer = name_server.as_mut_ptr();
        settings.cServerProperties = properties.len() as u32;
        settings.ServerProperties = if properties.is_empty() {
            ptr::null_mut()
        } else {
            properties.as_mut_ptr()
        };

        let status = unsafe {
            SetInterfaceDnsSettings(*guid, (&settings as *const DNS_INTERFACE_SETTINGS3).cast())
        };
        if status == NO_ERROR {
            Ok(())
        } else {
            Err(Error::new(common::t!(
                "SetInterfaceDnsSettings lỗi {status}. Yeager cần quyền Administrator.",
                "SetInterfaceDnsSettings failed ({status}). Yeager needs administrator rights."
            )))
        }
    }

    /// Those of `expected` configured on the adapter for this family without
    /// DoH required (not set at all, DoH off, or plaintext fallback allowed).
    pub fn servers_without_doh(guid: &GUID, ipv6: bool, expected: &[&str]) -> Result<Vec<String>> {
        let mut settings: DNS_INTERFACE_SETTINGS3 = unsafe { std::mem::zeroed() };
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        settings.Flags = if ipv6 { DNS_SETTING_IPV6 as u64 } else { 0 };
        let status = unsafe {
            GetInterfaceDnsSettings(
                *guid,
                (&mut settings as *mut DNS_INTERFACE_SETTINGS3).cast(),
            )
        };
        if status != NO_ERROR {
            return Err(Error::new(common::t!("GetInterfaceDnsSettings lỗi {status}.", "GetInterfaceDnsSettings failed ({status}).")));
        }
        let servers: Vec<String> = unsafe { wstr(settings.NameServer) }
            .split([',', ' '])
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mut encrypted = vec![false; servers.len()];
        for i in 0..settings.cServerProperties as usize {
            let p = unsafe { &*settings.ServerProperties.add(i) };
            if p.Type != DnsServerDohProperty {
                continue;
            }
            let flags = unsafe { p.Property.DohSettings.as_ref() }.map_or(0, |d| d.Flags);
            let required = flags
                & (DNS_DOH_SERVER_SETTINGS_ENABLE | DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO) as u64
                != 0
                && flags & DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP as u64 == 0;
            if let Some(slot) = encrypted.get_mut(p.ServerIndex as usize) {
                *slot = required;
            }
        }
        unsafe { FreeInterfaceDnsSettings((&mut settings as *mut DNS_INTERFACE_SETTINGS3).cast()) };

        let family = |s: &&&str| s.contains(':') == ipv6;
        Ok(expected
            .iter()
            .filter(family)
            .filter(|s| {
                !servers
                    .iter()
                    .zip(&encrypted)
                    .any(|(server, &enc)| server == **s && enc)
            })
            .map(|s| s.to_string())
            .collect())
    }

    pub fn flush_cache() {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
        unsafe {
            let lib = LoadLibraryA(b"dnsapi.dll\0".as_ptr());
            if !lib.is_null() {
                if let Some(proc) = GetProcAddress(lib, b"DnsFlushResolverCache\0".as_ptr()) {
                    let func: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc);
                    func();
                }
            }
        }
    }

    pub fn guid_to_string(guid: &GUID) -> String {
        format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            guid.data1,
            guid.data2,
            guid.data3,
            guid.data4[0],
            guid.data4[1],
            guid.data4[2],
            guid.data4[3],
            guid.data4[4],
            guid.data4[5],
            guid.data4[6],
            guid.data4[7]
        )
    }

    /// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` → GUID.
    pub fn parse_guid(s: &str) -> Option<GUID> {
        let hex: String = s.trim_matches(['{', '}']).split('-').collect();
        if hex.len() != 32 {
            return None;
        }
        let n = u128::from_str_radix(&hex, 16).ok()?;
        Some(GUID::from_u128(n))
    }

    unsafe fn sockaddr_ip(a: &SOCKET_ADDRESS) -> Option<IpAddr> {
        let p = a.lpSockaddr.cast::<u8>();
        if p.is_null() {
            return None;
        }
        let family = unsafe { (*a.lpSockaddr).sa_family };
        if family == AF_INET && a.iSockaddrLength >= 8 {
            let b = unsafe { std::slice::from_raw_parts(p.add(4), 4) };
            Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
        } else if family == AF_INET6 && a.iSockaddrLength >= 24 {
            let mut b = [0u8; 16];
            unsafe {
                b.copy_from_slice(std::slice::from_raw_parts(p.add(8), 16));
            }
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        } else {
            None
        }
    }

    unsafe fn cstr(p: *const u8) -> String {
        if p.is_null() {
            return String::new();
        }
        unsafe {
            std::ffi::CStr::from_ptr(p.cast())
                .to_string_lossy()
                .into_owned()
        }
    }

    unsafe fn wstr(p: PWSTR) -> String {
        if p.is_null() {
            return String::new();
        }
        let len = unsafe { (0..).take_while(|&i| *p.add(i) != 0).count() };
        unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(p, len)) }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn parses_adapter_guid() {
            let g = super::parse_guid("{4D36E972-E325-11CE-BFC1-08002BE10318}").unwrap();
            assert_eq!(g.data1, 0x4D36E972);
            assert_eq!(g.data4, [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18]);
        }
    }
}

/// Lets the crate build and its tests run off Windows; nothing here is ever
/// reached in the app, which only ships for Windows.
#[cfg(not(windows))]
mod win {
    use common::{Error, Result};

    pub struct Adapter {
        pub guid: (),
        pub name: String,
        pub online: bool,
        pub dns: Vec<IpAddr>,
    }

    fn unsupported<T>() -> Result<T> {
        Err(Error::new(common::lang::tr("Chỉ hỗ trợ Windows.", "Windows only.")))
    }

    pub fn adapters() -> Result<Vec<Adapter>> {
        unsupported()
    }

    pub fn set_dns(_: &(), _: bool, _: &[&str], _: &[usize], _: &str) -> Result<()> {
        unsupported()
    }

    pub fn servers_without_doh(_: &(), _: bool, _: &[&str]) -> Result<Vec<String>> {
        unsupported()
    }

    pub fn flush_cache() {}
}

// ---------- Split DNS (Unit 5) ----------

pub fn normalize_guid(s: &str) -> String {
    crate::detect::normalize_guid(s)
}

pub fn deferred_from_catch_all(state: &crate::detect::CatchAllState) -> bool {
    crate::detect::deferred_from_catch_all(state)
}

use std::collections::HashMap;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTuple {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickDecision {
    pub semantic_change: bool,
    pub bump_epoch: bool,
    pub flush_cache: bool,
}

pub fn tick_decision(
    old: &crate::split::SplitDnsTable,
    new: &crate::split::SplitDnsTable,
) -> TickDecision {
    let sc = crate::split::semantic_changed(old, new);
    TickDecision {
        semantic_change: sc,
        bump_epoch: sc,
        flush_cache: sc,
    }
}

#[derive(Debug, Clone)]
pub struct ApplyConfig {
    pub lan_enabled: bool,
    pub netbird_enabled: bool,
    pub tailscale_enabled: bool,
    pub custom_server: Option<String>,
    pub custom_server_probe_ok: Option<bool>,
    pub stub_listeners: Vec<IpAddr>,
    pub deferred: bool,
}

impl Default for ApplyConfig {
    fn default() -> Self {
        Self {
            lan_enabled: true,
            netbird_enabled: true,
            tailscale_enabled: true,
            custom_server: None,
            custom_server_probe_ok: None,
            stub_listeners: Vec::new(),
            deferred: false,
        }
    }
}

pub fn apply_config_from_options(opts: &crate::Options, stub_listeners: Vec<IpAddr>) -> ApplyConfig {
    ApplyConfig {
        lan_enabled: opts.dns_split_lan_enabled,
        netbird_enabled: opts.dns_split_netbird_enabled,
        tailscale_enabled: opts.dns_split_tailscale_enabled,
        custom_server: opts.dns_lan_custom_server.clone(),
        custom_server_probe_ok: None,
        stub_listeners,
        deferred: false,
    }
}

pub fn apply_config_from_common(cfg: &common::Config, stub_listeners: Vec<IpAddr>) -> ApplyConfig {
    ApplyConfig {
        lan_enabled: cfg.dns_split_lan_enabled,
        netbird_enabled: cfg.dns_split_netbird_enabled,
        tailscale_enabled: cfg.dns_split_tailscale_enabled,
        custom_server: cfg.dns_lan_custom_server.clone(),
        custom_server_probe_ok: None,
        stub_listeners,
        deferred: false,
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AdapterAction {
    pub guid: String,
    pub write: bool,
    pub primary_v4: Vec<String>,
    pub primary_v6: Vec<String>,
    pub secondary_v4: Option<String>,
    pub secondary_v6: Option<String>,
    pub capture_lan_snapshot: bool,
    pub risk_no_secondary: bool,
}

pub fn apply_decision(
    snapshot: &crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
) -> Vec<AdapterAction> {
    let gws_all: Vec<IpAddr> = snapshot.lan_snapshots.values().flat_map(|s| s.gateways.clone()).collect();
    // validated candidates carried in snapshot (already probed); filter stub/yeager here (no probe)
    let mut validated: Vec<IpAddr> = Vec::new();
    for ip in &snapshot.validated_lan_candidates {
        if ip.is_loopback() || ip.is_unspecified() { continue; }
        if config.stub_listeners.contains(ip) { continue; }
        if crate::detect::is_yeager_doh_ip(*ip) { continue; }
        if !validated.contains(ip) { validated.push(*ip); }
    }
    // order by trust class
    validated.sort_by_key(|ip| match crate::detect::classify_candidate(*ip, &gws_all) {
        crate::detect::TrustClass::Gateway => 0,
        crate::detect::TrustClass::PrivateIp => 1,
        crate::detect::TrustClass::PublicIp => 2,
    });
    let mut deduped: Vec<IpAddr> = Vec::new();
    for ip in validated {
        if !deduped.contains(&ip) { deduped.push(ip); }
    }
    let validated = deduped;

    let mut actions = Vec::new();
    for g in &snapshot.managed_guids {
        let captured = snapshot.lan_snapshots.get(g);
        let has_snap = captured.is_some();
        let write = !config.deferred;

        let mut secondary_v4 = None;
        let mut secondary_v6 = None;
        let mut risk = false;

        if write {
            let mut used_custom = false;
            if let Some(custom) = &config.custom_server {
                let stubs = config.stub_listeners.clone();
                if crate::detect::validate_lan_custom_server(custom, &stubs) {
                    if let Ok(ip) = custom.trim().parse::<IpAddr>() {
                        // A custom server is used only after a successful live
                        // probe (Some(true)); None means never probed.
                        let probe_ok = config.custom_server_probe_ok == Some(true);
                        if probe_ok {
                            if ip.is_ipv4() {
                                secondary_v4 = Some(ip.to_string());
                            } else {
                                secondary_v6 = Some(ip.to_string());
                            }
                            used_custom = true;
                        } else {
                            if let Some(first) = validated.first() {
                                if first.is_ipv4() {
                                    secondary_v4 = Some(first.to_string());
                                } else {
                                    secondary_v6 = Some(first.to_string());
                                }
                            }
                        }
                    }
                } else if let Some(first) = validated.first() {
                    if first.is_ipv4() {
                        secondary_v4 = Some(first.to_string());
                    } else {
                        secondary_v6 = Some(first.to_string());
                    }
                }
            }
            if !used_custom && secondary_v4.is_none() && secondary_v6.is_none() {
                if let Some(first) = validated.first() {
                    if first.is_ipv4() {
                        secondary_v4 = Some(first.to_string());
                    } else {
                        secondary_v6 = Some(first.to_string());
                    }
                } else {
                    risk = true;
                }
            }
            if secondary_v4.is_none() && secondary_v6.is_none() {
                risk = true;
            }
        }

        let primary_v4 = if write {
            vec!["127.0.0.1".to_string()]
        } else {
            Vec::new()
        };
        let primary_v6 = if write {
            vec!["::1".to_string()]
        } else {
            Vec::new()
        };

        actions.push(AdapterAction {
            guid: g.clone(),
            write,
            primary_v4,
            primary_v6,
            secondary_v4,
            secondary_v6,
            capture_lan_snapshot: write && !has_snap,
            risk_no_secondary: if write { risk } else { false },
        });
    }
    let _ = config.lan_enabled;
    actions
}

pub fn tuple_matches(current: &DnsTuple, last: Option<&DnsTuple>) -> bool {
    match last {
        Some(l) => current.v4 == l.v4 && current.v6 == l.v6,
        None => false,
    }
}

pub fn is_yeager_signature(current: &DnsTuple) -> bool {
    current.v4.first().map(|s| s == "127.0.0.1").unwrap_or(false)
        || current.v6.first().map(|s| s == "::1").unwrap_or(false)
}

pub fn reset_should_restore(current: &DnsTuple, last: Option<&DnsTuple>) -> bool {
    if let Some(l) = last {
        tuple_matches(current, Some(l))
    } else {
        is_yeager_signature(current)
    }
}

#[derive(Debug, Clone)]
pub enum LanBadgeState {
    Active,
    WarningIspDns,
    NoLocalDns,
}
#[derive(Debug, Clone)]
pub struct LanBadge {
    pub state: LanBadgeState,
    pub ip: Option<String>,
}
#[derive(Debug, Clone)]
pub struct MeshBadge {
    pub active: bool,
    pub ip: Option<String>,
    pub domains: usize,
}
#[derive(Debug, Clone)]
pub struct SplitDnsStatus {
    pub lan: LanBadge,
    pub netbird: MeshBadge,
    pub tailscale: MeshBadge,
    pub deferral_banner: bool,
    pub stub_less: bool,
}

pub fn build_status(
    snapshot: &crate::detect::DetectionSnapshot,
    table: &crate::split::SplitDnsTable,
    config: &ApplyConfig,
    stub_running: bool,
) -> SplitDnsStatus {
    // gateways from snapshot
    let gws_all: Vec<IpAddr> = snapshot.lan_snapshots.values().flat_map(|s| s.gateways.clone()).collect();

    // LAN badge
    let mut lan_state = LanBadgeState::NoLocalDns;
    let mut lan_ip = None;
    let custom_probe_pending = if config.custom_server.is_some() {
        config.custom_server_probe_ok == Some(false)
    } else {
        false
    };

    if custom_probe_pending {
        lan_state = LanBadgeState::NoLocalDns;
        lan_ip = None;
    } else if !table.lan_resolvers.is_empty() {
        if let Ok(ip) = table.lan_resolvers[0].parse::<IpAddr>() {
            let tc = crate::detect::classify_candidate(ip, &gws_all);
            match tc {
                crate::detect::TrustClass::PublicIp => {
                    lan_state = LanBadgeState::WarningIspDns;
                    lan_ip = Some(ip.to_string());
                }
                _ => {
                    lan_state = LanBadgeState::Active;
                    lan_ip = Some(ip.to_string());
                }
            }
        }
    }

    // NetBird badge
    let nb = &snapshot.netbird;
    let nb_routes = nb.daemon_connected || nb.l2_fallback;
    let nb_has_routes = nb_routes && (!nb.resolvers.is_empty() || !nb.domains.is_empty() || nb.peer_domain.is_some());
    let (nb_active, nb_ip, nb_domains) = if nb_has_routes {
        let ip = nb.resolvers.first().cloned();
        let domains = (if nb.peer_domain.is_some() { 1 } else { 0 }) + nb.domains.len();
        (true, ip, domains)
    } else {
        (false, None, 0)
    };

    // Tailscale badge
    let ts = &snapshot.tailscale;
    let ts_routes = (ts.backend_running || ts.l2_fallback) && ts.magic_dns_enabled;
    let (ts_active, ts_ip, ts_domains) = if ts_routes {
        let domains = 1 + if ts.magic_dns_suffix.is_some() { 1 } else { 0 };
        (true, Some("100.100.100.100".to_string()), domains)
    } else {
        (false, None, 0)
    };

    SplitDnsStatus {
        lan: LanBadge { state: lan_state, ip: lan_ip },
        netbird: MeshBadge { active: nb_active, ip: nb_ip, domains: nb_domains },
        tailscale: MeshBadge { active: ts_active, ip: ts_ip, domains: ts_domains },
        deferral_banner: config.deferred || deferred_from_catch_all(&snapshot.catch_all),
        stub_less: !stub_running,
    }
}

pub fn verify_split_adapters(
    adapters: &[crate::detect::Adapter],
    last_applied: &HashMap<String, DnsTuple>,
    deferred: bool,
) -> Result<()> {
    if deferred {
        return Ok(());
    }
    // normalize last_applied keys
    let mut last_norm: HashMap<String, DnsTuple> = HashMap::new();
    for (k, v) in last_applied {
        last_norm.insert(crate::detect::normalize_guid(k), v.clone());
    }
    for a in adapters {
        let g = crate::detect::normalize_guid(&a.guid);
        if let Some(last) = last_norm.get(&g) {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for ip in &a.dns_servers {
                if ip.is_ipv4() { v4.push(ip.to_string()); } else { v6.push(ip.to_string()); }
            }
            let current = DnsTuple { v4, v6 };
            if current.v4 != last.v4 || current.v6 != last.v6 {
                // primary stub check: if no primary stub -> mismatch
                return Err(common::Error::new(format!("adapter {} DNS mismatch", a.friendly_name)));
            }
        }
    }
    Ok(())
}

// OS-level wrappers (best-effort).
pub fn verify_split_system(
    last_applied: &HashMap<String, DnsTuple>,
    deferred: bool,
) -> Result<()> {
    if deferred {
        return Ok(());
    }
    let adapters = crate::detect::enumerate_adapters();
    verify_split_adapters(&adapters, last_applied, deferred)
}

/// Restores split-managed adapters to `pre_takeover`:
/// - `Some((provider, local))` restores DoH-only `{local, provider_servers}`
/// - `None` restores DHCP (`&[]`)
/// Only adapters matching `last_applied` (or carrying the Yeager primary stub
/// signature) are touched; user-modified adapters are left alone.
pub fn execute_restore_split<W>(
    adapters: &[crate::detect::Adapter],
    last_applied: &HashMap<String, DnsTuple>,
    pre_takeover: Option<(DohProvider, &[&str])>,
    mut writer: W,
) -> usize
where
    W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()>,
{
    let mut last_norm: HashMap<String, DnsTuple> = HashMap::new();
    for (k, v) in last_applied {
        last_norm.insert(crate::detect::normalize_guid(k), v.clone());
    }

    let mut writes = 0usize;
    for a in adapters {
        if crate::detect::tier1_skip(a) {
            continue;
        }
        let gnorm = crate::detect::normalize_guid(&a.guid);
        let last = last_norm.get(&gnorm);
        let current = DnsTuple {
            v4: a.dns_servers.iter().filter(|ip| ip.is_ipv4()).map(IpAddr::to_string).collect(),
            v6: a.dns_servers.iter().filter(|ip| ip.is_ipv6()).map(IpAddr::to_string).collect(),
        };
        if !reset_should_restore(&current, last) {
            if last.is_some() || is_yeager_signature(&current) {
                eprintln!("restore_split: adapter {} user-changed, left alone", a.guid);
            }
            continue;
        }
        match pre_takeover {
            Some((provider, local)) => {
                let encrypted = encrypted_servers(provider, local);
                let template = provider.template();
                for ipv6 in [false, true] {
                    let family = |s: &&str| s.contains(':') == ipv6;
                    let servers: Vec<&str> = local
                        .iter()
                        .chain(&encrypted)
                        .copied()
                        .filter(family)
                        .collect();
                    let cur_family: Vec<&str> = if ipv6 {
                        current.v6.iter().map(String::as_str).collect()
                    } else {
                        current.v4.iter().map(String::as_str).collect()
                    };
                    if cur_family == servers {
                        continue;
                    }
                    let doh: Vec<usize> = servers
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| !local.contains(s))
                        .map(|(i, _)| i)
                        .collect();
                    if writer(&a.guid, ipv6, &servers, &doh, template).is_ok() {
                        writes += 1;
                    }
                }
            }
            None => {
                for ipv6 in [false, true] {
                    if writer(&a.guid, ipv6, &[], &[], "").is_ok() {
                        writes += 1;
                    }
                }
            }
        }
    }
    writes
}

pub fn restore_split(
    last_applied: &HashMap<String, DnsTuple>,
    pre_takeover: Option<(DohProvider, &[&str])>,
) {
    #[cfg(windows)]
    {
        let adapters = crate::detect::enumerate_adapters();
        let writes = execute_restore_split(&adapters, last_applied, pre_takeover, |guid, ipv6, servers, doh, template| {
            win_set_dns(guid, ipv6, servers, doh, template)
        });
        if writes > 0 {
            win::flush_cache();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (last_applied, pre_takeover);
    }
}

pub fn clean_up_leftovers_split(last_applied: &HashMap<String, DnsTuple>) {
    reset_split(last_applied);
}

pub fn reset_split(last_applied: &HashMap<String, DnsTuple>) {
    #[cfg(windows)]
    {
        let Ok(adapters) = win::adapters() else { return; };
        let full = crate::detect::enumerate_adapters();
        let mut last_norm: HashMap<String, DnsTuple> = HashMap::new();
        for (k, v) in last_applied {
            last_norm.insert(normalize_guid(k), v.clone());
        }
        let mut restored = false;
        for adapter in &adapters {
            let guid_str = win::guid_to_string(&adapter.guid);
            let gnorm = normalize_guid(&guid_str);
            // skip tier-1-managed (VPN/mesh) adapters
            if let Some(f) = full.iter().find(|a| crate::detect::normalize_guid(&a.guid) == gnorm) {
                if crate::detect::tier1_skip(f) {
                    continue;
                }
            }
            let last = last_norm.get(&gnorm);
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for ip in &adapter.dns {
                if ip.is_ipv4() {
                    v4.push(ip.to_string());
                } else {
                    v6.push(ip.to_string());
                }
            }
            let current = DnsTuple { v4, v6 };
            if reset_should_restore(&current, last) {
                for ipv6 in [false, true] {
                    let _ = win::set_dns(&adapter.guid, ipv6, &[], &[], "");
                }
                restored = true;
            } else if last.is_some() || is_yeager_signature(&current) {
                // Log only adapters we once managed (or that still carry our
                // signature): foreign unmanaged adapters are left alone
                // silently to avoid alarming on every unrelated adapter.
                eprintln!("reset_split: adapter {} user-changed, left alone", guid_str);
            }
        }
        if restored {
            win::flush_cache();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = last_applied;
    }
}
use std::sync::Mutex as SysMutex;

pub static SPLIT_LAST_APPLIED: std::sync::OnceLock<SysMutex<HashMap<String, DnsTuple>>> = std::sync::OnceLock::new();

pub fn split_last_applied() -> &'static SysMutex<HashMap<String, DnsTuple>> {
    SPLIT_LAST_APPLIED.get_or_init(|| SysMutex::new(HashMap::new()))
}

static SPLIT_STATUS: SysMutex<Option<SplitDnsStatus>> = SysMutex::new(None);

pub fn set_split_status(s: Option<SplitDnsStatus>) {
    *SPLIT_STATUS.lock().unwrap_or_else(|e| e.into_inner()) = s;
}

pub fn split_status() -> Option<SplitDnsStatus> {
    SPLIT_STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[derive(Default)]
pub struct TickState {
    pub hysteresis: crate::detect::GatewayHysteresis,
    pub component_cache: crate::detect::ComponentIdCache,
    pub lan_snapshots: HashMap<String, crate::detect::LanSnapshot>,
    pub last_applied: HashMap<String, DnsTuple>,
    pub table: crate::split::SplitDnsTable,
    pub status: Option<SplitDnsStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickEffects {
    pub semantic_change: bool,
    pub bump_epoch: bool,
    pub flushed_cache: bool,
    pub set_route_table: bool,
    pub actions: usize,
}

impl Default for TickEffects {
    fn default() -> Self {
        Self {
            semantic_change: false,
            bump_epoch: false,
            flushed_cache: false,
            set_route_table: false,
            actions: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyEffects {
    pub writes: usize,
    pub recorded: usize,
}

pub fn tick_step(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
    stub_present: bool,
) -> TickEffects {
    let new_table_base = crate::detect::build_table(
        &snapshot,
        config.lan_enabled,
        config.netbird_enabled,
        config.tailscale_enabled,
        config.custom_server.as_deref(),
        &config.stub_listeners,
        config.custom_server_probe_ok,
    );
    let decision = tick_decision(&state.table, &new_table_base);
    let mut effects = TickEffects::default();
    effects.semantic_change = decision.semantic_change;
    if decision.semantic_change {
        let mut new_table = new_table_base;
        new_table.route_epoch = state.table.route_epoch + 1;
        // Route table publish happens in the lib tick loop under a short
        // guard after this pure step returns; record intent here so effects
        // stay honest when no stub is present.
        effects.set_route_table = stub_present;
        win::flush_cache();
        state.table = new_table;
        effects.bump_epoch = true;
        effects.flushed_cache = true;
    }
    // status every tick
    let mut cfg = config.clone();
    cfg.deferred = deferred_from_catch_all(&snapshot.catch_all);
    let stub_running = stub_present;
    state.status = Some(build_status(&snapshot, &state.table, &cfg, stub_running));
    state.lan_snapshots = snapshot.lan_snapshots.clone();
    *split_last_applied().lock().unwrap() = state.last_applied.clone();
    set_split_status(state.status.clone());
    effects
}

#[allow(dead_code)]
pub fn tick_step_with_source<F>(
    state: &mut TickState,
    mut source: F,
    config: &ApplyConfig,
    stub_present: bool,
) -> TickEffects
where
    F: FnMut() -> crate::detect::DetectionSnapshot,
{
    let snapshot = source();
    tick_step(state, snapshot, config, stub_present)
}

// OS apply executor
pub fn execute_apply<W>(
    state: &mut TickState,
    actions: &[AdapterAction],
    mut writer: W,
) -> ApplyEffects
where
    W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()>,
{
    // read current adapter DNS at execute time
    let mut current_map: HashMap<String, DnsTuple> = HashMap::new();
    for a in crate::detect::enumerate_adapters() {
        let g = crate::detect::normalize_guid(&a.guid);
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for ip in &a.dns_servers {
            if ip.is_ipv4() {
                v4.push(ip.to_string());
            } else {
                v6.push(ip.to_string());
            }
        }
        current_map.insert(g, DnsTuple { v4, v6 });
    }
    // fallback to captured snapshots when no OS reader (tests)
    for (g, snap) in &state.lan_snapshots {
        if !current_map.contains_key(&crate::detect::normalize_guid(g)) {
            current_map.insert(
                crate::detect::normalize_guid(g),
                DnsTuple {
                    v4: snap.dns_servers.iter().filter(|ip| ip.is_ipv4()).map(|ip| ip.to_string()).collect(),
                    v6: snap.dns_servers.iter().filter(|ip| !ip.is_ipv4()).map(|ip| ip.to_string()).collect(),
                },
            );
        }
    }

    let mut writes = 0usize;
    let mut recorded = 0usize;
    for action in actions {
        if !action.write {
            continue;
        }
        // capture must have happened
        if !state.lan_snapshots.contains_key(&action.guid) {
            continue;
        }
        let desired = DnsTuple {
            v4: {
                let mut v = action.primary_v4.clone();
                if let Some(s) = &action.secondary_v4 {
                    v.push(s.clone());
                }
                v
            },
            v6: {
                let mut v = action.primary_v6.clone();
                if let Some(s) = &action.secondary_v6 {
                    v.push(s.clone());
                }
                v
            },
        };
        let gnorm = crate::detect::normalize_guid(&action.guid);
        // idempotence: the live OS tuple is authoritative. Skip only when the
        // current tuple is known and already equals desired, so an external
        // drift (user change, DHCP reset) is rewritten. The memory record is
        // only a fallback for adapters whose current tuple is unknown
        // (for example no OS reader in tests).
        match current_map.get(&gnorm) {
            Some(cur) => {
                if cur == &desired {
                    continue;
                }
            }
            None => {
                if let Some(last) = state.last_applied.get(&action.guid) {
                    if last == &desired {
                        continue;
                    }
                }
            }
        }

        // write per family
        let mut ok_all = true;
        // v4
        if !action.primary_v4.is_empty() || action.secondary_v4.is_some() {
            let mut servers: Vec<&str> = action.primary_v4.iter().map(String::as_str).collect();
            if let Some(s) = &action.secondary_v4 {
                servers.push(s.as_str());
            }
            let doh: Vec<usize> = Vec::new();
            let template = "";
            if writer(&action.guid, false, &servers, &doh, template).is_ok() {
                writes += 1;
            } else {
                ok_all = false;
            }
        }
        // v6
        if !action.primary_v6.is_empty() || action.secondary_v6.is_some() {
            let mut servers: Vec<&str> = action.primary_v6.iter().map(String::as_str).collect();
            if let Some(s) = &action.secondary_v6 {
                servers.push(s.as_str());
            }
            let doh: Vec<usize> = Vec::new();
            let template = "";
            if writer(&action.guid, true, &servers, &doh, template).is_ok() {
                writes += 1;
            } else {
                ok_all = false;
            }
        }
        if ok_all {
            state.last_applied.insert(action.guid.clone(), desired);
            recorded += 1;
        }
    }
    *split_last_applied().lock().unwrap() = state.last_applied.clone();
    ApplyEffects { writes, recorded }
}

// win set dns string helper
pub fn win_set_dns(guid: &str, ipv6: bool, servers: &[&str], doh: &[usize], template: &str) -> Result<()> {
    #[cfg(windows)]
    {
        if let Some(g) = crate::system::win::parse_guid(guid) {
            return crate::system::win::set_dns(&g, ipv6, servers, doh, template);
        }
        Err(common::Error::new("bad guid".to_string()))
    }
    #[cfg(not(windows))]
    {
        let _ = (guid, ipv6, servers, doh, template);
        Err(common::Error::new("windows only".into()))
    }
}

// expose win module parse_guid? already pub? make parse_guid pub

#[cfg(test)]
mod split_dns_tests {
    use super::*;
    use crate::detect::{CatchAllState, DetectionSnapshot, LanSnapshot, NetBirdDetection, TailscaleDetection};
    use std::collections::HashMap;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn empty_detection_pair() -> (NetBirdDetection, TailscaleDetection) {
        (
            NetBirdDetection {
                daemon_connected: false,
                peer_domain: None,
                netbird_ip: None,
                reverse_zones: Vec::new(),
                resolvers: Vec::new(),
                domains: Vec::new(),
                route_all: false,
                l2_fallback: false,
            },
            TailscaleDetection {
                backend_running: false,
                magic_dns_suffix: None,
                magic_dns_enabled: false,
                resolvers: Vec::new(),
                reverse_zones: Vec::new(),
                l2_fallback: false,
            },
        )
    }

    fn snapshot_for(
        guid: &str,
        dns: &[&str],
        gateways: &[&str],
        validated: &[&str],
        netbird_on: bool,
    ) -> DetectionSnapshot {
        let dns_ips: Vec<IpAddr> = dns.iter().map(|s| ip(s)).collect();
        let gw_ips: Vec<IpAddr> = gateways.iter().map(|s| ip(s)).collect();
        let mut lan = HashMap::new();
        lan.insert(
            guid.to_string(),
            LanSnapshot { dns_servers: dns_ips, gateways: gw_ips, captured: true },
        );
        let (mut nb, ts) = empty_detection_pair();
        if netbird_on {
            nb.daemon_connected = true;
            nb.peer_domain = Some("peer.cino.io.vn".to_string());
            nb.resolvers = vec!["10.47.0.1".to_string()];
            nb.domains = vec!["cino.io.vn".to_string()];
        }
        DetectionSnapshot {
            adapters: Vec::new(),
            managed_guids: vec![guid.to_string()],
            netbird: nb,
            tailscale: ts,
            catch_all: CatchAllState::default(),
            lan_snapshots: lan,
            route_all_netbird: false,
            route_all_effective: false,
            validated_lan_candidates: validated.iter().map(|s| ip(s)).collect(),
        }
    }

    // ---- Group A: tick effects ----

    #[test]
    fn tick_semantic_change_bumps_epoch_and_sets_route() {
        let mut state = TickState::default();
        assert_eq!(state.table.route_epoch, 0);
        let snap = snapshot_for("g1", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], true);
        let cfg = ApplyConfig::default();
        let fx = tick_step(&mut state, snap, &cfg, true);
        assert!(fx.semantic_change);
        assert!(fx.bump_epoch);
        assert!(fx.flushed_cache);
        assert!(fx.set_route_table);
        assert_eq!(state.table.route_epoch, 1);
    }

    #[test]
    fn tick_no_change_no_side_effects() {
        let mut state = TickState::default();
        let cfg = ApplyConfig::default();
        let snap = snapshot_for("g1", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], true);
        let _ = tick_step(&mut state, snap.clone(), &cfg, true);
        assert_eq!(state.table.route_epoch, 1);
        let fx2 = tick_step(&mut state, snap, &cfg, true);
        assert!(!fx2.semantic_change);
        assert!(!fx2.bump_epoch);
        assert!(!fx2.flushed_cache);
        assert!(!fx2.set_route_table);
        assert_eq!(state.table.route_epoch, 1);
    }

    #[test]
    fn tick_stub_none_reports_no_route_table() {
        let mut state = TickState::default();
        let snap = snapshot_for("g1", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], true);
        let cfg = ApplyConfig::default();
        // Stub-less tick completes and stays honest: no route-table claim.
        let fx = tick_step(&mut state, snap, &cfg, false);
        assert!(fx.semantic_change);
        assert!(!fx.set_route_table);
        assert!(state.status.as_ref().is_some_and(|s| s.stub_less));
    }

    #[test]
    fn tick_route_removal_flushes() {
        let mut state = TickState::default();
        let cfg = ApplyConfig::default();
        let snap_on = snapshot_for("g1", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], true);
        let _ = tick_step(&mut state, snap_on, &cfg, true);
        assert_eq!(state.table.route_epoch, 1);
        let snap_off = snapshot_for("g1", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], false);
        let fx = tick_step(&mut state, snap_off, &cfg, true);
        assert!(fx.semantic_change);
        assert!(fx.bump_epoch);
        assert!(fx.flushed_cache);
        assert_eq!(state.table.route_epoch, 2);
    }

    // ---- Group A: executor seam ----

    fn counting_state(guid: &str, dns: &[&str], gateways: &[&str]) -> TickState {
        let mut state = TickState::default();
        let dns_ips: Vec<IpAddr> = dns.iter().map(|s| ip(s)).collect();
        let gw_ips: Vec<IpAddr> = gateways.iter().map(|s| ip(s)).collect();
        state.lan_snapshots.insert(
            guid.to_string(),
            LanSnapshot { dns_servers: dns_ips, gateways: gw_ips, captured: true },
        );
        state
    }

    #[test]
    fn executor_deferred_snapshot_zero_writer_calls() {
        let guid = "exec-deferred-1";
        let mut state = counting_state(guid, &["192.168.1.1"], &["192.168.1.1"]);
        let snap = snapshot_for(guid, &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], false);
        let mut cfg = ApplyConfig::default();
        cfg.deferred = true;
        let actions = apply_decision(&snap, &cfg);
        assert!(actions.iter().all(|a| !a.write));
        let mut calls = 0usize;
        let fx = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 0);
        assert_eq!(fx.writes, 0);
        assert!(state.last_applied.get(guid).is_none());
    }

    #[test]
    fn executor_deferral_exit_next_tick_writes() {
        let guid = "exec-defer-exit-1";
        let mut state = counting_state(guid, &["192.168.1.1"], &["192.168.1.1"]);
        let snap = snapshot_for(guid, &["192.168.1.1"], &["192.168.1.1"], &[], false);
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let mut calls = 0usize;
        let fx = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 2);
        assert_eq!(fx.writes, 2);
        assert!(state.last_applied.get(guid).is_some());
    }

    #[test]
    fn executor_already_desired_zero_calls() {
        let guid = "exec-desired-1";
        let mut state = counting_state(guid, &["127.0.0.1", "192.168.1.1", "::1"], &["192.168.1.1"]);
        let snap = snapshot_for(
            guid,
            &["127.0.0.1", "192.168.1.1", "::1"],
            &["192.168.1.1"],
            &["192.168.1.1"],
            false,
        );
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let mut calls = 0usize;
        let fx = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 0);
        assert_eq!(fx.writes, 0);
    }

    #[test]
    fn executor_diff_one_write_per_family_and_record() {
        let guid = "exec-diff-1";
        let mut state = counting_state(guid, &["192.168.1.1"], &["192.168.1.1"]);
        let snap = snapshot_for(guid, &["192.168.1.1"], &["192.168.1.1"], &[], false);
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let mut calls = 0usize;
        let fx = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 2);
        assert_eq!(fx.writes, 2);
        assert_eq!(fx.recorded, 1);
        let rec = state.last_applied.get(guid).expect("recorded");
        assert_eq!(rec.v4, vec!["127.0.0.1".to_string()]);
        assert_eq!(rec.v6, vec!["::1".to_string()]);
    }

    #[test]
    fn executor_skipped_adapter_never_called() {
        let mut state = TickState::default();
        let actions = vec![AdapterAction {
            guid: "no-capture-guid".to_string(),
            write: true,
            primary_v4: vec!["127.0.0.1".to_string()],
            primary_v6: Vec::new(),
            secondary_v4: None,
            secondary_v6: None,
            capture_lan_snapshot: false,
            risk_no_secondary: false,
        }];
        let mut calls = 0usize;
        let fx = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 0);
        assert_eq!(fx.writes, 0);
        assert!(state.last_applied.is_empty());
    }

    #[test]
    fn executor_writer_failure_no_record_and_retries() {
        let guid = "exec-fail-1";
        let mut state = counting_state(guid, &["192.168.1.1"], &["192.168.1.1"]);
        let snap = snapshot_for(guid, &["192.168.1.1"], &["192.168.1.1"], &[], false);
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let mut calls = 0usize;
        let fx = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Err(common::Error::new("disk down".to_string()))
        });
        assert_eq!(calls, 2);
        assert_eq!(fx.writes, 0);
        assert!(state.last_applied.get(guid).is_none());
        let mut calls2 = 0usize;
        let fx2 = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls2 += 1;
            Err(common::Error::new("disk down".to_string()))
        });
        assert_eq!(calls2, 2);
        assert_eq!(fx2.writes, 0);
        assert!(state.last_applied.get(guid).is_none());
    }

    #[test]
    fn executor_idempotent_memory_skips_second_apply() {
        let guid = "exec-idem-1";
        let mut state = counting_state(guid, &["192.168.1.1"], &["192.168.1.1"]);
        let snap = snapshot_for(guid, &["192.168.1.1"], &["192.168.1.1"], &[], false);
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let mut calls = 0usize;
        let _ = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 2);
        // Model the post-apply OS state: current == desired on the second
        // apply, so the live-tuple check skips. Memory alone must not skip
        // (see executor_memory_match_current_drift_rewrites).
        state.lan_snapshots.insert(
            guid.to_string(),
            LanSnapshot {
                dns_servers: vec![ip("127.0.0.1"), ip("::1")],
                gateways: vec![ip("192.168.1.1")],
                captured: true,
            },
        );
        let mut calls2 = 0usize;
        let fx2 = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls2 += 1;
            Ok(())
        });
        assert_eq!(calls2, 0);
        assert_eq!(fx2.writes, 0);
    }

    #[test]
    fn executor_memory_match_current_drift_rewrites() {
        let guid = "exec-drift-1";
        let mut state = counting_state(guid, &["192.168.1.1"], &["192.168.1.1"]);
        let snap = snapshot_for(guid, &["192.168.1.1"], &["192.168.1.1"], &[], false);
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let _ = execute_apply(&mut state, &actions, |_, _, _, _, _| Ok(()));
        assert!(state.last_applied.get(guid).is_some());
        // Memory matches desired, but the live tuple drifted (user change /
        // DHCP reset): the writer must be called again and the tuple
        // re-recorded.
        state.lan_snapshots.insert(
            guid.to_string(),
            LanSnapshot {
                dns_servers: vec![ip("9.9.9.9")],
                gateways: vec![ip("192.168.1.1")],
                captured: true,
            },
        );
        let mut calls = 0usize;
        let fx = execute_apply(&mut state, &actions, |_, _, _, _, _| {
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 2);
        assert_eq!(fx.writes, 2);
        let rec = state.last_applied.get(guid).expect("re-recorded");
        assert_eq!(rec.v4, vec!["127.0.0.1".to_string()]);
        assert_eq!(rec.v6, vec!["::1".to_string()]);
    }

    // ---- Group B: config derivation (G3) ----

    #[test]
    fn config_derivation_from_options_maps_all_fields() {
        let listeners = vec![ip("127.0.0.1")];
        let opts = crate::Options {
            ecs_enabled: true,
            prefer_ipv4: false,
            dns_split_enabled: true,
            dns_split_lan_enabled: false,
            dns_split_netbird_enabled: true,
            dns_split_tailscale_enabled: false,
            dns_lan_custom_server: Some("192.168.1.7".to_string()),
        };
        let cfg = apply_config_from_options(&opts, listeners.clone());
        assert!(!cfg.lan_enabled);
        assert!(cfg.netbird_enabled);
        assert!(!cfg.tailscale_enabled);
        assert_eq!(cfg.custom_server.as_deref(), Some("192.168.1.7"));
        assert_eq!(cfg.stub_listeners, listeners);
        assert!(!cfg.deferred);
    }

    #[test]
    fn config_derivation_from_common_maps_all_fields() {
        let mut common_cfg = common::Config::default();
        common_cfg.dns_split_lan_enabled = true;
        common_cfg.dns_split_netbird_enabled = false;
        common_cfg.dns_split_tailscale_enabled = true;
        common_cfg.dns_lan_custom_server = Some("192.168.1.9".to_string());
        let listeners = vec![ip("127.0.0.1"), ip("::1")];
        let cfg = apply_config_from_common(&common_cfg, listeners.clone());
        assert!(cfg.lan_enabled);
        assert!(!cfg.netbird_enabled);
        assert!(cfg.tailscale_enabled);
        assert_eq!(cfg.custom_server.as_deref(), Some("192.168.1.9"));
        assert_eq!(cfg.stub_listeners, listeners);
    }

    // ---- Group B: verify seam ----

    #[test]
    fn verify_matching_tuple_ok() {
        let last: HashMap<String, DnsTuple> = HashMap::new();
        assert!(verify_split_system(&last, false).is_ok());
    }

    #[test]
    fn verify_deferred_ok_even_when_drifted() {
        // Deferred mode never alarms, even with a bogus last-applied entry.
        let mut last: HashMap<String, DnsTuple> = HashMap::new();
        last.insert(
            "drifted-guid".to_string(),
            DnsTuple { v4: vec!["9.9.9.9".to_string()], v6: Vec::new() },
        );
        assert!(verify_split_system(&last, true).is_ok());
    }

    #[test]
    fn verify_drifted_secondary_err_names_adapter() {
        let adapters = crate::detect::enumerate_adapters();
        if adapters.is_empty() {
            return;
        }
        let a = &adapters[0];
        let mut last: HashMap<String, DnsTuple> = HashMap::new();
        last.insert(
            a.guid.clone(),
            DnsTuple { v4: vec!["203.0.113.1".to_string()], v6: Vec::new() },
        );
        let err = verify_split_system(&last, false).expect_err("drifted adapter must fail verify");
        assert!(err.to_string().contains(&a.friendly_name));
    }

    // ---- Group B: reset pure functions ----

    #[test]
    fn reset_tuple_match_restored() {
        let cur = DnsTuple { v4: vec!["127.0.0.1".to_string()], v6: Vec::new() };
        let last = DnsTuple { v4: vec!["127.0.0.1".to_string()], v6: Vec::new() };
        assert!(reset_should_restore(&cur, Some(&last)));
    }

    #[test]
    fn reset_user_changed_untouched() {
        let cur = DnsTuple { v4: vec!["8.8.8.8".to_string()], v6: Vec::new() };
        let last = DnsTuple { v4: vec!["127.0.0.1".to_string()], v6: Vec::new() };
        assert!(!reset_should_restore(&cur, Some(&last)));
    }

    #[test]
    fn reset_no_memory_yeager_signature_restored() {
        let cur = DnsTuple {
            v4: vec!["127.0.0.1".to_string(), "192.168.1.1".to_string()],
            v6: Vec::new(),
        };
        assert!(is_yeager_signature(&cur));
        assert!(reset_should_restore(&cur, None));
        let cur6 = DnsTuple {
            v4: Vec::new(),
            v6: vec!["::1".to_string(), "fe80::1".to_string()],
        };
        assert!(is_yeager_signature(&cur6));
        assert!(reset_should_restore(&cur6, None));
    }

    #[test]
    fn reset_no_memory_foreign_primary_untouched() {
        let cur = DnsTuple { v4: vec!["8.8.8.8".to_string()], v6: Vec::new() };
        assert!(!is_yeager_signature(&cur));
        assert!(!reset_should_restore(&cur, None));
        // Stub address not in primary position is not a Yeager signature.
        let cur2 = DnsTuple {
            v4: vec!["192.168.1.1".to_string(), "127.0.0.1".to_string()],
            v6: Vec::new(),
        };
        assert!(!is_yeager_signature(&cur2));
    }

    // ---- Group B: badge derivations + status getter (G4) ----

    fn status_snapshot() -> (DetectionSnapshot, crate::split::SplitDnsTable) {
        let (nb, ts) = empty_detection_pair();
        let snap = DetectionSnapshot {
            adapters: Vec::new(),
            managed_guids: Vec::new(),
            netbird: nb,
            tailscale: ts,
            catch_all: CatchAllState::default(),
            lan_snapshots: HashMap::new(),
            route_all_netbird: false,
            route_all_effective: false,
            validated_lan_candidates: Vec::new(),
        };
        (snap, crate::split::SplitDnsTable::default())
    }

    #[test]
    fn badge_lan_active_with_gateway_resolver() {
        let (snap, mut table) = status_snapshot();
        table.lan_resolvers = vec!["192.168.1.1".to_string()];
        let mut lan = HashMap::new();
        lan.insert(
            "g".to_string(),
            LanSnapshot {
                dns_servers: vec![ip("192.168.1.1")],
                gateways: vec![ip("192.168.1.1")],
                captured: true,
            },
        );
        let mut snap = snap;
        snap.lan_snapshots = lan;
        let cfg = ApplyConfig::default();
        let st = build_status(&snap, &table, &cfg, true);
        assert!(matches!(st.lan.state, LanBadgeState::Active));
        assert_eq!(st.lan.ip.as_deref(), Some("192.168.1.1"));
        assert!(!st.stub_less);
    }

    #[test]
    fn badge_lan_warning_with_public_isp_resolver() {
        let (snap, mut table) = status_snapshot();
        table.lan_resolvers = vec!["8.8.8.8".to_string()];
        let cfg = ApplyConfig::default();
        let st = build_status(&snap, &table, &cfg, true);
        assert!(matches!(st.lan.state, LanBadgeState::WarningIspDns));
        assert_eq!(st.lan.ip.as_deref(), Some("8.8.8.8"));
    }

    #[test]
    fn badge_lan_no_local_and_custom_probe_pending() {
        let (snap, table) = status_snapshot();
        let mut cfg = ApplyConfig::default();
        cfg.custom_server = Some("192.168.1.7".to_string());
        cfg.custom_server_probe_ok = Some(false);
        let st = build_status(&snap, &table, &cfg, true);
        assert!(matches!(st.lan.state, LanBadgeState::NoLocalDns));
        assert!(st.lan.ip.is_none());
    }

    #[test]
    fn badge_netbird_active_with_domain_count() {
        let (mut snap, table) = status_snapshot();
        snap.netbird.daemon_connected = true;
        snap.netbird.peer_domain = Some("peer.cino.io.vn".to_string());
        snap.netbird.resolvers = vec!["10.47.0.1".to_string()];
        snap.netbird.domains = vec!["cino.io.vn".to_string(), "apps.cino.io.vn".to_string()];
        let cfg = ApplyConfig::default();
        let st = build_status(&snap, &table, &cfg, true);
        assert!(st.netbird.active);
        assert_eq!(st.netbird.ip.as_deref(), Some("10.47.0.1"));
        assert_eq!(st.netbird.domains, 3);
    }

    #[test]
    fn badge_tailscale_active_with_domain_count() {
        let (mut snap, table) = status_snapshot();
        snap.tailscale.backend_running = true;
        snap.tailscale.magic_dns_enabled = true;
        snap.tailscale.magic_dns_suffix = Some("tail123.ts.net".to_string());
        let cfg = ApplyConfig::default();
        let st = build_status(&snap, &table, &cfg, true);
        assert!(st.tailscale.active);
        assert_eq!(st.tailscale.ip.as_deref(), Some("100.100.100.100"));
        assert_eq!(st.tailscale.domains, 2);
        // Disabled MagicDNS means inactive.
        snap.tailscale.magic_dns_enabled = false;
        let st2 = build_status(&snap, &table, &cfg, true);
        assert!(!st2.tailscale.active);
        assert_eq!(st2.tailscale.domains, 0);
    }

    #[test]
    fn badge_deferral_banner_and_stub_less() {
        let (mut snap, table) = status_snapshot();
        snap.catch_all = CatchAllState {
            deferred: true,
            owner: crate::detect::CatchAllOwner::Tailscale,
            catch_all_keys: vec!["tailscale".to_string()],
        };
        let cfg = ApplyConfig::default();
        let st = build_status(&snap, &table, &cfg, false);
        assert!(st.deferral_banner);
        assert!(st.stub_less);
    }

    #[test]
    fn status_getter_populated_after_tick() {
        let mut state = TickState::default();
        let snap = snapshot_for("g-stat", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], true);
        let cfg = ApplyConfig::default();
        let _ = tick_step(&mut state, snap, &cfg, true);
        assert!(state.status.is_some());
        // Global reader path used by Unit 6 UI.
        assert!(split_status().is_some());
    }

    // ---- Group B: candidate hygiene ----

    #[test]
    fn custom_server_requires_successful_probe() {
        let guid = "exec-custom-1";
        let snap = snapshot_for(guid, &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.9"], false);
        // Probe None (never probed): custom must not be used, fallback wins.
        let mut cfg = ApplyConfig::default();
        cfg.custom_server = Some("192.168.1.7".to_string());
        cfg.custom_server_probe_ok = None;
        let actions = apply_decision(&snap, &cfg);
        let a = actions.iter().find(|a| a.guid == guid).unwrap();
        assert_eq!(a.secondary_v4.as_deref(), Some("192.168.1.9"));
        let table = crate::detect::build_table(&snap, true, false, false, Some("192.168.1.7"), &[], None);
        assert_eq!(table.lan_resolvers, vec!["192.168.1.9".to_string()]);
        // Probe Some(true): custom is used on both layers.
        let mut cfg_ok = ApplyConfig::default();
        cfg_ok.custom_server = Some("192.168.1.7".to_string());
        cfg_ok.custom_server_probe_ok = Some(true);
        let actions_ok = apply_decision(&snap, &cfg_ok);
        let a_ok = actions_ok.iter().find(|a| a.guid == guid).unwrap();
        assert_eq!(a_ok.secondary_v4.as_deref(), Some("192.168.1.7"));
        let table_ok =
            crate::detect::build_table(&snap, true, false, false, Some("192.168.1.7"), &[], Some(true));
        assert_eq!(table_ok.lan_resolvers, vec!["192.168.1.7".to_string()]);
        // Probe Some(false): fallback wins on both layers.
        let mut cfg_bad = ApplyConfig::default();
        cfg_bad.custom_server = Some("192.168.1.7".to_string());
        cfg_bad.custom_server_probe_ok = Some(false);
        let actions_bad = apply_decision(&snap, &cfg_bad);
        let a_bad = actions_bad.iter().find(|a| a.guid == guid).unwrap();
        assert_eq!(a_bad.secondary_v4.as_deref(), Some("192.168.1.9"));
        let table_bad =
            crate::detect::build_table(&snap, true, false, false, Some("192.168.1.7"), &[], Some(false));
        assert_eq!(table_bad.lan_resolvers, vec!["192.168.1.9".to_string()]);
    }

    #[test]
    fn hygiene_loopback_candidate_rejected() {
        assert!(!crate::detect::validate_secondary_candidate(ip("127.0.0.1")));
        let snap = snapshot_for("g-hyg", &["192.168.1.1"], &["192.168.1.1"], &["127.0.0.1"], false);
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let a = actions.iter().find(|a| a.guid == "g-hyg").unwrap();
        assert!(a.secondary_v4.is_none() || a.secondary_v4.as_deref() != Some("127.0.0.1"));
    }

    #[test]
    fn hygiene_gateway_beats_public_in_ordering() {
        let snap = snapshot_for(
            "g-ord",
            &["192.168.1.1"],
            &["192.168.1.1"],
            &["8.8.8.8", "192.168.1.1"],
            false,
        );
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);
        let a = actions.iter().find(|a| a.guid == "g-ord").unwrap();
        assert_eq!(a.secondary_v4.as_deref(), Some("192.168.1.1"));
    }

    #[test]
    fn hygiene_lan_disabled_still_selects_secondary_or_risk() {
        let snap = snapshot_for("g-off", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], false);
        let mut cfg = ApplyConfig::default();
        cfg.lan_enabled = false;
        let actions = apply_decision(&snap, &cfg);
        let a = actions.iter().find(|a| a.guid == "g-off").unwrap();
        assert!(a.secondary_v4.is_some() || a.secondary_v6.is_some() || a.risk_no_secondary);
    }

    #[test]
    fn deferred_derivation_from_catch_all_owners() {
        use crate::detect::CatchAllOwner;
        for owner in [CatchAllOwner::NetBird, CatchAllOwner::Tailscale, CatchAllOwner::Other] {
            let st = CatchAllState { deferred: true, owner, catch_all_keys: Vec::new() };
            assert!(crate::detect::deferred_from_catch_all(&st));
            assert!(deferred_from_catch_all(&st));
        }
        let none = CatchAllState::default();
        assert!(!crate::detect::deferred_from_catch_all(&none));
        assert!(!deferred_from_catch_all(&none));
    }

    #[test]
    fn disable_split_restores_pre_takeover_doh_tuple() {
        let guid = "exec-restore-1";
        let pre_takeover_dns = vec![
            ip("127.0.0.1"),
            ip("8.8.8.8"),
            ip("::1"),
            ip("2001:4860:4860::8888"),
        ];
        let mut fake_adapter = crate::detect::Adapter {
            guid: guid.to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Fake".to_string(),
            up: true,
            has_gateway: true,
            dns_servers: pre_takeover_dns.clone(),
            gateways: vec![ip("172.16.1.1")],
            component_id: None,
            dns_suffix: String::new(),
        };

        let mut state = counting_state(guid, &["127.0.0.1", "8.8.8.8"], &["172.16.1.1"]);
        if let Some(s) = state.lan_snapshots.get_mut(guid) {
            s.dns_servers = pre_takeover_dns.clone();
        }
        let snap = snapshot_for(guid, &["172.16.1.1"], &["172.16.1.1"], &["172.16.1.1"], true);
        let cfg = ApplyConfig::default();
        let actions = apply_decision(&snap, &cfg);

        // Step 1: apply split DNS via execute_apply, mutating fake_adapter.
        let mut apply_to_fake = |g: &str, ipv6: bool, servers: &[&str], _doh: &[usize], _tpl: &str| -> Result<()> {
            assert_eq!(g, guid);
            fake_adapter.dns_servers.retain(|a| a.is_ipv6() != ipv6);
            for s in servers {
                fake_adapter.dns_servers.push(s.parse().unwrap());
            }
            Ok(())
        };
        let eff = execute_apply(&mut state, &actions, &mut apply_to_fake);
        assert!(eff.writes > 0);
        assert!(fake_adapter.dns_servers.contains(&ip("172.16.1.1")));
        assert!(!fake_adapter.dns_servers.contains(&ip("8.8.8.8")));

        // Verify split system accepts the split-applied LAN secondary.
        assert!(verify_split_adapters(&[fake_adapter.clone()], &state.last_applied, false).is_ok());

        // Step 2: disable split DNS -> execute_restore_split restores pre-takeover DoH tuple.
        let mut seen_doh: Vec<(bool, Vec<usize>, String)> = Vec::new();
        let writes = execute_restore_split(
            &[fake_adapter.clone()],
            &state.last_applied,
            Some((DohProvider::Google, &["127.0.0.1", "::1"])),
            |g, ipv6, servers, doh, tpl| {
                assert_eq!(g, guid);
                seen_doh.push((ipv6, doh.to_vec(), tpl.to_string()));
                fake_adapter.dns_servers.retain(|a| a.is_ipv6() != ipv6);
                for s in servers {
                    fake_adapter.dns_servers.push(s.parse().unwrap());
                }
                Ok(())
            },
        );
        assert_eq!(writes, 2);
        assert_eq!(fake_adapter.dns_servers, pre_takeover_dns);
        assert_eq!(seen_doh[0], (false, vec![1], DohProvider::Google.template().to_string()));
        assert_eq!(seen_doh[1], (true, vec![1], DohProvider::Google.template().to_string()));

        // User-changed adapter is not touched by restore.
        fake_adapter.dns_servers = vec![ip("9.9.9.9")];
        let writes_user = execute_restore_split(
            &[fake_adapter.clone()],
            &state.last_applied,
            Some((DohProvider::Google, &["127.0.0.1", "::1"])),
            |_, _, _, _, _| Ok(()),
        );
        assert_eq!(writes_user, 0);
        assert_eq!(fake_adapter.dns_servers, vec![ip("9.9.9.9")]);
    }

    #[test]
    fn verify_split_adapters_delegation_accepts_lan_and_catches_drift() {
        let guid = "verify-split-1";
        let adapter = crate::detect::Adapter {
            guid: guid.to_string(),
            friendly_name: "Ethernet".to_string(),
            description: "Fake".to_string(),
            up: true,
            has_gateway: true,
            dns_servers: vec![ip("127.0.0.1"), ip("172.16.1.1"), ip("::1")],
            gateways: vec![ip("172.16.1.1")],
            component_id: None,
            dns_suffix: String::new(),
        };
        let mut last = HashMap::new();
        last.insert(
            guid.to_string(),
            DnsTuple {
                v4: vec!["127.0.0.1".to_string(), "172.16.1.1".to_string()],
                v6: vec!["::1".to_string()],
            },
        );
        assert!(verify_split_adapters(&[adapter.clone()], &last, false).is_ok());

        let mut drifted = adapter;
        drifted.dns_servers = vec![ip("1.1.1.1")];
        let err = verify_split_adapters(&[drifted.clone()], &last, false).unwrap_err();
        assert!(err.to_string().contains("Ethernet"));

        // Deferred mode skips mismatch.
        assert!(verify_split_adapters(&[drifted], &last, true).is_ok());
    }
}


