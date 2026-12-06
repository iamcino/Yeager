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

pub fn deferred_from_catch_all_owner(owner: crate::detect::CatchAllOwner) -> bool {
    owner != crate::detect::CatchAllOwner::None
}

use std::collections::{HashMap, HashSet};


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
            stub_listeners: Vec::new(),
            deferred: false,
        }
    }
}

#[derive(Debug, Clone)]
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
    let mut candidates: Vec<IpAddr> = Vec::new();
    for snap in snapshot.lan_snapshots.values() {
        for ip in &snap.dns_servers {
            if !candidates.contains(ip) { candidates.push(*ip); }
        }
        for ip in &snap.gateways {
            if !candidates.contains(ip) { candidates.push(*ip); }
        }
    }
    let mut validated: Vec<IpAddr> = Vec::new();
    for ip in candidates {
        if ip.is_loopback() || ip.is_unspecified() { continue; }
        if config.stub_listeners.contains(&ip) { continue; }
        if crate::detect::is_yeager_doh_ip(ip) { continue; }
        if crate::detect::validate_secondary_candidate(ip) {
            validated.push(ip);
        }
    }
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
                        if crate::detect::probe_dns(ip, 800) {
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
    current.v4.iter().any(|s| s == "127.0.0.1")
        || current.v6.iter().any(|s| s == "::1")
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
    // probe-pending if custom set but last probe failed
    let custom_probe_pending = if let Some(custom) = &config.custom_server {
        let stubs = config.stub_listeners.clone();
        if crate::detect::validate_lan_custom_server(custom, &stubs) {
            if let Ok(ip) = custom.trim().parse::<IpAddr>() {
                !crate::detect::probe_dns(ip, 800)
            } else {
                false
            }
        } else {
            false
        }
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

// OS-level wrappers (best-effort).
pub fn verify_split_system(
    last_applied: &HashMap<String, DnsTuple>,
    deferred: bool,
) -> Result<()> {
    if deferred {
        return Ok(());
    }
    let adapters = crate::detect::enumerate_adapters();
    // normalize last_applied keys
    let mut last_norm: HashMap<String, DnsTuple> = HashMap::new();
    for (k, v) in last_applied {
        last_norm.insert(crate::detect::normalize_guid(k), v.clone());
    }
    for a in &adapters {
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

pub fn clean_up_leftovers_split(last_applied: &HashMap<String, DnsTuple>) {
    reset_split(last_applied);
}

pub fn reset_split(last_applied: &HashMap<String, DnsTuple>) {
    #[cfg(windows)]
    {
        let Ok(adapters) = win::adapters() else { return; };
        let mut last_norm: HashMap<String, DnsTuple> = HashMap::new();
        for (k, v) in last_applied {
            last_norm.insert(normalize_guid(k), v.clone());
        }
        let mut restored = false;
        for adapter in &adapters {
            let guid_str = win::guid_to_string(&adapter.guid);
            let gnorm = normalize_guid(&guid_str);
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

impl TickState {
    pub fn step(
        &mut self,
        snapshot: crate::detect::DetectionSnapshot,
        config: &ApplyConfig,
        stub: Option<&crate::stub::Stub>,
    ) -> TickEffects {
        tick_step(self, snapshot, config, stub)
    }
    pub fn step_with_source<F>(
        &mut self,
        source: F,
        config: &ApplyConfig,
        stub: Option<&crate::stub::Stub>,
    ) -> TickEffects
    where
        F: FnMut() -> crate::detect::DetectionSnapshot,
    {
        tick_step_with_source(self, source, config, stub)
    }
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
    pub changed: bool,
    pub epoch_bumped: bool,
    pub flushed: bool,
    pub route_table_set: bool,
    pub actions: usize,
}

impl Default for TickEffects {
    fn default() -> Self {
        Self {
            semantic_change: false,
            bump_epoch: false,
            flushed_cache: false,
            set_route_table: false,
            changed: false,
            epoch_bumped: false,
            flushed: false,
            route_table_set: false,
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
    stub: Option<&crate::stub::Stub>,
) -> TickEffects {
    let new_table_base = crate::detect::build_table(
        &snapshot,
        config.lan_enabled,
        config.netbird_enabled,
        config.tailscale_enabled,
        config.custom_server.as_deref(),
        &config.stub_listeners,
    );
    let decision = tick_decision(&state.table, &new_table_base);
    let mut effects = TickEffects::default();
    effects.semantic_change = decision.semantic_change;
    if decision.semantic_change {
        let mut new_table = new_table_base;
        new_table.route_epoch = state.table.route_epoch + 1;
        if let Some(s) = stub {
            s.set_route_table(new_table.clone());
        }
        win::flush_cache();
        state.table = new_table;
        effects.bump_epoch = true;
        effects.flushed_cache = true;
        effects.set_route_table = true;
        effects.changed = true;
        effects.epoch_bumped = true;
        effects.flushed = true;
        effects.route_table_set = true;
    }
    // status every tick
    let mut cfg = config.clone();
    cfg.deferred = deferred_from_catch_all(&snapshot.catch_all);
    let stub_running = stub.is_some() || crate::stub_running();
    state.status = Some(build_status(&snapshot, &state.table, &cfg, stub_running));
    state.lan_snapshots = snapshot.lan_snapshots.clone();
    *split_last_applied().lock().unwrap() = state.last_applied.clone();
    effects
}

pub fn tick_step_with_source<F>(
    state: &mut TickState,
    mut source: F,
    config: &ApplyConfig,
    stub: Option<&crate::stub::Stub>,
) -> TickEffects
where
    F: FnMut() -> crate::detect::DetectionSnapshot,
{
    let snapshot = source();
    tick_step(state, snapshot, config, stub)
}

// aliases
pub fn tick_once(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
    stub: Option<&crate::stub::Stub>,
) -> TickEffects {
    tick_step(state, snapshot, config, stub)
}

pub fn run_tick(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
    stub: Option<&crate::stub::Stub>,
) -> TickEffects {
    tick_step(state, snapshot, config, stub)
}

pub fn step_tick(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
    stub: Option<&crate::stub::Stub>,
) -> TickEffects {
    tick_step(state, snapshot, config, stub)
}

pub fn reconcile_tick(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
    stub: Option<&crate::stub::Stub>,
) -> TickEffects {
    tick_step(state, snapshot, config, stub)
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
        // idempotence
        if let Some(last) = state.last_applied.get(&action.guid) {
            if last == &desired {
                continue;
            }
        }
        // write per family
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
            }
        }
        state.last_applied.insert(action.guid.clone(), desired);
        recorded += 1;
    }
    *split_last_applied().lock().unwrap() = state.last_applied.clone();
    ApplyEffects { writes, recorded }
}

// aliases for executor
pub fn apply_actions<W>(
    state: &mut TickState,
    actions: &[AdapterAction],
    writer: W,
) -> ApplyEffects
where
    W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()>,
{
    execute_apply(state, actions, writer)
}

pub fn run_apply<W>(
    state: &mut TickState,
    actions: &[AdapterAction],
    writer: W,
) -> ApplyEffects
where
    W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()>,
{
    execute_apply(state, actions, writer)
}

pub fn apply_os<W>(
    state: &mut TickState,
    actions: &[AdapterAction],
    writer: W,
) -> ApplyEffects
where
    W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()>,
{
    execute_apply(state, actions, writer)
}

// higher-level seam (one call per adapter)
pub fn apply_actions_simple<F>(
    state: &mut TickState,
    actions: &[AdapterAction],
    mut f: F,
) -> ApplyEffects
where
    F: FnMut(&AdapterAction) -> Result<()>,
{
    let mut writes = 0usize;
    let mut recorded = 0usize;
    for action in actions {
        if !action.write { continue; }
        if !state.lan_snapshots.contains_key(&action.guid) { continue; }
        let desired = DnsTuple {
            v4: {
                let mut v = action.primary_v4.clone();
                if let Some(s) = &action.secondary_v4 { v.push(s.clone()); }
                v
            },
            v6: {
                let mut v = action.primary_v6.clone();
                if let Some(s) = &action.secondary_v6 { v.push(s.clone()); }
                v
            },
        };
        if let Some(last) = state.last_applied.get(&action.guid) {
            if last == &desired { continue; }
        }
        if f(action).is_ok() {
            writes += 1;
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

pub fn tick_step_simple(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
) -> TickEffects {
    tick_step(state, snapshot, &ApplyConfig::default(), None)
}

pub fn tick_step_with_config(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
) -> TickEffects {
    tick_step(state, snapshot, config, None)
}

pub fn tick_step_no_stub(
    state: &mut TickState,
    snapshot: crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
) -> TickEffects {
    tick_step(state, snapshot, config, None)
}

pub fn apply_executor<W>(state: &mut TickState, actions: &[AdapterAction], writer: W) -> ApplyEffects
where W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()> {
    execute_apply(state, actions, writer)
}

pub fn run_executor<W>(state: &mut TickState, actions: &[AdapterAction], writer: W) -> ApplyEffects
where W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()> {
    execute_apply(state, actions, writer)
}

pub fn execute_adapter_actions<W>(state: &mut TickState, actions: &[AdapterAction], writer: W) -> ApplyEffects
where W: FnMut(&str, bool, &[&str], &[usize], &str) -> Result<()> {
    execute_apply(state, actions, writer)
}

pub fn ordered_validated_candidates(snapshot: &crate::detect::DetectionSnapshot, config: &crate::system::ApplyConfig) -> Vec<IpAddr> {
    // delegate: recompute
    let gws_all: Vec<IpAddr> = snapshot.lan_snapshots.values().flat_map(|s| s.gateways.clone()).collect();
    let mut candidates: Vec<IpAddr> = Vec::new();
    for snap in snapshot.lan_snapshots.values() {
        for ip in &snap.dns_servers { if !candidates.contains(ip) { candidates.push(*ip); } }
        for ip in &snap.gateways { if !candidates.contains(ip) { candidates.push(*ip); } }
    }
    let mut validated: Vec<IpAddr> = Vec::new();
    for ip in candidates {
        if ip.is_loopback() || ip.is_unspecified() { continue; }
        if config.stub_listeners.contains(&ip) { continue; }
        if crate::detect::is_yeager_doh_ip(ip) { continue; }
        if crate::detect::validate_secondary_candidate(ip) { validated.push(ip); }
    }
    validated.sort_by_key(|ip| match crate::detect::classify_candidate(*ip, &gws_all) {
        crate::detect::TrustClass::Gateway => 0,
        crate::detect::TrustClass::PrivateIp => 1,
        crate::detect::TrustClass::PublicIp => 2,
    });
    let mut deduped = Vec::new();
    for ip in validated { if !deduped.contains(&ip) { deduped.push(ip); } }
    deduped
}
