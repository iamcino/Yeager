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
    let all = win::adapters()?;
    let unreadable = save_originals(&all)?;
    let online: Vec<_> = all
        .into_iter()
        .filter(|a| a.online)
        .filter(|a| !unreadable.contains(&normalize_guid(&win::guid_key(&a.guid))))
        .collect();
    if online.is_empty() {
        return Err(Error::new(common::lang::tr(
            "Không tìm thấy card mạng đang có kết nối Internet.",
            "No network adapter with an Internet connection was found.",
        )));
    }
    for ipv6 in [false, true] {
        let (servers, doh) = family_servers(local, &encrypted, ipv6);
        for adapter in &online {
            let set = win::set_dns(&adapter.guid, ipv6, &servers, &doh, provider.template());
            // IPv6 may be switched off on the adapter, and then setting its
            // resolvers fails harmlessly. But if the adapter still lists IPv6
            // resolvers of its own, Windows would keep asking them in
            // plaintext: that is a leak, not a detail.
            if let Err(e) = set {
                if !ipv6 || adapter.dns.iter().copied().any(is_real_ipv6_resolver) {
                    return Err(Error::new(common::t!(
                        "Không đặt được DNS cho {}: {e}",
                        "Could not set DNS on {}: {e}",
                        adapter.name
                    )));
                }
            }
        }
    }
    win::flush_cache();
    Ok(online.into_iter().map(|a| a.name).collect())
}

/// Undoes [`apply`] on every adapter, connected or not, whose DNS still
/// points at one of Yeager's resolvers: back to DHCP-provided DNS.
pub fn reset() {
    let Ok(adapters) = win::adapters() else {
        return;
    };
    let saved = load_backup();
    let mut left = false;
    for adapter in adapters.iter().filter(|a| carries_yeager(a)) {
        let key = normalize_guid(&win::guid_key(&adapter.guid));
        left |= !restore_adapter(&adapter.guid, saved.get(&key));
    }
    if !left {
        forget_backup();
    }
    win::flush_cache();
}

/// True when the adapter's static resolvers (either family) are Yeager's.
/// If they can't be read, the resolvers in effect decide.
fn carries_yeager(a: &win::Adapter) -> bool {
    let read = [false, true].map(|ipv6| win::static_dns(&a.guid, ipv6));
    if read.iter().all(Result::is_ok) {
        read.iter().flatten().any(|f| is_yeager_list(&f.servers, &f.doh))
    } else {
        effective_is_yeager(&a.dns)
    }
}

// ---------- What each adapter used before Yeager ----------

/// One resolver's DoH setting as Windows stores it per adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedDoh {
    /// Position in the family's resolver list.
    pub index: u32,
    /// Empty with the automatic flag: Windows' own template table.
    pub template: String,
    /// `DNS_DOH_SERVER_SETTINGS_*` flags.
    pub flags: u64,
}

/// One address family's static resolvers and their DoH settings; empty
/// `servers` means "from DHCP".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FamilyDns {
    pub ipv6: bool,
    pub servers: Vec<String>,
    pub doh: Vec<SavedDoh>,
}

/// `DNS_DOH_SERVER_SETTINGS_ENABLE`: DoH on with the given template.
pub const DOH_ENABLE: u64 = 2;

/// Yeager's stub listeners; Yeager's own lists always start with one.
const STUB_ADDRS: [&str; 2] = ["127.0.0.1", "::1"];

/// True when a static resolver list is one Yeager wrote: it starts with the
/// stub, or (no stub running) it holds only provider resolvers, each with
/// DoH on and that provider's template. A loopback resolver of the user's
/// own (say `127.0.0.53`, or `127.0.0.1` after another resolver) is not.
pub fn is_yeager_list(servers: &[String], doh: &[SavedDoh]) -> bool {
    let Some(first) = servers.first() else {
        return false;
    };
    if STUB_ADDRS.contains(&first.as_str()) {
        return true;
    }
    servers.iter().enumerate().all(|(i, server)| {
        common::doh::known_servers().iter().any(|(servers, template)| {
            servers.contains(&server.as_str())
                && doh.iter().any(|d| {
                    d.index as usize == i && d.template == *template && d.flags & DOH_ENABLE != 0
                })
        })
    })
}

/// The resolvers in effect start with Yeager's stub, in either family.
fn effective_is_yeager(effective: &[IpAddr]) -> bool {
    let first = |v6: bool| effective.iter().find(|ip| ip.is_ipv6() == v6).map(IpAddr::to_string);
    [false, true].into_iter().any(|v6| first(v6).is_some_and(|s| STUB_ADDRS.contains(&s.as_str())))
}

/// One adapter's resolvers before Yeager changed them.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedDns {
    /// Static resolvers per family; empty means "from DHCP".
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    /// Their DoH settings, written back as they were.
    #[serde(default)]
    pub v4_doh: Vec<SavedDoh>,
    #[serde(default)]
    pub v6_doh: Vec<SavedDoh>,
    /// Resolvers in effect, static or from DHCP: where the LAN resolver
    /// is found once Yeager's own servers have replaced them.
    pub effective: Vec<String>,
}

/// `%LOCALAPPDATA%\Yeager\dns-backup.json`: kept on disk so a crash or a
/// shutdown with Yeager on still restores the user's own resolvers.
fn backup_path() -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Yeager")
        .join("dns-backup.json")
}

fn load_backup() -> HashMap<String, SavedDns> {
    std::fs::read(backup_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn forget_backup() {
    let _ = std::fs::remove_file(backup_path());
}

/// Records what every adapter uses now, unless it already carries Yeager's
/// settings (then an earlier record, if any, is the original and is kept).
///
/// Returns the adapters whose settings could not be read: they have no
/// trustworthy record, so callers leave them alone rather than change DNS
/// they could not put back. Fails, changing nothing, if the backup can't
/// be written.
fn save_originals(adapters: &[win::Adapter]) -> Result<Vec<String>> {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut unreadable = Vec::new();
    #[cfg(windows)]
    {
        let mut saved = load_backup();
        for a in adapters {
            let key = normalize_guid(&win::guid_key(&a.guid));
            match (win::static_dns(&a.guid, false), win::static_dns(&a.guid, true)) {
                (Ok(v4), Ok(v6)) => {
                    if let Some(entry) = original_entry(&a.dns, v4, v6) {
                        saved.insert(key, entry);
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("dns backup: {} unreadable, left alone: {e}", a.name);
                    if !saved.contains_key(&key) {
                        unreadable.push(key);
                    }
                }
            }
        }
        write_backup(&saved)?;
    }
    #[cfg(not(windows))]
    let _ = adapters;
    Ok(unreadable)
}

/// Writes `dns-backup.json` atomically.
#[cfg_attr(not(windows), allow(dead_code))]
fn write_backup(saved: &HashMap<String, SavedDns>) -> Result<()> {
    let path = backup_path();
    let fail = |e: &dyn std::fmt::Display| {
        Error::new(common::t!(
            "Không lưu được bản sao lưu DNS ({e}), nên Yeager không đổi DNS của card mạng.",
            "Could not save the DNS backup ({e}), so Yeager left the adapters' DNS alone."
        ))
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| fail(&e))?;
    }
    let json = serde_json::to_vec_pretty(saved).map_err(|e| fail(&e))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| fail(&e))?;
    std::fs::rename(&tmp, &path).map_err(|e| fail(&e))
}

/// The record to keep for an adapter whose resolvers are `effective` and
/// whose static settings are `v4` and `v6`, or `None` if they are Yeager's.
pub fn original_entry(effective: &[IpAddr], v4: FamilyDns, v6: FamilyDns) -> Option<SavedDns> {
    if effective_is_yeager(effective)
        || is_yeager_list(&v4.servers, &v4.doh)
        || is_yeager_list(&v6.servers, &v6.doh)
    {
        return None;
    }
    Some(SavedDns {
        v4: v4.servers,
        v6: v6.servers,
        v4_doh: v4.doh,
        v6_doh: v6.doh,
        effective: effective.iter().map(IpAddr::to_string).collect(),
    })
}

/// What to write back per family (IPv4 first), exactly as saved: resolvers
/// and their DoH settings, or DHCP when nothing was saved.
pub fn restore_plan(saved: Option<&SavedDns>) -> [FamilyDns; 2] {
    match saved {
        Some(s) => [
            FamilyDns { ipv6: false, servers: s.v4.clone(), doh: s.v4_doh.clone() },
            FamilyDns { ipv6: true, servers: s.v6.clone(), doh: s.v6_doh.clone() },
        ],
        None => [
            FamilyDns { ipv6: false, ..Default::default() },
            FamilyDns { ipv6: true, ..Default::default() },
        ],
    }
}

/// Gives one adapter back its own resolvers. False if a write failed.
fn restore_adapter(guid: &win::Guid, saved: Option<&SavedDns>) -> bool {
    let mut ok = true;
    for family in restore_plan(saved) {
        let servers: Vec<&str> = family.servers.iter().map(String::as_str).collect();
        ok &= win::set_dns_props(guid, family.ipv6, &servers, &family.doh).is_ok();
    }
    ok
}

/// DoH settings for the servers at `doh`, all with `template`, DoH required.
pub fn doh_props(doh: &[usize], template: &str) -> Vec<SavedDoh> {
    doh.iter()
        .map(|&i| SavedDoh { index: i as u32, template: template.to_string(), flags: DOH_ENABLE })
        .collect()
}

/// The resolvers an adapter used before Yeager, for finding the LAN one.
pub fn original_dns(guid: &str) -> Vec<IpAddr> {
    load_backup()
        .get(&normalize_guid(guid))
        .map(|s| s.effective.iter().filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default()
}

/// Points adapters that came online after [`apply`] (or that something
/// else re-pointed) at the same resolvers, so a new network never starts
/// out on plaintext DNS. VPN and mesh adapters, which manage their own DNS,
/// are left alone. An adapter counts as covered only when both families
/// list exactly Yeager's resolvers with DoH required; one left half set (a
/// failed IPv6 write, DoH dropped) is set again. Returns how many adapters
/// were set; failures are logged and retried on the next pass.
pub fn cover(provider: DohProvider, local: &[&str]) -> usize {
    let encrypted = encrypted_servers(provider, local);
    let Ok(all) = win::adapters() else {
        return 0;
    };
    let managed_elsewhere: Vec<String> = crate::detect::enumerate_adapters()
        .into_iter()
        .filter(crate::detect::tier1_skip)
        .map(|a| normalize_guid(&a.guid))
        .collect();
    let plan = |ipv6: bool| family_servers(local, &encrypted, ipv6);
    let covered = |a: &win::Adapter| {
        [false, true].into_iter().all(|ipv6| {
            let (servers, doh) = plan(ipv6);
            let current = win::static_dns(&a.guid, ipv6).ok();
            family_covered(current.as_ref(), &servers, &doh, provider.template())
                // IPv6 off on the adapter: nothing to set, nothing leaks.
                || (ipv6
                    && current.is_some_and(|c| c.servers.is_empty())
                    && !a.dns.iter().copied().any(is_real_ipv6_resolver))
        })
    };
    let stray: Vec<&win::Adapter> = all
        .iter()
        .filter(|a| a.online)
        .filter(|a| !managed_elsewhere.contains(&normalize_guid(&win::guid_key(&a.guid))))
        .filter(|a| !covered(a))
        .collect();
    if stray.is_empty() {
        return 0;
    }
    let unreadable = match save_originals(&all) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("dns cover: {e}");
            return 0;
        }
    };
    let mut set = 0;
    for adapter in stray {
        if unreadable.contains(&normalize_guid(&win::guid_key(&adapter.guid))) {
            continue;
        }
        let mut ok = true;
        for ipv6 in [false, true] {
            let (servers, doh) = plan(ipv6);
            if let Err(e) = win::set_dns(&adapter.guid, ipv6, &servers, &doh, provider.template()) {
                // Same rule as `apply`: IPv6 switched off on the adapter is
                // harmless, IPv6 resolvers of its own left in place are not.
                if !ipv6 || adapter.dns.iter().copied().any(is_real_ipv6_resolver) {
                    eprintln!("dns cover: {} ({}): {e}", adapter.name, if ipv6 { "IPv6" } else { "IPv4" });
                    ok = false;
                }
            }
        }
        set += usize::from(ok);
    }
    if set > 0 {
        win::flush_cache();
    }
    set
}

/// One family already lists exactly `servers`, with DoH required (no
/// plaintext fallback) and `template` on each of the `doh` indices.
/// Unreadable settings count as not covered.
pub fn family_covered(current: Option<&FamilyDns>, servers: &[&str], doh: &[usize], template: &str) -> bool {
    let Some(current) = current else {
        return false;
    };
    current.servers.iter().map(String::as_str).eq(servers.iter().copied())
        && doh.iter().all(|&i| {
            current.doh.iter().any(|d| {
                d.index as usize == i && d.template == template && d.flags & DOH_ENABLE != 0 && d.flags & 4 == 0
            })
        })
}

/// Empties Windows' own DNS cache.
pub fn flush_cache() {
    win::flush_cache();
}

/// See [`win::watch_network`].
pub fn watch_network(f: fn()) {
    win::watch_network(f);
}

/// See [`win::on_session_end`].
pub fn on_session_end(f: fn()) {
    win::on_session_end(f);
}

/// Checks that Windows itself resolves through Yeager: every online adapter
/// lists only `local` and the provider's resolvers, the latter with DoH on.
/// Returns the adapters verified, or says which one is not.
pub fn verify(provider: DohProvider, local: &[&str]) -> Result<Vec<String>> {
    let encrypted = encrypted_servers(provider, local);
    let allowed: Vec<IpAddr> = local
        .iter()
        .chain(&encrypted)
        .chain(&[NO_IPV6])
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

/// An IPv6 resolver Windows would really query. `fec0:0:0:ffff::1-3` are the
/// site-local placeholders Windows lists when IPv6 is on but nothing
/// configured a resolver; they answer nowhere.
fn is_real_ipv6_resolver(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfec0 && !v6.is_loopback(),
        IpAddr::V4(_) => false,
    }
}

/// With a stub in front, one resolver per address family is enough as the
/// encrypted fallback; without one, all of them.
fn encrypted_servers(provider: DohProvider, local: &[&str]) -> Vec<&'static str> {
    let servers = provider.servers();
    if local.is_empty() {
        servers.to_vec()
    } else {
        let first = |v6: bool| servers.iter().copied().find(|s| s.contains(':') == v6);
        first(false).into_iter().chain(first(true)).collect()
    }
}

/// Listed as the only IPv6 resolver when there is none to list: the user's
/// own server may have no IPv6 address, and an empty list would send Windows
/// back to the router's IPv6 resolver, in plaintext. Nothing listens there,
/// so Windows moves on to the IPv4 list at once.
const NO_IPV6: &str = "::1";

/// What Windows gets for one address family: `local`, then `encrypted`, and
/// which of them need DoH.
fn family_servers<'a>(local: &[&'a str], encrypted: &[&'a str], ipv6: bool) -> (Vec<&'a str>, Vec<usize>) {
    let mut servers: Vec<&str> = local.iter().chain(encrypted).copied().filter(|s| s.contains(':') == ipv6).collect();
    let doh = servers.iter().enumerate().filter(|(_, s)| !local.contains(s)).map(|(i, _)| i).collect();
    if servers.is_empty() && ipv6 {
        servers.push(NO_IPV6);
    }
    (servers, doh)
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
        set_dns_props(guid, ipv6, servers, &super::doh_props(doh, template))
    }

    /// Sets one family's static resolvers with each server's own DoH
    /// setting (template and flags), as [`static_dns`] read them. Servers
    /// without an entry get DoH off.
    pub fn set_dns_props(guid: &GUID, ipv6: bool, servers: &[&str], doh: &[super::SavedDoh]) -> Result<()> {
        let mut name_server = wide(&servers.join(","));
        let mut templates: Vec<Vec<u16>> = doh.iter().map(|d| wide(&d.template)).collect();
        let mut doh_settings: Vec<DNS_DOH_SERVER_SETTINGS> = doh
            .iter()
            .zip(templates.iter_mut())
            .map(|(d, t)| DNS_DOH_SERVER_SETTINGS {
                Template: t.as_mut_ptr(),
                Flags: d.flags,
            })
            .collect();
        let mut properties: Vec<DNS_SERVER_PROPERTY> = doh
            .iter()
            .zip(doh_settings.iter_mut())
            .map(|(d, s)| DNS_SERVER_PROPERTY {
                Version: DNS_SERVER_PROPERTY_VERSION1,
                ServerIndex: d.index,
                Type: DnsServerDohProperty,
                Property: DNS_SERVER_PROPERTY_TYPES { DohSettings: s },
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

    /// One family's static resolvers (empty: from DHCP) and each one's DoH
    /// setting, exactly as Windows holds them.
    pub fn static_dns(guid: &GUID, ipv6: bool) -> Result<super::FamilyDns> {
        let mut settings: DNS_INTERFACE_SETTINGS3 = unsafe { std::mem::zeroed() };
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
        settings.Flags = if ipv6 { DNS_SETTING_IPV6 as u64 } else { 0 };
        let status = unsafe {
            GetInterfaceDnsSettings(*guid, (&mut settings as *mut DNS_INTERFACE_SETTINGS3).cast())
        };
        if status != NO_ERROR {
            return Err(Error::new(common::t!("GetInterfaceDnsSettings lỗi {status}.", "GetInterfaceDnsSettings failed ({status}).")));
        }
        let servers = unsafe { wstr(settings.NameServer) }
            .split([',', ' '])
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mut doh = Vec::new();
        for i in 0..settings.cServerProperties as usize {
            let p = unsafe { &*settings.ServerProperties.add(i) };
            if p.Type != DnsServerDohProperty {
                continue;
            }
            if let Some(d) = unsafe { p.Property.DohSettings.as_ref() } {
                doh.push(super::SavedDoh {
                    index: p.ServerIndex,
                    template: unsafe { wstr(d.Template) },
                    flags: d.Flags,
                });
            }
        }
        unsafe { FreeInterfaceDnsSettings((&mut settings as *mut DNS_INTERFACE_SETTINGS3).cast()) };
        Ok(super::FamilyDns { ipv6, servers, doh })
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

    pub type Guid = GUID;

    static ON_CHANGE: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

    unsafe extern "system" fn address_changed(
        _: *const core::ffi::c_void,
        _: *const MIB_UNICASTIPADDRESS_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        if let Some(f) = ON_CHANGE.get() {
            f();
        }
    }

    /// Calls `f` (on a system thread) whenever an IP address is added or
    /// removed: a network joined, a DHCP lease, an adapter plugged in. Set
    /// once for the life of the process.
    pub fn watch_network(f: fn()) {
        if ON_CHANGE.set(f).is_err() {
            return;
        }
        let mut handle: windows_sys::Win32::Foundation::HANDLE = ptr::null_mut();
        unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), ptr::null(), 0, &mut handle);
        }
    }

    static ON_END: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

    unsafe extern "system" fn session_proc(
        hwnd: windows_sys::Win32::Foundation::HWND,
        msg: u32,
        wparam: windows_sys::Win32::Foundation::WPARAM,
        lparam: windows_sys::Win32::Foundation::LPARAM,
    ) -> windows_sys::Win32::Foundation::LRESULT {
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        match msg {
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    if let Some(f) = ON_END.get() {
                        f();
                    }
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    /// Calls `f` when Windows signs out, restarts or shuts down, before
    /// the process is ended. Windows sends that only to top-level windows,
    /// so a hidden one listens on its own thread. Set once per process.
    pub fn on_session_end(f: fn()) {
        if ON_END.set(f).is_err() {
            return;
        }
        let _ = std::thread::Builder::new().name("hange-session".into()).spawn(|| unsafe {
            use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
            use windows_sys::Win32::UI::WindowsAndMessaging::*;
            let instance = GetModuleHandleW(ptr::null());
            let class = wide("YeagerHangeSession");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(session_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance,
                hIcon: ptr::null_mut(),
                hCursor: ptr::null_mut(),
                hbrBackground: ptr::null_mut(),
                lpszMenuName: ptr::null(),
                lpszClassName: class.as_ptr(),
            };
            if RegisterClassW(&wc) == 0 {
                return;
            }
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                instance,
                ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
    }

    pub fn guid_key(guid: &GUID) -> String {
        guid_to_string(guid)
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
    use std::net::IpAddr;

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

    pub fn set_dns_props(_: &(), _: bool, _: &[&str], _: &[super::SavedDoh]) -> Result<()> {
        unsupported()
    }

    pub fn static_dns(_: &(), _: bool) -> Result<super::FamilyDns> {
        unsupported()
    }

    pub fn servers_without_doh(_: &(), _: bool, _: &[&str]) -> Result<Vec<String>> {
        unsupported()
    }

    pub type Guid = ();

    pub fn watch_network(_: fn()) {}

    pub fn on_session_end(_: fn()) {}

    pub fn guid_key(_: &()) -> String {
        String::new()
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
    /// The provider whose resolvers sit behind the stub on every adapter,
    /// with Windows' DoH required, so a stub that stops answering falls back
    /// to encrypted DNS and never to plaintext. Filled in by the tick from
    /// what [`crate::enable_with_options`] applied; `None` writes nothing.
    pub provider: Option<DohProvider>,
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
            provider: None,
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
        provider: None,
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
        provider: None,
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AdapterAction {
    pub guid: String,
    pub write: bool,
    /// The stub's loopback listeners of this family, asked first.
    pub primary_v4: Vec<String>,
    pub primary_v6: Vec<String>,
    /// The provider's resolver for this family, with DoH required.
    pub secondary_v4: Option<String>,
    pub secondary_v6: Option<String>,
    /// Windows' DoH template for the secondaries.
    pub doh_template: String,
    pub capture_lan_snapshot: bool,
    pub risk_no_secondary: bool,
}

/// What Split DNS writes on each managed adapter: the stub first, then the
/// provider's resolver for that family with Windows' DoH required, exactly as
/// [`apply`] does. LAN and mesh names are routed by the stub itself (see
/// [`crate::split::SplitDnsTable`]), so no plaintext resolver is ever listed
/// on an adapter: Windows sends queries to a later resolver whenever the
/// first one is slow, which leaked public names to the router in plaintext.
///
/// Nothing is written without a running stub (no listener) or a provider:
/// Split DNS needs the stub, and without one the adapters keep what
/// [`apply`] set.
pub fn apply_decision(
    snapshot: &crate::detect::DetectionSnapshot,
    config: &ApplyConfig,
) -> Vec<AdapterAction> {
    let stub_v4: Vec<String> = config
        .stub_listeners
        .iter()
        .filter(|ip| ip.is_ipv4() && ip.is_loopback())
        .map(IpAddr::to_string)
        .collect();
    let stub_v6: Vec<String> = config
        .stub_listeners
        .iter()
        .filter(|ip| ip.is_ipv6() && ip.is_loopback())
        .map(IpAddr::to_string)
        .collect();
    let provider = config.provider.filter(|_| !stub_v4.is_empty() || !stub_v6.is_empty());

    let mut actions = Vec::new();
    for g in &snapshot.managed_guids {
        let has_snap = snapshot.lan_snapshots.contains_key(g);
        let write = !config.deferred && provider.is_some();
        let (secondary_v4, secondary_v6, doh_template) = match provider.filter(|_| write) {
            Some(p) => {
                let encrypted = encrypted_servers(p, &["stub"]);
                let pick = |v6: bool| encrypted.iter().find(|s| s.contains(':') == v6).map(|s| s.to_string());
                (pick(false), pick(true), p.template().to_string())
            }
            None => (None, None, String::new()),
        };
        actions.push(AdapterAction {
            guid: g.clone(),
            write,
            primary_v4: if write { stub_v4.clone() } else { Vec::new() },
            primary_v6: match (write, secondary_v6.is_some()) {
                (true, false) if stub_v6.is_empty() => vec![NO_IPV6.to_string()],
                (true, _) => stub_v6.clone(),
                (false, _) => Vec::new(),
            },
            secondary_v4,
            secondary_v6,
            doh_template,
            capture_lan_snapshot: write && !has_snap,
            risk_no_secondary: false,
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
    W: FnMut(&str, bool, &[&str], &[SavedDoh]) -> Result<()>,
{
    let mut last_norm: HashMap<String, DnsTuple> = HashMap::new();
    for (k, v) in last_applied {
        last_norm.insert(crate::detect::normalize_guid(k), v.clone());
    }

    let originals = if pre_takeover.is_none() { load_backup() } else { HashMap::new() };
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
                    let (servers, doh) = family_servers(local, &encrypted, ipv6);
                    let cur_family: Vec<&str> = if ipv6 {
                        current.v6.iter().map(String::as_str).collect()
                    } else {
                        current.v4.iter().map(String::as_str).collect()
                    };
                    if cur_family == servers {
                        continue;
                    }
                    if writer(&a.guid, ipv6, &servers, &doh_props(&doh, template)).is_ok() {
                        writes += 1;
                    }
                }
            }
            None => {
                for family in restore_plan(originals.get(&gnorm)) {
                    let servers: Vec<&str> = family.servers.iter().map(String::as_str).collect();
                    if writer(&a.guid, family.ipv6, &servers, &family.doh).is_ok() {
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
        let writes = execute_restore_split(&adapters, last_applied, pre_takeover, |guid, ipv6, servers, doh| {
            match win::parse_guid(guid) {
                Some(g) => win::set_dns_props(&g, ipv6, servers, doh),
                None => Err(Error::new("bad guid".to_string())),
            }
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
        let originals = load_backup();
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
                restore_adapter(&adapter.guid, originals.get(&gnorm));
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
            let mut doh: Vec<usize> = Vec::new();
            if let Some(s) = &action.secondary_v4 {
                doh.push(servers.len());
                servers.push(s.as_str());
            }
            if writer(&action.guid, false, &servers, &doh, &action.doh_template).is_ok() {
                writes += 1;
            } else {
                ok_all = false;
            }
        }
        // v6
        if !action.primary_v6.is_empty() || action.secondary_v6.is_some() {
            let mut servers: Vec<&str> = action.primary_v6.iter().map(String::as_str).collect();
            let mut doh: Vec<usize> = Vec::new();
            if let Some(s) = &action.secondary_v6 {
                doh.push(servers.len());
                servers.push(s.as_str());
            }
            if writer(&action.guid, true, &servers, &doh, &action.doh_template).is_ok() {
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
        Err(common::Error::new("windows only"))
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

    fn fam(ipv6: bool, servers: &[&str], doh: Vec<SavedDoh>) -> FamilyDns {
        FamilyDns { ipv6, servers: servers.iter().map(|s| s.to_string()).collect(), doh }
    }

    #[test]
    fn a_server_without_ipv6_never_leaves_the_router_in_charge() {
        let v4_only = ["192.0.2.53"];
        // Local DNS on both families, on IPv4 only, and not at all.
        assert_eq!(family_servers(&["127.0.0.1", "::1"], &v4_only, true), (vec!["::1"], vec![]));
        assert_eq!(family_servers(&["127.0.0.1"], &v4_only, true), (vec![NO_IPV6], vec![]));
        assert_eq!(family_servers(&[], &v4_only, true), (vec![NO_IPV6], vec![]));
        assert_eq!(family_servers(&["127.0.0.1"], &v4_only, false), (vec!["127.0.0.1", "192.0.2.53"], vec![1]));
        // And the placeholder is recognised as Yeager's on the way out.
        assert!(is_yeager_list(&[NO_IPV6.to_string()], &[]));
    }

    #[test]
    fn backup_never_saves_yeager_own_settings() {
        let none = |v6| fam(v6, &[], Vec::new());
        // In effect: the stub first.
        assert!(original_entry(&[ip("127.0.0.1")], none(false), none(true)).is_none());
        // Static: the stub first, or (no stub) only a provider with its DoH.
        let ours = fam(false, &["127.0.0.1", "1.1.1.1"], doh_props(&[1], DohProvider::Cloudflare.template()));
        assert!(original_entry(&[ip("192.168.1.1")], ours, none(true)).is_none());
        let ours = fam(false, &["9.9.9.9", "149.112.112.112"], doh_props(&[0, 1], DohProvider::Quad9.template()));
        assert!(original_entry(&[ip("9.9.9.9")], ours, none(true)).is_none());
        let saved = original_entry(&[ip("192.168.1.1")], none(false), fam(true, &["fd00::1"], Vec::new())).unwrap();
        assert_eq!(saved.effective, vec!["192.168.1.1".to_string()]);
    }

    #[test]
    fn backup_keeps_the_users_own_loopback_and_doh_resolvers() {
        // A local resolver of the user's own is not Yeager's stub.
        let own = fam(false, &["127.0.0.53"], Vec::new());
        let saved = original_entry(&[ip("127.0.0.53")], own, fam(true, &[], Vec::new())).unwrap();
        assert_eq!(saved.v4, vec!["127.0.0.53".to_string()]);
        // Neither is 127.0.0.1 after another resolver.
        let own = fam(false, &["192.168.1.53", "127.0.0.1"], Vec::new());
        assert!(original_entry(&[ip("192.168.1.53")], own, fam(true, &[], Vec::new())).is_some());
        // Cloudflare set by hand with automatic DoH (no template) is the
        // user's: Yeager always writes the template.
        let auto = vec![SavedDoh { index: 0, template: String::new(), flags: 1 }];
        let own = fam(false, &["1.1.1.1"], auto.clone());
        let saved = original_entry(&[ip("1.1.1.1")], own, fam(true, &[], Vec::new())).unwrap();
        assert_eq!(saved.v4_doh, auto);
    }

    #[test]
    fn restore_plan_writes_back_exactly_what_was_saved() {
        // No backup: both families back to DHCP.
        let [v4, v6] = restore_plan(None);
        assert!(v4.servers.is_empty() && v4.doh.is_empty() && !v4.ipv6);
        assert!(v6.servers.is_empty() && v6.ipv6);
        // Static IPv4 with its DoH template, a loopback of the user's own
        // kept, IPv6 from DHCP.
        let doh = vec![SavedDoh { index: 0, template: "https://dns.example/dns-query".into(), flags: 2 }];
        let saved = SavedDns {
            v4: vec!["192.168.1.53".into(), "127.0.0.53".into()],
            v4_doh: doh.clone(),
            ..Default::default()
        };
        let [v4, v6] = restore_plan(Some(&saved));
        assert_eq!(v4.servers, vec!["192.168.1.53".to_string(), "127.0.0.53".to_string()]);
        assert_eq!(v4.doh, doh);
        assert!(v6.servers.is_empty());
    }

    #[test]
    fn backup_from_before_doh_fields_still_loads() {
        let old: SavedDns = serde_json::from_str(r#"{"v4":["10.0.0.53"],"v6":[],"effective":["10.0.0.53"]}"#).unwrap();
        assert_eq!(old.v4, vec!["10.0.0.53".to_string()]);
        assert!(old.v4_doh.is_empty());
    }

    #[test]
    fn covered_needs_exact_servers_and_required_doh() {
        let tpl = DohProvider::Cloudflare.template();
        let want = ["127.0.0.1", "1.1.1.1"];
        let good = fam(false, &want, doh_props(&[1], tpl));
        assert!(family_covered(Some(&good), &want, &[1], tpl));
        // DoH dropped, fallback to plaintext allowed, a server missing, or
        // unreadable: set again.
        assert!(!family_covered(Some(&fam(false, &want, Vec::new())), &want, &[1], tpl));
        let fallback = vec![SavedDoh { index: 1, template: tpl.into(), flags: DOH_ENABLE | 4 }];
        assert!(!family_covered(Some(&fam(false, &want, fallback)), &want, &[1], tpl));
        assert!(!family_covered(Some(&fam(false, &["127.0.0.1"], Vec::new())), &want, &[1], tpl));
        assert!(!family_covered(None, &want, &[1], tpl));
    }

    /// A running stub on both families, sending to Cloudflare.
    fn live_cfg() -> ApplyConfig {
        ApplyConfig {
            stub_listeners: vec![ip("127.0.0.1"), ip("::1")],
            provider: Some(DohProvider::Cloudflare),
            ..ApplyConfig::default()
        }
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
            nb.resolvers = vec!["10.0.0.1".to_string()];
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
        let cfg = live_cfg();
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
        let cfg = live_cfg();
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
        let cfg = live_cfg();
        // Stub-less tick completes and stays honest: no route-table claim.
        let fx = tick_step(&mut state, snap, &cfg, false);
        assert!(fx.semantic_change);
        assert!(!fx.set_route_table);
        assert!(state.status.as_ref().is_some_and(|s| s.stub_less));
    }

    #[test]
    fn tick_route_removal_flushes() {
        let mut state = TickState::default();
        let cfg = live_cfg();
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
        let mut cfg = live_cfg();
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
        let cfg = live_cfg();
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
        let desired = ["127.0.0.1", "1.1.1.1", "::1", "2606:4700:4700::1111"];
        let mut state = counting_state(guid, &desired, &["192.168.1.1"]);
        let snap = snapshot_for(
            guid,
            &desired,
            &["192.168.1.1"],
            &["192.168.1.1"],
            false,
        );
        let cfg = live_cfg();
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
        let cfg = live_cfg();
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
        assert_eq!(rec.v4, vec!["127.0.0.1".to_string(), "1.1.1.1".to_string()]);
        assert_eq!(rec.v6, vec!["::1".to_string(), "2606:4700:4700::1111".to_string()]);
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
            doh_template: String::new(),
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
        let cfg = live_cfg();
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
        let cfg = live_cfg();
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
                dns_servers: vec![ip("127.0.0.1"), ip("1.1.1.1"), ip("::1"), ip("2606:4700:4700::1111")],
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
        let cfg = live_cfg();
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
        assert_eq!(rec.v4, vec!["127.0.0.1".to_string(), "1.1.1.1".to_string()]);
        assert_eq!(rec.v6, vec!["::1".to_string(), "2606:4700:4700::1111".to_string()]);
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
        let cfg = live_cfg();
        let st = build_status(&snap, &table, &cfg, true);
        assert!(matches!(st.lan.state, LanBadgeState::Active));
        assert_eq!(st.lan.ip.as_deref(), Some("192.168.1.1"));
        assert!(!st.stub_less);
    }

    #[test]
    fn badge_lan_warning_with_public_isp_resolver() {
        let (snap, mut table) = status_snapshot();
        table.lan_resolvers = vec!["8.8.8.8".to_string()];
        let cfg = live_cfg();
        let st = build_status(&snap, &table, &cfg, true);
        assert!(matches!(st.lan.state, LanBadgeState::WarningIspDns));
        assert_eq!(st.lan.ip.as_deref(), Some("8.8.8.8"));
    }

    #[test]
    fn badge_lan_no_local_and_custom_probe_pending() {
        let (snap, table) = status_snapshot();
        let mut cfg = live_cfg();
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
        snap.netbird.resolvers = vec!["10.0.0.1".to_string()];
        snap.netbird.domains = vec!["cino.io.vn".to_string(), "apps.cino.io.vn".to_string()];
        let cfg = live_cfg();
        let st = build_status(&snap, &table, &cfg, true);
        assert!(st.netbird.active);
        assert_eq!(st.netbird.ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(st.netbird.domains, 3);
    }

    #[test]
    fn badge_tailscale_active_with_domain_count() {
        let (mut snap, table) = status_snapshot();
        snap.tailscale.backend_running = true;
        snap.tailscale.magic_dns_enabled = true;
        snap.tailscale.magic_dns_suffix = Some("tail123.ts.net".to_string());
        let cfg = live_cfg();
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
        let cfg = live_cfg();
        let st = build_status(&snap, &table, &cfg, false);
        assert!(st.deferral_banner);
        assert!(st.stub_less);
    }

    #[test]
    fn status_getter_populated_after_tick() {
        let mut state = TickState::default();
        let snap = snapshot_for("g-stat", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], true);
        let cfg = live_cfg();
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
        let mut cfg = live_cfg();
        cfg.custom_server = Some("192.168.1.7".to_string());
        cfg.custom_server_probe_ok = None;
        let actions = apply_decision(&snap, &cfg);
        let a = actions.iter().find(|a| a.guid == guid).unwrap();
        assert_eq!(a.secondary_v4.as_deref(), Some("1.1.1.1"));
        let table = crate::detect::build_table(&snap, true, false, false, Some("192.168.1.7"), &[], None);
        assert_eq!(table.lan_resolvers, vec!["192.168.1.9".to_string()]);
        // Probe Some(true): custom is used on both layers.
        let mut cfg_ok = live_cfg();
        cfg_ok.custom_server = Some("192.168.1.7".to_string());
        cfg_ok.custom_server_probe_ok = Some(true);
        let actions_ok = apply_decision(&snap, &cfg_ok);
        let a_ok = actions_ok.iter().find(|a| a.guid == guid).unwrap();
        // The custom server only routes LAN names in the stub; Windows'
        // fallback stays the encrypted provider.
        assert_eq!(a_ok.secondary_v4.as_deref(), Some("1.1.1.1"));
        let table_ok =
            crate::detect::build_table(&snap, true, false, false, Some("192.168.1.7"), &[], Some(true));
        assert_eq!(table_ok.lan_resolvers, vec!["192.168.1.7".to_string()]);
        // Probe Some(false): fallback wins on both layers.
        let mut cfg_bad = live_cfg();
        cfg_bad.custom_server = Some("192.168.1.7".to_string());
        cfg_bad.custom_server_probe_ok = Some(false);
        let actions_bad = apply_decision(&snap, &cfg_bad);
        let a_bad = actions_bad.iter().find(|a| a.guid == guid).unwrap();
        assert_eq!(a_bad.secondary_v4.as_deref(), Some("1.1.1.1"));
        let table_bad =
            crate::detect::build_table(&snap, true, false, false, Some("192.168.1.7"), &[], Some(false));
        assert_eq!(table_bad.lan_resolvers, vec!["192.168.1.9".to_string()]);
    }

    #[test]
    fn hygiene_loopback_candidate_rejected() {
        assert!(!crate::detect::validate_secondary_candidate(ip("127.0.0.1")));
        let snap = snapshot_for("g-hyg", &["192.168.1.1"], &["192.168.1.1"], &["127.0.0.1"], false);
        let cfg = live_cfg();
        let actions = apply_decision(&snap, &cfg);
        let a = actions.iter().find(|a| a.guid == "g-hyg").unwrap();
        assert!(a.secondary_v4.is_none() || a.secondary_v4.as_deref() != Some("127.0.0.1"));
    }

    #[test]
    fn secondary_is_provider_doh_never_plain_lan() {
        let snap = snapshot_for(
            "g-ord",
            &["192.168.1.1"],
            &["192.168.1.1"],
            &["8.8.8.8", "192.168.1.1"],
            false,
        );
        let cfg = live_cfg();
        let actions = apply_decision(&snap, &cfg);
        let a = actions.iter().find(|a| a.guid == "g-ord").unwrap();
        // Split DNS used to put a plaintext LAN resolver second; Windows
        // then sent public names to it whenever the stub was slow.
        assert_eq!(a.secondary_v4.as_deref(), Some("1.1.1.1"));
        assert_eq!(a.secondary_v6.as_deref(), Some("2606:4700:4700::1111"));
        assert_eq!(a.doh_template, DohProvider::Cloudflare.template());
        assert!(!a.risk_no_secondary);
    }

    #[test]
    fn hygiene_lan_disabled_still_selects_secondary_or_risk() {
        let snap = snapshot_for("g-off", &["192.168.1.1"], &["192.168.1.1"], &["192.168.1.1"], false);
        let mut cfg = live_cfg();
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
        let cfg = live_cfg();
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
        assert!(fake_adapter.dns_servers.contains(&ip("1.1.1.1")));
        assert!(!fake_adapter.dns_servers.contains(&ip("172.16.1.1")));
        assert!(!fake_adapter.dns_servers.contains(&ip("8.8.8.8")));

        // Verify split system accepts the split-applied LAN secondary.
        assert!(verify_split_adapters(&[fake_adapter.clone()], &state.last_applied, false).is_ok());

        // Step 2: disable split DNS -> execute_restore_split restores pre-takeover DoH tuple.
        let mut seen_doh: Vec<(bool, Vec<SavedDoh>)> = Vec::new();
        let writes = execute_restore_split(
            &[fake_adapter.clone()],
            &state.last_applied,
            Some((DohProvider::Google, &["127.0.0.1", "::1"])),
            |g, ipv6, servers, doh| {
                assert_eq!(g, guid);
                seen_doh.push((ipv6, doh.to_vec()));
                fake_adapter.dns_servers.retain(|a| a.is_ipv6() != ipv6);
                for s in servers {
                    fake_adapter.dns_servers.push(s.parse().unwrap());
                }
                Ok(())
            },
        );
        assert_eq!(writes, 2);
        assert_eq!(fake_adapter.dns_servers, pre_takeover_dns);
        assert_eq!(seen_doh[0], (false, doh_props(&[1], DohProvider::Google.template())));
        assert_eq!(seen_doh[1], (true, doh_props(&[1], DohProvider::Google.template())));

        // User-changed adapter is not touched by restore.
        fake_adapter.dns_servers = vec![ip("9.9.9.9")];
        let writes_user = execute_restore_split(
            &[fake_adapter.clone()],
            &state.last_applied,
            Some((DohProvider::Google, &["127.0.0.1", "::1"])),
            |_, _, _, _| Ok(()),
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


