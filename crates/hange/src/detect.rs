//! Detection for Yeager Split DNS (tier-1 adapter classification, mesh CLI
//! probes, catch-all NRPT reader, LAN capture / trust / probe).
//!
//! Pure parsing helpers are platform-independent so they can be unit-tested
//! on any host; Windows-only registry/CLI capture lives behind `cfg(windows)`.

use serde::Deserialize;
use std::str::FromStr;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

// ---------- Adapter model ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    pub guid: String,
    pub friendly_name: String,
    pub description: String,
    pub up: bool,
    pub has_gateway: bool,
    pub dns_servers: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    pub component_id: Option<String>,
    pub dns_suffix: String,
}

// ---------- Tier 1 ----------

pub fn normalize_guid(s: &str) -> String {
    s.trim().trim_matches(['{', '}']).to_lowercase()
}

pub fn deferred_from_catch_all(state: &CatchAllState) -> bool {
    state.owner != CatchAllOwner::None
}

pub fn is_wt_name(name: &str) -> bool {
    let rest = match name.strip_prefix("wt") {
        Some(r) => r,
        None => return false,
    };
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
}

pub fn tier1_skip(adapter: &Adapter) -> bool {
    if !adapter.up {
        return true;
    }
    let name = adapter.friendly_name.as_str();
    if name == "Tailscale" || name == "wg0" || is_wt_name(name) {
        return true;
    }
    if let Some(cid) = &adapter.component_id {
        let low = cid.to_lowercase();
        if low.contains("wintun") || low.contains("wireguard") {
            return true;
        }
    }
    let desc = adapter.description.to_lowercase();
    for needle in [
        "netbird",
        "tailscale",
        "wireguard",
        "wintun",
        "openvpn",
        "tap-windows",
        "zerotier",
        "cloudflare warp",
    ] {
        if desc.contains(needle) {
            return true;
        }
    }
    false
}

// ---------- ComponentId cache ----------

#[derive(Default)]
pub struct ComponentIdCache {
    map: HashMap<String, Option<String>>,
    adapter_set: HashSet<String>,
}

impl ComponentIdCache {
    pub fn refresh_if_changed(&mut self, guids: &[String]) -> bool {
        let set: HashSet<String> = guids.iter().cloned().collect();
        if set == self.adapter_set {
            return false;
        }
        self.adapter_set = set;
        self.map.clear();
        true
    }
    pub fn get(&self, guid: &str) -> Option<Option<String>> {
        self.map.get(guid).cloned()
    }
    pub fn insert(&mut self, guid: String, value: Option<String>) {
        self.map.insert(guid, value);
    }
}

// ---------- Gateway hysteresis ----------

#[derive(Default)]
pub struct GatewayHysteresis {
    managed: HashSet<String>,
    consecutive: HashMap<String, u8>,
}

impl GatewayHysteresis {
    pub fn managed(&self) -> Vec<String> {
        self.managed.iter().cloned().collect()
    }
    pub fn is_managed(&self, guid: &str) -> bool {
        self.managed.contains(guid)
    }
    pub fn tick(&mut self, adapters: &[Adapter]) -> Vec<String> {
        let present: HashSet<String> = adapters.iter().map(|a| a.guid.clone()).collect();
        let skipped: HashSet<String> = adapters
            .iter()
            .filter(|a| tier1_skip(a))
            .map(|a| a.guid.clone())
            .collect();
        for a in adapters {
            if tier1_skip(a) {
                // drop from managed set if it became tier-1-skipped
                self.managed.remove(&a.guid);
                self.consecutive.remove(&a.guid);
                continue;
            }
            if a.has_gateway {
                let c = self.consecutive.entry(a.guid.clone()).or_insert(0);
                *c = c.saturating_add(1);
                if *c >= 2 {
                    self.managed.insert(a.guid.clone());
                }
            } else {
                self.consecutive.insert(a.guid.clone(), 0);
                // managed stays managed (no flap)
            }
        }
        // drop state for adapters that disappeared or became skipped
        self.consecutive.retain(|g, _| present.contains(g) && !skipped.contains(g));
        self.managed.retain(|g| present.contains(g) && !skipped.contains(g));
        self.managed.iter().cloned().collect()
    }
}

// ---------- LAN capture / trust / probe ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanSnapshot {
    pub dns_servers: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    pub captured: bool,
}

impl LanSnapshot {
    pub fn capture(adapter: &Adapter) -> Self {
        Self {
            dns_servers: adapter.dns_servers.clone(),
            gateways: adapter.gateways.clone(),
            captured: true,
        }
    }
}

/// The resolvers an adapter used on its own: those in effect now minus
/// Yeager's (loopback stub, provider resolvers), then those recorded before
/// Yeager took over.
pub fn lan_resolvers_of(current: &[IpAddr], original: &[IpAddr]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for &ip in current.iter().chain(original) {
        if ip.is_loopback() || ip.is_unspecified() || is_yeager_doh_ip(ip) || out.contains(&ip) {
            continue;
        }
        out.push(ip);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustClass {
    Gateway,
    PrivateIp,
    PublicIp,
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn classify_candidate(ip: IpAddr, gateways: &[IpAddr]) -> TrustClass {
    if gateways.contains(&ip) {
        TrustClass::Gateway
    } else if is_private_ip(ip) {
        TrustClass::PrivateIp
    } else {
        TrustClass::PublicIp
    }
}

pub fn probe_dns(server: IpAddr, timeout_ms: u64) -> bool {
    let socket = match UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let addr = SocketAddr::new(server, 53);
    if socket.connect(addr).is_err() {
        return false;
    }
    let query_id: u16 = 0x1234;
    let mut msg = hickory_proto::op::Message::new(query_id, hickory_proto::op::MessageType::Query, hickory_proto::op::OpCode::Query);
    msg.metadata.recursion_desired = true;
    let name = match hickory_proto::rr::Name::from_str("example.com.") {
        Ok(n) => n,
        Err(_) => return false,
    };
    msg.add_query(hickory_proto::op::Query::query(name, hickory_proto::rr::RecordType::A));
    let bytes = match msg.to_vec() {
        Ok(b) => b,
        Err(_) => return false,
    };
    if socket.send(&bytes).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    match socket.recv(&mut buf) {
        Ok(n) if n >= 12 => {
            if let Ok(resp) = hickory_proto::op::Message::from_vec(&buf[..n]) {
                resp.metadata.id == query_id
                    && resp.metadata.message_type == hickory_proto::op::MessageType::Response
            } else {
                false
            }
        }
        _ => false,
    }
}

pub fn validate_secondary_candidate(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    probe_dns(ip, 800)
}

pub fn is_yeager_doh_ip(ip: IpAddr) -> bool {
    common::doh::known_servers().iter().flat_map(|(servers, _)| *servers).any(|s| s.parse::<IpAddr>().ok() == Some(ip))
}

// ---------- Custom LAN server validation ----------

pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub fn validate_lan_custom_server(value: &str, stub_listeners: &[IpAddr]) -> bool {
    let ip: IpAddr = match value.trim().parse() {
        Ok(i) => i,
        Err(_) => return false,
    };
    if ip.is_unspecified() || is_loopback_ip(ip) {
        return false;
    }
    if stub_listeners.contains(&ip) {
        return false;
    }
    true
}

// ---------- NetBird parsing ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetBirdDetection {
    pub daemon_connected: bool,
    pub peer_domain: Option<String>,
    pub netbird_ip: Option<String>,
    pub reverse_zones: Vec<String>,
    pub resolvers: Vec<String>,
    pub domains: Vec<String>,
    pub route_all: bool,
    pub l2_fallback: bool,
}

#[derive(Deserialize, Default)]
struct NbRaw {
    #[serde(default, rename = "daemonStatus")]
    daemon_status: Option<String>,
    #[serde(default)]
    fqdn: Option<String>,
    #[serde(default, rename = "netbirdIp")]
    netbird_ip: Option<String>,
    #[serde(default, rename = "dnsServers")]
    dns_servers: Option<Vec<serde_json::Value>>,
}

pub fn parse_netbird_status(json: &str) -> std::result::Result<NetBirdDetection, serde_json::Error> {
    let raw: NbRaw = serde_json::from_str(json)?;
    let daemon_connected = raw.daemon_status.as_deref() == Some("Connected");

    let peer_domain = raw.fqdn.as_deref().and_then(peer_domain_from_fqdn);

    let netbird_ip = raw.netbird_ip.clone();
    let mut reverse_zones = netbird_ip
        .as_deref()
        .map(reverse_zones_for_ip_str)
        .unwrap_or_default();

    let mut resolvers = Vec::new();
    let mut domains = Vec::new();
    let mut route_all = false;
    let missing_field = raw.daemon_status.is_none()
        || raw.fqdn.is_none()
        || raw.netbird_ip.is_none()
        || raw.dns_servers.is_none();

    if let Some(groups) = &raw.dns_servers {
        for g in groups {
            let enabled = g.get("enabled").and_then(|v| v.as_bool());
            if enabled == Some(false) {
                continue;
            }
            let servers: Vec<String> = g
                .get("servers")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr
                        .iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if servers.is_empty() {
                continue;
            }
            for s in &servers {
                resolvers.push(s.trim_end_matches(":53").to_string());
            }
            match g.get("domains") {
                Some(serde_json::Value::Array(arr)) => {
                    for d in arr {
                        if let Some(s) = d.as_str() {
                            domains.push(s.to_string());
                        }
                    }
                }
                Some(serde_json::Value::Null) => {
                    route_all = true;
                }
                _ => {
                    // absent/unknown: no route-all
                }
            }
        }
    }

    // absent fields => L2, never route_all
    if missing_field {
        route_all = false;
    }
    let l2_fallback = !daemon_connected
        || missing_field
        || peer_domain.is_none() && raw.fqdn.is_some(); // invalid fqdn -> L2

    // if daemon not connected, clear routes
    if !daemon_connected {
        resolvers.clear();
        domains.clear();
        reverse_zones.clear();
        route_all = false;
    }

    Ok(NetBirdDetection {
        daemon_connected,
        peer_domain,
        netbird_ip,
        reverse_zones,
        resolvers,
        domains,
        route_all,
        l2_fallback,
    })
}

fn peer_domain_from_fqdn(fqdn: &str) -> Option<String> {
    let s = fqdn.trim().trim_end_matches('.').to_lowercase();
    if let Some(idx) = s.find('.') {
        let rest = &s[idx + 1..];
        if rest.is_empty() {
            return None;
        }
        if rest.split('.').any(|l| l.is_empty()) {
            return None;
        }
        if !rest.contains('.') {
            return None;
        }
        Some(rest.to_string())
    } else {
        None
    }
}

pub fn reverse_zones_for_ip_str(ip: &str) -> Vec<String> {
    let ip_part = ip.split('/').next().unwrap_or(ip);
    let addr: IpAddr = match ip_part.parse() {
        Ok(a) => a,
        Err(_) => return Vec::new(),
    };
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            vec![
                format!("{}.{}.{}.in-addr.arpa", o[2], o[1], o[0]),
                format!("{}.{}.in-addr.arpa", o[1], o[0]),
            ]
        }
        IpAddr::V6(_) => Vec::new(),
    }
}

// ---------- Tailscale parsing ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleDetection {
    pub backend_running: bool,
    pub magic_dns_suffix: Option<String>,
    pub magic_dns_enabled: bool,
    pub resolvers: Vec<String>,
    pub reverse_zones: Vec<String>,
    pub l2_fallback: bool,
}

#[derive(Deserialize, Default)]
struct TsRaw {
    #[serde(default, rename = "BackendState")]
    backend_state: Option<String>,
    #[serde(default, rename = "CurrentTailnet")]
    current_tailnet: Option<TsTailnet>,
    #[serde(default, rename = "MagicDNSSuffix")]
    magic_dns_suffix_top: Option<String>,
    #[serde(default, rename = "Self")]
    self_node: Option<TsSelfNode>,
}

#[derive(Deserialize, Default)]
struct TsTailnet {
    #[serde(default, rename = "MagicDNSSuffix")]
    magic_dns_suffix: Option<String>,
    #[serde(default, rename = "MagicDNSEnabled")]
    magic_dns_enabled: Option<bool>,
}

#[derive(Deserialize, Default)]
struct TsSelfNode {
    #[serde(default, rename = "DNSName")]
    dns_name: Option<String>,
}

pub fn parse_tailscale_status(json: &str) -> std::result::Result<TailscaleDetection, serde_json::Error> {
    let raw: TsRaw = serde_json::from_str(json)?;
    let backend_running = raw.backend_state.as_deref() == Some("Running");

    let suffix = raw
        .current_tailnet
        .as_ref()
        .and_then(|t| t.magic_dns_suffix.clone())
        .or_else(|| raw.magic_dns_suffix_top.clone())
        .or_else(|| {
            raw.self_node
                .as_ref()
                .and_then(|s| s.dns_name.as_deref())
                .and_then(strip_first_label_opt)
        });

    let magic_dns_enabled = raw
        .current_tailnet
        .as_ref()
        .and_then(|t| t.magic_dns_enabled)
        .unwrap_or(false);

    let mut resolvers = Vec::new();
    let mut reverse_zones = Vec::new();
    if magic_dns_enabled {
        resolvers.push("100.100.100.100".to_string());
            resolvers.push("fd7a:115c:a1e0::53".to_string());
            // 64.100..127.100.in-addr.arpa -> 64..=127
            for i in 64..=127 {
                reverse_zones.push(format!("{}.100.in-addr.arpa", i));
            }
            reverse_zones.push("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa".to_string()); // fd7a:115c:a1e0::/48
        }

    let l2_fallback = !backend_running;

    if !backend_running {
        resolvers.clear();
        reverse_zones.clear();
    }

    Ok(TailscaleDetection {
        backend_running,
        magic_dns_suffix: suffix,
        magic_dns_enabled,
        resolvers,
        reverse_zones,
        l2_fallback,
    })
}

fn strip_first_label_opt(name: &str) -> Option<String> {
    let s = name.trim().trim_end_matches('.').to_lowercase();
    let idx = s.find('.')?;
    let rest = &s[idx + 1..];
    if rest.is_empty() || rest.split('.').any(|l| l.is_empty()) {
        return None;
    }
    Some(rest.to_string())
}

pub fn parse_tailscale_dns_status(_json: &str) -> Vec<String> {
    // Best-effort: return empty on any mismatch.
    Vec::new()
}

// ---------- Catch-all NRPT ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchAllOwner {
    NetBird,
    Tailscale,
    Other,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchAllState {
    pub deferred: bool,
    pub owner: CatchAllOwner,
    pub catch_all_keys: Vec<String>,
}

impl Default for CatchAllState {
    fn default() -> Self {
        Self {
            deferred: false,
            owner: CatchAllOwner::None,
            catch_all_keys: Vec::new(),
        }
    }
}

pub fn read_catch_all_nrpt() -> CatchAllState {
    read_catch_all_nrpt_with_resolvers(&[])
}

pub fn read_catch_all_nrpt_with_resolvers(netbird_resolvers: &[String]) -> CatchAllState {
    #[cfg(windows)]
    {
        read_catch_all_nrpt_windows(netbird_resolvers)
    }
    #[cfg(not(windows))]
    {
        let _ = netbird_resolvers;
        CatchAllState::default()
    }
}

// Pure classification (testable): store precedence (Policies if any subkeys, else
// Params), "." name + non-empty servers => catch-all, owner from name or servers.
pub fn classify_catch_all(
    policies: &[(String, Vec<String>)],
    params: &[(String, Vec<String>)],
    netbird_resolvers: &[String],
) -> CatchAllState {
    let keys = if !policies.is_empty() {
        policies
    } else {
        params
    };
    let mut catch_all = Vec::new();
    let mut owner = CatchAllOwner::None;
    for (name, servers) in keys {
        if !name.contains('.') {
            continue;
        }
        if servers.is_empty() {
            continue;
        }
        catch_all.push(name.clone());
        if owner == CatchAllOwner::None {
            let low = name.to_lowercase();
            let nb_match = low.starts_with("netbird-")
                || low.contains("netbird")
                || servers.iter().any(|s| {
                    netbird_resolvers
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(s.trim_end_matches(":53")))
                });
            if nb_match {
                owner = CatchAllOwner::NetBird;
            } else if servers
                .iter()
                .any(|s| s == "100.100.100.100" || s == "fd7a:115c:a1e0::53")
            {
                owner = CatchAllOwner::Tailscale;
            } else {
                owner = CatchAllOwner::Other;
            }
        }
    }
    CatchAllState {
        deferred: !catch_all.is_empty(),
        owner: if catch_all.is_empty() {
            CatchAllOwner::None
        } else {
            owner
        },
        catch_all_keys: catch_all,
    }
}

#[cfg(windows)]
fn read_catch_all_nrpt_windows(netbird_resolvers: &[String]) -> CatchAllState {
    let params_path = "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
    let policies_path = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";

    let policies = enum_nrpt_subkeys(policies_path);
    let params = enum_nrpt_subkeys(params_path);
    let _ = (params_path, policies_path);
    classify_catch_all(&policies, &params, netbird_resolvers)
}

#[cfg(windows)]
fn enum_nrpt_subkeys(path: &str) -> Vec<(String, Vec<String>)> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::*;
    let mut result = Vec::new();
    let mut hkey: HKEY = std::ptr::null_mut();
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != 0 {
        return result;
    }
    let mut i = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                i,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            break;
        }
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        // read GenericDNSServers
        let sub_path = format!("{}\\{}", path, name);
        let servers = read_generic_dns_servers(&sub_path);
        result.push((name, servers));
        i += 1;
    }
    unsafe { RegCloseKey(hkey) };
    result
}

#[cfg(windows)]
fn read_generic_dns_servers(path: &str) -> Vec<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::*;
    let mut hkey: HKEY = std::ptr::null_mut();
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != 0 {
        return Vec::new();
    }
    let value_name: Vec<u16> = OsStr::new("GenericDNSServers")
        .encode_wide()
        .chain(Some(0))
        .collect();
    // query size
    let mut ty: u32 = 0;
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if status != 0 || size == 0 {
        unsafe { RegCloseKey(hkey) };
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if status != 0 {
        return Vec::new();
    }
    // REG_MULTI_SZ or REG_SZ -> decode UTF-16 and split on null
    if ty == REG_SZ || ty == REG_MULTI_SZ || ty == REG_EXPAND_SZ {
        // data is UTF-16LE
        let u16s: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&u16s);
        s.split('\0')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    } else {
        Vec::new()
    }
}

// ---------- CLI helpers (parsing only; runners omitted for unit scope) ----------

pub fn netbird_service_running() -> bool {
    #[cfg(windows)]
    {
        service_running("Netbird")
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn tailscale_service_running() -> bool {
    #[cfg(windows)]
    {
        service_running("Tailscale")
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn service_running(name: &str) -> bool {
    use windows_sys::Win32::System::Services::*;
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let svc = OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed: u32 = 0;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ok != 0 && status.dwCurrentState == SERVICE_RUNNING
    }
}

// ---------- Tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_resolvers_skip_stub_and_providers_and_keep_originals() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Yeager is on: the adapter lists the stub and the provider, the
        // router's resolver only survives in the saved originals.
        let current = [ip("127.0.0.1"), ip("1.1.1.1"), ip("::1")];
        let original = [ip("192.168.1.1"), ip("1.1.1.1"), ip("192.168.1.1")];
        assert_eq!(lan_resolvers_of(&current, &original), vec![ip("192.168.1.1")]);
    }

    #[test]
    fn tier1_not_up_skips() {
        let a = Adapter {
            guid: "g".into(),
            friendly_name: "Ethernet".into(),
            description: "Intel".into(),
            up: false,
            has_gateway: true,
            dns_servers: vec![],
            gateways: vec![],
            component_id: None,
            dns_suffix: String::new(),
        };
        assert!(tier1_skip(&a));
    }

    #[test]
    fn tier1_friendly_names_skip() {
        for name in ["Tailscale", "wg0", "wt0", "wt123"] {
            let a = Adapter {
                guid: "g".into(),
                friendly_name: name.into(),
                description: "x".into(),
                up: true,
                has_gateway: true,
                dns_servers: vec![],
                gateways: vec![],
                component_id: None,
            dns_suffix: String::new(),
            };
            assert!(tier1_skip(&a), "{name}");
        }
        // wt without digits does not skip by name alone
        let a = Adapter {
            guid: "g".into(),
            friendly_name: "wt".into(),
            description: "x".into(),
            up: true,
            has_gateway: true,
            dns_servers: vec![],
            gateways: vec![],
            component_id: None,
            dns_suffix: String::new(),
        };
        assert!(!tier1_skip(&a));
    }

    #[test]
    fn tier1_component_id() {
        for cid in ["wintun", "Wintun", "foo-wireguard-bar"] {
            let a = Adapter {
                guid: "g".into(),
                friendly_name: "Ethernet".into(),
                description: "Generic".into(),
                up: true,
                has_gateway: true,
                dns_servers: vec![],
                gateways: vec![],
                component_id: Some(cid.into()),
            dns_suffix: String::new(),
            };
            assert!(tier1_skip(&a), "{cid}");
        }
    }

    #[test]
    fn tier1_description_keywords() {
        for desc in ["NetBird adapter", "Tailscale Tunnel", "WireGuard", "Wintun", "OpenVPN TAP", "TAP-Windows", "ZeroTier", "Cloudflare WARP"] {
            let a = Adapter {
                guid: "g".into(),
                friendly_name: "Ethernet".into(),
                description: desc.into(),
                up: true,
                has_gateway: true,
                dns_servers: vec![],
                gateways: vec![],
                component_id: None,
            dns_suffix: String::new(),
            };
            assert!(tier1_skip(&a), "{desc}");
        }
    }

    #[test]
    fn tier1_bare_tunnel_vpn_not_skip() {
        for desc in ["Generic Tunnel Adapter", "My VPN Connection", "Tunnel", "VPN"] {
            let a = Adapter {
                guid: "g".into(),
                friendly_name: "Ethernet".into(),
                description: desc.into(),
                up: true,
                has_gateway: true,
                dns_servers: vec![],
                gateways: vec![],
                component_id: None,
            dns_suffix: String::new(),
            };
            assert!(!tier1_skip(&a), "{desc}");
        }
    }

    #[test]
    fn netbird_fqdn_fixtures() {
        assert_eq!(peer_domain_from_fqdn("host.example.cino.io.vn"), Some("example.cino.io.vn".into()));
        assert_eq!(peer_domain_from_fqdn("HOST.EXAMPLE.CINO.IO.VN"), Some("example.cino.io.vn".into()));
        assert_eq!(peer_domain_from_fqdn("host.example.cino.io.vn."), Some("example.cino.io.vn".into()));
        assert_eq!(peer_domain_from_fqdn("nodot"), None);
        assert_eq!(peer_domain_from_fqdn("a."), None);
        assert_eq!(peer_domain_from_fqdn(".b"), None);
    }

    #[test]
    fn netbird_parse_fixture() {
        let json = r#"{
            "daemonStatus": "Connected",
            "fqdn": "peer.example.cino.io.vn",
            "netbirdIp": "10.0.0.21",
            "dnsServers": [
                {"enabled": true, "servers": ["100.64.0.1:53"], "domains": ["cino.io.vn"]},
                {"enabled": false, "servers": ["1.1.1.1"], "domains": null},
                {"servers": [], "domains": ["x.com"]}
            ]
        }"#;
        let r = parse_netbird_status(json).unwrap();
        assert!(r.daemon_connected);
        assert_eq!(r.peer_domain.as_deref(), Some("example.cino.io.vn"));
        assert_eq!(r.netbird_ip.as_deref(), Some("10.0.0.21"));
        assert_eq!(r.resolvers, vec!["100.64.0.1".to_string()]);
        assert_eq!(r.domains, vec!["cino.io.vn".to_string()]);
        assert!(!r.route_all);
        assert!(!r.l2_fallback);
    }

    #[test]
    fn netbird_answers_from_its_own_resolver() {
        let mut wt0 = Adapter {
            guid: "wt0".into(),
            friendly_name: "wt0".into(),
            description: "WireGuard Tunnel".into(),
            up: true,
            has_gateway: false,
            dns_servers: vec!["10.20.30.254".parse().unwrap()],
            gateways: vec![],
            component_id: None,
            dns_suffix: String::new(),
        };
        let rules = [
            ("{0A1B2C3D}".to_string(), vec!["100.100.100.100".to_string()]),
            ("NetBird-Match-0".to_string(), vec!["10.20.30.253".to_string()]),
            ("NetBird-Match-1".to_string(), vec!["10.20.30.253".to_string()]),
        ];
        assert_eq!(netbird_resolvers(std::slice::from_ref(&wt0), &rules), ["10.20.30.254"]);
        wt0.dns_servers = vec!["fec0:0:0:ffff::1".parse().unwrap()];
        assert_eq!(netbird_resolvers(&[wt0], &rules), ["10.20.30.253"]);
        assert!(netbird_resolvers(&[], &rules[..1]).is_empty());
    }

    #[test]
    fn netbird_route_all_null() {
        let json = r#"{
            "daemonStatus": "Connected",
            "fqdn": "peer.example.com",
            "netbirdIp": "10.0.0.1",
            "dnsServers": [
                {"enabled": true, "servers": ["10.0.0.2"], "domains": null}
            ]
        }"#;
        let r = parse_netbird_status(json).unwrap();
        assert!(r.route_all);
    }

    #[test]
    fn netbird_absent_fields_l2() {
        let json = r#"{"daemonStatus": "Connected"}"#;
        let r = parse_netbird_status(json).unwrap();
        assert!(r.l2_fallback);
        assert!(!r.route_all);
    }

    #[test]
    fn netbird_daemon_stopped_l2() {
        let json = r#"{"daemonStatus": "Disconnected", "fqdn": "a.b.com", "netbirdIp": "10.0.0.1", "dnsServers": []}"#;
        let r = parse_netbird_status(json).unwrap();
        assert!(!r.daemon_connected);
        assert!(r.l2_fallback);
    }

    #[test]
    fn reverse_zones_fixture() {
        let z = reverse_zones_for_ip_str("10.47.45.254");
        assert!(z.contains(&"45.47.10.in-addr.arpa".to_string()));
        assert!(z.contains(&"47.10.in-addr.arpa".to_string()));
    }

    #[test]
    fn tailscale_parse_fixture() {
        let json = r#"{
            "BackendState": "Running",
            "CurrentTailnet": {
                "MagicDNSSuffix": "example.cino.io.vn",
                "MagicDNSEnabled": true
            },
            "Self": {"DNSName": "host.tailnet.ts.net."}
        }"#;
        let r = parse_tailscale_status(json).unwrap();
        assert!(r.backend_running);
        assert_eq!(r.magic_dns_suffix.as_deref(), Some("example.cino.io.vn"));
        assert!(r.magic_dns_enabled);
        assert!(r.resolvers.contains(&"100.100.100.100".to_string()));
    }

    #[test]
    fn tailscale_fallback_suffix() {
        let json = r#"{
            "BackendState": "Running",
            "MagicDNSSuffix": "top.example.com",
            "Self": {"DNSName": "host.ts.net."}
        }"#;
        let r = parse_tailscale_status(json).unwrap();
        assert_eq!(r.magic_dns_suffix.as_deref(), Some("top.example.com"));
    }

    #[test]
    fn tailscale_self_dnsname_fallback() {
        let json = r#"{
            "BackendState": "Running",
            "Self": {"DNSName": "host.tailnet.ts.net."}
        }"#;
        let r = parse_tailscale_status(json).unwrap();
        assert_eq!(r.magic_dns_suffix.as_deref(), Some("tailnet.ts.net"));
    }

    #[test]
    fn tailscale_stopped_l2() {
        let json = r#"{"BackendState": "Stopped"}"#;
        let r = parse_tailscale_status(json).unwrap();
        assert!(!r.backend_running);
        assert!(r.l2_fallback);
        assert!(r.resolvers.is_empty());
    }

    #[test]
    fn trust_classify() {
        let gw = vec!["192.168.1.1".parse().unwrap()];
        assert_eq!(classify_candidate("192.168.1.1".parse().unwrap(), &gw), TrustClass::Gateway);
        assert_eq!(classify_candidate("10.0.0.5".parse().unwrap(), &gw), TrustClass::PrivateIp);
        assert_eq!(classify_candidate("8.8.8.8".parse().unwrap(), &gw), TrustClass::PublicIp);
    }

    #[test]
    fn custom_server_validation() {
        let stubs = vec!["127.0.0.1".parse().unwrap()];
        assert!(!validate_lan_custom_server("127.0.0.1", &stubs));
        assert!(!validate_lan_custom_server("::1", &stubs));
        assert!(!validate_lan_custom_server("0.0.0.0", &stubs));
        assert!(!validate_lan_custom_server("not-an-ip", &stubs));
        assert!(validate_lan_custom_server("192.168.1.5", &stubs));
    }

    #[test]
    fn gateway_hysteresis() {
        let mut h = GatewayHysteresis::default();
        let a = Adapter {
            guid: "g".into(),
            friendly_name: "Ethernet".into(),
            description: "x".into(),
            up: true,
            has_gateway: true,
            dns_servers: vec![],
            gateways: vec![],
            component_id: None,
            dns_suffix: String::new(),
        };
        assert!(h.tick(&[a.clone()]).is_empty());
        // second tick manages
        assert_eq!(h.tick(&[a.clone()]), vec!["g".to_string()]);
        // losing gateway keeps managed
        let mut a2 = a.clone();
        a2.has_gateway = false;
        let managed = h.tick(&[a2]);
        assert!(managed.contains(&"g".to_string()));
    }

    #[test]
    fn component_id_cache() {
        let mut c = ComponentIdCache::default();
        assert!(c.refresh_if_changed(&["a".into(), "b".into()]));
        assert!(!c.refresh_if_changed(&["b".into(), "a".into()]));
        c.insert("a".into(), Some("wintun".into()));
        assert_eq!(c.get("a"), Some(Some("wintun".into())));
    }

    #[test]
    fn tailscale_reverse_zones_exact() {
        let json = r#"{"BackendState":"Running","CurrentTailnet":{"MagicDNSSuffix":"x.ts.net","MagicDNSEnabled":true}}"#;
        let r = parse_tailscale_status(json).unwrap();
        // v4 exact set 64..=127
        for i in 64..=127 {
            assert!(r.reverse_zones.contains(&format!("{}.100.in-addr.arpa", i)), "missing {}", i);
        }
        assert!(!r.reverse_zones.iter().filter(|z| *z == "64.100.in-addr.arpa").count().gt(&1));
        // no duplicate base 64.100
        assert_eq!(r.reverse_zones.iter().filter(|z| *z == "64.100.in-addr.arpa").count(), 1);
        assert!(r.reverse_zones.contains(&"0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa".to_string()));
    }

    #[test]
    fn netbird_t16_fixture() {
        let json = r#"{
            "daemonStatus": "Connected",
            "fqdn": "peer.example.cino.io.vn",
            "netbirdIp": "10.47.45.254/20",
            "dnsServers": [{"enabled": true, "servers": ["100.64.0.1:53"], "domains": ["cino.io.vn"]}]
        }"#;
        let r = parse_netbird_status(json).unwrap();
        assert!(r.reverse_zones.contains(&"45.47.10.in-addr.arpa".to_string()));
        assert!(r.reverse_zones.contains(&"47.10.in-addr.arpa".to_string()));
    }

    #[test]
    fn catch_all_classification_pure() {
        let policies = vec![("netbird.example.com".to_string(), vec!["100.64.0.1".to_string()])];
        let params: Vec<(String, Vec<String>)> = vec![];
        let st = classify_catch_all(&policies, &params, &["100.64.0.1".to_string()]);
        assert!(st.deferred);
        assert_eq!(st.owner, CatchAllOwner::NetBird);

        // store precedence: policies wins even if params present
        let params2 = vec![("foo.".to_string(), vec!["8.8.8.8".to_string()])];
        let policies2 = vec![("bar.".to_string(), vec!["100.100.100.100".to_string()])];
        let st2 = classify_catch_all(&policies2, &params2, &[]);
        assert_eq!(st2.owner, CatchAllOwner::Tailscale);

        // empty servers not catch-all
        let st3 = classify_catch_all(&[("x.".to_string(), vec![])], &[], &[]);
        assert!(!st3.deferred);
    }

    #[test]
    fn gateway_hysteresis_drops_skipped() {
        let mut h = GatewayHysteresis::default();
        let a = Adapter {
            guid: "g".into(),
            friendly_name: "Ethernet".into(),
            description: "x".into(),
            up: true,
            has_gateway: true,
            dns_servers: vec![],
            gateways: vec![],
            component_id: None,
            dns_suffix: String::new(),
        };
        // manage after 2 ticks
        let _ = h.tick(&[a.clone()]);
        let _ = h.tick(&[a.clone()]);
        assert!(h.is_managed("g"));
        // now adapter becomes tier-1 skipped (e.g. description changes)
        let mut a2 = a.clone();
        a2.description = "NetBird adapter".into();
        let managed = h.tick(&[a2]);
        assert!(!managed.contains(&"g".to_string()));
        assert!(!h.is_managed("g"));
    }

    #[test]
    fn hysteresis_losing_gateway_stays_managed_no_flap() {
        let mut h = GatewayHysteresis::default();
        let base = Adapter {
            guid: "eth0".into(),
            friendly_name: "Ethernet".into(),
            description: "Intel".into(),
            up: true,
            has_gateway: true,
            dns_servers: vec![],
            gateways: vec![],
            component_id: None,
            dns_suffix: String::new(),
        };
        assert!(h.tick(&[base.clone()]).is_empty());
        assert!(h.tick(&[base.clone()]).contains(&"eth0".to_string()));
        // Gateway lost transiently: stays managed, no flap.
        let mut down = base.clone();
        down.has_gateway = false;
        assert!(h.tick(&[down.clone()]).contains(&"eth0".to_string()));
        assert!(h.is_managed("eth0"));
        assert!(h.tick(&[down]).contains(&"eth0".to_string()));
        // Gateway back: still managed immediately (no re-wait).
        assert!(h.tick(&[base]).contains(&"eth0".to_string()));
    }

    #[test]
    fn guid_normalization_braced_vs_unbraced() {
        assert_eq!(
            normalize_guid("{4D36E972-E325-11CE-BFC1-08002BE10318}"),
            normalize_guid("4d36e972-e325-11ce-bfc1-08002be10318")
        );
        assert_eq!(normalize_guid("  {ABC}  "), "abc");
    }

    #[test]
    #[cfg(windows)]
    fn cli_reader_small_output() {
        let out = run_cli(&["cmd".to_string()], &["/C", "echo hello"]);
        assert!(out.is_some_and(|s| s.contains("hello")));
        // Missing program yields None without hanging.
        assert!(run_cli(&["definitely-not-a-program-xyz".to_string()], &["--json"]).is_none());
    }

    #[test]
    #[cfg(windows)]
    fn cli_reader_returns_large_output() {
        // ~300KB of output exceeds any pipe buffer: proves the drain thread
        // keeps the child from blocking. A single `type` of a staged temp
        // file keeps the workload well under run_cli's 1500ms timeout
        // (cmd's per-line echo costs milliseconds on this machine, so a
        // for/echo loop straddles the timeout).
        let path = std::env::temp_dir().join(format!(
            "yeager-cli-large-{}.txt",
            std::process::id()
        ));
        let mut content = String::with_capacity(102_000);
        for _ in 0..100 {
            content.push_str(&"X".repeat(1000));
            content.push_str("\r\n");
        }
        std::fs::write(&path, &content).expect("stage large CLI fixture");
        // Pass the raw path: process spawn already quotes arguments
        // containing spaces; pre-quoting would be escaped literally.
        let path_str = path.to_str().expect("temp path").to_string();
        let out = run_cli(&["cmd".to_string()], &["/C", "type", path_str.as_str()]);
        let _ = std::fs::remove_file(&path);
        let s = out.expect("large CLI output must be captured");
        assert!(s.len() > 80_000, "got {} bytes", s.len());
    }
}






// ---------- Detection snapshot + table builder (X11) ----------

use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct DetectionSnapshot {
    pub adapters: Vec<Adapter>,
    pub managed_guids: Vec<String>,
    pub netbird: NetBirdDetection,
    pub tailscale: TailscaleDetection,
    pub catch_all: CatchAllState,
    pub lan_snapshots: HashMap<String, LanSnapshot>,
    pub route_all_netbird: bool,
    pub route_all_effective: bool,
    pub validated_lan_candidates: Vec<IpAddr>,
}

pub fn enumerate_adapters() -> Vec<Adapter> {
    let mut cache = ComponentIdCache::default();
    enumerate_adapters_with_cache(&mut cache)
}

pub fn enumerate_adapters_with_cache(cache: &mut ComponentIdCache) -> Vec<Adapter> {
    #[cfg(windows)]
    {
        enumerate_adapters_windows(cache)
    }
    #[cfg(not(windows))]
    {
        let _ = cache;
        Vec::new()
    }
}

#[cfg(windows)]
fn enumerate_adapters_windows(cache: &mut ComponentIdCache) -> Vec<Adapter> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use std::ptr;

    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 16 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut status = ERROR_BUFFER_OVERFLOW;
    for _ in 0..3 {
        buf.resize((size as usize).div_ceil(8), 0);
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        status = unsafe { GetAdaptersAddresses(0 /* AF_UNSPEC */ as u32, flags, ptr::null(), head, &mut size) };
        if status != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    if status != NO_ERROR {
        return Vec::new();
    }

    let mut raw: Vec<(String, String, String, bool, bool, Vec<IpAddr>, Vec<IpAddr>, Vec<IpAddr>, String)> = Vec::new();
    let mut guids: Vec<String> = Vec::new();
    let mut next = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while let Some(a) = unsafe { next.as_ref() } {
        next = a.Next;
        if a.IfType == 24 { // software loopback (IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        }
        let name = unsafe {
            let p = a.AdapterName;
            if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p.cast()).to_string_lossy().into_owned() }
        };
        let guid = normalize_guid(&name);
        if guid.is_empty() { continue; }
        let friendly = unsafe { wstr_detect(a.FriendlyName) };
        let description = unsafe { wstr_detect(a.Description) };
        let mut dns = Vec::new();
        let mut d = a.FirstDnsServerAddress;
        while let Some(entry) = unsafe { d.as_ref() } {
            // parse sockaddr
            if let Some(ip) = unsafe { sockaddr_ip_detect(&entry.Address) } {
                dns.push(ip);
            }
            d = entry.Next;
        }
        let mut gateways = Vec::new();
        let mut has_gateway = false;
        let mut g = a.FirstGatewayAddress;
        while let Some(entry) = unsafe { g.as_ref() } {
            if let Some(ip) = unsafe { sockaddr_ip_detect(&entry.Address) } {
                if !ip.is_unspecified() {
                    gateways.push(ip);
                    has_gateway = true;
                }
            }
            g = entry.Next;
        }
        let up = a.OperStatus == IfOperStatusUp;
        let dns_suffix = unsafe { wstr_detect(a.DnsSuffix) };
        guids.push(guid.clone());
        raw.push((guid, friendly, description, up, has_gateway, dns, gateways, Vec::new(), dns_suffix));
    }

    // ComponentId cache (persists across ticks via caller)
    let _ = cache.refresh_if_changed(&guids);
    for guid in &guids {
        if cache.get(guid).is_none() {
            cache.insert(guid.clone(), lookup_component_id(guid));
        }
    }

    let mut adapters = Vec::new();
    for (guid, friendly, description, up, has_gateway, dns, gateways, _, dns_suffix) in raw {
        let component_id = cache.get(&guid).flatten().clone();
        adapters.push(Adapter {
            guid,
            friendly_name: friendly,
            description,
            up,
            has_gateway,
            dns_servers: dns,
            gateways,
            component_id,
            dns_suffix,
        });
    }
    adapters
}

#[cfg(windows)]
unsafe fn wstr_detect(p: *const u16) -> String {
    if p.is_null() { return String::new(); }
    let mut len = 0;
    while unsafe { *p.add(len) } != 0 { len += 1; }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

#[cfg(windows)]
unsafe fn sockaddr_ip_detect(a: &windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let p = a.lpSockaddr.cast::<u8>();
    if p.is_null() { return None; }
    let family = unsafe { (*a.lpSockaddr).sa_family };
    if family == AF_INET && a.iSockaddrLength >= 8 {
        let b = unsafe { std::slice::from_raw_parts(p.add(4), 4) };
        Some(IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])))
    } else if family == AF_INET6 && a.iSockaddrLength >= 24 {
        let mut b = [0u8; 16];
        unsafe { b.copy_from_slice(std::slice::from_raw_parts(p.add(8), 16)); }
        Some(IpAddr::V6(std::net::Ipv6Addr::from(b)))
    } else {
        None
    }
}

#[cfg(windows)]
fn lookup_component_id(guid: &str) -> Option<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::*;
    let class_path = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    let mut hkey: HKEY = std::ptr::null_mut();
    let wide: Vec<u16> = OsStr::new(class_path).encode_wide().chain(Some(0)).collect();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != 0 { return None; }
    let mut i = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(hkey, i, name_buf.as_mut_ptr(), &mut name_len, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        if status != 0 { break; }
        let subkey_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let sub_path = format!("{}\\{}", class_path, subkey_name);
        // read NetCfgInstanceId
        let mut hsub: HKEY = std::ptr::null_mut();
        let wide2: Vec<u16> = OsStr::new(&sub_path).encode_wide().chain(Some(0)).collect();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide2.as_ptr(), 0, KEY_READ, &mut hsub) } == 0 {
            // read NetCfgInstanceId
            let id = read_reg_string(hsub, "NetCfgInstanceId");
            if let Some(ref v) = id {
                if normalize_guid(v) == normalize_guid(guid) {
                    let cid = read_reg_string(hsub, "ComponentId");
                    unsafe { RegCloseKey(hsub) };
                    unsafe { RegCloseKey(hkey) };
                    return cid;
                }
            }
            unsafe { RegCloseKey(hsub) };
        }
        i += 1;
    }
    unsafe { RegCloseKey(hkey) };
    None
}

#[cfg(windows)]
fn read_reg_string(hkey: windows_sys::Win32::System::Registry::HKEY, value: &str) -> Option<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::*;
    let value_name: Vec<u16> = OsStr::new(value).encode_wide().chain(Some(0)).collect();
    let mut ty: u32 = 0;
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(hkey, value_name.as_ptr(), std::ptr::null_mut(), &mut ty, std::ptr::null_mut(), &mut size)
    };
    if status != 0 || size == 0 { return None; }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(hkey, value_name.as_ptr(), std::ptr::null_mut(), &mut ty, buf.as_mut_ptr(), &mut size)
    };
    if status != 0 { return None; }
    if ty == REG_SZ || ty == REG_EXPAND_SZ || ty == REG_MULTI_SZ {
        let u16s: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let s = String::from_utf16_lossy(&u16s);
        let s = s.trim_end_matches('\0').trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    }
}

/// NetBird names its NRPT rules `NetBird-Match`, `NetBird-Match-0` and so on.
pub(crate) fn is_netbird_rule(key: &str) -> bool {
    key.get(..8).is_some_and(|k| k.eq_ignore_ascii_case("netbird-"))
}

/// The resolver NetBird runs on this PC, the only one that knows its
/// machines: the server its connection lists, or else its NRPT rule. The
/// servers in `netbird status` are the ones that resolver asks in turn.
fn netbird_resolvers(adapters: &[Adapter], rules: &[(String, Vec<String>)]) -> Vec<String> {
    let listed: Vec<String> = adapters
        .iter()
        .filter(|a| a.up && is_wt_name(&a.friendly_name))
        .flat_map(|a| &a.dns_servers)
        .filter(|ip| crate::rule::is_real(**ip))
        .map(IpAddr::to_string)
        .collect();
    if !listed.is_empty() {
        return listed;
    }
    let mut found = Vec::new();
    for (_, servers) in rules.iter().filter(|(key, _)| is_netbird_rule(key)) {
        for s in servers.iter().flat_map(|s| s.split([';', ',', ' '])).filter(|s| s.parse::<IpAddr>().is_ok()) {
            if !found.iter().any(|f| f == s) {
                found.push(s.to_string());
            }
        }
    }
    found
}

pub fn detect_netbird() -> NetBirdDetection {
    let mut found = ask_netbird();
    if found.daemon_connected {
        #[cfg(windows)]
        let rules = enum_nrpt_subkeys("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig");
        #[cfg(not(windows))]
        let rules = Vec::new();
        let own = netbird_resolvers(&enumerate_adapters(), &rules);
        if !own.is_empty() {
            found.resolvers = own;
        }
    }
    found
}

fn ask_netbird() -> NetBirdDetection {
    if !netbird_service_running() {
        return NetBirdDetection {
            daemon_connected: false,
            peer_domain: None,
            netbird_ip: None,
            reverse_zones: Vec::new(),
            resolvers: Vec::new(),
            domains: Vec::new(),
            route_all: false,
            l2_fallback: true,
        };
    }
    if let Some(hit) = cached(&NETBIRD_CACHE) {
        return hit;
    }
    if let Some(out) = run_netbird_cli() {
        if let Ok(parsed) = parse_netbird_status(&out) {
            if parsed.daemon_connected {
                store(&NETBIRD_CACHE, &parsed);
                return parsed;
            }
        }
    }
    l2_netbird_fallback()
}

/// How long a mesh CLI answer is reused. The split tick runs every 30 s and
/// on every network change; starting `netbird`/`tailscale` each time costs
/// a process launch and up to a few hundred ms for nothing.
const MESH_CACHE_FOR: std::time::Duration = std::time::Duration::from_secs(300);

type MeshCache<T> = std::sync::Mutex<Option<(std::time::Instant, T)>>;
static NETBIRD_CACHE: MeshCache<NetBirdDetection> = std::sync::Mutex::new(None);
static TAILSCALE_CACHE: MeshCache<TailscaleDetection> = std::sync::Mutex::new(None);

fn cached<T: Clone>(cache: &MeshCache<T>) -> Option<T> {
    let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().filter(|(at, _)| at.elapsed() < MESH_CACHE_FOR).map(|(_, v)| v.clone())
}

fn store<T: Clone>(cache: &MeshCache<T>, value: &T) {
    *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), value.clone()));
}

/// Forgets cached NetBird/Tailscale answers, so the next detection asks
/// the CLIs again. Called when the network changes.
pub fn forget_mesh_cache() {
    *NETBIRD_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *TAILSCALE_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn detect_tailscale() -> TailscaleDetection {
    if !tailscale_service_running() {
        return TailscaleDetection {
            backend_running: false,
            magic_dns_suffix: None,
            magic_dns_enabled: false,
            resolvers: Vec::new(),
            reverse_zones: Vec::new(),
            l2_fallback: true,
        };
    }
    if let Some(hit) = cached(&TAILSCALE_CACHE) {
        return hit;
    }
    if let Some(out) = run_tailscale_cli() {
        if let Ok(parsed) = parse_tailscale_status(&out) {
            if parsed.backend_running {
                store(&TAILSCALE_CACHE, &parsed);
                return parsed;
            }
        }
    }
    l2_tailscale_fallback()
}

fn l2_netbird_fallback() -> NetBirdDetection {
    let adapters = enumerate_adapters();
    let adapter = adapters.iter().find(|a| is_wt_name(&a.friendly_name) && a.up);
    let mut resolvers = Vec::new();
    let mut peer_domain = None;
    if let Some(a) = adapter {
        if let Some(first) = a.dns_servers.first() {
            resolvers.push(first.to_string());
        }
        if !a.dns_suffix.is_empty() {
            peer_domain = Some(a.dns_suffix.clone());
        }
    }
    NetBirdDetection {
        daemon_connected: true,
        peer_domain,
        netbird_ip: None,
        reverse_zones: Vec::new(),
        resolvers,
        domains: Vec::new(),
        route_all: false,
        l2_fallback: true,
    }
}

fn l2_tailscale_fallback() -> TailscaleDetection {
    let adapters = enumerate_adapters();
    let adapter = adapters.iter().find(|a| (a.friendly_name == "Tailscale" || a.description.to_lowercase().contains("tailscale")) && a.up);
    let mut suffix = None;
    if let Some(a) = adapter {
        if !a.dns_suffix.is_empty() {
            suffix = Some(a.dns_suffix.clone());
        }
    }
    let mut reverse_zones = Vec::new();
    for i in 64..=127 {
        reverse_zones.push(format!("{}.100.in-addr.arpa", i));
    }
    reverse_zones.push("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa".to_string());
    TailscaleDetection {
        backend_running: true,
        magic_dns_suffix: suffix,
        magic_dns_enabled: true,
        resolvers: vec!["100.100.100.100".to_string(), "fd7a:115c:a1e0::53".to_string()],
        reverse_zones,
        l2_fallback: true,
    }
}

fn run_netbird_cli() -> Option<String> {
    let mut cands: Vec<String> = Vec::new();
    cands.push("netbird".to_string());
    if let Ok(pf) = std::env::var("ProgramFiles") {
        cands.push(format!("{}\\NetBird\\netbird.exe", pf));
    }
    run_cli(&cands, &["status", "--json"])
}

fn run_tailscale_cli() -> Option<String> {
    let mut cands: Vec<String> = Vec::new();
    cands.push("tailscale".to_string());
    if let Ok(pf) = std::env::var("ProgramFiles") {
        cands.push(format!("{}\\Tailscale\\tailscale.exe", pf));
    }
    run_cli(&cands, &["status", "--json"])
}

pub fn run_cli(cands: &[String], args: &[&str]) -> Option<String> {
    for prog in cands {
        let mut cmd = Command::new(prog);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
         let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => continue,
        };
        // Drain stdout concurrently to avoid pipe-buffer deadlock on large output.
        let mut stdout_handle = child.stdout.take();
        let reader = std::thread::spawn(move || {
            let mut out = String::new();
            if let Some(ref mut s) = stdout_handle {
                use std::io::Read;
                let _ = s.read_to_string(&mut out);
            }
            out
        });
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_millis(1500);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let out = reader.join().unwrap_or_default();
        if let Some(status) = status {
            if !status.success() {
                continue;
            }
            if out.trim().is_empty() {
                continue;
            }
            return Some(out);
        } else {
            continue;
        }
    }
    None
}

pub fn refresh_detection_snapshot(
    hysteresis: &mut GatewayHysteresis,
    component_cache: &mut ComponentIdCache,
    lan_snapshots: &mut HashMap<String, LanSnapshot>,
) -> DetectionSnapshot {
    let adapters = enumerate_adapters_with_cache(component_cache);
    let guids: Vec<String> = adapters.iter().map(|a| a.guid.clone()).collect();
    let _ = component_cache.refresh_if_changed(&guids);
    let managed = hysteresis.tick(&adapters);
    for g in &managed {
        if !lan_snapshots.contains_key(g) {
            if let Some(a) = adapters.iter().find(|x| x.guid == *g) {
                let mut snap = LanSnapshot::capture(a);
                // By the time an adapter is first seen here Yeager may
                // already have replaced its resolvers with its own; the LAN
                // resolver is then the one it had before.
                snap.dns_servers = lan_resolvers_of(&a.dns_servers, &crate::system::original_dns(&a.guid));
                lan_snapshots.insert(g.clone(), snap);
            }
        }
    }
    lan_snapshots.retain(|g, _| managed.contains(g));
    // The mesh lookups and the LAN probes below run side by side.
    let (netbird, tailscale) = std::thread::scope(|scope| {
        let nb = scope.spawn(detect_netbird);
        let ts = detect_tailscale();
        (nb.join().unwrap_or_else(|_| l2_netbird_fallback()), ts)
    });
    // validated LAN candidates (probed)
    let gws_all: Vec<IpAddr> = lan_snapshots.values().flat_map(|s| s.gateways.clone()).collect();
    let mut candidates: Vec<IpAddr> = Vec::new();
    for snap in lan_snapshots.values() {
        for ip in &snap.dns_servers {
            if !candidates.contains(ip) { candidates.push(*ip); }
        }
        for ip in &snap.gateways {
            if !candidates.contains(ip) { candidates.push(*ip); }
        }
    }
    candidates.retain(|ip| !ip.is_loopback() && !ip.is_unspecified() && !is_yeager_doh_ip(*ip));
    // Probe every candidate at once: one slow or silent box no longer adds
    // its whole timeout to the tick.
    let mut validated: Vec<IpAddr> = std::thread::scope(|scope| {
        let probes: Vec<_> = candidates
            .iter()
            .map(|&ip| (ip, scope.spawn(move || validate_secondary_candidate(ip))))
            .collect();
        probes.into_iter().filter_map(|(ip, h)| matches!(h.join(), Ok(true)).then_some(ip)).collect()
    });
    validated.sort_by_key(|ip| match classify_candidate(*ip, &gws_all) {
        TrustClass::Gateway => 0,
        TrustClass::PrivateIp => 1,
        TrustClass::PublicIp => 2,
    });
    let mut deduped: Vec<IpAddr> = Vec::new();
    for ip in validated {
        if !deduped.contains(&ip) { deduped.push(ip); }
    }
    let validated = deduped;

    let catch_all = read_catch_all_nrpt_with_resolvers(&netbird.resolvers);
    let route_all_netbird = netbird.route_all;
    let route_all_effective = route_all_netbird && catch_all.owner == CatchAllOwner::NetBird;
    DetectionSnapshot {
        adapters,
        managed_guids: managed,
        netbird,
        tailscale,
        catch_all,
        lan_snapshots: lan_snapshots.clone(),
        route_all_netbird,
        route_all_effective,
        validated_lan_candidates: validated,
    }
}

pub fn build_snapshot() -> DetectionSnapshot {
    let mut h = GatewayHysteresis::default();
    let mut c = ComponentIdCache::default();
    let mut l = HashMap::new();
    refresh_detection_snapshot(&mut h, &mut c, &mut l)
}

pub fn build_table(
    snapshot: &DetectionSnapshot,
    lan_enabled: bool,
    netbird_enabled: bool,
    tailscale_enabled: bool,
    custom_server: Option<&str>,
    stub_listeners: &[IpAddr],
    custom_probe_ok: Option<bool>,
) -> crate::split::SplitDnsTable {
    let mut table = crate::split::SplitDnsTable::default();
    if netbird_enabled {
        let nb = &snapshot.netbird;
        if nb.daemon_connected || nb.l2_fallback {
            table.netbird_peer_domain = nb.peer_domain.clone();
            table.netbird_match_domains = nb.domains.clone();
            table.netbird_reverse_zones = nb.reverse_zones.clone();
            table.netbird_resolvers = nb.resolvers.clone();
        }
    }
    if tailscale_enabled {
        let ts = &snapshot.tailscale;
        if ts.backend_running || ts.l2_fallback {
            table.tailscale_suffix = ts.magic_dns_suffix.clone();
            table.tailscale_reverse_zones = ts.reverse_zones.clone();
            table.tailscale_resolvers = ts.resolvers.clone();
        }
    }
    // LAN suffixes from managed adapters
    let mut lan_suffixes = Vec::new();
    for g in &snapshot.managed_guids {
        if let Some(a) = snapshot.adapters.iter().find(|x| x.guid == *g) {
            if !a.dns_suffix.is_empty() && !lan_suffixes.contains(&a.dns_suffix) {
                lan_suffixes.push(a.dns_suffix.clone());
            }
        }
    }
    table.lan_suffixes = lan_suffixes;

    // LAN candidates: probed once in refresh_detection_snapshot; filter here
    // without probing (stub listeners and Yeager DoH are config-dependent).
    let gws_all: Vec<IpAddr> = snapshot.lan_snapshots.values().flat_map(|s| s.gateways.clone()).collect();
    let mut validated: Vec<IpAddr> = Vec::new();
    for ip in &snapshot.validated_lan_candidates {
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        if stub_listeners.contains(ip) {
            continue;
        }
        if is_yeager_doh_ip(*ip) {
            continue;
        }
        if !validated.contains(ip) {
            validated.push(*ip);
        }
    }
    // order by trust class
    validated.sort_by_key(|ip| match crate::detect::classify_candidate(*ip, &gws_all) {
        crate::detect::TrustClass::Gateway => 0,
        crate::detect::TrustClass::PrivateIp => 1,
        crate::detect::TrustClass::PublicIp => 2,
    });
    // dedup preserving order
    let mut deduped: Vec<IpAddr> = Vec::new();
    for ip in validated {
        if !deduped.contains(&ip) {
            deduped.push(ip);
        }
    }
    let validated = deduped;

    if lan_enabled {
        let mut lan_resolvers = Vec::new();
        if let Some(custom) = custom_server {
            let stubs = stub_listeners.to_vec();
            if validate_lan_custom_server(custom, &stubs) {
                if let Ok(ip) = custom.trim().parse::<IpAddr>() {
                    // Custom server enters the table only after a successful
                    // live probe (Some(true)); None means never probed.
                    if custom_probe_ok == Some(true) {
                        lan_resolvers.push(ip.to_string());
                    } else {
                        lan_resolvers = validated.iter().map(|ip| ip.to_string()).collect();
                    }
                }
            } else {
                lan_resolvers = validated.iter().map(|ip| ip.to_string()).collect();
            }
        } else {
            lan_resolvers = validated.iter().map(|ip| ip.to_string()).collect();
        }
        if lan_resolvers.is_empty() && !validated.is_empty() {
            lan_resolvers = validated.iter().map(|ip| ip.to_string()).collect();
        }
        table.lan_resolvers = lan_resolvers;
    }
    table
}

// re-export parse_guid helper? expose parse_guid from system? detect has its own not needed.


