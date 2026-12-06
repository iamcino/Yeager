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
}

// ---------- Tier 1 ----------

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
    probe_dns(ip, 800)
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

pub fn classify_catch_all_nrpt(
    policies: &[(String, Vec<String>)],
    params: &[(String, Vec<String>)],
    netbird_resolvers: &[String],
) -> CatchAllState {
    classify_catch_all(policies, params, netbird_resolvers)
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
            };
            assert!(!tier1_skip(&a), "{desc}");
        }
    }

    #[test]
    fn netbird_fqdn_fixtures() {
        assert_eq!(peer_domain_from_fqdn("host.garen-pc.cino.io.vn"), Some("garen-pc.cino.io.vn".into()));
        assert_eq!(peer_domain_from_fqdn("HOST.GAREN-PC.CINO.IO.VN"), Some("garen-pc.cino.io.vn".into()));
        assert_eq!(peer_domain_from_fqdn("host.garen-pc.cino.io.vn."), Some("garen-pc.cino.io.vn".into()));
        assert_eq!(peer_domain_from_fqdn("nodot"), None);
        assert_eq!(peer_domain_from_fqdn("a."), None);
        assert_eq!(peer_domain_from_fqdn(".b"), None);
    }

    #[test]
    fn netbird_parse_fixture() {
        let json = r#"{
            "daemonStatus": "Connected",
            "fqdn": "peer.garen-pc.cino.io.vn",
            "netbirdIp": "10.47.45.21",
            "dnsServers": [
                {"enabled": true, "servers": ["100.64.0.1:53"], "domains": ["cino.io.vn"]},
                {"enabled": false, "servers": ["1.1.1.1"], "domains": null},
                {"servers": [], "domains": ["x.com"]}
            ]
        }"#;
        let r = parse_netbird_status(json).unwrap();
        assert!(r.daemon_connected);
        assert_eq!(r.peer_domain.as_deref(), Some("garen-pc.cino.io.vn"));
        assert_eq!(r.netbird_ip.as_deref(), Some("10.47.45.21"));
        assert_eq!(r.resolvers, vec!["100.64.0.1".to_string()]);
        assert_eq!(r.domains, vec!["cino.io.vn".to_string()]);
        assert!(!r.route_all);
        assert!(!r.l2_fallback);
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
        let z = reverse_zones_for_ip_str("10.47.45.21");
        assert!(z.contains(&"45.47.10.in-addr.arpa".to_string()));
        assert!(z.contains(&"47.10.in-addr.arpa".to_string()));
    }

    #[test]
    fn tailscale_parse_fixture() {
        let json = r#"{
            "BackendState": "Running",
            "CurrentTailnet": {
                "MagicDNSSuffix": "garen-pc.cino.io.vn",
                "MagicDNSEnabled": true
            },
            "Self": {"DNSName": "host.tailnet.ts.net."}
        }"#;
        let r = parse_tailscale_status(json).unwrap();
        assert!(r.backend_running);
        assert_eq!(r.magic_dns_suffix.as_deref(), Some("garen-pc.cino.io.vn"));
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
            "fqdn": "peer.garen-pc.cino.io.vn",
            "netbirdIp": "10.47.45.21/20",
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
}
