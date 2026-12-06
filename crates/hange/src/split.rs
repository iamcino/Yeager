//! Split DNS routing table + forwarder helpers + per-route failure policy.

use hickory_proto::op::{Message, ResponseCode};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Route {
    Localhost,
    LocalNx,
    Lan,
    NetBird,
    Tailscale,
    Public,
}

impl Route {
    pub fn is_mesh(&self) -> bool {
        matches!(self, Route::NetBird | Route::Tailscale)
    }
    pub fn is_non_public(&self) -> bool {
        !matches!(self, Route::Public)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitDnsTable {
    pub route_epoch: u64,
    pub netbird_peer_domain: Option<String>,
    pub netbird_match_domains: Vec<String>,
    pub netbird_reverse_zones: Vec<String>,
    pub tailscale_suffix: Option<String>,
    pub tailscale_reverse_zones: Vec<String>,
    pub lan_suffixes: Vec<String>,
    pub netbird_resolvers: Vec<String>,
    pub tailscale_resolvers: Vec<String>,
    pub lan_resolvers: Vec<String>,
}

impl Default for SplitDnsTable {
    fn default() -> Self {
        Self {
            route_epoch: 0,
            netbird_peer_domain: None,
            netbird_match_domains: Vec::new(),
            netbird_reverse_zones: Vec::new(),
            tailscale_suffix: None,
            tailscale_reverse_zones: Vec::new(),
            lan_suffixes: Vec::new(),
            netbird_resolvers: Vec::new(),
            tailscale_resolvers: Vec::new(),
            lan_resolvers: Vec::new(),
        }
    }
}

const PRIVATE_TLDS: &[&str] = &[
    ".lan", ".home", ".internal", ".intranet", ".corp", ".private", ".home.arpa",
];

pub fn is_private_tld(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_lowercase();
    PRIVATE_TLDS.iter().any(|t| n == t.trim_start_matches('.') || n.ends_with(t))
}

pub fn is_single_label(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    !n.is_empty() && !n.contains('.')
}

impl SplitDnsTable {
    pub fn classify(&self, qname: &str) -> Route {
        let n = qname.trim_end_matches('.').to_lowercase();
        if n == "localhost" {
            return Route::Localhost;
        }
        if n.ends_with(".local") || n == "local" {
            return Route::LocalNx;
        }
        // Tailscale (higher priority)
        if n.ends_with(".ts.net") {
            return Route::Tailscale;
        }
        if let Some(suf) = &self.tailscale_suffix {
            let suf = suf.trim_end_matches('.').to_lowercase();
            if !suf.is_empty() && (n == suf || n.ends_with(&format!(".{}", suf))) {
                return Route::Tailscale;
            }
        }
        if self.tailscale_reverse_zones.iter().any(|z| n.ends_with(&z.to_lowercase())) {
            return Route::Tailscale;
        }
        // NetBird
        if let Some(pd) = &self.netbird_peer_domain {
            let pd = pd.trim_end_matches('.').to_lowercase();
            if !pd.is_empty() && (n == pd || n.ends_with(&format!(".{}", pd))) {
                return Route::NetBird;
            }
        }
        for d in &self.netbird_match_domains {
            let d = d.trim_end_matches('.').to_lowercase();
            if !d.is_empty() && (n == d || n.ends_with(&format!(".{}", d))) {
                return Route::NetBird;
            }
        }
        if self.netbird_reverse_zones.iter().any(|z| n.ends_with(&z.to_lowercase())) {
            return Route::NetBird;
        }
        // LAN: private TLDs, captured suffixes, single-label
        if is_private_tld(&n) {
            return Route::Lan;
        }
        if is_single_label(&n) {
            return Route::Lan;
        }
        for suf in &self.lan_suffixes {
            let suf = suf.trim_end_matches('.').to_lowercase();
            if !suf.is_empty() && (n == suf || n.ends_with(&format!(".{}", suf))) {
                return Route::Lan;
            }
        }
        // reverse zones not otherwise owned -> LAN
        if n.ends_with(".in-addr.arpa") || n.ends_with(".ip6.arpa") {
            return Route::Lan;
        }
        Route::Public
    }
}

pub fn semantic_changed(a: &SplitDnsTable, b: &SplitDnsTable) -> bool {
    a.netbird_peer_domain != b.netbird_peer_domain
        || a.netbird_match_domains != b.netbird_match_domains
        || a.tailscale_suffix != b.tailscale_suffix
        || a.lan_suffixes != b.lan_suffixes
        || a.netbird_reverse_zones != b.netbird_reverse_zones
        || a.tailscale_reverse_zones != b.tailscale_reverse_zones
}

// Per-route failure policy: returns ResponseCode to send on upstream failure.
pub fn failure_code(route: Route, resolver_configured: bool, _timed_out: bool, pool_exhausted: bool) -> ResponseCode {
    match route {
        Route::NetBird | Route::Tailscale => ResponseCode::NXDomain,
        Route::Lan => {
            if resolver_configured {
                ResponseCode::ServFail
            } else {
                ResponseCode::NXDomain
            }
        }
        Route::Localhost | Route::LocalNx => ResponseCode::NXDomain,
        Route::Public => {
            if pool_exhausted {
                ResponseCode::ServFail
            } else {
                ResponseCode::ServFail
            }
        }
    }
}

// LAN preference: NXDOMAIN preferred for consistency when no configured resolver timed out.
pub fn lan_failure_code(resolver_configured_and_timed_out: bool) -> ResponseCode {
    if resolver_configured_and_timed_out {
        ResponseCode::ServFail
    } else {
        ResponseCode::NXDomain
    }
}

pub fn forward_udp(server: &str, query: &Message, timeout_ms: u64) -> Option<Message> {
    use std::net::UdpSocket;
    use std::time::Duration;
    let ip: IpAddr = server.parse().ok()?;
    let socket = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    let _ = socket.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let addr = std::net::SocketAddr::new(ip, 53);
    if socket.connect(addr).is_err() {
        return None;
    }
    let bytes = query.to_vec().ok()?;
    // 1 retry
    for _ in 0..2 {
        if socket.send(&bytes).is_ok() {
            let mut buf = [0u8; 4096];
            if let Ok(n) = socket.recv(&mut buf) {
                if let Ok(msg) = Message::from_vec(&buf[..n]) {
                    return Some(msg);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_localhost() {
        let t = SplitDnsTable::default();
        assert_eq!(t.classify("localhost."), Route::Localhost);
        assert_eq!(t.classify("localhost"), Route::Localhost);
    }

    #[test]
    fn classify_local() {
        let t = SplitDnsTable::default();
        assert_eq!(t.classify("foo.local."), Route::LocalNx);
    }

    #[test]
    fn classify_single_label_lan() {
        let t = SplitDnsTable::default();
        assert_eq!(t.classify("myhost"), Route::Lan);
    }

    #[test]
    fn classify_private_tld() {
        let t = SplitDnsTable::default();
        assert_eq!(t.classify("x.lan."), Route::Lan);
        assert_eq!(t.classify("x.home.arpa."), Route::Lan);
    }

    #[test]
    fn classify_tailscale_suffix() {
        let mut t = SplitDnsTable::default();
        t.tailscale_suffix = Some("ts.net".into()); // already ts.net
        // ts.net default
        assert_eq!(t.classify("host.tailnet.ts.net."), Route::Tailscale);
    }

    #[test]
    fn classify_netbird_domain() {
        let mut t = SplitDnsTable::default();
        t.netbird_peer_domain = Some("garen-pc.cino.io.vn".into());
        t.netbird_match_domains = vec!["cino.io.vn".into()];
        assert_eq!(t.classify("peer.garen-pc.cino.io.vn."), Route::NetBird);
        assert_eq!(t.classify("x.cino.io.vn."), Route::NetBird);
    }

    #[test]
    fn classify_public() {
        let t = SplitDnsTable::default();
        assert_eq!(t.classify("example.com."), Route::Public);
    }

    #[test]
    fn semantic_changed_detects() {
        let a = SplitDnsTable::default();
        let mut b = SplitDnsTable::default();
        b.lan_suffixes = vec!["corp.local".into()];
        assert!(semantic_changed(&a, &b));
    }

    #[test]
    fn failure_mesh_nxdomain() {
        assert_eq!(failure_code(Route::Tailscale, true, true, false), ResponseCode::NXDomain);
        assert_eq!(failure_code(Route::NetBird, false, true, false), ResponseCode::NXDomain);
    }

    #[test]
    fn failure_lan() {
        assert_eq!(failure_code(Route::Lan, false, true, false), ResponseCode::NXDomain);
        assert_eq!(failure_code(Route::Lan, true, true, false), ResponseCode::ServFail);
    }
}
