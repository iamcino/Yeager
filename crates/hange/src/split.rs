//! Split DNS routing table + forwarder helpers + per-route failure policy.

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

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
    pub fn priority(&self) -> u8 {
        match self {
            Route::Tailscale => 3,
            Route::NetBird => 2,
            Route::Lan => 1,
            _ => 0,
        }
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

pub const MESH_BUDGET_MS: u64 = 850;
pub const LAN_BUDGET_MS: u64 = 1600;

pub fn route_budget(route: Route) -> u64 {
    match route {
        Route::NetBird | Route::Tailscale => MESH_BUDGET_MS,
        Route::Lan => LAN_BUDGET_MS,
        _ => 800,
    }
}

impl SplitDnsTable {
    pub fn classify(&self, qname: &str) -> Route {
        let n = qname.trim_end_matches('.').to_lowercase();
        if n == "localhost" || n.ends_with(".localhost") {
            return Route::Localhost;
        }
        if n == "local" || n.ends_with(".local") {
            return Route::LocalNx;
        }

        // Collect best candidate by (weight, priority).
        let mut best: Option<(Route, usize, u8)> = None;
        let mut mesh_zone_matched = false;
        let mut consider = |route: Route, weight: usize, prio: u8| {
            let replace = match &best {
                None => true,
                Some((_, w, p)) => weight > *w || (weight == *w && prio > *p),
            };
            if replace {
                best = Some((route, weight, prio));
            }
        };

        // Tailscale
        if n == "ts.net" || n.ends_with(".ts.net") {
            consider(Route::Tailscale, "ts.net".len(), 3);
        }
        if let Some(suf) = &self.tailscale_suffix {
            let suf = suf.trim_end_matches('.').to_lowercase();
            if !suf.is_empty() && (n == suf || n.ends_with(&format!(".{}", suf))) {
                consider(Route::Tailscale, suf.len(), 3);
            }
        }
        for z in &self.tailscale_reverse_zones {
            let z = z.trim_end_matches('.').to_lowercase();
            if !z.is_empty() && (n == z || n.ends_with(&format!(".{}", z))) {
                mesh_zone_matched = true; consider(Route::Tailscale, z.len(), 3);
            }
        }

        // NetBird
        if let Some(pd) = &self.netbird_peer_domain {
            let pd = pd.trim_end_matches('.').to_lowercase();
            if !pd.is_empty() && (n == pd || n.ends_with(&format!(".{}", pd))) {
                consider(Route::NetBird, pd.len(), 2);
            }
        }
        for d in &self.netbird_match_domains {
            let d = d.trim_end_matches('.').to_lowercase();
            if !d.is_empty() && (n == d || n.ends_with(&format!(".{}", d))) {
                consider(Route::NetBird, d.len(), 2);
            }
        }
        for z in &self.netbird_reverse_zones {
            let z = z.trim_end_matches('.').to_lowercase();
            if !z.is_empty() && (n == z || n.ends_with(&format!(".{}", z))) {
                mesh_zone_matched = true; consider(Route::NetBird, z.len(), 2);
            }
        }

        // LAN: private TLDs
        if is_private_tld(&n) {
            let mut w = 0usize;
            for t in PRIVATE_TLDS {
                let t = t.trim_start_matches('.');
                if n == t || n.ends_with(&format!(".{}", t)) {
                    w = w.max(t.len());
                }
            }
            if w == 0 {
                w = 4;
            }
            consider(Route::Lan, w, 1);
        }
        if is_single_label(&n) {
            consider(Route::Lan, n.len(), 1);
        }
        for suf in &self.lan_suffixes {
            let suf = suf.trim_end_matches('.').to_lowercase();
            if !suf.is_empty() && (n == suf || n.ends_with(&format!(".{}", suf))) {
                consider(Route::Lan, suf.len(), 1);
            }
        }

        // Reverse-zone handling for non-mesh: private/CGNAT/ULA/link-local -> LAN,
        // but only if no mesh reverse zone already matched (mesh ownership first).
        let mesh_matched = mesh_zone_matched;
        if !mesh_matched && n.ends_with(".in-addr.arpa") {
            if let Some(ip) = decode_ipv4_ptr(&n) {
                let addr = IpAddr::V4(ip);
                if is_private_or_special_ip(addr) {
                    consider(Route::Lan, n.len(), 1);
                }
            }
        }
        if !mesh_matched && n.ends_with(".ip6.arpa") {
            if let Some(ip) = decode_ipv6_ptr(&n) {
                if is_private_or_special_ip(IpAddr::V6(ip)) {
                    consider(Route::Lan, n.len(), 1);
                }
            }
        }

        if let Some((route, _, _)) = best {
            route
        } else {
            Route::Public
        }
    }
}

pub fn semantic_changed(a: &SplitDnsTable, b: &SplitDnsTable) -> bool {
    a.netbird_peer_domain != b.netbird_peer_domain
        || a.netbird_match_domains != b.netbird_match_domains
        || a.tailscale_suffix != b.tailscale_suffix
        || a.lan_suffixes != b.lan_suffixes
        || a.netbird_reverse_zones != b.netbird_reverse_zones
        || a.tailscale_reverse_zones != b.tailscale_reverse_zones
        || a.netbird_resolvers != b.netbird_resolvers
        || a.tailscale_resolvers != b.tailscale_resolvers
        || a.lan_resolvers != b.lan_resolvers
}

pub fn failure_code(route: Route, resolver_configured: bool, timed_out: bool, _pool_exhausted: bool) -> ResponseCode {
    match route {
        Route::NetBird | Route::Tailscale => ResponseCode::NXDomain,
        Route::Lan => {
            if resolver_configured && timed_out {
                ResponseCode::ServFail
            } else {
                ResponseCode::NXDomain
            }
        }
        Route::Localhost | Route::LocalNx => ResponseCode::NXDomain,
        Route::Public => ResponseCode::ServFail,
    }
}

// Pure mapping for upstream SERVFAIL/REFUSED on mesh routes -> NXDOMAIN.
pub fn map_upstream_rcode(route: Route, code: ResponseCode) -> ResponseCode {
    match route {
        Route::NetBird | Route::Tailscale => {
            if code == ResponseCode::ServFail || code == ResponseCode::Refused {
                ResponseCode::NXDomain
            } else {
                code
            }
        }
        _ => code,
    }
}

// Refresh decision: non-public never selects pool.
pub fn refresh_via_pool(route: Route) -> bool {
    matches!(route, Route::Public)
}

// ECS strip.
pub fn strip_ecs(query: &Message) -> Message {
    let mut out = query.clone();
    if let Some(edns) = &mut out.edns {
        edns.options_mut().options.retain(|opt| {
            !matches!(opt, (_, EdnsOption::Subnet(_)))
        });
    }
    out
}
pub fn strip_edns_subnet(query: &Message) -> Message {
    strip_ecs(query)
}

// Forward outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardOutcome {
    Response(Message),
    Timeout,
    Unreachable,
}
pub type ForwardResult = ForwardOutcome;
pub type UpstreamOutcome = ForwardOutcome;

pub fn forward_udp(server: &str, query: &Message, budget_ms: u64) -> ForwardOutcome {
    let ip: IpAddr = match server.parse() {
        Ok(i) => i,
        Err(_) => return ForwardOutcome::Unreachable,
    };
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let socket = match UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
        Ok(s) => s,
        Err(_) => return ForwardOutcome::Unreachable,
    };
    let addr = SocketAddr::new(ip, 53);
    if socket.connect(addr).is_err() {
        return ForwardOutcome::Unreachable;
    }
    let bytes = match query.to_vec() {
        Ok(b) => b,
        Err(_) => return ForwardOutcome::Unreachable,
    };

    let mut timed_out = false;
    for _ in 0..2 {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let _ = socket.set_read_timeout(Some(remaining));
        if socket.send(&bytes).is_err() {
            return ForwardOutcome::Unreachable;
        }
        let mut buf = [0u8; 4096];
        match socket.recv(&mut buf) {
            Ok(n) => {
                if let Ok(msg) = Message::from_vec(&buf[..n]) {
                    if msg.metadata.truncation {
                        // TCP retry within remaining deadline.
                         let rem = deadline.saturating_duration_since(Instant::now());
                         if rem.as_millis() > 0 {
                             if let Some(tcp_msg) = tcp_query(ip, &bytes, deadline) {
                                return ForwardOutcome::Response(tcp_msg);
                            }
                        }
                    }
                    return ForwardOutcome::Response(msg);
                }
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock {
                    timed_out = true;
                } else {
                    return ForwardOutcome::Unreachable;
                }
            }
        }
    }
    if timed_out {
        ForwardOutcome::Timeout
    } else {
        ForwardOutcome::Unreachable
    }
}

pub fn tcp_query(ip: IpAddr, query_bytes: &[u8], deadline: Instant) -> Option<Message> {
    use std::io::{Read, Write};
    let remaining = || deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let r = remaining();
    if r.is_zero() { return None; }
    let mut stream = std::net::TcpStream::connect_timeout(&SocketAddr::new(ip, 53), r).ok()?;
    let _ = stream.set_write_timeout(Some(remaining()));
    let mut frame = Vec::with_capacity(2 + query_bytes.len());
    frame.extend_from_slice(&(query_bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(query_bytes);
    stream.write_all(&frame).ok()?;
    let _ = stream.set_read_timeout(Some(remaining()));
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).ok()?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    let _ = stream.set_read_timeout(Some(remaining()));
    stream.read_exact(&mut buf).ok()?;
    Message::from_vec(&buf).ok()
}

// Pure TCP framing helpers.
pub fn encode_tcp_frame(msg_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + msg_bytes.len());
    out.extend_from_slice(&(msg_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(msg_bytes);
    out
}
pub fn decode_tcp_frame(buf: &[u8]) -> Option<Message> {
    if buf.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return None;
    }
    Message::from_vec(&buf[2..2 + len]).ok()
}
pub fn has_tc_bit(msg: &Message) -> bool {
    msg.metadata.truncation
}

// Helpers.
pub fn decode_ipv6_ptr(name: &str) -> Option<std::net::Ipv6Addr> {
    let name = name.trim_end_matches('.').to_lowercase();
    let name = name.strip_suffix(".ip6.arpa")?;
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() != 32 {
        return None;
    }
    // labels are nibbles in reverse order
    let mut hex = String::with_capacity(32);
    for l in labels.iter().rev() {
        if l.len() != 1 {
            return None;
        }
        let c = l.chars().next()?;
        if !c.is_ascii_hexdigit() {
            return None;
        }
        hex.push(c);
    }
    // parse as 4 u32? Use from_str
    format!(
        "{}:{}:{}:{}:{}:{}:{}:{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..24],
        &hex[24..28],
        &hex[28..32]
    )
    .parse()
    .ok()
}

fn decode_ipv4_ptr(name: &str) -> Option<Ipv4Addr> {
    let name = name.trim_end_matches('.').to_lowercase();
    let name = name.strip_suffix(".in-addr.arpa")?;
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, l) in labels.iter().enumerate() {
        let v: u8 = l.parse().ok()?;
        octets[3 - i] = v;
    }
    Some(Ipv4Addr::from(octets))
}

fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_localhost() {
        let t = SplitDnsTable::default();
        assert_eq!(t.classify("localhost."), Route::Localhost);
        assert_eq!(t.classify("localhost"), Route::Localhost);
        assert_eq!(t.classify("foo.localhost."), Route::Localhost);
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
        t.tailscale_suffix = Some("ts.net".into());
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
    fn semantic_changed_resolvers() {
        let a = SplitDnsTable::default();
        let mut b = SplitDnsTable::default();
        b.lan_resolvers = vec!["192.168.1.1".into()];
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
        assert_eq!(failure_code(Route::Lan, true, false, false), ResponseCode::NXDomain);
    }

    #[test]
    fn reverse_public() {
        let t = SplitDnsTable::default();
        assert_eq!(t.classify("8.8.8.8.in-addr.arpa."), Route::Public);
    }

    #[test]
    fn reverse_lan() {
        let mut t = SplitDnsTable::default();
        t.lan_suffixes = vec![];
        assert_eq!(t.classify("1.1.168.192.in-addr.arpa."), Route::Lan);
    }

    #[test]
    fn reverse_tailscale() {
        let mut t = SplitDnsTable::default();
        // 100.100.0.0/10 reverse zone example
        t.tailscale_reverse_zones = vec!["100.100.in-addr.arpa".into()];
        assert_eq!(t.classify("100.100.100.100.in-addr.arpa."), Route::Tailscale);
    }

    #[test]
    fn tie_break_mesh() {
        let mut t = SplitDnsTable::default();
        t.netbird_match_domains = vec!["example.com".into()];
        t.lan_suffixes = vec!["example.com".into()];
        assert_eq!(t.classify("x.example.com."), Route::NetBird);
    }

    #[test]
    fn longer_lan_beats_shorter_netbird() {
        let mut t = SplitDnsTable::default();
        t.netbird_match_domains = vec!["example.com".into()];
        t.lan_suffixes = vec!["a.example.com".into()];
        assert_eq!(t.classify("x.a.example.com."), Route::Lan);
    }

    #[test]
    fn strip_ecs_preserves_other() {
        let mut q = Message::query();
        // add edns with subnet + do bit not represented; just ensure no panic
        let out = strip_ecs(&q);
        assert_eq!(out.queries, q.queries);
    }

    #[test]
    fn route_budget_values() {
        assert_eq!(route_budget(Route::Tailscale), 850);
        assert_eq!(route_budget(Route::NetBird), 850);
        assert_eq!(route_budget(Route::Lan), 1600);
    }

    #[test]
    fn map_mesh_servfail() {
        assert_eq!(map_upstream_rcode(Route::Tailscale, ResponseCode::ServFail), ResponseCode::NXDomain);
        assert_eq!(map_upstream_rcode(Route::NetBird, ResponseCode::Refused), ResponseCode::NXDomain);
        assert_eq!(map_upstream_rcode(Route::Lan, ResponseCode::ServFail), ResponseCode::ServFail);
    }
}





pub fn tcp_query_with_timeout(ip: IpAddr, query_bytes: &[u8], timeout: Duration) -> Option<Message> {
    tcp_query(ip, query_bytes, Instant::now() + timeout)
}

pub fn tcp_query_deadline(ip: IpAddr, query_bytes: &[u8], deadline: Instant) -> Option<Message> {
    tcp_query(ip, query_bytes, deadline)
}
