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

pub const MESH_BUDGET_MS: u64 = 600;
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

/// The answer when a LAN or mesh resolver can't be reached. Never SERVFAIL
/// there: Windows takes SERVFAIL as "try the next resolver", which is the
/// public DoH one, and an internal name would leave the network. The stub
/// adds a 5 second SOA so Windows doesn't hold the NXDOMAIN for long.
pub fn failure_code(route: Route, _resolver_configured: bool, _timed_out: bool, _pool_exhausted: bool) -> ResponseCode {
    match route {
        Route::NetBird | Route::Tailscale | Route::Lan => ResponseCode::NXDomain,
        Route::Localhost | Route::LocalNx => ResponseCode::NXDomain,
        Route::Public => ResponseCode::ServFail,
    }
}

/// Upstream SERVFAIL/REFUSED on LAN and mesh routes becomes NXDOMAIN, for
/// the reason given at [`failure_code`].
pub fn map_upstream_rcode(route: Route, code: ResponseCode) -> ResponseCode {
    match route {
        Route::NetBird | Route::Tailscale | Route::Lan => {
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
    forward_udp_sockaddr(SocketAddr::new(ip, 53), query, budget_ms)
}

/// Forwards to each resolver in turn, sharing `budget_ms` between them, and
/// returns the first real answer. A resolver that is down or slow no longer
/// takes the whole route with it when the network lists a second one.
pub fn forward_udp_any(servers: &[String], query: &Message, budget_ms: u64) -> ForwardOutcome {
    let addrs: Vec<SocketAddr> = servers
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if addrs.is_empty() {
        return ForwardOutcome::Unreachable;
    }
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let mut timed_out = false;
    for (n, addr) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
        if left == 0 {
            timed_out = true;
            break;
        }
        let share = (left / (addrs.len() - n) as u64).max(1);
        match forward_udp_sockaddr(*addr, query, share) {
            ForwardOutcome::Response(m)
                if !matches!(m.metadata.response_code, ResponseCode::ServFail | ResponseCode::Refused)
                    || n + 1 == addrs.len() =>
            {
                return ForwardOutcome::Response(m);
            }
            ForwardOutcome::Response(_) => {}
            ForwardOutcome::Timeout => timed_out = true,
            ForwardOutcome::Unreachable => {}
        }
    }
    if timed_out { ForwardOutcome::Timeout } else { ForwardOutcome::Unreachable }
}

/// True when `answer` is the reply to `query`: same ID and same question.
/// Anything else on the socket (a late reply to an earlier try, or a forged
/// packet) is ignored.
fn answers(answer: &Message, query: &Message) -> bool {
    answer.metadata.id == query.metadata.id
        && answer.metadata.message_type == hickory_proto::op::MessageType::Response
        && answer.queries.len() == query.queries.len()
        && answer.queries.iter().zip(&query.queries).all(|(a, q)| {
            // Name equality ignores case (0x20 randomisation).
            a.query_type == q.query_type && a.query_class == q.query_class && a.name == q.name
        })
}

/// Port seam for tests: forwards a UDP query to `addr` within `budget_ms`.
/// The budget is split into two tries, so a lost packet is resent while
/// time remains.
pub fn forward_udp_sockaddr(addr: SocketAddr, query: &Message, budget_ms: u64) -> ForwardOutcome {
    const TRIES: u32 = 2;
    let ip = addr.ip();
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let socket = match UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
        Ok(s) => s,
        Err(_) => return ForwardOutcome::Unreachable,
    };
    if socket.connect(addr).is_err() {
        return ForwardOutcome::Unreachable;
    }
    let bytes = match query.to_vec() {
        Ok(b) => b,
        Err(_) => return ForwardOutcome::Unreachable,
    };

    for attempt in 0..TRIES {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let try_until = Instant::now() + left / (TRIES - attempt);
        if socket.send(&bytes).is_err() {
            return ForwardOutcome::Unreachable;
        }
        let mut buf = [0u8; 4096];
        loop {
            let wait = try_until.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                break;
            }
            let _ = socket.set_read_timeout(Some(wait));
            match socket.recv(&mut buf) {
                Ok(n) => {
                    let Ok(msg) = Message::from_vec(&buf[..n]) else { continue };
                    if !answers(&msg, query) {
                        continue;
                    }
                    if msg.metadata.truncation && !deadline.saturating_duration_since(Instant::now()).is_zero() {
                        if let Some(tcp_msg) = tcp_query(ip, &bytes, deadline) {
                            if answers(&tcp_msg, query) {
                                return ForwardOutcome::Response(tcp_msg);
                            }
                        }
                    }
                    return ForwardOutcome::Response(msg);
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => break,
                Err(_) => return ForwardOutcome::Unreachable,
            }
        }
    }
    ForwardOutcome::Timeout
}

pub fn tcp_query(ip: IpAddr, query_bytes: &[u8], deadline: Instant) -> Option<Message> {
    tcp_query_sockaddr(&SocketAddr::new(ip, 53), query_bytes, deadline)
}

// Port seam for tests: same 2-byte framing exchange against any socket address.
pub fn tcp_query_sockaddr(addr: &SocketAddr, query_bytes: &[u8], deadline: Instant) -> Option<Message> {
    use std::io::{Read, Write};
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let r = remaining();
    if r.is_zero() { return None; }
    let mut stream = std::net::TcpStream::connect_timeout(addr, r).ok()?;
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

    fn probe(id: u16) -> Message {
        use hickory_proto::op::Query;
        use hickory_proto::rr::{Name, RecordType};
        use std::str::FromStr;
        let mut q = Message::query();
        q.metadata.id = id;
        q.add_query(Query::query(Name::from_str("nas.lan.").unwrap(), RecordType::A));
        q
    }

    /// A UDP "resolver" on 127.0.0.1 that first sends a stray packet with
    /// the wrong ID, then the real answer.
    fn fake_resolver() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                let q = Message::from_vec(&buf[..n]).unwrap();
                let mut stray = q.clone();
                stray.metadata.id = q.metadata.id.wrapping_add(1);
                stray.metadata.message_type = hickory_proto::op::MessageType::Response;
                let _ = sock.send_to(&stray.to_vec().unwrap(), from);
                let mut real = q.clone();
                real.metadata.message_type = hickory_proto::op::MessageType::Response;
                let _ = sock.send_to(&real.to_vec().unwrap(), from);
            }
        });
        addr
    }

    #[test]
    fn forward_ignores_reply_with_wrong_id() {
        let addr = fake_resolver();
        match forward_udp_sockaddr(addr, &probe(7), 1000) {
            ForwardOutcome::Response(m) => assert_eq!(m.metadata.id, 7),
            other => panic!("expected answer, got {}", matches!(other, ForwardOutcome::Timeout)),
        }
    }

    #[test]
    fn forward_times_out_on_silence() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let started = Instant::now();
        let out = forward_udp_sockaddr(silent.local_addr().unwrap(), &probe(9), 300);
        assert!(matches!(out, ForwardOutcome::Timeout));
        assert!(started.elapsed() < Duration::from_millis(600));
    }

    #[test]
    fn forward_any_with_no_usable_server_is_unreachable() {
        assert!(matches!(forward_udp_any(&["not-an-ip".into()], &probe(1), 100), ForwardOutcome::Unreachable));
        assert!(matches!(forward_udp_any(&[], &probe(1), 100), ForwardOutcome::Unreachable));
    }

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
    fn failure_lan_never_servfail() {
        // SERVFAIL would send Windows on to the next resolver, the public
        // DoH one, with the internal name.
        for (configured, timed_out) in [(false, true), (true, true), (true, false), (false, false)] {
            assert_eq!(failure_code(Route::Lan, configured, timed_out, false), ResponseCode::NXDomain);
        }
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
        let q = Message::query();
        // add edns with subnet + do bit not represented; just ensure no panic
        let out = strip_ecs(&q);
        assert_eq!(out.queries, q.queries);
    }

    #[test]
    fn route_budget_values() {
        assert_eq!(route_budget(Route::Tailscale), 600);
        assert_eq!(route_budget(Route::NetBird), 600);
        assert_eq!(route_budget(Route::Lan), 1600);
    }

    #[test]
    fn blackhole_mesh_resolver_times_out_within_budget_and_maps_to_nxdomain() {
        // Bind a UDP socket that never replies (true blackhole).
        let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = blackhole.local_addr().unwrap();
        let mut q = Message::query();
        q.add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("goat.cino.io.vn.").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let budget = route_budget(Route::NetBird);
        let t0 = Instant::now();
        let outcome = forward_udp_sockaddr(addr, &q, budget);
        let elapsed = t0.elapsed();
        assert_eq!(outcome, ForwardOutcome::Timeout);
        assert!(
            elapsed < Duration::from_millis(900),
            "blackhole mesh query took {:?}, expected < 900ms",
            elapsed
        );
        assert_eq!(
            failure_code(Route::NetBird, true, true, false),
            ResponseCode::NXDomain
        );
    }

    #[test]
    fn map_mesh_servfail() {
        assert_eq!(map_upstream_rcode(Route::Tailscale, ResponseCode::ServFail), ResponseCode::NXDomain);
        assert_eq!(map_upstream_rcode(Route::NetBird, ResponseCode::Refused), ResponseCode::NXDomain);
        assert_eq!(map_upstream_rcode(Route::Lan, ResponseCode::ServFail), ResponseCode::NXDomain);
        assert_eq!(map_upstream_rcode(Route::Lan, ResponseCode::Refused), ResponseCode::NXDomain);
        assert_eq!(map_upstream_rcode(Route::Lan, ResponseCode::NoError), ResponseCode::NoError);
        assert_eq!(map_upstream_rcode(Route::Public, ResponseCode::ServFail), ResponseCode::ServFail);
    }

    fn full_tailscale_zones() -> Vec<String> {
        (64..=127).map(|i| format!("{}.100.in-addr.arpa", i)).collect()
    }

    fn ptr_for_v6(addr: std::net::Ipv6Addr) -> String {
        let hex: String = addr.segments().iter().map(|s| format!("{:04x}", s)).collect();
        let mut labels: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
        labels.push("ip6.arpa".to_string());
        labels.join(".") + "."
    }

    #[test]
    fn ipv6_ptr_ula_is_lan() {
        let t = SplitDnsTable::default();
        let name = ptr_for_v6("fd00::1".parse().unwrap());
        assert_eq!(t.classify(&name), Route::Lan);
    }

    #[test]
    fn ipv6_ptr_link_local_is_lan() {
        let t = SplitDnsTable::default();
        let name = ptr_for_v6("fe80::1".parse().unwrap());
        assert_eq!(t.classify(&name), Route::Lan);
    }

    #[test]
    fn ipv6_ptr_public_is_public() {
        let t = SplitDnsTable::default();
        let name = ptr_for_v6("2606:4700:4700::1111".parse().unwrap());
        assert_eq!(t.classify(&name), Route::Public);
    }

    #[test]
    fn ipv4_ptr_164_100_boundary_not_tailscale() {
        let mut t = SplitDnsTable::default();
        t.tailscale_reverse_zones = full_tailscale_zones();
        // 100.164.x.x is outside 100.64/10 (second octet 164 > 127).
        assert_eq!(t.classify("1.1.164.100.in-addr.arpa."), Route::Public);
        // Sanity: inside the range still routes to Tailscale.
        assert_eq!(t.classify("100.100.100.100.in-addr.arpa."), Route::Tailscale);
    }

    #[test]
    fn refresh_never_selects_pool_for_non_public() {
        for route in [
            Route::Localhost,
            Route::LocalNx,
            Route::Lan,
            Route::NetBird,
            Route::Tailscale,
        ] {
            assert!(!refresh_via_pool(route), "{:?} must not refresh via pool", route);
        }
        assert!(refresh_via_pool(Route::Public));
    }

    #[test]
    fn strip_ecs_removes_subnet_keeps_other_options() {
        use hickory_proto::op::Edns;
        use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
        let mut q = Message::query();
        let edns = q.edns.get_or_insert_with(Edns::new);
        edns.options_mut().insert(EdnsOption::Subnet(ClientSubnet::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            24,
            0,
        )));
        edns.options_mut().insert(EdnsOption::Unknown(65001, vec![9, 9, 9]));
        let out = strip_ecs(&q);
        let out_edns = out.edns.as_ref().expect("edns kept");
        assert!(out_edns.option(EdnsCode::Subnet).is_none());
        assert!(out_edns.option(EdnsCode::Unknown(65001)).is_some());
    }

    #[test]
    fn tcp_frame_roundtrip() {
        let mut msg = Message::query();
        msg.metadata.id = 0xbeef;
        let bytes = msg.to_vec().unwrap();
        let frame = encode_tcp_frame(&bytes);
        assert_eq!(frame.len(), 2 + bytes.len());
        let back = decode_tcp_frame(&frame).unwrap();
        assert_eq!(back.metadata.id, 0xbeef);
        assert!(decode_tcp_frame(&[]).is_none());
        assert!(decode_tcp_frame(&[0x00]).is_none());
    }

    #[test]
    fn tcp_query_deadline_passed_returns_none() {
        let past = Instant::now() - Duration::from_secs(1);
        assert!(tcp_query("127.0.0.1".parse().unwrap(), &[0u8; 12], past).is_none());
        assert!(tcp_query_sockaddr(
            &"127.0.0.1:9".parse().unwrap(),
            &[0u8; 12],
            past
        )
        .is_none());
    }

    #[test]
    fn tcp_listener_serves_canned_response_through_seam() {
        use std::io::{Read, Write};
        let mut canned = Message::query();
        canned.metadata.id = 0x1234;
        let canned_bytes = canned.to_vec().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut buf = vec![0u8; n];
            stream.read_exact(&mut buf).unwrap();
            let frame = encode_tcp_frame(&canned_bytes);
            stream.write_all(&frame).unwrap();
        });
        let mut query = Message::query();
        query.metadata.id = 0x1234;
        let got = tcp_query_sockaddr(
            &addr,
            &query.to_vec().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .expect("local TCP listener answers");
        assert_eq!(got.metadata.id, 0x1234);
        server.join().unwrap();
    }
}






