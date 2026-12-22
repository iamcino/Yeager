//! Measuring the link so Erwin can pick a congestion controller: ICMP pings
//! (IPv4 and IPv6) for latency, jitter and loss, a timed HTTPS upload for
//! throughput, and pings that may not be fragmented for the path MTU.

use common::{Error, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Anycast resolvers with nearby points of presence, used as ping targets.
pub const PING_TARGETS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
/// The same resolvers over IPv6.
pub const PING_TARGETS_V6: [Ipv6Addr; 2] =
    [Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)];

const SPEED_HOST: &str = "speed.cloudflare.com";
/// Connect and read timeout for [`public_ip`]; Cloudflare answers well within it.
const PUBLIC_IP_TIMEOUT: Duration = Duration::from_secs(3);

/// Round-trip times of the echoes that came back, out of `sent`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkStats {
    pub sent: u32,
    pub rtts: Vec<u32>,
}

impl LinkStats {
    pub fn merge(mut self, other: LinkStats) -> LinkStats {
        self.sent += other.sent;
        self.rtts.extend(other.rtts);
        self
    }

    /// Share of echoes lost, 0.0–1.0.
    pub fn loss(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        1.0 - self.rtts.len() as f64 / self.sent as f64
    }

    pub fn median_ms(&self) -> Option<u32> {
        let mut v = self.rtts.clone();
        v.sort_unstable();
        v.get(v.len() / 2).copied()
    }

    /// Mean difference between consecutive round trips, in ms.
    pub fn jitter_ms(&self) -> Option<f64> {
        if self.rtts.len() < 2 {
            return None;
        }
        let sum: u32 = self.rtts.windows(2).map(|w| w[0].abs_diff(w[1])).sum();
        Some(sum as f64 / (self.rtts.len() - 1) as f64)
    }
}

/// Pings `target` (IPv4 or IPv6) every `interval` until `count` echoes are
/// sent or `stop` is set, whichever comes first.
pub fn ping(target: IpAddr, count: u32, interval: Duration, stop: &AtomicBool) -> Result<LinkStats> {
    let pinger = Pinger::new(target.is_ipv6())?;
    let mut stats = LinkStats::default();
    while stats.sent < count && !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        stats.sent += 1;
        if let Echo::Reply(rtt) = pinger.echo(target, PING_SIZE, false, 1000) {
            stats.rtts.push(rtt);
        }
        if let Some(rest) = interval.checked_sub(started.elapsed()) {
            std::thread::sleep(rest);
        }
    }
    Ok(stats)
}

/// Pings every target in parallel, `count` echoes each, all results merged.
pub fn ping_all(count: u32, interval: Duration) -> Result<LinkStats> {
    Ok(ping_each(count, interval)?.into_iter().fold(LinkStats::default(), LinkStats::merge))
}

/// Pings every target in parallel, `count` echoes each, one result per
/// target in the order of [`PING_TARGETS`].
pub fn ping_each(count: u32, interval: Duration) -> Result<Vec<LinkStats>> {
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        let handles: Vec<_> = PING_TARGETS
            .iter()
            .map(|&t| {
                let stop = &stop;
                s.spawn(move || ping(t.into(), count, interval, stop))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err(Error::new(common::lang::tr("ping lỗi", "ping failed")))))
            .collect()
    })
}

/// The packet size an Ethernet path carries whole.
pub const FULL_MTU: u16 = 1500;
/// The smallest packet every IPv4 path must carry.
const MIN_MTU: u16 = 576;
/// IPv4 and ICMP headers around a ping's payload.
const IPV4_ICMP_HEADERS: u16 = 28;
/// Payload of an ordinary ping.
const PING_SIZE: u16 = 32;

/// The largest IPv4 packet that gets to `target` and back whole, found with
/// pings that routers may not fragment. Below [`FULL_MTU`] usually means
/// PPPoE (1492) or a VPN on the way; if a router there drops big packets
/// without saying so, pages and games can stall while loading. `None` when
/// even small unfragmented pings get no answer, so nothing can be told.
/// Takes a second or two, longer on a lossy link; `stop` ends it early.
pub fn path_mtu(target: Ipv4Addr, stop: &AtomicBool) -> Result<Option<u16>> {
    let pinger = Pinger::new(false)?;
    let fits = |mtu: u16| {
        // A lost echo may be chance, so a size only fails after two.
        for _ in 0..2 {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            match pinger.echo(target.into(), mtu - IPV4_ICMP_HEADERS, true, 800) {
                Echo::Reply(_) => return Some(true),
                Echo::TooBig => return Some(false),
                Echo::Lost => {}
            }
        }
        Some(false)
    };
    Ok(search_mtu(fits))
}

/// Binary search for the largest MTU `fits` accepts, between [`MIN_MTU`]
/// and [`FULL_MTU`]. `fits` answers `None` to stop.
fn search_mtu(mut fits: impl FnMut(u16) -> Option<bool>) -> Option<u16> {
    if !fits(MIN_MTU)? {
        return None;
    }
    if fits(FULL_MTU)? {
        return Some(FULL_MTU);
    }
    let (mut lo, mut hi) = (MIN_MTU, FULL_MTU);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if fits(mid)? {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(lo)
}

/// Bytes moved one way and how long it took.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transfer {
    pub bytes: u64,
    pub elapsed: Duration,
}

impl Transfer {
    pub fn mbps(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs <= 0.0 {
            return 0.0;
        }
        self.bytes as f64 * 8.0 / secs / 1_000_000.0
    }
}

/// Downloads up to `bytes` from Cloudflare's speed test on a fresh
/// connection, stopping after `max_time`. Cloudflare's congestion controller
/// paces a download, not this PC's: compare controllers with [`upload`].
pub fn download(bytes: u64, max_time: Duration) -> Result<Transfer> {
    let err = |e: &dyn std::fmt::Display| Error::new(common::t!("Không tải thử được: {e}", "Test download failed: {e}"));
    let (mut conn, mut sock) = connect().map_err(|e| err(&e))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let request = format!(
        "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: {SPEED_HOST}\r\nUser-Agent: Yeager\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).map_err(|e| err(&e))?;

    let mut buf = vec![0u8; 64 * 1024];
    let mut received = 0u64;
    let mut started: Option<Instant> = None;
    loop {
        let n = match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            // Cloudflare closes without close_notify once the body is sent.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(err(&e)),
        };
        // Time the body only, not the TCP and TLS handshakes.
        let start = *started.get_or_insert_with(Instant::now);
        received += n as u64;
        if start.elapsed() >= max_time {
            break;
        }
    }
    let elapsed = started.map(|s| s.elapsed()).unwrap_or_default();
    if received < 64 * 1024 {
        return Err(err(&common::lang::tr("máy chủ không trả dữ liệu", "the server sent no data")));
    }
    Ok(Transfer { bytes: received, elapsed })
}

/// Uploads `bytes` to Cloudflare's speed test on a fresh connection, so the
/// congestion controller in force now is the one sending. Timed from the
/// first byte of the body until the server answers, which it does once every
/// byte has arrived, so data still queued in the PC's send buffer is not
/// counted as sent. Stops early, and counts what was written, if the link
/// is so slow that it takes more than twice `max_time`. `cancel` stops it.
pub fn upload(bytes: u64, max_time: Duration, cancel: &AtomicBool) -> Result<Transfer> {
    let err = |e: &dyn std::fmt::Display| Error::new(common::t!("Không tải lên thử được: {e}", "Test upload failed: {e}"));
    let (mut conn, mut sock) = connect().map_err(|e| err(&e))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let head = format!(
        "POST /__up HTTP/1.1\r\nHost: {SPEED_HOST}\r\nUser-Agent: Yeager\r\nContent-Type: application/octet-stream\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
    );
    // Also completes the TCP and TLS handshakes, which are not timed.
    tls.write_all(head.as_bytes()).and_then(|_| tls.flush()).map_err(|e| err(&e))?;

    // TLS encrypts the zeros, so nothing on the way can compress them.
    let chunk = vec![0u8; 64 * 1024];
    let started = Instant::now();
    let mut sent = 0u64;
    while sent < bytes {
        if cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        if started.elapsed() >= max_time * 2 {
            return Ok(Transfer { bytes: sent, elapsed: started.elapsed() });
        }
        let n = chunk.len().min((bytes - sent) as usize);
        tls.write_all(&chunk[..n]).map_err(|e| err(&e))?;
        sent += n as u64;
    }
    tls.flush().map_err(|e| err(&e))?;

    let mut reply = [0u8; 512];
    let n = tls.read(&mut reply).map_err(|e| err(&e))?;
    let elapsed = started.elapsed();
    let status: Option<u16> = std::str::from_utf8(&reply[..n]).ok().and_then(|t| t.split_whitespace().nth(1)?.parse().ok());
    match status {
        Some(200..=299) => Ok(Transfer { bytes: sent, elapsed }),
        Some(code) => Err(err(&format!("HTTP {code}"))),
        None => Err(err(&common::lang::tr("phản hồi không hợp lệ", "invalid response"))),
    }
}

/// The error a cancelled measurement ends with.
pub fn cancelled() -> Error {
    Error::new(common::lang::tr("Đã huỷ phép đo.", "Measurement cancelled."))
}

/// A fresh TLS connection to the speed-test host, trusting the Windows
/// certificate store (so it works behind antivirus TLS scanning).
fn connect() -> Result<(rustls::ClientConnection, TcpStream)> {
    connect_over(None, Duration::from_secs(5))
}

/// TLS that trusts the Windows certificate store.
pub(crate) fn tls_config() -> Result<rustls::ClientConfig> {
    let err = |e: &dyn std::fmt::Display| Error::new(e.to_string());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| err(&e))?;
    Ok(rustls_platform_verifier::BuilderVerifierExt::with_platform_verifier(config)
        .map_err(|e| err(&e))?
        .with_no_client_auth())
}

/// Like [`connect`], over IPv6 if `Some(true)` and IPv4 if `Some(false)`,
/// giving up on connecting and on each read after `timeout`.
fn connect_over(ipv6: Option<bool>, timeout: Duration) -> Result<(rustls::ClientConnection, TcpStream)> {
    let err = |e: &dyn std::fmt::Display| Error::new(e.to_string());
    let config = tls_config()?;
    let name = SPEED_HOST.try_into().map_err(|e| err(&e))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| err(&e))?;

    let mut addrs: Vec<SocketAddr> =
        (SPEED_HOST, 443).to_socket_addrs().map_err(|e| err(&e))?.filter(|a| ipv6.is_none_or(|v6| a.is_ipv6() == v6)).collect();
    // With no family asked for, IPv4 first: the pings Erwin compares against
    // go over IPv4, and a broken IPv6 route would otherwise cost a timeout.
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut last = err(&common::lang::tr("không phân giải được tên miền", "could not resolve the host"));
    for addr in addrs.iter().take(4) {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(sock) => {
                sock.set_read_timeout(Some(timeout)).map_err(|e| err(&e))?;
                sock.set_write_timeout(Some(timeout)).map_err(|e| err(&e))?;
                return Ok((conn, sock));
            }
            Err(e) => last = err(&e),
        }
    }
    Err(last)
}

/// The network the connection comes from, as Cloudflare sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isp {
    pub asn: u32,
    /// The organisation that owns the address block, e.g. "VNPT Corp".
    pub organization: String,
    /// Cloudflare's data centre that answered, e.g. "HKG".
    pub colo: String,
}

impl Isp {
    /// A short, familiar name: "VNPT", "Viettel", "FPT Telecom"…
    pub fn name(&self) -> String {
        if let Some(name) = name_for_asn(self.asn) {
            return name.to_string();
        }
        if !self.organization.is_empty() {
            return short_isp_name(&self.organization);
        }
        format!("AS{}", self.asn)
    }
}

/// Asks Cloudflare's speed test which network this connection comes from.
/// `/meta` names the AS and its organisation; if it does not answer, the AS
/// number the download endpoint puts in its `cf-meta-asn` header is used and
/// named from a short table. Through a VPN this is the VPN's network.
pub fn isp() -> Result<Isp> {
    let err = |e: &dyn std::fmt::Display| Error::new(common::t!("Không xác định được nhà mạng: {e}", "Could not detect the ISP: {e}"));
    let meta = get("/meta");
    if let Some(isp) = meta
        .as_ref()
        .ok()
        .filter(|m| m.status == 200)
        .and_then(|m| parse_meta(&String::from_utf8_lossy(&m.body)))
    {
        return Ok(isp);
    }
    let down = get("/__down?bytes=0").map_err(|e| err(&e))?;
    let header = |name: &str| {
        down.headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
        })
    };
    let asn = header("cf-meta-asn").and_then(|a| a.parse().ok()).filter(|&a| a > 0);
    match asn {
        Some(asn) => Ok(Isp {
            asn,
            organization: String::new(),
            colo: header("cf-meta-colo").unwrap_or_default(),
        }),
        None => Err(err(&match meta {
            Ok(m) => format!("HTTP {}", m.status),
            Err(e) => e.to_string(),
        })),
    }
}

struct Response {
    status: u16,
    headers: String,
    body: Vec<u8>,
}

/// The address this PC uses on the Internet over IPv4 or IPv6, as Cloudflare
/// sees it. Fails when there is no route over that family, and gives up
/// quickly on a family that has a local address but does not get through
/// (common with broken IPv6), so the network card does not hang on it.
pub fn public_ip(ipv6: bool) -> Result<IpAddr> {
    let meta = get_over("/meta", Some(ipv6), PUBLIC_IP_TIMEOUT)?;
    let v: serde_json::Value = serde_json::from_slice(&meta.body).map_err(|e| Error::new(e.to_string()))?;
    v.get("clientIp")
        .and_then(|ip| ip.as_str()?.parse().ok())
        .ok_or_else(|| Error::new(format!("HTTP {}", meta.status)))
}

/// The local address Windows picks for traffic to the Internet over IPv4 or
/// IPv6, or `None` without such a route. Nothing is sent: connecting a UDP
/// socket only selects the route.
pub fn local_ip(ipv6: bool) -> Option<IpAddr> {
    let (bind, target): (SocketAddr, SocketAddr) = if ipv6 {
        ((Ipv6Addr::UNSPECIFIED, 0).into(), (Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 53).into())
    } else {
        ((Ipv4Addr::UNSPECIFIED, 0).into(), (PING_TARGETS[0], 53).into())
    };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.connect(target).ok()?;
    Some(sock.local_addr().ok()?.ip()).filter(|ip| !ip.is_unspecified())
}

/// A small GET to the speed-test host over a fresh connection.
fn get(path: &str) -> Result<Response> {
    get_over(path, None, Duration::from_secs(5))
}

fn get_over(path: &str, ipv6: Option<bool>, timeout: Duration) -> Result<Response> {
    let err = |e: &dyn std::fmt::Display| Error::new(e.to_string());
    let (mut conn, mut sock) = connect_over(ipv6, timeout)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {SPEED_HOST}\r\nUser-Agent: Yeager\r\nAccept: */*\r\nReferer: https://{SPEED_HOST}/\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).map_err(|e| err(&e))?;
    let mut raw = Vec::new();
    match tls.read_to_end(&mut raw) {
        Ok(_) => {}
        // Cloudflare closes without close_notify once the body is sent.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(err(&e)),
    }
    parse_response(&raw).ok_or_else(|| err(&common::lang::tr("phản hồi không hợp lệ", "invalid response")))
}

fn parse_response(raw: &[u8]) -> Option<Response> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = headers.split_whitespace().nth(1)?.parse().ok()?;
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers.lines().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"))
    });
    if chunked {
        body = dechunk(&body)?;
    }
    Some(Response { status, headers, body })
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(data.get(..size)?);
        data = data.get(size + 2..)?;
    }
}

fn parse_meta(body: &str) -> Option<Isp> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let organization = v.get("asOrganization").and_then(|o| o.as_str()).unwrap_or("").trim().to_string();
    let asn = v.get("asn").and_then(|a| a.as_u64()).unwrap_or(0) as u32;
    if organization.is_empty() && asn == 0 {
        return None;
    }
    // `colo` is a plain code ("HKG") or an object with it under `iata`.
    let colo = v.get("colo").map(|c| c.get("iata").unwrap_or(c)).and_then(|c| c.as_str()).unwrap_or("");
    Some(Isp { asn, organization, colo: colo.to_string() })
}

/// Vietnamese networks by AS number, for when only the number is known.
fn name_for_asn(asn: u32) -> Option<&'static str> {
    Some(match asn {
        45899 | 7643 => "VNPT",
        7552 | 24086 => "Viettel",
        18403 => "FPT Telecom",
        45903 => "CMC Telecom",
        _ => return None,
    })
}

/// Vietnamese networks by the names people know them by; anything else keeps
/// its registered name without the company suffix.
fn short_isp_name(organization: &str) -> String {
    let upper = organization.to_ascii_uppercase();
    const KNOWN: [(&str, &str); 9] = [
        ("VNPT", "VNPT"),
        ("POSTS AND TELECOMMUNICATIONS", "VNPT"),
        ("VIETTEL", "Viettel"),
        ("FPT", "FPT Telecom"),
        ("CMC", "CMC Telecom"),
        ("MOBIFONE", "MobiFone"),
        ("VIETNAMOBILE", "Vietnamobile"),
        ("SCTV", "SCTV"),
        ("NETNAM", "NetNam"),
    ];
    if let Some((_, name)) = KNOWN.iter().find(|(key, _)| upper.contains(key)) {
        return name.to_string();
    }
    let mut name = organization.trim().trim_end_matches(['.', ',']).to_string();
    for suffix in [" Corporation", " Corp", " Group", " JSC", " Company", " Co", " Limited", " Ltd", " Inc", " LLC"] {
        if name.len() > suffix.len() && name.to_ascii_lowercase().ends_with(&suffix.to_ascii_lowercase()) {
            name.truncate(name.len() - suffix.len());
            name = name.trim().trim_end_matches(['.', ',']).to_string();
        }
    }
    name
}

/// How one echo ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Echo {
    /// Answered, round trip in ms.
    Reply(u32),
    /// Too big to pass without fragmenting, as the PC or a router said.
    TooBig,
    /// No answer in time, or any other failure.
    Lost,
}

/// `size` bytes of recognisable payload.
fn payload(size: u16) -> Vec<u8> {
    b"yeager-erwin-probe-".iter().copied().cycle().take(size as usize).collect()
}

#[cfg(windows)]
struct Pinger {
    handle: windows_sys::Win32::Foundation::HANDLE,
    ipv6: bool,
}

#[cfg(windows)]
impl Pinger {
    fn new(ipv6: bool) -> Result<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::NetworkManagement::IpHelper::{Icmp6CreateFile, IcmpCreateFile};
        // SAFETY: plain calls; the handle is closed in Drop.
        let handle = unsafe { if ipv6 { Icmp6CreateFile() } else { IcmpCreateFile() } };
        if handle == INVALID_HANDLE_VALUE {
            return Err(Error::new(common::lang::tr("Không mở được ICMP.", "Could not open ICMP.")));
        }
        Ok(Self { handle, ipv6 })
    }

    /// One echo with `size` bytes of payload, marked as not to be fragmented
    /// if `dont_fragment` (IPv6 is never fragmented on the way anyway).
    fn echo(&self, target: IpAddr, size: u16, dont_fragment: bool, timeout_ms: u32) -> Echo {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::NetworkManagement::IpHelper::*;
        use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

        let data = payload(size);
        // Room for the reply header, the echoed payload and an
        // IO_STATUS_BLOCK; u64 keeps the reply aligned.
        let mut reply = vec![0u64; (size as usize + 128).div_ceil(8)];
        let reply_len = (reply.len() * 8) as u32;
        let options = IP_OPTION_INFORMATION {
            Ttl: 128,
            Tos: 0,
            Flags: if dont_fragment { IP_FLAG_DF as u8 } else { 0 },
            OptionsSize: 0,
            OptionsData: std::ptr::null_mut(),
        };
        let outcome = |status: u32, rtt: u32| match status {
            0 => Echo::Reply(rtt),
            IP_PACKET_TOO_BIG => Echo::TooBig,
            _ => Echo::Lost,
        };
        // SAFETY: every buffer outlives its call and its size is passed in; a
        // non-zero return means `reply` starts with that many replies.
        unsafe {
            let n = match target {
                IpAddr::V4(ip) if !self.ipv6 => IcmpSendEcho(
                    self.handle,
                    u32::from_ne_bytes(ip.octets()),
                    data.as_ptr().cast(),
                    size,
                    &options,
                    reply.as_mut_ptr().cast(),
                    reply_len,
                    timeout_ms,
                ),
                IpAddr::V6(ip) if self.ipv6 => {
                    let mut source: SOCKADDR_IN6 = std::mem::zeroed();
                    source.sin6_family = AF_INET6;
                    let mut dest: SOCKADDR_IN6 = std::mem::zeroed();
                    dest.sin6_family = AF_INET6;
                    dest.sin6_addr.u.Byte = ip.octets();
                    Icmp6SendEcho2(
                        self.handle,
                        std::ptr::null_mut(),
                        None,
                        std::ptr::null(),
                        &source,
                        &dest,
                        data.as_ptr().cast(),
                        size,
                        &options,
                        reply.as_mut_ptr().cast(),
                        reply_len,
                        timeout_ms,
                    )
                }
                _ => return Echo::Lost,
            };
            if n == 0 {
                return if GetLastError() == IP_PACKET_TOO_BIG { Echo::TooBig } else { Echo::Lost };
            }
            if self.ipv6 {
                let r = std::ptr::read_unaligned(reply.as_ptr() as *const ICMPV6_ECHO_REPLY_LH);
                outcome(r.Status, r.RoundTripTime)
            } else {
                let r = std::ptr::read_unaligned(reply.as_ptr() as *const ICMP_ECHO_REPLY);
                outcome(r.Status, r.RoundTripTime)
            }
        }
    }
}

#[cfg(windows)]
impl Drop for Pinger {
    fn drop(&mut self) {
        // SAFETY: the handle came from IcmpCreateFile or Icmp6CreateFile,
        // which IcmpCloseHandle both closes.
        unsafe { windows_sys::Win32::NetworkManagement::IpHelper::IcmpCloseHandle(self.handle) };
    }
}

#[cfg(not(windows))]
struct Pinger;

#[cfg(not(windows))]
impl Pinger {
    fn new(_ipv6: bool) -> Result<Self> {
        Err(Error::new(common::lang::tr("Đo ping chỉ có trên Windows.", "Ping is Windows only.")))
    }

    fn echo(&self, _target: IpAddr, _size: u16, _dont_fragment: bool, _timeout_ms: u32) -> Echo {
        Echo::Lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_offers_post_quantum_key_exchange_first() {
        let config = tls_config().unwrap();
        assert_eq!(config.crypto_provider().kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn link_stats() {
        let s = LinkStats { sent: 10, rtts: vec![20, 30, 20, 40, 20, 20, 20, 20] };
        assert!((s.loss() - 0.2).abs() < 1e-9);
        assert_eq!(s.median_ms(), Some(20));
        assert_eq!(s.jitter_ms(), Some(60.0 / 7.0));
        assert_eq!(LinkStats::default().median_ms(), None);
        assert_eq!(LinkStats::default().loss(), 0.0);
    }

    #[test]
    fn reads_meta() {
        let body = r#"{"hostname":"speed.cloudflare.com","clientIp":"203.0.113.7","asn":45899,"asOrganization":"VNPT Corp","colo":"HKG","country":"VN"}"#;
        let isp = parse_meta(body).unwrap();
        assert_eq!((isp.asn, isp.colo.as_str(), isp.name().as_str()), (45899, "HKG", "VNPT"));
        assert_eq!(parse_meta(r#"{"asn":45899}"#).unwrap().name(), "VNPT");
        // As speed.cloudflare.com answers today.
        let body = r#"{"hostname":"speed.cloudflare.com","httpProtocol":"HTTP/1.1","asn":45899,"asOrganization":"Vietnam Posts and Telecommunications Group","country":"VN","colo":{"iata":"HKG","lat":22.308901,"lon":113.915001,"cca2":"HK"}}"#;
        let isp = parse_meta(body).unwrap();
        assert_eq!((isp.asn, isp.colo.as_str(), isp.name().as_str()), (45899, "HKG", "VNPT"));
        assert_eq!(parse_meta(r#"{"asn":64500}"#).unwrap().name(), "AS64500");
        assert_eq!(parse_meta("{}"), None);
        assert_eq!(parse_meta("not json"), None);
    }

    #[test]
    fn reads_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncf-meta-asn: 7552\r\n\r\n{}";
        let r = parse_response(plain).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"{}"[..]));
        assert!(r.headers.contains("cf-meta-asn: 7552"));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(parse_response(chunked).unwrap().body, b"{\"a\":1}");
        assert!(parse_response(b"garbage").is_none());
    }

    #[test]
    fn short_isp_names() {
        assert_eq!(short_isp_name("Viettel Group"), "Viettel");
        assert_eq!(short_isp_name("Vietnam Posts and Telecommunications Group"), "VNPT");
        assert_eq!(short_isp_name("FPT Telecom Company"), "FPT Telecom");
        assert_eq!(short_isp_name("Cloudflare, Inc."), "Cloudflare");
        assert_eq!(short_isp_name("Comcast Cable Communications, LLC"), "Comcast Cable Communications");
    }

    #[test]
    fn finds_the_path_mtu() {
        let path = |mtu: u16| move |size: u16| Some(size <= mtu);
        assert_eq!(search_mtu(path(1500)), Some(1500));
        assert_eq!(search_mtu(path(1492)), Some(1492)); // PPPoE
        assert_eq!(search_mtu(path(1420)), Some(1420)); // WireGuard
        assert_eq!(search_mtu(path(576)), Some(576));
        assert_eq!(search_mtu(path(0)), None); // no answers at all
        // Stopped part way.
        let mut asked = 0;
        assert_eq!(search_mtu(|size| { asked += 1; (asked < 3).then_some(size <= 1400) }), None);
        assert_eq!(payload(40).len(), 40);
    }

    #[test]
    fn mbps() {
        let d = Transfer { bytes: 12_500_000, elapsed: Duration::from_secs(2) };
        assert!((d.mbps() - 50.0).abs() < 1e-9);
    }
}
