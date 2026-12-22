//! Local DNS stub: listens on loopback port 53 (UDP and TCP), answers from an
//! LRU cache, and forwards misses over the encrypted upstreams in a [`Pool`].
//!
//! When the upstream is slow or down, an answer that has just expired is
//! served instead (RFC 8767) and refreshed in the background, so sites the
//! user has visited keep opening through a short outage.

use crate::pool::Pool;
use common::DohProvider;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::{rdata::A, rdata::AAAA, rdata::SOA, DNSClass, Name, RData, Record, RecordType};
use lru::LruCache;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, oneshot};

const CACHE_SIZE: usize = 4096;
/// Never keep an answer longer than this, whatever its TTL says.
const MAX_TTL: u32 = 86_400;
/// Positive answers are cached at least this long, so names with very short
/// TTLs (5–10 s) are not asked upstream over and over. Clients still see the
/// original TTL counted down.
const MIN_TTL: u32 = 60;
/// TTL for negative answers that carry no SOA.
const NEGATIVE_TTL: u32 = 60;
/// Negative answers are never kept longer than this (RFC 2308 §5 suggests
/// one to three hours at most; shorter, since a name the user just created
/// should start working soon).
const MAX_NEGATIVE_TTL: u32 = 900;
/// How long past its TTL an answer may still be served when the upstream
/// cannot answer (RFC 8767 suggests one to three days).
const MAX_STALE: u32 = 86_400;
/// TTL given to a stale answer, so the client asks again soon.
const STALE_TTL: u32 = 30;
/// With a stale answer at hand, how long the upstream gets before it is used.
/// A healthy lookup is done well before this; RFC 8767 allows up to 1.8 s,
/// which on a shaky link is felt on every name of a page.
const STALE_AFTER: Duration = Duration::from_millis(400);

/// Runtime optimization toggles for the local DNS stub.
pub(crate) struct StubOptions {
    pub ecs_enabled: AtomicBool,
    pub prefer_ipv4: AtomicBool,
    /// Public IPv4 masked to /24 (`a.b.c.0`) in network byte order; 0 when unknown.
    pub ecs_subnet_v4: AtomicU32,
    pub route_epoch: std::sync::atomic::AtomicU64,
    pub route_table: std::sync::Mutex<Option<crate::split::SplitDnsTable>>,
}

impl StubOptions {
    fn new(ecs_enabled: bool, prefer_ipv4: bool) -> Self {
        Self {
            ecs_enabled: AtomicBool::new(ecs_enabled),
            prefer_ipv4: AtomicBool::new(prefer_ipv4),
            ecs_subnet_v4: AtomicU32::new(0),
            route_epoch: std::sync::atomic::AtomicU64::new(0),
            route_table: std::sync::Mutex::new(None),
        }
    }
}

/// Deduplicates concurrent upstream lookups for the same [`CacheKey`].
type InFlightMap = Mutex<HashMap<CacheKey, broadcast::Sender<Result<Message, String>>>>;

struct InFlightGuard<'a> {
    map: &'a InFlightMap,
    key: Option<CacheKey>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.map.lock().unwrap().remove(&key);
        }
    }
}

/// A running stub. Dropping it stops the listeners.
pub struct Stub {
    pub pool: Arc<Pool>,
    pub addrs: Vec<SocketAddr>,
    opts: Arc<StubOptions>,
    cache: Arc<Cache>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Stub {
    /// Binds every address in `addrs` (port 0 picks a free port) and serves
    /// them on a background runtime. Fails if any address cannot be bound.
    #[allow(dead_code)]
    pub fn start(pool: Pool, addrs: &[SocketAddr]) -> io::Result<Stub> {
        Self::start_with_options(pool, addrs, false, false)
    }

    pub fn start_with_options(
        pool: Pool,
        addrs: &[SocketAddr],
        ecs_enabled: bool,
        prefer_ipv4: bool,
    ) -> io::Result<Stub> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("hange-stub")
            .enable_all()
            .build()?;
        let pool = Arc::new(pool);
        let cache = Arc::new(Cache::new(CACHE_SIZE));
        let opts = Arc::new(StubOptions::new(ecs_enabled, prefer_ipv4));
        let inflight = Arc::new(InFlightMap::default());

        let mut bound = Vec::new();
        let mut sockets = Vec::new();
        for &addr in addrs {
            let (udp, tcp) = runtime.block_on(async {
                let udp = UdpSocket::bind(addr).await?;
                let tcp = TcpListener::bind(udp.local_addr()?).await?;
                Ok::<_, io::Error>((udp, tcp))
            })?;
            bound.push(udp.local_addr()?);
            sockets.push((udp, tcp));
        }

        let (stop, stopped) = oneshot::channel::<()>();
        let served = pool.clone();
        let cache_bg = cache.clone();
        let opts_bg = opts.clone();
        let thread = std::thread::Builder::new()
            .name("hange-stub".into())
            .spawn(move || {
                runtime.block_on(async move {
                    tokio::spawn(served.clone().keep_warm());
                    for (udp, tcp) in sockets {
                        tokio::spawn(serve_udp(
                            Arc::new(udp),
                            served.clone(),
                            cache_bg.clone(),
                            opts_bg.clone(),
                            inflight.clone(),
                        ));
                        tokio::spawn(serve_tcp(
                            tcp,
                            served.clone(),
                            cache_bg.clone(),
                            opts_bg.clone(),
                            inflight.clone(),
                        ));
                    }
                    let _ = stopped.await;
                });
                runtime.shutdown_timeout(Duration::from_millis(200));
            })?;

        Ok(Stub {
            pool,
            addrs: bound,
            opts,
            cache,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn set_options(&self, ecs_enabled: bool, prefer_ipv4: bool) {
        let prev_ecs = self.opts.ecs_enabled.swap(ecs_enabled, Ordering::Relaxed);
        let prev_v4 = self.opts.prefer_ipv4.swap(prefer_ipv4, Ordering::Relaxed);
        self.pool.set_ecs_enabled(ecs_enabled);
        if prev_ecs != ecs_enabled || prev_v4 != prefer_ipv4 {
            self.cache.clear();
        }
    }

    /// Sets the public address whose /24 goes out as EDNS Client Subnet. The
    /// app looks it up over TLS; the stub never asks in plaintext. When the
    /// network changes, cached answers were picked for the old location, so
    /// they are dropped.
    pub fn set_ecs_ip(&self, ip: Option<Ipv4Addr>) {
        let masked = ip.map_or(0, mask_v4_24);
        let before = self.opts.ecs_subnet_v4.swap(masked, Ordering::Relaxed);
        if before != masked && self.opts.ecs_enabled.load(Ordering::Relaxed) {
            self.cache.clear();
        }
    }

    pub fn set_route_table(&self, table: crate::split::SplitDnsTable) {
        self.opts.route_epoch.store(table.route_epoch, Ordering::Relaxed);
        *self.opts.route_table.lock().unwrap() = Some(table);
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    pool: Arc<Pool>,
    cache: Arc<Cache>,
    opts: Arc<StubOptions>,
    inflight: Arc<InFlightMap>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let packet = buf[..len].to_vec();
        let (socket, pool, cache, opts, inflight) = (
            socket.clone(),
            pool.clone(),
            cache.clone(),
            opts.clone(),
            inflight.clone(),
        );
        tokio::spawn(async move {
            if let Some(reply) = handle(&packet, &pool, &cache, &opts, &inflight, true).await {
                let _ = socket.send_to(&reply, peer).await;
            }
        });
    }
}

async fn serve_tcp(
    listener: TcpListener,
    pool: Arc<Pool>,
    cache: Arc<Cache>,
    opts: Arc<StubOptions>,
    inflight: Arc<InFlightMap>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let (pool, cache, opts, inflight) =
            (pool.clone(), cache.clone(), opts.clone(), inflight.clone());
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                serve_tcp_conn(stream, &pool, &cache, &opts, &inflight),
            )
            .await;
        });
    }
}

async fn serve_tcp_conn(
    mut stream: TcpStream,
    pool: &Arc<Pool>,
    cache: &Arc<Cache>,
    opts: &Arc<StubOptions>,
    inflight: &Arc<InFlightMap>,
) -> io::Result<()> {
    loop {
        let len = stream.read_u16().await? as usize;
        let mut packet = vec![0u8; len];
        stream.read_exact(&mut packet).await?;
        let Some(reply) = handle(&packet, pool, cache, opts, inflight, false).await else {
            return Ok(());
        };
        stream.write_u16(reply.len() as u16).await?;
        stream.write_all(&reply).await?;
    }
}

#[inline]
fn mask_v4_24(ip: Ipv4Addr) -> u32 {
    u32::from(ip) & 0xFFFF_FF00
}

fn attach_ecs(query: &Message, pool: &Pool, opts: &StubOptions) -> Message {
    if !opts.ecs_enabled.load(Ordering::Relaxed)
        // Only Google uses ECS; every other provider drops it or keeps
        // it out on privacy grounds, so it would only leak the subnet.
        || pool.current_provider() != DohProvider::Google
    {
        return query.clone();
    }
    let raw_subnet = opts.ecs_subnet_v4.load(Ordering::Relaxed);
    if raw_subnet == 0 {
        return query.clone();
    }
    let mut out = query.clone();
    let edns = out.edns.get_or_insert_with(Edns::new);
    if edns.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet).is_none() {
        edns.options_mut().insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::from(raw_subnet)),
            24,
            0,
        )));
    }
    out
}

/// Resolves an uncached query upstream, coalescing concurrent identical lookups
/// (singleflight) so bursty page loads only send one DoH request per name.
async fn resolve_upstream(
    key: Option<CacheKey>,
    query: Message,
    pool: Arc<Pool>,
    cache: Arc<Cache>,
    opts: Arc<StubOptions>,
    inflight: Arc<InFlightMap>,
) -> Result<Message, String> {
    if let Some(ref k) = key {
        let maybe_rx = {
            let mut map = inflight.lock().unwrap();
            if let Some(tx) = map.get(k) {
                Some(tx.subscribe())
            } else {
                let (tx, _) = broadcast::channel(1);
                map.insert(k.clone(), tx);
                None
            }
        };
        if let Some(mut rx) = maybe_rx {
            match rx.recv().await {
                Ok(res) => return res,
                // The leading lookup went away without an answer (its task
                // was cancelled): ask on our own rather than fail.
                Err(_) => {
                    let upstream_query = attach_ecs(&query, &pool, &opts);
                    return pool.query(&upstream_query).await.map(|(answer, _)| answer);
                }
            }
        }
    }

    let _guard = key.as_ref().map(|k| InFlightGuard {
        map: &inflight,
        key: Some(k.clone()),
    });

    let upstream_query = attach_ecs(&query, &pool, &opts);
    let res = pool.query(&upstream_query).await.map(|(answer, _)| answer);
    if let (Ok(answer), Some(k)) = (&res, &key) {
        cache.put(k.clone(), answer, crate::split::Route::Public);
    }
    // Leave the map and answer the waiters under one lock, so no query can
    // join after the answer went out and then wait for nothing.
    if let Some(ref k) = key {
        if let Some(tx) = inflight.lock().unwrap().remove(k) {
            let _ = tx.send(res.clone());
        }
    }
    res
}

/// Whether the host an AAAA `query` asks for also has an IPv4 address. Apps
/// ask for both at once, so this usually joins the A lookup already running
/// or finds its answer in the cache. A lookup that fails counts as yes: the
/// AAAA lookup would go the same way.
async fn has_ipv4(
    query: &Message,
    pool: &Arc<Pool>,
    cache: &Arc<Cache>,
    opts: &Arc<StubOptions>,
    inflight: &Arc<InFlightMap>,
) -> bool {
    let mut ask = query.clone();
    ask.queries[0].query_type = RecordType::A;
    let key = CacheKey::of(&ask, opts.route_epoch.load(Ordering::Relaxed));
    let has_a = |m: &Message| m.answers.iter().any(|r| matches!(r.data, RData::A(_)));
    if let Some((cached, _)) = key.as_ref().and_then(|k| cache.get(k)) {
        return has_a(&cached);
    }
    let stale = key.as_ref().and_then(|k| cache.get_stale(k));
    let lookup = tokio::spawn(resolve_upstream(
        key,
        ask,
        pool.clone(),
        cache.clone(),
        opts.clone(),
        inflight.clone(),
    ));
    let result = match stale {
        Some(_) => tokio::time::timeout(STALE_AFTER, lookup).await.ok(),
        None => Some(lookup.await),
    };
    match (result, stale) {
        (Some(Ok(Ok(answer))), _) => has_a(&answer),
        (_, Some(stale)) => has_a(&stale),
        _ => true,
    }
}

fn empty_aaaa_response(query: &Message) -> Message {
    let mut resp = Message::response(query.metadata.id, OpCode::Query);
    resp.metadata.recursion_desired = query.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.queries = query.queries.clone();
    resp
}

/// The answer to a blocked name: `0.0.0.0` for A, `::` for AAAA, and no
/// records for any other type, so the asking app gives up at once.
fn blocked_response(query: &Message) -> Message {
    let mut resp = empty_aaaa_response(query);
    let q = &query.queries[0];
    let ttl = crate::blocklist::BLOCKED_TTL;
    match q.query_type {
        RecordType::A => resp.answers.push(Record::from_rdata(q.name.clone(), ttl, RData::A(A::new(0, 0, 0, 0)))),
        RecordType::AAAA => {
            resp.answers.push(Record::from_rdata(q.name.clone(), ttl, RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 0))))
        }
        _ => {}
    }
    resp
}

/// TTL of the SOA added to a LAN or mesh NXDOMAIN that came without one.
const LOCAL_NEGATIVE_TTL: u32 = 5;

/// Longest a LAN or mesh answer is kept. Those resolvers are close and
/// cheap to ask, and a peer that leaves or a DHCP lease that moves should
/// show within a minute, not five.
const LOCAL_MAX_TTL: u32 = 60;

/// Gives an NXDOMAIN (or empty answer) with no SOA one whose TTL and
/// minimum are [`LOCAL_NEGATIVE_TTL`]: without it Windows caches the
/// negative answer for its own default, up to 15 minutes, so one slow
/// moment of the LAN resolver would hide the name for that long.
fn add_short_negative_soa(answer: &mut Message) {
    let negative = answer.metadata.response_code == ResponseCode::NXDomain
        || (answer.metadata.response_code == ResponseCode::NoError && answer.answers.is_empty());
    if !negative || answer.authorities.iter().any(|r| r.record_type() == RecordType::SOA) {
        return;
    }
    let Some(q) = answer.queries.first() else {
        return;
    };
    let zone = q.name.clone();
    let soa = SOA::new(zone.clone(), Name::root(), 0, 0, 0, 0, LOCAL_NEGATIVE_TTL);
    answer
        .authorities
        .push(Record::from_rdata(zone, LOCAL_NEGATIVE_TTL, RData::SOA(soa)));
}

/// Answers one wire-format query. `None` drops packets that are not queries.
async fn handle(
    packet: &[u8],
    pool: &Arc<Pool>,
    cache: &Arc<Cache>,
    opts: &Arc<StubOptions>,
    inflight: &Arc<InFlightMap>,
    udp: bool,
) -> Option<Vec<u8>> {
    let query = Message::from_vec(packet).ok()?;
    if query.metadata.message_type != MessageType::Query {
        return None;
    }

    let route = opts
        .route_table
        .lock()
        .unwrap()
        .as_ref()
        .map(|t| t.classify(&query.queries.first().map(|q| q.name.to_ascii()).unwrap_or_default()))
        .unwrap_or(crate::split::Route::Public);
    // Ad and malware blocking (HaGeZi lists), public names only, before the
    // cache so a list change takes effect at once.
    if route == crate::split::Route::Public && query.queries.len() == 1 {
        let name = query.queries[0].name.to_ascii();
        if crate::blocklist::check(&name) {
            return blocked_response(&query).to_vec().ok();
        }
    }

    // IPv6 stall guard: with Prefer IPv4 on, a public host that has IPv4
    // gets no AAAA. One that has only IPv6 keeps it, or it would not open.
    if opts.prefer_ipv4.load(Ordering::Relaxed)
        && route == crate::split::Route::Public
        && query.queries.len() == 1
        && query.queries[0].query_type == RecordType::AAAA
    {
        let name = query.queries[0].name.to_ascii();
        if !name.eq_ignore_ascii_case("localhost.")
            && !name.to_ascii_lowercase().ends_with(".local.")
            && has_ipv4(&query, pool, cache, opts, inflight).await
        {
            let resp = empty_aaaa_response(&query);
            return resp.to_vec().ok();
        }
    }

    let epoch = opts.route_epoch.load(Ordering::Relaxed);
    let key = CacheKey::of(&query, epoch);
    let answer = match key.as_ref().and_then(|k| cache.get(k)) {
        Some((mut cached, needs_refresh)) => {
            if needs_refresh && crate::split::refresh_via_pool(route) {
                if let Some(k) = key.clone() {
                    let already = inflight.lock().unwrap().contains_key(&k);
                    if !already {
                        tokio::spawn(resolve_upstream(
                            Some(k),
                            query.clone(),
                            pool.clone(),
                            cache.clone(),
                            opts.clone(),
                            inflight.clone(),
                        ));
                    }
                }
            }
            cached.metadata.id = query.metadata.id;
            cached
        }
        None => {
            let stale = if route.is_non_public() {
                None
            } else {
                key.as_ref().and_then(|k| cache.get_stale(k))
            };
            // Localhost synthesis.
            if route == crate::split::Route::Localhost {
                let mut resp = Message::response(query.metadata.id, OpCode::Query);
                resp.metadata.recursion_desired = query.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.queries = query.queries.clone();
                if query.queries.len() == 1 {
                    let qt = query.queries[0].query_type;
                    if qt == RecordType::A {
                        resp.answers.push(Record::from_rdata(
                            query.queries[0].name.clone(),
                            60,
                            RData::A(A::new(127, 0, 0, 1)),
                        ));
                    } else if qt == RecordType::AAAA {
                        resp.answers.push(Record::from_rdata(
                            query.queries[0].name.clone(),
                            60,
                            RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 1)),
                        ));
                    }
                }
                resp
            } else if route == crate::split::Route::LocalNx {
                let mut fail = Message::error_msg(query.metadata.id, query.metadata.op_code, ResponseCode::NXDomain);
                fail.queries = query.queries.clone();
                fail
            } else if route != crate::split::Route::Public {
                let table = opts.route_table.lock().unwrap().clone();
                let resolvers: Vec<String> = table
                    .as_ref()
                    .map(|t| match route {
                        crate::split::Route::Lan => t.lan_resolvers.clone(),
                        crate::split::Route::NetBird => t.netbird_resolvers.clone(),
                        crate::split::Route::Tailscale => t.tailscale_resolvers.clone(),
                        _ => Vec::new(),
                    })
                    .unwrap_or_default();
                let stripped = crate::split::strip_ecs(&query);
                let budget = crate::split::route_budget(route);
                let mut answer = if !resolvers.is_empty() {
                    let stripped = stripped.clone();
                    let fwd = tokio::task::spawn_blocking(move || {
                        crate::split::forward_udp_any(&resolvers, &stripped, budget)
                    });
                    let outcome = match tokio::time::timeout(Duration::from_millis(budget), fwd).await {
                        Ok(Ok(res)) => res,
                        Ok(Err(_)) => crate::split::ForwardOutcome::Unreachable,
                        Err(_) => crate::split::ForwardOutcome::Timeout,
                    };
                    match outcome {
                        crate::split::ForwardOutcome::Response(m) => m,
                        crate::split::ForwardOutcome::Timeout => {
                            let code = crate::split::failure_code(route, true, true, false);
                            let mut fail = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
                            fail.queries = query.queries.clone();
                            fail
                        }
                        crate::split::ForwardOutcome::Unreachable => {
                            let code = crate::split::failure_code(route, true, false, false);
                            let mut fail = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
                            fail.queries = query.queries.clone();
                            fail
                        }
                    }
                } else {
                    let code = crate::split::failure_code(route, false, true, false);
                    let mut fail = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
                    fail.queries = query.queries.clone();
                    fail
                };
                // Convert upstream SERVFAIL/REFUSED on LAN and mesh routes.
                let rc = answer.metadata.response_code;
                let new_rc = crate::split::map_upstream_rcode(route, rc);
                if new_rc != rc {
                    answer.metadata.response_code = new_rc;
                }
                add_short_negative_soa(&mut answer);
                answer.metadata.id = query.metadata.id;
                if let Some(k) = key.clone() {
                    cache.put(k, &answer, route);
                }
                answer
            } else {
                let ask = tokio::spawn(resolve_upstream(
                    key.clone(),
                    query.clone(),
                    pool.clone(),
                    cache.clone(),
                    opts.clone(),
                    inflight.clone(),
                ));
                let result = match stale {
                    Some(_) => tokio::time::timeout(STALE_AFTER, ask).await.ok(),
                    None => Some(ask.await),
                };
                match (result, stale) {
                    (Some(Ok(Ok(mut answer))), _) => {
                        answer.metadata.id = query.metadata.id;
                        answer
                    }
                    (_, Some(mut stale)) => {
                        stale.metadata.id = query.metadata.id;
                        stale
                    }
                    _ => {
                        let mut fail = Message::error_msg(
                            query.metadata.id,
                            query.metadata.op_code,
                            ResponseCode::ServFail,
                        );
                        fail.queries = query.queries.clone();
                        fail
                    }
                }
            }
        }
    };
    let mut answer = answer;
    // An ad host hidden behind a name of the site itself (CNAME cloaking).
    if route == crate::split::Route::Public && query.queries.len() == 1 {
        let name = query.queries[0].name.to_ascii();
        let targets = answer.answers.iter().filter_map(|r| match &r.data {
            RData::CNAME(target) => Some(target.0.to_ascii()),
            _ => None,
        });
        if crate::blocklist::check_targets(&name, targets) {
            return blocked_response(&query).to_vec().ok();
        }
    }
    fit_edns(&mut answer, &query);
    let mut bytes = answer.to_vec().ok()?;
    if udp && bytes.len() > query.max_payload() as usize {
        bytes = answer.truncate().to_vec().ok()?;
    }
    Some(bytes)
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: Name,
    record_type: RecordType,
    class: DNSClass,
    dnssec_ok: bool,
    route_epoch: u64,
}

impl CacheKey {
    /// Only plain single-question queries are cached.
    fn of(query: &Message, route_epoch: u64) -> Option<CacheKey> {
        let [q] = query.queries.as_slice() else {
            return None;
        };
        Some(CacheKey {
            name: q.name.to_lowercase(),
            record_type: q.query_type,
            class: q.query_class,
            dnssec_ok: query.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            route_epoch,
        })
    }
}

struct Entry {
    answer: Message,
    stored: Instant,
    ttl: u32,
}

struct Cache(Mutex<LruCache<CacheKey, Entry>>);

impl Cache {
    fn new(size: usize) -> Self {
        Cache(Mutex::new(LruCache::new(NonZeroUsize::new(size).unwrap())))
    }

    /// The cached answer with every TTL counted down by its age, plus whether
    /// it is near expiry and should be refreshed in the background.
    fn get(&self, key: &CacheKey) -> Option<(Message, bool)> {
        let mut cache = self.0.lock().unwrap();
        let entry = cache.get(key)?;
        let age = entry.stored.elapsed().as_secs().min(u32::MAX as u64) as u32;
        if age >= entry.ttl {
            return None;
        }
        let needs_refresh = age >= entry.ttl.saturating_mul(5) / 6;
        let msg = with_ttl(&entry.answer, |ttl| ttl.saturating_sub(age).max(1));
        Some((msg, needs_refresh))
    }

    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    /// An expired answer still within [`MAX_STALE`], with a short TTL.
    fn get_stale(&self, key: &CacheKey) -> Option<Message> {
        let mut cache = self.0.lock().unwrap();
        let entry = cache.get(key)?;
        let age = entry.stored.elapsed().as_secs().min(u32::MAX as u64) as u32;
        if age > entry.ttl.saturating_add(MAX_STALE) {
            cache.pop(key);
            return None;
        }
        Some(with_ttl(&entry.answer, |_| STALE_TTL))
    }

    fn put(&self, key: CacheKey, answer: &Message, route: crate::split::Route) {
        let Some(ttl) = cache_ttl(route, answer) else { return };
        self.0.lock().unwrap().put(
            key,
            Entry {
                answer: answer.clone(),
                stored: Instant::now(),
                ttl,
            },
        );
    }
}

/// `answer` with every record's TTL mapped by `ttl`.
fn with_ttl(answer: &Message, ttl: impl Fn(u32) -> u32) -> Message {
    let mut answer = answer.clone();
    for record in answer
        .answers
        .iter_mut()
        .chain(&mut answer.authorities)
        .chain(&mut answer.additionals)
    {
        record.ttl = ttl(record.ttl);
    }
    answer
}

/// How long `answer` may be cached: the lowest record TTL for a positive
/// answer, the SOA minimum for a negative one. `None` means don't cache.
pub fn cache_ttl(route: crate::split::Route, answer: &Message) -> Option<u32> {
    if answer.metadata.truncation {
        return None;
    }
    let is_public = matches!(route, crate::split::Route::Public);
    if answer.metadata.response_code == ResponseCode::ServFail {
        return None;
    }
    let ttl = match answer.metadata.response_code {
        ResponseCode::NoError if !answer.answers.is_empty() => {
            let min_ttl = answer.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
            if is_public {
                match min_ttl {
                    0 => 0,
                    t => t.max(MIN_TTL).min(MAX_TTL),
                }
            } else {
                match min_ttl {
                    0 => 0,
                    t => t.clamp(5, LOCAL_MAX_TTL),
                }
            }
        }
        ResponseCode::NoError | ResponseCode::NXDomain => {
            if is_public {
                negative_ttl(answer)
            } else {
                5
            }
        }
        _ => return None,
    };
    (ttl > 0).then_some(ttl)
}

/// RFC 2308 §5: a negative answer lives for the lesser of the SOA record's
/// own TTL and its MINIMUM field, capped at [`MAX_NEGATIVE_TTL`].
fn negative_ttl(answer: &Message) -> u32 {
    answer
        .authorities
        .iter()
        .find_map(|r| match &r.data {
            RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
            _ => None,
        })
        .unwrap_or(NEGATIVE_TTL)
        .min(MAX_NEGATIVE_TTL)
}

/// Fits the EDNS section of `answer` to what the client sent (RFC 6891
/// §7): no OPT record unless the query had one, and never the upstream's
/// Client Subnet option, which is about the stub's request, not the
/// client's.
fn fit_edns(answer: &mut Message, query: &Message) {
    match (&query.edns, answer.edns.as_mut()) {
        (None, _) => answer.edns = None,
        (Some(_), Some(edns)) => {
            edns.options_mut().options.retain(|opt| !matches!(opt, (_, EdnsOption::Subnet(_))));
        }
        (Some(_), None) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::Choice;
    use crate::upstream::Upstream;
    use common::DohProvider;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::{rdata::A, RData, Record};
    use std::str::FromStr;

    fn query(name: &str) -> Message {
        let mut q = Message::query();
        q.metadata.id = 42;
        q.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        q
    }

    fn with_soa(ttl: u32, minimum: u32) -> Message {
        use hickory_proto::rr::rdata::SOA;
        let mut m = query("missing.example.");
        m.metadata.message_type = MessageType::Response;
        m.metadata.response_code = ResponseCode::NXDomain;
        let n = Name::from_str("example.").unwrap();
        m.authorities.push(Record::from_rdata(n.clone(), ttl, RData::SOA(SOA::new(n.clone(), n, 1, 7200, 900, 1209600, minimum))));
        m
    }

    #[test]
    fn blocked_answers_are_null_addresses_or_empty() {
        let typed = |t: RecordType| {
            let mut q = Message::query();
            q.metadata.id = 5;
            q.add_query(Query::query(Name::from_str("ads.example.com.").unwrap(), t));
            blocked_response(&q)
        };
        let a = typed(RecordType::A);
        assert_eq!(a.metadata.id, 5);
        assert_eq!(a.metadata.response_code, ResponseCode::NoError);
        assert_eq!(a.answers[0].data, RData::A(A::new(0, 0, 0, 0)));
        let aaaa = typed(RecordType::AAAA);
        assert_eq!(aaaa.answers[0].data, RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 0)));
        let https = typed(RecordType::HTTPS);
        assert!(https.answers.is_empty());
        assert_eq!(https.metadata.response_code, ResponseCode::NoError);
    }

    #[test]
    fn negative_ttl_is_lesser_of_soa_ttl_and_minimum_capped() {
        assert_eq!(negative_ttl(&with_soa(3600, 300)), 300);
        assert_eq!(negative_ttl(&with_soa(60, 3600)), 60);
        assert_eq!(negative_ttl(&with_soa(86400, 86400)), MAX_NEGATIVE_TTL);
        assert_eq!(negative_ttl(&query("x.example.")), NEGATIVE_TTL);
    }

    #[test]
    fn edns_fits_the_client() {
        let subnet = || EdnsOption::Subnet(ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24, 24));
        let mut upstream = query("a.example.");
        upstream.edns.get_or_insert_with(Edns::new).options_mut().insert(subnet());

        // Client sent no OPT: none comes back.
        let mut answer = upstream.clone();
        fit_edns(&mut answer, &query("a.example."));
        assert!(answer.edns.is_none());

        // Client sent OPT: it stays, without the upstream's ECS option.
        let mut client = query("a.example.");
        client.edns = Some(Edns::new());
        let mut answer = upstream.clone();
        fit_edns(&mut answer, &client);
        let edns = answer.edns.expect("OPT kept");
        assert!(edns.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet).is_none());
    }

    fn answer(name: &str, ttl: u32) -> Message {
        let mut a = Message::response(7, OpCode::Query);
        a.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        a.answers.push(Record::from_rdata(
            Name::from_str(name).unwrap(),
            ttl,
            RData::A(A::new(1, 2, 3, 4)),
        ));
        a
    }

    /// Listener plumbing over UDP and TCP, with an upstream that refuses:
    /// the client gets SERVFAIL for its own id and question, quickly.
    #[test]
    fn unreachable_upstream_answers_servfail() {
        let dead = || {
            Arc::new(Upstream::with_addrs(
                DohProvider::Cloudflare,
                vec!["127.0.0.1:1".parse().unwrap()],
            ))
        };
        let pool = Pool::from_upstreams([dead(), dead()], false);
        let stub = Stub::start(pool, &["127.0.0.1:0".parse().unwrap()]).unwrap();
        let addr = stub.addrs[0];
        let q = query("discord.com.");
        let bytes = q.to_vec().unwrap();

        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        udp.send_to(&bytes, addr).unwrap();
        let mut buf = [0u8; 512];
        let len = udp.recv(&mut buf).unwrap();
        let reply = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(reply.metadata.id, 42);
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(reply.queries, q.queries);

        use std::io::{Read, Write};
        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.write_all(&(bytes.len() as u16).to_be_bytes()).unwrap();
        tcp.write_all(&bytes).unwrap();
        let mut len = [0u8; 2];
        tcp.read_exact(&mut len).unwrap();
        let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
        tcp.read_exact(&mut reply).unwrap();
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
    }

    #[test]
    fn cache_key_ignores_case_and_id() {
        let a = CacheKey::of(&query("Discord.COM."), 0).unwrap();
        let mut other = query("discord.com.");
        other.metadata.id = 9;
        assert!(a == CacheKey::of(&other, 0).unwrap());
    }

    #[test]
    fn cache_returns_answer_until_ttl() {
        let cache = Cache::new(8);
        let key = CacheKey::of(&query("Discord.COM."), 0).unwrap();
        cache.put(key.clone(), &answer("discord.com.", 300), crate::split::Route::Public);
        let (hit, needs_refresh) = cache.get(&key).unwrap();
        assert_eq!(hit.answers[0].ttl, 300);
        assert!(!needs_refresh);

        let zero = CacheKey::of(&query("zero.example."), 0).unwrap();
        cache.put(zero.clone(), &answer("zero.example.", 0), crate::split::Route::Public);
        assert!(cache.get(&zero).is_none());
    }

    #[test]
    fn expired_answer_is_served_stale() {
        let cache = Cache::new(8);
        let key = CacheKey::of(&query("Discord.COM."), 0).unwrap();
        cache.0.lock().unwrap().put(
            key.clone(),
            Entry {
                answer: answer("discord.com.", 60),
                stored: Instant::now() - Duration::from_secs(120),
                ttl: 60,
            },
        );
        assert!(cache.get(&key).is_none());
        assert_eq!(cache.get_stale(&key).unwrap().answers[0].ttl, STALE_TTL);
    }

    #[test]
    fn negative_and_failed_answers() {
        let mut nx = Message::response(1, OpCode::Query);
        nx.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(cache_ttl(crate::split::Route::Public, &nx), Some(NEGATIVE_TTL));

        let mut fail = Message::response(1, OpCode::Query);
        fail.metadata.response_code = ResponseCode::ServFail;
        assert_eq!(cache_ttl(crate::split::Route::Public, &fail), None);

        assert_eq!(
            cache_ttl(crate::split::Route::Public, &answer("big.example.", 10 * MAX_TTL)),
            Some(MAX_TTL)
        );
        assert_eq!(cache_ttl(crate::split::Route::Public, &answer("short.example.", 5)), Some(MIN_TTL));
    }

    #[test]
    fn ecs_subnet_masked_to_24_and_skipped_for_cloudflare() {
        let opts = StubOptions::new(true, false);
        opts.ecs_subnet_v4
            .store(mask_v4_24("113.161.82.45".parse().unwrap()), Ordering::Relaxed);

        let q = query("www.themoviedb.org.");

        let google_pool = Pool::new_with_ecs(Choice::Fixed(DohProvider::Google), true);
        let q_google = attach_ecs(&q, &google_pool, &opts);
        let subnet = q_google
            .edns
            .as_ref()
            .and_then(|e| e.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet));
        assert!(subnet.is_some());
        if let Some(EdnsOption::Subnet(cs)) = subnet {
            assert_eq!(cs.addr(), IpAddr::V4("113.161.82.0".parse().unwrap()));
            assert_eq!(cs.source_prefix(), 24);
        }

        let cf_pool = Pool::new_with_ecs(Choice::Fixed(DohProvider::Cloudflare), true);
        let q_cf = attach_ecs(&q, &cf_pool, &opts);
        assert!(q_cf.edns.is_none());
    }

    #[test]
    fn local_failures_carry_a_short_soa() {
        let q = query("printer.lan.");
        let mut nx = Message::error_msg(q.metadata.id, q.metadata.op_code, ResponseCode::NXDomain);
        nx.queries = q.queries.clone();
        add_short_negative_soa(&mut nx);
        assert_eq!(nx.authorities.len(), 1);
        assert_eq!(nx.authorities[0].ttl, LOCAL_NEGATIVE_TTL);
        assert_eq!(negative_ttl(&nx), LOCAL_NEGATIVE_TTL);
        // An SOA from the LAN resolver itself is kept as it is.
        add_short_negative_soa(&mut nx);
        assert_eq!(nx.authorities.len(), 1);
        // A positive answer gets none.
        let mut ok = answer("printer.lan.", 60);
        add_short_negative_soa(&mut ok);
        assert!(ok.authorities.is_empty());
    }

    #[test]
    fn cache_ttl_non_public_clamps_long_to_a_minute() {
        for route in [crate::split::Route::Lan, crate::split::Route::NetBird, crate::split::Route::Tailscale] {
            assert_eq!(cache_ttl(route, &answer("big.example.", 86400)), Some(LOCAL_MAX_TTL));
            assert_eq!(LOCAL_MAX_TTL, 60);
        }
    }

    #[test]
    fn cache_ttl_non_public_raises_short_to_5() {
        for route in [crate::split::Route::Lan, crate::split::Route::NetBird, crate::split::Route::Tailscale] {
            assert_eq!(cache_ttl(route, &answer("short.example.", 3)), Some(5));
        }
    }

    #[test]
    fn cache_ttl_non_public_negative_is_5() {
        for route in [crate::split::Route::Lan, crate::split::Route::NetBird, crate::split::Route::Tailscale] {
            let mut nx = Message::response(1, OpCode::Query);
            nx.metadata.response_code = ResponseCode::NXDomain;
            assert_eq!(cache_ttl(route, &nx), Some(5));
        }
    }

    #[test]
    fn cache_ttl_non_public_zero_ttl_is_none() {
        for route in [crate::split::Route::Lan, crate::split::Route::NetBird, crate::split::Route::Tailscale] {
            assert_eq!(cache_ttl(route, &answer("zero.example.", 0)), None);
        }
    }

    fn dead_pool() -> Arc<Pool> {
        let dead = || Arc::new(Upstream::with_addrs(DohProvider::Google, vec!["127.0.0.1:1".parse().unwrap()]));
        Arc::new(Pool::from_upstreams([dead(), dead()], false))
    }

    /// Answers `q` with `cached` in the cache and no upstream to ask.
    async fn handled(q: &Message, prefer_ipv4: bool, cached: &[(RecordType, Message)]) -> Message {
        let cache = Arc::new(Cache::new(8));
        for (kind, m) in cached {
            let mut of = q.clone();
            of.queries[0].query_type = *kind;
            cache.put(CacheKey::of(&of, 0).unwrap(), m, crate::split::Route::Public);
        }
        let opts = Arc::new(StubOptions::new(false, prefer_ipv4));
        let bytes = q.to_vec().unwrap();
        let reply = handle(&bytes, &dead_pool(), &cache, &opts, &Arc::new(InFlightMap::default()), true).await;
        Message::from_vec(&reply.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn prefer_ipv4_keeps_ipv6_only_hosts() {
        let name = Name::from_str("v6only.example.").unwrap();
        let mut q = Message::query();
        q.add_query(Query::query(name.clone(), RecordType::AAAA));
        let v6 = RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let mut aaaa = Message::response(1, OpCode::Query);
        aaaa.answers.push(Record::from_rdata(name, 300, v6.clone()));
        let mut no_a = Message::response(1, OpCode::Query);
        no_a.metadata.response_code = ResponseCode::NoError;

        let only_v6 = handled(&q, true, &[(RecordType::A, no_a), (RecordType::AAAA, aaaa.clone())]).await;
        assert_eq!(only_v6.answers[0].data, v6);
        let both = [(RecordType::A, answer("v6only.example.", 300)), (RecordType::AAAA, aaaa)];
        assert!(handled(&q, true, &both).await.answers.is_empty());
        assert_eq!(handled(&q, false, &both).await.answers[0].data, v6);
    }

    #[tokio::test]
    async fn prefer_ipv4_suppresses_public_aaaa_without_upstream() {
        let dead = || {
            Arc::new(Upstream::with_addrs(
                DohProvider::Google,
                vec!["127.0.0.1:1".parse().unwrap()],
            ))
        };
        let pool = Arc::new(Pool::from_upstreams([dead(), dead()], false));
        let cache = Arc::new(Cache::new(8));
        let opts = Arc::new(StubOptions::new(false, true));
        let inflight = Arc::new(InFlightMap::default());

        let mut q = Message::query();
        q.metadata.id = 99;
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(
            Name::from_str("www.themoviedb.org.").unwrap(),
            RecordType::AAAA,
        ));
        let bytes = q.to_vec().unwrap();
        let reply_bytes = handle(&bytes, &pool, &cache, &opts, &inflight, true)
            .await
            .unwrap();
        let reply = Message::from_vec(&reply_bytes).unwrap();
        assert_eq!(reply.metadata.id, 99);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.answers.is_empty());
    }
}







