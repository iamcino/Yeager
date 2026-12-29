//! `hange` — discovery engine.
//!
//! Hange is the "scientist" from the Technical Design Document: it resolves
//! names over an encrypted channel and points the whole system at it so that
//! plaintext DNS no longer leaks.
//!
//! The preferred path is a local stub on `127.0.0.1:53` that answers from an
//! LRU cache and forwards over whichever route of DNS over HTTP/3 or HTTP/2
//! answers fastest, to the chosen provider or, in Auto mode, to the faster of
//! Cloudflare and Google. Each
//! adapter lists the stub first and the provider's resolvers, with Windows'
//! own DoH forced on, after it, so a dead stub degrades to Windows DoH rather
//! than plaintext. If port 53 is taken, or the stub is switched off, only
//! Windows DoH is used.

pub mod blocklist;
pub mod detect;
pub mod http3;
pub mod portal;
pub mod rule;
pub mod split;
pub mod system;
mod pool;
mod stub;
mod upstream;

pub use pool::{Choice, PoolStatus, AUTO_PROVIDERS};
pub use upstream::{Stat, Transport};

use common::doh::CustomDoh;
use common::{DohProvider, Error, Result};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;
use std::sync::Arc;
use stub::Stub;
use upstream::Upstream;

/// What [`enable`] set up.
pub struct Applied {
    /// Adapters now resolving through Yeager.
    pub interfaces: Vec<String>,
    /// Whether the local HTTP/3 stub is in front (otherwise Windows DoH only).
    pub stub: bool,
}

struct Active {
    stub: Option<Stub>,
    provider: DohProvider,
    local: Vec<String>,
}

static SPLIT_TICK_CONFIG: Mutex<Option<system::ApplyConfig>> = Mutex::new(None);
static SPLIT_TICK_STOP: Mutex<Option<std::sync::mpsc::Sender<Wake>>> = Mutex::new(None);
static SPLIT_TICK_THREAD: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);
static GUARD_STOP: Mutex<Option<std::sync::mpsc::Sender<Wake>>> = Mutex::new(None);
static GUARD_THREAD: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);

/// How often the ticks look again when nothing reports a change.
const TICK_EVERY: Duration = Duration::from_secs(30);
/// After Windows reports a network change, how long to let it settle
/// (DHCP, gateway, resolvers) before looking.
const CHANGE_SETTLE: Duration = Duration::from_secs(2);

/// What wakes a tick before [`TICK_EVERY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    Stop,
    NetworkChanged,
}

/// Waits for the next round of a tick. False when the tick should end.
fn tick_wait(rx: &std::sync::mpsc::Receiver<Wake>) -> bool {
    use std::sync::mpsc::RecvTimeoutError;
    match rx.recv_timeout(TICK_EVERY) {
        Ok(Wake::Stop) | Err(RecvTimeoutError::Disconnected) => false,
        Err(RecvTimeoutError::Timeout) => true,
        Ok(Wake::NetworkChanged) => {
            // Changes come in bursts: settle, then drop the rest.
            match rx.recv_timeout(CHANGE_SETTLE) {
                Ok(Wake::Stop) | Err(RecvTimeoutError::Disconnected) => return false,
                _ => {}
            }
            loop {
                match rx.try_recv() {
                    Ok(Wake::Stop) => return false,
                    Ok(Wake::NetworkChanged) => continue,
                    Err(std::sync::mpsc::TryRecvError::Empty) => return true,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return false,
                }
            }
        }
    }
}

/// Counts network changes, see [`network_generation`].
static NETWORK_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A number that moves whenever an IP address is added or removed: a network
/// joined, a cable plugged in, a VPN up. The first call starts the watch.
pub fn network_generation() -> u64 {
    system::watch_network(network_changed);
    NETWORK_GENERATION.load(std::sync::atomic::Ordering::Relaxed)
}

/// Called by Windows on any IP address change.
fn network_changed() {
    NETWORK_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    detect::forget_mesh_cache();
    blocklist::network_changed();
    for slot in [&SPLIT_TICK_STOP, &GUARD_STOP] {
        if let Some(tx) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.send(Wake::NetworkChanged);
        }
    }
}

/// Called when Windows signs out or shuts down: give every adapter its own
/// resolvers back, as quitting the app does.
fn session_ending() {
    disable();
}

/// Keeps adapters that join later (Wi-Fi after Ethernet, a USB tether, a
/// docking station) on Yeager's resolvers when Split DNS is not running:
/// otherwise they would resolve in plaintext until the next enable.
fn start_guard_tick() {
    stop_guard_tick();
    let (tx, rx) = std::sync::mpsc::channel::<Wake>();
    *GUARD_STOP.lock().unwrap() = Some(tx);
    let handle = std::thread::spawn(move || {
        while tick_wait(&rx) {
            keep_rule();
            if SPLIT_TICK_THREAD.lock().unwrap().is_some() {
                continue; // the split tick looks after the adapters
            }
            let current = active().as_ref().map(|a| (a.provider, a.local.clone()));
            if let Some((provider, local)) = current {
                let local: Vec<&str> = local.iter().map(String::as_str).collect();
                system::cover(provider, &local);
            }
        }
    });
    *GUARD_THREAD.lock().unwrap() = Some(handle);
}

/// Has Windows ask the stub alone while there is one, see [`rule`].
fn keep_rule() {
    // Held throughout: DNS must not be switched off between the look and
    // the write, or the rule would point at a stub that is gone.
    let active = active();
    let stub = active.as_ref().is_some_and(|a| a.stub.is_some());
    let local: Vec<&str> = active.iter().filter(|_| stub).flat_map(|a| &a.local).map(String::as_str).collect();
    rule::keep(&local);
}

fn stop_guard_tick() {
    if let Some(tx) = GUARD_STOP.lock().unwrap().take() {
        let _ = tx.send(Wake::Stop);
    }
    if let Some(h) = GUARD_THREAD.lock().unwrap().take() {
        let _ = h.join();
    }
}

/// The provider Windows is pointed at for `choice`: in Auto mode the stub
/// picks, and Windows keeps the first Auto provider behind it.
pub fn system_provider(choice: Choice) -> DohProvider {
    system_provider_with_options(choice, Options::default())
}

pub fn system_provider_with_options(choice: Choice, _opts: Options) -> DohProvider {
    match choice {
        Choice::Fixed(p) => p,
        Choice::Auto => AUTO_PROVIDERS[0],
    }
}

/// The current setup. Holding the lock also serialises system DNS changes,
/// so a quick off→on toggle cannot finish in the wrong order.
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

fn active() -> std::sync::MutexGuard<'static, Option<Active>> {
    ACTIVE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runtime optimization options for the local DNS stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Attach EDNS Client Subnet (/24 of the public IPv4) to queries sent to
    /// providers that use it (Google), so CDNs answer with a nearby server.
    /// Off by default: it tells the provider roughly where you are.
    pub ecs_enabled: bool,
    /// Suppress AAAA (IPv6) responses for public hosts to prevent broken-IPv6 stalls.
    pub prefer_ipv4: bool,
    pub dns_split_enabled: bool,
    pub dns_split_lan_enabled: bool,
    pub dns_split_netbird_enabled: bool,
    pub dns_split_tailscale_enabled: bool,
    pub dns_lan_custom_server: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            ecs_enabled: false,
            prefer_ipv4: false,
            dns_split_enabled: true,
            dns_split_lan_enabled: true,
            dns_split_netbird_enabled: true,
            dns_split_tailscale_enabled: true,
            dns_lan_custom_server: None,
        }
    }
}

/// Starts the stub (if `local` and port 53 is free) and points every online
/// adapter at it and at the provider's encrypted resolvers.
pub fn enable(choice: Choice, local: bool) -> Result<Applied> {
    enable_with_options(choice, local, Options::default())
}

/// Starts the stub with explicit optimization [`Options`].
pub fn enable_with_options(choice: Choice, local: bool, opts: Options) -> Result<Applied> {
    // Stop the split tick before taking the active() guard: the old tick
    // thread takes short active() locks each iteration (stub presence check,
    // route-table publish), so joining it while holding the guard deadlocks
    // on re-enable. Stopping first also keeps the old tick from applying
    // split writes during the stub swap below. The guard is never held
    // across start/stop_split_tick.
    stop_split_tick();
    stop_guard_tick();
    system::watch_network(network_changed);
    system::on_session_end(session_ending);
    let (applied, listeners) = {
        let mut active = active();
        rule::remove(); // no DNS while the stub is down otherwise
        *active = None; // stop an earlier stub first: it holds port 53

        let provider = system_provider_with_options(choice, opts.clone());
        let stub = if local { start_stub(choice, opts.clone()) } else { None };
        let local_owned: Vec<String> = stub
            .iter()
            .flat_map(|s| &s.addrs)
            .map(|a| a.ip().to_string())
            .collect();
        let local: Vec<&str> = local_owned.iter().map(String::as_str).collect();
        let listeners: Vec<std::net::IpAddr> = local.iter().filter_map(|s| s.parse().ok()).collect();
        let interfaces = system::apply(provider, &local).inspect_err(|_| system::reset())?;

        let applied = Applied {
            interfaces,
            stub: stub.is_some(),
        };
        *active = Some(Active {
            stub,
            provider,
            local: local_owned,
        });
        (applied, listeners)
    };
    // Start split DNS tick if configured (no active() guard held here).
    // Split DNS routes names inside the stub, so it needs one: without it
    // the adapters keep the encrypted-only setup applied above.
    if opts.dns_split_enabled && !listeners.is_empty() {
        set_split_config(system::apply_config_from_options(&opts, listeners));
        start_split_tick();
    } else {
        *SPLIT_TICK_CONFIG.lock().unwrap() = None;
    }
    keep_rule();
    start_guard_tick();
    Ok(applied)
}

/// Updates optimization [`Options`] on the running stub without restarting it.
pub fn set_options(opts: Options) {
    if let Some(stub) = active().as_ref().and_then(|a| a.stub.as_ref()) {
        stub.set_options(opts.ecs_enabled, opts.prefer_ipv4);
    }
}

/// The public IPv4 address last found, for a stub started later.
static ECS_IP: Mutex<Option<Ipv4Addr>> = Mutex::new(None);

/// Supplies the caller's public IPv4 address for EDNS Client Subnet (/24) routing.
pub fn set_ecs_ip(ip: Option<Ipv4Addr>) {
    *ECS_IP.lock().unwrap_or_else(|e| e.into_inner()) = ip;
    if let Some(stub) = active().as_ref().and_then(|a| a.stub.as_ref()) {
        stub.set_ecs_ip(ip);
    }
}

/// Puts DNS back to DHCP and stops the stub. A no-op if nothing is enabled.
pub fn disable() {
    stop_split_tick();
    stop_guard_tick();
    let mut active = active();
    rule::remove();
    if active.take().is_some() {
        system::reset();
    }
    let last = system::split_last_applied().lock().unwrap().clone();
    system::clean_up_leftovers_split(&last);
}

/// Clears DNS settings left behind by a run that did not shut down cleanly.
pub fn clean_up_leftovers() {
    let active = active();
    if active.is_none() {
        rule::remove();
        system::reset();
    }
    let last = system::split_last_applied().lock().unwrap().clone();
    system::clean_up_leftovers_split(&last);
}

/// Binds the loopback addresses Windows will query. IPv6 loopback is a bonus:
/// some machines have IPv6 disabled.
fn start_stub(choice: Choice, opts: Options) -> Option<Stub> {
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 53));
    Stub::start_with_options(
        pool::Pool::new_with_ecs(choice, opts.ecs_enabled),
        &[v4, v6],
        opts.ecs_enabled,
        opts.prefer_ipv4,
    )
    .or_else(|_| {
        Stub::start_with_options(
            pool::Pool::new_with_ecs(choice, opts.ecs_enabled),
            &[v4],
            opts.ecs_enabled,
            opts.prefer_ipv4,
        )
    })
    .ok()
    .inspect(|stub| stub.set_ecs_ip(*ECS_IP.lock().unwrap_or_else(|e| e.into_inner())))
}

/// Which provider the stub is using now, over which route. `None` without
/// the stub (Windows' own DoH resolves then). While DNS is being switched it
/// returns the last known answer instead of waiting: the UI asks often.
pub fn status() -> Option<PoolStatus> {
    static LAST: Mutex<Option<PoolStatus>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let active = match ACTIVE.try_lock() {
        Ok(a) => a,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return *last,
    };
    *last = active.as_ref().and_then(|a| a.stub.as_ref()).map(|s| s.pool.status());
    *last
}

/// Measures `provider` with one small query per address and transport
/// (HTTP/3 only if `http3`) and returns its quickest route. Blocks for a
/// second or two; independent of what is enabled.
pub fn measure(provider: DohProvider, http3: bool) -> Option<Stat> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?
        .block_on(pool::measure(provider, http3))
}

/// Looks up the user's own DoH server at `url` and asks it one question, so
/// a wrong address is caught before Windows is pointed at it. Blocks for up
/// to about 15 seconds.
pub fn find_custom(url: &str) -> Result<CustomDoh> {
    let url = common::doh::parse_url(url).ok_or_else(|| {
        Error::new(common::lang::tr(
            "Địa chỉ cần có dạng https://tên-máy-chủ/đường-dẫn, cổng 443.",
            "The address must look like https://server-name/path, on port 443.",
        ))
    })?;
    let host = CustomDoh { url: url.clone(), servers: Vec::new() }.host().to_string();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new(e.to_string()))?;
    runtime.block_on(async {
        let addrs = addresses(&host).await;
        let custom = CustomDoh::new(&url, &addrs)
            .ok_or_else(|| Error::new(common::t!("Không tìm thấy địa chỉ IPv4 của {host}.", "No IPv4 address was found for {host}.")))?;
        let answer = Arc::new(Upstream::custom(&custom)).query(&lookup("example.com", RecordType::A)?).await;
        match answer {
            Ok((m, _)) if m.metadata.response_code == ResponseCode::NoError => Ok(custom),
            Ok((m, _)) => Err(Error::new(common::t!(
                "{host} từ chối trả lời ({}). Kiểm tra lại đường dẫn.",
                "{host} refused to answer ({}). Check the path.",
                m.metadata.response_code
            ))),
            Err(e) => Err(Error::new(common::t!(
                "{host} không trả lời như một máy chủ DoH: {}",
                "{host} does not answer as a DoH server: {}",
                short_reason(&e)
            ))),
        }
    })
}

/// The first line of an upstream error, without the web page some servers
/// send back with it.
fn short_reason(e: &str) -> String {
    const MAX: usize = 80;
    let line = e.split(['<', '\n', '\r']).next().unwrap_or_default().trim_end_matches([' ', ':', '"', ',']);
    match line.char_indices().nth(MAX) {
        Some((end, _)) => format!("{}…", line[..end].trim_end()),
        None => line.to_string(),
    }
}

fn lookup(name: &str, kind: RecordType) -> Result<Message> {
    let mut query = Message::query();
    query.metadata.id = rand_id();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_str(name).map_err(|e| Error::new(e.to_string()))?, kind));
    Ok(query)
}

/// Every address of `host`, asked over an encrypted built-in provider.
async fn addresses(host: &str) -> Vec<std::net::IpAddr> {
    for provider in pool::AUTO_PROVIDERS {
        let upstream = Arc::new(Upstream::new(provider));
        let mut found = Vec::new();
        for kind in [RecordType::A, RecordType::AAAA] {
            let Ok(query) = lookup(host, kind) else { return Vec::new() };
            if let Ok((answer, _)) = upstream.query(&query).await {
                found.extend(answer.answers.iter().filter_map(|r| match &r.data {
                    RData::A(a) => Some(std::net::IpAddr::V4(a.0)),
                    RData::AAAA(a) => Some(std::net::IpAddr::V6(a.0)),
                    _ => None,
                }));
            }
        }
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// Resolves `domain`'s first A record the way the system does: through the
/// running stub if there is one, otherwise straight over `provider`'s
/// encrypted upstream. Also returns the transport that carried it.
pub fn resolve(provider: DohProvider, domain: &str) -> Result<(String, Option<Transport>)> {
    let query = lookup(domain, RecordType::A)?;
    let via_stub = active().as_ref().and_then(|a| {
        let stub = a.stub.as_ref()?;
        Some((stub.addrs[0], stub.pool.clone()))
    });
    let (answer, transport) = match via_stub {
        Some((addr, pool)) => {
            let answer = ask_stub(addr, &query)?;
            if answer.metadata.response_code == ResponseCode::ServFail {
                if let Some(e) = pool.last_error() {
                    return Err(Error::new(common::t!(
                        "DNS cục bộ không tới được {}: {e}",
                        "The local DNS could not reach {}: {e}",
                        pool.status().provider.label()
                    )));
                }
            }
            (answer, pool.status().stat.map(|s| s.transport))
        }
        None => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| Error::new(e.to_string()))?;
            let upstream = Arc::new(Upstream::new(provider));
            let (answer, transport) = runtime
                .block_on(upstream.query(&query))
                .map_err(|e| Error::new(common::t!("Truy vấn DoH thất bại: {e}", "DoH query failed: {e}")))?;
            (answer, Some(transport))
        }
    };

    answer
        .answers
        .iter()
        .find_map(|r| match &r.data {
            RData::A(a) => Some(a.to_string()),
            _ => None,
        })
        .map(|ip| (ip, transport))
        .ok_or_else(|| {
            Error::new(common::t!(
                "Không nhận được địa chỉ IP ({})",
                "No IP address in the answer ({})",
                answer.metadata.response_code
            ))
        })
}

fn ask_stub(addr: SocketAddr, query: &Message) -> Result<Message> {
    let fail = |e: std::io::Error| Error::new(common::t!("DNS cục bộ không phản hồi: {e}", "The local DNS did not answer: {e}"));
    let socket = UdpSocket::bind(SocketAddr::new(addr.ip(), 0)).map_err(fail)?;
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .map_err(fail)?;
    let bytes = query.to_vec().map_err(|e| Error::new(e.to_string()))?;
    socket.send_to(&bytes, addr).map_err(fail)?;
    let mut buf = [0u8; 4096];
    let len = socket.recv(&mut buf).map_err(fail)?;
    Message::from_vec(&buf[..len]).map_err(|e| Error::new(e.to_string()))
}

fn rand_id() -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    (nanos ^ (nanos >> 16)) as u16
}

/// Checks that Windows itself, not just this app, resolves through Yeager:
/// every online adapter lists only the stub and the provider's encrypted
/// resolvers. Returns the adapters verified.
pub fn verify_system(provider: DohProvider) -> Result<Vec<String>> {
    if SPLIT_TICK_CONFIG.lock().unwrap().is_some() {
        let last_applied = system::split_last_applied().lock().unwrap().clone();
        let deferred = split_status().is_some_and(|s| s.deferral_banner);
        system::verify_split_system(&last_applied, deferred)?;
        let names = detect::enumerate_adapters()
            .into_iter()
            .filter(|a| a.up && a.has_gateway && !detect::tier1_skip(a))
            .map(|a| a.friendly_name)
            .collect();
        return Ok(names);
    }
    let local: Vec<String> = active()
        .as_ref()
        .and_then(|a| a.stub.as_ref())
        .map(|s| s.addrs.iter().map(|a| a.ip().to_string()).collect())
        .unwrap_or_default();
    let local: Vec<&str> = local.iter().map(String::as_str).collect();
    system::verify(provider, &local)
}

/// Whether the local stub is answering for Windows (otherwise DNS goes
/// through Windows' own DoH, which uses HTTP/2).
pub fn stub_running() -> bool {
    active().as_ref().is_some_and(|a| a.stub.is_some())
}

/// [`stub_running`] without waiting: `None` while DNS is being switched, so
/// the UI thread can ask at any time.
pub fn stub_running_now() -> Option<bool> {
    match ACTIVE.try_lock() {
        Ok(a) => Some(a.as_ref().is_some_and(|a| a.stub.is_some())),
        Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner().as_ref().is_some_and(|a| a.stub.is_some())),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// Whether [`enable`] is in effect.
pub fn is_enabled() -> bool {
    active().is_some()
}

/// Returns the IP addresses the local stub is currently listening on.
pub fn stub_listeners() -> Vec<std::net::IpAddr> {
    active()
        .as_ref()
        .and_then(|a| a.stub.as_ref())
        .map(|s| s.addrs.iter().map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// Last published Split DNS status (updated every tick).
pub fn split_status() -> Option<system::SplitDnsStatus> {
    system::split_status()
}

pub fn set_split_config(cfg: system::ApplyConfig) {
    *SPLIT_TICK_CONFIG.lock().unwrap() = Some(cfg);
}

pub fn set_split_config_from_common(cfg: &common::Config, stub_listeners: Vec<std::net::IpAddr>) {
    set_split_config(system::apply_config_from_common(cfg, stub_listeners));
}

/// Snapshot of the current live split-DNS tick configuration, if set.
pub fn split_tick_config_snapshot() -> Option<system::ApplyConfig> {
    SPLIT_TICK_CONFIG.lock().unwrap().clone()
}

/// Stops the split-DNS reconciliation tick, clears any active route table
/// on the running stub, and restores split-managed adapters to their
/// pre-takeover configuration (DoH-only when DoH remains enabled, or DHCP
/// otherwise).
pub fn disable_split() {
    stop_split_tick();
    *SPLIT_TICK_CONFIG.lock().unwrap() = None;
    let pre_takeover = {
        let guard = active();
        if let Some(a) = guard.as_ref() {
            if let Some(stub) = a.stub.as_ref() {
                stub.set_route_table(crate::split::SplitDnsTable::default());
            }
            Some((a.provider, a.local.clone()))
        } else {
            None
        }
    };
    system::set_split_status(None);
    let last = std::mem::take(&mut *system::split_last_applied().lock().unwrap());
    match pre_takeover {
        Some((provider, local)) => {
            let local_refs: Vec<&str> = local.iter().map(String::as_str).collect();
            system::restore_split(&last, Some((provider, &local_refs)));
        }
        None => {
            system::reset_split(&last);
        }
    }
}

pub fn start_split_tick() {
    stop_split_tick();
    let cfg = SPLIT_TICK_CONFIG.lock().unwrap().clone();
    let Some(cfg) = cfg else { return; };
    if !cfg.lan_enabled && !cfg.netbird_enabled && !cfg.tailscale_enabled {
        // still allow if master enabled? ApplyConfig has no master; run anyway
    }
    let (tx, rx) = std::sync::mpsc::channel::<Wake>();
    *SPLIT_TICK_STOP.lock().unwrap() = Some(tx);
    let handle = std::thread::spawn(move || {
        let mut state = system::TickState::default();
        loop {
            let cfg_base = SPLIT_TICK_CONFIG.lock().unwrap().clone().unwrap_or(cfg.clone());
            // probe custom server once
            let mut cfg_now = cfg_base.clone();
            if let Some(custom) = &cfg_now.custom_server {
                let stubs = cfg_now.stub_listeners.clone();
                if crate::detect::validate_lan_custom_server(custom, &stubs) {
                    if let Ok(ip) = custom.trim().parse::<std::net::IpAddr>() {
                        cfg_now.custom_server_probe_ok = Some(crate::detect::probe_dns(ip, 800));
                    }
                }
            }
            // What is live now, not what was configured when the tick
            // started: the stub's listeners and the provider behind it.
            let (stub_present, live_listeners, provider) = {
                let guard = active();
                match guard.as_ref() {
                    Some(a) => (
                        a.stub.is_some(),
                        a.stub
                            .as_ref()
                            .map(|s| s.addrs.iter().map(|a| a.ip()).collect())
                            .unwrap_or_default(),
                        Some(a.provider),
                    ),
                    None => (false, Vec::new(), None),
                }
            };
            cfg_now.stub_listeners = live_listeners;
            cfg_now.provider = provider.filter(|_| stub_present);
            let snapshot = detect::refresh_detection_snapshot(
                &mut state.hysteresis,
                &mut state.component_cache,
                &mut state.lan_snapshots,
            );
            let mut effects = system::tick_step(&mut state, snapshot.clone(), &cfg_now, stub_present);
            if effects.semantic_change && stub_present {
                if let Some(stub) = active().as_ref().and_then(|a| a.stub.as_ref()) {
                    stub.set_route_table(state.table.clone());
                    effects.set_route_table = true;
                } else {
                    effects.set_route_table = false;
                }
            }

            // derive deferred from catch-all before apply
            let mut cfg_apply = cfg_now.clone();
            cfg_apply.deferred = crate::detect::deferred_from_catch_all(&snapshot.catch_all);
            let actions = system::apply_decision(&snapshot, &cfg_apply);
            let writer = |guid: &str, ipv6: bool, servers: &[&str], doh: &[usize], template: &str| {
                system::win_set_dns(guid, ipv6, servers, doh, template)
            };
            let _ = system::execute_apply(&mut state, &actions, writer);
            *system::split_last_applied().lock().unwrap() = state.last_applied.clone();
            // wire verify (log failures like the reset path does)
            if let Err(e) = system::verify_split_system(&state.last_applied, cfg_apply.deferred) {
                eprintln!("split tick: verify_split_system failed: {}", e);
            }
            // wait for the next round, a network change, or stop
            if !tick_wait(&rx) {
                break;
            }
        }
    });
    *SPLIT_TICK_THREAD.lock().unwrap() = Some(handle);
}

pub fn stop_split_tick() {
    if let Some(tx) = SPLIT_TICK_STOP.lock().unwrap().take() {
        let _ = tx.send(Wake::Stop);
    }
    if let Some(h) = SPLIT_TICK_THREAD.lock().unwrap().take() {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::short_reason;

    #[test]
    fn upstream_errors_leave_the_web_page_out() {
        let e = "HTTP/2 192.0.2.1:443: http unsuccessful code: 404, message: <!doctype html><html>\n<body>…";
        assert_eq!(short_reason(e), "HTTP/2 192.0.2.1:443: http unsuccessful code: 404, message");
        assert!(short_reason(&"x".repeat(500)).chars().count() <= 81);
        assert_eq!(short_reason("timed out"), "timed out");
    }
}
