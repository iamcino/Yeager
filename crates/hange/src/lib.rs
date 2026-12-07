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

pub mod detect;
pub mod split;
pub mod system;
mod pool;
mod stub;
mod upstream;

pub use pool::{Choice, PoolStatus, AUTO_PROVIDERS};
pub use upstream::{Stat, Transport};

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
static SPLIT_TICK_STOP: Mutex<Option<std::sync::mpsc::Sender<()>>> = Mutex::new(None);
static SPLIT_TICK_THREAD: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);

/// The provider Windows is pointed at for `choice`: in Auto mode the stub
/// picks, and Windows keeps Google (when ECS is enabled) or Cloudflare behind it.
pub fn system_provider(choice: Choice) -> DohProvider {
    system_provider_with_options(choice, Options::default())
}

pub fn system_provider_with_options(choice: Choice, opts: Options) -> DohProvider {
    match choice {
        Choice::Fixed(p) => p,
        Choice::Auto => {
            if opts.ecs_enabled {
                DohProvider::Google
            } else {
                AUTO_PROVIDERS[0]
            }
        }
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
    /// Attach EDNS Client Subnet (/24) and prefer Google in Auto mode for nearest CDN PoPs.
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
            ecs_enabled: true,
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
    let (applied, listeners) = {
        let mut active = active();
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
    if opts.dns_split_enabled {
        set_split_config(system::apply_config_from_options(&opts, listeners));
        start_split_tick();
    } else {
        *SPLIT_TICK_CONFIG.lock().unwrap() = None;
    }
    Ok(applied)
}

/// Updates optimization [`Options`] on the running stub without restarting it.
pub fn set_options(opts: Options) {
    if let Some(stub) = active().as_ref().and_then(|a| a.stub.as_ref()) {
        stub.set_options(opts.ecs_enabled, opts.prefer_ipv4);
    }
}

/// Supplies the caller's public IPv4 address for EDNS Client Subnet (/24) routing.
pub fn set_ecs_ip(ip: Option<Ipv4Addr>) {
    if let Some(stub) = active().as_ref().and_then(|a| a.stub.as_ref()) {
        stub.set_ecs_ip(ip);
    }
}

/// Puts DNS back to DHCP and stops the stub. A no-op if nothing is enabled.
pub fn disable() {
    stop_split_tick();
    let mut active = active();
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
}

/// Which provider the stub is using now, over which route. `None` without
/// the stub (Windows' own DoH resolves then).
pub fn status() -> Option<PoolStatus> {
    active().as_ref()?.stub.as_ref().map(|s| s.pool.status())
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

/// Resolves `domain`'s first A record the way the system does: through the
/// running stub if there is one, otherwise straight over `provider`'s
/// encrypted upstream. Also returns the transport that carried it.
pub fn resolve(provider: DohProvider, domain: &str) -> Result<(String, Option<Transport>)> {
    let mut query = Message::query();
    query.metadata.id = rand_id();
    query.metadata.recursion_desired = true;
    let name = Name::from_str(domain).map_err(|e| Error::new(e.to_string()))?;
    query.add_query(Query::query(name, RecordType::A));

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
    let (tx, rx) = std::sync::mpsc::channel::<()>();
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
            let snapshot = detect::refresh_detection_snapshot(
                &mut state.hysteresis,
                &mut state.component_cache,
                &mut state.lan_snapshots,
            );
            let stub_present = active().as_ref().is_some_and(|a| a.stub.is_some());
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
            // wait 30s or stop
            if rx.recv_timeout(std::time::Duration::from_secs(30)).is_ok() {
                break;
            }
        }
    });
    *SPLIT_TICK_THREAD.lock().unwrap() = Some(handle);
}

pub fn stop_split_tick() {
    if let Some(tx) = SPLIT_TICK_STOP.lock().unwrap().take() {
        let _ = tx.send(());
    }
    if let Some(h) = SPLIT_TICK_THREAD.lock().unwrap().take() {
        let _ = h.join();
    }
}
