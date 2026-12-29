//! What the stub forwards to: the provider the user chose, with a backup that
//! takes over while it stays unreachable, or in Auto mode whichever of
//! Cloudflare and Google answers faster.

use crate::upstream::{Stat, Transport, Upstream};
use crate::NETWORK_GENERATION;
use common::DohProvider;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A chosen provider gives way to its backup after failing this long.
const FAILOVER_AFTER: Duration = Duration::from_secs(10);
/// While on the backup, how often the chosen provider is tried again.
const RECOVER_EVERY: Duration = Duration::from_secs(30);
/// Auto mode: how often the provider not in use is measured.
const AUTO_EVERY: Duration = Duration::from_secs(30 * 60);
/// Keep-warm: while queries came in the last [`WARM_FOR`], a connection idle
/// for [`WARM_IDLE`] gets one small query, so the next real one does not pay
/// for a new TLS/QUIC handshake. Checked every [`WARM_EVERY`].
const WARM_EVERY: Duration = Duration::from_secs(45);
const WARM_IDLE: Duration = Duration::from_secs(40);
const WARM_FOR: Duration = Duration::from_secs(15 * 60);
/// Auto mode switches only to a provider this much faster…
const AUTO_FASTER: f64 = 0.8;
const AUTO_MIN_GAIN: Duration = Duration::from_millis(5);
/// …in this many measurements in a row, so it does not flap.
const AUTO_STREAK: u8 = 2;

/// The provider setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Fixed(DohProvider),
    /// The faster of [`AUTO_PROVIDERS`].
    Auto,
}

/// What Auto picks from. AdGuard is left out: it filters ads, and that should
/// not come and go with latency.
pub const AUTO_PROVIDERS: [DohProvider; 2] = [DohProvider::Cloudflare, DohProvider::Google];

/// The provider that stands in while `provider` is unreachable.
fn backup(provider: DohProvider) -> DohProvider {
    match provider {
        DohProvider::Cloudflare => DohProvider::Google,
        _ => DohProvider::Cloudflare,
    }
}

/// Which provider answers now, over which route.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PoolStatus {
    pub provider: DohProvider,
    pub stat: Option<Stat>,
    /// The chosen provider is unreachable and its backup answers instead.
    pub on_backup: bool,
}

pub struct Pool {
    /// Fixed: the choice, then its backup. Auto: [`AUTO_PROVIDERS`].
    members: [Arc<Upstream>; 2],
    auto: bool,
    /// When true in Auto mode, prefer Google (index 1) because it supports EDNS Client Subnet.
    ecs_enabled: AtomicBool,
    /// The member answering queries.
    active: AtomicUsize,
    checked_at: Mutex<Option<Instant>>,
    /// Auto mode has compared the two providers at least once.
    compared: AtomicBool,
    checking: AtomicBool,
    /// Auto: measurements in a row in which the other provider was faster.
    streak: AtomicU8,
    /// When a client query last went upstream.
    used_at: Mutex<Option<Instant>>,
    /// The network the routes in use were found on, see [`Pool::on_network`].
    network: AtomicU64,
}

impl Pool {
    #[allow(dead_code)]
    pub fn new(choice: Choice) -> Self {
        Self::new_with_ecs(choice, false)
    }

    pub fn new_with_ecs(choice: Choice, ecs_enabled: bool) -> Self {
        let (members, auto) = match choice {
            Choice::Fixed(p) => ([p, backup(p)], false),
            Choice::Auto => (AUTO_PROVIDERS, true),
        };
        let pool = Self::from_upstreams(members.map(|p| Arc::new(Upstream::new(p))), auto);
        pool.ecs_enabled.store(ecs_enabled, Ordering::Relaxed);
        pool
    }

    pub(crate) fn from_upstreams(members: [Arc<Upstream>; 2], auto: bool) -> Self {
        Self {
            members,
            auto,
            ecs_enabled: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            checked_at: Mutex::new(None),
            compared: AtomicBool::new(false),
            checking: AtomicBool::new(false),
            streak: AtomicU8::new(0),
            used_at: Mutex::new(None),
            network: AtomicU64::new(NETWORK_GENERATION.load(Ordering::Relaxed)),
        }
    }

    pub fn set_ecs_enabled(&self, enabled: bool) {
        self.ecs_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn current_provider(&self) -> DohProvider {
        self.members[self.active()].provider()
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> PoolStatus {
        let i = self.active();
        let member = &self.members[i];
        PoolStatus {
            provider: member.provider(),
            stat: member.stat(),
            on_backup: !self.auto && i == 1,
        }
    }

    pub fn last_error(&self) -> Option<String> {
        self.members[self.active()].last_error()
    }

    /// Sends `query` to the provider in use, falling over to the other one
    /// as described on [`Pool`].
    pub async fn query(self: &Arc<Self>, query: &Message) -> Result<(Message, Transport), String> {
        *self.used_at.lock().unwrap() = Some(Instant::now());
        self.on_network(NETWORK_GENERATION.load(Ordering::Relaxed));
        let i = self.active();
        let first = self.members[i].query(query).await;
        self.maybe_check();
        let error = match first {
            Ok(answer) => return Ok(answer),
            Err(e) => e,
        };
        // Auto has no preference, and the backup gives way at once; the
        // chosen provider gets a grace period first.
        let other = 1 - i;
        let down_long = self.members[i].failing_for().is_some_and(|d| d >= FAILOVER_AFTER);
        if !(self.auto || i == 1 || down_long) {
            return Err(error);
        }
        match self.members[other].query(query).await {
            Ok(answer) => {
                self.active.store(other, Ordering::Relaxed);
                self.streak.store(0, Ordering::Relaxed);
                Ok(answer)
            }
            Err(e) => Err(format!("{error}; {}: {e}", self.members[other].provider().label())),
        }
    }

    /// Starts afresh when the PC has moved to another network: a connection
    /// opened on the old one is dead, and only a timeout would tell. What the
    /// old network said about HTTP/3, the chosen provider or which of two is
    /// faster no longer counts either.
    fn on_network(&self, generation: u64) {
        if self.network.swap(generation, Ordering::Relaxed) == generation {
            return;
        }
        for member in &self.members {
            member.forget_network();
        }
        if !self.auto {
            self.active.store(0, Ordering::Relaxed);
        }
        *self.checked_at.lock().unwrap() = None;
        self.compared.store(false, Ordering::Relaxed);
        self.streak.store(0, Ordering::Relaxed);
    }

    /// Runs for the life of the stub, keeping the connection in use warm as
    /// described on [`WARM_EVERY`]. Nothing is sent while the PC is idle.
    pub async fn keep_warm(self: Arc<Self>) {
        loop {
            tokio::time::sleep(WARM_EVERY).await;
            let idle = self.used_at.lock().unwrap().map(|at| at.elapsed());
            if idle.is_some_and(|idle| idle >= WARM_IDLE && idle < WARM_FOR) {
                self.on_network(NETWORK_GENERATION.load(Ordering::Relaxed));
                let _ = self.members[self.active()].query(&probe()).await;
            }
        }
    }

    /// Starts a background check when one is due: while on the backup, whether
    /// the chosen provider is back; in Auto mode, whether the other provider
    /// has become faster.
    fn maybe_check(self: &Arc<Self>) {
        let on_backup = !self.auto && self.active() == 1;
        if !self.auto && !on_backup {
            return;
        }
        let every = if self.auto { AUTO_EVERY } else { RECOVER_EVERY };
        {
            let mut checked_at = self.checked_at.lock().unwrap();
            if checked_at.is_some_and(|at| at.elapsed() < every) || self.checking.swap(true, Ordering::Relaxed) {
                return;
            }
            *checked_at = Some(Instant::now());
        }
        let this = self.clone();
        tokio::spawn(async move {
            if this.auto {
                this.compare().await;
            } else if this.members[0].query(&probe()).await.is_ok() {
                this.active.store(0, Ordering::Relaxed);
                this.members[1].close();
            }
            this.checking.store(false, Ordering::Relaxed);
        });
    }

    /// Auto mode: times the same cached probe on both providers, each over
    /// a warm connection, and switches if the other has been clearly faster.
    /// The first measurement of both switches at once.
    ///
    /// Both sides are measured the same way. Comparing the live average of
    /// real queries (which includes names the resolver had to look up)
    /// against a cached probe made the one in use look slower than it is.
    async fn compare(&self) {
        let i = self.active();
        let (current, other) = (&self.members[i], &self.members[1 - i]);
        let first = !self.compared.load(Ordering::Relaxed);
        let (a, b) = (probe_rtt(current).await, probe_rtt(other).await);
        let faster = match (a, b) {
            (Some(a), Some(b)) => {
                // Only a measurement of both counts as the first comparison,
                // so a probe that failed (say, before the network was up)
                // does not use up the switch the first one is allowed.
                self.compared.store(true, Ordering::Relaxed);
                if first {
                    b < a
                } else {
                    b < a.mul_f64(AUTO_FASTER) && a.saturating_sub(b) >= AUTO_MIN_GAIN
                }
            }
            (None, Some(_)) => true,
            _ => false,
        };
        let streak = if faster { self.streak.load(Ordering::Relaxed) + 1 } else { 0 };
        if faster && (first || streak >= AUTO_STREAK) {
            self.active.store(1 - i, Ordering::Relaxed);
            self.streak.store(0, Ordering::Relaxed);
            current.close();
        } else {
            self.streak.store(streak, Ordering::Relaxed);
            other.close();
        }
    }
}

/// Time of one cached probe over an open connection: a first probe opens
/// (or reuses) the route, a second is timed.
async fn probe_rtt(upstream: &Arc<Upstream>) -> Option<Duration> {
    upstream.query(&probe()).await.ok()?;
    let started = Instant::now();
    upstream.query(&probe()).await.ok()?;
    Some(started.elapsed())
}

/// A small query whose answer every resolver keeps cached.
fn probe() -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_str("example.com.").unwrap(), RecordType::A));
    query
}

/// Measures `provider` with one query per address and transport, and returns
/// the quickest route. HTTP/3 only if `http3`.
pub async fn measure(provider: DohProvider, http3: bool) -> Option<Stat> {
    let upstream = Upstream::new(provider);
    let upstream = Arc::new(if http3 { upstream } else { upstream.without_http3() });
    upstream.query(&probe()).await.ok()?;
    // Let the other routes finish their race so the quickest is kept.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let stat = upstream.stat();
    upstream.close();
    stat
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dead(provider: DohProvider) -> Arc<Upstream> {
        Arc::new(Upstream::with_addrs(provider, vec!["127.0.0.1:1".parse().unwrap()]))
    }

    #[tokio::test]
    async fn backup_waits_for_grace_period() {
        let pool = Arc::new(Pool::from_upstreams([dead(DohProvider::AdGuard), dead(DohProvider::Cloudflare)], false));
        assert!(pool.query(&probe()).await.is_err());
        // Within the grace period the chosen provider stays in use.
        assert_eq!(pool.status().provider, DohProvider::AdGuard);
        assert!(!pool.status().on_backup);
    }

    #[tokio::test]
    async fn failed_probes_do_not_count_as_a_comparison() {
        let pool = Pool::from_upstreams([dead(DohProvider::AdGuard), dead(DohProvider::Cloudflare)], true);
        pool.compare().await;
        assert!(!pool.compared.load(Ordering::Relaxed));
        assert_eq!(pool.active(), 0);
    }

    /// Needs the Internet: `cargo test -p hange live_routes -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn live_routes() {
        for p in DohProvider::ALL {
            println!("{}: {:?}", p.label(), measure(p, true).await);
        }
        for choice in [Choice::Fixed(DohProvider::AdGuard), Choice::Auto] {
            let pool = Arc::new(Pool::new(choice));
            for _ in 0..5 {
                let started = Instant::now();
                let result = pool.query(&probe()).await.map(|(_, t)| t);
                println!("{choice:?}: {result:?} in {:?}, {:?}", started.elapsed(), pool.status());
            }
        }
    }

    #[tokio::test]
    async fn another_network_gives_the_chosen_provider_a_new_start() {
        let pool = Pool::from_upstreams([dead(DohProvider::AdGuard), dead(DohProvider::Cloudflare)], false);
        let _ = pool.members[0].query(&probe()).await;
        assert!(pool.members[0].failing_for().is_some());
        pool.active.store(1, Ordering::Relaxed);

        let same = pool.network.load(Ordering::Relaxed);
        pool.on_network(same);
        assert!(pool.status().on_backup);

        pool.on_network(same + 1);
        assert!(!pool.status().on_backup);
        assert!(pool.members[0].failing_for().is_none());
    }

    #[test]
    fn auto_leaves_adguard_out() {
        assert!(!AUTO_PROVIDERS.contains(&DohProvider::AdGuard));
        assert_eq!(backup(DohProvider::AdGuard), DohProvider::Cloudflare);
    }
}
