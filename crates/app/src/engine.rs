//! Integration point for the connection resilience engine core (`levi`).

use std::sync::atomic::{AtomicBool, Ordering};

use common::{Config, Error, Result, TransportProfile};

/// True from a successful start until the app stops the engine. If Levi stops
/// while this is set, it stopped on its own after an internal fault.
static EXPECTED: AtomicBool = AtomicBool::new(false);

/// Starts the native Levi engine for the given configuration.
pub fn start(cfg: &Config) -> Result<()> {
    let profile = match cfg.transport_profile {
        TransportProfile::Auto => levi::ResilienceProfile::Auto,
        TransportProfile::Fast => levi::ResilienceProfile::Fast,
        TransportProfile::Hardened => levi::ResilienceProfile::Hardened,
        TransportProfile::Observe => levi::ResilienceProfile::Observe,
    };
    levi::start_with_profile(cfg, profile).map_err(Error::new)?;
    EXPECTED.store(true, Ordering::SeqCst);
    Ok(())
}

/// Stops the native Levi engine.
pub fn stop() {
    EXPECTED.store(false, Ordering::SeqCst);
    levi::stop();
}

/// Reports, once, that Levi stopped by itself after an internal fault. Levi
/// then passes all traffic through untouched. Returns Levi's own reason when
/// it gave one, or an empty string.
pub fn stopped_on_fault() -> Option<String> {
    if !levi::is_running() && EXPECTED.swap(false, Ordering::SeqCst) {
        Some(levi::last_error().unwrap_or_default())
    } else {
        None
    }
}

/// Returns whether the engine is currently running.
#[allow(dead_code)]
pub fn is_running() -> bool {
    levi::is_running()
}

/// Returns current connection resilience telemetry:
/// (handshakes_intercepted, sessions_stabilized, middlebox_rsts_silenced).
#[allow(dead_code)]
pub fn get_telemetry() -> (usize, usize, usize) {
    (
        levi::STATS_HANDSHAKES.load(std::sync::atomic::Ordering::Relaxed),
        levi::STATS_STABILIZED.load(std::sync::atomic::Ordering::Relaxed),
        levi::STATS_DROPPED_RSTS.load(std::sync::atomic::Ordering::Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fault_stop_is_reported_once_and_a_user_stop_never() {
        // Levi is not running in tests, like after a fault.
        EXPECTED.store(true, Ordering::SeqCst);
        assert!(stopped_on_fault().is_some());
        assert_eq!(stopped_on_fault(), None);

        EXPECTED.store(true, Ordering::SeqCst);
        stop();
        assert_eq!(stopped_on_fault(), None);
    }
}
