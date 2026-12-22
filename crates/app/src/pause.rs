//! "Pause for 5 minutes" from the tray: when Yeager comes back on, and
//! whether the engine was on before. Kept in memory: a restart ends a pause.

use common::t;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Pause {
    until: Instant,
    engine_was_on: bool,
}

static PAUSE: Mutex<Option<Pause>> = Mutex::new(None);

fn lock() -> std::sync::MutexGuard<'static, Option<Pause>> {
    PAUSE.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn start(length: Duration, engine_was_on: bool) {
    *lock() = Some(Pause { until: Instant::now() + length, engine_was_on });
}

/// Ends a pause early. True if there was one.
pub fn end() -> bool {
    lock().take().is_some()
}

/// The time left, `None` when not paused or when the time is up.
pub fn left() -> Option<Duration> {
    let p = (*lock())?;
    Some(p.until.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero())
}

/// Once, when the time is up: whether the engine was on before.
pub fn finished() -> Option<bool> {
    let mut p = lock();
    let done = p.filter(|p| Instant::now() >= p.until)?;
    *p = None;
    Some(done.engine_was_on)
}

/// "5 phút", rounded up so it never says 0.
pub fn text(left: Duration) -> String {
    let minutes = left.as_secs().div_ceil(60).max(1);
    t!("{minutes} phút", "{minutes} min")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_ends_once_by_itself_or_by_hand() {
        start(Duration::from_secs(300), true);
        assert!(left().is_some() && finished().is_none());
        assert!(end() && !end());
        start(Duration::ZERO, true);
        assert_eq!(left(), None);
        assert_eq!(finished(), Some(true));
        assert_eq!(finished(), None);
    }

    #[test]
    fn time_left_rounds_up() {
        assert!(text(Duration::from_secs(241)).starts_with('5'));
        assert!(text(Duration::from_secs(3)).starts_with('1'));
    }
}
