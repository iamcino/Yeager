//! What Yeager did each day of the last week: four counts a day in
//! `stats.json`, no names and no times. They stay on this PC. Without them
//! "today" would start over whenever Yeager does.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Days kept and shown.
pub const DAYS: i64 = 7;
/// A sudden power cut loses no more than this.
const SAVE_EVERY: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    /// Connections kept steady.
    pub kept: u64,
    /// Abnormal resets blocked.
    pub stopped: u64,
    /// Connections passed straight through.
    pub straight: u64,
    /// Queries for ads and trackers blocked.
    pub ads: u64,
}

impl Counts {
    fn zip(self, o: Self, f: impl Fn(u64, u64) -> u64) -> Self {
        Self { kept: f(self.kept, o.kept), stopped: f(self.stopped, o.stopped), straight: f(self.straight, o.straight), ads: f(self.ads, o.ads) }
    }
}

/// Counts by day, as days since 1970-01-01.
pub struct Stats {
    path: PathBuf,
    days: BTreeMap<i64, Counts>,
    /// The running totals at the last [`Stats::note`].
    seen: Counts,
    unsaved_since: Option<Instant>,
}

impl Stats {
    pub fn load(path: PathBuf) -> Self {
        let days = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Self { path, days, seen: Counts::default(), unsaved_since: None }
    }

    pub fn default_path() -> PathBuf {
        erwin::config::dir().join("stats.json")
    }

    /// Adds what happened since the last call to `today`. `totals` count from
    /// when Yeager started.
    pub fn note(&mut self, today: i64, totals: Counts) {
        // A total that went down has started over.
        let new = totals.zip(self.seen, |now, before| now.checked_sub(before).unwrap_or(now));
        self.seen = totals;
        if new == Counts::default() {
            return;
        }
        let day = self.days.entry(today).or_default();
        *day = day.zip(new, u64::saturating_add);
        self.days.retain(|&day, _| (today - DAYS + 1..=today).contains(&day));
        let since = *self.unsaved_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= SAVE_EVERY {
            self.save();
        }
    }

    pub fn save(&mut self) {
        if self.unsaved_since.take().is_some() {
            let _ = write(&self.path, &self.days);
        }
    }

    /// The week that ends `today`, oldest day first: the weekday, 0 for
    /// Sunday, and its counts.
    pub fn week(&self, today: i64) -> [(i32, Counts); DAYS as usize] {
        std::array::from_fn(|i| {
            let day = today - DAYS + 1 + i as i64;
            // 1970-01-01 was a Thursday.
            ((day + 4).rem_euclid(7) as i32, self.days.get(&day).copied().unwrap_or_default())
        })
    }
}

fn write(path: &Path, days: &BTreeMap<i64, Counts>) -> std::io::Result<()> {
    erwin::config::write_atomic(path, &serde_json::to_vec(days)?)
}

/// Days from 1970-01-01 to a date of the Gregorian calendar.
pub fn day_number(year: u16, month: u16, day: u16) -> i64 {
    // Years from March, so a leap day comes last.
    let (y, m) = if month > 2 { (i64::from(year), i64::from(month) - 3) } else { (i64::from(year) - 1, i64::from(month) + 9) };
    365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + i64::from(day) - 719_469
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(kept: u64) -> Counts {
        Counts { kept, ..Default::default() }
    }

    fn file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("yeager-stats-{name}-{}.json", std::process::id()))
    }

    #[test]
    fn counts_days() {
        assert_eq!(day_number(1970, 1, 1), 0);
        assert_eq!(day_number(2000, 3, 1), 11_017);
        assert_eq!(day_number(2027, 1, 1) - day_number(2026, 12, 31), 1);
        assert_eq!(day_number(2028, 3, 1) - day_number(2028, 2, 28), 2);
    }

    #[test]
    fn a_restart_adds_to_the_same_day() {
        let path = file("restart");
        let today = day_number(2026, 12, 27);
        let mut stats = Stats::load(path.clone());
        stats.note(today, counts(5));
        stats.note(today, counts(8));
        stats.save();
        let mut stats = Stats::load(path.clone());
        stats.note(today, counts(2));
        let week = stats.week(today);
        assert_eq!(week[6], (0, counts(10))); // a Sunday
        assert_eq!(week[5], (6, counts(0)));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_new_day_starts_from_nothing_and_old_ones_leave() {
        let mut stats = Stats::load(file("never-written"));
        stats.note(100, counts(5));
        stats.note(101, counts(9));
        assert_eq!(stats.week(101)[6].1, counts(4));
        assert_eq!(stats.week(101)[5].1, counts(5));
        stats.note(107, counts(10));
        assert_eq!(stats.days.keys().copied().collect::<Vec<_>>(), [101, 107]);
        // A total that started over counts in full.
        stats.note(107, counts(3));
        assert_eq!(stats.week(107)[6].1, counts(4));
    }

    #[test]
    fn a_damaged_file_starts_over() {
        let path = file("damaged");
        std::fs::write(&path, "{oops").unwrap();
        assert!(Stats::load(path.clone()).days.is_empty());
        let _ = std::fs::remove_file(path);
    }
}
