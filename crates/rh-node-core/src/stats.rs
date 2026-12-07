//! Volume counters for display and the daily cap. Nothing here knows which site a byte belonged to.

use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike};
use portable_atomic::AtomicU64;
use serde::{Deserialize, Serialize};

use crate::{
    error::Result,
    settings::{read_json, write_atomically},
    state::{HOURS_PER_DAY, NodeStats},
};

const STATS_FILE: &str = "stats-today.json";
const MONTH_STATS_FILE: &str = "stats-month.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Node → gateway: the target's answers.
    Up,
    /// Gateway → node: what the client sends to the target.
    Down,
}

/// Running totals since the process started, updated by every relayed chunk.
#[derive(Debug, Default)]
pub struct Traffic {
    up: AtomicU64,
    down: AtomicU64,
    sessions: AtomicU64,
    active: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub up: u64,
    pub down: u64,
    pub sessions: u64,
    pub active: u64,
}

/// Counts an open session until dropped.
pub struct SessionGuard(Arc<Traffic>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Traffic {
    pub fn add(&self, direction: Direction, bytes: usize) {
        let counter = match direction {
            Direction::Up => &self.up,
            Direction::Down => &self.down,
        };

        counter.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn start_session(self: &Arc<Self>) -> SessionGuard {
        self.sessions.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);

        SessionGuard(Arc::clone(self))
    }

    pub fn totals(&self) -> Totals {
        Totals {
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
            sessions: self.sessions.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
        }
    }
}

/// Today's volumes, kept on disk so a restart does not reset the daily cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyStats {
    pub date: NaiveDate,
    pub up: u64,
    pub down: u64,
    pub sessions: u64,
    pub hourly: [u64; HOURS_PER_DAY],
    /// Older stats files do not have it.
    #[serde(default)]
    pub last_session_at: Option<NaiveDateTime>,
}

impl DailyStats {
    pub fn empty(date: NaiveDate) -> Self {
        Self {
            date,
            up: 0,
            down: 0,
            sessions: 0,
            hourly: [0; HOURS_PER_DAY],
            last_session_at: None,
        }
    }

    /// Today's saved stats, or empty ones when the file is missing, unreadable or from another day.
    pub fn load(data_dir: &Path, today: NaiveDate) -> Self {
        read_json::<Self>(&data_dir.join(STATS_FILE))
            .ok()
            .flatten()
            .filter(|stats| stats.date == today)
            .unwrap_or_else(|| Self::empty(today))
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        write_atomically(&data_dir.join(STATS_FILE), &serde_json::to_vec(self)?)
    }

    /// Today's volumes with no live speed or sessions, e.g. before the node runs.
    pub fn to_stats(&self) -> NodeStats {
        NodeStats {
            bytes_today_up: self.up,
            bytes_today_down: self.down,
            sessions_today: self.sessions,
            hourly_bytes: self.hourly,
            last_session_at: self.last_session_at,
            ..NodeStats::default()
        }
    }
}

/// This calendar month's volume (both directions), kept on disk so a restart does not lift a monthly pause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonthlyStats {
    /// The first day of the local month the bytes belong to.
    pub month: NaiveDate,
    pub bytes: u64,
}

impl MonthlyStats {
    fn first_day(date: NaiveDate) -> NaiveDate {
        date.with_day(1).unwrap_or(date)
    }

    pub fn empty(today: NaiveDate) -> Self {
        Self {
            month: Self::first_day(today),
            bytes: 0,
        }
    }

    /// This month's saved volume, or an empty one when the file is missing, unreadable or from another month.
    pub fn load(data_dir: &Path, today: NaiveDate) -> Self {
        read_json::<Self>(&data_dir.join(MONTH_STATS_FILE))
            .ok()
            .flatten()
            .filter(|stats| stats.month == Self::first_day(today))
            .unwrap_or_else(|| Self::empty(today))
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        write_atomically(&data_dir.join(MONTH_STATS_FILE), &serde_json::to_vec(self)?)
    }
}

/// Turns running totals into per-second speed and per-day volumes.
#[derive(Debug)]
pub struct StatsAccumulator {
    pub daily: DailyStats,
    pub monthly: MonthlyStats,
    last: Totals,
}

impl StatsAccumulator {
    pub fn new(daily: DailyStats, monthly: MonthlyStats, totals: Totals) -> Self {
        Self {
            daily,
            monthly,
            last: totals,
        }
    }

    pub fn tick(&mut self, now: NaiveDateTime, totals: Totals, elapsed: Duration) -> NodeStats {
        if now.date() != self.daily.date {
            self.daily = DailyStats::empty(now.date());
        }

        if MonthlyStats::first_day(now.date()) != self.monthly.month {
            self.monthly = MonthlyStats::empty(now.date());
        }

        let up = totals.up.saturating_sub(self.last.up);
        let down = totals.down.saturating_sub(self.last.down);
        let seconds = elapsed.as_secs_f64().max(f64::EPSILON);

        self.daily.up += up;
        self.daily.down += down;
        self.monthly.bytes += up + down;
        self.daily.sessions += totals.sessions.saturating_sub(self.last.sessions);

        if totals.active > 0 || totals.sessions > self.last.sessions {
            self.daily.last_session_at = Some(now);
        }

        self.daily.hourly[now.hour() as usize] += up + down;
        self.last = totals;

        NodeStats {
            speed_up_bytes_per_sec: (up as f64 / seconds) as u64,
            speed_down_bytes_per_sec: (down as f64 / seconds) as u64,
            bytes_today_up: self.daily.up,
            bytes_today_down: self.daily.down,
            sessions_today: self.daily.sessions,
            active_sessions: totals.active,
            hourly_bytes: self.daily.hourly,
            last_session_at: self.daily.last_session_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: u32, hour: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 11, day)
            .unwrap()
            .and_hms_opt(hour, 0, 0)
            .unwrap()
    }

    #[test]
    fn computes_speed_and_hourly_volume_then_resets_at_midnight() {
        let traffic = Arc::new(Traffic::default());
        let mut accumulator = StatsAccumulator::new(
            DailyStats::empty(at(20, 0).date()),
            MonthlyStats::empty(at(20, 0).date()),
            traffic.totals(),
        );
        let session = traffic.start_session();

        traffic.add(Direction::Up, 2_000);
        traffic.add(Direction::Down, 500);

        let stats = accumulator.tick(at(20, 13), traffic.totals(), Duration::from_secs(2));

        assert_eq!(
            (stats.speed_up_bytes_per_sec, stats.speed_down_bytes_per_sec),
            (1_000, 250)
        );
        assert_eq!(
            (stats.bytes_today(), stats.sessions_today, stats.active_sessions),
            (2_500, 1, 1)
        );
        assert_eq!(stats.hourly_bytes[13], 2_500);
        assert_eq!(stats.last_session_at, Some(at(20, 13)));

        drop(session);
        traffic.add(Direction::Up, 100);

        let next_day = accumulator.tick(at(21, 0), traffic.totals(), Duration::from_secs(1));

        assert_eq!(
            (
                next_day.bytes_today(),
                next_day.sessions_today,
                next_day.active_sessions
            ),
            (100, 0, 0)
        );
        assert_eq!(next_day.hourly_bytes[13], 0);
        assert_eq!(accumulator.monthly.bytes, 2_600, "the month goes on across midnight");

        let december = NaiveDate::from_ymd_opt(2026, 12, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();

        traffic.add(Direction::Up, 5);
        accumulator.tick(december, traffic.totals(), Duration::from_secs(1));

        assert_eq!(accumulator.monthly.bytes, 5, "and starts again with the next month");
    }
}
