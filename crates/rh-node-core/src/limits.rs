//! Owner-controlled limits: bandwidth, daily cap, weekly schedule, pauses.

use std::{fmt, str::FromStr};

use chrono::{DateTime, Datelike, NaiveDateTime, NaiveTime, Utc, Weekday};
use serde::{Deserialize, Serialize};

use crate::{power::PowerStatus, state::PauseReason};

const TIME_FORMAT: &str = "%H:%M";
const EVERY_DAY: &str = "daily";
const BYTES_PER_GIGABYTE: u64 = 1_000_000_000;
const BITS_PER_BYTE: u64 = 8;
const BITS_PER_MEGABIT: u64 = 1_000_000;

/// How fast a node uploads by default: what it sends back through the owner's line, so the
/// owner's own uploads keep room. 0 removes the limit.
pub const DEFAULT_UPLOAD_LIMIT_MBPS: u32 = 20;
/// No monthly volume limit unless the owner sets one.
pub const DEFAULT_MONTHLY_LIMIT_GB: Option<u32> = None;
pub const DEFAULT_ALLOW_UDP: bool = true;
/// Only the owner can switch it on, only on this device: it lends the owner's own flows the LAN.
pub const DEFAULT_ALLOW_LOCAL_NETWORK: bool = false;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Applied to each direction separately.
    pub max_bytes_per_sec: Option<u64>,
    /// Both directions together, per local calendar day.
    pub daily_cap_bytes: Option<u64>,
    /// When non-empty, the node carries traffic only inside these windows.
    pub schedule: Vec<ScheduleWindow>,
    pub pause_on_battery: bool,
    pub pause_on_metered: bool,
    /// Megabits per second the node uploads (node → gateway); 0 removes the limit.
    pub upload_limit_mbps: u32,
    /// Both directions together, per local calendar month; the node pauses when it is reached.
    pub monthly_limit_gb: Option<u32>,
    /// The node relays UDP (QUIC); off, it does not announce it and browsers fall back to TCP.
    pub allow_udp: bool,
    /// The owner's own flows reach the private networks of this device's LAN.
    pub allow_local_network: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes_per_sec: None,
            daily_cap_bytes: None,
            schedule: Vec::new(),
            pause_on_battery: true,
            pause_on_metered: true,
            upload_limit_mbps: DEFAULT_UPLOAD_LIMIT_MBPS,
            monthly_limit_gb: DEFAULT_MONTHLY_LIMIT_GB,
            allow_udp: DEFAULT_ALLOW_UDP,
            allow_local_network: DEFAULT_ALLOW_LOCAL_NETWORK,
        }
    }
}

impl Limits {
    /// The rate of the upload direction: the tighter of the speed cap and the upload limit.
    pub fn upload_bytes_per_sec(&self) -> Option<u64> {
        let upload = (self.upload_limit_mbps > 0)
            .then(|| (u64::from(self.upload_limit_mbps) * BITS_PER_MEGABIT / BITS_PER_BYTE).max(1));

        match (self.max_bytes_per_sec, upload) {
            (Some(max), Some(upload)) => Some(max.min(upload)),
            (max, upload) => max.or(upload),
        }
    }
}

/// A local-time window on the listed days; `end <= start` runs past midnight into the next day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleWindow {
    /// Empty means every day.
    pub days: Vec<Weekday>,
    pub start: NaiveTime,
    pub end: NaiveTime,
}

impl ScheduleWindow {
    pub fn contains(&self, at: NaiveDateTime) -> bool {
        let time = at.time();
        let on = |day: Weekday| self.days.is_empty() || self.days.contains(&day);

        if self.start < self.end {
            on(at.weekday()) && self.start <= time && time < self.end
        } else {
            (on(at.weekday()) && time >= self.start) || (on(at.weekday().pred()) && time < self.end)
        }
    }
}

/// Everything the pause decision depends on, captured at one instant.
pub struct Conditions {
    pub local: NaiveDateTime,
    pub utc: DateTime<Utc>,
    pub manual_until: Option<DateTime<Utc>>,
    pub bytes_today: u64,
    pub bytes_month: u64,
    pub power: PowerStatus,
}

/// The first reason that applies, most deliberate owner action first.
pub fn pause_reason(limits: &Limits, conditions: &Conditions) -> Option<PauseReason> {
    if let Some(until) = conditions.manual_until.filter(|until| *until > conditions.utc) {
        return Some(PauseReason::Manual { until });
    }

    if limits.daily_cap_bytes.is_some_and(|cap| conditions.bytes_today >= cap) {
        return Some(PauseReason::DailyLimit);
    }

    if limits
        .monthly_limit_gb
        .is_some_and(|cap| conditions.bytes_month >= u64::from(cap) * BYTES_PER_GIGABYTE)
    {
        return Some(PauseReason::MonthlyLimit);
    }

    if !limits.schedule.is_empty() && !limits.schedule.iter().any(|window| window.contains(conditions.local)) {
        return Some(PauseReason::Schedule);
    }

    if limits.pause_on_battery && conditions.power.on_battery {
        return Some(PauseReason::Battery);
    }

    if limits.pause_on_metered && conditions.power.metered {
        return Some(PauseReason::Metered);
    }

    None
}

#[derive(Debug, thiserror::Error)]
#[error("expected `<days> HH:MM-HH:MM`, e.g. `mon-fri 09:00-18:00` or `daily 22:00-06:00`")]
pub struct ScheduleParseError;

/// `mon-fri 09:00-18:00`, `sat,sun 10:00-14:00`, `daily 22:00-06:00`.
impl FromStr for ScheduleWindow {
    type Err = ScheduleParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (days, times) = text.trim().split_once(' ').ok_or(ScheduleParseError)?;
        let (start, end) = times.trim().split_once('-').ok_or(ScheduleParseError)?;
        let time = |value: &str| NaiveTime::parse_from_str(value.trim(), TIME_FORMAT).map_err(|_| ScheduleParseError);

        Ok(Self {
            days: parse_days(days)?,
            start: time(start)?,
            end: time(end)?,
        })
    }
}

fn parse_days(text: &str) -> Result<Vec<Weekday>, ScheduleParseError> {
    if text.eq_ignore_ascii_case(EVERY_DAY) {
        return Ok(Vec::new());
    }

    let mut days = Vec::new();
    let day = |value: &str| value.trim().parse::<Weekday>().map_err(|_| ScheduleParseError);

    for part in text.split(',') {
        let (first, last) = match part.split_once('-') {
            Some((first, last)) => (day(first)?, day(last)?),
            None => (day(part)?, day(part)?),
        };
        let mut current = first;

        loop {
            if !days.contains(&current) {
                days.push(current);
            }

            if current == last {
                break;
            }

            current = current.succ();
        }
    }

    Ok(days)
}

impl fmt::Display for ScheduleWindow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = if self.days.is_empty() {
            EVERY_DAY.to_owned()
        } else {
            self.days
                .iter()
                .map(|day| day.to_string().to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(",")
        };

        write!(
            formatter,
            "{days} {}-{}",
            self.start.format(TIME_FORMAT),
            self.end.format(TIME_FORMAT)
        )
    }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, NaiveDate};

    use super::*;

    const GB: u64 = 1_000_000_000;

    /// 2026-11-16 is a Monday.
    fn at(day_of_month: u32, hour: u32, minute: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 11, day_of_month)
            .unwrap()
            .and_hms_opt(hour, minute, 0)
            .unwrap()
    }

    fn conditions(local: NaiveDateTime) -> Conditions {
        Conditions {
            local,
            utc: local.and_utc(),
            manual_until: None,
            bytes_today: 0,
            bytes_month: 0,
            power: PowerStatus::default(),
        }
    }

    #[test]
    fn parses_and_prints_schedule_windows() {
        let window: ScheduleWindow = "mon-fri 09:00-18:00".parse().unwrap();

        assert_eq!(window.days.len(), 5);
        assert_eq!(window.to_string(), "mon,tue,wed,thu,fri 09:00-18:00");
        assert_eq!("sat-mon 10:00-11:00".parse::<ScheduleWindow>().unwrap().days.len(), 3);
        assert!("daily 22:00-06:00".parse::<ScheduleWindow>().unwrap().days.is_empty());
        assert!("mon 9-18".parse::<ScheduleWindow>().is_err());
    }

    #[test]
    fn schedule_windows_cover_days_and_cross_midnight() {
        let office: ScheduleWindow = "mon-fri 09:00-18:00".parse().unwrap();
        let night: ScheduleWindow = "fri 22:00-06:00".parse().unwrap();

        assert!(office.contains(at(16, 9, 0)));
        assert!(!office.contains(at(16, 18, 0)));
        assert!(!office.contains(at(21, 12, 0)), "Saturday is outside");

        assert!(night.contains(at(20, 23, 0)), "Friday night");
        assert!(
            night.contains(at(21, 5, 59)),
            "Saturday early morning belongs to Friday's window"
        );
        assert!(!night.contains(at(20, 5, 0)), "Friday morning belongs to Thursday");
    }

    #[test]
    fn pauses_outside_the_schedule_and_at_the_daily_cap() {
        let limits = Limits {
            daily_cap_bytes: Some(5 * GB),
            schedule: vec!["mon-fri 09:00-18:00".parse().unwrap()],
            ..Limits::default()
        };

        assert_eq!(pause_reason(&limits, &conditions(at(16, 10, 0))), None);
        assert_eq!(
            pause_reason(&limits, &conditions(at(16, 20, 0))),
            Some(PauseReason::Schedule)
        );
        assert_eq!(
            pause_reason(
                &limits,
                &Conditions {
                    bytes_today: 5 * GB,
                    ..conditions(at(16, 10, 0))
                }
            ),
            Some(PauseReason::DailyLimit)
        );
    }

    #[test]
    fn the_monthly_cap_pauses_and_the_upload_limit_is_the_tighter_of_two() {
        let limits = Limits {
            monthly_limit_gb: Some(100),
            ..Limits::default()
        };
        let month = |bytes_month| Conditions {
            bytes_month,
            ..conditions(at(16, 10, 0))
        };

        assert_eq!(pause_reason(&limits, &month(100 * GB - 1)), None);
        assert_eq!(pause_reason(&limits, &month(100 * GB)), Some(PauseReason::MonthlyLimit));

        // 20 Mbit/s by default, 0 removes the limit, and a lower speed cap wins over a higher upload limit.
        assert_eq!(Limits::default().upload_bytes_per_sec(), Some(2_500_000));
        assert_eq!(
            Limits {
                upload_limit_mbps: 0,
                ..Limits::default()
            }
            .upload_bytes_per_sec(),
            None
        );
        assert_eq!(
            Limits {
                max_bytes_per_sec: Some(1_000),
                ..Limits::default()
            }
            .upload_bytes_per_sec(),
            Some(1_000)
        );
    }

    #[test]
    fn manual_pause_expires_and_power_pauses_follow_preferences() {
        let now = at(16, 10, 0);
        let until = now.and_utc() + Duration::hours(1);
        let on_battery = PowerStatus {
            on_battery: true,
            metered: true,
        };
        let limits = Limits::default();

        assert_eq!(
            pause_reason(
                &limits,
                &Conditions {
                    manual_until: Some(until),
                    ..conditions(now)
                }
            ),
            Some(PauseReason::Manual { until })
        );
        assert_eq!(
            pause_reason(
                &limits,
                &Conditions {
                    manual_until: Some(until),
                    ..conditions(now + Duration::hours(2))
                }
            ),
            None
        );
        assert_eq!(
            pause_reason(
                &limits,
                &Conditions {
                    power: on_battery,
                    ..conditions(now)
                }
            ),
            Some(PauseReason::Battery)
        );
        assert_eq!(
            pause_reason(
                &Limits {
                    pause_on_battery: false,
                    ..limits.clone()
                },
                &Conditions {
                    power: on_battery,
                    ..conditions(now)
                }
            ),
            Some(PauseReason::Metered)
        );
        assert_eq!(
            pause_reason(
                &Limits {
                    pause_on_battery: false,
                    pause_on_metered: false,
                    ..limits
                },
                &Conditions {
                    power: on_battery,
                    ..conditions(now)
                }
            ),
            None
        );
    }
}
