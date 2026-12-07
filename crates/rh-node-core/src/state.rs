//! What UIs observe. Volumes only: no host names or addresses ever appear here.

use chrono::{DateTime, Utc};
use serde::Serialize;

pub const HOURS_PER_DAY: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PauseReason {
    /// "Pause for an hour" from the tray or the CLI.
    Manual {
        until: DateTime<Utc>,
    },
    Battery,
    Metered,
    /// Outside the owner's weekly schedule.
    Schedule,
    DailyLimit,
    /// The owner's monthly volume was used up; a new month lifts it.
    MonthlyLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NodeState {
    SignedOut,
    Connecting,
    OnlinePrivate,
    /// The tunnel stays up; every open is refused as unavailable until the reason clears.
    Paused {
        reason: PauseReason,
    },
    /// The on/off switch stays on; the next attempt is scheduled.
    GatewayUnreachable {
        attempt: u32,
        retry_at: DateTime<Utc>,
    },
    /// No reconnects until the owner signs in again.
    AccessRevoked,
    /// The gateway refuses this version.
    UpdateRequired,
    /// Another connection of this node took over the tunnel.
    Replaced,
}

impl NodeState {
    /// One-line English text; the state is always named with its reason, never only by colour.
    pub fn describe(&self) -> String {
        match self {
            Self::SignedOut => "Signed out".to_owned(),
            Self::Connecting => "Connecting…".to_owned(),
            Self::OnlinePrivate => "Online".to_owned(),
            Self::Paused { reason } => format!("Paused: {}", reason.describe()),
            Self::GatewayUnreachable { attempt, retry_at } => {
                format!(
                    "Can't reach RunHarvester, retry #{attempt} at {}",
                    retry_at.format("%H:%M:%S UTC")
                )
            }
            Self::AccessRevoked => "Access revoked; sign in again".to_owned(),
            Self::UpdateRequired => "Update required".to_owned(),
            Self::Replaced => "Stopped: this node connected from another place".to_owned(),
        }
    }
}

impl PauseReason {
    pub fn describe(&self) -> String {
        match self {
            Self::Manual { until } => format!("paused by you until {}", until.format("%H:%M UTC")),
            Self::Battery => "running on battery power".to_owned(),
            Self::Metered => "this connection is metered".to_owned(),
            Self::Schedule => "outside your schedule".to_owned(),
            Self::DailyLimit => "daily data cap reached".to_owned(),
            Self::MonthlyLimit => "monthly data volume reached".to_owned(),
        }
    }
}

/// Display counters. The gateway's numbers are authoritative. `up` is node → gateway, `down` is the reverse.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NodeStats {
    pub speed_up_bytes_per_sec: u64,
    pub speed_down_bytes_per_sec: u64,
    pub bytes_today_up: u64,
    pub bytes_today_down: u64,
    pub sessions_today: u64,
    pub active_sessions: u64,
    /// Bytes in both directions per local hour of today.
    pub hourly_bytes: [u64; HOURS_PER_DAY],
    /// Local time a connection through this node was last open today; never where it went.
    pub last_session_at: Option<chrono::NaiveDateTime>,
}

impl NodeStats {
    pub fn bytes_today(&self) -> u64 {
        self.bytes_today_up + self.bytes_today_down
    }
}
