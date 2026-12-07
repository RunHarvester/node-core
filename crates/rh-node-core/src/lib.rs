//! Headless core of RunHarvester Node: sign-in, device key, tunnel loop, owner limits and observable state.
//!
//! No UI types live here: the GPUI shell and the `rh-node` CLI both drive a [`Node`] and watch its
//! [`NodeState`] and [`NodeStats`] channels.

pub mod access;
pub mod account;
pub mod api;
pub mod backoff;
pub mod bandwidth;
pub mod config;
pub mod datagram_cap;
pub mod dns;
pub mod error;
pub mod exit_ip;
pub mod gate;
pub mod limits;
pub mod logging;
pub mod node;
pub mod oauth;
pub mod power;
pub mod relay;
mod runner;
pub mod secrets;
pub mod settings;
mod sharing;
pub mod state;
pub mod stats;
pub mod tunnel;

pub use api::{AccessEntry, AccessStatus, AccountInfo};
pub use config::{APP_VERSION, NodeConfig, SecretBackend};
pub use error::{CoreError, Result};
pub use exit_ip::{ExitAddress, exit_address};
pub use limits::{Limits, ScheduleWindow};
pub use node::{Node, computer_name};
pub use settings::Settings;
pub use state::{NodeState, NodeStats, PauseReason};
pub use tokio_util::sync::CancellationToken;
