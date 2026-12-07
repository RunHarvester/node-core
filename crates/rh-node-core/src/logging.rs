//! Log output of the node binaries (`rh-node`, `rh-node-app`).

use tracing_subscriber::EnvFilter;

pub const DEFAULT_LOG_FILTER: &str = "info";

/// Logs to stdout at `RUST_LOG`, or at [`DEFAULT_LOG_FILTER`] when it is unset or invalid.
pub fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER)))
        .init();
}
