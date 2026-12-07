//! Reconnect delays while the gateway is unreachable.

use std::time::Duration;

use rand_core::{OsRng, RngCore};

pub const BACKOFF_BASE: Duration = Duration::from_secs(1);
pub const BACKOFF_CAP: Duration = Duration::from_secs(60);

/// Exponential delay capped at [`BACKOFF_CAP`], with "equal jitter": half fixed, half random, so thousands of nodes
/// do not reconnect in lockstep after a gateway restart. `jitter` is in `0.0..=1.0`.
pub fn backoff_delay(attempt: u32, jitter: f64) -> Duration {
    let exponential = BACKOFF_BASE
        .saturating_mul(2u32.saturating_pow(attempt))
        .min(BACKOFF_CAP);
    let half = exponential / 2;

    half + half.mul_f64(jitter.clamp(0.0, 1.0))
}

pub fn random_jitter() -> f64 {
    f64::from(OsRng.next_u32()) / f64::from(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_exponentially_and_stops_at_the_cap() {
        assert_eq!(backoff_delay(0, 1.0), BACKOFF_BASE);
        assert_eq!(backoff_delay(3, 1.0), BACKOFF_BASE * 8);
        assert_eq!(backoff_delay(30, 1.0), BACKOFF_CAP);
        assert_eq!(backoff_delay(u32::MAX, 1.0), BACKOFF_CAP);

        for attempt in 0..10 {
            assert!(backoff_delay(attempt, 1.0) <= backoff_delay(attempt + 1, 1.0));
        }
    }

    #[test]
    fn jitter_stays_within_the_upper_half() {
        for attempt in 0..20 {
            let delay = backoff_delay(attempt, random_jitter());
            let ceiling = backoff_delay(attempt, 1.0);

            assert!(delay >= ceiling / 2 && delay <= ceiling);
        }
    }
}
