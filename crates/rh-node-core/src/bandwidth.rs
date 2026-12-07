//! Token bucket shared by all streams of one direction.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// Burst allowance: one second of traffic at the configured rate.
const BURST_SECONDS: f64 = 1.0;

#[derive(Debug)]
pub struct TokenBucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    refilled_at: Instant,
}

impl TokenBucket {
    pub fn new(bytes_per_sec: u64, now: Instant) -> Self {
        let rate = bytes_per_sec as f64;
        let capacity = rate * BURST_SECONDS;

        Self {
            rate,
            capacity,
            tokens: capacity,
            refilled_at: now,
        }
    }

    /// Spends `bytes` and returns how long the caller must wait before sending them. The balance may go negative,
    /// so a chunk larger than the burst still passes, followed by a proportional wait.
    pub fn reserve(&mut self, bytes: u64, now: Instant) -> Duration {
        let elapsed = now.saturating_duration_since(self.refilled_at).as_secs_f64();

        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity) - bytes as f64;
        self.refilled_at = now;

        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

#[derive(Debug, Default)]
pub struct Bandwidth {
    bucket: Mutex<Option<(u64, TokenBucket)>>,
}

impl Bandwidth {
    /// `None` removes the limit. Setting the same rate keeps the current balance.
    pub fn set_rate(&self, bytes_per_sec: Option<u64>) {
        let mut bucket = self.bucket.lock().expect("bandwidth lock");

        if bucket.as_ref().map(|(rate, _)| *rate) != bytes_per_sec {
            *bucket = bytes_per_sec
                .filter(|rate| *rate > 0)
                .map(|rate| (rate, TokenBucket::new(rate, Instant::now())));
        }
    }

    pub async fn throttle(&self, bytes: usize) {
        let wait = self
            .bucket
            .lock()
            .expect("bandwidth lock")
            .as_mut()
            .map_or(Duration::ZERO, |(_, bucket)| {
                bucket.reserve(bytes as u64, Instant::now())
            });

        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: u64 = 1_000;

    #[test]
    fn allows_a_burst_then_paces_to_the_rate() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(RATE, start);

        assert_eq!(
            bucket.reserve(RATE, start),
            Duration::ZERO,
            "one second of burst is free"
        );
        assert_eq!(bucket.reserve(RATE / 2, start), Duration::from_millis(500));
        assert_eq!(
            bucket.reserve(RATE / 2, start + Duration::from_millis(500)),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn refills_over_time_but_never_beyond_the_burst() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(RATE, start);

        bucket.reserve(RATE, start);

        assert_eq!(bucket.reserve(RATE, start + Duration::from_secs(1)), Duration::ZERO);
        assert_eq!(
            bucket.reserve(2 * RATE, start + Duration::from_secs(60)),
            Duration::from_secs(1)
        );
    }
}
