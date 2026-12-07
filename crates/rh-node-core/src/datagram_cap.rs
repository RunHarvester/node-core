//! The hard ceiling of a UDP association: no association, whatever the center says or fails to say, moves more
//! than this in either direction. A datagram over the ceiling is dropped; the association goes on.

use std::time::Instant;

pub const ASSOCIATION_MAX_PPS: u32 = 5000;
pub const ASSOCIATION_MAX_MBPS: u32 = 50;

const BITS_PER_BYTE: u64 = 8;
const BITS_PER_MEGABIT: u64 = 1_000_000;

/// Two token buckets, packets and bytes, each holding one second of the ceiling.
#[derive(Debug)]
pub struct DatagramCap {
    packets_per_sec: f64,
    bytes_per_sec: f64,
    packets: f64,
    bytes: f64,
    refilled_at: Instant,
}

impl DatagramCap {
    pub fn new(now: Instant) -> Self {
        Self::with_ceiling(ASSOCIATION_MAX_PPS, ASSOCIATION_MAX_MBPS, now)
    }

    fn with_ceiling(pps: u32, mbps: u32, now: Instant) -> Self {
        let packets_per_sec = f64::from(pps);
        let bytes_per_sec = (u64::from(mbps) * BITS_PER_MEGABIT / BITS_PER_BYTE) as f64;

        Self {
            packets_per_sec,
            bytes_per_sec,
            packets: packets_per_sec,
            bytes: bytes_per_sec,
            refilled_at: now,
        }
    }

    /// Whether a datagram of `bytes` fits under the ceiling now; it is counted only when it does.
    pub fn admit(&mut self, bytes: usize, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.refilled_at).as_secs_f64();

        self.packets = (self.packets + elapsed * self.packets_per_sec).min(self.packets_per_sec);
        self.bytes = (self.bytes + elapsed * self.bytes_per_sec).min(self.bytes_per_sec);
        self.refilled_at = now;

        if self.packets < 1.0 || self.bytes < bytes as f64 {
            return false;
        }

        self.packets -= 1.0;
        self.bytes -= bytes as f64;

        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn packets_and_bytes_are_each_a_ceiling_that_refills_with_time() {
        let start = Instant::now();
        let mut cap = DatagramCap::new(start);

        // 5000 small packets fit in the first second, the 5001st does not.
        let admitted = (0..ASSOCIATION_MAX_PPS + 1000)
            .filter(|_| cap.admit(100, start))
            .count();

        assert_eq!(admitted, ASSOCIATION_MAX_PPS as usize);
        assert!(
            cap.admit(100, start + Duration::from_millis(500)),
            "half a second refills 2500 packets"
        );

        // 50 Mbit/s is 6.25 MB/s: large datagrams stay far below the packet ceiling and the bytes ceiling holds.
        let mut cap = DatagramCap::new(start);
        let big = (0..200).filter(|_| cap.admit(65_000, start)).count();

        assert_eq!(big, 96, "6.25 MB of the first second");
    }
}
