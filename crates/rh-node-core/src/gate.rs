//! Decides, from the owner's limits, whether the node may carry traffic right now.

use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use chrono::{DateTime, Local, Utc};
use portable_atomic::AtomicU64;
use tokio::sync::watch;

use crate::{
    bandwidth::Bandwidth,
    limits::{Conditions, Limits, pause_reason},
    power::PowerStatus,
    state::PauseReason,
    stats::Direction,
};

/// The owner's switches for UDP and for the local network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerPolicy {
    pub allow_udp: bool,
    pub allow_local_network: bool,
}

#[derive(Debug)]
pub struct Gate {
    limits: Mutex<Limits>,
    manual_until: Mutex<Option<DateTime<Utc>>>,
    power: Mutex<PowerStatus>,
    /// Set once a host (mobile) feeds the power status itself; the runner's own `detect` polling then stays off.
    power_is_external: AtomicBool,
    bytes_today: AtomicU64,
    bytes_month: AtomicU64,
    reason: watch::Sender<Option<PauseReason>>,
    /// The switches the tunnel announced capabilities from: a change means the announcement is out of date.
    policy: watch::Sender<OwnerPolicy>,
    up: Bandwidth,
    down: Bandwidth,
}

impl Gate {
    pub fn new(limits: Limits) -> Self {
        let gate = Self {
            limits: Mutex::new(Limits::default()),
            manual_until: Mutex::new(None),
            power: Mutex::new(PowerStatus::default()),
            power_is_external: AtomicBool::new(false),
            bytes_today: AtomicU64::new(0),
            bytes_month: AtomicU64::new(0),
            reason: watch::Sender::new(None),
            policy: watch::Sender::new(OwnerPolicy {
                allow_udp: limits.allow_udp,
                allow_local_network: limits.allow_local_network,
            }),
            up: Bandwidth::default(),
            down: Bandwidth::default(),
        };

        gate.set_limits(limits);
        gate
    }

    pub fn limits(&self) -> Limits {
        self.limits.lock().expect("limits lock").clone()
    }

    pub fn set_limits(&self, limits: Limits) {
        self.up.set_rate(limits.upload_bytes_per_sec());
        self.down.set_rate(limits.max_bytes_per_sec);
        let policy = OwnerPolicy {
            allow_udp: limits.allow_udp,
            allow_local_network: limits.allow_local_network,
        };

        *self.limits.lock().expect("limits lock") = limits;
        self.policy
            .send_if_modified(|current| std::mem::replace(current, policy) != policy);
        self.evaluate();
    }

    pub fn pause_for(&self, duration: Duration) {
        let until = Utc::now() + chrono::Duration::from_std(duration).unwrap_or(chrono::Duration::MAX);

        *self.manual_until.lock().expect("pause lock") = Some(until);
        self.evaluate();
    }

    pub fn resume(&self) {
        self.manual_until.lock().expect("pause lock").take();
        self.evaluate();
    }

    pub fn set_power(&self, power: PowerStatus) {
        *self.power.lock().expect("power lock") = power;
    }

    /// Power status reported by the host platform (Android). From now on the runner no longer overwrites it.
    pub fn set_external_power(&self, power: PowerStatus) {
        self.power_is_external.store(true, Ordering::Relaxed);
        self.set_power(power);
        self.evaluate();
    }

    pub fn power_is_external(&self) -> bool {
        self.power_is_external.load(Ordering::Relaxed)
    }

    pub fn set_bytes_today(&self, bytes: u64) {
        self.bytes_today.store(bytes, Ordering::Relaxed);
    }

    pub fn set_bytes_this_month(&self, bytes: u64) {
        self.bytes_month.store(bytes, Ordering::Relaxed);
    }

    /// The owner's switches that decide what a flow may do, read without copying the rest of the limits.
    pub fn owner_policy(&self) -> OwnerPolicy {
        let limits = self.limits.lock().expect("limits lock");

        OwnerPolicy {
            allow_udp: limits.allow_udp,
            allow_local_network: limits.allow_local_network,
        }
    }

    /// Follows the owner's switches; the runner reconnects when they differ from what the tunnel announced.
    pub fn subscribe_policy(&self) -> watch::Receiver<OwnerPolicy> {
        self.policy.subscribe()
    }

    /// Recomputes the pause reason for the current moment and notifies subscribers when it changed.
    pub fn evaluate(&self) -> Option<PauseReason> {
        let now = Local::now();
        let conditions = Conditions {
            local: now.naive_local(),
            utc: now.to_utc(),
            manual_until: *self.manual_until.lock().expect("pause lock"),
            bytes_today: self.bytes_today.load(Ordering::Relaxed),
            bytes_month: self.bytes_month.load(Ordering::Relaxed),
            power: *self.power.lock().expect("power lock"),
        };
        let reason = pause_reason(&self.limits.lock().expect("limits lock"), &conditions);

        self.reason
            .send_if_modified(|current| std::mem::replace(current, reason) != reason);

        reason
    }

    pub fn current(&self) -> Option<PauseReason> {
        *self.reason.borrow()
    }

    pub fn subscribe(&self) -> watch::Receiver<Option<PauseReason>> {
        self.reason.subscribe()
    }

    pub async fn throttle(&self, direction: Direction, bytes: usize) {
        match direction {
            Direction::Up => self.up.throttle(bytes).await,
            Direction::Down => self.down.throttle(bytes).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BATTERY: PowerStatus = PowerStatus {
        on_battery: true,
        metered: false,
    };
    const METERED: PowerStatus = PowerStatus {
        on_battery: false,
        metered: true,
    };

    #[test]
    fn external_power_status_drives_the_battery_and_metered_pauses() {
        let gate = Gate::new(Limits::default());

        assert!(!gate.power_is_external());
        assert_eq!(gate.current(), None);

        gate.set_external_power(BATTERY);
        assert!(gate.power_is_external());
        assert_eq!(gate.current(), Some(PauseReason::Battery));

        gate.set_external_power(PowerStatus::default());
        assert_eq!(gate.current(), None);

        gate.set_external_power(METERED);
        assert_eq!(gate.current(), Some(PauseReason::Metered));

        gate.set_external_power(PowerStatus::default());
        assert_eq!(gate.current(), None);
    }

    #[test]
    fn external_power_status_is_ignored_when_the_owner_allows_battery_and_metered() {
        let gate = Gate::new(Limits {
            pause_on_battery: false,
            pause_on_metered: false,
            ..Limits::default()
        });

        gate.set_external_power(PowerStatus {
            on_battery: true,
            metered: true,
        });

        assert_eq!(gate.current(), None);
    }
}
