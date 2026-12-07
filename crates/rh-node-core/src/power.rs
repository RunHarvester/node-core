//! Battery and metered-network detection for the "pause on battery / metered connection" limits.
//!
//! Windows: `GetSystemPowerStatus` and the WinRT connection cost of the internet profile.
//! Linux: batteries under `/sys/class/power_supply`; metered detection is not implemented (it needs NetworkManager
//! over D-Bus) and always reports "not metered".
//! macOS: `IOPSGetTimeRemainingEstimate` tells whether the Mac runs on a battery; a metered network is not detected
//! and always reports "not metered". Other platforms report neither.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PowerStatus {
    pub on_battery: bool,
    pub metered: bool,
}

impl PowerStatus {
    /// Blocking: may call into the OS; run it off the async executor.
    pub fn detect() -> Self {
        Self {
            on_battery: platform::on_battery(),
            metered: platform::metered(),
        }
    }
}

#[cfg(windows)]
mod platform {
    use windows::{
        Networking::Connectivity::{NetworkCostType, NetworkInformation},
        Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS},
    };

    const AC_LINE_OFFLINE: u8 = 0;

    pub fn on_battery() -> bool {
        let mut status = SYSTEM_POWER_STATUS::default();

        // SAFETY: the pointer refers to a live, properly aligned struct for the duration of the call.
        unsafe { GetSystemPowerStatus(&mut status) }.is_ok() && status.ACLineStatus == AC_LINE_OFFLINE
    }

    pub fn metered() -> bool {
        NetworkInformation::GetInternetConnectionProfile()
            .and_then(|profile| profile.GetConnectionCost())
            .and_then(|cost| cost.NetworkCostType())
            .is_ok_and(|cost| cost == NetworkCostType::Fixed || cost == NetworkCostType::Variable)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{fs, path::Path};

    const POWER_SUPPLY_DIR: &str = "/sys/class/power_supply";
    const BATTERY_TYPE: &str = "Battery";
    const DISCHARGING: &str = "Discharging";

    pub fn on_battery() -> bool {
        let Ok(supplies) = fs::read_dir(POWER_SUPPLY_DIR) else {
            return false;
        };

        supplies.flatten().any(|supply| {
            let read = |name: &str| read_trimmed(&supply.path().join(name));

            read("type").as_deref() == Some(BATTERY_TYPE) && read("status").as_deref() == Some(DISCHARGING)
        })
    }

    pub fn metered() -> bool {
        false
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        fs::read_to_string(path).ok().map(|value| value.trim().to_owned())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    /// `kIOPSTimeRemainingUnlimited`: the estimate while the Mac is on mains power (or has no battery at all).
    const TIME_REMAINING_UNLIMITED: f64 = -2.0;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        /// Seconds of battery left, `-1.0` while still unknown, `-2.0` on mains power.
        fn IOPSGetTimeRemainingEstimate() -> f64;
    }

    pub fn on_battery() -> bool {
        // SAFETY: takes no arguments and returns a plain double.
        unsafe { IOPSGetTimeRemainingEstimate() != TIME_REMAINING_UNLIMITED }
    }

    pub fn metered() -> bool {
        false
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    pub fn on_battery() -> bool {
        false
    }

    pub fn metered() -> bool {
        false
    }
}
