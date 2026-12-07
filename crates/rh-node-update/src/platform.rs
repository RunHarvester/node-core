use std::path::Path;

use crate::macos;

/// Which artifact of a release this build installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    /// Per-user NSIS installer with the desktop app and `rh-node.exe` (packaging/windows).
    Windows,
    /// The same installer built for Windows on ARM.
    WindowsArm64,
    /// Self-replacing AppImage; the running file is `$APPIMAGE`.
    LinuxAppImage,
    /// The bare `rh-node` binary from the CLI tarball, with the OS keychain.
    LinuxCli,
    /// The minimal static (musl) x86_64 build without the keychain: secrets live in a file. Its own key, because a
    /// node that updates itself from the keychain build to this one would lose its refresh token and device key.
    LinuxMinCli,
    /// The other CLI builds are the minimal static musl ones (also the OpenWrt artifacts); no keychain build of
    /// these CPUs exists, so each CPU has a key of its own. ARM is hard-float only (`eabihf`).
    LinuxCliAarch64,
    LinuxCliArmv7Hf,
    LinuxCliArmv6Hf,
    LinuxCliMips,
    LinuxCliMipsel,
    /// A universal (arm64 + x86_64) `.app` in a zip, replaced in place by `ditto` and `rename` (packaging/macos).
    MacOsUniversal,
    /// The ESP32-S3 firmware app image (LilyGo T-Display-S3), written to the inactive OTA slot by the board itself.
    Esp32S3TDisplay,
}

pub const APPIMAGE_VARIABLE: &str = "APPIMAGE";

impl Platform {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Windows => "windows-x86_64",
            Self::WindowsArm64 => "windows-aarch64",
            Self::LinuxAppImage => "linux-x86_64-appimage",
            Self::LinuxCli => "linux-x86_64-cli",
            Self::LinuxMinCli => "linux-x86_64-min-cli",
            Self::LinuxCliAarch64 => "linux-aarch64-cli",
            Self::LinuxCliArmv7Hf => "linux-armv7hf-cli",
            Self::LinuxCliArmv6Hf => "linux-armv6hf-cli",
            Self::LinuxCliMips => "linux-mips-cli",
            Self::LinuxCliMipsel => "linux-mipsel-cli",
            Self::MacOsUniversal => "macos-universal",
            Self::Esp32S3TDisplay => "esp32s3-tdisplay",
        }
    }

    /// The headless `rh-node`. `None` where no artifact exists (macOS and other OSes and CPUs).
    pub fn for_cli() -> Option<Self> {
        cli_platform(
            std::env::consts::OS,
            std::env::consts::ARCH,
            CpuVariant {
                armv7: cfg!(target_feature = "v7"),
                hard_float: cfg!(target_abi = "eabihf"),
                little_endian: cfg!(target_endian = "little"),
                keychain: cfg!(feature = "keychain"),
            },
        )
    }

    pub const fn is_windows(self) -> bool {
        matches!(self, Self::Windows | Self::WindowsArm64)
    }

    /// The desktop app. On Linux only an AppImage can update itself, on macOS only a build inside an `.app` bundle;
    /// a development build cannot.
    pub fn for_desktop() -> Option<Self> {
        desktop_platform(
            std::env::consts::OS,
            std::env::consts::ARCH,
            std::env::var_os(APPIMAGE_VARIABLE).is_some(),
            std::env::current_exe().ok().as_deref(),
        )
    }
}

/// What `std::env::consts::ARCH` cannot tell: it reports `arm` for ARMv6 and ARMv7, soft and hard float, and `mips` for
/// both byte orders.
#[derive(Clone, Copy)]
struct CpuVariant {
    armv7: bool,
    hard_float: bool,
    little_endian: bool,
    /// Whether this binary keeps its secrets in the OS keychain.
    keychain: bool,
}

fn cli_platform(os: &str, arch: &str, cpu: CpuVariant) -> Option<Platform> {
    match (os, arch) {
        ("windows", "x86_64") => Some(Platform::Windows),
        ("windows", "aarch64") => Some(Platform::WindowsArm64),
        ("linux", "x86_64") if cpu.keychain => Some(Platform::LinuxCli),
        ("linux", "x86_64") => Some(Platform::LinuxMinCli),
        // Only minimal builds are published for these CPUs; a self-built keychain node must not swap to one.
        ("linux", _) if cpu.keychain => None,
        ("linux", "aarch64") => Some(Platform::LinuxCliAarch64),
        ("linux", "arm") if cpu.hard_float && cpu.armv7 => Some(Platform::LinuxCliArmv7Hf),
        ("linux", "arm") if cpu.hard_float => Some(Platform::LinuxCliArmv6Hf),
        ("linux", "mips") if cpu.little_endian => Some(Platform::LinuxCliMipsel),
        ("linux", "mips") => Some(Platform::LinuxCliMips),
        _ => None,
    }
}

fn desktop_platform(os: &str, arch: &str, appimage: bool, executable: Option<&Path>) -> Option<Platform> {
    match (os, arch) {
        ("windows", "x86_64") => Some(Platform::Windows),
        ("windows", "aarch64") => Some(Platform::WindowsArm64),
        ("linux", "x86_64") if appimage => Some(Platform::LinuxAppImage),
        ("macos", "aarch64" | "x86_64") if executable.and_then(macos::bundle_root).is_some() => {
            Some(Platform::MacOsUniversal)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_desktop_updates_only_from_inside_an_app_bundle() {
        let bundle_exe = Path::new("/Applications/RunHarvester Node.app/Contents/MacOS/rh-node-desktop");
        let dev_exe = Path::new("/Users/dev/proxy-client-node/target/release/rh-node-desktop");

        for arch in ["aarch64", "x86_64"] {
            assert_eq!(
                desktop_platform("macos", arch, false, Some(bundle_exe)),
                Some(Platform::MacOsUniversal)
            );
            assert_eq!(desktop_platform("macos", arch, false, Some(dev_exe)), None);
        }

        assert_eq!(desktop_platform("macos", "aarch64", false, None), None);
        assert_eq!(Platform::MacOsUniversal.key(), "macos-universal");
    }

    #[test]
    fn every_cli_cpu_has_its_own_manifest_key() {
        let cpu = |armv7, hard_float, little_endian, keychain| CpuVariant {
            armv7,
            hard_float,
            little_endian,
            keychain,
        };
        let cases = [
            ("windows", "x86_64", cpu(false, false, true, true), "windows-x86_64"),
            ("windows", "aarch64", cpu(false, false, true, true), "windows-aarch64"),
            ("linux", "x86_64", cpu(false, false, true, true), "linux-x86_64-cli"),
            (
                "linux",
                "x86_64",
                cpu(false, false, true, false),
                "linux-x86_64-min-cli",
            ),
            ("linux", "aarch64", cpu(false, false, true, false), "linux-aarch64-cli"),
            ("linux", "arm", cpu(true, true, true, false), "linux-armv7hf-cli"),
            ("linux", "arm", cpu(false, true, true, false), "linux-armv6hf-cli"),
            ("linux", "mips", cpu(false, false, false, false), "linux-mips-cli"),
            ("linux", "mips", cpu(false, false, true, false), "linux-mipsel-cli"),
        ];
        let mut keys = std::collections::HashSet::new();

        for (os, arch, variant, key) in cases {
            assert_eq!(cli_platform(os, arch, variant).unwrap().key(), key);
            assert!(keys.insert(key));
        }

        // Soft-float and ARMv5 builds never receive a hard-float image.
        assert_eq!(cli_platform("linux", "arm", cpu(true, false, true, false)), None);
        assert_eq!(cli_platform("macos", "aarch64", cpu(false, false, true, true)), None);
        assert_eq!(cli_platform("linux", "riscv64", cpu(false, false, true, true)), None);

        // A self-built keychain node on a CPU with only minimal builds keeps its secrets: no update.
        assert_eq!(cli_platform("linux", "aarch64", cpu(false, false, true, true)), None);
        assert_eq!(cli_platform("linux", "arm", cpu(true, true, true, true)), None);
        assert_eq!(cli_platform("linux", "mips", cpu(false, false, true, true)), None);
    }
}
