//! What to do with a verified manifest: pure, so every update rule is unit-tested.

use semver::Version;
use sha2::{Digest, Sha256};

use crate::{
    manifest::{Artifact, Manifest},
    platform::Platform,
};

const PERCENT: u64 = 100;
const BUCKET_BYTES: usize = 8;

#[derive(Debug, Clone, Copy)]
pub struct UpdateInputs<'a> {
    pub current: &'a Version,
    pub platform: Platform,
    /// Registered node id; an unregistered node only takes full (100 %) rollouts.
    pub node_id: Option<&'a str>,
    /// The owner's "Install updates automatically" setting.
    pub auto_install: bool,
    /// The gateway refused this version with 426 / `update_required`.
    pub gateway_requires_update: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub version: Version,
    pub artifact: Artifact,
    pub notes_url: Option<String>,
    pub mandatory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateDecision {
    None,
    /// Automatic install is off: only tell the owner.
    Notify(Version),
    /// Download now, install once the node has no open sessions or at next start.
    DownloadAndInstallWhenIdle(Target),
    /// Below `min_supported` or refused by the gateway: install regardless of the setting and open sessions.
    InstallNow(Target),
}

/// Never returns a version at or below the running one: rollback is publishing a newer version.
pub fn decide(manifest: &Manifest, inputs: UpdateInputs<'_>) -> UpdateDecision {
    if !manifest.available || manifest.latest <= *inputs.current {
        return UpdateDecision::None;
    }

    let Some(release) = manifest.latest_release() else {
        return UpdateDecision::None;
    };
    let Some(artifact) = release.artifact(inputs.platform) else {
        return UpdateDecision::None;
    };

    let mandatory = *inputs.current < manifest.min_supported || inputs.gateway_requires_update;
    let target = Target {
        version: release.version.clone(),
        artifact: artifact.clone(),
        notes_url: release.notes_url.clone(),
        mandatory,
    };

    if mandatory {
        return UpdateDecision::InstallNow(target);
    }

    if !in_rollout(inputs.node_id, manifest.rollout_percent) {
        return UpdateDecision::None;
    }

    if inputs.auto_install {
        UpdateDecision::DownloadAndInstallWhenIdle(target)
    } else {
        UpdateDecision::Notify(target.version)
    }
}

/// First 8 bytes of `sha256(node_id)` as a big-endian `u64`, mod 100: stable per node, uniform across nodes.
pub fn rollout_bucket(node_id: &str) -> u8 {
    let digest = Sha256::digest(node_id.as_bytes());
    let mut prefix = [0; BUCKET_BYTES];

    prefix.copy_from_slice(&digest[..BUCKET_BYTES]);

    (u64::from_be_bytes(prefix) % PERCENT) as u8
}

fn in_rollout(node_id: Option<&str>, rollout_percent: u8) -> bool {
    match node_id {
        Some(id) => rollout_bucket(id) < rollout_percent,
        None => u64::from(rollout_percent) >= PERCENT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::manifest_json;

    fn manifest(latest: &str, min_supported: &str, rollout_percent: u8) -> Manifest {
        serde_json::from_slice(&manifest_json(latest, min_supported, rollout_percent)).unwrap()
    }

    fn inputs(current: &Version) -> UpdateInputs<'_> {
        UpdateInputs {
            current,
            platform: Platform::LinuxCli,
            node_id: Some("node-1"),
            auto_install: true,
            gateway_requires_update: false,
        }
    }

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn newer_version_downloads_and_waits_for_idle() {
        let current = version("0.1.0");
        let decision = decide(&manifest("0.2.0", "0.1.0", 100), inputs(&current));

        assert!(matches!(decision, UpdateDecision::DownloadAndInstallWhenIdle(ref t) if !t.mandatory));
    }

    #[test]
    fn never_downgrades_or_reinstalls() {
        for current in ["0.2.0", "0.3.0", "1.0.0"] {
            let current = version(current);

            assert_eq!(
                decide(&manifest("0.2.0", "0.1.0", 100), inputs(&current)),
                UpdateDecision::None
            );
        }
    }

    #[test]
    fn never_downgrades_even_when_the_gateway_demands_an_update() {
        let current = version("0.3.0");
        let decision = decide(
            &manifest("0.2.0", "0.4.0", 100),
            UpdateInputs {
                gateway_requires_update: true,
                ..inputs(&current)
            },
        );

        assert_eq!(decision, UpdateDecision::None);
    }

    #[test]
    fn below_min_supported_installs_now_despite_setting_and_rollout() {
        let current = version("0.1.0");
        let decision = decide(
            &manifest("0.3.0", "0.2.0", 0),
            UpdateInputs {
                auto_install: false,
                ..inputs(&current)
            },
        );

        assert!(matches!(decision, UpdateDecision::InstallNow(ref t) if t.mandatory));
    }

    #[test]
    fn gateway_refusal_installs_now() {
        let current = version("0.2.0");
        let decision = decide(
            &manifest("0.3.0", "0.1.0", 0),
            UpdateInputs {
                auto_install: false,
                gateway_requires_update: true,
                ..inputs(&current)
            },
        );

        assert!(matches!(decision, UpdateDecision::InstallNow(_)));
    }

    #[test]
    fn auto_install_off_only_notifies() {
        let current = version("0.1.0");
        let decision = decide(
            &manifest("0.2.0", "0.1.0", 100),
            UpdateInputs {
                auto_install: false,
                ..inputs(&current)
            },
        );

        assert_eq!(decision, UpdateDecision::Notify(version("0.2.0")));
    }

    #[test]
    fn kill_switch_and_missing_artifact_mean_nothing_to_do() {
        let current = version("0.1.0");
        let mut stopped = manifest("0.2.0", "0.2.0", 100);

        stopped.available = false;

        assert_eq!(decide(&stopped, inputs(&current)), UpdateDecision::None);
        assert_eq!(
            decide(
                &manifest("0.2.0", "0.1.0", 100),
                UpdateInputs {
                    platform: Platform::LinuxAppImage,
                    ..inputs(&current)
                }
            ),
            UpdateDecision::None
        );
    }

    #[test]
    fn the_board_only_takes_a_release_that_has_its_artifact() {
        // The manifest of the desktop releases has no `esp32s3-tdisplay` artifact, so the board stays put.
        let current = version("0.1.0");
        let board = UpdateInputs {
            platform: Platform::Esp32S3TDisplay,
            ..inputs(&current)
        };
        let mut with_firmware = manifest("0.2.0", "0.1.0", 100);

        assert_eq!(decide(&with_firmware, board), UpdateDecision::None);

        with_firmware.releases[0].artifacts.insert(
            Platform::Esp32S3TDisplay.key().to_owned(),
            Artifact {
                url: "https://example.com/rh-esp32s3.bin".into(),
                sha256: "00".into(),
                size: 1,
            },
        );

        assert!(matches!(
            decide(&with_firmware, board),
            UpdateDecision::DownloadAndInstallWhenIdle(ref t) if t.artifact.size == 1
        ));
    }

    #[test]
    fn rollout_bucket_is_deterministic_and_matches_the_formula() {
        let digest = Sha256::digest(b"node-1");
        let expected = u64::from_be_bytes(digest[..8].try_into().unwrap()) % 100;

        assert_eq!(u64::from(rollout_bucket("node-1")), expected);
        assert_eq!(rollout_bucket("node-1"), rollout_bucket("node-1"));
        assert!((0..1000).all(|i| rollout_bucket(&format!("n{i}")) < 100));
    }

    #[test]
    fn rollout_percent_boundaries() {
        let current = version("0.1.0");
        let bucket = rollout_bucket("node-1");
        let decide_at = |percent| decide(&manifest("0.2.0", "0.1.0", percent), inputs(&current));

        assert_eq!(decide_at(0), UpdateDecision::None);
        assert_eq!(decide_at(bucket), UpdateDecision::None);
        assert!(matches!(
            decide_at(bucket + 1),
            UpdateDecision::DownloadAndInstallWhenIdle(_)
        ));
        assert!(matches!(decide_at(100), UpdateDecision::DownloadAndInstallWhenIdle(_)));
    }

    #[test]
    fn unregistered_node_takes_only_full_rollouts() {
        let current = version("0.1.0");
        let anonymous = UpdateInputs {
            node_id: None,
            ..inputs(&current)
        };

        assert_eq!(decide(&manifest("0.2.0", "0.1.0", 99), anonymous), UpdateDecision::None);
        assert!(matches!(
            decide(&manifest("0.2.0", "0.1.0", 100), anonymous),
            UpdateDecision::DownloadAndInstallWhenIdle(_)
        ));
    }

    #[test]
    fn rollout_spreads_nodes_roughly_evenly() {
        let inside = (0..10_000)
            .filter(|i| rollout_bucket(&format!("node-{i}")) < 25)
            .count();

        assert!((2_000..3_000).contains(&inside), "{inside}");
    }
}
