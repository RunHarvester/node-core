//! Signed release manifest checks and self-update for RunHarvester Node.
//!
//! Flow: [`Updater::check`] fetches `manifest.json` and `manifest.json.sig`, verifies the ed25519 signature over
//! the exact bytes with the compiled-in key, then [`decide`]s. [`Updater::download`] streams the artifact with a
//! size cap and SHA-256 check. [`Updater::run`] does both periodically and hands back a [`ReadyUpdate`] when it may
//! be installed; the host stops the node, calls [`Updater::install`] and then [`restart`].

pub mod decision;
#[cfg(feature = "client")]
pub mod download;
pub mod error;
#[cfg(feature = "client")]
pub mod install;
pub mod macos;
pub mod manifest;
pub mod platform;
#[cfg(feature = "client")]
pub mod release;
#[cfg(feature = "client")]
pub mod updater;

pub use decision::{Target, UpdateDecision, UpdateInputs, decide, rollout_bucket};
pub use error::{InstallBlock, Result, UpdateError};
#[cfg(feature = "client")]
pub use install::{cleanup_stale_install, restart};
pub use manifest::{
    DEFAULT_MANIFEST_URL, Manifest, RELEASE_PUBLIC_KEY, SIGNATURE_SUFFIX, embedded_release_key, verify_manifest,
};
pub use platform::Platform;
pub use semver::Version;
#[cfg(feature = "client")]
pub use updater::{ReadyUpdate, UpdateHost, UpdateStatus, Updater, UpdaterConfig};

#[cfg(all(test, feature = "client"))]
pub(crate) mod test_support {
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
    };

    static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

    pub fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rh-node-update-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));

        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
