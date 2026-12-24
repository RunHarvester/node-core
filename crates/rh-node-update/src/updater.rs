//! The background service: check at start and every 6 h, download in the background, hand back an update once the
//! node is idle or at once when it is mandatory.

use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use reqwest::{Client, ClientBuilder, redirect};
use rh_tunnel_protocol::net_policy::{Transport, is_secure_url};
use semver::Version;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::{
    decision::{Target, UpdateDecision, UpdateInputs, decide},
    download::{MAX_MANIFEST_BYTES, download_artifact, fetch_bounded},
    error::{InstallBlock, Result, UpdateError},
    install::{cleanup_stale_install, install},
    manifest::{DEFAULT_MANIFEST_URL, SIGNATURE_SUFFIX, embedded_release_key, verify_manifest},
    platform::Platform,
};

pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Spread so nodes started together do not hit the website at the same second.
pub const CHECK_JITTER: Duration = Duration::from_secs(30 * 60);
/// After a failed check or download the next attempt comes sooner than the regular interval.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(30 * 60);
pub const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(15);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Artifacts live on GitHub Releases, which answers a download with a redirect to its object storage on another host.
/// Any host is fine: the signed manifest names the file by its SHA-256 and size.
const MAX_REDIRECTS: usize = 10;

/// Whether this build downloads and installs its own updates (the `self-update` feature, off in store builds).
const SELF_UPDATE: bool = cfg!(feature = "self-update");
const SELF_UPDATE_OFF: &str = "this build is updated by its store";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    Idle,
    Checking,
    UpToDate,
    /// Automatic install is off; the owner installs from the UI or `rh-node update apply`.
    UpdateAvailable {
        version: Version,
    },
    Downloading {
        version: Version,
        percent: u8,
    },
    /// Waiting for zero open sessions or the next start; [`Updater::restart_now`] skips the wait.
    ReadyToInstall {
        version: Version,
        mandatory: bool,
    },
    Installing {
        version: Version,
    },
    /// macOS only: the update is downloaded but the app may not replace itself where it sits (see [`InstallBlock`]);
    /// the old version keeps running until the owner fixes it.
    InstallBlocked {
        reason: InstallBlock,
    },
    Failed {
        reason: String,
    },
}

/// What the updater asks the running node.
pub trait UpdateHost: Send + Sync {
    fn node_id(&self) -> Option<String>;
    /// The "Install updates automatically" setting, read at every check.
    fn auto_install(&self) -> bool;
    fn open_sessions(&self) -> u64;
    /// The gateway refused this version.
    fn gateway_requires_update(&self) -> bool;
}

#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub manifest_url: String,
    /// Downloads go to `<data_dir>/updates`.
    pub data_dir: PathBuf,
    pub current_version: Version,
    pub platform: Platform,
    pub release_key: VerifyingKey,
    /// Windows only: whether our installer starts the desktop app after the silent install.
    pub relaunch_desktop_app: bool,
    pub check_interval: Duration,
    pub retry_interval: Duration,
    pub idle_poll_interval: Duration,
}

impl UpdaterConfig {
    pub fn new(data_dir: PathBuf, current_version: Version, platform: Platform) -> Self {
        Self {
            manifest_url: DEFAULT_MANIFEST_URL.to_owned(),
            data_dir,
            current_version,
            platform,
            release_key: embedded_release_key(),
            relaunch_desktop_app: false,
            check_interval: CHECK_INTERVAL,
            retry_interval: RETRY_INTERVAL,
            idle_poll_interval: IDLE_POLL_INTERVAL,
        }
    }
}

/// A verified download that may be installed now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyUpdate {
    pub target: Target,
    pub path: PathBuf,
}

pub struct Updater {
    config: UpdaterConfig,
    client: Client,
    status: watch::Sender<UpdateStatus>,
    wake: Notify,
    restart_requested: AtomicBool,
    self_update: bool,
}

impl Updater {
    pub fn new(config: UpdaterConfig) -> Result<Self> {
        if !is_secure_url(&config.manifest_url, Transport::Http) {
            return Err(UpdateError::InsecureUrl(config.manifest_url));
        }

        let client = client_builder().build()?;

        Ok(Self {
            config,
            client,
            status: watch::Sender::new(UpdateStatus::Idle),
            wake: Notify::new(),
            restart_requested: AtomicBool::new(false),
            self_update: SELF_UPDATE,
        })
    }

    pub fn subscribe(&self) -> watch::Receiver<UpdateStatus> {
        self.status.subscribe()
    }

    pub fn status(&self) -> UpdateStatus {
        self.status.borrow().clone()
    }

    /// "Restart now": install the update on offer, even with open sessions or with automatic install off. Does nothing
    /// while there is none.
    pub fn restart_now(&self) {
        if matches!(
            self.status(),
            UpdateStatus::ReadyToInstall { .. } | UpdateStatus::UpdateAvailable { .. }
        ) {
            self.restart_requested.store(true, Ordering::SeqCst);
            self.wake.notify_one();
        }
    }

    /// Checks without waiting for the next interval, e.g. right after the gateway refused this version.
    pub fn check_now(&self) {
        self.wake.notify_one();
    }

    /// Fetches the manifest and its signature, verifies, and decides. Leaves `Checking` behind on success.
    pub async fn check(&self, host: &dyn UpdateHost) -> Result<UpdateDecision> {
        self.check_with(host, host.auto_install()).await
    }

    async fn check_with(&self, host: &dyn UpdateHost, auto_install: bool) -> Result<UpdateDecision> {
        self.status.send_replace(UpdateStatus::Checking);

        let url = &self.config.manifest_url;
        let manifest = fetch_bounded(&self.client, url, MAX_MANIFEST_BYTES).await?;
        let signature = fetch_bounded(&self.client, &format!("{url}{SIGNATURE_SUFFIX}"), MAX_MANIFEST_BYTES).await?;
        let manifest = verify_manifest(
            &manifest,
            &String::from_utf8_lossy(&signature),
            &self.config.release_key,
        )?;

        manifest.ensure_current(chrono::Utc::now())?;

        let node_id = host.node_id();

        Ok(decide(
            &manifest,
            UpdateInputs {
                current: &self.config.current_version,
                platform: self.config.platform,
                node_id: node_id.as_deref(),
                auto_install,
                gateway_requires_update: host.gateway_requires_update(),
            },
        ))
    }

    /// Refused without the `self-update` feature.
    pub async fn download(&self, target: Target) -> Result<ReadyUpdate> {
        if !self.self_update {
            return Err(UpdateError::Unsupported(SELF_UPDATE_OFF));
        }

        let version = target.version.clone();
        let path = download_artifact(
            &self.client,
            &target,
            self.config.platform,
            &self.config.data_dir,
            |percent| {
                self.status.send_if_modified(|status| {
                    let next = UpdateStatus::Downloading {
                        version: version.clone(),
                        percent,
                    };
                    let changed = *status != next;

                    *status = next;
                    changed
                });
            },
        )
        .await?;

        self.status.send_replace(UpdateStatus::ReadyToInstall {
            version: target.version.clone(),
            mandatory: target.mandatory,
        });

        Ok(ReadyUpdate { target, path })
    }

    /// Replaces the build. Afterwards the caller stops the node and calls [`crate::restart`]. Refused without the
    /// `self-update` feature.
    pub fn install(&self, ready: &ReadyUpdate) -> Result<()> {
        if !self.self_update {
            return Err(UpdateError::Unsupported(SELF_UPDATE_OFF));
        }

        self.status.send_replace(UpdateStatus::Installing {
            version: ready.target.version.clone(),
        });

        let result = install(&ready.path, self.config.platform, self.config.relaunch_desktop_app);

        match &result {
            Err(UpdateError::Blocked(reason)) => {
                self.status
                    .send_replace(UpdateStatus::InstallBlocked { reason: *reason });
            }
            Err(error) => {
                self.status.send_replace(UpdateStatus::Failed {
                    reason: error.to_string(),
                });
            }
            Ok(()) => {}
        }

        result
    }

    /// Runs until an update should be installed now (returned) or `cancel` fires (`None`). A ready update that is
    /// still waiting at shutdown stays on disk and is installed at the next start, when no session is open yet.
    /// Without the `self-update` feature it only reports a newer version and never returns one.
    pub async fn run(&self, host: &dyn UpdateHost, cancel: CancellationToken) -> Option<ReadyUpdate> {
        // A build that never installs has no leftovers of its own to clean up.
        if self.self_update
            && let Err(error) = cleanup_stale_install(self.config.platform)
        {
            tracing::warn!(%error, "leftovers of an interrupted update stay for now");
        }

        loop {
            let wait = match self.cycle(host, &cancel).await {
                Ok(Some(ready)) => return Some(ready),
                Ok(None) => jittered(self.config.check_interval),
                Err(error) => {
                    tracing::warn!(%error, "update check failed; the running version stays");
                    self.status.send_replace(UpdateStatus::Failed {
                        reason: error.to_string(),
                    });
                    jittered(self.config.retry_interval)
                }
            };

            tokio::select! {
                _ = cancel.cancelled() => return None,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn cycle(&self, host: &dyn UpdateHost, cancel: &CancellationToken) -> Result<Option<ReadyUpdate>> {
        let requested = self.restart_requested.swap(false, Ordering::SeqCst);

        let target = match self.check_with(host, requested || host.auto_install()).await? {
            UpdateDecision::None => {
                self.status.send_replace(UpdateStatus::UpToDate);
                return Ok(None);
            }
            UpdateDecision::Notify(version) => {
                self.status.send_replace(UpdateStatus::UpdateAvailable { version });
                return Ok(None);
            }
            UpdateDecision::DownloadAndInstallWhenIdle(target) | UpdateDecision::InstallNow(target)
                if !self.self_update =>
            {
                self.status.send_replace(UpdateStatus::UpdateAvailable {
                    version: target.version,
                });
                return Ok(None);
            }
            UpdateDecision::DownloadAndInstallWhenIdle(target) | UpdateDecision::InstallNow(target) => target,
        };

        let ready = self.download(target).await?;

        Ok((requested || self.wait_until_installable(host, cancel).await).then_some(ready))
    }

    /// Waits for zero open sessions, "Restart now", or a mandatory update; `false` when cancelled first, or when the
    /// download has to be decided on again: the owner turned automatic install off, or a check is due (the release may
    /// have been withdrawn, or replaced by a newer one).
    async fn wait_until_installable(&self, host: &dyn UpdateHost, cancel: &CancellationToken) -> bool {
        let checked_at = Instant::now();

        loop {
            let mandatory = matches!(self.status(), UpdateStatus::ReadyToInstall { mandatory: true, .. });

            if mandatory || host.gateway_requires_update() || self.restart_requested.swap(false, Ordering::SeqCst) {
                return true;
            }

            if !host.auto_install() || checked_at.elapsed() >= self.config.check_interval {
                self.check_now();
                return false;
            }

            if host.open_sessions() == 0 {
                return true;
            }

            tokio::select! {
                _ = cancel.cancelled() => return false,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(self.config.idle_poll_interval) => {}
            }
        }
    }
}

/// The HTTP client of the manifest and the artifact downloads.
fn client_builder() -> ClientBuilder {
    Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .redirect(redirect::Policy::limited(MAX_REDIRECTS))
}

fn jittered(interval: Duration) -> Duration {
    let jitter_ms = CHECK_JITTER.as_millis() as u64;

    interval + Duration::from_millis(OsRng.next_u64() % jitter_ms.max(1))
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64},
        },
    };

    use axum::{
        Router,
        http::{StatusCode, header},
        routing::get,
    };
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        manifest::tests::{sign, test_key},
        test_support::temp_dir,
    };

    const BUILD: &[u8] = b"rh-node 0.2.0";
    const SHORT: Duration = Duration::from_millis(20);
    #[cfg(feature = "self-update")]
    const NOT_YET: Duration = Duration::from_millis(300);

    #[derive(Default)]
    struct Host {
        sessions: AtomicU64,
        auto_install: AtomicBool,
        refused: AtomicBool,
    }

    impl UpdateHost for Host {
        fn node_id(&self) -> Option<String> {
            Some("node-1".to_owned())
        }

        fn auto_install(&self) -> bool {
            self.auto_install.load(Ordering::SeqCst)
        }

        fn open_sessions(&self) -> u64 {
            self.sessions.load(Ordering::SeqCst)
        }

        fn gateway_requires_update(&self) -> bool {
            self.refused.load(Ordering::SeqCst)
        }
    }

    async fn serve_release(min_supported: &str) -> SocketAddr {
        serve_release_expiring(min_supported, None).await
    }

    async fn serve_release_expiring(min_supported: &str, expires_at: Option<&str>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut manifest = serde_json::json!({
            "schema": 1,
            "available": true,
            "latest": "0.2.0",
            "min_supported": min_supported,
            "rollout_percent": 100,
            "releases": [{
                "version": "0.2.0",
                "published_at": "2026-12-01T00:00:00Z",
                "artifacts": {
                    "linux-x86_64-cli": {
                        "url": format!("http://{address}/rh-node"),
                        "sha256": hex::encode(Sha256::digest(BUILD)),
                        "size": BUILD.len()
                    }
                }
            }]
        });

        if let Some(expires_at) = expires_at {
            manifest["expires_at"] = expires_at.into();
        }

        let manifest = manifest.to_string();
        let signature = sign(manifest.as_bytes());
        let app = Router::new()
            .route("/manifest.json", get(move || async move { manifest }))
            .route("/manifest.json.sig", get(move || async move { signature }))
            .route("/rh-node", get(|| async { BUILD }));

        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        address
    }

    fn updater(address: SocketAddr, current: &str) -> Arc<Updater> {
        let mut config = UpdaterConfig::new(
            temp_dir("updater"),
            Version::parse(current).unwrap(),
            Platform::LinuxCli,
        );

        config.manifest_url = format!("http://{address}/manifest.json");
        config.release_key = test_key().verifying_key();
        config.idle_poll_interval = SHORT;
        config.retry_interval = SHORT;

        Arc::new(Updater::new(config).unwrap())
    }

    fn start(
        updater: &Arc<Updater>,
        host: &Arc<Host>,
    ) -> (tokio::task::JoinHandle<Option<ReadyUpdate>>, CancellationToken) {
        let cancel = CancellationToken::new();
        let (updater, host, token) = (Arc::clone(updater), Arc::clone(host), cancel.clone());

        (
            tokio::spawn(async move { updater.run(host.as_ref(), token).await }),
            cancel,
        )
    }

    #[cfg(feature = "self-update")]
    async fn ready_status(updater: &Updater) {
        let mut status = updater.subscribe();

        status
            .wait_for(|s| matches!(s, UpdateStatus::ReadyToInstall { .. }))
            .await
            .unwrap();
    }

    #[cfg(feature = "self-update")]
    #[tokio::test]
    async fn waits_for_zero_open_sessions() {
        let updater = updater(serve_release("0.1.0").await, "0.1.0");
        let host = Arc::new(Host {
            sessions: AtomicU64::new(2),
            auto_install: AtomicBool::new(true),
            ..Host::default()
        });
        let (task, _cancel) = start(&updater, &host);

        ready_status(&updater).await;
        tokio::time::sleep(NOT_YET).await;
        assert!(!task.is_finished(), "must not install while sessions are open");

        host.sessions.store(0, Ordering::SeqCst);

        let ready = task.await.unwrap().unwrap();

        assert_eq!(std::fs::read(&ready.path).unwrap(), BUILD);
        assert_eq!(ready.target.version, Version::new(0, 2, 0));
    }

    #[cfg(feature = "self-update")]
    #[tokio::test]
    async fn restart_now_skips_the_idle_wait() {
        let updater = updater(serve_release("0.1.0").await, "0.1.0");
        let host = Arc::new(Host {
            sessions: AtomicU64::new(1),
            auto_install: AtomicBool::new(true),
            ..Host::default()
        });
        let (task, _cancel) = start(&updater, &host);

        ready_status(&updater).await;
        updater.restart_now();

        assert!(task.await.unwrap().is_some());
    }

    /// The window shows "Restart now" for an update that waits for the owner, too.
    #[cfg(feature = "self-update")]
    #[tokio::test]
    async fn restart_now_installs_an_update_while_automatic_install_is_off() {
        let updater = updater(serve_release("0.1.0").await, "0.1.0");
        let host = Arc::new(Host {
            sessions: AtomicU64::new(1),
            ..Host::default()
        });
        let (task, _cancel) = start(&updater, &host);

        updater
            .subscribe()
            .wait_for(|s| matches!(s, UpdateStatus::UpdateAvailable { .. }))
            .await
            .unwrap();
        updater.restart_now();

        let ready = tokio::time::timeout(Duration::from_secs(10), task).await;

        assert!(ready.expect("the request must install").unwrap().is_some());
    }

    #[cfg(feature = "self-update")]
    #[tokio::test]
    async fn turning_automatic_install_off_keeps_a_waiting_update_from_installing() {
        let updater = updater(serve_release("0.1.0").await, "0.1.0");
        let host = Arc::new(Host {
            sessions: AtomicU64::new(1),
            auto_install: AtomicBool::new(true),
            ..Host::default()
        });
        let (task, cancel) = start(&updater, &host);

        ready_status(&updater).await;
        host.auto_install.store(false, Ordering::SeqCst);
        host.sessions.store(0, Ordering::SeqCst);
        tokio::time::sleep(NOT_YET).await;

        assert!(!task.is_finished(), "the owner turned it off");
        assert!(matches!(updater.status(), UpdateStatus::UpdateAvailable { .. }));
        cancel.cancel();
        assert!(task.await.unwrap().is_none());
    }

    /// A node that is never idle still hears that a release was withdrawn or replaced.
    #[cfg(feature = "self-update")]
    #[tokio::test]
    async fn a_waiting_update_is_checked_again() {
        let mut updater = Arc::into_inner(updater(serve_release("0.1.0").await, "0.1.0")).unwrap();

        updater.config.check_interval = SHORT;

        let updater = Arc::new(updater);
        let host = Arc::new(Host {
            sessions: AtomicU64::new(1),
            auto_install: AtomicBool::new(true),
            ..Host::default()
        });
        let (task, _cancel) = start(&updater, &host);

        ready_status(&updater).await;

        let mut status = updater.subscribe();
        let checked = status.wait_for(|s| matches!(s, UpdateStatus::Checking));

        assert!(tokio::time::timeout(Duration::from_secs(10), checked).await.is_ok());
        assert!(!task.is_finished());
    }

    #[cfg(feature = "self-update")]
    #[tokio::test]
    async fn mandatory_update_does_not_wait_for_sessions_or_the_setting() {
        let updater = updater(serve_release("0.2.0").await, "0.1.0");
        let host = Arc::new(Host {
            sessions: AtomicU64::new(5),
            ..Host::default()
        });
        let (task, _cancel) = start(&updater, &host);

        let ready = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert!(ready.target.mandatory);
    }

    #[tokio::test]
    async fn auto_install_off_reports_availability_only() {
        let updater = updater(serve_release("0.1.0").await, "0.1.0");
        let host = Arc::new(Host::default());
        let (task, cancel) = start(&updater, &host);
        let mut status = updater.subscribe();

        status
            .wait_for(|s| matches!(s, UpdateStatus::UpdateAvailable { .. }))
            .await
            .unwrap();
        cancel.cancel();

        assert!(task.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_expired_manifest_fails_without_installing() {
        let address = serve_release_expiring("0.2.0", Some("2020-01-01T00:00:00Z")).await;
        let updater = updater(address, "0.1.0");
        let host = Arc::new(Host::default());
        let (task, cancel) = start(&updater, &host);
        let mut status = updater.subscribe();

        let failed = status
            .wait_for(|s| matches!(s, UpdateStatus::Failed { .. }))
            .await
            .unwrap()
            .clone();

        cancel.cancel();

        assert!(matches!(failed, UpdateStatus::Failed { reason } if reason.contains("expired")));
        assert!(
            task.await.unwrap().is_none(),
            "a mandatory update must not install from an expired manifest"
        );
    }

    #[test]
    fn refuses_a_plain_text_manifest_url_outside_loopback() {
        let mut config = UpdaterConfig::new(temp_dir("insecure"), Version::new(0, 1, 0), Platform::LinuxCli);

        config.manifest_url = "http://runharvester.com/node/releases/manifest.json".into();

        assert!(matches!(Updater::new(config), Err(UpdateError::InsecureUrl(_))));
    }

    /// A store build: the store updates the app, so even a mandatory release is only reported, never fetched.
    #[tokio::test]
    async fn without_self_update_a_release_is_reported_but_never_downloaded_or_installed() {
        let updater = updater(serve_release("0.2.0").await, "0.1.0");
        let mut updater = Arc::into_inner(updater).unwrap();

        updater.self_update = false;

        let updater = Arc::new(updater);
        let host = Arc::new(Host {
            auto_install: AtomicBool::new(true),
            ..Host::default()
        });
        let (task, cancel) = start(&updater, &host);
        let mut status = updater.subscribe();

        status
            .wait_for(|s| matches!(s, UpdateStatus::UpdateAvailable { .. }))
            .await
            .unwrap();
        cancel.cancel();
        assert!(task.await.unwrap().is_none());

        let UpdateDecision::InstallNow(target) = updater.check(host.as_ref()).await.unwrap() else {
            panic!("a release above min_supported is mandatory");
        };
        let ready = ReadyUpdate {
            target: target.clone(),
            path: updater.config.data_dir.join("never-downloaded"),
        };

        assert!(matches!(
            updater.download(target).await,
            Err(UpdateError::Unsupported(_))
        ));
        assert!(matches!(updater.install(&ready), Err(UpdateError::Unsupported(_))));
        assert!(!updater.config.data_dir.join(crate::download::UPDATES_DIR).exists());
    }

    #[cfg(not(feature = "self-update"))]
    #[test]
    fn a_build_without_the_feature_never_updates_itself() {
        let config = UpdaterConfig::new(temp_dir("store"), Version::new(0, 1, 0), Platform::Windows);

        assert!(!Updater::new(config).unwrap().self_update);
    }

    /// The manifest stays on runharvester.com while the artifacts move to GitHub Releases: a signed manifest that
    /// points there is accepted, and the download follows GitHub's redirect to its object storage on another host.
    #[tokio::test]
    async fn accepts_and_downloads_an_artifact_from_github_releases() {
        const RELEASE_PATH: &str = "/RunHarvester/node-desktop/releases/download/v0.2.0/rh-node-linux-x86_64";
        const STORAGE_PATH: &str = "/github-production-release-asset/rh-node-linux-x86_64";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let storage_url = format!("http://objects.githubusercontent.com:{port}{STORAGE_PATH}");
        let app = Router::new()
            .route(
                RELEASE_PATH,
                get(move || async move { (StatusCode::FOUND, [(header::LOCATION, storage_url)]) }),
            )
            .route(STORAGE_PATH, get(|| async { BUILD }));

        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let manifest = serde_json::json!({
            "schema": 1,
            "available": true,
            "latest": "0.2.0",
            "min_supported": "0.1.0",
            "rollout_percent": 100,
            "releases": [{
                "version": "0.2.0",
                "published_at": "2026-12-01T00:00:00Z",
                "artifacts": {
                    "linux-x86_64-cli": {
                        "url": format!("https://github.com{RELEASE_PATH}"),
                        "sha256": hex::encode(Sha256::digest(BUILD)),
                        "size": BUILD.len()
                    }
                }
            }]
        })
        .to_string();
        let manifest = verify_manifest(
            manifest.as_bytes(),
            &sign(manifest.as_bytes()),
            &test_key().verifying_key(),
        )
        .unwrap();
        let release = manifest.latest_release().unwrap();
        let mut target = Target {
            version: release.version.clone(),
            artifact: release.artifact(Platform::LinuxCli).unwrap().clone(),
            notes_url: None,
            mandatory: false,
        };

        // The test server speaks plain HTTP on a random port; both GitHub hosts resolve to it.
        target.artifact.url = target
            .artifact
            .url
            .replace("https://github.com", &format!("http://github.com:{port}"));

        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        let client = client_builder()
            .resolve("github.com", loopback)
            .resolve("objects.githubusercontent.com", loopback)
            .build()
            .unwrap();
        let path = download_artifact(&client, &target, Platform::LinuxCli, &temp_dir("github"), |_| {})
            .await
            .unwrap();

        assert_eq!(std::fs::read(path).unwrap(), BUILD);
    }

    #[tokio::test]
    async fn bad_signature_fails_and_keeps_the_current_version() {
        let address = serve_release("0.1.0").await;
        let mut config = UpdaterConfig::new(temp_dir("badsig"), Version::new(0, 1, 0), Platform::LinuxCli);

        config.manifest_url = format!("http://{address}/manifest.json");

        let updater = Updater::new(config).unwrap();

        assert!(matches!(
            updater.check(&Host::default()).await,
            Err(crate::UpdateError::BadSignature)
        ));
    }
}
