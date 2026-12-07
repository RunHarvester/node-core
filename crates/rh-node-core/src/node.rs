//! The node handle UIs hold: sign-in, settings, pause controls and observable state.

use std::{
    fs,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Local;
use tokio::sync::watch;

use crate::{
    account::Account,
    api::{AccountInfo, ApiClient, DeviceRegistration},
    config::{APP_VERSION, NodeConfig},
    error::Result,
    gate::Gate,
    limits::Limits,
    oauth::{AuthorizationRequest, LoopbackListener},
    power::PowerStatus,
    relay::Relay,
    secrets::SecretStore,
    settings::Settings,
    state::{NodeState, NodeStats},
    stats::{DailyStats, MonthlyStats, StatsAccumulator, Traffic},
    tunnel::DEAD_PEER_TIMEOUT,
};

const FALLBACK_NODE_NAME: &str = "RunHarvester Node";
const HOSTNAME_FILE: &str = "/etc/hostname";
const HOSTNAME_VARIABLES: &[&str] = &["COMPUTERNAME", "HOSTNAME"];

pub struct Node {
    pub(crate) config: NodeConfig,
    pub(crate) account: Account,
    settings: Mutex<Settings>,
    pub(crate) gate: Arc<Gate>,
    pub(crate) traffic: Arc<Traffic>,
    pub(crate) stats: Mutex<StatsAccumulator>,
    /// Tunnel state before pauses are applied on top.
    pub(crate) connection: Mutex<NodeState>,
    state: watch::Sender<NodeState>,
    pub(crate) stats_tx: watch::Sender<NodeStats>,
    /// Learned from the gateway config on each connect; `None` until the first one.
    pub(crate) account_info: Mutex<Option<AccountInfo>>,
    /// Gateway silence after which the tunnel is reconnected.
    pub(crate) dead_peer_timeout: Duration,
}

impl Node {
    pub fn new(config: NodeConfig) -> Result<Self> {
        config.validate()?;
        fs::create_dir_all(&config.data_dir)?;

        let settings = Settings::load(&config.data_dir)?;
        let account = Account::new(ApiClient::new(config.clone()), SecretStore::open(&config));
        let initial = if account.is_signed_in()? {
            NodeState::Connecting
        } else {
            NodeState::SignedOut
        };
        let traffic = Arc::new(Traffic::default());
        let daily = DailyStats::load(&config.data_dir, Local::now().date_naive());
        let monthly = MonthlyStats::load(&config.data_dir, Local::now().date_naive());
        let today = daily.to_stats();
        let gate = Arc::new(Gate::new(settings.limits.clone()));

        // A monthly pause holds from the first moment after a restart, not from the first stats tick.
        gate.set_bytes_this_month(monthly.bytes);

        Ok(Self {
            gate,
            stats: Mutex::new(StatsAccumulator::new(daily, monthly, traffic.totals())),
            traffic,
            settings: Mutex::new(settings),
            connection: Mutex::new(initial.clone()),
            state: watch::Sender::new(initial),
            stats_tx: watch::Sender::new(today),
            account_info: Mutex::new(None),
            dead_peer_timeout: DEAD_PEER_TIMEOUT,
            account,
            config,
        })
    }

    /// Overrides how long a silent gateway is tolerated; tests use short values.
    pub fn with_dead_peer_timeout(mut self, timeout: Duration) -> Self {
        self.dead_peer_timeout = timeout;
        self
    }

    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    pub fn subscribe_state(&self) -> watch::Receiver<NodeState> {
        self.state.subscribe()
    }

    pub fn subscribe_stats(&self) -> watch::Receiver<NodeStats> {
        self.stats_tx.subscribe()
    }

    pub fn state(&self) -> NodeState {
        self.state.borrow().clone()
    }

    pub fn stats(&self) -> NodeStats {
        self.stats_tx.borrow().clone()
    }

    pub fn is_signed_in(&self) -> Result<bool> {
        self.account.is_signed_in()
    }

    pub fn secret_store(&self) -> String {
        self.account.secrets.describe()
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().expect("settings lock").clone()
    }

    /// Desktop shell only; the shell registers the login item itself.
    pub fn set_autostart(&self, enabled: bool) -> Result<()> {
        self.update_settings(|settings| settings.autostart = enabled)
    }

    pub fn set_install_updates_automatically(&self, enabled: bool) -> Result<()> {
        self.update_settings(|settings| settings.install_updates_automatically = enabled)
    }

    pub fn set_limits(&self, limits: Limits) -> Result<()> {
        self.update_settings(|settings| settings.limits = limits.clone())?;
        self.gate.set_limits(limits);
        self.publish_state();

        Ok(())
    }

    /// "Pause for an hour": opens are refused until the time passes or [`Node::resume`] is called.
    pub fn pause_for(&self, duration: Duration) {
        self.gate.pause_for(duration);
        self.publish_state();
    }

    pub fn resume(&self) {
        self.gate.resume();
        self.publish_state();
    }

    /// Mobile hosts report charging and network cost themselves (the OS APIs live in Java/Kotlin); after the first
    /// call the runner stops polling [`PowerStatus::detect`](crate::power::PowerStatus::detect).
    pub fn set_power_status(&self, power: PowerStatus) {
        self.gate.set_external_power(power);
        self.publish_state();
    }

    /// Desktop sign-in: binds the loopback listener, opens the browser, waits for the redirect. `show_url` gets the
    /// URL too, for when no browser opens.
    pub async fn sign_in_with_browser(&self, show_url: impl FnOnce(&str)) -> Result<()> {
        let listener = LoopbackListener::bind(&self.config).await?;
        let request = listener.request.clone();

        if let Err(error) = open::that_detached(&request.url) {
            tracing::warn!(%error, "could not open the browser");
        }

        show_url(&request.url);

        let code = listener.wait_for_code().await?;

        self.finish_sign_in(&request, &code).await
    }

    /// Headless sign-in, step one: the URL whose page shows the code to paste.
    pub fn manual_sign_in(&self) -> AuthorizationRequest {
        AuthorizationRequest::manual(&self.config)
    }

    /// Exchanges the code, keeps the refresh token and registers this device.
    pub async fn finish_sign_in(&self, request: &AuthorizationRequest, code: &str) -> Result<()> {
        self.account.sign_in(request, code).await?;
        // Even with a remembered node id: the server binds a fresh grant to the node, and re-activates a revoked
        // node, only on device registration. It is idempotent by public key and returns the same node id.
        self.register_device().await?;
        self.set_connection(NodeState::Connecting);

        Ok(())
    }

    /// Revokes the sign-in and wipes the refresh token, the device key and the node id.
    pub async fn sign_out(&self) -> Result<()> {
        self.account.sign_out().await?;
        self.update_settings(|settings| settings.node_id = None)?;
        self.account_info.lock().expect("account lock").take();
        self.set_connection(NodeState::SignedOut);

        Ok(())
    }

    /// The remembered node id, registering the device key first if there is none.
    pub(crate) async fn ensure_device(&self) -> Result<String> {
        match self.settings().node_id {
            Some(node_id) => Ok(node_id),
            None => self.register_device().await,
        }
    }

    /// Registers the device key and remembers the node id (the same key always maps to the same node).
    async fn register_device(&self) -> Result<String> {
        let settings = self.settings();
        let registration = DeviceRegistration {
            public_key: self.account.device_key()?.public_key(),
            name: settings.node_name.unwrap_or_else(computer_name),
            platform: std::env::consts::OS.to_owned(),
            app_version: APP_VERSION.to_owned(),
        };
        let (api, registration) = (&self.account.api, &registration);
        let device = self
            .account
            .authorized(|token| async move { api.register_device(&token, registration).await })
            .await?;

        self.update_settings(|settings| settings.node_id = Some(device.id.clone()))?;

        Ok(device.id)
    }

    pub(crate) fn relay(&self) -> Relay {
        Relay {
            gate: Arc::clone(&self.gate),
            traffic: Arc::clone(&self.traffic),
        }
    }

    pub(crate) fn set_connection(&self, state: NodeState) {
        *self.connection.lock().expect("connection lock") = state;
        self.publish_state();
    }

    /// Combines the tunnel state with the current pause reason and notifies subscribers on change.
    pub(crate) fn publish_state(&self) {
        let connection = self.connection.lock().expect("connection lock").clone();
        let state = match (connection, self.gate.current()) {
            (NodeState::OnlinePrivate, Some(reason)) => NodeState::Paused { reason },
            (connection, _) => connection,
        };

        self.state.send_if_modified(|current| {
            let changed = *current != state;

            *current = state;
            changed
        });
    }

    pub(crate) fn update_settings(&self, change: impl FnOnce(&mut Settings)) -> Result<()> {
        let mut settings = self.settings.lock().expect("settings lock");

        change(&mut settings);
        settings.save(&self.config.data_dir)
    }
}

/// The name a node gets until the owner renames it; rh-server registers it under the same name.
pub fn computer_name() -> String {
    HOSTNAME_VARIABLES
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .or_else(|| fs::read_to_string(HOSTNAME_FILE).ok())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| FALLBACK_NODE_NAME.to_owned())
}
