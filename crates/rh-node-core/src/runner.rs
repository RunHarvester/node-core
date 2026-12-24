//! The headless run loop: keep the tunnel up, react to gateway verdicts, tick stats and limits.

use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use rh_tunnel_protocol::{Session, ShutdownReason};
use tokio_util::sync::CancellationToken;

use crate::{
    backoff::{BACKOFF_CAP, backoff_delay, random_jitter},
    config::APP_VERSION,
    error::CoreError,
    gate::OwnerPolicy,
    node::Node,
    power::PowerStatus,
    state::NodeState,
    tunnel::{self, ConnectError, TunnelEnd},
};

const STATS_TICK: Duration = Duration::from_secs(1);
const POWER_POLL_INTERVAL: Duration = Duration::from_secs(30);
const STATS_SAVE_INTERVAL: Duration = Duration::from_secs(60);

/// Why a connection attempt did not produce a tunnel.
enum Attempt {
    /// Terminal: the state the node stays in until the owner acts.
    Stop(NodeState),
    Retry(String),
}

impl From<CoreError> for Attempt {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::SignedOut => Self::Stop(NodeState::SignedOut),
            other => Self::Retry(other.to_string()),
        }
    }
}

impl From<ConnectError> for Attempt {
    fn from(error: ConnectError) -> Self {
        match error {
            ConnectError::Unauthorized => Self::Stop(NodeState::SignedOut),
            ConnectError::Revoked => Self::Stop(NodeState::AccessRevoked),
            ConnectError::UpdateRequired => Self::Stop(NodeState::UpdateRequired),
            ConnectError::Unreachable(reason) => Self::Retry(reason),
        }
    }
}

impl Node {
    /// Runs until cancelled or until a terminal state (signed out, access revoked, update required, replaced),
    /// which it returns. Network trouble never ends the loop: it retries with capped backoff.
    pub async fn run(&self, cancel: CancellationToken) -> NodeState {
        let stop_ticking = cancel.child_token();

        self.refresh_power().await;
        self.gate.evaluate();
        self.publish_state();

        let ((), end) = tokio::join!(self.tick(stop_ticking.clone()), async {
            let end = self.keep_tunnel_up(&cancel).await;

            stop_ticking.cancel();
            end
        });

        self.save_stats();
        // Nothing ticks any more: what the last tick saw must not keep an update waiting for sessions that are gone.
        self.stats_tx
            .send_replace(self.stats.lock().expect("stats lock").daily.to_stats());
        end
    }

    async fn keep_tunnel_up(&self, cancel: &CancellationToken) -> NodeState {
        let mut attempt = 0u32;

        loop {
            self.set_connection(NodeState::Connecting);

            let mut connecting = std::pin::pin!(self.connect());
            let outcome = tokio::select! {
                outcome = &mut connecting => outcome,
                _ = cancel.cancelled() => {
                    tokio::select! {
                        biased;
                        _ = self.account.refresh_settled() => {}
                        _ = connecting => {}
                    }

                    return self.state();
                }
            };

            match outcome {
                Ok((session, announced)) => {
                    let connected_at = Instant::now();

                    self.set_connection(NodeState::OnlinePrivate);

                    let policy = self.gate.subscribe_policy();

                    match tunnel::serve(session, self.relay(), cancel, self.dead_peer_timeout, announced, policy).await
                    {
                        TunnelEnd::Cancelled => return self.state(),
                        TunnelEnd::PolicyChanged => {
                            // The gateway only knows what was announced at connect: a new tunnel says what is true now.
                            tracing::info!("the owner changed what the node may relay; reconnecting");
                            continue;
                        }
                        TunnelEnd::Dropped => {
                            // A gateway that accepts and drops at once is as unwell as one that refuses.
                            if connected_at.elapsed() >= BACKOFF_CAP {
                                attempt = 0;
                            }

                            tracing::info!("tunnel dropped; reconnecting");
                        }
                        TunnelEnd::Shutdown(reason) => {
                            return self.stop(shutdown_state(reason)).await;
                        }
                    }
                }
                Err(Attempt::Stop(state)) => return self.stop(state).await,
                Err(Attempt::Retry(reason)) => tracing::warn!(%reason, "gateway unreachable"),
            }

            let delay = backoff_delay(attempt, random_jitter());

            attempt = attempt.saturating_add(1);
            self.set_connection(NodeState::GatewayUnreachable {
                attempt,
                retry_at: Utc::now() + chrono::Duration::from_std(delay).unwrap_or_default(),
            });

            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = cancel.cancelled() => return self.state(),
            }
        }
    }

    /// A tunnel and the switches it announced.
    async fn connect(&self) -> Result<(Session, OwnerPolicy), Attempt> {
        let api = &self.account.api;
        let config = self
            .account
            .authorized(|token| async move { api.gateway_config(&token).await })
            .await?;

        if below_minimum(config.min_version.as_deref()) {
            return Err(Attempt::Stop(NodeState::UpdateRequired));
        }

        if config.account.is_some() {
            *self.account_info.lock().expect("account lock") = config.account.clone();
        }

        let node_id = self.ensure_device().await?;
        let key = self.account.device_key()?;
        let token = self.account.access_token().await?;

        let announced = self.gate.owner_policy();
        let capabilities = tunnel::capabilities(announced);

        let session = match tunnel::connect_with(&config.gateway_url, &token, &node_id, &key, &capabilities).await {
            Err(ConnectError::Unauthorized) => {
                // An expired access token is the common case: refresh once, then give up as signed out.
                let token = self.account.refresh().await?;

                tunnel::connect_with(&config.gateway_url, &token, &node_id, &key, &capabilities).await?
            }
            other => other?,
        };

        Ok((session, announced))
    }

    async fn stop(&self, state: NodeState) -> NodeState {
        if matches!(state, NodeState::SignedOut | NodeState::AccessRevoked) {
            // Without a refresh token nothing reconnects, even after a restart, until a new sign-in.
            if let Err(error) = self.account.forget_sign_in().await {
                tracing::warn!(%error, "could not clear the stored sign-in");
            }
        }

        self.set_connection(state.clone());
        state
    }

    async fn tick(&self, stop: CancellationToken) {
        let mut interval = tokio::time::interval(STATS_TICK);
        let mut ticked_at = Instant::now();
        let mut power_at = Instant::now();
        let mut saved_at = Instant::now();

        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = stop.cancelled() => return,
            }

            let now = Instant::now();

            if now.duration_since(power_at) >= POWER_POLL_INTERVAL {
                self.refresh_power().await;
                power_at = now;
            }

            let (stats, bytes_month) = {
                let mut accumulator = self.stats.lock().expect("stats lock");
                let stats = accumulator.tick(
                    Local::now().naive_local(),
                    self.traffic.totals(),
                    now.duration_since(ticked_at),
                );

                (stats, accumulator.monthly.bytes)
            };

            ticked_at = now;
            self.gate.set_bytes_today(stats.bytes_today());
            self.gate.set_bytes_this_month(bytes_month);
            self.gate.evaluate();
            self.stats_tx.send_replace(stats);
            self.publish_state();

            if now.duration_since(saved_at) >= STATS_SAVE_INTERVAL {
                self.save_stats();
                saved_at = now;
            }
        }
    }

    async fn refresh_power(&self) {
        let limits = self.gate.limits();

        if !self.gate.power_is_external() && (limits.pause_on_battery || limits.pause_on_metered) {
            self.gate.set_power(
                tokio::task::spawn_blocking(PowerStatus::detect)
                    .await
                    .unwrap_or_default(),
            );
        }
    }

    fn save_stats(&self) {
        let accumulator = self.stats.lock().expect("stats lock");

        if let Err(error) = accumulator.daily.save(&self.config.data_dir) {
            tracing::warn!(%error, "could not save today's traffic counters");
        }

        if let Err(error) = accumulator.monthly.save(&self.config.data_dir) {
            tracing::warn!(%error, "could not save this month's traffic counter");
        }
    }
}

fn shutdown_state(reason: ShutdownReason) -> NodeState {
    match reason {
        ShutdownReason::AccessRevoked => NodeState::AccessRevoked,
        ShutdownReason::UpdateRequired => NodeState::UpdateRequired,
        ShutdownReason::Replaced => NodeState::Replaced,
    }
}

fn below_minimum(minimum: Option<&str>) -> bool {
    let parse = |text: &str| semver::Version::parse(text).ok();

    matches!((parse(APP_VERSION), minimum.and_then(parse)), (Some(current), Some(minimum)) if current < minimum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_the_app_version_with_the_server_minimum() {
        assert!(below_minimum(Some("999.0.0")));
        assert!(!below_minimum(Some(APP_VERSION)));
        assert!(!below_minimum(Some("not a version")));
        assert!(!below_minimum(None));
    }
}
