//! One tunnel connection: the signed WebSocket upgrade and the session it carries.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_tungstenite::tungstenite::{
    Error as WsError,
    client::IntoClientRequest,
    http::{HeaderValue, StatusCode},
};
use futures::{AsyncRead, AsyncWrite, AsyncWriteExt};
use rh_tunnel_protocol::{
    GatewayFrame, NodeKey, OpenResponse, Session, SessionLimits, ShutdownReason,
    constants::{
        CAPABILITY_LAN, CAPABILITY_UDP, DEAD_PEER_AFTER, HEADER_APP_VERSION, HEADER_NODE_CAPABILITIES, HEADER_NODE_ID,
        HEADER_PROTOCOL_VERSION, HEADER_REFUSAL_REASON, HEADER_SIGNATURE, HEADER_TIMESTAMP, HTTP_UPGRADE_REQUIRED,
        KEEPALIVE_INTERVAL, PROTOCOL_VERSION, TUNNEL_PATH,
    },
    net_policy::{Transport, is_secure_url},
    open::{read_frame, write_frame},
    ws::{byte_stream, websocket_config},
};
use tokio::{
    sync::{mpsc, watch},
    task::{AbortHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{config::APP_VERSION, gate::OwnerPolicy, relay::Relay};

const UPGRADE_TIMEOUT: Duration = Duration::from_secs(20);
const WEBSOCKET_KEY_HEADER: &str = "sec-websocket-key";

/// Silence after which a tunnel is presumed dead (laptop sleep, NAT drop): the gateway pings every
/// [`KEEPALIVE_INTERVAL`], so this many missed pings mean nobody is on the other end.
pub const DEAD_PEER_TIMEOUT: Duration = KEEPALIVE_INTERVAL.saturating_mul(DEAD_PEER_AFTER);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// 401: the access token or the device signature was rejected.
    Unauthorized,
    /// 403: the node was revoked.
    Revoked,
    /// 426: this version is below the gateway's minimum.
    UpdateRequired,
    /// Anything worth retrying: network, TLS, timeouts, 5xx, and 400 for a device proof the gateway did not accept
    /// (clock skew, signature): the sign-in itself is fine and must be kept.
    Unreachable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelEnd {
    /// The owner changed a switch the tunnel announced (UDP, local network): a new tunnel announces the new set.
    PolicyChanged,
    /// The connection ended, or the gateway went silent for longer than the dead-peer timeout.
    Dropped,
    Shutdown(ShutdownReason),
    Cancelled,
}

/// The gateway URL from `/node/config`; a bare origin gets the standard tunnel path.
pub fn tunnel_url(gateway_url: &str) -> String {
    match url::Url::parse(gateway_url) {
        Ok(url) if url.path().is_empty() || url.path() == "/" => {
            format!("{}{TUNNEL_PATH}", gateway_url.trim_end_matches('/'))
        }
        _ => gateway_url.to_owned(),
    }
}

/// What the node tells the gateway it can do: the owner's switches decide. UDP and the local network
/// are announced only while they are on, so the gateway never asks for what the owner has switched off.
pub fn capabilities(policy: OwnerPolicy) -> String {
    [
        (policy.allow_udp, CAPABILITY_UDP),
        (policy.allow_local_network, CAPABILITY_LAN),
    ]
    .into_iter()
    .filter_map(|(on, capability)| on.then_some(capability))
    .collect::<Vec<_>>()
    .join(",")
}

/// [`connect_with`] announcing UDP only, as a node with default switches does.
pub async fn connect(
    gateway_url: &str,
    access_token: &str,
    node_id: &str,
    key: &NodeKey,
) -> Result<Session, ConnectError> {
    connect_with(gateway_url, access_token, node_id, key, CAPABILITY_UDP).await
}

/// Connects announcing `capabilities` (comma separated, see [`capabilities`]); none sends no header.
pub async fn connect_with(
    gateway_url: &str,
    access_token: &str,
    node_id: &str,
    key: &NodeKey,
    capabilities: &str,
) -> Result<Session, ConnectError> {
    let url = tunnel_url(gateway_url);

    if !is_secure_url(&url, Transport::WebSocket) {
        return Err(ConnectError::Unreachable(format!(
            "refusing the plain-text gateway URL {url}; only wss:// is allowed outside this machine"
        )));
    }

    let mut request = url.into_client_request().map_err(unreachable)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let websocket_key = request
        .headers()
        .get(WEBSOCKET_KEY_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ConnectError::Unreachable("the upgrade request has no Sec-WebSocket-Key".into()))?
        .to_owned();
    let auth = key.sign(node_id, timestamp, &websocket_key);
    let headers = request.headers_mut();
    let value = |text: &str| HeaderValue::from_str(text).map_err(unreachable);

    headers.insert("authorization", value(&format!("Bearer {access_token}"))?);
    headers.insert(HEADER_PROTOCOL_VERSION, value(&PROTOCOL_VERSION.to_string())?);
    headers.insert(HEADER_APP_VERSION, value(APP_VERSION)?);
    // The gateway sends UDP associations and owner marks only to nodes that say they take them.
    if !capabilities.is_empty() {
        headers.insert(HEADER_NODE_CAPABILITIES, value(capabilities)?);
    }

    headers.insert(HEADER_NODE_ID, value(&auth.node_id)?);
    headers.insert(HEADER_TIMESTAMP, value(&auth.timestamp.to_string())?);
    headers.insert(HEADER_SIGNATURE, value(&auth.signature)?);

    let upgrade = tokio::time::timeout(
        UPGRADE_TIMEOUT,
        async_tungstenite::tokio::connect_async_with_config(request, Some(websocket_config())),
    )
    .await
    .map_err(|_| ConnectError::Unreachable("tunnel upgrade timed out".into()))?;

    match upgrade {
        Ok((socket, _)) => Ok(Session::client(byte_stream(socket))),
        Err(WsError::Http(response)) => Err(match response.status() {
            StatusCode::UNAUTHORIZED => ConnectError::Unauthorized,
            StatusCode::FORBIDDEN => ConnectError::Revoked,
            StatusCode::BAD_REQUEST => {
                let reason = response
                    .headers()
                    .get(HEADER_REFUSAL_REASON)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("unspecified");

                ConnectError::Unreachable(format!(
                    "gateway refused the tunnel upgrade (HTTP 400, reason: {reason})"
                ))
            }
            status if status.as_u16() == HTTP_UPGRADE_REQUIRED => ConnectError::UpdateRequired,
            status => ConnectError::Unreachable(format!("gateway answered HTTP {status}")),
        }),
        Err(error) => Err(unreachable(error)),
    }
}

/// Ends the session's driver with the tunnel, also when the caller drops [`serve`] halfway: a driver left alone would
/// keep a tunnel up that refuses every stream, and the gateway takes a refused ping for an answer.
struct DriverGuard(AbortHandle);

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Serves gateway-opened streams until the tunnel drops, the gateway sends a shutdown, the gateway opens no stream
/// (not even a ping) for `dead_peer_timeout`, the owner changes a switch that was announced as `announced`, or the
/// caller cancels.
pub async fn serve(
    session: Session,
    relay: Relay,
    cancel: &CancellationToken,
    dead_peer_timeout: Duration,
    announced: OwnerPolicy,
    policy: watch::Receiver<OwnerPolicy>,
) -> TunnelEnd {
    let max_streams = SessionLimits::default().yamux_streams();

    serve_up_to(
        session,
        relay,
        cancel,
        dead_peer_timeout,
        announced,
        policy,
        max_streams,
    )
    .await
}

/// [`serve`] holding at most `max_streams` streams at once (a test uses a small one).
async fn serve_up_to(
    mut session: Session,
    relay: Relay,
    cancel: &CancellationToken,
    dead_peer_timeout: Duration,
    announced: OwnerPolicy,
    mut policy: watch::Receiver<OwnerPolicy>,
    max_streams: usize,
) -> TunnelEnd {
    let _driver = DriverGuard(session.driver.abort_handle());
    let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
    let silence = tokio::time::sleep(dead_peer_timeout);
    // Dropped with the tunnel: aborts streams whose target would otherwise keep them (and their sockets) alive.
    let mut streams = JoinSet::new();

    tokio::pin!(silence);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break TunnelEnd::Cancelled,
            Some(reason) = shutdown_rx.recv() => break TunnelEnd::Shutdown(reason),
            Ok(_) = policy.wait_for(|current| *current != announced) => break TunnelEnd::PolicyChanged,
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
            () = &mut silence => {
                tracing::info!("gateway went silent; treating the tunnel as dead");
                break TunnelEnd::Dropped;
            }
            stream = session.inbound.recv() => match stream {
                Some(stream) => {
                    silence.as_mut().reset(tokio::time::Instant::now() + dead_peer_timeout);

                    if streams.len() < max_streams {
                        streams.spawn(serve_stream(stream, relay.clone(), shutdown_tx.clone()));
                    } else {
                        // The gateway let go of streams this node still serves (a slow target or link). Dropping resets
                        // this one alone; taken, it could push yamux over its cap, which ends the whole tunnel.
                        tracing::warn!("refused a stream over the node's capacity");
                        drop(stream);
                    }
                }
                None => break TunnelEnd::Dropped,
            },
        }
    }
}

async fn serve_stream<S>(mut stream: S, relay: Relay, shutdown: mpsc::Sender<ShutdownReason>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match read_frame(&mut stream).await {
        Ok(GatewayFrame::Open(request)) => relay.serve_open(stream, request).await,
        Ok(GatewayFrame::UdpAssociate { owner }) => relay.serve_udp(stream, owner).await,
        Ok(GatewayFrame::Ping) => {
            if write_frame(&mut stream, &OpenResponse::ACCEPTED).await.is_ok() {
                let _ = stream.close().await;
            }
        }
        Ok(GatewayFrame::Shutdown { reason }) => {
            let _ = shutdown.try_send(reason);
        }
        Err(error) => tracing::debug!(%error, "unreadable stream header"),
    }
}

fn unreachable(error: impl std::fmt::Display) -> ConnectError {
    ConnectError::Unreachable(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio_util::compat::TokioAsyncReadCompatExt;

    use super::*;
    use crate::{gate::Gate, limits::Limits};

    /// Whether the node answers a ping on a fresh stream; a refused stream is reset and gives no answer.
    async fn answers_a_ping(session: &Session) -> bool {
        let mut stream = session.opener.open().await.unwrap();

        write_frame(&mut stream, &GatewayFrame::Ping).await.unwrap();
        read_frame::<_, OpenResponse>(&mut stream).await.is_ok()
    }

    /// A node full of streams the gateway already let go of resets the next one instead of letting yamux end the
    /// tunnel, and takes streams again once its handlers finish.
    #[tokio::test]
    async fn refuses_streams_over_its_capacity_and_keeps_the_tunnel() {
        const CAPACITY: usize = 2;

        tokio::time::timeout(Duration::from_secs(20), async {
            let (node_io, gateway_io) = tokio::io::duplex(1024 * 1024);
            let gateway = Session::server(gateway_io.compat());
            let policy = OwnerPolicy {
                allow_udp: false,
                allow_local_network: false,
            };
            let (_policy_tx, policy_rx) = watch::channel(policy);
            let relay = Relay {
                gate: Arc::new(Gate::new(Limits::default())),
                traffic: Arc::default(),
            };
            let cancel = CancellationToken::new();
            let node = tokio::spawn({
                let cancel = cancel.clone();

                async move {
                    let session = Session::client(node_io.compat());

                    serve_up_to(
                        session,
                        relay,
                        &cancel,
                        Duration::from_secs(60),
                        policy,
                        policy_rx,
                        CAPACITY,
                    )
                    .await
                }
            });

            // Half an open frame: each handler waits for the rest, standing in for a slow target.
            let mut busy = Vec::new();

            for _ in 0..CAPACITY {
                let mut stream = gateway.opener.open().await.unwrap();

                stream.write_all(&[0]).await.unwrap();
                stream.flush().await.unwrap();
                busy.push(stream);
            }

            assert!(
                !answers_a_ping(&gateway).await,
                "a stream over capacity must be refused"
            );
            assert!(
                !node.is_finished() && !gateway.driver.is_finished(),
                "the tunnel must stay up"
            );

            drop(busy);

            while !answers_a_ping(&gateway).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            cancel.cancel();
            assert!(matches!(node.await.unwrap(), TunnelEnd::Cancelled));
        })
        .await
        .expect("capacity test timed out");
    }

    #[tokio::test]
    async fn a_dropped_run_takes_its_tunnel_down() {
        let (node_io, gateway_io) = tokio::io::duplex(64 * 1024);
        let gateway = Session::server(gateway_io.compat());
        let policy = OwnerPolicy {
            allow_udp: false,
            allow_local_network: false,
        };
        let (_policy_tx, policy_rx) = watch::channel(policy);
        let relay = Relay {
            gate: Arc::new(Gate::new(Limits::default())),
            traffic: Arc::default(),
        };
        let node = tokio::spawn(async move {
            let session = Session::client(node_io.compat());

            serve(
                session,
                relay,
                &CancellationToken::new(),
                DEAD_PEER_TIMEOUT,
                policy,
                policy_rx,
            )
            .await
        });

        assert!(answers_a_ping(&gateway).await);
        node.abort();

        tokio::time::timeout(Duration::from_secs(5), gateway.driver)
            .await
            .expect("the gateway must see the tunnel end")
            .unwrap()
            .ok();
    }

    #[tokio::test]
    async fn refuses_a_plain_text_gateway_outside_loopback() {
        let error = connect("ws://gw.example.com", "token", "node-1", &NodeKey::generate())
            .await
            .err()
            .unwrap();

        assert!(matches!(error, ConnectError::Unreachable(reason) if reason.contains("plain-text")));
    }

    #[test]
    fn announces_only_what_the_owner_allows() {
        let announced = |allow_udp, allow_local_network| {
            capabilities(OwnerPolicy {
                allow_udp,
                allow_local_network,
            })
        };

        assert_eq!(announced(true, false), "udp");
        assert_eq!(announced(true, true), "udp,lan");
        assert_eq!(announced(false, true), "lan");
        assert_eq!(announced(false, false), "", "no header at all");
    }

    #[test]
    fn appends_the_tunnel_path_to_a_bare_gateway_origin() {
        assert_eq!(tunnel_url("wss://gw.example.com"), "wss://gw.example.com/v1/tunnel");
        assert_eq!(tunnel_url("wss://gw.example.com/"), "wss://gw.example.com/v1/tunnel");
        assert_eq!(tunnel_url("wss://gw.example.com/custom"), "wss://gw.example.com/custom");
    }
}
