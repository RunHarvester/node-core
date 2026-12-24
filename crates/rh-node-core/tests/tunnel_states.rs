//! The run loop against an in-process API and gateway: gateway verdicts, refusals and privacy of emitted state.

mod common;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{Fake, TEST_TIMEOUT};
use rh_node_core::{CancellationToken, Node, NodeState, PauseReason};
use rh_tunnel_protocol::{
    GatewayFrame, OpenError, OpenRequest, OpenResponse, Session, ShutdownReason,
    constants::REFUSAL_CLOCK_SKEW,
    open::{read_frame, write_frame},
};
use tokio::{task::JoinHandle, time::timeout};

struct Running {
    node: Arc<Node>,
    cancel: CancellationToken,
    run: JoinHandle<NodeState>,
}

/// Short enough that dead-peer tests finish quickly, long enough for a loaded test machine.
const TEST_DEAD_PEER_TIMEOUT: Duration = Duration::from_millis(600);

fn start(fake: &Fake) -> Running {
    start_node(Node::new(fake.config.clone()).unwrap())
}

fn start_node(node: Node) -> Running {
    let node = Arc::new(node);
    let cancel = CancellationToken::new();
    let run = tokio::spawn({
        let node = node.clone();
        let cancel = cancel.clone();

        async move { node.run(cancel).await }
    });

    Running { node, cancel, run }
}

async fn send_frame(session: &Session, frame: &GatewayFrame) -> Option<OpenResponse> {
    let mut stream = session.opener.open().await.unwrap();

    write_frame(&mut stream, frame).await.unwrap();

    match frame {
        GatewayFrame::Open(_) | GatewayFrame::Ping | GatewayFrame::UdpAssociate { .. } => {
            Some(read_frame(&mut stream).await.unwrap())
        }
        GatewayFrame::Shutdown { .. } => None,
    }
}

async fn open(session: &Session, host: &str, port: u16) -> OpenResponse {
    send_frame(
        session,
        &GatewayFrame::Open(OpenRequest {
            host: host.into(),
            port,
            owner: false,
        }),
    )
    .await
    .unwrap()
}

async fn wait_for_state(node: &Node, expected: impl Fn(&NodeState) -> bool) {
    let mut states = node.subscribe_state();

    states.wait_for(|state| expected(state)).await.unwrap();
}

#[tokio::test]
async fn shutdown_frames_stop_the_node_in_the_matching_state() {
    for (reason, expected) in [
        (ShutdownReason::AccessRevoked, NodeState::AccessRevoked),
        (ShutdownReason::UpdateRequired, NodeState::UpdateRequired),
        (ShutdownReason::Replaced, NodeState::Replaced),
    ] {
        timeout(TEST_TIMEOUT, async {
            let fake = Fake::start(&format!("shutdown-{reason:?}")).await;
            let running = start(&fake);
            let session = fake.accept(None).await.unwrap();

            wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;
            send_frame(&session, &GatewayFrame::Shutdown { reason }).await;

            assert_eq!(running.run.await.unwrap(), expected);
            assert_eq!(running.node.state(), expected);

            // A revoked node keeps no sign-in, so nothing reconnects until the owner signs in again.
            assert_eq!(
                fake.stored_refresh_token().is_none(),
                reason == ShutdownReason::AccessRevoked
            );
        })
        .await
        .expect("test timed out");
    }
}

#[tokio::test]
async fn upgrade_answered_426_means_update_required() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("426").await;
        let running = start(&fake);

        assert!(fake.accept(Some(426)).await.is_none());
        assert_eq!(running.run.await.unwrap(), NodeState::UpdateRequired);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn upgrade_answered_401_refreshes_once_then_signs_out() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("401-twice").await;
        let running = start(&fake);

        assert!(fake.accept(Some(401)).await.is_none());
        assert!(fake.accept(Some(401)).await.is_none());
        assert_eq!(running.run.await.unwrap(), NodeState::SignedOut);
        assert_eq!(
            fake.api.lock().unwrap().refresh_calls,
            2,
            "initial token plus exactly one retry"
        );
        assert_eq!(fake.stored_refresh_token(), None);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn upgrade_answered_401_once_recovers_with_a_fresh_token() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("401-once").await;
        let running = start(&fake);

        assert!(fake.accept(Some(401)).await.is_none());

        let _session = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;
        running.cancel.cancel();
        running.run.await.unwrap();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn unreachable_gateway_keeps_retrying_with_backoff() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("unreachable").await;

        fake.api.lock().unwrap().gateway_url = "ws://127.0.0.1:1".into();

        let running = start(&fake);

        wait_for_state(&running.node, |state| {
            matches!(state, NodeState::GatewayUnreachable { attempt: 2, .. })
        })
        .await;
        running.cancel.cancel();
        running.run.await.unwrap();
    })
    .await
    .expect("test timed out");
}

/// Acceptance through a real tunnel: no target ever shows up in emitted state or stats.
#[tokio::test]
async fn refuses_private_targets_and_paused_opens_without_leaking_hosts() {
    const PRIVATE_NAME: &str = "localhost";
    const SECRET_HOST: &str = "very-secret-target.invalid";
    const PRIVATE_IP: &str = "10.20.30.40";

    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("refusals").await;
        let running = start(&fake);
        let emitted = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut states = running.node.subscribe_state();
        let mut stats = running.node.subscribe_stats();
        let recorder = tokio::spawn({
            let emitted = emitted.clone();

            async move {
                loop {
                    tokio::select! {
                        Ok(()) = states.changed() => {
                            let state = states.borrow_and_update().clone();

                            emitted.lock().unwrap().push(format!("{state:?} {}", serde_json::to_string(&state).unwrap()));
                        }
                        Ok(()) = stats.changed() => {
                            let stats = stats.borrow_and_update().clone();

                            emitted.lock().unwrap().push(format!("{stats:?} {}", serde_json::to_string(&stats).unwrap()));
                        }
                        else => break,
                    }
                }
            }
        });
        let session = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;

        assert_eq!(open(&session, PRIVATE_NAME, 443).await, OpenResponse::refused(OpenError::ForbiddenAddress));
        assert_eq!(open(&session, PRIVATE_IP, 80).await, OpenResponse::refused(OpenError::ForbiddenAddress));
        assert_eq!(open(&session, "127.0.0.1", 443).await, OpenResponse::refused(OpenError::ForbiddenAddress));
        assert_eq!(open(&session, SECRET_HOST, 22).await, OpenResponse::refused(OpenError::ForbiddenPort));

        running.node.pause_for(Duration::from_secs(3600));
        wait_for_state(&running.node, |state| {
            matches!(state, NodeState::Paused { reason: PauseReason::Manual { .. } })
        })
        .await;

        assert_eq!(open(&session, SECRET_HOST, 443).await, OpenResponse::refused(OpenError::Unavailable));

        running.node.resume();
        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        running.cancel.cancel();
        running.run.await.unwrap();
        recorder.abort();

        let emitted = emitted.lock().unwrap();

        assert!(emitted.len() > 3, "the recorder must have seen states and stats");

        for record in emitted.iter() {
            for host in [PRIVATE_NAME, SECRET_HOST, PRIVATE_IP, "127.0.0.1"] {
                assert!(!record.contains(host), "`{host}` leaked into {record}");
            }
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn reconnects_when_the_gateway_goes_silent() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("silent-gateway").await;
        let node = Node::new(fake.config.clone())
            .unwrap()
            .with_dead_peer_timeout(TEST_DEAD_PEER_TIMEOUT);
        let running = start_node(node);
        let _silent = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;
        wait_for_state(&running.node, |state| {
            matches!(state, NodeState::GatewayUnreachable { attempt: 1, .. })
        })
        .await;

        let _fresh = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;
        assert!(fake.stored_refresh_token().is_some(), "a dead tunnel keeps the sign-in");
        running.cancel.cancel();
        running.run.await.unwrap();
    })
    .await
    .expect("test timed out");
}

/// The gateway learns what the node may relay only when the tunnel is made, so a switch changed while
/// the tunnel is up makes a new tunnel that says so.
#[tokio::test]
async fn a_changed_udp_or_lan_switch_reconnects_with_the_new_announcement() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("policy-change").await;
        let running = start(&fake);
        let _first = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;

        let mut limits = running.node.settings().limits;

        limits.allow_udp = false;
        limits.allow_local_network = true;
        running.node.set_limits(limits).unwrap();

        let _second = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;
        assert_eq!(*fake.announced.lock().unwrap(), ["udp", "lan"]);
        running.cancel.cancel();
        running.run.await.unwrap();
    })
    .await
    .expect("test timed out");
}

/// The server rotates the refresh token before its answer arrives: turning the node off meanwhile must not lose it.
#[tokio::test]
async fn cancelling_during_a_token_refresh_keeps_the_sign_in() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("cancel-refresh").await;

        fake.api.lock().unwrap().token_delay = Duration::from_millis(300);

        let running = start(&fake);

        while fake.api.lock().unwrap().refresh_calls == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        running.cancel.cancel();
        running.run.await.unwrap();

        assert_eq!(fake.stored_refresh_token().as_deref(), Some("r1"));
    })
    .await
    .expect("test timed out");
}

/// A gateway that accepts a tunnel and drops it at once is retried ever more slowly, like one that refuses.
#[tokio::test]
async fn tunnels_that_drop_at_once_keep_backing_off() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("flapping").await;
        let running = start(&fake);

        for expected in 1..=2 {
            fake.accept(None).await.unwrap().driver.abort();
            wait_for_state(
                &running.node,
                |state| matches!(state, NodeState::GatewayUnreachable { attempt, .. } if *attempt == expected),
            )
            .await;
        }

        running.cancel.cancel();
        running.run.await.unwrap();
    })
    .await
    .expect("test timed out");
}

/// The updater waits for zero sessions, so a node that is off must not report the ones it had.
#[tokio::test]
async fn a_stopped_node_reports_no_open_sessions() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("stopped-stats").await;
        let running = start(&fake);
        let session = fake.accept(None).await.unwrap();
        let mut association = session.opener.open().await.unwrap();

        write_frame(&mut association, &GatewayFrame::UdpAssociate { owner: false })
            .await
            .unwrap();
        assert_eq!(
            read_frame::<_, OpenResponse>(&mut association).await.unwrap(),
            OpenResponse::ACCEPTED
        );
        running
            .node
            .subscribe_stats()
            .wait_for(|stats| stats.active_sessions == 1)
            .await
            .unwrap();

        running.cancel.cancel();
        running.run.await.unwrap();

        assert_eq!(running.node.stats().active_sessions, 0);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn answered_pings_keep_a_quiet_tunnel_up() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("pinged").await;
        let node = Node::new(fake.config.clone())
            .unwrap()
            .with_dead_peer_timeout(TEST_DEAD_PEER_TIMEOUT);
        let running = start_node(node);
        let session = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;

        for _ in 0..6 {
            tokio::time::sleep(TEST_DEAD_PEER_TIMEOUT / 3).await;

            assert_eq!(
                send_frame(&session, &GatewayFrame::Ping).await,
                Some(OpenResponse::ACCEPTED)
            );
        }

        assert_eq!(running.node.state(), NodeState::OnlinePrivate);
        running.cancel.cancel();
        running.run.await.unwrap();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn refused_device_proof_is_retried_without_forgetting_the_sign_in() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("proof-400").await;
        let running = start(&fake);

        assert!(fake.accept_with(Some((400, Some(REFUSAL_CLOCK_SKEW)))).await.is_none());
        wait_for_state(&running.node, |state| {
            matches!(state, NodeState::GatewayUnreachable { attempt: 1, .. })
        })
        .await;

        assert!(fake.stored_refresh_token().is_some(), "a 400 must not wipe the sign-in");

        let _session = fake.accept(None).await.unwrap();

        wait_for_state(&running.node, |state| *state == NodeState::OnlinePrivate).await;
        running.cancel.cancel();
        running.run.await.unwrap();
    })
    .await
    .expect("test timed out");
}
