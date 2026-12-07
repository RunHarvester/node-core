//! Acceptance: node and gateway in one process carry several parallel streams and survive a dropped tunnel.

use std::time::Duration;

use futures::{AsyncReadExt, AsyncWriteExt, io};
use rh_tunnel_protocol::{
    GatewayFrame, OpenRequest, OpenResponse, Opener, Session, SessionLimits,
    limits::CONTROL_STREAMS,
    open::{read_frame, write_frame},
    ws::byte_stream,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_util::compat::TokioAsyncReadCompatExt;

const PARALLEL_STREAMS: usize = 16;
const TEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Echo server standing in for a website the node reaches.
async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();

            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    port
}

/// Minimal node: dials the gateway, proxies every opened stream, reconnects when the tunnel drops.
fn spawn_node(gateway: String) {
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = async_tungstenite::tokio::connect_async(&gateway).await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };

            let mut session = Session::client(byte_stream(socket));

            while let Some(mut stream) = session.inbound.recv().await {
                tokio::spawn(async move {
                    let GatewayFrame::Open(OpenRequest { host, port, .. }) = read_frame(&mut stream).await.unwrap()
                    else {
                        return;
                    };

                    let target = TcpStream::connect((host.as_str(), port)).await.unwrap();

                    write_frame(&mut stream, &OpenResponse::ACCEPTED).await.unwrap();

                    let (target_read, target_write) = io::AsyncReadExt::split(target.compat());
                    let (stream_read, stream_write) = io::AsyncReadExt::split(stream);
                    let _ = futures::future::join(
                        io::copy(stream_read, &mut { target_write }),
                        io::copy(target_read, &mut { stream_write }),
                    )
                    .await;
                });
            }
        }
    });
}

/// Gateway side: accepts one tunnel and returns its session.
async fn accept_tunnel(listener: &TcpListener) -> Session {
    let (tcp, _) = listener.accept().await.unwrap();
    let socket = async_tungstenite::tokio::accept_async(tcp).await.unwrap();

    Session::server(byte_stream(socket))
}

async fn round_trip(opener: &Opener, echo_port: u16, payload: Vec<u8>) -> Vec<u8> {
    let mut stream = opener.open().await.unwrap();

    write_frame(
        &mut stream,
        &GatewayFrame::Open(OpenRequest {
            host: "127.0.0.1".into(),
            port: echo_port,
            owner: false,
        }),
    )
    .await
    .unwrap();

    assert_eq!(
        read_frame::<_, OpenResponse>(&mut stream).await.unwrap(),
        OpenResponse::ACCEPTED
    );

    stream.write_all(&payload).await.unwrap();

    let mut echoed = vec![0u8; payload.len()];

    stream.read_exact(&mut echoed).await.unwrap();
    stream.close().await.unwrap();

    echoed
}

async fn parallel_round_trips(session: &Session, echo_port: u16) {
    let (done_tx, mut done_rx) = mpsc::channel(PARALLEL_STREAMS);

    for index in 0..PARALLEL_STREAMS {
        let opener = session.opener.clone();
        let done = done_tx.clone();

        tokio::spawn(async move {
            let payload: Vec<u8> = (0..64 * 1024).map(|byte| (byte + index) as u8).collect();
            let echoed = round_trip(&opener, echo_port, payload.clone()).await;

            done.send(echoed == payload).await.unwrap();
        });
    }

    for _ in 0..PARALLEL_STREAMS {
        assert!(done_rx.recv().await.unwrap(), "every stream must echo its own bytes");
    }
}

#[tokio::test]
async fn carries_parallel_streams_and_survives_a_dropped_tunnel() {
    timeout(TEST_TIMEOUT, async {
        let echo_port = spawn_echo().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        spawn_node(format!("ws://{}/v1/tunnel", listener.local_addr().unwrap()));

        let first = accept_tunnel(&listener).await;

        parallel_round_trips(&first, echo_port).await;

        // The gateway loses the tunnel (restart, network blip); the node must come back on its own.
        first.driver.abort();
        drop(first);

        let second = accept_tunnel(&listener).await;

        parallel_round_trips(&second, echo_port).await;
    })
    .await
    .expect("tunnel test timed out");
}

/// A gateway that ignores the node's limit opens more streams than the node accepts. The node's own yamux cap
/// (the limit plus [`CONTROL_STREAMS`] for pings and shutdown notices) must hold: never more than that is handed to the
/// application, and yamux then ends the whole session (the node reconnects) instead of the process dying.
#[tokio::test]
async fn node_session_never_serves_more_streams_than_its_limit() {
    const LIMIT: usize = 4;

    timeout(TEST_TIMEOUT, async {
        let (node_io, gateway_io) = tokio::io::duplex(1024 * 1024);
        let mut node = Session::client_with(node_io.compat(), SessionLimits::streams(LIMIT));
        let gateway = Session::server(gateway_io.compat());

        let mut opened = Vec::new();

        for _ in 0..LIMIT * 2 + 1 {
            let Ok(mut stream) = gateway.opener.open().await else {
                break;
            };

            if stream.write_all(b"x").await.is_err() || stream.flush().await.is_err() {
                break;
            }

            opened.push(stream);
        }

        let mut accepted = Vec::new();

        while let Ok(Some(stream)) = timeout(Duration::from_millis(500), node.inbound.recv()).await {
            accepted.push(stream);
        }

        assert!(
            accepted.len() > LIMIT && accepted.len() <= LIMIT + CONTROL_STREAMS,
            "accepted {}",
            accepted.len()
        );
        assert!(
            node.driver.await.is_ok(),
            "the node driver task must end cleanly, not panic"
        );
    })
    .await
    .expect("limit test timed out");
}
