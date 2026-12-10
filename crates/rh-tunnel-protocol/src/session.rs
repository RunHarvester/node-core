//! A yamux session driven by one background task.
//!
//! yamux only makes progress while `poll_next_inbound` is polled, so a single task owns the connection, hands
//! inbound streams to a channel and serves outbound open requests from any number of [`Opener`] clones.

use std::{collections::VecDeque, future::poll_fn, task::Poll};

use futures::{AsyncRead, AsyncWrite};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use yamux::{Config, Connection, Mode, Stream};

use crate::limits::SessionLimits;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("tunnel connection failed: {0}")]
    Connection(#[from] yamux::ConnectionError),
    #[error("tunnel session is closed")]
    Closed,
}

/// Largest yamux data frame. Each frame costs a fixed amount of work through yamux, WebSocket and the socket, which
/// bounded a single stream far below the link speed at yamux's 16 KiB default.
pub const SPLIT_SEND_SIZE: usize = 64 * 1024;

/// Per-direction copy buffer of a connection relayed into or out of a tunnel. Each read becomes one yamux frame, so
/// smaller reads multiply the fixed per-frame cost; tokio's 8 KiB default cut tunnel upload throughput by about a third.
pub const RELAY_BUFFER_BYTES: usize = SPLIT_SEND_SIZE;

/// Receive buffering a peer may make one tunnel hold, across all its streams. yamux guarantees every stream its
/// 256 KiB default window (65 MiB at [`MAX_STREAMS_PER_NODE`](crate::constants::MAX_STREAMS_PER_NODE) plus control streams) and lets
/// windows of fast streams grow towards twice the bandwidth-delay product out of the rest; its own default of 1 GiB
/// let one stalled worker pin hundreds of MiB.
pub const MAX_TUNNEL_RECEIVE_WINDOW: usize = 96 * 1024 * 1024;

type OpenReply = oneshot::Sender<Result<Stream, SessionError>>;

/// Opens outbound streams on a running session. Cheap to clone.
#[derive(Clone)]
pub struct Opener {
    requests: mpsc::Sender<OpenReply>,
}

impl Opener {
    pub async fn open(&self) -> Result<Stream, SessionError> {
        let (reply, response) = oneshot::channel();

        self.requests.send(reply).await.map_err(|_| SessionError::Closed)?;

        response.await.map_err(|_| SessionError::Closed)?
    }

    pub fn is_closed(&self) -> bool {
        self.requests.is_closed()
    }
}

pub struct Session {
    pub opener: Opener,
    pub inbound: mpsc::Receiver<Stream>,
    /// Finishes when the underlying connection ends, with the reason.
    pub driver: JoinHandle<Result<(), SessionError>>,
}

impl Session {
    /// The node side: dials out, accepts streams opened by the gateway.
    pub fn client<T>(io: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::client_with(io, SessionLimits::default())
    }

    /// [`Self::client`] for a constrained node that serves at most `limits.max_streams` data streams at once.
    pub fn client_with<T>(io: T, limits: SessionLimits) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(io, Mode::Client, limits)
    }

    /// The gateway side: accepts the tunnel, opens a stream per proxied connection.
    pub fn server<T>(io: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::server_with(io, SessionLimits::default())
    }

    /// [`Self::server`] with explicit limits, e.g. the ones a node announced in `x-rh-node-limits`.
    pub fn server_with<T>(io: T, limits: SessionLimits) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(io, Mode::Server, limits)
    }

    fn spawn<T>(io: T, mode: Mode, limits: SessionLimits) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut config = Config::default();

        // yamux asserts the window covers every stream's default credit, so the stream count goes first.
        let streams = match mode {
            Mode::Client => limits.node_yamux_streams(),
            Mode::Server => limits.yamux_streams(),
        };

        config.set_max_num_streams(streams);
        config.set_max_connection_receive_window(Some(limits.receive_window));
        config.set_split_send_size(SPLIT_SEND_SIZE);

        let (requests, request_rx) = mpsc::channel(streams);
        let (inbound_tx, inbound) = mpsc::channel(streams);
        let driver = tokio::spawn(drive(Connection::new(io, config, mode), request_rx, inbound_tx));

        Self {
            opener: Opener { requests },
            inbound,
            driver,
        }
    }
}

async fn drive<T>(
    mut connection: Connection<T>,
    mut requests: mpsc::Receiver<OpenReply>,
    inbound: mpsc::Sender<Stream>,
) -> Result<(), SessionError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut waiting: VecDeque<OpenReply> = VecDeque::new();
    let mut requests_open = true;

    poll_fn(|cx| {
        loop {
            let mut progressed = false;

            while requests_open {
                match requests.poll_recv(cx) {
                    Poll::Ready(Some(reply)) => waiting.push_back(reply),
                    Poll::Ready(None) => requests_open = false,
                    Poll::Pending => break,
                }
            }

            waiting.retain(|reply| !reply.is_closed());

            if !waiting.is_empty() {
                match connection.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        // A requester that gave up drops its receiver; the stream then closes with it.
                        let _ = waiting.pop_front().expect("checked non-empty").send(Ok(stream));
                        progressed = true;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    Poll::Pending => {}
                }
            }

            match connection.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    // Over capacity or nobody listening: dropping the stream resets it for the peer.
                    let _ = inbound.try_send(stream);
                    progressed = true;
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error.into())),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {}
            }

            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await
}
