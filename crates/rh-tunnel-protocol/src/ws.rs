//! Byte-stream view of a WebSocket, so yamux can run inside it.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use async_tungstenite::{WebSocketStream, tungstenite::protocol::WebSocketConfig};
use futures::{AsyncRead, AsyncWrite, FutureExt};
use pharos::{Events, Observable, ObserveConfig};
pub use ws_stream_tungstenite::WsEvent;
use ws_stream_tungstenite::WsStream;

use crate::{constants::MAX_WEBSOCKET_MESSAGE_BYTES, session::SPLIT_SEND_SIZE};

/// Room for one full yamux data frame plus its 12-byte header, with slack for a few small control frames.
pub const MAX_COALESCED_BYTES: usize = SPLIT_SEND_SIZE * 2;

/// Tunnel WebSocket settings shared by both sides: message and frame size capped at [`MAX_WEBSOCKET_MESSAGE_BYTES`].
pub fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WEBSOCKET_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_WEBSOCKET_MESSAGE_BYTES))
}

/// Wraps an established WebSocket as `AsyncRead + AsyncWrite`; each flush becomes one binary message.
pub fn byte_stream<S>(socket: WebSocketStream<S>) -> ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    ByteStream {
        inner: WsStream::new(socket),
        pending: Vec::new(),
        written: 0,
    }
}

/// `WsStream` turns every write into its own WebSocket message and flushes the socket, while yamux writes each frame
/// header and body separately and flushes after every frame. Gathering writes until a flush halves the messages and
/// socket writes per frame. Unlike a `BufWriter`, the buffer grows only when frames are written, so an idle tunnel
/// holds a few bytes instead of a preallocated block.
pub struct ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    inner: WsStream<S>,
    pending: Vec<u8>,
    /// Bytes of `pending` already handed to the WebSocket.
    written: usize,
}

impl<S> ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    /// The WebSocket's own events: a close frame with its code and reason, protocol errors. Reading turns a close into a
    /// plain end of data, and the library reports errors through `tracing` only, so these are the one record of why a
    /// tunnel ended. `None` if the stream refuses an observer.
    pub fn events(&mut self) -> Option<Events<WsEvent>> {
        self.inner.observe(ObserveConfig::default()).now_or_never()?.ok()
    }

    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            match ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.written..]))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                sent => self.written += sent,
            }
        }

        self.pending.clear();
        self.written = 0;

        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.pending.len() + buf.len() > MAX_COALESCED_BYTES {
            ready!(self.poll_send_pending(cx))?;

            if buf.len() > MAX_COALESCED_BYTES {
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
        }

        self.pending.extend_from_slice(buf);

        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send_pending(cx))?;

        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send_pending(cx))?;

        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_tungstenite::tungstenite::{Message, protocol::Role};
    use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
    use tokio_util::compat::TokioAsyncReadCompatExt;

    #[tokio::test]
    async fn coalesces_writes_into_one_message_per_flush() {
        let (client, server) = tokio::io::duplex(4 * MAX_COALESCED_BYTES);
        let mut writer = byte_stream(WebSocketStream::from_raw_socket(client.compat(), Role::Client, None).await);
        let mut reader = WebSocketStream::from_raw_socket(server.compat(), Role::Server, None).await;
        let large = vec![7u8; MAX_COALESCED_BYTES + 1];

        writer.write_all(b"head").await.unwrap();
        writer.write_all(b"body").await.unwrap();
        writer.flush().await.unwrap();
        writer.write_all(&large).await.unwrap();
        writer.flush().await.unwrap();

        let first = reader.next().await.unwrap().unwrap().into_data();
        let second = reader.next().await.unwrap().unwrap().into_data();

        assert_eq!(&first[..], b"headbody");
        assert_eq!(second.len(), large.len());
    }

    #[tokio::test]
    async fn refuses_messages_above_the_size_limit() {
        let (client, server) = tokio::io::duplex(4 * MAX_WEBSOCKET_MESSAGE_BYTES);
        let mut writer = WebSocketStream::from_raw_socket(client.compat(), Role::Client, None).await;
        let mut reader =
            WebSocketStream::from_raw_socket(server.compat(), Role::Server, Some(websocket_config())).await;
        let oversized = vec![0u8; MAX_WEBSOCKET_MESSAGE_BYTES + 1];

        writer.send(Message::binary(oversized)).await.unwrap();

        assert!(matches!(reader.next().await, Some(Err(_))));
    }

    #[tokio::test]
    async fn reads_pass_through() {
        let (client, server) = tokio::io::duplex(MAX_COALESCED_BYTES);
        let mut a = byte_stream(WebSocketStream::from_raw_socket(client.compat(), Role::Client, None).await);
        let mut b = byte_stream(WebSocketStream::from_raw_socket(server.compat(), Role::Server, None).await);
        let mut received = [0u8; 5];

        a.write_all(b"hello").await.unwrap();
        a.flush().await.unwrap();
        b.read_exact(&mut received).await.unwrap();

        assert_eq!(&received, b"hello");
    }
}
