//! Byte-stream view of a WebSocket, so yamux can run inside it.

use std::{
    io, mem,
    pin::Pin,
    task::{Context, Poll, ready},
};

use async_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Bytes, Error as WsError, Message,
        protocol::{CloseFrame, WebSocketConfig},
    },
};
use futures::{
    AsyncRead, AsyncWrite, SinkExt, StreamExt,
    channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded},
};

use crate::{constants::MAX_WEBSOCKET_MESSAGE_BYTES, session::SPLIT_SEND_SIZE};

/// Room for one full yamux data frame plus its 12-byte header, with slack for a few small control frames.
pub const MAX_COALESCED_BYTES: usize = SPLIT_SEND_SIZE * 2;

/// Tunnel WebSocket settings shared by both sides: message and frame size capped at [`MAX_WEBSOCKET_MESSAGE_BYTES`].
pub fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WEBSOCKET_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_WEBSOCKET_MESSAGE_BYTES))
}

/// What the byte view hides: the peer's close frame (who closed, code, reason) and WebSocket errors.
#[derive(Debug)]
pub enum WsEvent {
    CloseFrame(Option<CloseFrame>),
    Error(String),
}

/// Wraps an established WebSocket as `AsyncRead + AsyncWrite`; each flush becomes one binary message.
pub fn byte_stream<S>(socket: WebSocketStream<S>) -> ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ByteStream {
        socket,
        received: Bytes::new(),
        pending: Vec::new(),
        events: None,
    }
}

/// yamux writes each frame header and body separately and flushes after every frame. Gathering writes until a flush
/// halves the messages and socket writes per frame. Unlike a `BufWriter`, the buffer grows only when frames are
/// written, so an idle tunnel holds no buffer at all.
pub struct ByteStream<S> {
    socket: WebSocketStream<S>,
    /// The unread rest of the last binary message.
    received: Bytes,
    pending: Vec<u8>,
    events: Option<UnboundedSender<WsEvent>>,
}

impl<S> ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// The WebSocket's own events. Reading turns a close into a plain end of data, so these are the one record of why a
    /// tunnel ended. Only the first call gets them; later calls return `None`.
    pub fn events(&mut self) -> Option<UnboundedReceiver<WsEvent>> {
        if self.events.is_some() {
            return None;
        }

        let (sender, receiver) = unbounded();

        self.events = Some(sender);

        Some(receiver)
    }

    fn notify(&self, event: WsEvent) {
        if let Some(events) = &self.events {
            let _ = events.unbounded_send(event);
        }
    }

    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            return Poll::Ready(Ok(()));
        }

        ready!(self.socket.poll_ready_unpin(cx)).map_err(io_error)?;

        let message = Message::binary(mem::take(&mut self.pending));

        Poll::Ready(self.socket.start_send_unpin(message).map_err(io_error))
    }
}

impl<S> AsyncRead for ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        while self.received.is_empty() && !buf.is_empty() {
            match ready!(self.socket.poll_next_unpin(cx)) {
                Some(Ok(Message::Binary(data))) => self.received = data,
                // tungstenite answers pings itself.
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                // tungstenite answers the close frame and then ends the stream.
                Some(Ok(Message::Close(frame))) => self.notify(WsEvent::CloseFrame(frame)),
                Some(Ok(Message::Text(_))) => {
                    self.notify(WsEvent::Error("received a text message".into()));

                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text WebSocket message",
                    )));
                }
                None | Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => return Poll::Ready(Ok(0)),
                Some(Err(error)) => {
                    self.notify(WsEvent::Error(error.to_string()));

                    return Poll::Ready(Err(io_error(error)));
                }
            }
        }

        let count = buf.len().min(self.received.len());

        buf[..count].copy_from_slice(&self.received.split_to(count));

        Poll::Ready(Ok(count))
    }
}

impl<S> AsyncWrite for ByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.pending.len() + buf.len() > MAX_COALESCED_BYTES {
            ready!(self.poll_send_pending(cx))?;

            if buf.len() > MAX_COALESCED_BYTES {
                ready!(self.socket.poll_ready_unpin(cx)).map_err(io_error)?;
                self.socket
                    .start_send_unpin(Message::binary(buf.to_vec()))
                    .map_err(io_error)?;

                return Poll::Ready(Ok(buf.len()));
            }
        }

        self.pending.extend_from_slice(buf);

        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send_pending(cx))?;

        self.socket.poll_flush_unpin(cx).map_err(io_error)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send_pending(cx))?;

        match ready!(self.socket.poll_close_unpin(cx)) {
            Ok(()) | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(io_error(error))),
        }
    }
}

fn io_error(error: WsError) -> io::Error {
    match error {
        WsError::Io(error) => error,
        WsError::ConnectionClosed | WsError::AlreadyClosed => io::ErrorKind::NotConnected.into(),
        error => io::Error::other(error),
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

    #[tokio::test]
    async fn a_close_frame_ends_reading_and_is_reported() {
        use async_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

        let (client, server) = tokio::io::duplex(MAX_COALESCED_BYTES);
        let mut reader = byte_stream(WebSocketStream::from_raw_socket(client.compat(), Role::Client, None).await);
        let mut closer = WebSocketStream::from_raw_socket(server.compat(), Role::Server, None).await;
        let mut events = reader.events().unwrap();
        let frame = CloseFrame {
            code: CloseCode::Away,
            reason: "bye".into(),
        };

        assert!(reader.events().is_none());

        // The closing side drains until the reply, then drops the connection like a gateway does.
        tokio::spawn(async move {
            closer.send(Message::Close(Some(frame))).await.unwrap();
            while closer.next().await.is_some() {}
        });

        assert_eq!(reader.read(&mut [0u8; 8]).await.unwrap(), 0);
        assert!(matches!(
            events.next().await,
            Some(WsEvent::CloseFrame(Some(CloseFrame {
                code: CloseCode::Away,
                ..
            })))
        ));
    }
}
