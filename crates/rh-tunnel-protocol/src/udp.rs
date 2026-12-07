//! Datagrams of a UDP association between the gateway and a node.
//!
//! An association is a stream of messages, each `u16` length (big-endian) and a body: the host length (`u8`), the host
//! (a name or an IP literal in text), the port (`u16`) and the payload. Towards the node the host and port are the
//! destination, towards the gateway the address the answer came from. Names are resolved on the node, like for TCP.

use std::io;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::io::{AsyncRead as TokioRead, AsyncReadExt as _};

/// Largest payload of one datagram; the body then always fits the `u16` length with the longest host.
pub const MAX_PAYLOAD_BYTES: usize = 65_000;

const LENGTH_BYTES: usize = 2;
const PORT_BYTES: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub host: String,
    pub port: u16,
    pub payload: Vec<u8>,
}

impl Datagram {
    /// The message as it goes on the wire (length included); `None` when the host or the payload is too long.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let host_len = u8::try_from(self.host.len()).ok().filter(|len| *len > 0)?;

        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return None;
        }

        let body_len = 1 + self.host.len() + PORT_BYTES + self.payload.len();
        let mut message = Vec::with_capacity(LENGTH_BYTES + body_len);

        message.extend_from_slice(&u16::try_from(body_len).ok()?.to_be_bytes());
        message.push(host_len);
        message.extend_from_slice(self.host.as_bytes());
        message.extend_from_slice(&self.port.to_be_bytes());
        message.extend_from_slice(&self.payload);

        Some(message)
    }

    /// A body without its length; `None` when it is cut short, names no host or holds one that is not text.
    pub fn decode(body: &[u8]) -> Option<Self> {
        let (&host_len, rest) = body.split_first()?;
        let host_len = usize::from(host_len);
        let host = rest.get(..host_len).filter(|host| !host.is_empty())?;
        let rest = rest.get(host_len..)?;
        let (port, payload) = rest.split_first_chunk::<PORT_BYTES>()?;

        Some(Self {
            host: String::from_utf8(host.to_vec()).ok()?,
            port: u16::from_be_bytes(*port),
            payload: payload.to_vec(),
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn parse(body: &[u8]) -> io::Result<Datagram> {
    Datagram::decode(body)
        .filter(|datagram| datagram.payload.len() <= MAX_PAYLOAD_BYTES)
        .ok_or_else(|| invalid("malformed datagram"))
}

pub async fn write_datagram<W: AsyncWrite + Unpin>(writer: &mut W, datagram: &Datagram) -> io::Result<()> {
    let message = datagram
        .encode()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;

    writer.write_all(&message).await?;
    writer.flush().await
}

pub async fn read_datagram<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Datagram> {
    let mut length = [0u8; LENGTH_BYTES];

    reader.read_exact(&mut length).await?;

    let mut body = vec![0u8; usize::from(u16::from_be_bytes(length))];

    reader.read_exact(&mut body).await?;
    parse(&body)
}

/// [`read_datagram`] for a tokio stream (the gateway side of a worker connection).
pub async fn read_datagram_tokio<R: TokioRead + Unpin>(reader: &mut R) -> io::Result<Datagram> {
    let mut length = [0u8; LENGTH_BYTES];

    reader.read_exact(&mut length).await?;

    let mut body = vec![0u8; usize::from(u16::from_be_bytes(length))];

    reader.read_exact(&mut body).await?;
    parse(&body)
}

#[cfg(test)]
mod tests {
    use futures::io::Cursor;

    use super::*;

    fn datagram(host: &str, payload: &[u8]) -> Datagram {
        Datagram {
            host: host.into(),
            port: 443,
            payload: payload.to_vec(),
        }
    }

    #[tokio::test]
    async fn datagrams_survive_the_wire_and_malformed_ones_are_refused() {
        let mut wire = Cursor::new(Vec::new());

        write_datagram(&mut wire, &datagram("example.com", b"quic"))
            .await
            .unwrap();
        write_datagram(&mut wire, &datagram("2001:db8::1", b"")).await.unwrap();
        wire.set_position(0);

        assert_eq!(
            read_datagram(&mut wire).await.unwrap(),
            datagram("example.com", b"quic")
        );
        assert_eq!(read_datagram(&mut wire).await.unwrap(), datagram("2001:db8::1", b""));

        assert!(datagram("", b"x").encode().is_none(), "a datagram names its host");
        assert!(datagram(&"h".repeat(256), b"x").encode().is_none());
        assert!(
            datagram("example.com", &vec![0; MAX_PAYLOAD_BYTES + 1])
                .encode()
                .is_none()
        );
        assert!(datagram("example.com", &vec![0; MAX_PAYLOAD_BYTES]).encode().is_some());

        // Cut short, empty host, host that is not text.
        for body in [&[][..], &[5, b'a'], &[0, 0, 80], &[1, 0xff, 0, 80]] {
            assert!(Datagram::decode(body).is_none(), "{body:?}");
        }
    }
}
