//! First message on every gateway-opened stream: a target to proxy, a keepalive ping, or a shutdown notice.

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use serde::{Deserialize, Serialize};
use std::io;

use crate::constants::MAX_OPEN_FRAME_BYTES;

/// Header of each stream the gateway opens towards the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GatewayFrame {
    Open(OpenRequest),
    /// Starts a UDP association: the node answers [`OpenResponse::ACCEPTED`] and the stream then carries
    /// [`crate::udp::Datagram`]s both ways until either side closes it. Only sent to nodes that announced
    /// [`crate::constants::CAPABILITY_UDP`]; one that predates it fails to parse the frame and resets the stream.
    UdpAssociate {
        /// The flow belongs to the node's owner; see [`OpenRequest::owner`].
        #[serde(default, skip_serializing_if = "is_false")]
        owner: bool,
    },
    /// Keepalive: the node answers [`OpenResponse::ACCEPTED`] on the same stream and closes it. Nodes that predate
    /// this frame fail to parse it and reset the stream; the gateway counts that reset as an answer too.
    Ping,
    /// The gateway is about to close the tunnel; the node shows the reason and acts on it.
    Shutdown {
        reason: ShutdownReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownReason {
    /// Access was revoked on the website; do not reconnect until the user signs in again.
    AccessRevoked,
    /// The app is below the minimum supported version and must update first.
    UpdateRequired,
    /// A newer connection of the same node replaced this one.
    Replaced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRequest {
    /// Host name or IP literal. Names are resolved on the node so answers match the node's location.
    pub host: String,
    pub port: u16,
    /// The flow is the node owner's own: the gateway sets it only for a node that announced
    /// [`crate::constants::CAPABILITY_LAN`] and a client that is the node's owner, so a node never sees it from a
    /// gateway that does not know the flag. The node still needs its own flag on to act on it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub owner: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenError {
    /// The address is private, local or link-local after resolution.
    ForbiddenAddress,
    /// The port is not allowed in the node's current mode.
    ForbiddenPort,
    DnsFailed,
    ConnectFailed,
    /// The node is paused or over a local limit.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OpenError>,
}

impl OpenResponse {
    pub const ACCEPTED: Self = Self { ok: true, error: None };

    pub fn refused(error: OpenError) -> Self {
        Self {
            ok: false,
            error: Some(error),
        }
    }
}

/// Writes a frame as a big-endian u16 length followed by JSON.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;

    if body.len() > MAX_OPEN_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "open frame too large"));
    }

    writer.write_all(&(body.len() as u16).to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await
}

pub async fn read_frame<R, T>(reader: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut length = [0u8; 2];

    reader.read_exact(&mut length).await?;

    let length = u16::from_be_bytes(length) as usize;

    if length > MAX_OPEN_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "open frame too large"));
    }

    let mut body = vec![0u8; length];

    reader.read_exact(&mut body).await?;

    serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::io::Cursor;

    #[tokio::test]
    async fn round_trips_request_and_response() {
        let mut buffer = Cursor::new(Vec::new());
        let request = GatewayFrame::Open(OpenRequest {
            host: "example.com".into(),
            port: 443,
            owner: false,
        });

        write_frame(&mut buffer, &request).await.unwrap();
        write_frame(&mut buffer, &OpenResponse::refused(OpenError::ForbiddenAddress))
            .await
            .unwrap();
        buffer.set_position(0);

        assert_eq!(read_frame::<_, GatewayFrame>(&mut buffer).await.unwrap(), request);
        assert_eq!(
            read_frame::<_, OpenResponse>(&mut buffer).await.unwrap(),
            OpenResponse::refused(OpenError::ForbiddenAddress)
        );
    }

    #[tokio::test]
    async fn rejects_oversized_frames() {
        let mut buffer = Cursor::new(((MAX_OPEN_FRAME_BYTES + 1) as u16).to_be_bytes().to_vec());

        assert!(read_frame::<_, GatewayFrame>(&mut buffer).await.is_err());
    }

    #[test]
    fn uses_a_stable_tagged_json_shape() {
        let open = GatewayFrame::Open(OpenRequest {
            host: "example.com".into(),
            port: 443,
            owner: false,
        });
        let shutdown = GatewayFrame::Shutdown {
            reason: ShutdownReason::AccessRevoked,
        };

        assert_eq!(
            serde_json::to_string(&GatewayFrame::Ping).unwrap(),
            r#"{"type":"ping"}"#
        );
        // A node that predates UDP cannot read this frame, which is why the gateway sends it only on a capability.
        assert_eq!(
            serde_json::to_string(&GatewayFrame::UdpAssociate { owner: false }).unwrap(),
            r#"{"type":"udp_associate"}"#
        );
        // The owner mark is on the wire only when set, so a node that predates it never meets the field.
        assert_eq!(
            serde_json::from_str::<GatewayFrame>(r#"{"type":"udp_associate"}"#).unwrap(),
            GatewayFrame::UdpAssociate { owner: false }
        );
        assert_eq!(
            serde_json::to_string(&GatewayFrame::Open(OpenRequest {
                host: "192.168.1.1".into(),
                port: 80,
                owner: true,
            }))
            .unwrap(),
            r#"{"type":"open","host":"192.168.1.1","port":80,"owner":true}"#
        );
        assert_eq!(
            serde_json::from_str::<GatewayFrame>(r#"{"type":"ping"}"#).unwrap(),
            GatewayFrame::Ping
        );

        assert_eq!(
            serde_json::to_string(&open).unwrap(),
            r#"{"type":"open","host":"example.com","port":443}"#
        );
        assert_eq!(
            serde_json::to_string(&shutdown).unwrap(),
            r#"{"type":"shutdown","reason":"access_revoked"}"#
        );
    }
}
