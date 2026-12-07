//! Device proof sent with every tunnel connection.
//!
//! The node keeps an ed25519 key generated on the device; the website stores only the public half when the node is
//! registered. Each connection signs `node id + timestamp + Sec-WebSocket-Key`, so a stolen access token alone cannot
//! impersonate the device, a captured header expires after [`AUTH_MAX_SKEW_SECS`], and the signature cannot be moved
//! to an upgrade with a different key. The key is chosen by the client, so the gateway still remembers every accepted
//! signature for the skew window to make a verbatim replay fail.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::constants::AUTH_MAX_SKEW_SECS;

const SIGNATURE_CONTEXT: &str = "rh-node-auth:v2";

const SIGNATURE_BYTES: usize = 64;
const PUBLIC_KEY_BYTES: usize = 32;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NodeAuthError {
    #[error("malformed public key")]
    MalformedKey,
    #[error("malformed signature")]
    MalformedSignature,
    #[error("signature timestamp is outside the accepted window")]
    Expired,
    #[error("signature does not match the registered device key")]
    BadSignature,
}

/// Device key pair; the secret half never leaves the device.
pub struct NodeKey(SigningKey);

impl NodeKey {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];

        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(bytes))
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// URL-safe base64 public key as registered on the website.
    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.verifying_key().as_bytes())
    }

    /// Signs one upgrade; `websocket_key` is the request's `Sec-WebSocket-Key`.
    pub fn sign(&self, node_id: &str, timestamp: u64, websocket_key: &str) -> NodeAuth {
        let signature = self.0.sign(message(node_id, timestamp, websocket_key).as_bytes());

        NodeAuth {
            node_id: node_id.to_owned(),
            timestamp,
            websocket_key: websocket_key.to_owned(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        }
    }
}

/// Values carried in the tunnel upgrade headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAuth {
    pub node_id: String,
    pub timestamp: u64,
    /// `Sec-WebSocket-Key` of the upgrade the signature belongs to.
    pub websocket_key: String,
    pub signature: String,
}

impl NodeAuth {
    /// The checks that need no registered key: timestamp window and signature encoding. Run before any lookup.
    pub fn precheck(&self, now: u64) -> Result<(), NodeAuthError> {
        if now.abs_diff(self.timestamp) > AUTH_MAX_SKEW_SECS {
            return Err(NodeAuthError::Expired);
        }

        self.signature_bytes().map(drop)
    }

    pub fn verify(&self, public_key: &str, now: u64) -> Result<(), NodeAuthError> {
        self.precheck(now)?;

        let key: [u8; PUBLIC_KEY_BYTES] = decode_fixed(public_key).ok_or(NodeAuthError::MalformedKey)?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| NodeAuthError::MalformedKey)?;
        let signature = Signature::from_bytes(&self.signature_bytes()?);

        key.verify_strict(
            message(&self.node_id, self.timestamp, &self.websocket_key).as_bytes(),
            &signature,
        )
        .map_err(|_| NodeAuthError::BadSignature)
    }

    fn signature_bytes(&self) -> Result<[u8; SIGNATURE_BYTES], NodeAuthError> {
        decode_fixed(&self.signature).ok_or(NodeAuthError::MalformedSignature)
    }
}

fn decode_fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

fn message(node_id: &str, timestamp: u64, websocket_key: &str) -> String {
    format!("{SIGNATURE_CONTEXT}:{node_id}:{timestamp}:{websocket_key}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const WEBSOCKET_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    #[test]
    fn verifies_a_fresh_signature_from_the_registered_key() {
        let key = NodeKey::generate();

        assert_eq!(
            key.sign("node-1", NOW, WEBSOCKET_KEY)
                .verify(&key.public_key(), NOW + 10),
            Ok(())
        );
    }

    #[test]
    fn rejects_stale_foreign_and_tampered_signatures() {
        let key = NodeKey::generate();
        let other = NodeKey::generate();
        let auth = key.sign("node-1", NOW, WEBSOCKET_KEY);

        assert_eq!(
            auth.verify(&key.public_key(), NOW + AUTH_MAX_SKEW_SECS + 1),
            Err(NodeAuthError::Expired)
        );
        assert_eq!(auth.verify(&other.public_key(), NOW), Err(NodeAuthError::BadSignature));
        assert_eq!(
            NodeAuth {
                node_id: "node-2".into(),
                ..auth
            }
            .verify(&key.public_key(), NOW),
            Err(NodeAuthError::BadSignature)
        );
    }

    #[test]
    fn a_signature_is_bound_to_its_websocket_key() {
        let key = NodeKey::generate();
        let moved = NodeAuth {
            websocket_key: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
            ..key.sign("node-1", NOW, WEBSOCKET_KEY)
        };

        assert_eq!(moved.verify(&key.public_key(), NOW), Err(NodeAuthError::BadSignature));
    }

    #[test]
    fn precheck_rejects_stale_timestamps_and_malformed_signatures_without_a_key() {
        let auth = NodeKey::generate().sign("node-1", NOW, WEBSOCKET_KEY);

        assert_eq!(auth.precheck(NOW), Ok(()));
        assert_eq!(auth.precheck(NOW - AUTH_MAX_SKEW_SECS - 1), Err(NodeAuthError::Expired));

        for signature in ["", "not base64!", "AAAA"] {
            let malformed = NodeAuth {
                signature: signature.into(),
                ..auth.clone()
            };

            assert_eq!(malformed.precheck(NOW), Err(NodeAuthError::MalformedSignature));
        }
    }

    #[test]
    fn restores_the_key_from_its_secret_bytes() {
        let key = NodeKey::generate();

        assert_eq!(
            NodeKey::from_secret_bytes(&key.secret_bytes()).public_key(),
            key.public_key()
        );
    }
}
