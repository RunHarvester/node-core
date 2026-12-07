//! The signed release manifest (docs/ARCHITECTURE.md, "Updates").

use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::{
    error::{Result, UpdateError},
    platform::Platform,
};

pub const MANIFEST_SCHEMA: u32 = 1;

/// Where nodes look for releases; the CLI overrides it with `RH_NODE_UPDATE_MANIFEST_URL`. The artifacts it lists may
/// live on any `https` host (GitHub Releases): the signature and each file's SHA-256 vouch for them.
pub const DEFAULT_MANIFEST_URL: &str = "https://runharvester.com/node/releases/manifest.json";
/// The detached signature lives next to the manifest: `<manifest url>.sig`.
pub const SIGNATURE_SUFFIX: &str = ".sig";

/// Release public key, base64 of the 32-byte ed25519 key printed by `rh-node-release keygen`.
///
/// The private half stays offline with the maintainer, who signs each manifest locally; it is never in a repository, on
/// the web server or in CI. Rotating it requires a manually installed release, because older apps trust only this key.
pub const RELEASE_PUBLIC_KEY: &str = "5TzzLAoi92/T9EcXzik7yB672H4ozEIUY+ph5U3nwX8=";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    /// `false` is the kill switch: no node installs anything while it is set.
    pub available: bool,
    pub latest: Version,
    pub min_supported: Version,
    pub rollout_percent: u8,
    pub releases: Vec<Release>,
    /// After this moment the manifest is unusable, so a stale copy replayed by a mirror or cache cannot freeze nodes on
    /// an old release forever. Absent means it never expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: Version,
    pub published_at: String,
    #[serde(default)]
    pub notes_url: Option<String>,
    /// Keyed by [`Platform::key`]; unknown keys are kept so newer platforms do not break older nodes.
    pub artifacts: BTreeMap<String, Artifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub url: String,
    /// Lowercase hex of the SHA-256 of the file.
    pub sha256: String,
    pub size: u64,
}

impl Manifest {
    pub fn latest_release(&self) -> Option<&Release> {
        self.releases.iter().find(|release| release.version == self.latest)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(UpdateError::Manifest(format!("unsupported schema {}", self.schema)));
        }

        if self.latest_release().is_none() {
            return Err(UpdateError::Manifest(format!("release {} is not listed", self.latest)));
        }

        Ok(())
    }

    pub fn ensure_current(&self, now: DateTime<Utc>) -> Result<()> {
        match self.expires_at {
            Some(expires_at) if expires_at <= now => Err(UpdateError::Manifest(format!(
                "it expired at {}; the website is serving a stale copy",
                expires_at.to_rfc3339()
            ))),
            _ => Ok(()),
        }
    }
}

impl Release {
    pub fn artifact(&self, platform: Platform) -> Option<&Artifact> {
        self.artifacts.get(platform.key())
    }
}

pub fn embedded_release_key() -> VerifyingKey {
    parse_public_key(RELEASE_PUBLIC_KEY).expect("embedded release key is 32 base64 bytes")
}

pub fn parse_public_key(text: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = decode_fixed(text, "public key")?;

    VerifyingKey::from_bytes(&bytes).map_err(|_| UpdateError::BadSignature)
}

pub fn parse_signature(text: &str) -> Result<Signature> {
    let bytes: [u8; 64] = decode_fixed(text, "signature")?;

    Ok(Signature::from_bytes(&bytes))
}

/// Checks the detached signature over the exact bytes first; only then is any field read.
pub fn verify_manifest(bytes: &[u8], signature: &str, key: &VerifyingKey) -> Result<Manifest> {
    let signature = parse_signature(signature).map_err(|_| UpdateError::BadSignature)?;

    key.verify_strict(bytes, &signature)
        .map_err(|_| UpdateError::BadSignature)?;

    let manifest: Manifest = serde_json::from_slice(bytes).map_err(|error| UpdateError::Manifest(error.to_string()))?;

    manifest.validate()?;

    Ok(manifest)
}

pub(crate) fn decode_fixed<const N: usize>(text: &str, what: &str) -> Result<[u8; N]> {
    BASE64
        .decode(text.trim())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| UpdateError::Manifest(format!("{what} is not {N} base64 bytes")))
}

#[cfg(test)]
pub(crate) mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    pub const TEST_SEED: [u8; 32] = [7; 32];

    pub fn test_key() -> SigningKey {
        SigningKey::from_bytes(&TEST_SEED)
    }

    pub fn sign(bytes: &[u8]) -> String {
        BASE64.encode(test_key().sign(bytes).to_bytes())
    }

    pub fn manifest_json(latest: &str, min_supported: &str, rollout_percent: u8) -> Vec<u8> {
        serde_json::json!({
            "schema": 1,
            "available": true,
            "latest": latest,
            "min_supported": min_supported,
            "rollout_percent": rollout_percent,
            "releases": [{
                "version": latest,
                "published_at": "2026-12-01T00:00:00Z",
                "notes_url": "https://runharvester.com/node/releases/x",
                "artifacts": {
                    "linux-x86_64-cli": { "url": "http://example/cli", "sha256": "00", "size": 1 },
                    "windows-x86_64": { "url": "http://example/win", "sha256": "00", "size": 1 }
                }
            }]
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn accepts_a_valid_signature() {
        let bytes = manifest_json("0.2.0", "0.1.0", 100);
        let manifest = verify_manifest(&bytes, &sign(&bytes), &test_key().verifying_key()).unwrap();

        assert_eq!(manifest.latest, Version::new(0, 2, 0));
        assert!(
            manifest
                .latest_release()
                .unwrap()
                .artifact(Platform::LinuxCli)
                .is_some()
        );
    }

    /// RFC 8032 section 7.1, test 1: keys and signatures stay byte-compatible across ed25519-dalek upgrades.
    #[test]
    fn signs_and_verifies_the_rfc_8032_vector() {
        let seed: [u8; 32] = decode_fixed("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=", "seed").unwrap();
        let key = SigningKey::from_bytes(&seed);
        let signature = "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw==";

        assert_eq!(
            BASE64.encode(key.verifying_key().to_bytes()),
            "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
        );
        assert_eq!(BASE64.encode(key.sign(b"").to_bytes()), signature);
        assert!(
            key.verifying_key()
                .verify_strict(b"", &parse_signature(signature).unwrap())
                .is_ok()
        );
    }

    #[test]
    fn rejects_a_signature_from_another_key() {
        let bytes = manifest_json("0.2.0", "0.1.0", 100);
        let other = SigningKey::from_bytes(&[9; 32]);
        let signature = BASE64.encode(other.sign(&bytes).to_bytes());

        assert!(matches!(
            verify_manifest(&bytes, &signature, &test_key().verifying_key()),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn rejects_tampered_bytes_even_when_json_is_equivalent() {
        let bytes = manifest_json("0.2.0", "0.1.0", 100);
        let signature = sign(&bytes);
        let mut tampered = bytes.clone();

        tampered.push(b' ');

        assert!(matches!(
            verify_manifest(&tampered, &signature, &test_key().verifying_key()),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn rejects_garbage_signature_text() {
        let bytes = manifest_json("0.2.0", "0.1.0", 100);

        assert!(matches!(
            verify_manifest(&bytes, "not base64!", &test_key().verifying_key()),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn placeholder_key_never_verifies() {
        let bytes = manifest_json("0.2.0", "0.1.0", 100);

        assert!(verify_manifest(&bytes, &sign(&bytes), &embedded_release_key()).is_err());
    }

    #[test]
    fn an_expired_manifest_is_unusable() {
        let plain = manifest_json("0.2.0", "0.1.0", 100);
        let expiring = String::from_utf8(plain.clone())
            .unwrap()
            .replace("\"schema\":1", "\"schema\":1,\"expires_at\":\"2026-12-01T00:00:00Z\"")
            .into_bytes();
        let key = test_key().verifying_key();
        let manifest = verify_manifest(&expiring, &sign(&expiring), &key).unwrap();
        let never_expires = verify_manifest(&plain, &sign(&plain), &key).unwrap();
        let expiry: DateTime<Utc> = "2026-12-01T00:00:00Z".parse().unwrap();

        assert!(manifest.ensure_current(expiry - chrono::Duration::seconds(1)).is_ok());
        assert!(matches!(
            manifest.ensure_current(expiry),
            Err(UpdateError::Manifest(reason)) if reason.contains("expired")
        ));
        assert!(never_expires.ensure_current(expiry).is_ok());
    }

    #[test]
    fn signed_but_unsupported_schema_is_rejected() {
        let bytes = String::from_utf8(manifest_json("0.2.0", "0.1.0", 100))
            .unwrap()
            .replace("\"schema\":1", "\"schema\":2")
            .into_bytes();

        assert!(matches!(
            verify_manifest(&bytes, &sign(&bytes), &test_key().verifying_key()),
            Err(UpdateError::Manifest(_))
        ));
    }
}
