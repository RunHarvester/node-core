//! Key handling for the `rh-node-release` tool. The private key is a base64 ed25519 seed; it is printed nowhere.

use std::{fs, io::Write, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};

use crate::{
    error::{Result, UpdateError},
    manifest::{Manifest, decode_fixed, verify_manifest},
};

#[cfg(unix)]
const PRIVATE_KEY_MODE: u32 = 0o600;

/// Generates a key pair, writes the private seed to a new file (never overwrites) and returns the public key text.
pub fn keygen(private_key_path: &Path) -> Result<String> {
    let mut seed = [0u8; 32];

    OsRng.fill_bytes(&mut seed);

    let key = SigningKey::from_bytes(&seed);
    let mut options = fs::OpenOptions::new();

    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(PRIVATE_KEY_MODE);
    }

    let mut file = options.open(private_key_path)?;

    writeln!(file, "{}", BASE64.encode(key.to_bytes()))?;
    file.sync_all()?;

    Ok(public_key_text(&key.verifying_key()))
}

pub fn public_key_text(key: &VerifyingKey) -> String {
    BASE64.encode(key.to_bytes())
}

pub fn parse_private_key(text: &str) -> Result<SigningKey> {
    decode_fixed::<32>(text, "private key").map(|seed| SigningKey::from_bytes(&seed))
}

/// Refuses to sign a manifest the app would reject, then returns the detached base64 signature.
pub fn sign_manifest(bytes: &[u8], key: &SigningKey) -> Result<String> {
    let manifest: Manifest = serde_json::from_slice(bytes).map_err(|error| UpdateError::Manifest(error.to_string()))?;

    manifest.validate()?;
    manifest.ensure_current(chrono::Utc::now())?;

    Ok(BASE64.encode(key.sign(bytes).to_bytes()))
}

pub fn verify(bytes: &[u8], signature: &str, key: &VerifyingKey) -> Result<Manifest> {
    verify_manifest(bytes, signature, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{manifest::tests::manifest_json, test_support::temp_dir};

    #[test]
    fn keygen_sign_verify_round_trip() {
        let dir = temp_dir("release");
        let key_path = dir.join("release.key");
        let public = keygen(&key_path).unwrap();
        let private = parse_private_key(&fs::read_to_string(&key_path).unwrap()).unwrap();
        let public_key = crate::manifest::parse_public_key(&public).unwrap();
        let bytes = manifest_json("0.2.0", "0.1.0", 100);

        let signature = sign_manifest(&bytes, &private).unwrap();

        assert_eq!(
            verify(&bytes, &signature, &public_key).unwrap().latest.to_string(),
            "0.2.0"
        );
        assert!(verify(b"{}", &signature, &public_key).is_err());
        assert!(keygen(&key_path).is_err(), "must not overwrite an existing key");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(
                fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                PRIVATE_KEY_MODE
            );
        }
    }

    #[test]
    fn refuses_to_sign_an_invalid_manifest() {
        let key = SigningKey::from_bytes(&[1; 32]);

        assert!(sign_manifest(b"{\"schema\":1}", &key).is_err());
    }
}
