//! Refresh token and device key storage.
//!
//! The OS keychain is used whenever it answers. Headless Linux machines often have no Secret Service on D-Bus; there
//! the secrets go to `secrets.json` in the data directory, created readable only by the owner (0600). On Windows the
//! file fallback lives in the per-user profile and relies on its ACL.
//!
//! Without the `keychain` feature (the minimal static build for routers) the keychain code and its D-Bus dependency are
//! not compiled at all and the secrets always go to the file.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(feature = "keychain")]
use keyring::Entry;

#[cfg(feature = "keychain")]
use crate::error::CoreError;
use crate::{
    config::{NodeConfig, SecretBackend},
    error::Result,
    settings::read_json,
};

pub const REFRESH_TOKEN: &str = "refresh_token";
pub const DEVICE_KEY: &str = "device_key";

#[cfg(feature = "keychain")]
const KEYRING_SERVICE: &str = "runharvester-node";
#[cfg(feature = "keychain")]
const KEYRING_PROBE: &str = "probe";
const SECRETS_FILE: &str = "secrets.json";
const TEMPORARY_EXTENSION: &str = "tmp";

pub enum SecretStore {
    #[cfg(feature = "keychain")]
    Keyring,
    File(PathBuf),
}

impl SecretStore {
    pub fn open(config: &NodeConfig) -> Self {
        let file = Self::File(config.data_dir.join(SECRETS_FILE));

        match config.secret_backend {
            SecretBackend::File => file,
            #[cfg(feature = "keychain")]
            SecretBackend::Auto if keyring_available() => Self::Keyring,
            SecretBackend::Auto => file,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            #[cfg(feature = "keychain")]
            Self::Keyring => "OS keychain".to_owned(),
            Self::File(path) => format!("owner-only file {}", path.display()),
        }
    }

    pub fn get(&self, name: &str) -> Result<Option<String>> {
        match self {
            #[cfg(feature = "keychain")]
            Self::Keyring => match entry(name)?.get_password() {
                Ok(value) => Ok(Some(value)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(secret_error(error)),
            },
            Self::File(path) => Ok(read_file(path)?.remove(name)),
        }
    }

    pub fn set(&self, name: &str, value: &str) -> Result<()> {
        match self {
            #[cfg(feature = "keychain")]
            Self::Keyring => entry(name)?.set_password(value).map_err(secret_error),
            Self::File(path) => {
                let mut secrets = read_file(path)?;

                secrets.insert(name.to_owned(), value.to_owned());
                write_file(path, &secrets)
            }
        }
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        match self {
            #[cfg(feature = "keychain")]
            Self::Keyring => match entry(name)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(secret_error(error)),
            },
            Self::File(path) => {
                let mut secrets = read_file(path)?;

                if secrets.remove(name).is_some() {
                    write_file(path, &secrets)?;
                }

                Ok(())
            }
        }
    }
}

#[cfg(feature = "keychain")]
fn secret_error(error: keyring::Error) -> CoreError {
    CoreError::Secret(error.to_string())
}

#[cfg(feature = "keychain")]
fn entry(name: &str) -> Result<Entry> {
    Entry::new(KEYRING_SERVICE, name).map_err(secret_error)
}

/// A missing probe entry still proves the keychain answers; any other error means there is none to use.
#[cfg(feature = "keychain")]
fn keyring_available() -> bool {
    matches!(
        entry(KEYRING_PROBE).map(|probe| probe.get_password()),
        Ok(Ok(_) | Err(keyring::Error::NoEntry))
    )
}

fn read_file(path: &Path) -> Result<BTreeMap<String, String>> {
    Ok(read_json(path)?.unwrap_or_default())
}

/// The temporary file is created fresh and owner-only, so the secrets are never readable by others, even briefly,
/// and never written through a link someone planted at its path.
fn write_file(path: &Path, secrets: &BTreeMap<String, String>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let temporary = path.with_extension(TEMPORARY_EXTENSION);

    // A leftover from an interrupted write, or a planted link: removing it deletes the entry, never its target.
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let mut file = owner_only_options().open(&temporary)?;

    file.write_all(&serde_json::to_vec(secrets)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;

    Ok(())
}

fn owner_only_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();

    // `create_new` fails on any existing entry, symlinks included, instead of opening what it points to.
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        const OWNER_READ_WRITE: u32 = 0o600;

        options.mode(OWNER_READ_WRITE).custom_flags(libc::O_NOFOLLOW);
    }

    options
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_round_trips_and_deletes() {
        let dir = std::env::temp_dir().join(format!("rh-node-secrets-{}", std::process::id()));
        let store = SecretStore::File(dir.join(SECRETS_FILE));

        store.set(REFRESH_TOKEN, "r1").unwrap();
        assert_eq!(store.get(REFRESH_TOKEN).unwrap().as_deref(), Some("r1"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = fs::metadata(dir.join(SECRETS_FILE)).unwrap().permissions().mode();

            assert_eq!(mode & 0o777, 0o600);
        }

        store.delete(REFRESH_TOKEN).unwrap();
        assert_eq!(store.get(REFRESH_TOKEN).unwrap(), None);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_leftover_temporary_file_does_not_block_writes() {
        let dir = std::env::temp_dir().join(format!("rh-node-secrets-leftover-{}", std::process::id()));
        let path = dir.join(SECRETS_FILE);

        fs::create_dir_all(&dir).unwrap();
        fs::write(path.with_extension(TEMPORARY_EXTENSION), b"stale").unwrap();

        SecretStore::File(path.clone()).set(REFRESH_TOKEN, "r1").unwrap();

        assert_eq!(
            SecretStore::File(path).get(REFRESH_TOKEN).unwrap().as_deref(),
            Some("r1")
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn never_writes_through_a_planted_symlink() {
        let dir = std::env::temp_dir().join(format!("rh-node-secrets-symlink-{}", std::process::id()));
        let path = dir.join(SECRETS_FILE);
        let victim = dir.join("victim");

        fs::create_dir_all(&dir).unwrap();
        fs::write(&victim, b"untouched").unwrap();
        std::os::unix::fs::symlink(&victim, path.with_extension(TEMPORARY_EXTENSION)).unwrap();

        SecretStore::File(path.clone()).set(REFRESH_TOKEN, "r1").unwrap();

        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert!(!fs::symlink_metadata(&path).unwrap().file_type().is_symlink());

        let _ = fs::remove_dir_all(dir);
    }
}
