//! Fetching the manifest and the artifact. Both are bounded; the artifact is hashed while it streams to disk.

use std::path::{Path, PathBuf};

use reqwest::Client;
use sha2::{Digest, Sha256};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
};

use crate::{
    decision::Target,
    error::{Result, UpdateError},
    platform::Platform,
};

pub const UPDATES_DIR: &str = "updates";
pub use crate::manifest::SIGNATURE_SUFFIX;

/// A manifest or signature larger than this is not ours.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

const PARTIAL_SUFFIX: &str = ".part";
const WINDOWS_INSTALLER_EXTENSION: &str = ".exe";
const MACOS_ARCHIVE_EXTENSION: &str = ".zip";
const FULL_PERCENT: u64 = 100;
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// GETs `url` into memory, refusing bodies over `limit` bytes.
pub async fn fetch_bounded(client: &Client, url: &str, limit: u64) -> Result<Vec<u8>> {
    let mut response = checked(client.get(url).send().await?)?;
    let mut body = Vec::new();

    while let Some(chunk) = response.chunk().await? {
        if (body.len() + chunk.len()) as u64 > limit {
            return Err(UpdateError::TooLarge { limit });
        }

        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Downloads the artifact into `<data_dir>/updates`, at most `artifact.size` bytes, and checks its SHA-256.
/// Any failure deletes the partial file; the running version is untouched. Older downloads are removed.
pub async fn download_artifact(
    client: &Client,
    target: &Target,
    platform: Platform,
    data_dir: &Path,
    mut progress: impl FnMut(u8),
) -> Result<PathBuf> {
    let dir = data_dir.join(UPDATES_DIR);
    let destination = dir.join(file_name(target, platform));

    fs::create_dir_all(&dir).await?;
    remove_other_downloads(&dir, &destination).await?;

    if fs::try_exists(&destination).await? {
        if file_sha256(&destination).await? == normalized(&target.artifact.sha256) {
            progress(FULL_PERCENT as u8);
            return Ok(destination);
        }

        fs::remove_file(&destination).await?;
    }

    let partial = dir.join(format!("{}{PARTIAL_SUFFIX}", file_name(target, platform)));
    let result = stream_to_file(client, target, &partial, &mut progress).await;

    if let Err(error) = result {
        let _ = fs::remove_file(&partial).await;
        return Err(error);
    }

    fs::rename(&partial, &destination).await?;

    Ok(destination)
}

async fn stream_to_file(client: &Client, target: &Target, path: &Path, progress: &mut impl FnMut(u8)) -> Result<()> {
    let expected = target.artifact.size;
    let mut response = checked(client.get(&target.artifact.url).send().await?)?;
    let mut file = fs::File::create(path).await?;
    let mut hasher = Sha256::new();
    let mut written = 0u64;

    progress(0);

    while let Some(chunk) = response.chunk().await? {
        written += chunk.len() as u64;

        if written > expected {
            return Err(UpdateError::TooLarge { limit: expected });
        }

        hasher.update(&chunk);
        file.write_all(&chunk).await?;
        progress((written * FULL_PERCENT / expected.max(1)) as u8);
    }

    file.sync_all().await?;

    if written != expected {
        return Err(UpdateError::WrongSize {
            expected,
            actual: written,
        });
    }

    if hex::encode(hasher.finalize()) != normalized(&target.artifact.sha256) {
        return Err(UpdateError::HashMismatch);
    }

    Ok(())
}

fn checked(response: reqwest::Response) -> Result<reqwest::Response> {
    let status = response.status();

    if status.is_success() {
        Ok(response)
    } else {
        Err(UpdateError::Status(status.as_u16()))
    }
}

fn file_name(target: &Target, platform: Platform) -> String {
    let extension = match platform {
        platform if platform.is_windows() => WINDOWS_INSTALLER_EXTENSION,
        Platform::MacOsUniversal => MACOS_ARCHIVE_EXTENSION,
        _ => "",
    };

    format!("rh-node-{}-{}{extension}", target.version, platform.key())
}

fn normalized(sha256: &str) -> String {
    sha256.trim().to_ascii_lowercase()
}

/// Streams the file: an installer can be large, and this runs at every start that finds a cached download.
async fn file_sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];

    loop {
        let read = file.read(&mut buffer).await?;

        if read == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }

        hasher.update(&buffer[..read]);
    }
}

async fn remove_other_downloads(dir: &Path, keep: &Path) -> Result<()> {
    let mut entries = fs::read_dir(dir).await?;

    while let Some(entry) = entries.next_entry().await? {
        // Best effort: a file another process still holds (Windows) must not fail this download.
        if entry.path() != keep && entry.file_type().await?.is_file() {
            let _ = fs::remove_file(entry.path()).await;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::{Router, routing::get};
    use semver::Version;

    use super::*;
    use crate::{manifest::Artifact, test_support::temp_dir};

    const PAYLOAD: &[u8] = b"new rh-node build";

    async fn serve(body: &'static [u8]) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route("/artifact", get(move || async move { body }));

        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        address
    }

    fn target(address: SocketAddr, sha256: String, size: u64) -> Target {
        Target {
            version: Version::new(0, 2, 0),
            artifact: Artifact {
                url: format!("http://{address}/artifact"),
                sha256,
                size,
            },
            notes_url: None,
            mandatory: false,
        }
    }

    #[tokio::test]
    async fn downloads_and_verifies() {
        let address = serve(PAYLOAD).await;
        let dir = temp_dir("ok");
        let target = target(address, hex::encode(Sha256::digest(PAYLOAD)), PAYLOAD.len() as u64);
        let mut last = 0;

        let path = download_artifact(&Client::new(), &target, Platform::LinuxCli, &dir, |p| last = p)
            .await
            .unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), PAYLOAD);
        assert_eq!(last, 100);
    }

    #[tokio::test]
    async fn hash_mismatch_deletes_the_file() {
        let address = serve(PAYLOAD).await;
        let dir = temp_dir("hash");
        let target = target(address, hex::encode(Sha256::digest(b"other")), PAYLOAD.len() as u64);

        let error = download_artifact(&Client::new(), &target, Platform::LinuxCli, &dir, |_| {})
            .await
            .unwrap_err();

        assert!(matches!(error, UpdateError::HashMismatch));
        assert_eq!(std::fs::read_dir(dir.join(UPDATES_DIR)).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn body_larger_than_announced_is_cut_and_deleted() {
        let address = serve(PAYLOAD).await;
        let dir = temp_dir("size");
        let target = target(address, hex::encode(Sha256::digest(PAYLOAD)), 4);

        let error = download_artifact(&Client::new(), &target, Platform::LinuxCli, &dir, |_| {})
            .await
            .unwrap_err();

        assert!(matches!(error, UpdateError::TooLarge { limit: 4 }));
        assert_eq!(std::fs::read_dir(dir.join(UPDATES_DIR)).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn manifest_fetch_is_bounded() {
        let address = serve(PAYLOAD).await;
        let url = format!("http://{address}/artifact");

        assert!(matches!(
            fetch_bounded(&Client::new(), &url, 3).await,
            Err(UpdateError::TooLarge { limit: 3 })
        ));
        assert_eq!(fetch_bounded(&Client::new(), &url, 1024).await.unwrap(), PAYLOAD);
    }
}
