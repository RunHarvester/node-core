use std::io;

/// Why the macOS app is not replaced; shown to the owner by variant, so the host picks its own wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallBlock {
    /// Running from a disk image or an App Translocation copy: the real bundle is read-only or somewhere else.
    MoveToApplications,
    /// The folder that holds the bundle refuses new files, so the replacement cannot be staged next to it.
    BundleNotWritable,
}

impl std::fmt::Display for InstallBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MoveToApplications => "move the app to the Applications folder to update it",
            Self::BundleNotWritable => "the folder that holds the app is not writable",
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("the release manifest signature is not valid")]
    BadSignature,
    #[error("the release manifest is not usable: {0}")]
    Manifest(String),
    #[error("refusing the plain-text manifest URL {0}; only https:// is allowed outside this machine")]
    InsecureUrl(String),
    #[cfg(feature = "client")]
    #[error("request failed: {0}")]
    Http(reqwest::Error),
    #[error("server answered HTTP {0}")]
    Status(u16),
    #[error("the download is larger than the {limit} bytes the manifest announces")]
    TooLarge { limit: u64 },
    #[error("the download has {actual} bytes, the manifest announces {expected}")]
    WrongSize { expected: u64, actual: u64 },
    #[error("the download does not match the manifest SHA-256 and was deleted")]
    HashMismatch,
    #[error("this build cannot update itself here: {0}")]
    Unsupported(&'static str),
    #[error("the update is not installed: {0}")]
    Blocked(InstallBlock),
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub type Result<T, E = UpdateError> = std::result::Result<T, E>;

// Not `#[from]`: that would also make it the `source`, and anyhow's `{:#}` would print the chain twice.
#[cfg(feature = "client")]
impl From<reqwest::Error> for UpdateError {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error)
    }
}
