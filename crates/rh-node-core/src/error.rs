#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("not signed in")]
    SignedOut,
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("server answered HTTP {0}")]
    Status(u16),
    #[error("{0}")]
    Rejected(String),
    #[error("secret store error: {0}")]
    Secret(String),
    #[error("sign-in failed: {0}")]
    SignIn(String),
    #[error("invalid data: {0}")]
    Data(#[from] serde_json::Error),
    #[error("refusing the plain-text URL {0}; only https:// is allowed outside this machine")]
    InsecureUrl(String),
    #[error("no home directory to keep node data in")]
    NoDataDir,
}

pub type Result<T> = std::result::Result<T, CoreError>;
