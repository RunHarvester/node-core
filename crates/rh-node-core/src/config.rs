//! Where the node talks to and where it keeps its data.
//!
//! The product addresses are the `DEFAULT_*` constants below; the gateway is not one of them, the API hands its URL
//! out in `/node/config`. The update manifest URL lives in `rh-node-update` (`DEFAULT_MANIFEST_URL`). The desktop app
//! and the CLI let these environment variables override the defaults, e.g. to point a build at a local server:
//!
//! - `RH_NODE_API_URL`: the API ([`DEFAULT_API_URL`]);
//! - `RH_NODE_SITE_URL`: the website, for sign-in and account pages ([`DEFAULT_SITE_URL`]);
//! - `RH_NODE_UPDATE_MANIFEST_URL`: the signed release manifest (CLI only);
//! - `RH_NODE_DATA_DIR`: the data directory ([`NodeConfig::default_data_dir`]);
//! - `RH_NODE_SECRET_STORE=file`: secrets in the owner-only file instead of the OS keychain ([`SecretBackend::File`]).
//!
//! Plain `http://` is accepted only for loopback addresses (see [`NodeConfig::validate`]).

use std::path::PathBuf;

use directories::ProjectDirs;
use rh_tunnel_protocol::net_policy::{Transport, is_secure_url};

use crate::error::{CoreError, Result};

pub const DEFAULT_API_URL: &str = "https://api.runharvester.com";
pub const DEFAULT_SITE_URL: &str = "https://app.runharvester.com";

/// Version sent to the gateway and compared with the server's minimum.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

const DIRS_QUALIFIER: &str = "com";
const DIRS_ORGANIZATION: &str = "runharvester";
const DIRS_APPLICATION: &str = "runharvester-node";

/// Where secrets live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretBackend {
    /// OS keychain when it answers, otherwise the owner-only file in the data directory.
    #[default]
    Auto,
    /// Always the owner-only file; for headless machines without a keychain.
    File,
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub api_url: String,
    pub site_url: String,
    pub data_dir: PathBuf,
    pub secret_backend: SecretBackend,
}

impl NodeConfig {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            api_url: DEFAULT_API_URL.to_owned(),
            site_url: DEFAULT_SITE_URL.to_owned(),
            data_dir,
            secret_backend: SecretBackend::Auto,
        }
    }

    /// The sign-in, tokens and device registration travel to these URLs, so plain text is refused outside loopback.
    pub fn validate(&self) -> Result<()> {
        for url in [&self.api_url, &self.site_url] {
            if !is_secure_url(url, Transport::Http) {
                return Err(CoreError::InsecureUrl(url.clone()));
            }
        }

        Ok(())
    }

    /// Per-user local data directory, e.g. `~/.local/share/runharvester-node` or `%LOCALAPPDATA%\...`.
    pub fn default_data_dir() -> Result<PathBuf> {
        ProjectDirs::from(DIRS_QUALIFIER, DIRS_ORGANIZATION, DIRS_APPLICATION)
            .map(|dirs| dirs.data_local_dir().to_path_buf())
            .ok_or(CoreError::NoDataDir)
    }

    pub fn api(&self, path: &str) -> String {
        format!("{}{path}", self.api_url.trim_end_matches('/'))
    }

    pub fn site(&self, path: &str) -> String {
        format!("{}{path}", self.site_url.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_plain_text_api_or_site_urls_outside_loopback() {
        let mut config = NodeConfig::new(".".into());

        assert!(config.validate().is_ok());

        config.api_url = "http://127.0.0.1:8080".into();
        assert!(config.validate().is_ok());

        config.site_url = "http://app.example.com".into();
        assert!(matches!(config.validate(), Err(CoreError::InsecureUrl(url)) if url == config.site_url));
    }
}
