//! rh-server node API calls (see docs/ARCHITECTURE.md). Token endpoints use OAuth form encoding, the rest JSON.

use reqwest::{RequestBuilder, Response, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    config::NodeConfig,
    error::{CoreError, Result},
    oauth::{AuthorizationRequest, CLIENT_ID},
};

const TOKEN_PATH: &str = "/api/v1/node-auth/token";
const REVOKE_PATH: &str = "/api/v1/node-auth/revoke";
const CONFIG_PATH: &str = "/api/v1/node/config";
const DEVICES_PATH: &str = "/api/v1/node/devices";
const ACCESS_SEGMENT: &str = "access";

#[derive(Debug, Clone, Deserialize)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: String,
    #[serde(default)]
    pub expires_in: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccountInfo {
    pub user_id: u64,
    pub email: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GatewayConfig {
    pub gateway_url: String,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub account: Option<AccountInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceRegistration {
    pub public_key: String,
    pub name: String,
    pub platform: String,
    pub app_version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessStatus {
    /// Invited; the invitee has not confirmed on the website yet.
    Pending,
    Active,
}

/// An account the node is shared with. The server masks the e-mail.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AccessEntry {
    pub user_id: u64,
    #[serde(default)]
    pub email_masked: Option<String>,
    pub status: AccessStatus,
}

#[derive(Deserialize)]
struct AccessList {
    items: Vec<AccessEntry>,
}

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    config: NodeConfig,
}

impl ApiClient {
    pub fn new(config: NodeConfig) -> Self {
        // Without timeouts one stalled request keeps the node on "Connecting" for ever; with them the run loop sees an
        // error, shows "can't reach" with a countdown and retries.
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap_or_default();

        Self { http, config }
    }

    pub async fn exchange_code(&self, request: &AuthorizationRequest, code: &str) -> Result<TokenSet> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", &request.pkce.verifier),
            ("redirect_uri", &request.redirect_uri),
            ("client_id", CLIENT_ID),
        ];

        json(self.http.post(self.config.api(TOKEN_PATH)).form(&form)).await
    }

    /// The server rotates refresh tokens: the returned one replaces the argument.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenSet> {
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLIENT_ID),
        ];

        json(self.http.post(self.config.api(TOKEN_PATH)).form(&form)).await
    }

    pub async fn revoke(&self, token: &str) -> Result<()> {
        send(self.http.post(self.config.api(REVOKE_PATH)).form(&[("token", token)]))
            .await
            .map(drop)
    }

    pub async fn gateway_config(&self, access_token: &str) -> Result<GatewayConfig> {
        json(self.http.get(self.config.api(CONFIG_PATH)).bearer_auth(access_token)).await
    }

    pub async fn register_device(&self, access_token: &str, registration: &DeviceRegistration) -> Result<Device> {
        json(
            self.http
                .post(self.config.api(DEVICES_PATH))
                .bearer_auth(access_token)
                .json(registration),
        )
        .await
    }

    pub async fn rename_device(&self, access_token: &str, node_id: &str, name: &str) -> Result<()> {
        let url = self.device_url(node_id, &[]);

        resource(
            self.http
                .patch(url)
                .bearer_auth(access_token)
                .json(&serde_json::json!({ "name": name })),
        )
        .await
        .map(drop)
    }

    pub async fn list_access(&self, access_token: &str, node_id: &str) -> Result<Vec<AccessEntry>> {
        let url = self.device_url(node_id, &[ACCESS_SEGMENT]);
        let list: AccessList = resource(self.http.get(url).bearer_auth(access_token))
            .await?
            .json()
            .await?;

        Ok(list.items)
    }

    /// `account` is an e-mail or a numeric account id; the invitee confirms on the website.
    pub async fn invite_access(&self, access_token: &str, node_id: &str, account: &str) -> Result<()> {
        let url = self.device_url(node_id, &[ACCESS_SEGMENT]);
        let body = serde_json::json!({ "account_id": account });

        resource(self.http.post(url).bearer_auth(access_token).json(&body))
            .await
            .map(drop)
    }

    pub async fn remove_access(&self, access_token: &str, node_id: &str, user_id: u64) -> Result<()> {
        let url = self.device_url(node_id, &[ACCESS_SEGMENT, &user_id.to_string()]);

        resource(self.http.delete(url).bearer_auth(access_token))
            .await
            .map(drop)
    }

    fn device_url(&self, node_id: &str, segments: &[&str]) -> String {
        let mut path = format!("{DEVICES_PATH}/{node_id}");

        for segment in segments {
            path.push('/');
            path.push_str(segment);
        }

        self.config.api(&path)
    }
}

/// For resource endpoints a 400 is a rejected request (e.g. an unknown invitee), not a lost sign-in.
async fn resource(request: RequestBuilder) -> Result<Response> {
    let response = request.send().await?;

    match response.status() {
        status if status.is_success() => Ok(response),
        StatusCode::UNAUTHORIZED => Err(CoreError::SignedOut),
        status => Err(rejection(status, response).await),
    }
}

/// Node routes write `message` for the app user, so it is shown as is; anything else falls back to the status.
async fn rejection(status: StatusCode, response: Response) -> CoreError {
    #[derive(Deserialize)]
    struct Rejection {
        message: String,
    }

    match response.json::<Rejection>().await {
        Ok(Rejection { message }) if !message.trim().is_empty() => CoreError::Rejected(message),
        _ => CoreError::Status(status.as_u16()),
    }
}

async fn send(request: RequestBuilder) -> Result<Response> {
    let response = request.send().await?;

    match response.status() {
        status if status.is_success() => Ok(response),
        // A rejected refresh token comes back as 400 `invalid_grant`; both mean the sign-in is gone.
        StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST => Err(CoreError::SignedOut),
        status => Err(CoreError::Status(status.as_u16())),
    }
}

async fn json<T: DeserializeOwned>(request: RequestBuilder) -> Result<T> {
    Ok(send(request).await?.json().await?)
}
