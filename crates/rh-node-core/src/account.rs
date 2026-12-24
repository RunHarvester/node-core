//! Tokens and the device key. The access token lives only in memory; the refresh token and key in the secret store.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rh_tunnel_protocol::NodeKey;
use tokio::sync::Mutex;

use crate::{
    api::{ApiClient, TokenSet},
    error::{CoreError, Result},
    oauth::AuthorizationRequest,
    secrets::{DEVICE_KEY, REFRESH_TOKEN, SecretStore},
};

pub struct Account {
    pub api: ApiClient,
    pub secrets: SecretStore,
    /// Also serialises refreshes: two concurrent ones would spend the same rotating refresh token.
    access_token: Mutex<Option<String>>,
}

impl Account {
    pub fn new(api: ApiClient, secrets: SecretStore) -> Self {
        Self {
            api,
            secrets,
            access_token: Mutex::new(None),
        }
    }

    pub fn is_signed_in(&self) -> Result<bool> {
        Ok(self.secrets.get(REFRESH_TOKEN)?.is_some())
    }

    pub async fn sign_in(&self, request: &AuthorizationRequest, code: &str) -> Result<()> {
        let tokens = self
            .api
            .exchange_code(request, code.trim())
            .await
            .map_err(|error| match error {
                CoreError::SignedOut => CoreError::SignIn("the website did not accept this code".into()),
                other => other,
            })?;

        self.store(tokens).await
    }

    pub async fn access_token(&self) -> Result<String> {
        let mut cached = self.access_token.lock().await;

        if let Some(token) = cached.as_ref() {
            return Ok(token.clone());
        }

        let token = self.refresh_locked(&mut cached).await?;

        Ok(token)
    }

    /// Drops the current access token and gets a new one; called after the server answered 401.
    pub async fn refresh(&self) -> Result<String> {
        let mut cached = self.access_token.lock().await;

        cached.take();
        self.refresh_locked(&mut cached).await
    }

    /// Resolves once no refresh is under way. Dropping a refresh halfway loses the rotated token the server already
    /// answered with, and with it the sign-in.
    pub async fn refresh_settled(&self) {
        let _refresh = self.access_token.lock().await;
    }

    /// Runs an API call with the access token, refreshing once if the server rejects it.
    pub async fn authorized<T, F, Fut>(&self, call: F) -> Result<T>
    where
        F: Fn(String) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        match call(self.access_token().await?).await {
            Err(CoreError::SignedOut) => call(self.refresh().await?).await,
            other => other,
        }
    }

    /// Forgets the sign-in locally; the device key stays so the same node comes back after a new sign-in.
    pub async fn forget_sign_in(&self) -> Result<()> {
        self.access_token.lock().await.take();
        self.secrets.delete(REFRESH_TOKEN)
    }

    /// Revokes the refresh token on the server (best effort when offline) and wipes every local secret.
    pub async fn sign_out(&self) -> Result<()> {
        // Held throughout: a refresh in between would leave the server a new token that nobody revokes.
        let mut cached = self.access_token.lock().await;

        if let Some(refresh_token) = self.secrets.get(REFRESH_TOKEN)?
            && let Err(error) = self.api.revoke(&refresh_token).await
        {
            tracing::warn!(%error, "could not revoke the sign-in on the server; wiping it locally anyway");
        }

        cached.take();
        self.secrets.delete(REFRESH_TOKEN)?;
        self.secrets.delete(DEVICE_KEY)
    }

    /// The device key, generated and stored on first use.
    pub fn device_key(&self) -> Result<NodeKey> {
        if let Some(encoded) = self.secrets.get(DEVICE_KEY)? {
            let bytes: [u8; 32] = URL_SAFE_NO_PAD
                .decode(encoded)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| CoreError::Secret("stored device key is malformed".into()))?;

            return Ok(NodeKey::from_secret_bytes(&bytes));
        }

        let key = NodeKey::generate();

        self.secrets
            .set(DEVICE_KEY, &URL_SAFE_NO_PAD.encode(key.secret_bytes()))?;

        Ok(key)
    }

    async fn refresh_locked(&self, cached: &mut Option<String>) -> Result<String> {
        let refresh_token = self.secrets.get(REFRESH_TOKEN)?.ok_or(CoreError::SignedOut)?;

        match self.api.refresh(&refresh_token).await {
            Ok(tokens) => {
                self.secrets.set(REFRESH_TOKEN, &tokens.refresh_token)?;
                *cached = Some(tokens.access_token.clone());

                Ok(tokens.access_token)
            }
            Err(CoreError::SignedOut) => {
                self.secrets.delete(REFRESH_TOKEN)?;

                Err(CoreError::SignedOut)
            }
            Err(other) => Err(other),
        }
    }

    async fn store(&self, tokens: TokenSet) -> Result<()> {
        self.secrets.set(REFRESH_TOKEN, &tokens.refresh_token)?;
        *self.access_token.lock().await = Some(tokens.access_token);

        Ok(())
    }
}
