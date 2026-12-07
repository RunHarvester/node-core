//! Access tokens are refreshed once on 401, and every refresh stores the rotated refresh token.

mod common;

use common::{Fake, INITIAL_REFRESH_TOKEN, TEST_TIMEOUT};
use rh_node_core::{CoreError, account::Account, api::ApiClient, secrets::SecretStore};
use tokio::time::timeout;

#[tokio::test]
async fn refreshes_on_401_and_stores_the_rotated_refresh_token() {
    timeout(TEST_TIMEOUT, async {
        let fake = Fake::start("refresh").await;
        let account = Account::new(ApiClient::new(fake.config.clone()), SecretStore::open(&fake.config));
        let api = &account.api;
        let fetch_config = || account.authorized(|token| async move { api.gateway_config(&token).await });

        assert_eq!(fake.stored_refresh_token().as_deref(), Some(INITIAL_REFRESH_TOKEN));

        fetch_config().await.unwrap();
        assert_eq!(fake.stored_refresh_token().as_deref(), Some("r1"));

        // The server expires the access token; the next call gets 401, refreshes once and succeeds.
        fake.api.lock().unwrap().access_token = Some("expired-elsewhere".into());
        fetch_config().await.unwrap();

        assert_eq!(fake.api.lock().unwrap().refresh_calls, 2);
        assert_eq!(fake.stored_refresh_token().as_deref(), Some("r2"));

        // A refresh token the server no longer accepts ends the sign-in.
        fake.api.lock().unwrap().refresh_token = "rotated-by-someone-else".into();
        fake.api.lock().unwrap().access_token = Some("expired-again".into());

        assert!(matches!(fetch_config().await, Err(CoreError::SignedOut)));
        assert_eq!(fake.stored_refresh_token(), None);
    })
    .await
    .expect("test timed out");
}
