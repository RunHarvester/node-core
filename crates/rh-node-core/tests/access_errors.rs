//! A rejected access change carries the server's own message so the app can show it as is.

use axum::{Json, Router, http::StatusCode, routing::post};
use rh_node_core::{CoreError, NodeConfig, api::ApiClient};
use tokio::net::TcpListener;

const MESSAGE: &str = "No RunHarvester account uses this e-mail.";

async fn serve(router: Router) -> ApiClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = NodeConfig::new(std::env::temp_dir().join("rh-access-errors"));

    config.api_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    ApiClient::new(config)
}

#[tokio::test]
async fn rejected_invite_keeps_the_server_message() {
    let api = serve(Router::new().route(
        "/api/v1/node/devices/n1/access",
        post(|| async {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Request failed", "message": MESSAGE })),
            )
        }),
    ))
    .await;

    let error = api.invite_access("token", "n1", "x@example.test").await.unwrap_err();

    assert!(matches!(&error, CoreError::Rejected(message) if message == MESSAGE));
    assert_eq!(error.to_string(), MESSAGE);
}

#[tokio::test]
async fn rejection_without_a_message_falls_back_to_the_status() {
    let api = serve(Router::new().route(
        "/api/v1/node/devices/n1/access",
        post(|| async { StatusCode::CONFLICT }),
    ))
    .await;

    let error = api.invite_access("token", "n1", "7").await.unwrap_err();

    assert!(matches!(error, CoreError::Status(409)));
}
