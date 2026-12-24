//! In-process stand-ins for rh-server's node API (axum) and the gateway (rh-tunnel-protocol server side).

#![allow(dead_code, reason = "each test binary uses a different part of the fakes")]

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse, Request, Response},
    http,
};
use axum::{
    Form, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use rh_node_core::{
    NodeConfig, SecretBackend,
    secrets::{REFRESH_TOKEN, SecretStore},
};
use rh_tunnel_protocol::{
    NodeAuth, Session,
    constants::{HEADER_NODE_CAPABILITIES, HEADER_NODE_ID, HEADER_REFUSAL_REASON, HEADER_SIGNATURE, HEADER_TIMESTAMP},
    ws::byte_stream,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

pub const TEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const INITIAL_REFRESH_TOKEN: &str = "r0";
pub const NODE_ID: &str = "node-1";

#[derive(Default)]
pub struct ApiState {
    pub refresh_token: String,
    pub access_token: Option<String>,
    pub refresh_calls: u32,
    pub device_public_key: Option<String>,
    pub gateway_url: String,
    /// How long the token endpoint holds its answer back after it has rotated the refresh token.
    pub token_delay: Duration,
}

pub type SharedApi = Arc<Mutex<ApiState>>;

pub struct Fake {
    pub api: SharedApi,
    pub config: NodeConfig,
    pub gateway: TcpListener,
    /// The `x-rh-node-capabilities` of every tunnel accepted so far (empty when the header is absent).
    pub announced: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    /// Starts the API, binds the gateway listener and seeds a signed-in node data directory.
    pub async fn start(name: &str) -> Self {
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api: SharedApi = Arc::new(Mutex::new(ApiState {
            refresh_token: INITIAL_REFRESH_TOKEN.into(),
            gateway_url: format!("ws://{}", gateway.local_addr().unwrap()),
            ..ApiState::default()
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new()
            .route("/api/v1/node-auth/token", post(token))
            .route("/api/v1/node/config", get(config))
            .route("/api/v1/node/devices", post(register))
            .with_state(api.clone());

        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let data_dir = temp_dir(name);
        let config = NodeConfig {
            api_url: api_url.clone(),
            site_url: api_url,
            data_dir,
            secret_backend: SecretBackend::File,
        };

        SecretStore::open(&config)
            .set(REFRESH_TOKEN, INITIAL_REFRESH_TOKEN)
            .unwrap();

        Self {
            api,
            config,
            gateway,
            announced: Arc::default(),
        }
    }

    pub fn stored_refresh_token(&self) -> Option<String> {
        SecretStore::open(&self.config).get(REFRESH_TOKEN).unwrap()
    }

    /// Accepts one tunnel after checking the device signature, or answers the upgrade with `refuse_status`.
    pub async fn accept(&self, refuse_status: Option<u16>) -> Option<Session> {
        self.accept_with(refuse_status.map(|status| (status, None))).await
    }

    /// Like [`Fake::accept`]; a refusal may carry the gateway's reason header.
    #[allow(clippy::result_large_err, reason = "the callback signature is fixed by tungstenite")]
    pub async fn accept_with(&self, refuse: Option<(u16, Option<&'static str>)>) -> Option<Session> {
        let (tcp, _) = self.gateway.accept().await.unwrap();
        let api = self.api.clone();
        let announced = self.announced.clone();
        let callback = move |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
            if let Some((status, reason)) = refuse {
                let mut response = http::Response::builder().status(status);

                if let Some(reason) = reason {
                    response = response.header(HEADER_REFUSAL_REASON, reason);
                }

                return Err(response.body(None).unwrap());
            }

            let header = |name: &str| request.headers()[name].to_str().unwrap().to_owned();

            announced.lock().unwrap().push(
                request
                    .headers()
                    .get(HEADER_NODE_CAPABILITIES)
                    .map_or_else(String::new, |value| value.to_str().unwrap().to_owned()),
            );
            let auth = NodeAuth {
                node_id: header(HEADER_NODE_ID),
                timestamp: header(HEADER_TIMESTAMP).parse().unwrap(),
                websocket_key: header("sec-websocket-key"),
                signature: header(HEADER_SIGNATURE),
            };
            let key = api
                .lock()
                .unwrap()
                .device_public_key
                .clone()
                .expect("device registered before the tunnel");

            assert_eq!(auth.node_id, NODE_ID);
            assert_eq!(auth.verify(&key, auth.timestamp), Ok(()));

            Ok(response)
        };

        async_tungstenite::tokio::accept_hdr_async(tcp, callback)
            .await
            .ok()
            .map(|socket| Session::server(byte_stream(socket)))
    }
}

pub fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rh-node-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    dir
}

fn authorized(api: &SharedApi, headers: &HeaderMap) -> bool {
    let expected = api
        .lock()
        .unwrap()
        .access_token
        .clone()
        .map(|token| format!("Bearer {token}"));

    expected.is_some() && headers.get("authorization").and_then(|value| value.to_str().ok()) == expected.as_deref()
}

async fn token(state: State<SharedApi>, form: Form<HashMap<String, String>>) -> (StatusCode, Json<Value>) {
    let delay = state.lock().unwrap().token_delay;
    let answer = rotate(state, form);

    tokio::time::sleep(delay).await;
    answer
}

fn rotate(State(api): State<SharedApi>, Form(form): Form<HashMap<String, String>>) -> (StatusCode, Json<Value>) {
    let mut api = api.lock().unwrap();

    if form.get("grant_type").map(String::as_str) != Some("refresh_token")
        || form.get("refresh_token") != Some(&api.refresh_token)
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"})));
    }

    api.refresh_calls += 1;
    api.refresh_token = format!("r{}", api.refresh_calls);
    api.access_token = Some(format!("a{}", api.refresh_calls));

    (
        StatusCode::OK,
        Json(json!({
            "access_token": api.access_token,
            "refresh_token": api.refresh_token,
            "token_type": "Bearer",
            "expires_in": 900,
            "scope": "node",
        })),
    )
}

async fn config(State(api): State<SharedApi>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&api, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }

    let gateway_url = api.lock().unwrap().gateway_url.clone();

    (
        StatusCode::OK,
        Json(json!({"gateway_url": gateway_url, "min_version": "0.0.1"})),
    )
}

async fn register(
    State(api): State<SharedApi>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !authorized(&api, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }

    api.lock().unwrap().device_public_key = body["public_key"].as_str().map(str::to_owned);

    (
        StatusCode::OK,
        Json(json!({"id": NODE_ID, "name": body["name"], "status": "active"})),
    )
}
