//! Authorization code + PKCE sign-in: a loopback redirect for desktops, a pasted code for headless machines.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::{StreamExt, stream::FuturesUnordered};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use crate::{
    config::NodeConfig,
    error::{CoreError, Result},
};

pub const CLIENT_ID: &str = "runharvester-node";

const AUTHORIZE_PATH: &str = "/node/authorize";
const MANUAL_REDIRECT_PATH: &str = "/node/code";
const CALLBACK_PATH: &str = "/callback";
const LOOPBACK_HOST: &str = "127.0.0.1";
const RANDOM_BYTES: usize = 32;
const CHALLENGE_METHOD: &str = "S256";
const MAX_REQUEST_LINE_BYTES: u64 = 8 * 1024;

/// Time one connection to the loopback listener gets to send its request line.
const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(10);

const BAD_REQUEST_RESPONSE: &str = "HTTP/1.1 400 Bad Request
Content-Length: 0
Connection: close

";

/// How long the loopback listener waits for the browser to come back.
pub const BROWSER_SIGN_IN_TIMEOUT: Duration = Duration::from_secs(10 * 60);

const CALLBACK_PAGE: &str = "<!doctype html><meta charset=utf-8><title>RunHarvester Node</title>\
    <p>Signed in. You can close this tab and return to RunHarvester Node.</p>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn generate() -> Self {
        Self::from_verifier(random_token())
    }

    pub fn from_verifier(verifier: String) -> Self {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        Self { verifier, challenge }
    }
}

/// One sign-in attempt: the URL to open and what the token exchange needs afterwards.
#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    pub url: String,
    pub redirect_uri: String,
    pub state: String,
    pub pkce: Pkce,
}

impl AuthorizationRequest {
    pub fn new(config: &NodeConfig, redirect_uri: String) -> Self {
        let pkce = Pkce::generate();
        let state = random_token();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", CLIENT_ID)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("code_challenge", &pkce.challenge)
            .append_pair("code_challenge_method", CHALLENGE_METHOD)
            .append_pair("state", &state)
            .finish();

        Self {
            url: format!("{}?{query}", config.site(AUTHORIZE_PATH)),
            redirect_uri,
            state,
            pkce,
        }
    }

    /// Headless machines: the website shows the code for the user to paste.
    pub fn manual(config: &NodeConfig) -> Self {
        Self::new(config, config.site(MANUAL_REDIRECT_PATH))
    }

    /// What the query of a redirect means for this sign-in: `None` when it does not carry our `state` (not ours, so
    /// ignored), otherwise the code, or why there is none. The caller has already checked the redirect's own address.
    pub fn callback(&self, query: &str) -> Option<Result<String>> {
        let parameter = |name: &str| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };

        // The comparison takes the same time wherever the values differ, so timing does not leak the expected state.
        if !parameter("state").is_some_and(|state| constant_time_eq(state.as_bytes(), self.state.as_bytes())) {
            return None;
        }

        Some(match (parameter("error"), parameter("code")) {
            (Some(error), _) => Err(CoreError::SignIn(format!("the website answered `{error}`"))),
            (None, Some(code)) if !code.is_empty() => Ok(code),
            (None, _) => Err(CoreError::SignIn(
                "the browser returned an unexpected sign-in response".into(),
            )),
        })
    }
}

/// Whether two byte strings are equal, in time that depends on their length only.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
}

/// Listener for the browser redirect on `127.0.0.1:{random port}/callback`.
pub struct LoopbackListener {
    listener: TcpListener,
    pub request: AuthorizationRequest,
}

impl LoopbackListener {
    pub async fn bind(config: &NodeConfig) -> Result<Self> {
        let listener = TcpListener::bind((LOOPBACK_HOST, 0)).await?;
        let redirect_uri = format!(
            "http://{LOOPBACK_HOST}:{}{CALLBACK_PATH}",
            listener.local_addr()?.port()
        );

        Ok(Self {
            request: AuthorizationRequest::new(config, redirect_uri),
            listener,
        })
    }

    /// Waits for the redirect carrying our `state`, answers the browser and returns the code. Requests on another
    /// path or with another `state` get `400` and are ignored, so a stray or forged request cannot end the sign-in.
    pub async fn wait_for_code(self) -> Result<String> {
        let request = &self.request;
        let listener = &self.listener;

        tokio::time::timeout(BROWSER_SIGN_IN_TIMEOUT, async {
            // Browsers open idle speculative connections, so each one is served on its own instead of in turn.
            let mut connections = FuturesUnordered::new();

            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket, _) = accepted?;

                        connections.push(tokio::time::timeout(CALLBACK_READ_TIMEOUT, answer_callback(socket, request)));
                    }
                    Some(answered) = connections.next() => {
                        if let Ok(Some(outcome)) = answered {
                            return outcome;
                        }
                    }
                }
            }
        })
        .await
        .map_err(|_| CoreError::SignIn("timed out waiting for the browser".into()))?
    }
}

/// The sign-in outcome when this is the redirect carrying our `state`; `None` for anything else.
async fn answer_callback(socket: TcpStream, request: &AuthorizationRequest) -> Option<Result<String>> {
    let mut reader = BufReader::new(socket);
    let mut line = String::new();

    (&mut reader)
        .take(MAX_REQUEST_LINE_BYTES)
        .read_line(&mut line)
        .await
        .ok()?;

    let outcome = callback_outcome(&line, request);
    let response = match outcome {
        Some(_) => format!(
            "HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: {}
Connection: close

{CALLBACK_PAGE}",
            CALLBACK_PAGE.len()
        ),
        None => BAD_REQUEST_RESPONSE.to_owned(),
    };

    // The outcome stands even if the browser has already gone away.
    let _ = reader.into_inner().write_all(response.as_bytes()).await;

    outcome
}

fn callback_outcome(request_line: &str, request: &AuthorizationRequest) -> Option<Result<String>> {
    let target = request_line.split_whitespace().nth(1)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    if path != CALLBACK_PATH {
        return None;
    }

    request.callback(query)
}

fn random_token() -> String {
    let mut bytes = [0u8; RANDOM_BYTES];

    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_the_s256_challenge() {
        // Expected value computed independently: base64url(sha256(verifier)) with Python's hashlib.
        let pkce = Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r7wW1gFWFOEjXk".into());

        assert_eq!(pkce.challenge, "bwWFMyPfdG9qreDhH2lmftFx_dFeLDalzcT1gb_j68g");
    }

    #[test]
    fn generates_fresh_verifiers_of_valid_length() {
        let first = Pkce::generate();

        assert_eq!(first.verifier.len(), 43, "RFC 7636 requires 43..=128 characters");
        assert_ne!(first.verifier, Pkce::generate().verifier);
    }

    #[test]
    fn manual_request_targets_the_code_page() {
        let request = AuthorizationRequest::manual(&NodeConfig::new(".".into()));

        assert!(
            request
                .url
                .starts_with("https://app.runharvester.com/node/authorize?response_type=code")
        );
        assert!(
            request
                .url
                .contains("redirect_uri=https%3A%2F%2Fapp.runharvester.com%2Fnode%2Fcode")
        );
        assert!(request.url.contains("code_challenge_method=S256"));
    }

    #[test]
    fn a_callback_is_read_in_the_order_state_error_code() {
        let request = AuthorizationRequest::manual(&NodeConfig::new(".".into()));
        let state = &request.state;
        let line = |query: &str| format!("GET {CALLBACK_PATH}?{query} HTTP/1.1");
        let outcome = |query: &str| {
            let from_query = request.callback(query);
            let from_line = callback_outcome(&line(query), &request);

            assert_eq!(
                from_query.as_ref().map(Result::is_ok),
                from_line.as_ref().map(Result::is_ok),
                "{query}"
            );

            from_query
        };

        // Not ours: another state is ignored, whatever else it says.
        assert!(outcome("code=abc&state=forged").is_none());
        assert!(outcome("error=access_denied&state=forged").is_none());
        assert!(outcome("code=abc").is_none());
        assert!(callback_outcome(&format!("GET /other?code=abc&state={state} HTTP/1.1"), &request).is_none());
        // Ours: the error wins over a code, an empty code is none.
        assert!(matches!(
            outcome(&format!("error=access_denied&code=abc&state={state}")),
            Some(Err(CoreError::SignIn(message))) if message.contains("access_denied")
        ));
        assert!(matches!(outcome(&format!("code=&state={state}")), Some(Err(_))));
        assert!(matches!(outcome(&format!("state={state}")), Some(Err(_))));
        assert_eq!(outcome(&format!("code=abc&state={state}")).unwrap().unwrap(), "abc");
    }

    async fn send(address: &str, target: &str) -> String {
        let mut socket = TcpStream::connect(address).await.unwrap();
        let mut response = String::new();

        socket
            .write_all(
                format!(
                    "GET {target} HTTP/1.1
Host: x

"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn loopback_ignores_stray_and_forged_requests_until_the_matching_state() {
        let listener = LoopbackListener::bind(&NodeConfig::new(".".into())).await.unwrap();
        let callback = listener.request.redirect_uri.clone();
        let state = listener.request.state.clone();
        let waiting = tokio::spawn(listener.wait_for_code());
        let address = callback
            .trim_start_matches("http://")
            .trim_end_matches(CALLBACK_PATH)
            .to_owned();
        let _idle = TcpStream::connect(&address).await.unwrap();

        for target in [
            "/favicon.ico".to_owned(),
            format!("{CALLBACK_PATH}?code=forged&state=wrong"),
            format!("{CALLBACK_PATH}?error=access_denied&state=wrong"),
        ] {
            assert!(send(&address, &target).await.starts_with("HTTP/1.1 400"), "{target}");
        }

        let accepted = send(&address, &format!("{CALLBACK_PATH}?code=abc&state={state}")).await;

        assert!(accepted.starts_with("HTTP/1.1 200"));
        assert_eq!(waiting.await.unwrap().unwrap(), "abc");
    }
}
