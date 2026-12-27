use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;


// ── Error types ───────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("Share not found or already destroyed")]
    ShareUnavailable,
    #[error("server returned HTTP {status} for {url}")]
    RequestFailed { status: u16, url: String },
    #[error("Network error: {0}")]
    Network(reqwest::Error),
    /// HTTP 429 `too_many_misses` on an ID lookup (task 088), with the
    /// `Retry-After` seconds when core sent them.
    #[error("{}", crate::answers::too_many_misses_message(*.retry_after_secs))]
    TooManyMisses { retry_after_secs: Option<u64> },
    /// 404 with core's own "not found" body on a session lookup (task 095): the
    /// code is wrong or the session is gone. A 404 from anything else (a wrong
    /// URL, a proxy) stays a plain `RequestFailed`.
    #[error("{}", crate::answers::NO_SESSION)]
    SessionNotFound,
    /// 401 `wrong_password` on `open` (task 119): the proof was checked and was
    /// wrong. The wait is core's, in seconds, passed on untouched.
    #[error("{}", crate::answers::wrong_password_message(*.retry_after_secs))]
    WrongProof { retry_after_secs: Option<u64> },
    /// 429 `retry_later` on `open` (task 119): a wait is running, so the proof
    /// was not even looked at.
    #[error("{}", crate::answers::wait_running_message(*.retry_after_secs))]
    RetryLater { retry_after_secs: Option<u64> },
    /// 409 `type_not_accepted` naming `html` on a first `open` (contract html-share §2): the password
    /// was right and nothing was consumed; the caller repeats the `open`, saying it accepts the type.
    #[error("The share's type was not accepted.")]
    HtmlNotAccepted,
    /// The same 409 naming a type this build does not know.
    #[error("{}", crate::answers::NEWER_VERSION_NEEDED)]
    NewerVersionNeeded,
    /// 409 `share_id_taken` on a create (task 191): the ID the creator proposed is in
    /// use. The creator tries another, at most three times in all.
    #[error("The server says the proposed share ID is already taken.")]
    ShareIdTaken,
    /// 429 `too_many_creates` on a create (task 191): the wait is core's, in seconds.
    #[error("{}", crate::answers::too_many_creates_message(*.retry_after_secs))]
    TooManyCreates { retry_after_secs: Option<u64> },
    /// 400 on a create whose message names `SERVER_SHARE_ALLOW_NO_EXPIRY` (task 191): the
    /// server does not allow a share that never expires. Any other 400 is a plain failure.
    #[error("{}", crate::answers::NO_EXPIRY_REFUSED)]
    NoExpiryRefused,
    /// 403 whose body `message` is core's "Invalid owner code." on the owner check, a destroy or a
    /// replace (task 248): the code was checked and refused. Any other 403 stays `RequestFailed`.
    #[error("{}", crate::answers::OWNER_CODE_REFUSED)]
    OwnerCodeRefused,
    /// A success answer that is not the JSON expected, is over its size cap, or broke off mid-body
    /// (rows 11 and 18 (b)). Not a connection failure: the server was reached and answered.
    #[error("The server's answer could not be read ({url}).")]
    BadAnswer { url: String },
}

// ── Limits (row 11) ───────────────────────────────────────────────────────────

/// Time limits of the calls to core. `read` is not set on the upload client: reqwest starts that
/// timer at `send()` and does not reset it while the request body goes up, so it would cut an honest
/// slow upload; uploads get a total limit that grows with the body instead.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub connect: std::time::Duration,
    pub read: std::time::Duration,
    pub upload_base: std::time::Duration,
    pub upload_bytes_per_sec: u64,
}

pub(crate) const LIMITS: Limits = Limits {
    connect: std::time::Duration::from_secs(10),
    read: std::time::Duration::from_secs(30),
    upload_base: std::time::Duration::from_secs(60),
    upload_bytes_per_sec: 32 * 1024,
};

/// The total limit of an upload of `len` body bytes: the base plus the body at the floor rate.
pub(crate) fn upload_total(limits: &Limits, len: usize) -> std::time::Duration {
    limits.upload_base + std::time::Duration::from_millis((len as u64).saturating_mul(1000) / limits.upload_bytes_per_sec.max(1))
}

/// `open`'s answer carries the sealed payload. Core refuses request bodies over 20 MB
/// (`json({limit: "20mb"})`, `core/src/bootstrap.ts`), so no stored payload is larger: raising that past
/// 32 MiB needs a CLI release first.
pub(crate) const OPEN_ANSWER_CAP: usize = 32 * 1024 * 1024;
/// Every other success answer.
pub(crate) const ANSWER_CAP: usize = 1024 * 1024;
/// Every error answer's body, read only for its `code` / `message`.
pub(crate) const ERROR_BODY_CAP: usize = 64 * 1024;

/// Read a body of at most `cap` bytes. A declared length over the cap is refused before a byte is
/// read; a body that grows past it is refused at the cap. A read that times out stays `Network`.
pub(crate) async fn read_capped(mut resp: reqwest::Response, cap: usize, url: &str) -> Result<Vec<u8>, ApiError> {
    let too_large = || ApiError::BadAnswer { url: url.to_owned() };
    if resp.content_length().is_some_and(|n| n > cap as u64) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > cap {
                    return Err(too_large());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(e) if e.is_timeout() => return Err(ApiError::Network(e.without_url())),
            Err(_) => return Err(too_large()),
        }
    }
}

/// A success answer as `T`, read under `cap`; anything else is [`ApiError::BadAnswer`].
pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(resp: reqwest::Response, cap: usize, url: &str) -> Result<T, ApiError> {
    let body = read_capped(resp, cap, url).await?;
    serde_json::from_slice(&body).map_err(|_| ApiError::BadAnswer { url: url.to_owned() })
}

/// An error answer's body as JSON, or `Null` when it is not JSON, over [`ERROR_BODY_CAP`] or never ends.
pub(crate) async fn error_json(resp: reqwest::Response) -> serde_json::Value {
    match read_capped(resp, ERROR_BODY_CAP, "").await {
        Ok(body) => serde_json::from_slice(&body).unwrap_or_default(),
        Err(_) => serde_json::Value::Null,
    }
}

/// The error for a 403 on an owner-code call: [`ApiError::OwnerCodeRefused`] when the body is core's own
/// refusal, else the generic `RequestFailed` (a proxy or another 403 says nothing about the code).
pub(crate) async fn forbidden_error(resp: reqwest::Response, url: String) -> ApiError {
    let body = error_json(resp).await;
    if body["message"].as_str() == Some(crate::answers::CORE_OWNER_CODE_MESSAGE) {
        ApiError::OwnerCodeRefused
    } else {
        ApiError::RequestFailed { status: StatusCode::FORBIDDEN.as_u16(), url }
    }
}

#[derive(Debug, Error)]
pub enum P2PVerifyError {
    #[error("Wrong password. {attempts_left} attempt(s) left.")]
    WrongPassword { attempts_left: u32 },
    #[error("Too many failed attempts. Try again in 1 hour.")]
    IpBlocked,
    #[error(transparent)]
    Api(#[from] ApiError),
}

/// The `Date` header of a response, if it has a readable one.
fn date_header(resp: &reqwest::Response) -> Option<String> {
    resp.headers().get(reqwest::header::DATE)?.to_str().ok().map(str::to_owned)
}

// ── Request / response shapes ─────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMetadata {
    pub filename: String,
    pub mime_type: String,
    pub size: u64,
    pub extension: String,
}

/// Public product config from `GET /shares/config` (task 056): the server's
/// effective (env-driven) share limits, so clients stop hardcoding them.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct SharesConfigResponse {
    pub max_bytes: u64,
    /// `None` when the server does not send the field — callers fall back
    /// to the compiled-in 7-day cap (task 080).
    pub max_ttl_days: Option<u64>,
    /// Task 078 no-expiry gate. Missing ⇒ `false` — the
    /// fail-closed default: `-T never` is refused unless the server
    /// explicitly advertises `allowNoExpiry: true`.
    #[serde(default)]
    pub allow_no_expiry: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct CreateShareResponse {
    /// Each of the three is checked against the proposal before anything is shown
    /// (task 191), so a missing one is `None` and fails that check, not the decode.
    pub share_id: Option<String>,
    pub share_url: Option<String>,
    pub owner_code: Option<String>,
    /// `null` for a never-expiring share (task 078 serializer contract).
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct ShareFileMetadata {
    pub filename: String,
    pub mime_type: String,
    pub size: u64,
    pub extension: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct VerifyOwnerResponse {
    pub share_id: String,
    pub content_type: String,
    pub one_time_read: bool,
    /// `null` for a never-expiring share (task 078 serializer contract) —
    /// verify-owner serves the same serializer as create, so a non-optional
    /// String here made every `manage` subcommand fail to decode (task 081).
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct CreateP2PSessionResponse {
    pub session_id: String,
    pub share_url: String,
    pub expires_at: String,
    pub status: String,
    /// The `Date` header of the answer: core's own clock at that moment, which the
    /// session's `expiresAt` is measured against (task 163). `None` if absent.
    #[serde(skip)]
    pub core_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct P2PSession {
    pub session_id: String,
    pub status: String,
    pub expires_at: String,
    /// The salt, iteration count and KDF the session's proof is derived with
    /// (task 156). Public by design: they reveal nothing about the password.
    /// They are fenced by `share_proof::derive_share_proof` before use.
    pub proof_metadata: crate::share_proof::ProofMetadata,
    /// The `Date` header of the answer (core's clock; task 163). `None` if absent.
    #[serde(skip)]
    pub core_date: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct IceServer {
    pub urls: serde_json::Value,
    pub username: Option<String>,
    pub credential: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VerifyErrorBody {
    code: Option<String>,
    #[serde(rename = "attemptsLeft")]
    attempts_left: Option<u32>,
}

/// The `Retry-After` header as text, when present and readable.
pub(crate) fn retry_after_header(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Turn an HTTP 429 from an ID lookup into an error: the body's `code` and the
/// `Retry-After` header decide between `too_many_misses` and the generic failure.
pub(crate) async fn throttled(resp: reqwest::Response, url: String) -> ApiError {
    let retry_after = retry_after_header(&resp);
    let code = error_json(resp).await["code"].as_str().map(str::to_owned);
    crate::answers::throttle_error(code.as_deref(), retry_after.as_deref(), url)
}

// ── Client ────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct ApiClient {
    pub(crate) client: Client,
    /// Create and replace only: connect limit, no read limit, a total per request (`upload_total`).
    pub(crate) upload: Client,
    pub(crate) limits: Limits,
    base_url: String,
}

/// reqwest 0.13 prints the request URL in a decode error ("error decoding response body for url
/// (...)"); 0.12 did not. The URL carries a share or session ID, so it is dropped again for that one
/// kind of error (task 242). Every other error keeps reqwest's own text, which already named the URL.
impl From<reqwest::Error> for ApiError {
    fn from(e: reqwest::Error) -> Self {
        ApiError::Network(if e.is_decode() { e.without_url() } else { e })
    }
}

impl ApiClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_limits(base_url, LIMITS)
    }

    /// A client with the given limits (tests use short ones).
    pub(crate) fn with_limits(base_url: impl Into<String>, limits: Limits) -> Self {
        Self {
            client: crate::tls_provider::client_with(|b| b.connect_timeout(limits.connect).read_timeout(limits.read)),
            upload: crate::tls_provider::client_with(|b| b.connect_timeout(limits.connect)),
            limits,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    /// Fetch the server's effective share limits (task 056). Callers treat any
    /// error (404, network failure) as "endpoint
    /// unavailable" and fall back to their compiled-in constants.
    pub async fn get_shares_config(&self) -> Result<SharesConfigResponse, ApiError> {
        let url = self.url("/shares/config");
        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(ApiError::RequestFailed { status: resp.status().as_u16(), url });
        }
        read_json(resp, ANSWER_CAP, &url).await
    }

    /// Create a P2P session (tasks 057, 095, 147): core mints a 6-character ID,
    /// `mode` is `"p2p"` for a plain transfer or `"sync"` for a direct folder
    /// sync (core mints `/sync/<id>` from it, which is how `get` routes to the
    /// sync receiver), and every join must carry the password proof. The body
    /// is the salted proof of an upload share and the parameters it was made
    /// with (task 156), never a bare hash of the password. One request: any
    /// error surfaces as it is.
    pub async fn create_p2p_session(
        &self,
        proof: &crate::share_proof::ShareProof,
        mode: &str,
    ) -> Result<CreateP2PSessionResponse, ApiError> {
        self.post_p2p_session(proof, mode).await
    }

    async fn post_p2p_session(
        &self,
        proof: &crate::share_proof::ShareProof,
        mode: &str,
    ) -> Result<CreateP2PSessionResponse, ApiError> {
        let url = self.url("/p2p/sessions");
        let body = serde_json::json!({
            "passwordProof": proof.password_proof,
            "proofMetadata": proof.proof_metadata,
            "mode": mode,
        });
        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(ApiError::RequestFailed { status: resp.status().as_u16(), url });
        }
        let core_date = date_header(&resp);
        Ok(CreateP2PSessionResponse { core_date, ..read_json(resp, ANSWER_CAP, &url).await? })
    }

    pub async fn verify_p2p_session(
        &self,
        session_id: &str,
        proof: &str,
    ) -> Result<(), P2PVerifyError> {
        let url = self.url(&format!(
            "/p2p/sessions/{}/verify",
            urlencoding::encode(session_id)
        ));
        let resp = self
            .client
            .post(&url)
            .json(&serde_json::json!({ "proof": proof }))
            .send()
            .await
            .map_err(ApiError::Network)?;

        if resp.status().is_success() {
            return Ok(());
        }

        let status = resp.status();
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS => {
                let retry_after = retry_after_header(&resp);
                let body: VerifyErrorBody = serde_json::from_value(error_json(resp).await)
                    .unwrap_or(VerifyErrorBody { code: None, attempts_left: None });
                match body.code.as_deref() {
                    Some("wrong_password") => Err(P2PVerifyError::WrongPassword {
                        attempts_left: body.attempts_left.unwrap_or(0),
                    }),
                    Some("too_many_misses") => Err(P2PVerifyError::Api(ApiError::TooManyMisses {
                        retry_after_secs: crate::answers::parse_retry_after(retry_after.as_deref()),
                    })),
                    // Only a 429 with no usable code is the block; a 401 core does not explain is a plain failure.
                    _ if status == StatusCode::TOO_MANY_REQUESTS => Err(P2PVerifyError::IpBlocked),
                    _ => Err(P2PVerifyError::Api(ApiError::RequestFailed { status: status.as_u16(), url })),
                }
            }
            _ => Err(P2PVerifyError::Api(ApiError::RequestFailed { status: status.as_u16(), url })),
        }
    }

    pub async fn get_p2p_session(&self, session_id: &str) -> Result<P2PSession, ApiError> {
        let url = self.url(&format!(
            "/p2p/sessions/{}",
            urlencoding::encode(session_id)
        ));
        let resp = self
            .client
            .get(&url)
            .send()
            .await?;

        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(throttled(resp, url).await);
        }
        if resp.status() == StatusCode::NOT_FOUND {
            let body = error_json(resp).await;
            let message = body["message"].as_str();
            return Err(crate::answers::not_found_error(message, url));
        }
        if !resp.status().is_success() {
            return Err(ApiError::RequestFailed { status: resp.status().as_u16(), url });
        }
        let core_date = date_header(&resp);
        Ok(P2PSession { core_date, ..read_json(resp, ANSWER_CAP, &url).await? })
    }

    pub async fn get_ice_servers(&self) -> Result<Vec<IceServer>, ApiError> {
        let url = self.url("/p2p/ice-servers");
        let resp = self
            .client
            .get(&url)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(ApiError::RequestFailed { status: resp.status().as_u16(), url });
        }
        read_json(resp, ANSWER_CAP, &url).await
    }

    pub async fn verify_owner(
        &self,
        share_id: &str,
        owner_code: &str,
    ) -> Result<VerifyOwnerResponse, ApiError> {
        let url = self.url("/shares/manage/verify");
        let resp = self
            .client
            .post(&url)
            .json(&serde_json::json!({
                "shareId": share_id,
                "ownerCode": owner_code
            }))
            .send()
            .await?;

        match resp.status() {
            StatusCode::NOT_FOUND => return Err(ApiError::ShareUnavailable),
            StatusCode::FORBIDDEN => return Err(forbidden_error(resp, url).await),
            s if !s.is_success() => return Err(ApiError::RequestFailed { status: s.as_u16(), url }),
            _ => {}
        }
        read_json(resp, ANSWER_CAP, &url).await
    }

    pub async fn destroy_share(
        &self,
        share_id: &str,
        owner_code: &str,
    ) -> Result<(), ApiError> {
        let url = self.url(&format!(
            "/shares/{}",
            urlencoding::encode(share_id)
        ));
        let resp = self
            .client
            .delete(&url)
            .json(&serde_json::json!({ "ownerCode": owner_code }))
            .send()
            .await?;

        match resp.status() {
            StatusCode::NOT_FOUND => return Err(ApiError::ShareUnavailable),
            StatusCode::FORBIDDEN => return Err(forbidden_error(resp, url).await),
            s if !s.is_success() => return Err(ApiError::RequestFailed { status: s.as_u16(), url }),
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// The `Date` of an answer is core's clock (task 163); without one there is none.
    #[test]
    fn the_date_header_of_an_answer_is_read_and_its_absence_is_none() {
        let plain: reqwest::Response = axum::http::Response::new("").into();
        assert_eq!(date_header(&plain), None);
        let dated: reqwest::Response =
            axum::http::Response::builder().header("date", "Thu, 26 Nov 2026 10:00:00 GMT").body("").unwrap().into();
        assert_eq!(date_header(&dated).as_deref(), Some("Thu, 26 Nov 2026 10:00:00 GMT"));
    }

    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn setup() -> (MockServer, ApiClient) {
        let server = MockServer::start().await;
        let client = ApiClient::new(server.uri());
        (server, client)
    }

    #[tokio::test]
    async fn get_shares_config_parses_limits() {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "maxBytes": 1048576,
                "maxTtlDays": 7
            })))
            .mount(&server)
            .await;

        let cfg = client.get_shares_config().await.unwrap();
        assert_eq!(cfg.max_bytes, 1_048_576);
        assert_eq!(cfg.max_ttl_days, Some(7));
        // An absent allowNoExpiry parses as the fail-closed false.
        assert!(!cfg.allow_no_expiry);
    }

    #[tokio::test]
    async fn get_shares_config_parses_no_expiry_gate_and_missing_ttl_field() {
        // Task 080: allowNoExpiry: true comes through, and a config without
        // maxTtlDays yields None (callers use the compiled fallback).
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "maxBytes": 1048576,
                "allowNoExpiry": true
            })))
            .mount(&server)
            .await;

        let cfg = client.get_shares_config().await.unwrap();
        assert_eq!(cfg.max_ttl_days, None);
        assert!(cfg.allow_no_expiry);
    }

    #[tokio::test]
    async fn get_shares_config_404_is_request_failed() {
        // A server without the endpoint → RequestFailed, which callers
        // treat as "use the compiled-in fallback limit".
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let err = client.get_shares_config().await.unwrap_err();
        assert!(matches!(err, ApiError::RequestFailed { status: 404, .. }));
    }

    #[tokio::test]
    async fn verify_owner_decodes_null_expires_at() {
        // 078 serializer contract: verify-owner returns `expiresAt: null` for
        // a never-expiring share. Regression for task 081 — with a non-optional
        // String this decode failed ("error decoding response body"), so every
        // `manage` subcommand died against exactly the shares where destroy
        // matters most.
        let (server, client) = setup().await;
        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "shareId": "s1",
                "contentType": "text",
                "oneTimeRead": false,
                "expiresAt": null,
                "createdAt": "2026-06-20T00:00:00.000Z"
            })))
            .mount(&server)
            .await;

        let resp = client.verify_owner("s1", "s1@secret").await.unwrap();
        assert_eq!(resp.share_id, "s1");
        assert!(resp.expires_at.is_none(), "null expiresAt must decode to None");
    }

    #[tokio::test]
    async fn verify_owner_decodes_dated_expires_at() {
        // Dated shares are unchanged: an ISO string still decodes, as Some.
        let (server, client) = setup().await;
        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "shareId": "s2",
                "contentType": "text",
                "oneTimeRead": false,
                "expiresAt": "2099-01-01T00:00:00Z",
                "createdAt": "2026-06-20T00:00:00.000Z"
            })))
            .mount(&server)
            .await;

        let resp = client.verify_owner("s2", "s2@secret").await.unwrap();
        assert_eq!(resp.expires_at.as_deref(), Some("2099-01-01T00:00:00Z"));
    }

    #[tokio::test]
    async fn verify_p2p_wrong_password() {
        let (server, client) = setup().await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/sess1/verify"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "code": "wrong_password",
                "attemptsLeft": 2
            })))
            .mount(&server)
            .await;

        let err = client.verify_p2p_session("sess1", "badhash").await.unwrap_err();
        assert!(matches!(err, P2PVerifyError::WrongPassword { attempts_left: 2 }));
    }

    #[tokio::test]
    async fn verify_p2p_ip_blocked() {
        let (server, client) = setup().await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/sess2/verify"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "code": "ip_blocked"
            })))
            .mount(&server)
            .await;

        let err = client.verify_p2p_session("sess2", "hash").await.unwrap_err();
        assert!(matches!(err, P2PVerifyError::IpBlocked));
    }

    #[tokio::test]
    async fn get_p2p_session_success() {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/sess3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "sess3",
                "status": "waiting",
                "expiresAt": "2099-01-01T00:00:00Z",
                "proofMetadata": {"salt": "AAECAwQFBgcICQoLDA0ODw==", "iterations": 250000, "kdf": "PBKDF2"}
            })))
            .mount(&server)
            .await;

        let session = client.get_p2p_session("sess3").await.unwrap();
        assert_eq!(session.session_id, "sess3");
        assert_eq!(session.status, "waiting");
        // The proof parameters come with the session, before any password (task 156).
        assert_eq!(session.proof_metadata.salt, "AAECAwQFBgcICQoLDA0ODw==");
        assert_eq!(session.proof_metadata.iterations.as_u64(), Some(250_000));
        assert_eq!(session.proof_metadata.kdf, "PBKDF2");
    }

    #[tokio::test]
    async fn get_p2p_session_404_carries_status_and_url() {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/missing"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let err = client.get_p2p_session("missing").await.unwrap_err();
        assert!(matches!(err, ApiError::RequestFailed { status: 404, .. }));
        let msg = err.to_string();
        assert!(msg.contains("404"), "expected status in error, got: {msg}");
        assert!(msg.contains("/p2p/sessions/"), "expected path in error, got: {msg}");
    }

    // ── Sessions and the 429 answers (task 095) ──────────────────────────

    fn session_body(id: &str) -> serde_json::Value {
        serde_json::json!({
            "sessionId": id,
            "shareUrl": format!("https://nullseal.com/p2p/{id}"),
            "expiresAt": "2099-01-01T00:00:00Z",
            "status": "waiting"
        })
    }

    fn json_bodies(requests: Vec<wiremock::Request>) -> Vec<serde_json::Value> {
        requests.iter().map(|r| serde_json::from_slice(&r.body).unwrap()).collect()
    }

    #[tokio::test]
    async fn a_p2p_create_sends_exactly_the_proof_its_parameters_and_the_mode_in_one_request() {
        for mode in ["p2p", "sync"] {
            let (server, client) = setup().await;
            Mock::given(method("POST"))
                .and(path("/p2p/sessions"))
                .respond_with(ResponseTemplate::new(200).set_body_json(session_body("k7m9xq")))
                .expect(1)
                .mount(&server)
                .await;

            let proof = crate::share_proof::create_share_proof("hunter2");
            let resp = client.create_p2p_session(&proof, mode).await.unwrap();
            assert_eq!(resp.session_id, "k7m9xq");
            assert_eq!(resp.share_url, "https://nullseal.com/p2p/k7m9xq");

            let bodies = json_bodies(server.received_requests().await.unwrap());
            assert_eq!(bodies.len(), 1);
            let body = &bodies[0];
            let mut keys: Vec<&String> = body.as_object().unwrap().keys().collect();
            keys.sort();
            assert_eq!(keys, ["mode", "passwordProof", "proofMetadata"]);
            assert_eq!(body["mode"], mode);
            let metadata = body["proofMetadata"].as_object().unwrap();
            assert_eq!(metadata.len(), 3);
            assert_eq!(metadata["kdf"], "PBKDF2");
            assert_eq!(metadata["iterations"], 250_000);
            // 16 random bytes, standard base64 with padding.
            assert_eq!(metadata["salt"].as_str().unwrap().len(), 24);
            // The proof is the one an independent computation gives for those
            // parameters, and never the old unsalted hash of the password.
            let expected = crate::share_proof::independent::proof_of_body("hunter2", body);
            assert_eq!(body["passwordProof"], expected);
            assert_ne!(body["passwordProof"], crate::crypto::sha256_hex("hunter2"));
        }
    }

    #[tokio::test]
    async fn a_p2p_create_that_fails_surfaces_after_exactly_one_request() {
        for status in [400u16, 429, 500] {
            let (server, client) = setup().await;
            Mock::given(method("POST"))
                .and(path("/p2p/sessions"))
                .respond_with(ResponseTemplate::new(status).set_body_json(
                    serde_json::json!({"message": ["property passwordProof should not exist"]}),
                ))
                .expect(1)
                .mount(&server)
                .await;

            let err = client.create_p2p_session(&crate::share_proof::create_share_proof("pw"), "p2p").await.unwrap_err();
            assert!(matches!(err, ApiError::RequestFailed { status: s, .. } if s == status), "{status}: {err:?}");
            assert_eq!(server.received_requests().await.unwrap().len(), 1, "{status}: no second request");
        }
    }

    #[tokio::test]
    async fn a_p2p_create_with_nobody_listening_is_a_network_error_after_one_attempt() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let err = ApiClient::new(url).create_p2p_session(&crate::share_proof::create_share_proof("pw"), "p2p").await.unwrap_err();
        assert!(matches!(err, ApiError::Network(_)), "{err:?}");
    }

    #[tokio::test]
    async fn p2p_lookup_429_too_many_misses_carries_retry_after() {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/zzzzzz"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "90")
                    .set_body_json(serde_json::json!({"code": "too_many_misses"})),
            )
            .mount(&server)
            .await;

        let err = client.get_p2p_session("zzzzzz").await.unwrap_err();
        assert!(matches!(err, ApiError::TooManyMisses { retry_after_secs: Some(90) }));
        assert_eq!(
            err.to_string(),
            "Too many codes tried from this network. Try again in 2 minutes."
        );
    }

    #[tokio::test]
    async fn p2p_lookup_429_without_a_recognisable_body_is_the_generic_failure() {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/plain"))
            .respond_with(ResponseTemplate::new(429).set_body_string("slow down"))
            .mount(&server)
            .await;

        let err = client.get_p2p_session("plain").await.unwrap_err();
        assert!(matches!(err, ApiError::RequestFailed { status: 429, .. }));
    }

    #[tokio::test]
    async fn verify_429_too_many_misses_is_its_own_message_not_ip_blocked() {
        let (server, client) = setup().await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/k7m9xq/verify"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "30")
                    .set_body_json(serde_json::json!({"code": "too_many_misses"})),
            )
            .mount(&server)
            .await;

        let err = client.verify_p2p_session("k7m9xq", "hash").await.unwrap_err();
        assert!(matches!(
            err,
            P2PVerifyError::Api(ApiError::TooManyMisses { retry_after_secs: Some(30) })
        ));
    }

    #[tokio::test]
    async fn verify_429_without_a_body_stays_ip_blocked() {
        let (server, client) = setup().await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/plain/verify"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let err = client.verify_p2p_session("plain", "hash").await.unwrap_err();
        assert!(matches!(err, P2PVerifyError::IpBlocked));
    }

    #[tokio::test]
    async fn verify_404_is_a_plain_request_failure_for_the_caller_to_interpret() {
        let (server, client) = setup().await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/k7m9xq/verify"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let err = client.verify_p2p_session("k7m9xq", "hash").await.unwrap_err();
        assert!(matches!(err, P2PVerifyError::Api(ApiError::RequestFailed { status: 404, .. })));
    }

    #[tokio::test]
    async fn p2p_lookup_404_with_cores_body_is_a_missing_session_and_any_other_404_is_not() {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/gone"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "statusCode": 404, "message": "share_unavailable", "error": "Not Found"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/proxy"))
            .respond_with(ResponseTemplate::new(404).set_body_string("<html>404</html>"))
            .mount(&server)
            .await;

        let err = client.get_p2p_session("gone").await.unwrap_err();
        assert_eq!(format!("{err:?}"), "SessionNotFound");
        let err = client.get_p2p_session("proxy").await.unwrap_err();
        assert!(err.to_string().starts_with("server returned HTTP 404 for"), "{err}");
    }

    // ── Task 174: every call's exact request, every answer it maps, every way it fails ───────

    use crate::commands::manage::wire_canary::assert_not_on_the_wire;

    const CANARY_PASSWORD: &str = "Canary-Pw-7731!";
    const CANARY_TEXT: &str = "canary plaintext 9042 zebra";

    /// A client whose server is not there. Port 1 is privileged, so it is never a test server's.
    fn client_with_nobody_listening() -> ApiClient {
        ApiClient::new("http://127.0.0.1:1")
    }

    fn assert_a_network_error(err: ApiError) {
        assert!(matches!(err, ApiError::Network(_)), "{err:?}");
        assert!(err.to_string().starts_with("Network error: "), "{err}");
    }

    #[tokio::test]
    async fn every_call_with_nobody_listening_is_a_network_error() {
        let client = client_with_nobody_listening();
        assert_a_network_error(client.get_shares_config().await.unwrap_err());
        assert_a_network_error(client.get_p2p_session("k7m9xq").await.unwrap_err());
        assert_a_network_error(client.get_ice_servers().await.unwrap_err());
        assert_a_network_error(client.verify_owner("s", "s@o").await.unwrap_err());
        assert_a_network_error(client.destroy_share("s", "s@o").await.unwrap_err());
        let err = client.verify_p2p_session("k7m9xq", "proof").await.unwrap_err();
        assert!(matches!(err, P2PVerifyError::Api(ApiError::Network(_))), "{err:?}");
        assert!(err.to_string().starts_with("Network error: "), "{err}");
    }

    /// Doubtful, recorded as it is: a 200 whose body is not the JSON expected is reported as a
    /// "Network error" (reqwest's decode error is the `Network` variant), which names the wrong cause.
    #[tokio::test]
    async fn an_answer_that_is_not_the_json_expected_is_a_bad_answer_on_every_call() {
        let (server, client) = setup().await;
        for (m, p) in [
            ("GET", "/shares/config"),
            ("POST", "/p2p/sessions"),
            ("GET", "/p2p/sessions/k7m9xq"),
            ("GET", "/p2p/ice-servers"),
            ("POST", "/shares/manage/verify"),
        ] {
            Mock::given(method(m)).and(path(p)).respond_with(ResponseTemplate::new(200).set_body_string("not json")).mount(&server).await;
        }
        let proof = crate::share_proof::create_share_proof("pw");
        let errors = [
            client.get_shares_config().await.unwrap_err(),
            client.create_p2p_session(&proof, "p2p").await.unwrap_err(),
            client.get_p2p_session("k7m9xq").await.unwrap_err(),
            client.get_ice_servers().await.unwrap_err(),
            client.verify_owner("s", "s@o").await.unwrap_err(),
        ];
        for err in errors {
            assert!(matches!(err, ApiError::BadAnswer { .. }), "{err:?}");
            assert!(err.to_string().starts_with("The server's answer could not be read ("), "{err}");
        }
    }

    #[tokio::test]
    async fn the_shares_config_request_is_one_bodyless_get() {
        let (server, client) = setup().await;
        Mock::given(method("GET")).and(path("/shares/config")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"maxBytes": 5}))).expect(1).mount(&server).await;
        client.get_shares_config().await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].body.is_empty());
        // A base URL given with trailing slashes joins without doubling them.
        let slashed = ApiClient::new(format!("{}///", server.uri()));
        assert_eq!(slashed.url("/shares/config"), format!("{}/shares/config", server.uri()));
    }

    #[tokio::test]
    async fn the_ice_servers_are_read_as_given_and_a_failure_names_its_status_and_address() {
        let (server, client) = setup().await;
        Mock::given(method("GET")).and(path("/p2p/ice-servers")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {"urls": "stun:stun.example.org:3478"},
            {"urls": ["turn:turn.example.org:3478?transport=udp"], "username": "u", "credential": "c"}
        ]))).expect(1).mount(&server).await;
        let servers = client.get_ice_servers().await.unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].urls, serde_json::json!("stun:stun.example.org:3478"));
        assert_eq!((servers[0].username.as_deref(), servers[0].credential.as_deref()), (None, None));
        assert_eq!(servers[1].urls, serde_json::json!(["turn:turn.example.org:3478?transport=udp"]));
        assert_eq!((servers[1].username.as_deref(), servers[1].credential.as_deref()), (Some("u"), Some("c")));
        let requests = server.received_requests().await.unwrap();
        assert_eq!((requests[0].method.as_str(), requests[0].body.len()), ("GET", 0));

        for status in [401u16, 404, 500] {
            let (server, client) = setup().await;
            Mock::given(method("GET")).and(path("/p2p/ice-servers")).respond_with(ResponseTemplate::new(status)).mount(&server).await;
            let err = client.get_ice_servers().await.unwrap_err();
            assert_eq!(err.to_string(), format!("server returned HTTP {status} for {}/p2p/ice-servers", server.uri()));
        }
    }

    #[tokio::test]
    async fn the_owner_check_sends_the_share_and_the_owner_code_and_maps_each_refusal() {
        let (server, client) = setup().await;
        Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "shareId": "s1", "contentType": "file", "oneTimeRead": true, "expiresAt": null, "createdAt": "2026-06-20T00:00:00.000Z"
        }))).expect(1).mount(&server).await;
        let ok = client.verify_owner("s1", "s1@secret").await.unwrap();
        assert_eq!((ok.content_type.as_str(), ok.one_time_read, ok.created_at.as_str()), ("file", true, "2026-06-20T00:00:00.000Z"));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(json_bodies(requests.clone())[0], serde_json::json!({"shareId": "s1", "ownerCode": "s1@secret"}));
        assert_eq!(requests[0].headers.get("content-type").unwrap(), "application/json");

        for (status, want) in [
            (404u16, "Share not found or already destroyed".to_owned()),
            (401, "server returned HTTP 401 for URL/shares/manage/verify".to_owned()),
            (500, "server returned HTTP 500 for URL/shares/manage/verify".to_owned()),
        ] {
            let (server, client) = setup().await;
            Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(ResponseTemplate::new(status)).mount(&server).await;
            let err = client.verify_owner("s1", "s1@secret").await.unwrap_err();
            assert_eq!(err.to_string(), want.replace("URL", &server.uri()), "{status}");
            assert_eq!(matches!(err, ApiError::ShareUnavailable), status == 404, "{status}");
        }
    }

    /// Row 18 (a), task 248: core's own 403 body ("Invalid owner code.") is the owner-code sentence, on the
    /// owner check and on a destroy; a 403 with any other body (an HTML page, a proxy) stays the generic error.
    #[tokio::test]
    async fn a_403_with_cores_owner_code_body_is_the_owner_code_sentence_and_any_other_403_is_generic() {
        let sentence = "Invalid owner code. Check the code printed when the share was created.";
        let core = || ResponseTemplate::new(403).set_body_json(serde_json::json!({"statusCode": 403, "message": "Invalid owner code."}));
        let (server, client) = setup().await;
        Mock::given(wiremock::matchers::any()).respond_with(core()).mount(&server).await;
        let err = client.verify_owner("s1", "s1@wrong").await.unwrap_err();
        assert_eq!(err.to_string(), sentence);
        assert_eq!(format!("{err:?}"), "OwnerCodeRefused");
        assert_eq!(client.destroy_share("s1", "s1@wrong").await.unwrap_err().to_string(), sentence);

        for body in [
            ResponseTemplate::new(403),
            ResponseTemplate::new(403).set_body_string("<html>Forbidden</html>"),
            ResponseTemplate::new(403).set_body_json(serde_json::json!({"message": "Forbidden by policy"})),
            ResponseTemplate::new(403).set_body_json(serde_json::json!({"message": ["Invalid owner code."]})),
        ] {
            let (server, client) = setup().await;
            Mock::given(wiremock::matchers::any()).respond_with(body).mount(&server).await;
            let err = client.verify_owner("s1", "s1@wrong").await.unwrap_err();
            assert_eq!(err.to_string(), format!("server returned HTTP 403 for {}/shares/manage/verify", server.uri()));
            assert!(matches!(err, ApiError::RequestFailed { status: 403, .. }), "{err:?}");
            let err = client.destroy_share("s1", "s1@wrong").await.unwrap_err();
            assert_eq!(err.to_string(), format!("server returned HTTP 403 for {}/shares/s1", server.uri()));
        }
    }

    #[tokio::test]
    async fn a_destroy_sends_one_delete_with_the_owner_code_and_encodes_the_share_id_in_the_path() {
        let (server, client) = setup().await;
        Mock::given(method("DELETE")).respond_with(ResponseTemplate::new(204)).expect(1).mount(&server).await;
        client.destroy_share("a/b c", "a/b c@secret").await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].url.path(), "/shares/a%2Fb%20c");
        assert_eq!(json_bodies(requests.clone())[0], serde_json::json!({"ownerCode": "a/b c@secret"}));
        assert_eq!(requests[0].headers.get("content-type").unwrap(), "application/json");

        for (status, want) in [
            (404u16, "Share not found or already destroyed".to_owned()),
            (409, "server returned HTTP 409 for URL/shares/s1".to_owned()),
            (500, "server returned HTTP 500 for URL/shares/s1".to_owned()),
        ] {
            let (server, client) = setup().await;
            Mock::given(method("DELETE")).and(path("/shares/s1")).respond_with(ResponseTemplate::new(status)).mount(&server).await;
            let err = client.destroy_share("s1", "s1@secret").await.unwrap_err();
            assert_eq!(err.to_string(), want.replace("URL", &server.uri()), "{status}");
        }
    }

    #[tokio::test]
    async fn a_p2p_verify_sends_only_the_proof_and_maps_every_answer_core_gives() {
        let (server, client) = setup().await;
        Mock::given(method("POST")).and(path("/p2p/sessions/a%2Fb/verify")).respond_with(ResponseTemplate::new(200)).expect(1).mount(&server).await;
        let proof = crate::share_proof::create_share_proof(CANARY_PASSWORD).password_proof;
        client.verify_p2p_session("a/b", &proof).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(json_bodies(requests.clone())[0], serde_json::json!({"proof": proof}));
        assert_eq!(requests[0].headers.get("content-type").unwrap(), "application/json");
        assert_not_on_the_wire(&requests, &[CANARY_PASSWORD, &crate::crypto::sha256_hex(CANARY_PASSWORD)]);

        let cases: [(u16, Option<serde_json::Value>, &str); 5] = [
            (401, Some(serde_json::json!({"code": "wrong_password", "attemptsLeft": 4})), "Wrong password. 4 attempt(s) left."),
            (429, Some(serde_json::json!({"code": "ip_blocked"})), "Too many failed attempts. Try again in 1 hour."),
            (429, Some(serde_json::json!({"code": "too_many_misses"})), "Too many codes tried from this network. Try again in a few minutes."),
            (500, None, "server returned HTTP 500 for URL/p2p/sessions/k7m9xq/verify"),
            (403, None, "server returned HTTP 403 for URL/p2p/sessions/k7m9xq/verify"),
        ];
        for (status, body, want) in cases {
            let (server, client) = setup().await;
            let answer = match body {
                Some(b) => ResponseTemplate::new(status).set_body_json(b),
                None => ResponseTemplate::new(status),
            };
            Mock::given(method("POST")).and(path("/p2p/sessions/k7m9xq/verify")).respond_with(answer).mount(&server).await;
            let err = client.verify_p2p_session("k7m9xq", "proof").await.unwrap_err().to_string();
            assert_eq!(err, want.replace("URL", &server.uri()), "{status}");
        }
    }

    /// Row 18 (c), task 248: a 401 whose code is not one core sends is the generic failure with its status and
    /// address, not the one-hour block; only a 429 with no usable code stays the block. A wrong password
    /// without `attemptsLeft` is still "0 attempt(s)".
    #[tokio::test]
    async fn an_unknown_401_is_the_generic_failure_an_unknown_429_is_the_block_and_a_missing_attempt_count_is_zero() {
        let block = "Too many failed attempts. Try again in 1 hour.".to_owned();
        let generic = "server returned HTTP 401 for URL/p2p/sessions/k7m9xq/verify".to_owned();
        for (status, body, want) in [
            (401u16, None, generic.clone()),
            (401, Some(serde_json::json!({"code": "something_new"})), generic.clone()),
            (401, Some(serde_json::json!({})), generic),
            (429, None, block.clone()),
            (429, Some(serde_json::json!({"code": "something_new"})), block),
            (401, Some(serde_json::json!({"code": "wrong_password"})), "Wrong password. 0 attempt(s) left.".to_owned()),
        ] {
            let (server, client) = setup().await;
            let answer = match body {
                Some(b) => ResponseTemplate::new(status).set_body_json(b),
                None => ResponseTemplate::new(status),
            };
            Mock::given(method("POST")).and(path("/p2p/sessions/k7m9xq/verify")).respond_with(answer).mount(&server).await;
            let err = client.verify_p2p_session("k7m9xq", "proof").await.unwrap_err().to_string();
            assert_eq!(err, want.replace("URL", &server.uri()), "{status}");
        }
    }

    #[tokio::test]
    async fn a_p2p_lookup_is_one_bodyless_get_with_the_id_encoded_and_its_date_kept() {
        let (server, client) = setup().await;
        Mock::given(method("GET")).and(path("/p2p/sessions/a%2Fb")).respond_with(
            ResponseTemplate::new(200)
                .insert_header("Date", "Thu, 26 Nov 2026 10:00:00 GMT")
                .set_body_json(serde_json::json!({
                    "sessionId": "a/b", "status": "waiting", "expiresAt": "2099-01-01T00:00:00Z",
                    "proofMetadata": {"salt": "AAECAwQFBgcICQoLDA0ODw==", "iterations": 250000, "kdf": "PBKDF2"}
                })),
        ).expect(1).mount(&server).await;
        let session = client.get_p2p_session("a/b").await.unwrap();
        assert_eq!(session.core_date.as_deref(), Some("Thu, 26 Nov 2026 10:00:00 GMT"));
        let requests = server.received_requests().await.unwrap();
        assert_eq!((requests[0].method.as_str(), requests[0].body.len()), ("GET", 0));
    }

    #[tokio::test]
    async fn a_p2p_lookup_that_fails_in_any_other_way_names_its_status_and_address() {
        for status in [400u16, 401, 403, 500, 503] {
            let (server, client) = setup().await;
            Mock::given(method("GET")).and(path("/p2p/sessions/k7m9xq")).respond_with(ResponseTemplate::new(status)).mount(&server).await;
            let err = client.get_p2p_session("k7m9xq").await.unwrap_err();
            assert_eq!(err.to_string(), format!("server returned HTTP {status} for {}/p2p/sessions/k7m9xq", server.uri()));
        }
    }

    #[tokio::test]
    async fn a_create_that_succeeds_keeps_the_date_core_answered_with() {
        let (server, client) = setup().await;
        Mock::given(method("POST")).and(path("/p2p/sessions")).respond_with(
            ResponseTemplate::new(200).insert_header("Date", "Thu, 26 Nov 2026 10:00:00 GMT").set_body_json(session_body("k7m9xq")),
        ).mount(&server).await;
        let created = client.create_p2p_session(&crate::share_proof::create_share_proof(CANARY_PASSWORD), "p2p").await.unwrap();
        assert_eq!(created.core_date.as_deref(), Some("Thu, 26 Nov 2026 10:00:00 GMT"));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].headers.get("content-type").unwrap(), "application/json");
        assert_not_on_the_wire(&requests, &[CANARY_PASSWORD, &crate::crypto::sha256_hex(CANARY_PASSWORD)]);
    }

    /// All seven calls, captured whole (URL, every header, body), against a server that refuses them all.
    /// The one secret any call is given is the proof made from the canary password (to create and verify):
    /// the password itself, its unsalted hash and the canary text, in every spelling, are in none (no call
    /// is given the text, so that part is a search for a leak of something the call never had); and each call's header names are exactly
    /// the ones the HTTP client adds, so a call that adds a header of its own fails here.
    #[tokio::test]
    async fn no_call_leaks_a_secret_the_proof_was_made_from_in_a_url_a_header_or_a_body() {
        let (server, client) = setup().await;
        Mock::given(wiremock::matchers::any()).respond_with(ResponseTemplate::new(500)).mount(&server).await;
        let proof = crate::share_proof::create_share_proof(CANARY_PASSWORD);
        let _ = client.get_shares_config().await;
        let _ = client.create_p2p_session(&proof, "p2p").await;
        let _ = client.verify_p2p_session("k7m9xq", &proof.password_proof).await;
        let _ = client.get_p2p_session("k7m9xq").await;
        let _ = client.get_ice_servers().await;
        let _ = client.verify_owner("s1", "s1@owner").await;
        let _ = client.destroy_share("s1", "s1@owner").await;

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 7, "one request per call");
        let unsalted = crate::crypto::sha256_hex(CANARY_PASSWORD);
        assert_not_on_the_wire(&requests, &[CANARY_PASSWORD, CANARY_TEXT, &unsalted]);

        let bodyless: &[&str] = &["accept", "host"];
        let with_body: &[&str] = &["accept", "content-length", "content-type", "host"];
        for (request, want) in requests.iter().zip([bodyless, with_body, with_body, bodyless, bodyless, with_body, with_body]) {
            let mut names: Vec<&str> = request.headers.keys().map(|k| k.as_str()).collect();
            names.sort_unstable();
            assert_eq!(names, want, "{} {}", request.method, request.url.path());
        }
    }

    #[tokio::test]
    async fn a_429_answer_reads_its_code_and_retry_after_whatever_the_body() {
        let (server, _client) = setup().await;
        Mock::given(method("GET")).and(path("/a")).respond_with(
            ResponseTemplate::new(429).insert_header("Retry-After", "7").set_body_json(serde_json::json!({"code": "too_many_misses"})),
        ).mount(&server).await;
        Mock::given(method("GET")).and(path("/b")).respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": 5}))).mount(&server).await;
        crate::tls_provider::install();
        let a = reqwest::get(format!("{}/a", server.uri())).await.unwrap();
        assert_eq!(retry_after_header(&a).as_deref(), Some("7"));
        let err = throttled(a, "u".into()).await;
        assert!(matches!(err, ApiError::TooManyMisses { retry_after_secs: Some(7) }), "{err:?}");
        let b = reqwest::get(format!("{}/b", server.uri())).await.unwrap();
        assert_eq!(retry_after_header(&b), None);
        let err = throttled(b, "u".into()).await;
        assert!(matches!(err, ApiError::RequestFailed { status: 429, .. }), "{err:?}");
    }

    // ── Row 11, 18 (b), 71 (b): limits, caps, unreadable answers (task 270) ──
    mod limits {
        use super::super::*;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        /// Short limits, far from the server delays used below (row 50's lesson).
        const SHORT: Limits = Limits {
            connect: Duration::from_millis(300),
            read: Duration::from_millis(300),
            upload_base: Duration::from_secs(5),
            upload_bytes_per_sec: 32 * 1024,
        };

        /// A raw server that answers `head` (status line and headers) and then `body`, then, unless
        /// `endless`, holds the connection open, else streams spaces until the client leaves. Counts the body bytes it wrote.
        async fn raw(head: String, body: Vec<u8>, endless: bool) -> (String, Arc<AtomicU64>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let written = Arc::new(AtomicU64::new(0));
            let w = written.clone();
            tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf).await;
                s.write_all(head.as_bytes()).await.unwrap();
                if s.write_all(&body).await.is_err() { return; }
                w.fetch_add(body.len() as u64, Ordering::Relaxed);
                if endless {
                    let chunk = format!("{:x}\r\n{}\r\n", 65536, " ".repeat(65536));
                    while s.write_all(chunk.as_bytes()).await.is_ok() {
                        w.fetch_add(65536, Ordering::Relaxed);
                    }
                } else {
                    std::future::pending::<()>().await;
                }
            });
            (format!("http://{addr}"), written)
        }

        async fn delayed(server: &MockServer, m: &str, p: &str) {
            Mock::given(method(m)).and(path(p))
                .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)).set_body_string("{}"))
                .mount(server).await;
        }

        async fn quick<T: std::fmt::Debug>(f: impl std::future::Future<Output = Result<T, ApiError>>) -> (ApiError, Duration) {
            let started = Instant::now();
            let r = tokio::time::timeout(Duration::from_secs(5), f).await.expect("still waiting after 5 s");
            (r.expect_err("a stalled server cannot succeed"), started.elapsed())
        }

        #[tokio::test]
        async fn every_call_but_the_uploads_ends_at_the_read_limit_when_core_does_not_answer() {
            let server = MockServer::start().await;
            for (m, p) in [("GET", "/shares/config"), ("POST", "/p2p/sessions"), ("GET", "/p2p/sessions/k7m9xq"),
                           ("GET", "/p2p/ice-servers"), ("POST", "/shares/manage/verify"), ("DELETE", "/shares/s"),
                           ("POST", "/p2p/sessions/k7m9xq/verify"), ("GET", "/shares/k7m9xq2p/access"), ("POST", "/shares/k7m9xq2p/open")] {
                delayed(&server, m, p).await;
            }
            let c = ApiClient::with_limits(server.uri(), SHORT);
            let proof = crate::share_proof::create_share_proof("pw");
            let mut errors = vec![
                quick(c.get_shares_config()).await,
                quick(c.create_p2p_session(&proof, "p2p")).await,
                quick(c.get_p2p_session("k7m9xq")).await,
                quick(c.get_ice_servers()).await,
                quick(c.verify_owner("s", "s@o")).await,
                quick(c.destroy_share("s", "s@o")).await,
                quick(c.get_share_access("k7m9xq2p")).await,
                quick(c.open_share("k7m9xq2p", "p")).await,
            ];
            let started = Instant::now();
            let v = tokio::time::timeout(Duration::from_secs(5), c.verify_p2p_session("k7m9xq", "proof")).await.unwrap().unwrap_err();
            let P2PVerifyError::Api(v) = v else { panic!("{v:?}") };
            errors.push((v, started.elapsed()));
            for (err, took) in errors {
                assert!(matches!(&err, ApiError::Network(e) if e.is_timeout()), "{err:?}");
                assert!(took < Duration::from_secs(2), "{took:?}");
            }
        }

        #[tokio::test]
        async fn an_answer_that_stalls_half_way_ends_open_at_the_read_limit() {
            let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 1000\r\n\r\n".to_owned();
            let (url, _) = raw(head, b"{\"encryptedPayload\":\"".to_vec(), false).await;
            let (err, took) = quick(ApiClient::with_limits(url, SHORT).open_share("k7m9xq2p", "p")).await;
            assert!(matches!(&err, ApiError::Network(e) if e.is_timeout()), "{err:?}");
            assert!(took < Duration::from_secs(2), "{took:?}");
        }

        #[tokio::test]
        async fn a_declared_length_over_the_cap_is_refused_before_the_body_is_read() {
            // Two bytes of valid JSON, then a hold: only the declared length can refuse this; without
            // that check the client reads `[]` and waits for the rest until the read limit (`Network`).
            let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", ANSWER_CAP + 1);
            let (url, _) = raw(head, b"[]".to_vec(), false).await;
            let (err, _) = quick(ApiClient::with_limits(url.clone(), SHORT).get_ice_servers()).await;
            assert_eq!(err.to_string(), format!("The server's answer could not be read ({url}/p2p/ice-servers)."));
        }

        #[tokio::test]
        async fn an_endless_answer_with_no_length_is_refused_at_the_cap() {
            let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n".to_owned();
            let (url, written) = raw(head, Vec::new(), true).await;
            let err = tokio::time::timeout(Duration::from_secs(10), ApiClient::with_limits(url, SHORT).get_ice_servers())
                .await.expect("still reading after 10 s").unwrap_err();
            assert!(matches!(err, ApiError::BadAnswer { .. }), "{err:?}");
            let n = written.load(Ordering::Relaxed);
            assert!(n < 64 * 1024 * 1024, "the server wrote {n} bytes before the client left");
        }

        #[tokio::test]
        async fn an_answer_of_exactly_the_cap_is_read() {
            let mut body = b"[]".to_vec();
            body.resize(ANSWER_CAP, b' ');
            let server = MockServer::start().await;
            Mock::given(method("GET")).and(path("/p2p/ice-servers"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json")).mount(&server).await;
            assert!(ApiClient::with_limits(server.uri(), SHORT).get_ice_servers().await.unwrap().is_empty());
        }

        #[test]
        fn the_upload_total_grows_with_the_body() {
            assert_eq!(upload_total(&LIMITS, 0), Duration::from_secs(60));
            assert_eq!(upload_total(&LIMITS, 20 * 1024 * 1024), Duration::from_secs(60 + 640));
        }

        #[tokio::test]
        async fn a_200_that_is_not_json_is_a_bad_answer_that_names_the_address_and_keeps_the_hint() {
            let server = MockServer::start().await;
            Mock::given(method("POST")).and(path("/shares/manage/verify"))
                .respond_with(ResponseTemplate::new(200).set_body_string("<html>not json</html>")).mount(&server).await;
            let err = ApiClient::new(server.uri()).verify_owner("s", "s@o").await.unwrap_err();
            assert!(matches!(err, ApiError::BadAnswer { .. }), "{err:?}");
            let shown = crate::commands::with_conn_hint(err).to_string();
            assert_eq!(shown, format!("The server's answer could not be read ({}/shares/manage/verify).\nHint: run `nullseal check server` to diagnose connectivity.", server.uri()));
        }

        #[tokio::test]
        async fn an_error_body_over_its_cap_is_not_read_whole_403_and_429() {
            for (status, call) in [("403 Forbidden", 0), ("429 Too Many Requests", 1)] {
                let head = format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n");
                let (url, written) = raw(head, Vec::new(), true).await;
                let c = ApiClient::with_limits(url, SHORT);
                let err = tokio::time::timeout(Duration::from_secs(10), async {
                    if call == 0 { c.verify_owner("s", "s@o").await.map(|_| ()) } else { c.get_p2p_session("k7m9xq").await.map(|_| ()) }
                }).await.expect("still reading after 10 s").unwrap_err();
                assert!(matches!(err, ApiError::RequestFailed { .. }), "{status}: {err:?}");
                let n = written.load(Ordering::Relaxed);
                assert!(n < 64 * 1024 * 1024, "{status}: the server wrote {n} bytes");
            }
        }
    }
}
