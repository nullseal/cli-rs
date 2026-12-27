//! The calls an upload share makes (task 119; design §4, §5, §8): `access`,
//! `open`, the create and the replace. Create and replace each send one request;
//! any error surfaces as it is (task 147).
//!
//! The seconds of a wait come from core (`retryAfterSeconds` in the body, else
//! the `Retry-After` header); the CLI passes them on untouched and never computes
//! a wait. Nothing here puts a proof or a password into a log line or a message.

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api::{ApiClient, ApiError, CreateShareResponse, FileMetadata, ShareFileMetadata};
use crate::crypto::EncryptionMetadata;
use crate::share_proof::ProofMetadata;

/// What `GET /shares/:id/access` says about a share: derive the proof with these
/// parameters, then `open`.
#[derive(Debug, PartialEq, Eq)]
pub struct ShareAccess {
    pub proof_metadata: ProofMetadata,
    pub expires_at: Option<String>,
    pub one_time_read: bool,
    /// Seconds left of a running wait, as core reports them.
    pub retry_after_secs: Option<u64>,
}

/// The share `POST /shares/:id/open` serves after a right proof. A field the CLI
/// does not read (a `contentChecksum`, say) is ignored.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenedShare {
    pub encrypted_payload: String,
    pub encryption_metadata: EncryptionMetadata,
    pub content_type: String,
    pub file_metadata: Option<ShareFileMetadata>,
    /// Part of core's documented answer; the CLI does not read it (task 120).
    #[allow(dead_code)]
    pub one_time_read: bool,
}

/// The body of a create: the content fields, the proof and its parameters. It
/// has no field for the content's hash, by construction. No `Debug`: it holds
/// the proof.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareBody {
    /// The ID the creator proposes (task 191); it is also sealed inside `encrypted_payload`.
    pub share_id: String,
    pub content_type: String,
    pub encrypted_payload: String,
    pub encryption_metadata: EncryptionMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_metadata: Option<FileMetadata>,
    pub one_time_read: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_expiry: Option<bool>,
    pub password_proof: String,
    pub proof_metadata: ProofMetadata,
}

/// The body of a replace. No `Debug`: it holds the proof.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceShareBody {
    pub owner_code: String,
    pub content_type: String,
    pub encrypted_payload: String,
    pub encryption_metadata: EncryptionMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_metadata: Option<FileMetadata>,
    pub password_proof: String,
    pub proof_metadata: ProofMetadata,
}

/// The `code` and `retryAfterSeconds` of an error body, `None` where absent or
/// not core's shape.
async fn error_body(resp: reqwest::Response) -> (Option<String>, Option<u64>) {
    let body = crate::api::error_json(resp).await;
    (body["code"].as_str().map(str::to_owned), wait_seconds(&body["retryAfterSeconds"]))
}

/// Whether an error body's `message` (a string, or an array of them, as core's validation
/// sends) contains `needle`.
fn message_names(body: &Value, needle: &str) -> bool {
    let parts: Vec<String> = match &body["message"] {
        Value::Array(items) => items.iter().map(|v| v.as_str().unwrap_or_default().to_owned()).collect(),
        Value::String(one) => vec![one.clone()],
        _ => Vec::new(),
    };
    parts.join(" ").contains(needle)
}

/// A wait from the server, checked before use: a finite JSON number above zero,
/// rounded up to a whole second. Anything else (a string, zero, a negative, a
/// number too large for `u64`) is "no seconds" — never a panic, never printed.
fn wait_seconds(value: &Value) -> Option<u64> {
    let secs = value.as_f64()?.ceil();
    (secs.is_finite() && secs > 0.0 && secs < u64::MAX as f64).then_some(secs as u64)
}

/// The longest timestamp accepted: `2026-11-21T10:00:00.123456789+07:00` is 35.
const MAX_TIMESTAMP_LEN: usize = 35;

/// A whole, bounded ISO timestamp and nothing else: `YYYY-MM-DDTHH:MM:SS`, an
/// optional `.` and digits, then `Z` or `+HH:MM` / `-HH:MM`. Task 120 prints this
/// string, so a control character, a newline or trailing text must never pass.
fn looks_like_a_timestamp(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() < 20 || b.len() > MAX_TIMESTAMP_LEN {
        return false;
    }
    let digit = |i: usize| b[i].is_ascii_digit();
    let date_time = (0..19).all(|i| match i {
        4 | 7 => b[i] == b'-',
        10 => b[i] == b'T',
        13 | 16 => b[i] == b':',
        _ => digit(i),
    });
    let mut at = 19;
    if b[at] == b'.' {
        at += 1;
        let digits = b[at..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        at += digits;
    }
    let zone = &b[at..];
    date_time
        && (zone == b"Z"
            || (zone.len() == 6
                && (zone[0] == b'+' || zone[0] == b'-')
                && zone[1..3].iter().all(u8::is_ascii_digit)
                && zone[3] == b':'
                && zone[4..].iter().all(u8::is_ascii_digit)))
}

/// Read a 200 answer of `access`. `None` is an unusable answer: a body that is
/// not the one shape (missing or malformed parameters, a bad expiry, a body that
/// is not an object) is a failed request, never a guess.
fn read_access(body: &Value) -> Option<ShareAccess> {
    let expires_at = match body.get("expiresAt")? {
        Value::Null => None,
        Value::String(at) if looks_like_a_timestamp(at) => Some(at.clone()),
        _ => return None,
    };
    Some(ShareAccess {
        proof_metadata: serde_json::from_value(body["proofMetadata"].clone()).ok()?,
        expires_at,
        one_time_read: body["oneTimeRead"].as_bool()?,
        retry_after_secs: wait_seconds(&body["retryAfterSeconds"]),
    })
}

impl ApiClient {
    /// `GET /shares/:id/access`: the proof parameters, the expiry and any running
    /// wait. Every 404 is a missing share.
    pub async fn get_share_access(&self, share_id: &str) -> Result<ShareAccess, ApiError> {
        let url = self.url(&format!("/shares/{}/access", urlencoding::encode(share_id)));
        let resp = self.client.get(&url).send().await?;

        match resp.status() {
            StatusCode::NOT_FOUND => return Err(ApiError::ShareUnavailable),
            StatusCode::TOO_MANY_REQUESTS => return Err(crate::api::throttled(resp, url).await),
            s if !s.is_success() => return Err(ApiError::RequestFailed { status: s.as_u16(), url }),
            _ => {}
        }
        let body: Value = crate::api::read_json(resp, crate::api::ANSWER_CAP, &url).await?;
        // An answer that lacks its parameters or a valid expiry cannot be used:
        // the generic failure, never a guess.
        read_access(&body).ok_or(ApiError::RequestFailed { status: 200, url })
    }

    /// `POST /shares/:id/open`: trade the proof for the share. A wrong proof and
    /// a try during a wait are their own errors, each with core's seconds.
    pub async fn open_share(&self, share_id: &str, proof: &str) -> Result<OpenedShare, ApiError> {
        self.open(share_id, serde_json::json!({ "proof": proof }), false).await
    }

    /// The `open` once more after core answered [`ApiError::HtmlNotAccepted`], saying this client reads
    /// an `html` share. `accepts` is sent only then, never on a first `open`: an older core refuses a
    /// field it does not know (contract html-share §2).
    pub async fn open_html_share(&self, share_id: &str, proof: &str) -> Result<OpenedShare, ApiError> {
        self.open(share_id, serde_json::json!({ "proof": proof, "accepts": ["html"] }), true).await
    }

    async fn open(&self, share_id: &str, body: Value, accepting: bool) -> Result<OpenedShare, ApiError> {
        let url = self.url(&format!("/shares/{}/open", urlencoding::encode(share_id)));
        let resp = self.client.post(&url).json(&body).send().await?;

        let status = resp.status();
        match status {
            StatusCode::NOT_FOUND => return Err(ApiError::ShareUnavailable),
            StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS => {
                let header = crate::api::retry_after_header(&resp);
                let (code, body_secs) = error_body(resp).await;
                let secs = body_secs.or_else(|| crate::answers::parse_retry_after(header.as_deref()));
                return Err(match (status, code.as_deref()) {
                    (StatusCode::UNAUTHORIZED, Some("wrong_password")) => {
                        ApiError::WrongProof { retry_after_secs: secs }
                    }
                    (StatusCode::TOO_MANY_REQUESTS, Some("retry_later")) => {
                        ApiError::RetryLater { retry_after_secs: secs }
                    }
                    (StatusCode::TOO_MANY_REQUESTS, Some("too_many_misses")) => {
                        crate::answers::throttle_error(code.as_deref(), header.as_deref(), url)
                    }
                    _ => ApiError::RequestFailed { status: status.as_u16(), url },
                });
            }
            StatusCode::CONFLICT => {
                let body = crate::api::error_json(resp).await;
                let named = body["contentType"].as_str().filter(|_| body["code"] == "type_not_accepted");
                return Err(match named {
                    Some("html") if !accepting => ApiError::HtmlNotAccepted,
                    // A type every build knows is never refused this way: any other 409.
                    None | Some("text" | "password" | "file" | "html") => ApiError::RequestFailed { status: 409, url },
                    Some(_) => ApiError::NewerVersionNeeded,
                });
            }
            s if !s.is_success() => return Err(ApiError::RequestFailed { status: s.as_u16(), url }),
            _ => {}
        }
        crate::api::read_json(resp, crate::api::OPEN_ANSWER_CAP, &url).await
    }

    /// `POST /shares`: one request, never retried here. A refusal is recognised only by its own
    /// signal (contract §2 step 6): a `400` whose message names `SERVER_SHARE_ALLOW_NO_EXPIRY`,
    /// a `409` whose `code` is `share_id_taken`, a `429` whose `code` is `too_many_creates`
    /// (seconds from the body, else `Retry-After`). Every other answer is a plain failure.
    pub async fn create_share(
        &self,
        request: &CreateShareBody,
    ) -> Result<CreateShareResponse, ApiError> {
        let url = self.url("/shares");
        let body = serde_json::to_vec(request).expect("a share body always serializes");
        let resp = self
            .upload
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .timeout(crate::api::upload_total(&self.limits, body.len()))
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        if status.is_success() {
            return crate::api::read_json(resp, crate::api::ANSWER_CAP, &url).await;
        }
        let failed = ApiError::RequestFailed { status: status.as_u16(), url };
        match status {
            StatusCode::BAD_REQUEST => {
                let body = crate::api::error_json(resp).await;
                Err(if message_names(&body, "SERVER_SHARE_ALLOW_NO_EXPIRY") { ApiError::NoExpiryRefused } else { failed })
            }
            StatusCode::CONFLICT => {
                let (code, _) = error_body(resp).await;
                Err(if code.as_deref() == Some("share_id_taken") { ApiError::ShareIdTaken } else { failed })
            }
            StatusCode::TOO_MANY_REQUESTS => {
                let header = crate::api::retry_after_header(&resp);
                let (code, body_secs) = error_body(resp).await;
                if code.as_deref() != Some("too_many_creates") {
                    return Err(failed);
                }
                let secs = body_secs.or_else(|| crate::answers::parse_retry_after(header.as_deref()));
                Err(ApiError::TooManyCreates { retry_after_secs: secs })
            }
            _ => Err(failed),
        }
    }

    /// `PUT /shares/:id`: one request, no fallback.
    pub async fn replace_share(
        &self,
        share_id: &str,
        request: &ReplaceShareBody,
    ) -> Result<(), ApiError> {
        let url = self.url(&format!("/shares/{}", urlencoding::encode(share_id)));
        let body = serde_json::to_vec(request).expect("a share body always serializes");
        let resp = self
            .upload
            .put(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .timeout(crate::api::upload_total(&self.limits, body.len()))
            .body(body)
            .send()
            .await?;

        match resp.status() {
            StatusCode::NOT_FOUND => return Err(ApiError::ShareUnavailable),
            StatusCode::FORBIDDEN => return Err(crate::api::forbidden_error(resp, url).await),
            s if !s.is_success() => return Err(ApiError::RequestFailed { status: s.as_u16(), url }),
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_proof::{create_share_proof, derive_share_proof};
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    const SALT: &str = "AAECAwQFBgcICQoLDA0ODw==";

    /// An error's kind and the numbers a test cares about, as one string.
    fn shape(e: &ApiError) -> String {
        match e {
            ApiError::RequestFailed { status, .. } => format!("RequestFailed {status}"),
            ApiError::WrongProof { retry_after_secs } => format!("WrongProof {retry_after_secs:?}"),
            ApiError::RetryLater { retry_after_secs } => format!("RetryLater {retry_after_secs:?}"),
            ApiError::TooManyMisses { retry_after_secs } => format!("TooManyMisses {retry_after_secs:?}"),
            ApiError::TooManyCreates { retry_after_secs } => format!("TooManyCreates {retry_after_secs:?}"),
            other => format!("{other:?}").split(['(', ' ']).next().unwrap().to_owned(),
        }
    }

    async fn setup() -> (MockServer, ApiClient) {
        let server = MockServer::start().await;
        let client = ApiClient::new(server.uri());
        (server, client)
    }

    fn proof_meta() -> ProofMetadata {
        ProofMetadata { salt: SALT.into(), iterations: 250_000u64.into(), kdf: "PBKDF2".into() }
    }

    fn enc_meta() -> EncryptionMetadata {
        EncryptionMetadata {
            algorithm: "AES-GCM".into(),
            kdf: "PBKDF2".into(),
            iterations: 250_000,
            salt: "c2FsdHNhbHRzYWx0c2FsdA==".into(),
            iv: "aXZpdml2aXZpdml2".into(),
        }
    }

    fn create_body() -> CreateShareBody {
        CreateShareBody {
            share_id: "k7m9xq2p".into(),
            content_type: "text".into(),
            encrypted_payload: "Y2lwaGVy".into(),
            encryption_metadata: enc_meta(),
            file_metadata: None,
            one_time_read: false,
            expires_at: Some("2099-01-01T00:00:00Z".into()),
            no_expiry: None,
            password_proof: "ab".repeat(32),
            proof_metadata: proof_meta(),
        }
    }

    fn created() -> serde_json::Value {
        serde_json::json!({
            "shareId": "k7m9xq2p",
            "shareUrl": "https://core.test/s/k7m9xq2p",
            "ownerCode": "oc1",
            "expiresAt": "2099-01-01T00:00:00Z"
        })
    }

    async fn bodies(server: &MockServer) -> Vec<serde_json::Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null))
            .collect()
    }

    fn access_body() -> serde_json::Value {
        serde_json::json!({
            "shareId": "k7m9xq2p",
            "proofMetadata": {"salt": SALT, "iterations": 250000, "kdf": "PBKDF2"},
            "expiresAt": "2099-01-01T00:00:00Z",
            "oneTimeRead": true
        })
    }

    async fn mount(server: &MockServer, verb: &str, p: &str, resp: ResponseTemplate) {
        Mock::given(method(verb)).and(path(p)).respond_with(resp).mount(server).await;
    }

    // ── transport and decode failures on every call ──────────────────────

    /// Row 11: the upload client has no read limit, so an answer that comes after the read limit but
    /// inside the upload's total still succeeds (catches the read timeout put on the upload client).
    #[tokio::test]
    async fn an_upload_answered_after_the_read_limit_but_inside_its_total_succeeds() {
        let (server, _) = setup().await;
        mount(&server, "PUT", "/shares/k7m9xq2p", ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(900))).await;
        let short = crate::api::Limits {
            connect: std::time::Duration::from_millis(300),
            read: std::time::Duration::from_millis(300),
            upload_base: std::time::Duration::from_secs(5),
            upload_bytes_per_sec: 32 * 1024,
        };
        let client = ApiClient::with_limits(server.uri(), short);
        client.replace_share("k7m9xq2p", &replace_request()).await.unwrap();
        // and the same delay on a non-upload call is cut
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(900)).set_body_json(access_body())).await;
        assert_eq!(shape(&client.get_share_access("k7m9xq2p").await.unwrap_err()), "Network");
    }

    /// Row 11: an upload whose answer never comes ends at its total (catches the total removed).
    #[tokio::test]
    async fn an_upload_whose_answer_never_comes_ends_at_its_total() {
        let (server, _) = setup().await;
        mount(&server, "POST", "/shares", ResponseTemplate::new(201).set_delay(std::time::Duration::from_secs(30))).await;
        mount(&server, "PUT", "/shares/k7m9xq2p", ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30))).await;
        let short = crate::api::Limits {
            connect: std::time::Duration::from_millis(300),
            read: std::time::Duration::from_millis(300),
            upload_base: std::time::Duration::from_secs(1),
            upload_bytes_per_sec: 32 * 1024,
        };
        let client = ApiClient::with_limits(server.uri(), short);
        for call in 0..2 {
            let started = std::time::Instant::now();
            let err = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                if call == 0 { client.create_share(&create_body()).await.map(|_| ()) } else { client.replace_share("k7m9xq2p", &replace_request()).await }
            })
            .await
            .expect("still waiting after 10 s")
            .unwrap_err();
            assert!(matches!(&err, ApiError::Network(e) if e.is_timeout()), "{call}: {err:?}");
            assert!(started.elapsed() >= std::time::Duration::from_millis(900), "{call}: cut before its total: {:?}", started.elapsed());
        }
    }

    #[tokio::test]
    async fn a_dead_server_is_a_network_error_on_open_and_replace_too() {
        let client = ApiClient::new("http://127.0.0.1:1");
        assert_eq!(shape(&client.open_share("k7m9xq2p", "p").await.unwrap_err()), "Network");
        let err = client.replace_share("k7m9xq2p", &replace_request()).await.unwrap_err();
        assert_eq!(shape(&err), "Network");
    }

    #[tokio::test]
    async fn a_200_that_is_not_the_expected_json_is_a_bad_answer_on_each_call() {
        let (server, client) = setup().await;
        for (verb, p) in [("GET", "/shares/k7m9xq2p/access"), ("POST", "/shares/k7m9xq2p/open"), ("POST", "/shares")] {
            mount(&server, verb, p, ResponseTemplate::new(200).set_body_string("not json")).await;
        }
        assert_eq!(shape(&client.get_share_access("k7m9xq2p").await.unwrap_err()), "BadAnswer");
        assert_eq!(shape(&client.open_share("k7m9xq2p", "p").await.unwrap_err()), "BadAnswer");
        let err = client.create_share(&create_body()).await.unwrap_err();
        assert_eq!(shape(&err), "BadAnswer");
    }

    // ── get_share_access ─────────────────────────────────────────────────

    #[tokio::test]
    async fn access_gives_the_parameters_the_expiry_and_the_flag() {
        let (server, client) = setup().await;
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(200).set_body_json(access_body())).await;

        assert_eq!(
            client.get_share_access("k7m9xq2p").await.unwrap(),
            ShareAccess {
                proof_metadata: proof_meta(),
                expires_at: Some("2099-01-01T00:00:00Z".into()),
                one_time_read: true,
                retry_after_secs: None,
            }
        );
    }

    #[tokio::test]
    async fn access_during_a_wait_carries_core_s_seconds_untouched() {
        let (server, client) = setup().await;
        let mut body = access_body();
        body["retryAfterSeconds"] = 35.into();
        body["expiresAt"] = serde_json::Value::Null;
        body["oneTimeRead"] = false.into();
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(200).set_body_json(body)).await;

        assert_eq!(
            client.get_share_access("k7m9xq2p").await.unwrap(),
            ShareAccess {
                proof_metadata: proof_meta(),
                expires_at: None,
                one_time_read: false,
                retry_after_secs: Some(35),
            }
        );
    }

    #[tokio::test]
    async fn access_without_parameters_is_a_failure_not_a_guess() {
        let (server, client) = setup().await;
        let body = serde_json::json!({"shareId": "k7m9xq2p"});
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(200).set_body_json(body)).await;

        let err = client.get_share_access("k7m9xq2p").await.unwrap_err();
        assert_eq!(shape(&err), "RequestFailed 200");
    }

    #[tokio::test]
    async fn access_404_with_one_of_cores_three_codes_is_a_missing_share() {
        for code in ["share_unavailable", "share_destroyed", "share_expired"] {
            let (server, client) = setup().await;
            let body = serde_json::json!({"statusCode": 404, "message": code});
            mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(404).set_body_json(body)).await;

            let err = client.get_share_access("k7m9xq2p").await.unwrap_err();
            assert_eq!(shape(&err), "ShareUnavailable");
        }
    }

    #[tokio::test]
    async fn every_access_404_is_a_missing_share() {
        // C2: no body, not JSON, a proxy's page, a code a future core adds, Nest's
        // own unknown-route answer, a message that is not a string.
        let bodies: [Option<serde_json::Value>; 5] = [
            None,
            Some(serde_json::json!({"message": "Cannot GET /shares/k7m9xq2p/access", "error": "Not Found", "statusCode": 404})),
            Some(serde_json::json!({"message": "share_gone_for_good"})),
            Some(serde_json::json!({"message": "Not Found: Cannot GET"})),
            Some(serde_json::json!({"message": ["Cannot GET /x"]})),
        ];
        for body in bodies {
            let (server, client) = setup().await;
            let resp = match body {
                Some(b) => ResponseTemplate::new(404).set_body_json(b),
                None => ResponseTemplate::new(404),
            };
            mount(&server, "GET", "/shares/k7m9xq2p/access", resp).await;
            assert_eq!(shape(&client.get_share_access("k7m9xq2p").await.unwrap_err()), "ShareUnavailable");
        }
        let (server, client) = setup().await;
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(404).set_body_string("<html>nope</html>")).await;
        assert_eq!(shape(&client.get_share_access("k7m9xq2p").await.unwrap_err()), "ShareUnavailable");
    }

    #[tokio::test]
    async fn access_429_too_many_misses_is_the_existing_error_with_its_wait() {
        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(429)
            .insert_header("Retry-After", "30")
            .set_body_json(serde_json::json!({"code": "too_many_misses", "retryAfterSeconds": 30}));
        mount(&server, "GET", "/shares/k7m9xq2p/access", resp).await;

        let err = client.get_share_access("k7m9xq2p").await.unwrap_err();
        assert_eq!(shape(&err), "TooManyMisses Some(30)");
    }

    #[tokio::test]
    async fn access_other_failures_are_request_failed() {
        let (server, client) = setup().await;
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(500)).await;
        let err = client.get_share_access("k7m9xq2p").await.unwrap_err();
        assert_eq!(shape(&err), "RequestFailed 500");
    }

    #[tokio::test]
    async fn access_with_no_server_is_a_network_error() {
        let err = ApiClient::new("http://127.0.0.1:1").get_share_access("k7m9xq2p").await.unwrap_err();
        assert_eq!(shape(&err), "Network");
    }

    // ── every number and field from the server is checked (C3, C4) ───────

    /// What `access_body()` reads as, with the expiry and wait a test expects.
    fn an_answer(expires_at: Option<&str>, retry_after_secs: Option<u64>) -> ShareAccess {
        ShareAccess {
            proof_metadata: proof_meta(),
            expires_at: expires_at.map(str::to_owned),
            one_time_read: true,
            retry_after_secs,
        }
    }

    async fn access_with(body: serde_json::Value) -> Result<ShareAccess, ApiError> {
        let (server, client) = setup().await;
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(200).set_body_json(body)).await;
        client.get_share_access("k7m9xq2p").await
    }

    #[tokio::test]
    async fn an_answer_missing_a_field_or_with_a_bad_one_is_a_failed_request() {
        let cases: Vec<(&str, serde_json::Value)> = {
            let mut v = Vec::new();
            let mut b = access_body();
            b["proofMetadata"].as_object_mut().unwrap().remove("kdf");
            v.push(("kdf missing", b));
            let mut b = access_body();
            b["proofMetadata"]["kdf"] = serde_json::Value::Null;
            v.push(("kdf null", b));
            let mut b = access_body();
            b["proofMetadata"] = "x".into();
            v.push(("proofMetadata not an object", b));
            let mut b = access_body();
            b.as_object_mut().unwrap().remove("oneTimeRead");
            v.push(("oneTimeRead missing", b));
            let mut b = access_body();
            b["oneTimeRead"] = "yes".into();
            v.push(("oneTimeRead not a bool", b));
            let mut b = access_body();
            b.as_object_mut().unwrap().remove("expiresAt");
            v.push(("expiresAt missing", b));
            for bad in [serde_json::json!("tomorrow"), serde_json::json!(5), serde_json::json!("2099-01-01"), serde_json::json!("2099/01/01T00:00:00Z")] {
                let mut b = access_body();
                b["expiresAt"] = bad;
                v.push(("expiresAt not a timestamp", b));
            }
            v
        };
        for (what, body) in cases {
            let err = access_with(body).await.unwrap_err();
            assert_eq!((what, shape(&err)), (what, "RequestFailed 200".to_owned()));
        }
    }

    #[tokio::test]
    async fn an_answer_with_a_valid_expiry_or_a_null_one_is_read() {
        for at in [serde_json::json!("2099-01-01T00:00:00.000Z"), serde_json::json!("2099-01-01T00:00:00+07:00")] {
            let mut b = access_body();
            b["expiresAt"] = at.clone();
            let got = access_with(b).await.unwrap();
            assert_eq!(format!("{got:?}").contains("2099-01-01T00:00:00"), true);
        }
        let mut b = access_body();
        b["expiresAt"] = serde_json::Value::Null;
        assert_eq!(access_with(b).await.unwrap(), an_answer(None, None));
    }

    #[tokio::test]
    async fn an_answer_that_is_not_the_one_shape_is_a_failed_request() {
        // H4: absent fields, a flag instead of the parameters, null, or a body
        // that is not an object. Nothing is read as "another kind of share".
        for body in [
            serde_json::json!({"shareId": "x"}),
            serde_json::json!({"gated": false}),
            serde_json::json!({"gated": null}),
            serde_json::json!({}),
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!("x"),
            serde_json::json!(7),
        ] {
            let shown = body.to_string();
            let err = access_with(body).await.unwrap_err();
            assert_eq!((shown.as_str(), shape(&err)), (shown.as_str(), "RequestFailed 200".to_owned()));
        }
    }

    #[test]
    fn wait_seconds_are_whole_finite_and_above_zero_or_none() {
        for (input, want) in [
            (serde_json::json!(5), Some(5)),
            (serde_json::json!(4.2), Some(5)),
            (serde_json::json!(0.2), Some(1)),
            (serde_json::json!(0), None),
            (serde_json::json!(-3), None),
            (serde_json::json!(-0.5), None),
            (serde_json::json!("7"), None),
            (serde_json::json!(null), None),
            (serde_json::json!(true), None),
            (serde_json::json!(1e300), None),
            (serde_json::json!(18446744073709551615u64), None),
            (serde_json::json!(86400), Some(86_400)),
        ] {
            assert_eq!((input.to_string(), wait_seconds(&input)), (input.to_string(), want));
        }
    }

    #[tokio::test]
    async fn access_rounds_up_and_drops_a_bad_wait() {
        let mut b = access_body();
        b["retryAfterSeconds"] = 2.1.into();
        assert_eq!(access_with(b).await.unwrap(), an_answer(Some("2099-01-01T00:00:00Z"), Some(3)));
        for bad in [serde_json::json!(0), serde_json::json!("9"), serde_json::json!(-1)] {
            let mut b = access_body();
            b["retryAfterSeconds"] = bad;
            assert_eq!(access_with(b).await.unwrap(), an_answer(Some("2099-01-01T00:00:00Z"), None));
        }
    }

    #[tokio::test]
    async fn a_401_or_429_with_a_bad_wait_in_the_body_has_no_seconds_or_uses_the_header() {
        for (status, code, want) in [(401u16, "wrong_password", "WrongProof"), (429, "retry_later", "RetryLater")] {
            for bad in [serde_json::json!(0), serde_json::json!("9"), serde_json::json!(-4), serde_json::json!(1e300)] {
                let (server, client) = setup().await;
                let resp = ResponseTemplate::new(status).set_body_json(serde_json::json!({"code": code, "retryAfterSeconds": bad}));
                mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;
                let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
                assert_eq!(shape(&err), format!("{want} None"));
            }
            let (server, client) = setup().await;
            let resp = ResponseTemplate::new(status).set_body_json(serde_json::json!({"code": code, "retryAfterSeconds": 1.5}));
            mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;
            let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
            assert_eq!(shape(&err), format!("{want} Some(2)"));
        }
    }

    #[tokio::test]
    async fn an_expires_at_that_is_not_a_whole_bounded_timestamp_is_a_failed_request() {
        // H4: task 120 prints this string before the password prompt.
        let long_fraction = format!("2099-01-01T00:00:00.{}Z", "1".repeat(20));
        let cases = [
            "2099-01-01T00:00:00\u{1b}[2J\nPassword accepted",
            "2099-01-01T00:00:00Z\nPassword accepted",
            "2099-01-01T00:00:00Z trailing",
            "2099-01-01T00:00:00Z\u{1b}[2J",
            "2099-01-01 00:00:00Z",
            "2099-01-01X00:00:00Z",
            "2099-01-01T00:00:00",
            "2099-01-01T00:00:00.Z",
            "2099-01-01T00:00:00.12",
            "2099-01-01T00:00:00+0700",
            "2099-01-01T00:00:00+07:0x",
            "2099-01-01T00:00:00*07:00",
            "2099-01-01T00:00:00+07;00",
            "2099-01-01T00:00:00ZZ",
            "209a-01-01T00:00:00Z",
            "2099-01-01T00:00:00.123456789+07:00xx",
            long_fraction.as_str(),
        ];
        for at in cases {
            let mut b = access_body();
            b["expiresAt"] = at.into();
            let err = access_with(b).await.unwrap_err();
            assert_eq!((at, shape(&err)), (at, "RequestFailed 200".to_owned()));
        }
    }

    #[tokio::test]
    async fn the_timestamps_core_sends_are_read_whole() {
        for at in [
            "2099-01-01T00:00:00Z",
            "2099-01-01T00:00:00.1Z",
            "2099-01-01T00:00:00.123Z",
            "2099-01-01T00:00:00-05:30",
            "2099-01-01T00:00:00.123456789+07:00", // 35 bytes, the longest accepted
        ] {
            let mut b = access_body();
            b["expiresAt"] = at.into();
            assert_eq!(access_with(b).await.unwrap(), an_answer(Some(at), None), "{at}");
        }
    }

    #[tokio::test]
    async fn a_share_id_that_needs_encoding_is_percent_encoded_in_each_path() {
        // H5: the ID is data, not path syntax.
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(access_body()))
            .mount(&server)
            .await;
        Mock::given(method("POST")).respond_with(ResponseTemplate::new(401)).mount(&server).await;
        Mock::given(method("PUT")).respond_with(ResponseTemplate::new(200)).mount(&server).await;

        let id = "a b/c?d#e";
        client.get_share_access(id).await.unwrap();
        let _ = client.open_share(id, "p").await;
        client.replace_share(id, &replace_request()).await.unwrap();

        let paths: Vec<String> = server.received_requests().await.unwrap().iter().map(|r| r.url.path().to_owned()).collect();
        assert_eq!(
            paths,
            [
                "/shares/a%20b%2Fc%3Fd%23e/access",
                "/shares/a%20b%2Fc%3Fd%23e/open",
                "/shares/a%20b%2Fc%3Fd%23e"
            ]
        );
    }

    // ── open_share ───────────────────────────────────────────────────────

    fn opened_body() -> serde_json::Value {
        serde_json::json!({
            "encryptedPayload": "Y2lwaGVy",
            "encryptionMetadata": {
                "algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": 250000,
                "salt": "c2FsdHNhbHRzYWx0c2FsdA==", "iv": "aXZpdml2aXZpdml2"
            },
            "contentType": "file",
            "fileMetadata": {"filename": "a.txt", "mimeType": "text/plain", "size": 5, "extension": "txt"},
            "oneTimeRead": true
        })
    }

    #[tokio::test]
    async fn open_with_the_right_proof_gives_the_five_fields() {
        let (server, client) = setup().await;
        mount(&server, "POST", "/shares/k7m9xq2p/open", ResponseTemplate::new(200).set_body_json(opened_body())).await;

        let opened = client.open_share("k7m9xq2p", "the-proof").await.unwrap();
        assert_eq!(opened.encrypted_payload, "Y2lwaGVy");
        assert_eq!(opened.encryption_metadata.iterations, 250_000);
        assert_eq!(opened.content_type, "file");
        assert_eq!(opened.file_metadata.unwrap().filename, "a.txt");
        assert!(opened.one_time_read);
        assert_eq!(bodies(&server).await, vec![serde_json::json!({"proof": "the-proof"})]);
    }

    #[tokio::test]
    async fn open_ignores_a_field_it_does_not_read_and_accepts_no_file_metadata() {
        let (server, client) = setup().await;
        let mut body = opened_body();
        body["extra"] = "abc".into();
        body["fileMetadata"] = serde_json::Value::Null;
        body["contentType"] = "text".into();
        mount(&server, "POST", "/shares/k7m9xq2p/open", ResponseTemplate::new(200).set_body_json(body)).await;

        let opened = client.open_share("k7m9xq2p", "p").await.unwrap();
        assert!(opened.file_metadata.is_none());
    }

    #[tokio::test]
    async fn open_401_wrong_password_carries_the_seconds_in_the_body() {
        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(401)
            .set_body_json(serde_json::json!({"code": "wrong_password", "retryAfterSeconds": 5}));
        mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;

        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "WrongProof Some(5)");
        assert_eq!(err.to_string(), "Wrong password. Try again in 5 seconds.");
    }

    #[tokio::test]
    async fn open_401_without_seconds_says_only_wrong_password() {
        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(401).set_body_json(serde_json::json!({"code": "wrong_password"}));
        mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;

        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "WrongProof None");
        assert_eq!(err.to_string(), "Wrong password.");
    }

    #[tokio::test]
    async fn open_401_without_seconds_in_the_body_takes_them_from_the_retry_after_header() {
        // H5: the header is a fallback for the body, as on the 429.
        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(401)
            .insert_header("Retry-After", "12")
            .set_body_json(serde_json::json!({"code": "wrong_password"}));
        mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;

        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "WrongProof Some(12)");
        assert_eq!(err.to_string(), "Wrong password. Try again in 12 seconds.");
    }

    #[tokio::test]
    async fn open_429_retry_later_reads_the_body_seconds_before_the_header() {
        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(429)
            .insert_header("Retry-After", "99")
            .set_body_json(serde_json::json!({"code": "retry_later", "retryAfterSeconds": 42}));
        mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;

        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "RetryLater Some(42)");
        assert_eq!(err.to_string(), "Too many wrong passwords. Try again in 42 seconds.");
    }

    #[tokio::test]
    async fn open_429_retry_later_falls_back_to_the_header_then_to_nothing() {
        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(429)
            .insert_header("Retry-After", "99")
            .set_body_json(serde_json::json!({"code": "retry_later"}));
        mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;
        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "RetryLater Some(99)");

        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "retry_later"}));
        mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;
        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "RetryLater None");
        assert_eq!(err.to_string(), "Too many wrong passwords. Try again later.");
    }

    #[tokio::test]
    async fn open_429_too_many_misses_is_still_the_lookup_error() {
        let (server, client) = setup().await;
        let resp = ResponseTemplate::new(429)
            .insert_header("Retry-After", "30")
            .set_body_json(serde_json::json!({"code": "too_many_misses", "retryAfterSeconds": 30}));
        mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;

        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "TooManyMisses Some(30)");
    }

    #[tokio::test]
    async fn open_401_or_429_with_another_code_or_no_body_is_request_failed() {
        for (status, body) in [
            (401, Some(serde_json::json!({"code": "retry_later"}))),
            (401, Some(serde_json::json!({"code": "other"}))),
            (401, None),
            (429, Some(serde_json::json!({"code": "wrong_password"}))),
            (429, None),
        ] {
            let (server, client) = setup().await;
            let resp = match &body {
                Some(b) => ResponseTemplate::new(status).set_body_json(b),
                None => ResponseTemplate::new(status),
            };
            mount(&server, "POST", "/shares/k7m9xq2p/open", resp).await;
            let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
            assert_eq!((status, shape(&err)), (status, format!("RequestFailed {status}")));
        }
    }

    #[tokio::test]
    async fn open_404_is_a_missing_share_and_500_is_request_failed() {
        let (server, client) = setup().await;
        mount(&server, "POST", "/shares/k7m9xq2p/open", ResponseTemplate::new(404)).await;
        assert_eq!(shape(&client.open_share("k7m9xq2p", "p").await.unwrap_err()), "ShareUnavailable");

        let (server, client) = setup().await;
        mount(&server, "POST", "/shares/k7m9xq2p/open", ResponseTemplate::new(500)).await;
        let err = client.open_share("k7m9xq2p", "p").await.unwrap_err();
        assert_eq!(shape(&err), "RequestFailed 500");
    }

    // ── create_share ───────────────────────────────────────────────

    #[tokio::test]
    async fn a_create_sends_exactly_the_one_kind_body_in_one_request() {
        let (server, client) = setup().await;
        mount(&server, "POST", "/shares", ResponseTemplate::new(200).set_body_json(created())).await;

        let resp = client.create_share(&create_body()).await.unwrap();

        assert_eq!(resp.share_id.as_deref(), Some("k7m9xq2p"));
        assert_eq!(
            bodies(&server).await,
            vec![serde_json::json!({
                "shareId": "k7m9xq2p",
                "contentType": "text",
                "encryptedPayload": "Y2lwaGVy",
                "encryptionMetadata": {
                    "algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": 250000,
                    "salt": "c2FsdHNhbHRzYWx0c2FsdA==", "iv": "aXZpdml2aXZpdml2"
                },
                "oneTimeRead": false,
                "expiresAt": "2099-01-01T00:00:00Z",
                "passwordProof": "ab".repeat(32),
                "proofMetadata": {"salt": SALT, "iterations": 250000, "kdf": "PBKDF2"}
            })]
        );
    }

    #[tokio::test]
    async fn a_create_with_no_expiry_and_a_file_sends_those_keys_and_no_removed_field() {
        let (server, client) = setup().await;
        mount(&server, "POST", "/shares", ResponseTemplate::new(200).set_body_json(created())).await;
        let mut req = create_body();
        req.expires_at = None;
        req.no_expiry = Some(true);
        req.file_metadata =
            Some(FileMetadata { filename: "a.txt".into(), mime_type: "text/plain".into(), size: 5, extension: "txt".into() });

        client.create_share(&req).await.unwrap();
        let sent = &bodies(&server).await[0];
        assert_eq!(sent["noExpiry"], true);
        assert!(sent.get("expiresAt").is_none());
        assert_eq!(sent["fileMetadata"]["filename"], "a.txt");
        for key in ["gated", "challengePlaintext", "encryptedChallenge", "challengeMetadata", "contentChecksum"] {
            assert!(sent.get(key).is_none(), "{key}");
        }
    }

    #[tokio::test]
    async fn a_create_that_fails_surfaces_after_exactly_one_request_whatever_the_answer_says() {
        // The words of a core that refuses unknown fields included: a 400 is a refusal, never a retry.
        let refusal_words = serde_json::json!({
            "statusCode": 400,
            "message": ["property gated should not exist", "property passwordProof should not exist"],
            "error": "Bad Request"
        });
        let cases: Vec<(u16, Option<serde_json::Value>)> = vec![
            (400, Some(refusal_words.clone())),
            (400, Some(serde_json::json!({"message": "property gated should not exist"}))),
            (400, Some(serde_json::json!({"message": "Shares without an expiry are not allowed on this server."}))),
            // A 400 that names `shareId` is a client bug, never the no-expiry refusal (task 191).
            (400, Some(serde_json::json!({"message": ["shareId must match /^[0-9a-hjkmnp-tv-z]+$/ regular expression"]}))),
            (400, Some(serde_json::json!({"message": 7}))),
            (400, None),
            (403, Some(refusal_words)),
            (401, None),
            (404, None),
            (409, None),
            (409, Some(serde_json::json!({"code": "something_else"}))),
            (409, Some(serde_json::json!({"statusCode": 409, "message": "share_id_taken"}))),
            (429, None),
            (429, Some(serde_json::json!({"code": "too_many_misses", "retryAfterSeconds": 30}))),
            (500, None),
        ];
        for (status, body) in cases {
            let (server, client) = setup().await;
            let resp = match &body {
                Some(b) => ResponseTemplate::new(status).set_body_json(b),
                None => ResponseTemplate::new(status),
            };
            Mock::given(method("POST")).and(path("/shares")).respond_with(resp).expect(1).mount(&server).await;

            let err = client.create_share(&create_body()).await.unwrap_err();

            assert_eq!((status, shape(&err)), (status, format!("RequestFailed {status}")));
            assert_eq!(bodies(&server).await.len(), 1, "{status}: no second request");
        }
    }

    #[tokio::test]
    async fn a_400_naming_the_no_expiry_setting_is_that_refusal_whether_core_sends_a_string_or_a_list() {
        for body in [
            serde_json::json!({"message": "no-expiry shares are disabled on this server (SERVER_SHARE_ALLOW_NO_EXPIRY)."}),
            serde_json::json!({"message": ["noExpiry is wrong", "no-expiry shares are disabled (SERVER_SHARE_ALLOW_NO_EXPIRY)."]}),
        ] {
            let (server, client) = setup().await;
            mount(&server, "POST", "/shares", ResponseTemplate::new(400).set_body_json(body)).await;
            let err = client.create_share(&create_body()).await.unwrap_err();
            assert_eq!(shape(&err), "NoExpiryRefused");
            assert_eq!(err.to_string(), "This server does not allow no-expiry shares.");
            assert_eq!(bodies(&server).await.len(), 1);
        }
    }

    #[tokio::test]
    async fn a_409_with_the_code_share_id_taken_is_a_taken_id() {
        let (server, client) = setup().await;
        mount(&server, "POST", "/shares", ResponseTemplate::new(409).set_body_json(serde_json::json!({"code": "share_id_taken"}))).await;
        assert_eq!(shape(&client.create_share(&create_body()).await.unwrap_err()), "ShareIdTaken");
        assert_eq!(bodies(&server).await.len(), 1, "the API call never retries; the creator decides");
    }

    #[tokio::test]
    async fn a_429_too_many_creates_carries_the_wait_from_the_body_else_from_retry_after() {
        for (resp, want) in [
            (ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "too_many_creates", "retryAfterSeconds": 601})), "TooManyCreates Some(601)"),
            (ResponseTemplate::new(429).insert_header("Retry-After", "120").set_body_json(serde_json::json!({"code": "too_many_creates"})), "TooManyCreates Some(120)"),
            (ResponseTemplate::new(429).insert_header("Retry-After", "99").set_body_json(serde_json::json!({"code": "too_many_creates", "retryAfterSeconds": 30})), "TooManyCreates Some(30)"),
            (ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "too_many_creates"})), "TooManyCreates None"),
        ] {
            let (server, client) = setup().await;
            mount(&server, "POST", "/shares", resp).await;
            assert_eq!(shape(&client.create_share(&create_body()).await.unwrap_err()), want);
            assert_eq!(bodies(&server).await.len(), 1);
        }
    }

    #[tokio::test]
    async fn an_answer_with_fields_missing_decodes_so_the_creator_can_refuse_it_by_its_own_check() {
        let (server, client) = setup().await;
        mount(&server, "POST", "/shares", ResponseTemplate::new(201).set_body_json(serde_json::json!({}))).await;
        let answer = client.create_share(&create_body()).await.unwrap();
        assert_eq!((answer.share_id, answer.share_url, answer.owner_code), (None, None, None));
    }

    #[tokio::test]
    async fn a_network_error_on_a_create_does_not_retry() {
        let err = ApiClient::new("http://127.0.0.1:1").create_share(&create_body()).await.unwrap_err();
        assert_eq!(shape(&err), "Network");
    }

    // ── replace_share ──────────────────────────────────────────────

    fn replace_request() -> ReplaceShareBody {
        ReplaceShareBody {
            owner_code: "oc1".into(),
            content_type: "text".into(),
            encrypted_payload: "Y2lwaGVy".into(),
            encryption_metadata: enc_meta(),
            file_metadata: None,
            password_proof: "cd".repeat(32),
            proof_metadata: proof_meta(),
        }
    }

    #[tokio::test]
    async fn a_replace_sends_the_proof_and_nothing_else() {
        let (server, client) = setup().await;
        mount(&server, "PUT", "/shares/k7m9xq2p", ResponseTemplate::new(200)).await;

        client.replace_share("k7m9xq2p", &replace_request()).await.unwrap();

        assert_eq!(
            bodies(&server).await,
            vec![serde_json::json!({
                "ownerCode": "oc1",
                "contentType": "text",
                "encryptedPayload": "Y2lwaGVy",
                "encryptionMetadata": {
                    "algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": 250000,
                    "salt": "c2FsdHNhbHRzYWx0c2FsdA==", "iv": "aXZpdml2aXZpdml2"
                },
                "passwordProof": "cd".repeat(32),
                "proofMetadata": {"salt": SALT, "iterations": 250000, "kdf": "PBKDF2"}
            })]
        );
    }

    #[tokio::test]
    async fn a_replace_maps_its_failures_and_asks_once() {
        for (status, missing) in [(404u16, true), (403, false), (500, false)] {
            let (server, client) = setup().await;
            mount(&server, "PUT", "/shares/k7m9xq2p", ResponseTemplate::new(status)).await;
            let err = client.replace_share("k7m9xq2p", &replace_request()).await.unwrap_err();
            if missing {
                assert_eq!(shape(&err), "ShareUnavailable");
            } else {
                assert_eq!((status, shape(&err)), (status, format!("RequestFailed {status}")));
            }
            assert_eq!(bodies(&server).await.len(), 1, "no fallback");
        }
    }

    /// Row 18 (a), task 248: core's own 403 body ("Invalid owner code.") on a replace is the owner-code
    /// sentence; a 403 with no body or another body stays the generic failure.
    #[tokio::test]
    async fn a_replace_403_with_cores_owner_code_body_is_the_owner_code_sentence() {
        let (server, client) = setup().await;
        let core = ResponseTemplate::new(403).set_body_json(serde_json::json!({"statusCode": 403, "message": "Invalid owner code."}));
        mount(&server, "PUT", "/shares/k7m9xq2p", core).await;
        let err = client.replace_share("k7m9xq2p", &replace_request()).await.unwrap_err();
        assert_eq!(err.to_string(), "Invalid owner code. Check the code printed when the share was created.");
        assert_eq!(shape(&err), "OwnerCodeRefused");

        for body in [ResponseTemplate::new(403), ResponseTemplate::new(403).set_body_string("<html>no</html>")] {
            let (server, client) = setup().await;
            mount(&server, "PUT", "/shares/k7m9xq2p", body).await;
            let err = client.replace_share("k7m9xq2p", &replace_request()).await.unwrap_err();
            assert_eq!(shape(&err), "RequestFailed 403");
        }
    }

    // ── verify_owner is the owner view ───────────────────────────────────

    #[tokio::test]
    async fn verify_owner_reads_the_owner_view_and_ignores_a_stray_field() {
        for field in [Some("stray"), None] {
            let (server, client) = setup().await;
            let mut body = serde_json::json!({
                "shareId": "k7m9xq2p", "contentType": "text", "oneTimeRead": false,
                "expiresAt": null, "createdAt": "2026-11-21T00:00:00Z"
            });
            if let Some(f) = field {
                body[f] = true.into();
            }
            mount(&server, "POST", "/shares/manage/verify", ResponseTemplate::new(200).set_body_json(body)).await;
            assert_eq!(client.verify_owner("k7m9xq2p", "oc").await.unwrap().share_id, "k7m9xq2p");
        }
    }

    // ── the leak canary ──────────────────────────────────────────────────

    #[tokio::test]
    async fn the_password_proof_and_derived_value_leak_nowhere_over_the_whole_flow() {
        const PASSWORD: &str = "canary-password-4f9a";
        const WRONG: &str = "canary-wrong-77c1";
        // H1: everything the code under test hands to the logger, at any verbosity.
        let _normal = crate::commands::log::hold_normal_mode();
        let _ = crate::commands::log::take_captured();
        let (server, client) = setup().await;

        // create: made proof -> request body -> POST /shares
        let made = create_share_proof(PASSWORD);
        let derived = {
            let mut out = [0u8; 32];
            let salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &made.proof_metadata.salt).unwrap();
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(PASSWORD.as_bytes(), &salt, 250_000, &mut out);
            out.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        let wrong_proof = derive_share_proof(WRONG, &made.proof_metadata).unwrap();
        let right_proof = derive_share_proof(PASSWORD, &made.proof_metadata).unwrap();
        assert_eq!(right_proof, made.password_proof);

        mount(&server, "POST", "/shares", ResponseTemplate::new(200).set_body_json(created())).await;
        let access = serde_json::json!({
            "shareId": "k7m9xq2p", "oneTimeRead": false, "expiresAt": null,
            "proofMetadata": serde_json::to_value(&made.proof_metadata).unwrap()
        });
        mount(&server, "GET", "/shares/k7m9xq2p/access", ResponseTemplate::new(200).set_body_json(access)).await;
        Mock::given(method("POST"))
            .and(path("/shares/k7m9xq2p/open"))
            .and(body_partial_json(serde_json::json!({"proof": wrong_proof})))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({"code": "wrong_password", "retryAfterSeconds": 5})))
            .mount(&server)
            .await;
        mount(&server, "POST", "/shares/k7m9xq2p/open", ResponseTemplate::new(200).set_body_json(opened_body())).await;

        let mut req = create_body();
        req.password_proof = made.password_proof.clone();
        req.proof_metadata = made.proof_metadata.clone();
        let mut shown = vec![format!("{made:?}")];
        let create = client.create_share(&req).await;
        shown.push(format!("{create:?}"));
        let access = client.get_share_access("k7m9xq2p").await;
        shown.push(format!("{access:?}"));
        let wrong = client.open_share("k7m9xq2p", &wrong_proof).await.unwrap_err();
        shown.push(format!("{wrong} {wrong:?}"));
        let right = client.open_share("k7m9xq2p", &right_proof).await;
        shown.push(format!("{right:?}"));
        assert_eq!(shape(&wrong), "WrongProof Some(5)");

        for text in &shown {
            for secret in [PASSWORD, WRONG, right_proof.as_str(), wrong_proof.as_str(), derived.as_str()] {
                assert!(!text.contains(secret), "leaked {secret} in {text}");
            }
        }
        // What was sent: the password and derived nowhere; each proof only in
        // the body of POST /shares (the right one) or POST …/open.
        let requests: Vec<Request> = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 4);
        for r in &requests {
            let body = String::from_utf8_lossy(&r.body).into_owned();
            let head = format!("{} {:?}", r.url, r.headers);
            for secret in [PASSWORD, WRONG, derived.as_str()] {
                assert!(!body.contains(secret) && !head.contains(secret), "leaked in {} {}", r.method, r.url);
            }
            for proof in [right_proof.as_str(), wrong_proof.as_str()] {
                assert!(!head.contains(proof), "a proof in a URL or header");
                let allowed = r.method.as_str() == "POST" && (r.url.path() == "/shares" || r.url.path().ends_with("/open"));
                assert!(allowed || !body.contains(proof), "a proof in {} {}", r.method, r.url);
            }
        }

        // A refused create (a 400 with core's own words included) is one request and
        // leaks nothing either, and the logger was handed no secret.
        let (refusing, refused_client) = setup().await;
        mount(&refusing, "POST", "/shares", ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "message": ["property gated should not exist"]
        }))).await;
        let refused = refused_client.create_share(&req).await;
        assert_eq!(refusing.received_requests().await.unwrap().len(), 1);
        shown.push(format!("{refused:?}"));
        let logged = crate::commands::log::take_captured();
        for line in logged.iter().chain(&shown) {
            for secret in [PASSWORD, WRONG, right_proof.as_str(), wrong_proof.as_str(), derived.as_str()] {
                assert!(!line.contains(secret), "leaked {secret} in {line}");
            }
        }
    }
}
