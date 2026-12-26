use std::path::Path;

use anyhow::{bail, Result};

use crate::api::{ApiClient, FileMetadata};
use crate::api_share::ReplaceShareBody;
use crate::crypto::encrypt_bytes;
use crate::share_proof::create_share_proof;

use super::{file_extension, SUPPORTED_EXTENSIONS};

const MIN_PASSWORD_LEN: usize = 3;
const MAX_TEXT_LENGTH: usize = 100_000;

fn server_url(server: Option<&str>) -> Result<String> {
    server
        .map(str::to_owned)
        .or_else(|| std::env::var("CLI_APPS_CORE_URL").ok())
        .or_else(|| option_env!("CLI_APPS_CORE_URL").map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("CLI_APPS_CORE_URL environment variable is not set"))
}

/// The share an owner code is for, and the owner code itself. Task 191 (contract §4): the ID is the
/// **canonical share ID** of the code's text before its first `@`; verify, replace and delete go to
/// that ID, and a replace seals it (never an ID from a core answer). Text that is no valid share ID
/// is a share that does not exist, with no request. The owner code is sent exactly as given: core
/// hashes it as received, so a respelled one is refused by core as it always was.
fn parse_owner_code(owner_code: &str) -> Result<(String, &str)> {
    let at_pos = owner_code
        .find('@')
        .ok_or_else(|| anyhow::anyhow!("Invalid owner code format. Expected: <shareId>@<secret>"))?;
    let typed = &owner_code[..at_pos];
    if typed.is_empty() {
        bail!("Invalid owner code: empty share ID");
    }
    let share_id = crate::ids::canonical_share_id(typed).ok_or(crate::api::ApiError::ShareUnavailable)?;
    Ok((share_id, owner_code))
}

pub async fn run(
    owner_code: impl Into<String>,
    action: impl Into<String>,
    content: Option<String>,
    password: Option<String>,
    content_type_flag: impl Into<String>,
    server: Option<String>,
    output: &mut dyn FnMut(&str),
) -> Result<()> {
    let owner_code = owner_code.into();
    let action = action.into();
    let content_type_flag = content_type_flag.into();
    let _ = output; // status now routed through the leveled logger

    let (share_id, full_owner_code) = parse_owner_code(&owner_code)?;
    let share_id = share_id.as_str();

    let client = ApiClient::new(server_url(server.as_deref())?);

    match action.as_str() {
        "replace" => {
            let content = content.ok_or_else(|| anyhow::anyhow!("--replace requires content"))?;
            let password = password.ok_or_else(|| anyhow::anyhow!("--replace requires a password (-p)"))?;

            if password.chars().count() < MIN_PASSWORD_LEN {
                bail!("Password must be at least {MIN_PASSWORD_LEN} characters.");
            }

            // Resolve content type
            let new_content_type = resolve_content_type(&content_type_flag);

            // Task 165: a replace is a sender, so a file name whose sealed header would be
            // over the envelope's limit is refused before any request, as `share` does.
            if new_content_type == "file" {
                let name = Path::new(&content).file_name().unwrap_or_default().to_string_lossy().into_owned();
                crate::envelope::check_fits(&crate::envelope::Kind::of_upload("file", Some((&name, "application/octet-stream"))), share_id)?;
            }

            // Verify ownership first
            super::log::event("Verifying ownership…");
            let info = client.verify_owner(share_id, full_owner_code).await.map_err(super::with_conn_hint)?;

            // Validate type matches original
            if new_content_type != info.content_type {
                bail!(
                    "Content type mismatch: share is '{}' but replacement is '{}'. Cannot change type.",
                    crate::transfer::engine::escape_name(&info.content_type),
                    new_content_type
                );
            }

            // Backend-driven size limit (task 056): same source as `share` —
            // GET /shares/config, falling back to the compiled-in constant.
            let server_limit = super::share::fetch_server_limit(&client).await;

            // Validate and read content
            let (bytes, file_metadata) = read_content(&content, new_content_type, server_limit)?;

            // Encrypt the envelope (task 165): the type and, for a file, the name and
            // MIME type are sealed inside the content, as `share` does.
            let sealed_file = file_metadata.as_ref().map(|fm| (fm.filename.as_str(), fm.mime_type.as_str()));
            // The header was checked before the first request (the same name and limit), so `build`
            // cannot refuse it here: no test can reach a refusal at this step.
            // Task 191: it is sealed for the canonical ID of the owner code, never the ID in the verify answer.
            let plaintext = crate::envelope::build(&crate::envelope::Kind::of_upload(new_content_type, sealed_file), share_id, &bytes)
                .expect("the header fit when it was checked before the first request");
            let result = encrypt_bytes(&plaintext, &password);

            // Replace: a new proof of the password, one request.
            super::log::event("Replacing share content…");
            let proof = create_share_proof(&password);
            client
                .replace_share(
                    share_id,
                    &ReplaceShareBody {
                        owner_code: full_owner_code.to_owned(),
                        content_type: new_content_type.into(),
                        encrypted_payload: result.encrypted_payload,
                        encryption_metadata: result.encryption_metadata,
                        file_metadata,
                        password_proof: proof.password_proof,
                        proof_metadata: proof.proof_metadata,
                    },
                )
                .await?;

            super::display::status("Share content replaced successfully.");
        }
        "destroy" => {
            super::log::event("Verifying ownership…");
            client.verify_owner(share_id, full_owner_code).await.map_err(super::with_conn_hint)?;

            super::log::event("Destroying share…");
            client.destroy_share(share_id, full_owner_code).await?;

            super::display::status("Share destroyed.");
        }
        _ => {
            bail!("Unknown action: '{action}'. Use --replace or --destroy.");
        }
    }

    Ok(())
}

fn resolve_content_type(flag: &str) -> &'static str {
    match flag {
        "pwd" => "password",
        "file" => "file",
        _ => "text",
    }
}

fn read_content(
    content: &str,
    content_type: &str,
    max_bytes: u64,
) -> Result<(Vec<u8>, Option<FileMetadata>)> {
    if content_type == "file" {
        let p = Path::new(content);
        if !p.exists() {
            bail!("File not found: {content}");
        }
        let bytes = std::fs::read(p)?;
        let filename = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let extension = file_extension(&filename);
        // Empty extension = an extensionless file (Dockerfile, Makefile, …) — allowed.
        if !extension.is_empty() && !SUPPORTED_EXTENSIONS.contains(&extension.as_str()) {
            bail!("Unsupported file extension: {extension}");
        }
        // `max_bytes` is the backend-driven limit (task 056), already resolved
        // by the caller via fetch_server_limit.
        if bytes.len() as u64 > max_bytes {
            bail!("File exceeds the server upload limit ({}).", super::format_limit(max_bytes));
        }
        Ok((
            bytes.clone(),
            Some(FileMetadata {
                size: bytes.len() as u64,
                mime_type: "application/octet-stream".into(),
                extension,
                filename,
            }),
        ))
    } else {
        if content.trim().is_empty() {
            bail!("Content cannot be empty.");
        }
        if content.chars().count() > MAX_TEXT_LENGTH {
            bail!("Text must be {MAX_TEXT_LENGTH} characters or fewer.");
        }
        Ok((content.as_bytes().to_vec(), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn setup() -> (MockServer, String) {
        let server = MockServer::start().await;
        let uri = server.uri();
        (server, uri)
    }

    fn mock_verify_response() -> serde_json::Value {
        serde_json::json!({
            "shareId": "testshare123",
            "contentType": "text",
            "oneTimeRead": false,
            "expiresAt": "2026-07-01T00:00:00.000Z",
            "createdAt": "2026-06-20T00:00:00.000Z"
        })
    }

    /// 078 serializer contract: a never-expiring share verifies with
    /// `expiresAt: null` (task 081 regression: this decode must not fail).
    fn mock_verify_response_no_expiry() -> serde_json::Value {
        serde_json::json!({
            "shareId": "testshare123",
            "contentType": "text",
            "oneTimeRead": false,
            "expiresAt": null,
            "createdAt": "2026-06-20T00:00:00.000Z"
        })
    }

    #[tokio::test]
    async fn replace_text_share() {
        let (server, uri) = setup().await;

        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response()))
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .and(path("/shares/testshare123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response()))
            .mount(&server)
            .await;

        let result = run(
            "testshare123@ownersecret",
            "replace",
            Some("new secret content".into()),
            Some("hunter2".into()),
            "txt",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn replace_file_uses_server_config_limit() {
        // Task 056: /shares/config advertises a 1 KB limit → a 2 KB replacement
        // file is rejected with the dynamic limit in the message; nothing is PUT.
        use std::io::Write;
        let (server, uri) = setup().await;

        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "maxBytes": 1024,
                "maxTtlDays": 7
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "shareId": "testshare123",
                "contentType": "file",
                "oneTimeRead": false,
                "expiresAt": "2026-07-01T00:00:00.000Z",
                "createdAt": "2026-06-20T00:00:00.000Z"
            })))
            .mount(&server)
            .await;

        let mut tmp = tempfile::NamedTempFile::with_suffix(".txt").unwrap();
        tmp.write_all(&vec![b'x'; 2048]).unwrap();
        let tmp_path = tmp.path().to_str().unwrap().to_owned();

        let err = run(
            "testshare123@ownersecret",
            "replace",
            Some(tmp_path),
            Some("hunter2".into()),
            "file",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("1 KB"), "expected dynamic limit in error, got: {err}");
    }

    // The interactive destroy confirmation prompt and the non-TTY guard live in
    // `main.rs` (they gate the call to `run`), so they cannot be unit-tested here:
    // `run` is reached only after confirmation passes (or --yes bypasses it). This
    // test exercises that post-confirmation path — destroy verifies ownership then
    // calls DELETE, which is exactly the `--yes` / confirmed flow. The non-TTY
    // refusal and the interactive prompt are covered by the leader's manual check
    // and the e2e specs (s1-5 1.5.5/1.5.7, s4 4.30).
    #[tokio::test]
    async fn destroy_share() {
        let (server, uri) = setup().await;

        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response()))
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/shares/testshare123"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let result = run(
            "testshare123@ownersecret",
            "destroy",
            None,
            None,
            "txt",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_ok());
    }

    // Task 081 regression: before `VerifyOwnerResponse.expires_at` became
    // Option, this flow died at decode time with "error decoding response
    // body" — an owner could not destroy a no-expiry share from the CLI.
    #[tokio::test]
    async fn destroy_no_expiry_share() {
        let (server, uri) = setup().await;

        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(mock_verify_response_no_expiry()),
            )
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/shares/testshare123"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let result = run(
            "testshare123@ownersecret",
            "destroy",
            None,
            None,
            "txt",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_ok(), "destroy must work on a no-expiry share: {result:?}");
    }

    // Same 081 decode path on the other affected subcommand: replace.
    #[tokio::test]
    async fn replace_no_expiry_share() {
        let (server, uri) = setup().await;

        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(mock_verify_response_no_expiry()),
            )
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .and(path("/shares/testshare123"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(mock_verify_response_no_expiry()),
            )
            .mount(&server)
            .await;

        let result = run(
            "testshare123@ownersecret",
            "replace",
            Some("new secret content".into()),
            Some("hunter2".into()),
            "txt",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_ok(), "replace must work on a no-expiry share: {result:?}");
    }

    #[tokio::test]
    async fn wrong_owner_code_errors() {
        let (server, uri) = setup().await;

        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "message": "Invalid owner code."
            })))
            .mount(&server)
            .await;

        let result = run(
            "testshare123@wrongcode",
            "destroy",
            None,
            None,
            "txt",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn replace_type_mismatch_errors() {
        let (server, uri) = setup().await;

        // Server says it's a file share
        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "shareId": "testshare123",
                    "contentType": "file",
                    "oneTimeRead": false,
                    "expiresAt": "2026-07-01T00:00:00.000Z",
                    "createdAt": "2026-06-20T00:00:00.000Z"
                })),
            )
            .mount(&server)
            .await;

        // User tries to replace with text
        let result = run(
            "testshare123@ownersecret",
            "replace",
            Some("new text".into()),
            Some("hunter2".into()),
            "txt",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert_eq!(
            err,
            "Content type mismatch: share is 'file' but replacement is 'text'. Cannot change type."
        );
    }

    /// Row 17: core's `contentType` is printed through `escape_name`.
    #[tokio::test]
    async fn a_hostile_content_type_from_core_is_escaped_in_the_mismatch_error() {
        let (server, uri) = setup().await;
        Mock::given(method("POST"))
            .and(path("/shares/manage/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "shareId": "testshare123",
                "contentType": "text\u{1b}[2J\u{202e}",
                "oneTimeRead": false,
                "expiresAt": "2026-07-01T00:00:00.000Z",
                "createdAt": "2026-06-20T00:00:00.000Z"
            })))
            .mount(&server)
            .await;
        let err = run(
            "testshare123@ownersecret",
            "replace",
            Some("new text".into()),
            Some("hunter2".into()),
            "pwd",
            Some(uri),
            &mut crate::commands::log::result,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(!err.contains('\u{1b}') && !err.contains('\u{202e}'), "{err:?}");
        assert!(err.contains("\\u{1b}"), "{err}");
    }

    #[tokio::test]
    async fn invalid_owner_code_format() {
        let result = run(
            "no-at-sign",
            "destroy",
            None,
            None,
            "txt",
            Some("http://localhost:1".into()),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Invalid owner code"));
    }

    #[tokio::test]
    async fn replace_missing_password_errors() {
        let result = run(
            "testshare123@secret",
            "replace",
            Some("content".into()),
            None,
            "txt",
            Some("http://localhost:1".into()),
            &mut crate::commands::log::result,
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("password"));
    }

    // ── Task 120: the replace body ───────────────────────────────────────

    async fn replace_and_collect(verify: serde_json::Value, content: &str, flag: &str, password: &str) -> (Vec<(String, String)>, Vec<serde_json::Value>) {
        let (server, uri) = setup().await;
        Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(ResponseTemplate::new(200).set_body_json(verify)).mount(&server).await;
        Mock::given(method("PUT")).and(path("/shares/testshare123")).respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response())).mount(&server).await;
        run("testshare123@ownersecret", "replace", Some(content.into()), Some(password.into()), flag, Some(uri), &mut crate::commands::log::result)
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        let calls = reqs.iter().map(|r| (r.method.to_string(), r.url.path().to_owned())).collect();
        let put = reqs.iter().filter(|r| r.method.as_str() == "PUT").map(|r| serde_json::from_slice(&r.body).unwrap()).collect();
        (calls, put)
    }

    fn sorted_keys(body: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    #[tokio::test]
    async fn a_share_is_replaced_with_a_new_proof_and_no_removed_field() {
        let verify = mock_verify_response();
        let password = "  Mixed Case Pw  ";
        let (calls, put) = replace_and_collect(verify, "new secret content", "txt", password).await;
        assert_eq!(calls[0], ("POST".to_owned(), "/shares/manage/verify".to_owned()));
        assert_eq!(calls.last().unwrap(), &("PUT".to_owned(), "/shares/testshare123".to_owned()));
        assert_eq!(put.len(), 1);
        let body = &put[0];
        assert_eq!(
            sorted_keys(body),
            ["contentType", "encryptedPayload", "encryptionMetadata", "ownerCode", "passwordProof", "proofMetadata"]
        );
        assert_eq!(body["ownerCode"], "testshare123@ownersecret");
        let metadata: crate::share_proof::ProofMetadata = serde_json::from_value(body["proofMetadata"].clone()).unwrap();
        assert_eq!(crate::share_proof::derive_share_proof(password, &metadata).unwrap(), body["passwordProof"].as_str().unwrap());
        assert_ne!(crate::share_proof::derive_share_proof(password.trim(), &metadata).unwrap(), body["passwordProof"].as_str().unwrap());
    }

    #[tokio::test]
    async fn a_file_replace_carries_the_file_metadata_too() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("note.txt");
        std::fs::write(&file, b"hello").unwrap();
        let mut verify = mock_verify_response();
        verify["contentType"] = serde_json::json!("file");
        let (_, put) = replace_and_collect(verify, file.to_str().unwrap(), "file", "hunter2").await;
        assert_eq!(
            sorted_keys(&put[0]),
            ["contentType", "encryptedPayload", "encryptionMetadata", "fileMetadata", "ownerCode", "passwordProof", "proofMetadata"]
        );
    }

    #[tokio::test]
    async fn a_replace_that_fails_is_one_request_and_exit_nonzero_whatever_the_answer() {
        for (status, body) in [
            (400u16, Some(serde_json::json!({"message": ["property passwordProof should not exist"]}))),
            (400, None),
            (403, None),
            (500, None),
        ] {
            let (server, uri) = setup().await;
            Mock::given(method("POST"))
                .and(path("/shares/manage/verify"))
                .respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response()))
                .mount(&server)
                .await;
            let resp = match body {
                Some(b) => ResponseTemplate::new(status).set_body_json(b),
                None => ResponseTemplate::new(status),
            };
            Mock::given(method("PUT")).and(path("/shares/testshare123")).respond_with(resp).expect(1).mount(&server).await;
            let err = run("testshare123@ownersecret", "replace", Some("new".into()), Some("hunter2".into()), "txt", Some(uri), &mut crate::commands::log::result)
                .await
                .unwrap_err();
            assert!(err.to_string().contains(&status.to_string()), "{status}: {err}");
            let puts = server.received_requests().await.unwrap().iter().filter(|r| r.method.as_str() == "PUT").count();
            assert_eq!(puts, 1, "{status}: no second request");
        }
    }

    // ── Task 165: the replace seals the envelope ─────────────────────────

    fn sealed_plaintext(body: &serde_json::Value, password: &str) -> Vec<u8> {
        let metadata: crate::crypto::EncryptionMetadata = serde_json::from_value(body["encryptionMetadata"].clone()).unwrap();
        crate::crypto::decrypt_bytes(body["encryptedPayload"].as_str().unwrap(), &metadata, password).unwrap()
    }

    #[tokio::test]
    async fn a_text_and_a_password_replace_seal_the_type_and_the_content_after_it() {
        for (flag, content_type, header) in [("txt", "text", r#"{"contentType":"text","shareId":"testshare123"}"#), ("pwd", "password", r#"{"contentType":"password","shareId":"testshare123"}"#)] {
            let mut verify = mock_verify_response();
            verify["contentType"] = serde_json::json!(content_type);
            let (_, put) = replace_and_collect(verify, "new é", flag, "hunter2").await;
            let mut want = b"NSH1".to_vec();
            want.extend_from_slice(&(header.len() as u16).to_be_bytes());
            want.extend_from_slice(header.as_bytes());
            want.extend_from_slice("new é".as_bytes());
            assert_eq!(sealed_plaintext(&put[0], "hunter2"), want, "{flag}");
        }
    }

    #[tokio::test]
    async fn a_file_replace_seals_the_name_and_type_it_also_sends_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("báo cáo.txt");
        std::fs::write(&file, b"cross compat").unwrap();
        let mut verify = mock_verify_response();
        verify["contentType"] = serde_json::json!("file");
        let (_, put) = replace_and_collect(verify, file.to_str().unwrap(), "file", "hunter2").await;
        let opened = crate::envelope::open(&sealed_plaintext(&put[0], "hunter2"), "testshare123").unwrap();
        assert_eq!(opened.kind, crate::envelope::Kind::File { filename: "báo cáo.txt".into(), mime_type: "application/octet-stream".into() });
        assert_eq!(opened.body, b"cross compat");
        assert_eq!(put[0]["fileMetadata"]["filename"], "báo cáo.txt");
        assert_eq!(put[0]["fileMetadata"]["mimeType"], "application/octet-stream");
    }

    #[tokio::test]
    async fn a_replace_with_a_header_over_the_limit_is_refused_and_nothing_is_put() {
        // A name cannot be made 900 bytes long on a disk: lower the sender's limit instead.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("note.txt");
        std::fs::write(&file, b"hello").unwrap();
        let (server, uri) = setup().await;
        let _limit = crate::envelope::lower_sender_limit_for_test(60);
        let err = run("testshare123@ownersecret", "replace", Some(file.to_str().unwrap().into()), Some("hunter2".into()), "file", Some(uri), &mut crate::commands::log::result)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("file name is too long"), "{err}");
        assert_eq!(server.received_requests().await.unwrap().len(), 0, "no request at all, not even the ownership check");
    }

    /// Task 165's carry-over (task 166 item 5c): a file replace whose path has no name (an empty path, the
    /// root, `..`) has nothing to seal as the file's name, so it fails before any request, the ownership
    /// check included, with the sentence `share` gives.
    #[tokio::test]
    async fn a_replace_of_an_empty_or_nameless_path_is_refused_with_no_name_to_share_and_nothing_is_sent() {
        for content in ["", "/", ".."] {
            let (server, uri) = setup().await;
            let err = run("testshare123@ownersecret", "replace", Some(content.into()), Some("hunter2".into()), "file", Some(uri), &mut crate::commands::log::result)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("no name to share"), "{content:?}: {err}");
            assert_eq!(server.received_requests().await.unwrap().len(), 0, "{content:?}: no request at all");
        }
    }

    #[tokio::test]
    async fn a_replace_with_a_header_that_fits_still_verifies_and_puts() {
        // The same lowered limit, a name inside it: the precheck lets it through.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("note.txt");
        std::fs::write(&file, b"hello").unwrap();
        let mut verify = mock_verify_response();
        verify["contentType"] = serde_json::json!("file");
        let _limit = crate::envelope::lower_sender_limit_for_test(200);
        let (_, put) = replace_and_collect(verify, file.to_str().unwrap(), "file", "hunter2").await;
        assert_eq!(put.len(), 1);
    }

    #[tokio::test]
    async fn a_text_replace_has_no_name_to_check_and_is_never_refused_for_its_header() {
        let _limit = crate::envelope::lower_sender_limit_for_test(60);
        let (_, put) = replace_and_collect(mock_verify_response(), "new text", "txt", "hunter2").await;
        assert_eq!(put.len(), 1);
    }

    // ── Task 191: the replace seals the canonical ID of the owner code ───────

    /// Replace with `owner_code` against a core whose verify answer names `answer_id`, and return the
    /// requests made (method, path) and the PUT body.
    async fn replace_with_owner_code(owner_code: &str, answer_id: &str, flag: &str) -> (Vec<(String, String)>, Vec<serde_json::Value>, Vec<serde_json::Value>) {
        let (server, uri) = setup().await;
        let mut verify = mock_verify_response();
        verify["shareId"] = serde_json::json!(answer_id);
        Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(ResponseTemplate::new(200).set_body_json(verify)).mount(&server).await;
        Mock::given(method("PUT")).and(path_regex("^/shares/[0-9a-z]+$")).respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response())).mount(&server).await;
        Mock::given(method("DELETE")).and(path_regex("^/shares/[0-9a-z]+$")).respond_with(ResponseTemplate::new(204)).mount(&server).await;
        let action = if flag == "destroy" { "destroy" } else { "replace" };
        run(owner_code, action, (action == "replace").then(|| "new text".to_owned()), Some("hunter2".into()), "txt", Some(uri), &mut crate::commands::log::result)
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        let calls = reqs.iter().map(|r| (r.method.to_string(), r.url.path().to_owned())).collect();
        let put = reqs.iter().filter(|r| r.method.as_str() == "PUT").map(|r| serde_json::from_slice(&r.body).unwrap()).collect();
        let verify = reqs.iter().filter(|r| r.url.path() == "/shares/manage/verify").map(|r| serde_json::from_slice(&r.body).unwrap()).collect();
        (calls, put, verify)
    }

    #[tokio::test]
    async fn a_replace_seals_the_canonical_id_of_the_owner_code_while_the_verify_answer_names_another() {
        let (calls, put, verify) = replace_with_owner_code("k7m29xqp@ownersecret", "h7k9m2np", "replace").await;
        assert_eq!(calls, [("POST".to_owned(), "/shares/manage/verify".to_owned()), ("GET".to_owned(), "/shares/config".to_owned()), ("PUT".to_owned(), "/shares/k7m29xqp".to_owned())]);
        let sealed = sealed_plaintext(&put[0], "hunter2");
        // Sealed for the owner code's ID: it opens for it, and for the verify answer's ID it is another share.
        crate::envelope::open(&sealed, "k7m29xqp").unwrap();
        assert_eq!(crate::envelope::open(&sealed, "h7k9m2np").unwrap_err(), crate::envelope::EnvelopeError::WrongShare);
        assert_eq!(verify[0]["shareId"], "k7m29xqp");
    }

    #[tokio::test]
    async fn a_look_alike_owner_code_is_sent_to_the_canonical_id_and_sealed_for_it_with_the_code_itself_untouched() {
        for typed_id in ["H7KO M2NL", "h7ko-m2nl", "H7K0M2N1"] {
            let owner_code = format!("{typed_id}@ownerSecret");
            let (calls, put, verify) = replace_with_owner_code(&owner_code, "other000", "replace").await;
            assert_eq!(calls.last().unwrap(), &("PUT".to_owned(), "/shares/h7k0m2n1".to_owned()), "{typed_id}");
            crate::envelope::open(&sealed_plaintext(&put[0], "hunter2"), "h7k0m2n1").unwrap();
            assert_eq!(put[0]["ownerCode"], owner_code.as_str(), "core hashes the owner code as received: it is not respelled");
            assert_eq!(verify[0]["ownerCode"], owner_code.as_str());
            assert_eq!(verify[0]["shareId"], "h7k0m2n1");
        }
    }

    #[tokio::test]
    async fn a_destroy_goes_to_the_canonical_id_too() {
        let (calls, _, verify) = replace_with_owner_code("H7KO-M2NL@ownersecret", "other000", "destroy").await;
        assert_eq!(calls, [("POST".to_owned(), "/shares/manage/verify".to_owned()), ("DELETE".to_owned(), "/shares/h7k0m2n1".to_owned())]);
        assert_eq!(verify[0]["shareId"], "h7k0m2n1");
    }

    #[tokio::test]
    async fn an_owner_code_whose_id_part_is_no_valid_share_id_is_a_missing_share_with_no_request() {
        for owner_code in ["k7m29xq@secret", "k7m29xqu@secret", "k7m9xq@secret", "k7m29xqp4tnaa@secret", "---@secret", " @secret"] {
            for action in ["replace", "destroy"] {
                let (server, uri) = setup().await;
                let err = run(owner_code, action, Some("new".into()), Some("hunter2".into()), "txt", Some(uri), &mut crate::commands::log::result)
                    .await
                    .unwrap_err()
                    .to_string();
                assert_eq!(err, "Share not found or already destroyed", "{owner_code} {action}");
                assert_eq!(server.received_requests().await.unwrap().len(), 0, "{owner_code} {action}: no request");
            }
        }
    }

    #[tokio::test]
    async fn the_id_is_the_text_before_the_first_at_whatever_the_secret_holds() {
        let (calls, put, _) = replace_with_owner_code("k7m29xqp4tna@abc@def", "other000", "replace").await;
        assert_eq!(calls.last().unwrap().1, "/shares/k7m29xqp4tna");
        crate::envelope::open(&sealed_plaintext(&put[0], "hunter2"), "k7m29xqp4tna").unwrap();
        assert_eq!(put[0]["ownerCode"], "k7m29xqp4tna@abc@def");
    }

    // ── Task 174: every request the owner commands send, and every refusal ───────

    const CANARY_PASSWORD: &str = "Canary-Pw-7731!";
    const CANARY_TEXT: &str = "canary plaintext 9042 zebra";
    const OWNER: &str = "testshare123@ownersecret";

    use wire_canary::assert_not_on_the_wire;

    fn calls_of(requests: &[wiremock::Request]) -> Vec<(String, String)> {
        requests.iter().map(|r| (r.method.to_string(), r.url.path().to_owned())).collect()
    }

    fn body_of(request: &wiremock::Request) -> serde_json::Value {
        serde_json::from_slice(&request.body).unwrap()
    }

    async fn mount_verify(server: &MockServer, content_type: &str) {
        let mut verify = mock_verify_response();
        verify["contentType"] = serde_json::json!(content_type);
        Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(ResponseTemplate::new(200).set_body_json(verify)).expect(1).mount(server).await;
    }

    async fn run_on(uri: &str, owner: &str, action: &str, content: Option<&str>, password: Option<&str>, flag: &str) -> anyhow::Result<()> {
        run(owner, action, content.map(str::to_owned), password.map(str::to_owned), flag, Some(uri.to_owned()), &mut crate::commands::log::result).await
    }

    /// Task 364: a web clip cannot be replaced: every type a replace can name differs from `html`, so the
    /// refusal is the type mismatch of any share, and only the owner check is sent.
    #[tokio::test]
    async fn a_replace_of_a_web_clip_is_refused_as_a_type_mismatch_with_no_put() {
        for (flag, replacement) in [("txt", "text"), ("pwd", "password"), ("file", "file")] {
            let (server, uri) = setup().await;
            mount_verify(&server, "html").await;
            let file = tempfile::NamedTempFile::with_suffix(".txt").unwrap();
            std::fs::write(file.path(), b"x").unwrap();
            let content = if flag == "file" { file.path().to_str().unwrap().to_owned() } else { "new text".to_owned() };
            let err = run_on(&uri, OWNER, "replace", Some(&content), Some("hunter2"), flag).await.unwrap_err();
            assert_eq!(err.to_string(), format!("Content type mismatch: share is 'html' but replacement is '{replacement}'. Cannot change type."));
            let requests = server.received_requests().await.unwrap();
            assert_eq!(calls_of(&requests), [("POST".to_owned(), "/shares/manage/verify".to_owned())], "{flag}");
        }
    }

    /// Task 364: `--destroy` of a web clip is the destroy of any share.
    #[tokio::test]
    async fn a_web_clip_is_destroyed_as_any_share_is() {
        let (server, uri) = setup().await;
        mount_verify(&server, "html").await;
        Mock::given(method("DELETE")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({}))).expect(1).mount(&server).await;
        run_on(&uri, OWNER, "destroy", None, None, "txt").await.unwrap();
    }

    #[tokio::test]
    async fn a_text_replace_sends_three_requests_and_only_ciphertext_the_proof_and_the_owner_code() {
        let (server, uri) = setup().await;
        mount_verify(&server, "text").await;
        Mock::given(method("PUT")).and(path("/shares/testshare123")).respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response())).expect(1).mount(&server).await;
        run_on(&uri, OWNER, "replace", Some(CANARY_TEXT), Some(CANARY_PASSWORD), "txt").await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            calls_of(&requests),
            [("POST", "/shares/manage/verify"), ("GET", "/shares/config"), ("PUT", "/shares/testshare123")].map(|(m, p)| (m.to_owned(), p.to_owned()))
        );
        // The ownership check sends the share and the owner code, nothing else.
        assert_eq!(body_of(&requests[0]), serde_json::json!({"shareId": "testshare123", "ownerCode": OWNER}));
        assert_eq!(requests[0].headers.get("content-type").unwrap(), "application/json");
        assert!(requests[1].body.is_empty(), "the config request carries no body");
        let put = body_of(&requests[2]);
        assert_eq!(requests[2].headers.get("content-type").unwrap(), "application/json");
        assert_eq!(put["contentType"], "text");
        assert_eq!(put["ownerCode"], OWNER);
        assert!(put.get("fileMetadata").is_none(), "a text replace has no file metadata");
        // The payload is the sealed envelope: only the password opens it, to the text.
        let opened = crate::envelope::open(&sealed_plaintext(&put, CANARY_PASSWORD), "testshare123").unwrap();
        assert_eq!(opened.body, CANARY_TEXT.as_bytes());
        // The proof is the salted one, never a bare hash of the password.
        let metadata: crate::share_proof::ProofMetadata = serde_json::from_value(put["proofMetadata"].clone()).unwrap();
        assert_eq!(crate::share_proof::derive_share_proof(CANARY_PASSWORD, &metadata).unwrap(), put["passwordProof"].as_str().unwrap());
        assert_ne!(put["passwordProof"], crate::crypto::sha256_hex(CANARY_PASSWORD));

        let unsalted_hash = crate::crypto::sha256_hex(CANARY_PASSWORD);
        assert_not_on_the_wire(&requests, &[CANARY_PASSWORD, CANARY_TEXT, &unsalted_hash]);
    }

    #[tokio::test]
    async fn a_file_replace_sends_the_file_metadata_in_the_clear_and_nothing_else_readable() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("note.txt");
        std::fs::write(&file, CANARY_TEXT).unwrap();
        let (server, uri) = setup().await;
        mount_verify(&server, "file").await;
        Mock::given(method("PUT")).and(path("/shares/testshare123")).respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response())).expect(1).mount(&server).await;
        run_on(&uri, OWNER, "replace", Some(file.to_str().unwrap()), Some(CANARY_PASSWORD), "file").await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let put = body_of(requests.last().unwrap());
        // Exception 2: these four fields, as they are, in the clear.
        assert_eq!(
            put["fileMetadata"],
            serde_json::json!({"filename": "note.txt", "mimeType": "application/octet-stream", "size": CANARY_TEXT.len(), "extension": ".txt"})
        );
        let unsalted_hash = crate::crypto::sha256_hex(CANARY_PASSWORD);
        assert_not_on_the_wire(&requests, &[CANARY_PASSWORD, CANARY_TEXT, &unsalted_hash]);
    }

    #[tokio::test]
    async fn a_destroy_sends_the_ownership_check_then_one_delete_and_never_a_password() {
        let (server, uri) = setup().await;
        mount_verify(&server, "text").await;
        Mock::given(method("DELETE")).and(path("/shares/testshare123")).respond_with(ResponseTemplate::new(204)).expect(1).mount(&server).await;
        // A password handed to a destroy is not used: it must not leave the process.
        run_on(&uri, OWNER, "destroy", None, Some(CANARY_PASSWORD), "txt").await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            calls_of(&requests),
            [("POST", "/shares/manage/verify"), ("DELETE", "/shares/testshare123")].map(|(m, p)| (m.to_owned(), p.to_owned()))
        );
        assert_eq!(body_of(&requests[0]), serde_json::json!({"shareId": "testshare123", "ownerCode": OWNER}));
        assert_eq!(body_of(&requests[1]), serde_json::json!({"ownerCode": OWNER}));
        assert_eq!(requests[1].headers.get("content-type").unwrap(), "application/json");
        assert_not_on_the_wire(&requests, &[CANARY_PASSWORD, &crate::crypto::sha256_hex(CANARY_PASSWORD)]);
    }

    #[tokio::test]
    async fn the_owner_commands_log_their_steps_at_the_event_level() {
        let _normal = crate::commands::log::hold_normal_mode();
        let (server, uri) = setup().await;
        mount_verify(&server, "text").await;
        Mock::given(method("DELETE")).and(path("/shares/testshare123")).respond_with(ResponseTemplate::new(204)).mount(&server).await;
        let _ = crate::commands::log::take_captured();
        run_on(&uri, OWNER, "destroy", None, None, "txt").await.unwrap();
        assert_eq!(crate::commands::log::take_captured(), ["  · Verifying ownership…", "  · Destroying share…"]);

        let (server, uri) = setup().await;
        mount_verify(&server, "text").await;
        Mock::given(method("PUT")).and(path("/shares/testshare123")).respond_with(ResponseTemplate::new(200).set_body_json(mock_verify_response())).mount(&server).await;
        run_on(&uri, OWNER, "replace", Some("x"), Some("hunter2"), "txt").await.unwrap();
        let lines = crate::commands::log::take_captured();
        assert_eq!(
            lines,
            [
                "  · Verifying ownership…",
                "  · server limit 10 MB (built-in fallback; /shares/config unavailable)",
                "  · Replacing share content…"
            ]
        );
        assert!(lines.iter().all(|l| !l.contains("hunter2")), "{lines:?}");
    }

    #[tokio::test]
    async fn an_ownership_check_that_fails_stops_the_command_with_that_answer() {
        let hint = "\nHint: run `nullseal check server` to diagnose connectivity.";
        for action in ["destroy", "replace"] {
            for status in [404u16, 500] {
                let (server, uri) = setup().await;
                Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(ResponseTemplate::new(status)).expect(1).mount(&server).await;
                let err = run_on(&uri, OWNER, action, Some("new"), Some("hunter2"), "txt").await.unwrap_err().to_string();
                let want = match status {
                    404 => "Share not found or already destroyed".to_owned(),
                    s => format!("server returned HTTP {s} for {uri}/shares/manage/verify{hint}"),
                };
                assert_eq!(err, want, "{action} {status}");
                let calls = calls_of(&server.received_requests().await.unwrap());
                assert_eq!(calls, [("POST".to_owned(), "/shares/manage/verify".to_owned())], "{action} {status}: nothing else was sent");
            }
        }
    }

    /// Row 18 (a), task 248: core's 403 body ("Invalid owner code.") is the owner-code sentence with no
    /// connectivity hint, on the ownership check, a destroy and a replace; a 403 with no body is still the
    /// generic error with the hint.
    #[tokio::test]
    async fn a_403_with_cores_owner_code_body_is_the_owner_code_sentence_without_the_hint() {
        let sentence = "Invalid owner code. Check the code printed when the share was created.";
        for action in ["destroy", "replace"] {
            let (server, uri) = setup().await;
            let core = ResponseTemplate::new(403).set_body_json(serde_json::json!({"statusCode": 403, "message": "Invalid owner code."}));
            Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(core).expect(1).mount(&server).await;
            let err = run_on(&uri, OWNER, action, Some("new"), Some("hunter2"), "txt").await.unwrap_err().to_string();
            assert_eq!(err, sentence, "{action}");

            let (server, uri) = setup().await;
            Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(ResponseTemplate::new(403)).expect(1).mount(&server).await;
            let err = run_on(&uri, OWNER, action, Some("new"), Some("hunter2"), "txt").await.unwrap_err().to_string();
            assert_eq!(
                err,
                format!("server returned HTTP 403 for {uri}/shares/manage/verify\nHint: run `nullseal check server` to diagnose connectivity."),
                "{action}"
            );
        }
    }

    #[tokio::test]
    async fn a_destroy_or_replace_403_after_the_check_with_cores_owner_code_body_is_the_sentence() {
        let sentence = "Invalid owner code. Check the code printed when the share was created.";
        for (action, verb, route) in [("destroy", "DELETE", "/shares/testshare123"), ("replace", "PUT", "/shares/testshare123")] {
            let (server, uri) = setup().await;
            mount_verify(&server, "text").await;
            let core = ResponseTemplate::new(403).set_body_json(serde_json::json!({"statusCode": 403, "message": "Invalid owner code."}));
            Mock::given(method(verb)).and(path(route)).respond_with(core).expect(1).mount(&server).await;
            let err = run_on(&uri, OWNER, action, Some("new"), Some("hunter2"), "txt").await.unwrap_err().to_string();
            assert_eq!(err, sentence, "{action}");
        }
    }

    #[tokio::test]
    async fn an_ownership_check_with_nobody_listening_is_a_network_error_with_the_hint() {
        // Port 1 is privileged: never a test server's, so nothing can answer on it.
        let err = run_on("http://127.0.0.1:1", OWNER, "destroy", None, None, "txt").await.unwrap_err().to_string();
        assert!(err.starts_with("Network error: "), "{err}");
        assert!(err.ends_with("\nHint: run `nullseal check server` to diagnose connectivity."), "{err}");
    }

    #[tokio::test]
    async fn a_destroy_that_the_server_refuses_after_the_check_names_the_status_and_the_address() {
        for status in [404u16, 403, 500] {
            let (server, uri) = setup().await;
            mount_verify(&server, "text").await;
            Mock::given(method("DELETE")).and(path("/shares/testshare123")).respond_with(ResponseTemplate::new(status)).expect(1).mount(&server).await;
            let err = run_on(&uri, OWNER, "destroy", None, None, "txt").await.unwrap_err().to_string();
            let want = match status {
                404 => "Share not found or already destroyed".to_owned(),
                s => format!("server returned HTTP {s} for {uri}/shares/testshare123"),
            };
            assert_eq!(err, want, "{status}");
        }
    }

    #[tokio::test]
    async fn an_unknown_action_a_missing_content_and_a_short_password_are_refused_before_any_request() {
        let (server, uri) = setup().await;
        let err = run_on(&uri, OWNER, "explode", None, None, "txt").await.unwrap_err().to_string();
        assert_eq!(err, "Unknown action: 'explode'. Use --replace or --destroy.");
        let err = run_on(&uri, OWNER, "replace", None, Some("hunter2"), "txt").await.unwrap_err().to_string();
        assert_eq!(err, "--replace requires content");
        let err = run_on(&uri, OWNER, "replace", Some("x"), None, "txt").await.unwrap_err().to_string();
        assert_eq!(err, "--replace requires a password (-p)");
        let err = run_on(&uri, OWNER, "replace", Some("x"), Some("ab"), "txt").await.unwrap_err().to_string();
        assert_eq!(err, "Password must be at least 3 characters.");
        // Exactly 3 characters passes the length check: the next thing is the ownership check (which this server refuses).
        run_on(&uri, OWNER, "replace", Some("x"), Some("abc"), "txt").await.unwrap_err();
        assert_eq!(calls_of(&server.received_requests().await.unwrap()), [("POST".to_owned(), "/shares/manage/verify".to_owned())]);
    }

    #[tokio::test]
    async fn a_replacement_password_counts_scalar_values_not_bytes() {
        let (_server, uri) = setup().await;
        let cases: [(&str, bool); 11] = [
            ("ab", false),
            ("abc", true),
            ("\u{e9}", false),
            ("\u{e9}a", false),
            ("e\u{301}a", true),
            ("\u{1F600}", false),
            ("\u{1F600}a", false),
            ("\u{65e5}\u{672c}", false),
            ("\u{65e5}\u{672c}\u{8a9e}", true),
            ("\u{1F44D}\u{1F3FD}", false),
            ("\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}", true),
        ];
        for (password, accepted) in cases {
            let err = run_on(&uri, OWNER, "replace", Some("x"), Some(password), "txt").await.unwrap_err().to_string();
            // An accepted password goes on to the ownership check (which this server refuses), so its error is another one.
            assert_eq!(err == "Password must be at least 3 characters.", !accepted, "{password:?}: {err}");
        }
    }

    #[tokio::test]
    async fn an_owner_code_without_a_share_id_or_an_at_sign_is_refused_with_its_own_sentence() {
        let err = run_on("http://127.0.0.1:1", "@secret", "destroy", None, None, "txt").await.unwrap_err().to_string();
        assert_eq!(err, "Invalid owner code: empty share ID");
        let err = run_on("http://127.0.0.1:1", "plain", "destroy", None, None, "txt").await.unwrap_err().to_string();
        assert_eq!(err, "Invalid owner code format. Expected: <shareId>@<secret>");
        assert_eq!(parse_owner_code("k7m29xqp@secret").unwrap(), ("k7m29xqp".to_owned(), "k7m29xqp@secret"));
        assert_eq!(parse_owner_code("k7m29xqp4tna@b@c").unwrap(), ("k7m29xqp4tna".to_owned(), "k7m29xqp4tna@b@c"));
    }

    /// What needs no environment: the flag wins. The fallback to `CLI_APPS_CORE_URL`, and the error when
    /// nothing is set, are shown through the real binary (`tests/get_share.rs`: `manage_destroy_with_yes_…`
    /// gives the binary its address only in its environment; `manage_with_no_server_at_all_…` gives it none),
    /// because the environment of the test process is shared by every parallel test and is not changed here.
    #[test]
    fn the_server_given_with_the_flag_is_the_one_used() {
        assert_eq!(server_url(Some("http://from-flag:1")).unwrap(), "http://from-flag:1");
    }

    /// The positive control of `assert_not_on_the_wire`: a canary put in a body, a URL path, a query, a header
    /// value and a header name is found (also one that needs encoding, as `a b!c` does in a URL), and a
    /// request without it is clean.
    #[tokio::test]
    async fn a_planted_canary_is_found_in_a_body_a_path_a_query_and_a_header_name_or_value() {
        let (server, uri) = setup().await;
        Mock::given(wiremock::matchers::any()).respond_with(ResponseTemplate::new(200)).mount(&server).await;
        crate::tls_provider::install();
        let http = reqwest::Client::new();
        let plain = "planted-canary-5521";
        let needs_encoding = "a b!c";
        http.post(format!("{uri}/body")).body(plain.to_owned()).send().await.unwrap();
        http.get(format!("{uri}/path/{plain}")).send().await.unwrap();
        http.get(format!("{uri}/query")).query(&[("q", plain)]).send().await.unwrap();
        http.get(format!("{uri}/header")).header("x-leak", plain).send().await.unwrap();
        http.get(format!("{uri}/name")).header("x-planted-canary-5521", "v").send().await.unwrap();
        http.get(format!("{uri}/encoded-path/{}", urlencoding::encode(needs_encoding))).send().await.unwrap();
        http.get(format!("{uri}/encoded-query")).query(&[("q", needs_encoding)]).send().await.unwrap();
        http.get(format!("{uri}/clean")).header("x-fine", "nothing here").send().await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 8);
        for planted in &requests[..5] {
            assert_eq!(wire_canary::find_on_the_wire(planted, &[plain]), Some(format!("{plain:?} as raw")), "{}", planted.url);
        }
        for planted in &requests[5..7] {
            assert_eq!(wire_canary::find_on_the_wire(planted, &[needs_encoding]), Some(format!("{needs_encoding:?} as raw")), "{}", planted.url);
            assert!(planted.url.as_str().contains("%20") || planted.url.as_str().contains('+'), "it went out encoded: {}", planted.url);
        }
        assert_eq!(wire_canary::find_on_the_wire(&requests[7], &[plain, needs_encoding]), None);

        let spellings = wire_canary::spellings(plain);
        assert_eq!(spellings.len(), 11);
        for (name, needle) in spellings {
            let mut sent = b"before ".to_vec();
            sent.extend(needle);
            sent.extend(b" after");
            assert!(wire_canary::find_in_bytes(&sent, &[plain]).is_some(), "{name} is not found");
        }
    }

    /// The spellings of a fixed secret, as literals worked out apart from the code (`printf abc | sha256sum`,
    /// `base64`), so a wrong spelling fails here instead of being searched for consistently.
    #[test]
    fn the_spellings_of_abc_are_the_known_literals() {
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(crate::crypto::sha256_hex("abc"), digest);
        let got: std::collections::BTreeMap<String, String> =
            wire_canary::spellings("abc").into_iter().map(|(name, bytes)| (name, String::from_utf8(bytes).unwrap())).collect();
        let want: std::collections::BTreeMap<String, String> = [
            ("raw", "abc"),
            ("hex", "616263"),
            ("SHA-256 hex", digest),
            ("standard base64", "YWJj"),
            ("unpadded base64", "YWJj"),
            ("URL-safe base64", "YWJj"),
            ("unpadded URL-safe base64", "YWJj"),
            ("standard base64 of the SHA-256 digest", "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="),
            ("unpadded base64 of the SHA-256 digest", "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"),
            ("URL-safe base64 of the SHA-256 digest", "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0="),
            ("unpadded URL-safe base64 of the SHA-256 digest", "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"),
        ]
        .into_iter()
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn the_content_type_flag_maps_pwd_and_file_and_anything_else_is_text() {
        assert_eq!(resolve_content_type("pwd"), "password");
        assert_eq!(resolve_content_type("file"), "file");
        for other in ["txt", "text", "", "PWD", "anything"] {
            assert_eq!(resolve_content_type(other), "text", "{other:?}");
        }
    }

    #[test]
    fn the_extension_of_a_name_is_lowercased_and_every_env_file_is_dot_env() {
        for (name, want) in [
            ("a.txt", ".txt"),
            ("A.TXT", ".txt"),
            ("archive.tar.gz", ".gz"),
            ("Dockerfile", ""),
            (".env", ".env"),
            (".env.local", ".env"),
            (".ENV.Production", ".env"),
            ("dir/.env.test", ".env"),
            (".gitignore", ""),
            ("notes.env", ".env"),
            ("", ""),
        ] {
            assert_eq!(file_extension(name), want, "{name:?}");
        }
    }

    #[test]
    fn a_file_is_read_with_its_metadata_and_refused_by_name_extension_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let ok = dir.path().join("Note.TXT");
        std::fs::write(&ok, b"12345").unwrap();
        let (bytes, meta) = read_content(ok.to_str().unwrap(), "file", 5).unwrap();
        let meta = meta.unwrap();
        assert_eq!(bytes, b"12345");
        assert_eq!((meta.filename.as_str(), meta.extension.as_str(), meta.mime_type.as_str(), meta.size), ("Note.TXT", ".txt", "application/octet-stream", 5));

        let err = read_content(ok.to_str().unwrap(), "file", 4).unwrap_err().to_string();
        assert_eq!(err, "File exceeds the server upload limit (4 B).");

        let missing = dir.path().join("missing.txt");
        let err = read_content(missing.to_str().unwrap(), "file", 100).unwrap_err().to_string();
        assert_eq!(err, format!("File not found: {}", missing.display()));

        let odd = dir.path().join("a.xyz");
        std::fs::write(&odd, b"x").unwrap();
        let err = read_content(odd.to_str().unwrap(), "file", 100).unwrap_err().to_string();
        assert_eq!(err, "Unsupported file extension: .xyz");

        // No extension is allowed (Dockerfile, Makefile), and so is any .env spelling.
        for name in ["Dockerfile", ".env.local"] {
            let file = dir.path().join(name);
            std::fs::write(&file, b"x").unwrap();
            assert!(read_content(file.to_str().unwrap(), "file", 100).is_ok(), "{name}");
        }

        // A name that exists but cannot be read as a file (a folder) is the read's own error.
        let folder = dir.path().join("folder.txt");
        std::fs::create_dir(&folder).unwrap();
        assert!(read_content(folder.to_str().unwrap(), "file", 100).is_err());
    }

    #[test]
    fn a_text_is_refused_when_blank_or_over_the_length_and_kept_as_typed_otherwise() {
        assert_eq!(read_content("  hi  ", "text", 1).unwrap().0, b"  hi  ", "no trimming of what is sealed");
        for blank in ["", "   ", "\n\t"] {
            assert_eq!(read_content(blank, "text", 100).unwrap_err().to_string(), "Content cannot be empty.");
        }
        assert!(read_content(&"x".repeat(100_000), "password", 100).is_ok());
        let err = read_content(&"x".repeat(100_001), "text", 100).unwrap_err().to_string();
        assert_eq!(err, "Text must be 100000 characters or fewer.");
    }

    #[test]
    fn a_replacement_text_counts_scalar_values_not_bytes() {
        let cases: [(String, bool); 6] = [
            ("a".repeat(100_000), true),
            ("a".repeat(100_001), false),
            ("\u{1F600}".repeat(50_001), true),
            ("\u{1F600}".repeat(100_000), true),
            ("\u{1F600}".repeat(100_001), false),
            ("e\u{301}".repeat(50_001), false),
        ];
        for (text, accepted) in cases {
            for kind in ["text", "password"] {
                let got = read_content(&text, kind, 100);
                assert_eq!(got.is_ok(), accepted, "{} scalars, {} bytes", text.chars().count(), text.len());
                if !accepted {
                    assert_eq!(got.unwrap_err().to_string(), "Text must be 100000 characters or fewer.");
                }
            }
        }
        assert!(read_content(&"\u{1EC7}".repeat(100_000), "text", 100).is_ok());
    }

    #[tokio::test]
    async fn a_replace_of_a_missing_file_or_an_unsupported_one_stops_after_the_ownership_check() {
        let dir = tempfile::tempdir().unwrap();
        let odd = dir.path().join("a.xyz");
        std::fs::write(&odd, b"x").unwrap();
        for (content, want) in [
            (dir.path().join("nope.txt").to_str().unwrap().to_owned(), format!("File not found: {}", dir.path().join("nope.txt").display())),
            (odd.to_str().unwrap().to_owned(), "Unsupported file extension: .xyz".to_owned()),
        ] {
            let (server, uri) = setup().await;
            mount_verify(&server, "file").await;
            let err = run_on(&uri, OWNER, "replace", Some(&content), Some("hunter2"), "file").await.unwrap_err().to_string();
            assert_eq!(err, want);
            let calls = calls_of(&server.received_requests().await.unwrap());
            assert!(calls.iter().all(|(m, _)| m != "PUT"), "{calls:?}");
        }
    }
}

/// The search every "nothing but ciphertext leaves" test shares (tests only): a secret in any spelling it
/// could leave in, looked for in a request's URL, every header and its body. It is used by the tests of
/// `api.rs`, `manage.rs` and `sync_tcp.rs`; `a_planted_canary_is_found_…` shows it can find one.
#[cfg(test)]
pub(crate) mod wire_canary {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Every spelling of `secret`, named: raw, hex, SHA-256 hex, and standard and URL-safe base64, with and
    /// without padding, of the raw bytes and of the raw SHA-256 digest.
    pub(crate) fn spellings(secret: &str) -> Vec<(String, Vec<u8>)> {
        let raw = secret.as_bytes();
        let digest = Sha256::digest(raw);
        let mut all = vec![
            ("raw".to_owned(), raw.to_vec()),
            ("hex".to_owned(), hex(raw).into_bytes()),
            ("SHA-256 hex".to_owned(), hex(&digest).into_bytes()),
        ];
        for (of, bytes) in [("", raw), (" of the SHA-256 digest", digest.as_slice())] {
            for (name, text) in [
                ("standard base64", STANDARD.encode(bytes)),
                ("unpadded base64", STANDARD_NO_PAD.encode(bytes)),
                ("URL-safe base64", URL_SAFE.encode(bytes)),
                ("unpadded URL-safe base64", URL_SAFE_NO_PAD.encode(bytes)),
            ] {
                all.push((format!("{name}{of}"), text.into_bytes()));
            }
        }
        all
    }

    /// The first `(secret, spelling)` of `secrets` found in `sent`.
    pub(crate) fn find_in_bytes(sent: &[u8], secrets: &[&str]) -> Option<String> {
        for secret in secrets {
            for (name, needle) in spellings(secret) {
                if sent.windows(needle.len()).any(|w| w == needle.as_slice()) {
                    return Some(format!("{secret:?} as {name}"));
                }
            }
        }
        None
    }

    /// What was found in the request's URL (as sent, percent-decoded, and each decoded query key and value),
    /// header names, header values or body. A secret that needs encoding (`!`, a space) is in the URL only
    /// in its encoded form, so the decoded forms are searched too.
    pub(crate) fn find_on_the_wire(request: &wiremock::Request, secrets: &[&str]) -> Option<String> {
        let mut sent = request.body.clone();
        sent.extend(request.url.as_str().bytes());
        sent.extend(urlencoding::decode(request.url.as_str()).unwrap().bytes());
        for (key, value) in request.url.query_pairs() {
            sent.extend(key.bytes());
            sent.extend(value.bytes());
        }
        for (name, value) in request.headers.iter() {
            sent.extend(name.as_str().bytes());
            sent.extend(value.as_bytes());
        }
        find_in_bytes(&sent, secrets)
    }

    /// No request holds any spelling of any of `secrets`.
    pub(crate) fn assert_not_on_the_wire(requests: &[wiremock::Request], secrets: &[&str]) {
        for request in requests {
            let found = find_on_the_wire(request, secrets);
            assert_eq!(found, None, "a secret left the process in a {} {}", request.method, request.url.path());
        }
    }
}
