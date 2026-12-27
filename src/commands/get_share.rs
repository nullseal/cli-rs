//! `get` on an upload share (task 120; design §5, §8).
//!
//! `get_share_access` has already looked the share up. From there:
//!
//! 1. a wait is running → say so and stop, **without asking for the password and
//!    without calling `open`**;
//! 2. ask for the password (only now, and only if `-p` was not given);
//! 3. derive the proof with the parameters core declared — the fence in
//!    `share_proof` refuses a low iteration count, another `kdf` or a bad salt
//!    before anything is derived, and then `open` is never called;
//! 4. `open` with the proof, then decrypt with the password.
//!
//! The CLI never waits and retries, never re-asks, and never computes a wait: the
//! number in a sentence is core's. AES-GCM authenticates the content. The
//! password and the proof are in no message.

use anyhow::{anyhow, bail, Result};

use crate::api::{ApiClient, ApiError};
use crate::crypto::decrypt_bytes;
use crate::envelope::{self, Kind};
use crate::share_proof::{derive_share_proof, ProofMetadata};

/// What an answer that is not in the shape core documents is called: not a
/// connectivity problem, so no hint to run `check server`.
pub const MALFORMED_ANSWER: &str =
    "The server's answer about this share was not in the expected form, so it was not used.";

/// A share, opened and decrypted. Everything here is what the sender **sealed**
/// (task 165): the content (the body of the envelope) and what it is. What the
/// server reported in the clear was compared with it and is not kept.
pub struct OpenedContent {
    pub content: Vec<u8>,
    pub kind: Kind,
}

/// An error of the `access` or `open` call as the person reads it. An answer that
/// was reached but is not in the documented shape (a 200 with a missing field, a
/// body that is not JSON) has its own sentence; any other connection-class
/// failure keeps the connectivity hint.
pub fn call_error(e: ApiError) -> anyhow::Error {
    match &e {
        ApiError::RequestFailed { status: 200, .. } => anyhow!(MALFORMED_ANSWER),
        ApiError::BadAnswer { .. } => anyhow!(MALFORMED_ANSWER),
        _ => super::with_conn_hint(e),
    }
}

/// Open a share. `share_id` is the canonical share ID (`ids::canonical_share_id`): it is what is sent
/// to `open` and what the sealed ID is compared with. `password` asks for it (or returns the one given with
/// `-p`, checked for length) and is called at most once, and not at all when a
/// wait is running.
pub async fn open(
    client: &ApiClient,
    share_id: &str,
    proof_metadata: &ProofMetadata,
    retry_after_secs: Option<u64>,
    password: &mut dyn FnMut() -> Result<String>,
) -> Result<OpenedContent> {
    // A wait is already running: core will refuse a proof, so do not ask for one.
    if let Some(secs) = retry_after_secs {
        bail!("{}", crate::answers::wait_running_message(Some(secs)));
    }

    let password = password()?;

    // The derivation is silent and its cost is whatever core declared.
    super::log::step("Checking password…");
    let proof = derive_share_proof(&password, proof_metadata).map_err(|e| anyhow!("{e}"))?;

    super::log::event("opening the share");
    let opened = match client.open_share(share_id, &proof).await {
        // A web clip (contract html-share §2): once more, and only this once, saying it is accepted.
        Err(ApiError::HtmlNotAccepted) => client.open_html_share(share_id, &proof).await,
        first => first,
    }
    .map_err(call_error)?;

    let spinner = super::display::Spinner::start("Decrypting…");
    let decrypted = decrypt_bytes(&opened.encrypted_payload, &opened.encryption_metadata, &password)
        .map_err(|e| anyhow!("{e}"))?;
    drop(spinner);

    // Tasks 165, 191: from here on only the sealed values are used. A share that is not in
    // the envelope, whose sealed ID is not `share_id` (the canonical ID this call sent to `open`,
    // never a value core gave), or whose clear name or type differs from the sealed one, is
    // refused before anything is shown, saved, printed or extracted.
    let sealed = envelope::open(&decrypted, share_id)?;
    let clear_file = opened.file_metadata.as_ref().map(|fm| (fm.filename.as_str(), fm.mime_type.as_str()));
    sealed.check_against(&opened.content_type, clear_file)?;
    // Tasks 364, 374: a web clip is judged here (its container, the form of its fragment, the images
    // it shows), before any parser sees it and before anything says it was opened; one that is refused
    // ends as a damaged share does. The count at each embed, later, then refuses nothing: no parser
    // makes a second `img` of one.
    if sealed.kind == Kind::Html {
        crate::clip::read(&sealed.body)?;
    }
    super::display::status(&format!("Decrypted successfully ({})", super::format_size(sealed.body.len())));

    Ok(OpenedContent { content: sealed.body, kind: sealed.kind })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::display::take_captured as display_captured;
    use crate::commands::get::{self, ExtractOpts};
    use crate::commands::log::take_captured as log_captured;
    use crate::crypto::{encrypt_bytes, EncryptResult};
    use crate::share_proof::create_share_proof;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    const PASSWORD: &str = "  Mixed Case Pw  ";
    const ID: &str = "k7m29xqp4tna";
    type Events = Arc<Mutex<Vec<String>>>;

    /// What core reports in the clear (`content_type`, `file`) and the content
    /// (`plaintext`). What is sealed is the envelope of exactly those, as an honest
    /// sender makes it, unless `sealed` is given: then it is those bytes, whole.
    struct Share {
        content_type: &'static str,
        plaintext: Vec<u8>,
        file: Option<(&'static str, String)>,
        sealed: Option<Vec<u8>>,
        /// The clear `size` and `extension` core reports (default: the body's length and `.txt`).
        reported: Option<(u64, &'static str)>,
    }

    fn text(content_type: &'static str, content: &str) -> Share {
        Share { content_type, plaintext: content.as_bytes().to_vec(), file: None, sealed: None, reported: None }
    }

    fn file_share(name: &'static str, mime: &str, body: &[u8]) -> Share {
        Share { content_type: "file", plaintext: body.to_vec(), file: Some((name, mime.to_owned())), sealed: None, reported: None }
    }

    /// The same share with other bytes sealed (an old format, a damaged header, or
    /// another name or type than the clear answer reports).
    fn sealed_as(mut share: Share, sealed: Vec<u8>) -> Share {
        share.sealed = Some(sealed);
        share
    }

    fn enc_json(sealed: &EncryptResult) -> Value {
        let m = &sealed.encryption_metadata;
        json!({"algorithm": m.algorithm, "kdf": m.kdf, "iterations": m.iterations, "salt": m.salt, "iv": m.iv})
    }

    struct Fake {
        server: MockServer,
        events: Events,
    }

    /// An upload share whose proof is made from `PASSWORD`. `access_body` is the
    /// whole answer of `access`; `wrong` answers any proof that is not right.
    async fn fake_with(id: &str, share: &Share, access_body: Value, wrong: ResponseTemplate, sealed_with: &str) -> (Fake, String) {
        let server = MockServer::start().await;
        let events: Events = Arc::default();
        let proof = create_share_proof(PASSWORD);
        let mut access = access_body;
        if access.get("proofMetadata").is_none() {
            access["proofMetadata"] = serde_json::to_value(&proof.proof_metadata).unwrap();
        }
        let ev = events.clone();
        Mock::given(method("GET"))
            .and(path(format!("/shares/{id}/access")))
            .respond_with(move |_: &Request| {
                ev.lock().unwrap().push("access".into());
                ResponseTemplate::new(200).set_body_json(access.clone())
            })
            .mount(&server)
            .await;
        let plaintext = share.sealed.clone().unwrap_or_else(|| {
            let file = share.file.as_ref().map(|(n, m)| (*n, m.as_str()));
            crate::envelope::build(&crate::envelope::Kind::of_upload(share.content_type, file), id, &share.plaintext).unwrap()
        });
        let sealed = encrypt_bytes(&plaintext, sealed_with);
        let mut opened = json!({
            "encryptedPayload": sealed.encrypted_payload,
            "encryptionMetadata": enc_json(&sealed),
            "contentType": share.content_type,
            "oneTimeRead": false,
        });
        if let Some((name, mime)) = &share.file {
            let (size, extension) = share.reported.unwrap_or((share.plaintext.len() as u64, ".txt"));
            opened["fileMetadata"] = json!({"filename": name, "mimeType": mime, "size": size, "extension": extension});
        }
        let ev = events.clone();
        Mock::given(method("POST"))
            .and(path(format!("/shares/{id}/open")))
            .and(body_partial_json(json!({"proof": proof.password_proof})))
            .respond_with(move |_: &Request| {
                ev.lock().unwrap().push("open".into());
                ResponseTemplate::new(200).set_body_json(opened.clone())
            })
            .mount(&server)
            .await;
        let ev = events.clone();
        Mock::given(method("POST"))
            .and(path(format!("/shares/{id}/open")))
            .respond_with(move |_: &Request| {
                ev.lock().unwrap().push("open".into());
                wrong.clone()
            })
            .mount(&server)
            .await;
        (Fake { server, events }, proof.password_proof)
    }

    fn share_access() -> Value {
        json!({"shareId": ID, "expiresAt": null, "oneTimeRead": false})
    }

    fn wrong_proof(secs: u64) -> ResponseTemplate {
        ResponseTemplate::new(401).set_body_json(json!({"code": "wrong_password", "retryAfterSeconds": secs}))
    }

    async fn fake(share: &Share) -> Fake {
        fake_with(ID, share, share_access(), wrong_proof(5), PASSWORD).await.0
    }

    struct Ran {
        result: anyhow::Result<()>,
        prompts: usize,
        printed: Vec<String>,
    }

    async fn go(fake: &Fake, input: &str, given: Option<&str>, typed: &str, dir: Option<String>) -> Ran {
        go_with(fake, input, given, typed, dir, ExtractOpts::default()).await
    }

    async fn go_with(fake: &Fake, input: &str, given: Option<&str>, typed: &str, dir: Option<String>, opts: ExtractOpts) -> Ran {
        let events = fake.events.clone();
        let mut prompts = 0;
        let mut printed = Vec::new();
        let result = get::run(
            input,
            given.map(str::to_owned),
            &mut || {
                prompts += 1;
                events.lock().unwrap().push("prompt".into());
                typed.to_owned()
            },
            dir,
            Some(fake.server.uri()),
            false,
            opts,
            &mut |s| printed.push(s.to_owned()),
        )
        .await;
        Ran { result, prompts, printed }
    }

    async fn requests(fake: &Fake) -> Vec<String> {
        fake.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| format!("{} {}", r.method, r.url.path()))
            .collect()
    }

    fn message(ran: &Ran) -> String {
        ran.result.as_ref().unwrap_err().to_string()
    }

    #[tokio::test]
    async fn a_share_opens_for_each_content_type_with_one_access_and_one_open() {
        let work = tempfile::tempdir().unwrap();
        let folder = work.path().join("proj");
        std::fs::create_dir_all(folder.join("src")).unwrap();
        std::fs::write(folder.join("readme.txt"), b"read me").unwrap();
        let zip = work.path().join("fixture.zip");
        crate::archive::pack(&folder, &zip).unwrap();
        let zip_bytes = std::fs::read(&zip).unwrap();

        let ids = ["k7m9xq2p", "k7m9xq2pa", "k7m9xq2pab", "k7m29xqp4tna"];
        let shares = [
            text("text", "top secret"),
            text("password", "hunter2"),
            file_share("note.txt", "application/octet-stream", b"file bytes"),
            file_share("proj.zip", crate::archive::FOLDER_MIME, &zip_bytes),
        ];
        for (id, share) in ids.iter().zip(shares.iter()) {
            let out = tempfile::tempdir().unwrap();
            let (f, _) = fake_with(id, share, json!({"shareId": id, "expiresAt": null, "oneTimeRead": false}), wrong_proof(5), PASSWORD).await;
            let ran = go(&f, id, None, PASSWORD, Some(out.path().to_str().unwrap().to_owned())).await;
            ran.result.as_ref().unwrap();
            assert_eq!(ran.prompts, 1, "{id}");
            assert_eq!(
                requests(&f).await,
                vec![format!("GET /shares/{id}/access"), format!("POST /shares/{id}/open")],
                "one access, one open: no metadata, payload or report-malformed ({id})"
            );
            match share.content_type {
                "text" | "password" => assert_eq!(ran.printed, vec![String::from_utf8(share.plaintext.clone()).unwrap()]),
                _ if share.file.as_ref().unwrap().0 == "note.txt" => {
                    assert_eq!(std::fs::read(out.path().join("note.txt")).unwrap(), b"file bytes");
                }
                _ => {
                    assert_eq!(std::fs::read(out.path().join("proj/readme.txt")).unwrap(), b"read me");
                    assert!(!out.path().join("proj.zip").exists());
                }
            }
        }
    }

    #[tokio::test]
    async fn a_password_given_with_p_is_used_exactly_as_typed_and_never_prompts() {
        let f = fake(&text("text", "x")).await;
        let ran = go(&f, ID, Some(PASSWORD), "never asked", None).await;
        ran.result.unwrap();
        assert_eq!(ran.prompts, 0);
        // The trimmed password gives another proof, so core says wrong.
        let f = fake(&text("text", "x")).await;
        let ran = go(&f, ID, Some(PASSWORD.trim()), "never asked", None).await;
        assert_eq!(message(&ran), "Wrong password. Try again in 5 seconds.");
    }

    #[tokio::test]
    async fn access_is_requested_before_the_prompt_and_open_after_it() {
        let f = fake(&text("text", "x")).await;
        go(&f, ID, None, PASSWORD, None).await.result.unwrap();
        assert_eq!(*f.events.lock().unwrap(), ["access", "prompt", "open"]);
    }

    #[tokio::test]
    async fn a_typed_dashed_upper_case_id_is_sent_plain() {
        let f = fake(&text("text", "x")).await;
        go(&f, "K7M2-9XQP-4TNA", None, PASSWORD, None).await.result.unwrap();
        assert_eq!(requests(&f).await[0], format!("GET /shares/{ID}/access"));
    }

    #[tokio::test]
    async fn during_a_wait_the_prompt_is_never_called_and_open_never_requested() {
        for (secs, sentence) in [
            (5u64, "Too many wrong passwords. Try again in 5 seconds."),
            (61, "Too many wrong passwords. Try again in 2 minutes."),
            (3600, "Too many wrong passwords. Try again in 1 hour."),
        ] {
            for given in [None, Some(PASSWORD)] {
                let mut body = share_access();
                body["retryAfterSeconds"] = json!(secs);
                let (f, _) = fake_with(ID, &text("text", "x"), body, wrong_proof(5), PASSWORD).await;
                let ran = go(&f, ID, given, PASSWORD, None).await;
                assert_eq!(message(&ran), sentence);
                assert_eq!(ran.prompts, 0);
                assert_eq!(requests(&f).await, vec![format!("GET /shares/{ID}/access")]);
            }
        }
    }

    #[tokio::test]
    async fn a_missing_share_never_prompts_and_says_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({"message": "share_unavailable"})))
            .mount(&server)
            .await;
        let f = Fake { server, events: Arc::default() };
        let ran = go(&f, ID, None, PASSWORD, None).await;
        assert!(message(&ran).contains("not found"));
        assert_eq!(ran.prompts, 0);
    }

    #[tokio::test]
    async fn a_wrong_password_prints_core_s_seconds_and_nothing_is_retried() {
        for secs in [5u64, 10] {
            let (f, _) = fake_with(ID, &text("text", "x"), share_access(), wrong_proof(secs), PASSWORD).await;
            let ran = go(&f, ID, None, "another password", None).await;
            assert_eq!(message(&ran), format!("Wrong password. Try again in {secs} seconds."));
            assert_eq!(ran.prompts, 1, "never asks again");
            assert_eq!(*f.events.lock().unwrap(), ["access", "prompt", "open"], "one try per run");
        }
    }

    #[tokio::test]
    async fn a_try_during_a_wait_is_the_wait_sentence_never_wrong_password() {
        let busy = ResponseTemplate::new(429).set_body_json(json!({"code": "retry_later", "retryAfterSeconds": 7}));
        let (f, _) = fake_with(ID, &text("text", "x"), share_access(), busy, PASSWORD).await;
        let ran = go(&f, ID, None, "another password", None).await;
        assert_eq!(message(&ran), "Too many wrong passwords. Try again in 7 seconds.");
        assert!(!message(&ran).contains("Wrong password"));
    }

    #[tokio::test]
    async fn the_fence_refuses_parameters_core_should_not_declare_and_open_is_never_called() {
        let proof = create_share_proof(PASSWORD).proof_metadata;
        let cases = [
            (json!({"salt": proof.salt, "iterations": 249_999, "kdf": "PBKDF2"}), "below the minimum"),
            (json!({"salt": proof.salt, "iterations": 250_000, "kdf": "scrypt"}), "does not support"),
            (json!({"salt": "AAECAwQFBgcICQoLDA0O", "iterations": 250_000, "kdf": "PBKDF2"}), "salt is not 16 bytes"),
        ];
        for (metadata, words) in cases {
            let mut body = share_access();
            body["proofMetadata"] = metadata.clone();
            let (f, _) = fake_with(ID, &text("text", "x"), body, wrong_proof(5), PASSWORD).await;
            let ran = go(&f, ID, None, PASSWORD, None).await;
            let shown = message(&ran);
            assert!(shown.contains(words));
            assert!(!requests(&f).await.iter().any(|r| r.contains("/open")), "{metadata}");
            assert_eq!(ran.prompts, 1, "the fence runs after the prompt: it needs no password but the library gives it one call");
        }
    }

    #[tokio::test]
    async fn a_step_is_printed_before_the_proof_is_derived() {
        let f = fake(&text("text", "x")).await;
        let _ = log_captured();
        go(&f, ID, None, PASSWORD, None).await.result.unwrap();
        let lines = log_captured();
        assert!(lines.iter().any(|l| l.contains("Checking password…")), "{lines:?}");
    }

    #[tokio::test]
    async fn a_share_the_proof_opens_but_the_password_cannot_decrypt_says_wrong_password_or_corrupted() {
        let (f, _) = fake_with(ID, &text("text", "x"), share_access(), wrong_proof(5), "a different content password").await;
        let ran = go(&f, ID, None, PASSWORD, None).await;
        assert_eq!(message(&ran), "Wrong password or corrupted data");
    }

    #[tokio::test]
    async fn a_share_destroyed_between_access_and_open_and_a_blocked_address_keep_today_s_messages() {
        let gone = ResponseTemplate::new(404).set_body_json(json!({"message": "share_unavailable"}));
        let (f, _) = fake_with(ID, &text("text", "x"), share_access(), gone, PASSWORD).await;
        assert_eq!(message(&go(&f, ID, None, "wrong one", None).await), "Share not found or already destroyed");

        let blocked = ResponseTemplate::new(429).set_body_json(json!({"code": "too_many_misses", "retryAfterSeconds": 120}));
        let (f, _) = fake_with(ID, &text("text", "x"), share_access(), blocked, PASSWORD).await;
        let shown = message(&go(&f, ID, None, "wrong one", None).await);
        assert!(shown.starts_with("Too many codes tried from this network."), "{shown}");
    }

    #[tokio::test]
    async fn an_answer_that_is_not_in_the_documented_shape_has_its_own_sentence_and_no_hint() {
        // access: 200 without the parameters; 200 that is not JSON; open: 200 that is not JSON.
        for body in [ResponseTemplate::new(200).set_body_json(json!({"shareId": ID})), ResponseTemplate::new(200).set_body_string("<html>")] {
            let server = MockServer::start().await;
            Mock::given(method("GET")).respond_with(body).mount(&server).await;
            let f = Fake { server, events: Arc::default() };
            let shown = message(&go(&f, ID, None, PASSWORD, None).await);
            assert_eq!(shown, MALFORMED_ANSWER);
            assert!(!shown.contains("Hint"));
        }
        let f = fake(&text("text", "x")).await;
        f.server.reset().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_json(share_access_with_metadata())).mount(&f.server).await;
        Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_string("not json")).mount(&f.server).await;
        assert_eq!(message(&go(&f, ID, None, PASSWORD, None).await), MALFORMED_ANSWER);
    }

    fn share_access_with_metadata() -> Value {
        let mut body = share_access();
        body["proofMetadata"] = serde_json::to_value(create_share_proof(PASSWORD).proof_metadata).unwrap();
        body
    }

    #[tokio::test]
    async fn a_server_error_keeps_the_connectivity_hint() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(500)).mount(&server).await;
        let f = Fake { server, events: Arc::default() };
        let shown = message(&go(&f, ID, None, PASSWORD, None).await);
        assert!(shown.contains("Hint: run `nullseal check server`"), "{shown}");
    }

    #[tokio::test]
    async fn a_short_password_is_refused_before_any_request() {
        let f = fake(&text("text", "x")).await;
        let ran = go(&f, ID, Some("ab"), "x", None).await;
        assert!(message(&ran).contains("at least 3 characters"));
        assert!(requests(&f).await.is_empty());
        // A short answer to the prompt is refused after access, before open.
        let f = fake(&text("text", "x")).await;
        let ran = go(&f, ID, None, "ab", None).await;
        assert!(message(&ran).contains("at least 3 characters"));
        assert_eq!(requests(&f).await, vec![format!("GET /shares/{ID}/access")]);
    }

    #[tokio::test]
    async fn a_password_of_exactly_the_minimum_length_reaches_open_and_one_character_fewer_does_not() {
        // "abc" is the minimum: the proof it makes is not the fake's, so core
        // answers "wrong" — but `open` was requested, which is the point.
        let f = fake(&text("text", "x")).await;
        let ran = go(&f, ID, Some("abc"), "never asked", None).await;
        assert_eq!(message(&ran), "Wrong password. Try again in 5 seconds.");
        assert_eq!(requests(&f).await, vec![format!("GET /shares/{ID}/access"), format!("POST /shares/{ID}/open")]);
        // Typed at the prompt: the same boundary.
        let f = fake(&text("text", "x")).await;
        let ran = go(&f, ID, None, "abc", None).await;
        assert_eq!(message(&ran), "Wrong password. Try again in 5 seconds.");
        assert_eq!(requests(&f).await.len(), 2);
        // One character fewer is refused with no `open`.
        let f = fake(&text("text", "x")).await;
        let ran = go(&f, ID, Some("ab"), "never asked", None).await;
        assert!(message(&ran).contains("at least 3 characters"));
        assert!(requests(&f).await.is_empty());
    }

    #[tokio::test]
    async fn an_open_says_decrypted_successfully_with_the_size_of_the_content() {
        let _normal = crate::commands::log::hold_normal_mode();
        let f = fake(&text("text", "top secret")).await;
        let _ = display_captured();
        go(&f, ID, None, PASSWORD, None).await.result.unwrap();
        let shown = display_captured();
        assert!(shown.iter().any(|l| l.contains("Decrypted successfully (10 B)")), "{shown:?}");
    }

    #[tokio::test]
    async fn the_expiry_in_the_access_answer_is_printed_nowhere() {
        let mut body = share_access();
        body["expiresAt"] = json!("2030-01-01T00:00:00.000Z");
        let (f, _) = fake_with(ID, &text("text", "x"), body, wrong_proof(5), PASSWORD).await;
        let _ = (log_captured(), display_captured());
        let ran = go(&f, ID, None, PASSWORD, None).await;
        let all = [log_captured(), display_captured(), ran.printed].concat().join("\n");
        assert!(!all.contains("2030"), "{all}");
    }

    // ── Task 165: the sealed name and type ───────────────────────────────

    use crate::envelope::EnvelopeError;

    /// `NSH1`, the length of `header_json`, the header and the body: a header written by hand.
    fn wrap(header: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = b"NSH1".to_vec();
        out.extend_from_slice(&(header.len() as u16).to_be_bytes());
        out.extend_from_slice(header);
        out.extend_from_slice(body);
        out
    }

    /// Every entry under `dir` with its bytes (or `<dir>`), sorted: "unchanged, byte for byte and entry for entry".
    fn snapshot(dir: &std::path::Path) -> Vec<(String, Option<Vec<u8>>)> {
        fn walk(root: &std::path::Path, at: &std::path::Path, out: &mut Vec<(String, Option<Vec<u8>>)>) {
            for entry in std::fs::read_dir(at).unwrap() {
                let path = entry.unwrap().path();
                let rel = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                if path.is_dir() {
                    out.push((rel, None));
                    walk(root, &path, out);
                } else {
                    out.push((rel, Some(std::fs::read(&path).unwrap())));
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, dir, &mut out);
        out.sort();
        out
    }

    fn envelope_error(ran: &Ran) -> &EnvelopeError {
        let found = ran.result.as_ref().unwrap_err().downcast_ref::<EnvelopeError>();
        assert!(found.is_some(), "not an envelope refusal");
        found.unwrap()
    }

    /// Run `get` of `share` into a fresh output folder that already holds `precious`
    /// (with `--replace-delete`); the refusal must leave the folder, the terminal and
    /// the status line untouched.
    async fn refused_with(share: &Share, want: EnvelopeError, label: &str) {
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out.path().join("Documents")).unwrap();
        std::fs::write(out.path().join("Documents/precious.txt"), b"keep me").unwrap();
        std::fs::write(out.path().join("loose.txt"), b"keep me too").unwrap();
        let before = snapshot(out.path());
        let (f, _) = fake_with(ID, share, share_access(), wrong_proof(5), PASSWORD).await;
        let _ = (log_captured(), display_captured());
        let _normal = crate::commands::log::hold_normal_mode();
        let opts = ExtractOpts { replace_delete: true, yes: true, ..ExtractOpts::default() };
        let ran = go_with(&f, ID, Some(PASSWORD), "", Some(out.path().to_str().unwrap().to_owned()), opts).await;
        assert_eq!(envelope_error(&ran), &want, "{label}");
        assert_eq!(snapshot(out.path()), before, "{label}: the output folder is untouched");
        assert!(ran.printed.is_empty(), "{label}: nothing printed: {:?}", ran.printed);
        let shown = [log_captured(), display_captured()].concat().join("\n");
        assert!(!shown.contains("Decrypted successfully") && !shown.contains("Saved") && !shown.contains("Extracted"), "{label}: {shown}");
        let all = [shown, ran.result.as_ref().unwrap_err().to_string()].join("\n");
        assert!(!all.contains("top secret") && !all.contains("keep me"), "{label}: no content in the message");
    }

    fn a_file() -> Share {
        file_share("Documents.zip", "application/octet-stream", b"top secret")
    }

    fn a_folder_share_of(name: &'static str, files: &[(&str, &str)]) -> Share {
        let work = tempfile::tempdir().unwrap();
        let folder = work.path().join("src-folder");
        for (rel, text) in files {
            std::fs::create_dir_all(folder.join(rel).parent().unwrap()).unwrap();
            std::fs::write(folder.join(rel), text).unwrap();
        }
        let zip = work.path().join("pack.zip");
        crate::archive::pack(&folder, &zip).unwrap();
        file_share(name, crate::archive::FOLDER_MIME, &std::fs::read(&zip).unwrap())
    }

    /// Task 191 (R1): content sealed for another share is refused whatever else is right: the
    /// password, the label, the magic. Nothing is printed, saved or deleted, also with `--replace-delete`.
    #[tokio::test]
    async fn content_sealed_for_another_share_is_refused_and_nothing_is_printed_or_saved() {
        let sealed_for = |other: &str| {
            let header = format!(r#"{{"contentType":"file","shareId":"{other}","filename":"Documents.zip","mimeType":"application/octet-stream"}}"#);
            sealed_as(a_file(), wrap(header.as_bytes(), b"top secret"))
        };
        // Another share; the same but for the last character; a prefix of the ID asked for (10 and 8
        // characters of its 12): never "close enough".
        for other in ["h7k0m2n1", "k7m29xqp4tn0", "k7m29xqp4t", "k7m29xqp"] {
            refused_with(&sealed_for(other), EnvelopeError::WrongShare, other).await;
        }
    }

    /// Task 191: another share's content and another share's label at once is "another share".
    #[tokio::test]
    async fn content_for_another_share_that_is_also_relabelled_is_refused_as_another_share() {
        let sealed = wrap(br#"{"contentType":"file","shareId":"h7k0m2n1","filename":"Photos.zip","mimeType":"application/octet-stream"}"#, b"top secret");
        refused_with(&sealed_as(a_file(), sealed), EnvelopeError::WrongShare, "another share and another name").await;
    }

    /// Task 191: a header with no `shareId` is damaged, with no fallback, however honest the rest.
    #[tokio::test]
    async fn a_header_with_no_share_id_is_refused_as_damaged_the_binding_cannot_be_stripped() {
        for (label, header) in [
            ("text", &br#"{"contentType":"text"}"#[..]),
            ("password", br#"{"contentType":"password"}"#),
            ("file", br#"{"contentType":"file","filename":"Documents.zip","mimeType":"application/octet-stream"}"#),
        ] {
            refused_with(&sealed_as(a_file(), wrap(header, b"top secret")), EnvelopeError::Damaged, label).await;
        }
    }

    /// The ID compared is the one the CLI sent, never the one in core's `access` answer (task 191, mutation: compare with core's).
    #[tokio::test]
    async fn the_id_compared_is_the_one_sent_not_the_one_core_names_in_its_answers() {
        // Core says the share is `h7k0m2n1` and serves content sealed for it, at the path of ID.
        let sealed = wrap(br#"{"contentType":"text","shareId":"h7k0m2n1"}"#, b"top secret");
        let access = json!({"shareId": "h7k0m2n1", "expiresAt": null, "oneTimeRead": false});
        let (f, _) = fake_with(ID, &sealed_as(text("text", "top secret"), sealed), access, wrong_proof(5), PASSWORD).await;
        let ran = go(&f, ID, Some(PASSWORD), "", None).await;
        assert_eq!(envelope_error(&ran), &EnvelopeError::WrongShare);
        assert!(ran.printed.is_empty());
    }

    /// Task 191 (R2): a look-alike spelling of a share ID that holds a zero and a one opens the share
    /// sealed for the canonical ID, and `access` and `open` get that canonical ID.
    #[tokio::test]
    async fn a_look_alike_spelling_opens_the_share_sealed_for_the_canonical_id_and_core_gets_the_canonical_id() {
        for typed in ["H7KO-M2NL", "h7ko m2nl", "H7K0M2N1", "https://nullseal.com/s/H7KO-M2NL", "s/h7kom2ni"] {
            let (f, _) = fake_with("h7k0m2n1", &text("text", "top secret"), json!({"shareId": "h7k0m2n1", "expiresAt": null, "oneTimeRead": false}), wrong_proof(5), PASSWORD).await;
            let ran = go(&f, typed, Some(PASSWORD), "", None).await;
            assert!(ran.result.is_ok(), "{typed}: {:?}", ran.result.as_ref().err());
            assert_eq!(ran.printed, ["top secret"], "{typed}");
            assert_eq!(requests(&f).await, ["GET /shares/h7k0m2n1/access", "POST /shares/h7k0m2n1/open"], "{typed}");
        }
    }

    /// Task 191 (R2): an input that is no valid share ID makes no request at all.
    #[tokio::test]
    async fn an_input_that_is_no_valid_share_id_is_refused_with_no_request() {
        let f = fake(&text("text", "x")).await;
        for typed in ["k7m29xqu", "https://nullseal.com/s/k7m29xqu", "s/k7m29xq", "k7m29xqp4tnaa", "-----"] {
            let ran = go(&f, typed, Some(PASSWORD), "", None).await;
            assert_eq!(message(&ran), crate::get_route::NOT_A_CODE, "{typed}");
            assert!(ran.printed.is_empty());
        }
        assert_eq!(requests(&f).await, Vec::<String>::new(), "no request was made for any of them");
    }

    #[tokio::test]
    async fn a_share_with_no_envelope_is_refused_as_the_old_format_and_nothing_is_saved() {
        for (label, raw) in [
            ("raw text", b"top secret".to_vec()),
            ("empty", Vec::new()),
            ("three bytes of the magic", b"NSH".to_vec()),
            ("another version", b"NSH2\x00\x02{}".to_vec()),
        ] {
            refused_with(&sealed_as(a_file(), raw), EnvelopeError::OldFormat, label).await;
        }
    }

    #[tokio::test]
    async fn a_magic_without_its_length_is_refused_as_damaged() {
        refused_with(&sealed_as(a_file(), b"NSH1\x00".to_vec()), EnvelopeError::Damaged, "magic and one length byte").await;
        refused_with(&sealed_as(a_file(), b"NSH1".to_vec()), EnvelopeError::Damaged, "magic only").await;
    }

    #[tokio::test]
    async fn a_header_length_of_zero_is_refused_as_damaged() {
        refused_with(&sealed_as(a_file(), [&b"NSH1\x00\x00"[..], br#"{"contentType":"text","shareId":"k7m29xqp4tna"}"#, b"top secret"].concat()), EnvelopeError::Damaged, "L = 0").await;
    }

    #[tokio::test]
    async fn a_header_length_of_one_is_refused_as_damaged() {
        refused_with(&sealed_as(a_file(), [&b"NSH1\x00\x01"[..], b"{", b"top secret"].concat()), EnvelopeError::Damaged, "L = 1").await;
    }

    #[tokio::test]
    async fn a_header_length_of_901_is_refused_as_damaged() {
        let mut raw = b"NSH1\x03\x85".to_vec();
        raw.extend_from_slice(&vec![b' '; 901]);
        refused_with(&sealed_as(a_file(), raw), EnvelopeError::Damaged, "L = 901").await;
    }

    #[tokio::test]
    async fn a_header_length_past_the_end_is_refused_as_damaged() {
        let raw = [&b"NSH1\x00\x40"[..], br#"{"contentType":"text","shareId":"k7m29xqp4tna"}"#].concat();
        refused_with(&sealed_as(a_file(), raw), EnvelopeError::Damaged, "L past the end").await;
    }

    #[tokio::test]
    async fn a_header_that_is_not_utf8_is_refused_as_damaged() {
        refused_with(&sealed_as(a_file(), wrap(&[0xff, 0xfe, 0xfd], b"top secret")), EnvelopeError::Damaged, "not UTF-8").await;
    }

    #[tokio::test]
    async fn invalid_utf8_inside_a_value_is_refused_as_damaged_not_repaired() {
        // The name holds a stray 0xFF byte: a lossy decode would turn it into U+FFFD and go on.
        let mut header = br#"{"contentType":"file","shareId":"k7m29xqp4tna","filename":"a"#.to_vec();
        header.push(0xff);
        header.extend_from_slice(br#"b","mimeType":"m"}"#);
        refused_with(&sealed_as(a_file(), wrap(&header, b"top secret")), EnvelopeError::Damaged, "0xFF inside a value").await;
    }

    #[tokio::test]
    async fn bytes_after_the_object_inside_the_header_length_are_refused_as_damaged() {
        let mut header = br#"{"contentType":"text","shareId":"k7m29xqp4tna"}"#.to_vec();
        header.push(0);
        refused_with(&sealed_as(text("text", "top secret"), wrap(&header, b"top secret")), EnvelopeError::Damaged, "a NUL after the object").await;
    }

    #[tokio::test]
    async fn a_header_that_is_not_an_object_is_refused_as_damaged() {
        for (label, header) in [("array", &br#"["file","a.txt","text/plain"]"#[..]), ("string", br#""file""#), ("text", b"hello there")] {
            refused_with(&sealed_as(a_file(), wrap(header, b"top secret")), EnvelopeError::Damaged, label).await;
        }
    }

    #[tokio::test]
    async fn a_header_with_a_missing_key_is_refused_as_damaged() {
        for (label, header) in [
            ("no contentType", &br#"{"shareId":"k7m29xqp4tna","filename":"Documents.zip","mimeType":"application/octet-stream"}"#[..]),
            ("no filename", br#"{"contentType":"file","shareId":"k7m29xqp4tna","mimeType":"application/octet-stream"}"#),
            ("no mimeType", br#"{"contentType":"file","shareId":"k7m29xqp4tna","filename":"Documents.zip"}"#),
        ] {
            refused_with(&sealed_as(a_file(), wrap(header, b"top secret")), EnvelopeError::Damaged, label).await;
        }
    }

    #[tokio::test]
    async fn a_header_with_an_extra_key_is_refused_as_damaged() {
        for (label, header) in [
            ("a file with a size", &br#"{"contentType":"file","shareId":"k7m29xqp4tna","filename":"Documents.zip","mimeType":"application/octet-stream","size":10}"#[..]),
            ("a text with a filename", br#"{"contentType":"text","shareId":"k7m29xqp4tna","filename":"x"}"#),
        ] {
            let mut share = sealed_as(a_file(), wrap(header, b"top secret"));
            share.content_type = if label.contains("text") { "text" } else { "file" };
            if share.content_type == "text" {
                share.file = None;
            }
            refused_with(&share, EnvelopeError::Damaged, label).await;
        }
    }

    #[tokio::test]
    async fn a_header_with_a_wrong_type_is_refused_as_damaged() {
        for (label, header) in [
            ("a number for the type", &br#"{"contentType":7,"shareId":"k7m29xqp4tna"}"#[..]),
            ("a number for the name", br#"{"contentType":"file","shareId":"k7m29xqp4tna","filename":7,"mimeType":"application/octet-stream"}"#),
            ("null for the mime type", br#"{"contentType":"file","shareId":"k7m29xqp4tna","filename":"Documents.zip","mimeType":null}"#),
        ] {
            refused_with(&sealed_as(a_file(), wrap(header, b"top secret")), EnvelopeError::Damaged, label).await;
        }
    }

    #[tokio::test]
    async fn an_empty_filename_or_mime_type_is_refused_as_damaged() {
        for (label, header) in [
            ("empty filename", &br#"{"contentType":"file","shareId":"k7m29xqp4tna","filename":"","mimeType":"application/octet-stream"}"#[..]),
            ("empty mimeType", br#"{"contentType":"file","shareId":"k7m29xqp4tna","filename":"Documents.zip","mimeType":""}"#),
        ] {
            refused_with(&sealed_as(a_file(), wrap(header, b"top secret")), EnvelopeError::Damaged, label).await;
        }
    }

    #[tokio::test]
    async fn an_unknown_content_type_is_refused_as_damaged() {
        refused_with(&sealed_as(a_file(), wrap(br#"{"contentType":"sync","shareId":"k7m29xqp4tna"}"#, b"top secret")), EnvelopeError::Damaged, "sync").await;
    }

    #[tokio::test]
    async fn a_clear_name_that_differs_from_the_sealed_one_is_refused_as_changed() {
        let honest = crate::envelope::build(&crate::envelope::Kind::of_upload("file", Some(("Photos.zip", "application/octet-stream"))), ID, b"top secret").unwrap();
        refused_with(&sealed_as(a_file(), honest), EnvelopeError::Changed, "name").await;
    }

    #[tokio::test]
    async fn a_clear_mime_type_that_differs_from_the_sealed_one_is_refused_as_changed() {
        let honest = crate::envelope::build(&crate::envelope::Kind::of_upload("file", Some(("Documents.zip", "text/plain"))), ID, b"top secret").unwrap();
        refused_with(&sealed_as(a_file(), honest), EnvelopeError::Changed, "mime type").await;
    }

    #[tokio::test]
    async fn a_clear_content_type_that_differs_from_the_sealed_one_is_refused_as_changed() {
        // Sealed as a password, reported as text.
        let sealed = crate::envelope::build(&crate::envelope::Kind::of_upload("password", None), ID, b"hunter2").unwrap();
        refused_with(&sealed_as(text("text", "hunter2"), sealed), EnvelopeError::Changed, "text vs password").await;
        // Sealed as a file, reported as text (with no file metadata).
        let sealed = crate::envelope::build(&crate::envelope::Kind::of_upload("file", Some(("a.txt", "text/plain"))), ID, b"x").unwrap();
        refused_with(&sealed_as(text("text", "x"), sealed), EnvelopeError::Changed, "file vs text").await;
    }

    #[tokio::test]
    async fn file_metadata_on_a_text_share_and_none_on_a_file_share_are_refused_as_changed() {
        // Sealed as text; the server adds a file name to it.
        let sealed = crate::envelope::build(&crate::envelope::Kind::of_upload("text", None), ID, b"top secret").unwrap();
        let mut reported = file_share("evil.zip", "application/octet-stream", b"top secret");
        reported.content_type = "text";
        refused_with(&sealed_as(reported, sealed), EnvelopeError::Changed, "metadata on a text").await;
        // Sealed as a file; the server drops the file metadata.
        let sealed = crate::envelope::build(&crate::envelope::Kind::of_upload("file", Some(("Documents.zip", "application/octet-stream"))), ID, b"top secret").unwrap();
        let mut reported = text("file", "top secret");
        reported.file = None;
        refused_with(&sealed_as(reported, sealed), EnvelopeError::Changed, "no metadata on a file").await;
    }

    #[tokio::test]
    async fn attack_a_folder_share_renamed_by_the_server_cannot_extract_into_another_folder_or_prune_it() {
        // The sender sealed "Photos.zip" (a folder). The server reports "Documents.zip".
        let honest = a_folder_share_of("Photos.zip", &[("img.txt", "a photo")]);
        let reported = Share { file: Some(("Documents.zip", crate::archive::FOLDER_MIME.into())), ..honest };
        refused_with(&reported_with_the_sealed_envelope(reported, "Photos.zip", crate::archive::FOLDER_MIME), EnvelopeError::Changed, "renamed folder").await;
    }

    #[tokio::test]
    async fn attack_the_folder_marker_put_on_a_plain_zip_by_the_server_cannot_extract_or_prune() {
        // The sender sealed a plain "Documents.zip"; the server reports the folder marker on it.
        let plain = a_folder_share_of("Documents.zip", &[("img.txt", "a zip the user sent")]);
        let reported = Share { file: Some(("Documents.zip", crate::archive::FOLDER_MIME.into())), ..plain };
        refused_with(&reported_with_the_sealed_envelope(reported, "Documents.zip", "application/octet-stream"), EnvelopeError::Changed, "marker on a plain zip").await;
    }

    /// `share` as the server reports it, with an envelope sealing `name` and `mime` around its body.
    fn reported_with_the_sealed_envelope(share: Share, name: &str, mime: &str) -> Share {
        let sealed = crate::envelope::build(&crate::envelope::Kind::of_upload("file", Some((name, mime))), ID, &share.plaintext).unwrap();
        sealed_as(share, sealed)
    }

    #[tokio::test]
    async fn a_folder_share_the_sender_sealed_is_still_extracted_and_pruned_by_the_sealed_name() {
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out.path().join("Photos")).unwrap();
        std::fs::write(out.path().join("Photos/stale.txt"), b"stale").unwrap();
        std::fs::create_dir_all(out.path().join("Documents")).unwrap();
        std::fs::write(out.path().join("Documents/precious.txt"), b"keep me").unwrap();
        let share = a_folder_share_of("Photos.zip", &[("img.txt", "a photo")]);
        let (f, _) = fake_with(ID, &share, share_access(), wrong_proof(5), PASSWORD).await;
        let opts = ExtractOpts { replace_delete: true, yes: true, ..ExtractOpts::default() };
        go_with(&f, ID, Some(PASSWORD), "", Some(out.path().to_str().unwrap().to_owned()), opts).await.result.unwrap();
        assert_eq!(std::fs::read(out.path().join("Photos/img.txt")).unwrap(), b"a photo");
        assert!(!out.path().join("Photos/stale.txt").exists(), "--replace-delete pruned the sealed folder");
        assert_eq!(std::fs::read(out.path().join("Documents/precious.txt")).unwrap(), b"keep me");
    }

    #[tokio::test]
    async fn the_clear_size_and_extension_changed_alone_are_accepted_and_not_used() {
        let out = tempfile::tempdir().unwrap();
        let mut share = file_share("note.txt", "text/plain", b"hello");
        share.reported = Some((9_999_999, ".exe"));
        let (f, _) = fake_with(ID, &share, share_access(), wrong_proof(5), PASSWORD).await;
        let _normal = crate::commands::log::hold_normal_mode();
        let _ = display_captured();
        go(&f, ID, Some(PASSWORD), "", Some(out.path().to_str().unwrap().to_owned())).await.result.unwrap();
        assert_eq!(std::fs::read(out.path().join("note.txt")).unwrap(), b"hello", "the sealed name, not the extension reported");
        let shown = display_captured();
        assert!(shown.iter().any(|l| l.contains("Decrypted successfully (5 B)")), "the body's length, not the clear size: {shown:?}");
    }

    #[tokio::test]
    async fn a_text_is_printed_from_the_body_without_the_envelope_and_an_empty_file_is_saved_empty() {
        let f = fake(&text("text", "hello é")).await;
        let ran = go(&f, ID, Some(PASSWORD), "", None).await;
        ran.result.unwrap();
        assert_eq!(ran.printed, vec!["hello é".to_owned()]);
        let out = tempfile::tempdir().unwrap();
        let (f, _) = fake_with(ID, &file_share("empty.bin", "application/octet-stream", b""), share_access(), wrong_proof(5), PASSWORD).await;
        go(&f, ID, Some(PASSWORD), "", Some(out.path().to_str().unwrap().to_owned())).await.result.unwrap();
        assert_eq!(std::fs::read(out.path().join("empty.bin")).unwrap(), b"");
    }

    #[tokio::test]
    async fn a_sealed_name_the_receive_rules_refuse_is_still_refused_by_them_after_the_envelope() {
        // The sender sealed (and the server reported) a name that climbs out of -o.
        let out = tempfile::tempdir().unwrap();
        let share = file_share("../outside.txt", "text/plain", b"x");
        let (f, _) = fake_with(ID, &share, share_access(), wrong_proof(5), PASSWORD).await;
        let ran = go(&f, ID, Some(PASSWORD), "", Some(out.path().to_str().unwrap().to_owned())).await;
        assert!(ran.result.unwrap_err().downcast_ref::<EnvelopeError>().is_none());
        assert!(snapshot(out.path()).is_empty());
    }

    // ── Task 364: a web clip (`html` share) ──────────────────────────────

    use crate::clip::tests::{body_of, container, container_of, html_core, html_plaintext, open_bodies, unhex, PNG, VECTORS_JSON};

    fn out_dir() -> (tempfile::TempDir, String) {
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().to_str().unwrap().to_owned();
        (out, dir)
    }

    fn files_in(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    async fn get_from(server: &MockServer, id: &str, dir: &str) -> (anyhow::Result<()>, Vec<String>) {
        get_with(server, id, PASSWORD, dir).await
    }

    async fn get_with(server: &MockServer, id: &str, password: &str, dir: &str) -> (anyhow::Result<()>, Vec<String>) {
        let mut printed = Vec::new();
        let result = get::run(
            id,
            Some(password.to_owned()),
            &mut String::new,
            Some(dir.to_owned()),
            Some(server.uri()),
            false,
            ExtractOpts::default(),
            &mut |s| printed.push(s.to_owned()),
        )
        .await;
        (result, printed)
    }


    /// An `open` that answers every request with `answer`.
    async fn core_that_answers_open(answer: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        let mut access = share_access();
        access["proofMetadata"] = serde_json::to_value(create_share_proof(PASSWORD).proof_metadata).unwrap();
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_json(access)).mount(&server).await;
        Mock::given(method("POST")).respond_with(answer).mount(&server).await;
        server
    }

    fn not_accepted(content_type: Value) -> ResponseTemplate {
        ResponseTemplate::new(409).set_body_json(json!({"code": "type_not_accepted", "contentType": content_type}))
    }


    #[tokio::test]
    async fn a_share_that_is_not_a_clip_is_opened_once_and_never_told_what_the_client_accepts() {
        for share in [text("text", "x"), text("password", "x"), file_share("a.txt", "text/plain", b"x")] {
            let (f, proof) = fake_with(ID, &share, share_access(), wrong_proof(5), PASSWORD).await;
            let (_out, dir) = out_dir();
            get_from(&f.server, ID, &dir).await.0.unwrap();
            assert_eq!(open_bodies(&f.server).await, [json!({"proof": proof})]);
        }
    }

    #[tokio::test]
    async fn a_409_that_names_a_type_this_build_does_not_know_says_so_and_asks_no_second_time() {
        for name in ["video", "html5", "HTML", "", "sync", "x\u{1b}[2J"] {
            let server = core_that_answers_open(not_accepted(json!(name))).await;
            let (out, dir) = out_dir();
            let (result, printed) = get_from(&server, ID, &dir).await;
            assert_eq!(
                result.unwrap_err().to_string(),
                "This share needs a newer version of NullSeal. It was not used up.",
                "{name:?}"
            );
            assert_eq!(open_bodies(&server).await.len(), 1, "{name:?}: no second request");
            assert!(printed.is_empty());
            assert!(files_in(out.path()).is_empty());
        }
    }

    #[tokio::test]
    async fn every_other_409_is_handled_as_it_is_today() {
        for (label, answer) in [
            ("no body", ResponseTemplate::new(409)),
            ("another code", ResponseTemplate::new(409).set_body_json(json!({"code": "share_id_taken", "contentType": "video"}))),
            ("no type named", ResponseTemplate::new(409).set_body_json(json!({"code": "type_not_accepted"}))),
            ("a number for the type", not_accepted(json!(7))),
            ("a type every build knows", not_accepted(json!("text"))),
            ("a type every build knows", not_accepted(json!("password"))),
            ("a type every build knows", not_accepted(json!("file"))),
        ] {
            let server = core_that_answers_open(answer).await;
            let (_out, dir) = out_dir();
            let shown = get_from(&server, ID, &dir).await.0.unwrap_err().to_string();
            assert!(shown.starts_with(&format!("server returned HTTP 409 for {}", server.uri())), "{label}: {shown}");
            assert!(shown.contains("Hint: run `nullseal check server`"), "{label}: {shown}");
            assert_eq!(open_bodies(&server).await.len(), 1, "{label}: no second request");
        }
    }

    #[tokio::test]
    async fn a_second_409_is_not_answered_with_a_third_request() {
        let server = core_that_answers_open(not_accepted(json!("html"))).await;
        let (out, dir) = out_dir();
        let shown = get_from(&server, ID, &dir).await.0.unwrap_err().to_string();
        assert!(shown.starts_with("server returned HTTP 409"), "{shown}");
        assert_eq!(open_bodies(&server).await.len(), 2);
        assert!(files_in(out.path()).is_empty());
    }

    #[tokio::test]
    async fn a_wrong_password_on_an_html_share_is_answered_as_on_any_share() {
        let server = html_core(ID, "another password", &container(b"<p>x</p>", &[])).await;
        let (_out, dir) = out_dir();
        assert_eq!(get_from(&server, ID, &dir).await.0.unwrap_err().to_string(), "Wrong password. Try again in 5 seconds.");
        assert_eq!(open_bodies(&server).await.len(), 1);
    }

    #[tokio::test]
    // The lock only keeps another test from muting the lines this one says must not be there.
    #[allow(clippy::await_holding_lock)]
    async fn a_broken_vector_is_refused_as_damaged_and_nothing_is_written_or_said() {
        let vectors: Value = serde_json::from_str(VECTORS_JSON).unwrap();
        for case in vectors["broken"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let server = html_core(ID, PASSWORD, &container_of(case)).await;
            let (out, dir) = out_dir();
            let _normal = crate::commands::log::hold_normal_mode();
            let _ = (log_captured(), display_captured());
            let (result, printed) = get_from(&server, ID, &dir).await;
            assert_eq!(
                result.unwrap_err().downcast_ref::<EnvelopeError>(),
                Some(&EnvelopeError::Damaged),
                "{name}"
            );
            assert!(files_in(out.path()).is_empty(), "{name}: written");
            assert!(printed.is_empty(), "{name}");
            let shown = [log_captured(), display_captured()].concat().join("\n");
            assert!(!shown.contains("Decrypted successfully") && !shown.contains("Saved"), "{name}: {shown}");
        }
    }

    /// A clip whose sealed header says `html` but whose clear type is another is refused as changed.
    #[tokio::test]
    async fn a_clip_the_server_reports_as_another_type_is_refused_as_changed() {
        let share = sealed_as(text("text", "x"), html_plaintext(ID, &container(b"<p>x</p>", &[])));
        refused_with(&share, EnvelopeError::Changed, "html reported as text").await;
    }

    #[tokio::test]
    async fn an_html_share_is_opened_with_accepts_only_after_core_s_409_in_exactly_two_opens() {
        let server = html_core(ID, PASSWORD, &container(b"<p>hello</p>", &[])).await;
        let (out, dir) = out_dir();
        get_from(&server, ID, &dir).await.0.unwrap();
        let proof = derive_share_proof_of(&server).await;
        assert_eq!(open_bodies(&server).await, [json!({"proof": proof}), json!({"proof": proof, "accepts": ["html"]})]);
        assert_eq!(files_in(out.path()), [format!("nullseal-{ID}.html")]);
        assert_eq!(body_of(&std::fs::read_to_string(out.path().join(format!("nullseal-{ID}.html"))).unwrap()), "<p>hello</p>");
    }

    /// The proof the fake expects, taken from the first `open`.
    async fn derive_share_proof_of(server: &MockServer) -> String {
        open_bodies(server).await[0]["proof"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn every_valid_vector_is_saved_as_one_file_with_its_images_embedded() {
        let vectors: Value = serde_json::from_str(VECTORS_JSON).unwrap();
        for case in vectors["valid"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let bytes = container_of(case);
            let server = html_core(ID, PASSWORD, &bytes).await;
            let (out, dir) = out_dir();
            get_from(&server, ID, &dir).await.0.expect(name);
            assert_eq!(files_in(out.path()), [format!("nullseal-{ID}.html")], "{name}");
            let file = std::fs::read_to_string(out.path().join(format!("nullseal-{ID}.html"))).unwrap();
            let clip = crate::clip::read(&bytes).unwrap();
            assert_eq!(file, crate::clip::document(&clip).unwrap(), "{name}");
        }
    }

    /// The leader's sealed example, from its ciphertext to the saved file.
    #[tokio::test]
    async fn the_sealed_example_goes_from_its_ciphertext_to_the_saved_file() {
        let vectors: Value = serde_json::from_str(VECTORS_JSON).unwrap();
        let sealed = &vectors["sealed"];
        let text_of = |key: &str| sealed[key].as_str().unwrap().to_owned();
        let (id, password) = (text_of("shareId"), text_of("password"));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/shares/{id}/access")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "shareId": id, "expiresAt": null, "oneTimeRead": true,
                "proofMetadata": {"salt": sealed["proofSaltB64"], "iterations": sealed["iterations"], "kdf": "PBKDF2"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/shares/{id}/open")))
            .and(body_partial_json(json!({"proof": sealed["proof"], "accepts": ["html"]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "encryptedPayload": sealed["encryptedPayloadB64"],
                "encryptionMetadata": {"algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": sealed["iterations"], "salt": sealed["saltB64"], "iv": sealed["ivB64"]},
                "contentType": "html", "oneTimeRead": true,
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/shares/{id}/open")))
            .and(body_partial_json(json!({"proof": sealed["proof"]})))
            .respond_with(not_accepted(json!("html")))
            .mount(&server)
            .await;
        let (out, dir) = out_dir();
        let (result, printed) = get_with(&server, &id, &password, &dir).await;
        result.unwrap();
        assert!(printed.is_empty());
        let file = std::fs::read_to_string(out.path().join(format!("nullseal-{id}.html"))).unwrap();
        let plaintext = unhex(sealed["plaintextHex"].as_str().unwrap());
        let body = crate::envelope::open(&plaintext, &id).unwrap().body;
        assert_eq!(file, crate::clip::document(&crate::clip::read(&body).unwrap()).unwrap());
        // The example has three images, the third of no known type: its text stays, the others are embedded.
        let inside = body_of(&file);
        assert_eq!(inside.matches("src=\"data:image/").count(), 2, "{inside}");
        assert!(inside.contains("not an image") && !inside.contains("onclick") && !inside.contains("x()"), "{inside}");
        let cleaned = sealed["expect"]["cleaned"].as_str().unwrap();
        let fragment = crate::clip::read(&body).unwrap().fragment.to_owned();
        assert_eq!(crate::clip::tests::tokens(&crate::clip::clean(&fragment, &[true, true, false])), crate::clip::tests::tokens(cleaned));
    }

    #[tokio::test]
    async fn the_name_never_comes_from_the_clip_a_taken_name_is_numbered_and_nothing_is_overwritten() {
        let body = container(b"<h1>../../evil.sh</h1><h2>x.exe</h2><a title=\"nullseal\">c</a>", &[PNG]);
        let server = html_core(ID, PASSWORD, &body).await;
        let (out, dir) = out_dir();
        std::fs::write(out.path().join(format!("nullseal-{ID}.html")), b"mine").unwrap();
        get_from(&server, ID, &dir).await.0.unwrap();
        get_from(&server, ID, &dir).await.0.unwrap();
        assert_eq!(
            files_in(out.path()),
            [format!("nullseal-{ID} (1).html"), format!("nullseal-{ID} (2).html"), format!("nullseal-{ID}.html")]
        );
        assert_eq!(std::fs::read(out.path().join(format!("nullseal-{ID}.html"))).unwrap(), b"mine");
    }

    /// `--verbose` gives the sizes and the number of images, never a title, an address or text.
    #[tokio::test]
    async fn the_verbose_lines_of_a_clip_give_sizes_and_the_number_of_images_and_nothing_of_it() {
        let fragment = r#"<h1>CANARY-title</h1><p><a href="https://canary.example.test/x" title="CANARY-hover">CANARY-link</a><img src="image:0" alt="CANARY-alt"></p>"#;
        let server = html_core(ID, PASSWORD, &container(fragment.as_bytes(), &[PNG, PNG])).await;
        let (_out, dir) = out_dir();
        let _ = (log_captured(), display_captured());
        let (result, printed) = get_from(&server, ID, &dir).await;
        result.unwrap();
        let shown = [log_captured(), display_captured(), printed].concat().join("\n");
        assert!(shown.contains(&format!("web clip: {} B of HTML, 2 image(s) of {} B", fragment.len(), 2 * PNG.len())), "{shown}");
        for canary in ["CANARY", "canary.example"] {
            assert!(!shown.contains(canary), "{canary}: {shown}");
        }
    }

    /// Task 364 review, M1: markup that hides an `img` from the count of the raw text is refused where the
    /// image would be embedded once too often, and nothing is written.
    #[tokio::test]
    // The lock only keeps another test from muting the lines this one says must not be there.
    #[allow(clippy::await_holding_lock)]
    async fn a_clip_that_hides_its_images_from_the_raw_count_is_refused_and_nothing_is_written() {
        let image = crate::clip::tests::mib_png();
        let fragment = r#"<style><!--</style><img src="image:0">-->"#.repeat(17);
        let server = html_core(ID, PASSWORD, &container(fragment.as_bytes(), &[&image])).await;
        let (out, dir) = out_dir();
        let _normal = crate::commands::log::hold_normal_mode();
        let _ = (log_captured(), display_captured());
        let (result, printed) = get_from(&server, ID, &dir).await;
        assert_eq!(result.unwrap_err().downcast_ref::<EnvelopeError>(), Some(&EnvelopeError::Damaged));
        assert!(files_in(out.path()).is_empty());
        assert!(printed.is_empty());
        let shown = [log_captured(), display_captured()].concat().join("\n");
        assert!(
            !shown.contains("Decrypted successfully") && !shown.contains("Saved"),
            "{shown}"
        );
    }

    /// Task 364 review, M1: one image named past 16 MiB of bytes is refused as damaged, before anything
    /// is written or said to be opened.
    #[tokio::test]
    // The lock only keeps another test from muting the lines this one says must not be there.
    #[allow(clippy::await_holding_lock)]
    async fn a_clip_that_names_an_image_too_often_is_refused_and_nothing_is_written_or_said() {
        let image = crate::clip::tests::mib_png();
        let fragment = r#"<img src="image:0">"#.repeat(17);
        let server = html_core(ID, PASSWORD, &container(fragment.as_bytes(), &[&image])).await;
        let (out, dir) = out_dir();
        let _normal = crate::commands::log::hold_normal_mode();
        let _ = (log_captured(), display_captured());
        let (result, printed) = get_from(&server, ID, &dir).await;
        assert_eq!(result.unwrap_err().downcast_ref::<EnvelopeError>(), Some(&EnvelopeError::Damaged));
        assert!(files_in(out.path()).is_empty());
        assert!(printed.is_empty());
        let shown = [log_captured(), display_captured()].concat().join("\n");
        assert!(!shown.contains("Decrypted successfully") && !shown.contains("Saved"), "{shown}");
    }

    // ── The leak canary ──────────────────────────────────────────────────

    /// A stateful fake core: it keeps what `POST /shares` and `PUT` stored and
    /// answers `access`, `open` and the owner verify from it.
    async fn stateful_core() -> MockServer {
        let server = MockServer::start().await;
        let stored: Arc<Mutex<Option<Value>>> = Arc::default();
        let s = stored.clone();
        Mock::given(method("POST")).and(path("/shares")).respond_with(move |r: &Request| {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            // An honest core: the ID is the one proposed (the test draws `k7m9xq2p` through the seam).
            let id = body["shareId"].as_str().unwrap().to_owned();
            *s.lock().unwrap() = Some(body);
            ResponseTemplate::new(201).set_body_json(json!({
                "shareId": id, "shareUrl": format!("https://core.test/s/{id}"),
                "ownerCode": format!("{id}@ownersecret"), "expiresAt": null
            }))
        }).mount(&server).await;
        let s = stored.clone();
        Mock::given(method("GET")).and(path("/shares/k7m9xq2p/access")).respond_with(move |_: &Request| {
            let share = s.lock().unwrap().clone().unwrap();
            ResponseTemplate::new(200).set_body_json(json!({
                "shareId": "k7m9xq2p", "proofMetadata": share["proofMetadata"],
                "expiresAt": null, "oneTimeRead": share["oneTimeRead"]
            }))
        }).mount(&server).await;
        let s = stored.clone();
        Mock::given(method("POST")).and(path("/shares/k7m9xq2p/open")).respond_with(move |r: &Request| {
            let share = s.lock().unwrap().clone().unwrap();
            let sent: Value = serde_json::from_slice(&r.body).unwrap();
            if sent["proof"] == share["passwordProof"] {
                ResponseTemplate::new(200).set_body_json(json!({
                    "encryptedPayload": share["encryptedPayload"], "encryptionMetadata": share["encryptionMetadata"],
                    "contentType": share["contentType"], "oneTimeRead": share["oneTimeRead"]
                }))
            } else {
                wrong_proof(5)
            }
        }).mount(&server).await;
        Mock::given(method("POST")).and(path("/shares/manage/verify")).respond_with(json_ok(json!({
            "shareId": "k7m9xq2p", "contentType": "text", "oneTimeRead": true, "expiresAt": null,
            "createdAt": "2026-01-01T00:00:00.000Z"
        }))).mount(&server).await;
        let s = stored.clone();
        Mock::given(method("PUT")).and(path("/shares/k7m9xq2p")).respond_with(move |r: &Request| {
            let sent: Value = serde_json::from_slice(&r.body).unwrap();
            let mut share = s.lock().unwrap();
            let kept = share.as_mut().unwrap();
            for key in ["encryptedPayload", "encryptionMetadata", "passwordProof", "proofMetadata"] {
                kept[key] = sent[key].clone();
            }
            ResponseTemplate::new(200).set_body_json(json!({}))
        }).mount(&server).await;
        server
    }

    fn json_ok(body: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }

    #[tokio::test]
    async fn the_password_and_the_proofs_leak_nowhere_over_share_wrong_get_right_get_and_replace() {
        use crate::commands::{manage, share};
        use crate::share_proof::{derive_share_proof, ProofMetadata};
        let _normal = crate::commands::log::hold_normal_mode();
        crate::site::set_for_this_thread(None);
        let (right, wrong, new_pw) = ("canary-Right-Pw-71", "canary-Wrong-Pw-82", "canary-New-Pw-93");
        let server = stateful_core().await;
        let url = server.uri();
        let (_, _, _) = (log_captured(), display_captured(), ());
        let mut printed: Vec<String> = Vec::new();
        let mut sink = |s: &str| printed.push(s.to_owned());
        // The share ID the CLI draws is fixed through the test seam: the letters of `k7m9xq2p`.
        crate::ids::draw_from_for_test(vec![vec![19, 7, 20, 9, 29, 23, 2, 22]]);
        share::run("a secret text", right, "u", "txt", Some(url.clone()), None, true, false, &mut sink).await.unwrap();
        for (password, ok) in [(wrong, false), (right, true)] {
            let result = get::run(
                "k7m9xq2p", Some(password.to_owned()), &mut String::new, None, Some(url.clone()), false,
                ExtractOpts::default(), &mut sink,
            ).await;
            assert_eq!(result.is_ok(), ok);
            // What `main` prints on a failure is the error's text: it is output too.
            sink(&result.err().map(|e| e.to_string()).unwrap_or_default());
        }
        manage::run("k7m9xq2p@ownersecret", "replace", Some("new text".into()), Some(new_pw.into()), "txt", Some(url.clone()), &mut sink)
            .await
            .unwrap();

        // The proofs, derived the way core's stored parameters say.
        let requests = server.received_requests().await.unwrap();
        let body_of = |m: &str, p: &str| -> Value {
            let r = requests.iter().find(|r| r.method.as_str() == m && r.url.path() == p).unwrap();
            serde_json::from_slice(&r.body).unwrap()
        };
        let created = body_of("POST", "/shares");
        let metadata: ProofMetadata = serde_json::from_value(created["proofMetadata"].clone()).unwrap();
        let replaced = body_of("PUT", "/shares/k7m9xq2p");
        let proofs = [
            created["passwordProof"].as_str().unwrap().to_owned(),
            derive_share_proof(wrong, &metadata).unwrap(),
            replaced["passwordProof"].as_str().unwrap().to_owned(),
        ];
        assert_eq!(derive_share_proof(right, &metadata).unwrap(), proofs[0]);

        // Passwords: in no request, anywhere. Proofs: only in the bodies of
        // POST /shares, POST …/open and PUT, never in a URL or a header.
        let secrets = [right, wrong, new_pw];
        let everything = |r: &Request| format!("{} {} {:?} {}", r.method, r.url, r.headers, String::from_utf8_lossy(&r.body));
        let outside_the_body = |r: &Request| format!("{} {:?}", r.url, r.headers);
        let password_leaks = requests.iter().flat_map(|r| secrets.iter().map(move |s| (r, *s))).filter(|(r, s)| everything(r).contains(s)).count();
        assert_eq!(password_leaks, 0);
        let proof_leaks_outside_the_body = requests.iter().flat_map(|r| proofs.iter().map(move |p| (r, p))).filter(|(r, p)| outside_the_body(r).contains(p.as_str())).count();
        assert_eq!(proof_leaks_outside_the_body, 0);
        let proofs_in_a_request_that_may_not_carry_them = requests
            .iter()
            .filter(|r| !(matches!(r.method.as_str(), "POST" | "PUT") && (r.url.path() == "/shares" || r.url.path().ends_with("/open") || r.url.path() == "/shares/k7m9xq2p")))
            .flat_map(|r| proofs.iter().map(move |p| (r, p)))
            .filter(|(r, p)| everything(r).contains(p.as_str()))
            .count();
        assert_eq!(proofs_in_a_request_that_may_not_carry_them, 0);
        // Output at every verbosity: nothing printed or logged carries either.
        let all = [log_captured(), display_captured(), printed].concat().join("\n");
        let in_the_output = secrets.iter().copied().chain(proofs.iter().map(String::as_str)).filter(|secret| all.contains(secret)).count();
        assert_eq!(in_the_output, 0);
        assert!(all.contains("Wrong password. Try again in 5 seconds."));
    }
}
