//! The create an upload share makes (tasks 120, 191; design §3, §8; contract
//! `docs/tasks/share-binding/CONTRACT.md` §2, "The creator").
//!
//! The CLI draws the share's ID itself (a fresh one per attempt, from the operating system's
//! CSPRNG), seals it inside the content, and sends it as `shareId`. For each attempt, nothing
//! of the one before is reused: a new ID, a new content salt, IV and key (a new
//! `encrypt_bytes`), a new proof salt and proof. Re-sealing other plaintext under the same key
//! and IV would be AES-GCM nonce reuse. The password and the proof live for the duration of the
//! call: neither is logged, neither is in an error.
//!
//! The answer is checked before anything is printed, and the link printed is built here from the
//! ID the CLI drew (`ids::upload_share_link`), never taken from core's `shareUrl`.

use anyhow::{anyhow, bail, Result};

use crate::api::{ApiClient, ApiError, CreateShareResponse, FileMetadata};
use crate::api_share::CreateShareBody;
use crate::crypto::encrypt_bytes;
use crate::envelope::{self, Kind};
use crate::share_proof::create_share_proof;

/// At most this many attempts in all (contract §2 step 5).
pub const MAX_ATTEMPTS: usize = 3;

/// What the person is told when all attempts met a taken ID.
pub const NO_FREE_ID: &str = "Could not get a free share ID; try again.";

/// What the person is told when core's `201` does not describe the share that was sent.
pub const ANSWER_MISMATCH: &str =
    "The server's answer does not match the share that was sent, so no link and no owner code are shown. Try again.";

/// Everything a create needs: the plaintext content, not yet sealed (each attempt seals it again).
pub struct Upload<'a> {
    pub content_type: &'a str,
    pub body: &'a [u8],
    pub file_metadata: Option<FileMetadata>,
    pub one_time_read: bool,
    pub expires_at: Option<String>,
    pub no_expiry: Option<bool>,
    /// The length of the ID to propose (`ids::proposed_share_id_length`).
    pub id_len: usize,
}

/// A share core created, as the CLI shows it: the ID it drew, the owner code core made (checked to
/// carry that ID), and the link the CLI built (`None` when there is no base to build it on).
#[derive(Debug, PartialEq, Eq)]
pub struct Created {
    pub share_id: String,
    pub owner_code: String,
    pub link: Option<String>,
}

/// The owner code of a `201` that describes the share sent, else `None`: its `shareId` equals the
/// proposal as an exact string, and its `ownerCode` is the proposal, `@`, then a non-empty secret
/// with no `@`.
pub(crate) fn checked_owner_code<'a>(proposal: &str, answer: &'a CreateShareResponse) -> Option<&'a str> {
    if answer.share_id.as_deref() != Some(proposal) {
        return None;
    }
    let owner_code = answer.owner_code.as_deref()?;
    let secret = owner_code.strip_prefix(proposal)?.strip_prefix('@')?;
    (!secret.is_empty() && !secret.contains('@')).then_some(owner_code)
}

/// Create the share. Up to [`MAX_ATTEMPTS`] attempts, each one sealed afresh; see the module doc.
pub async fn create(client: &ApiClient, upload: Upload<'_>, password: &str) -> Result<Created> {
    let kind = Kind::of_upload(
        upload.content_type,
        upload.file_metadata.as_ref().map(|fm| (fm.filename.as_str(), fm.mime_type.as_str())),
    );
    for attempt in 1..=MAX_ATTEMPTS {
        let spinner = super::display::Spinner::start(&format!("Encrypting {} …", super::format_size(upload.body.len())));
        let share_id = crate::ids::generate_share_id(upload.id_len)?;
        let plaintext = envelope::build(&kind, &share_id, upload.body)?;
        let sealed = encrypt_bytes(&plaintext, password);
        let proof = create_share_proof(password);
        drop(spinner);

        super::log::step(&format!("Uploading {} bytes…", sealed.encrypted_payload.len()));
        let request = CreateShareBody {
            share_id: share_id.clone(),
            content_type: upload.content_type.to_owned(),
            encrypted_payload: sealed.encrypted_payload,
            encryption_metadata: sealed.encryption_metadata,
            file_metadata: upload.file_metadata.clone(),
            one_time_read: upload.one_time_read,
            expires_at: upload.expires_at.clone(),
            no_expiry: upload.no_expiry,
            password_proof: proof.password_proof,
            proof_metadata: proof.proof_metadata,
        };
        match client.create_share(&request).await {
            Ok(answer) => {
                let Some(owner_code) = checked_owner_code(&share_id, &answer) else {
                    bail!(ANSWER_MISMATCH);
                };
                let link = crate::ids::upload_share_link(crate::site::user_url().as_deref(), &share_id, answer.share_url.as_deref());
                return Ok(Created { owner_code: owner_code.to_owned(), share_id, link });
            }
            Err(ApiError::ShareIdTaken) => super::log::event(&format!("share ID taken (attempt {attempt} of {MAX_ATTEMPTS})")),
            Err(other) => return Err(super::with_conn_hint(other)),
        }
    }
    Err(anyhow!(NO_FREE_ID))
}

/// Test-only fakes of core's create, shared by the tests of `share` and `get`.
#[cfg(test)]
pub(crate) mod test_support {
    use serde_json::{json, Value};
    use wiremock::{Request, Respond, ResponseTemplate};

    /// An honest core: it answers a create with `201` for the `shareId` it was sent, a link on its own
    /// host, and an owner code that carries that ID.
    pub struct HonestCreate;

    /// What an honest core answers for `id`.
    pub fn honest_answer(id: &str) -> Value {
        json!({"shareId": id, "shareUrl": format!("https://nullseal.com/s/{id}"), "ownerCode": format!("{id}@ownersecret"), "expiresAt": null})
    }

    /// The `shareId` a create request body proposed.
    pub fn proposed_id(request: &Request) -> String {
        let body: Value = serde_json::from_slice(&request.body).expect("a create body is JSON");
        body["shareId"].as_str().expect("a create body carries a shareId").to_owned()
    }

    impl Respond for HonestCreate {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            ResponseTemplate::new(201).set_body_json(honest_answer(&proposed_id(request)))
        }
    }

    /// A core that answers each create from `script` in turn (the last answer repeats): a function of the
    /// request, so an answer can echo the proposal.
    pub struct CreateScript {
        script: Vec<Step>,
        next: std::sync::atomic::AtomicUsize,
    }

    /// One answer of a [`CreateScript`].
    pub type Step = Box<dyn Fn(&Request) -> ResponseTemplate + Send + Sync>;

    /// A step from a closure.
    pub fn step(f: impl Fn(&Request) -> ResponseTemplate + Send + Sync + 'static) -> Step {
        Box::new(f)
    }

    impl CreateScript {
        pub fn new(script: Vec<Step>) -> Self {
            CreateScript { script, next: std::sync::atomic::AtomicUsize::new(0) }
        }
    }

    impl Respond for CreateScript {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let at = self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst).min(self.script.len() - 1);
            (self.script[at])(request)
        }
    }

    pub fn taken() -> ResponseTemplate {
        ResponseTemplate::new(409).set_body_json(json!({"code": "share_id_taken"}))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{honest_answer, proposed_id, step, taken, CreateScript, HonestCreate};
    use super::*;
    use crate::share_proof::{derive_share_proof, ProofMetadata};
    use serde_json::{json, Value};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PASSWORD: &str = "  Mixed Case Pass  ";

    async fn setup(responder: impl wiremock::Respond + 'static) -> (MockServer, ApiClient) {
        let server = MockServer::start().await;
        Mock::given(method("POST")).and(path("/shares")).respond_with(responder).mount(&server).await;
        let client = ApiClient::new(server.uri());
        (server, client)
    }

    fn upload<'a>(
        content_type: &'a str,
        plaintext: &'a [u8],
        file: bool,
        expires_at: Option<&str>,
        no_expiry: Option<bool>,
    ) -> Upload<'a> {
        Upload {
            content_type,
            body: plaintext,
            file_metadata: file.then(|| FileMetadata {
                filename: "a.zip".into(),
                mime_type: "application/zip".into(),
                size: plaintext.len() as u64,
                extension: ".zip".into(),
            }),
            one_time_read: true,
            expires_at: expires_at.map(str::to_owned),
            no_expiry,
            id_len: if no_expiry == Some(true) { 12 } else { 8 },
        }
    }

    async fn bodies(server: &MockServer) -> Vec<Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }

    fn keys(body: &Value) -> Vec<String> {
        let mut keys: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    fn sorted(list: &[&str]) -> Vec<String> {
        let mut list: Vec<String> = list.iter().map(|k| (*k).to_owned()).collect();
        list.sort();
        list
    }

    fn sealed_plaintext(body: &Value) -> Vec<u8> {
        let metadata: crate::crypto::EncryptionMetadata = serde_json::from_value(body["encryptionMetadata"].clone()).unwrap();
        crate::crypto::decrypt_bytes(body["encryptedPayload"].as_str().unwrap(), &metadata, PASSWORD).unwrap()
    }

    #[tokio::test]
    async fn a_create_sends_exactly_the_allowed_keys_for_every_kind_dated_and_never() {
        // (content type, has file metadata, bytes): a text, a password, a file, a folder archive.
        let kinds: [(&str, bool, &[u8]); 4] = [
            ("text", false, b"hello"),
            ("password", false, b"hunter2"),
            ("file", true, b"file bytes"),
            ("file", true, b"PK folder archive"),
        ];
        for (content_type, file, bytes) in kinds {
            for never in [false, true] {
                let (server, client) = setup(HonestCreate).await;
                let (expires, no_expiry) =
                    if never { (None, Some(true)) } else { (Some("2030-01-01T00:00:00.000Z"), None) };
                let made = create(&client, upload(content_type, bytes, file, expires, no_expiry), PASSWORD).await.unwrap();

                let sent = bodies(&server).await;
                assert_eq!(sent.len(), 1, "one request, no retry");
                let body = &sent[0];
                let mut want = vec![
                    "contentType", "encryptedPayload", "encryptionMetadata", "oneTimeRead",
                    "passwordProof", "proofMetadata", "shareId",
                ];
                want.push(if never { "noExpiry" } else { "expiresAt" });
                if file {
                    want.push("fileMetadata");
                }
                assert_eq!(keys(body), sorted(&want), "{content_type} file={file} never={never}");
                assert!(body.get("gated").is_none());
                assert_eq!(body["contentType"], json!(content_type));
                assert_eq!(body["oneTimeRead"], json!(true));
                // The ID proposed is the one created, the right length, and the one sealed inside.
                let id = body["shareId"].as_str().unwrap();
                assert_eq!(made.share_id, id);
                assert_eq!(id.len(), if never { 12 } else { 8 });
                assert_eq!(made.owner_code, format!("{id}@ownersecret"));
                let opened = crate::envelope::open(&sealed_plaintext(body), id).unwrap();
                assert_eq!(opened.body, bytes);
                if never {
                    assert_eq!(body["noExpiry"], json!(true));
                } else {
                    assert_eq!(body["expiresAt"], json!("2030-01-01T00:00:00.000Z"));
                }
                if file {
                    assert_eq!(
                        body["fileMetadata"],
                        json!({"filename": "a.zip", "mimeType": "application/zip", "size": bytes.len(), "extension": ".zip"})
                    );
                }
                assert_eq!(body["proofMetadata"]["kdf"], json!("PBKDF2"));
            }
        }
    }

    #[tokio::test]
    async fn the_proof_in_the_body_is_the_derivation_of_the_exact_password_given() {
        let (server, client) = setup(HonestCreate).await;
        create(&client, upload("text", b"x", false, Some("2030-01-01T00:00:00.000Z"), None), PASSWORD).await.unwrap();
        let body = bodies(&server).await.remove(0);
        let metadata: ProofMetadata = serde_json::from_value(body["proofMetadata"].clone()).unwrap();
        let proof = body["passwordProof"].as_str().unwrap();
        assert_eq!(derive_share_proof(PASSWORD, &metadata).unwrap(), proof);
        // The trimmed, lower-cased and upper-cased passwords give other proofs.
        for other in [PASSWORD.trim(), &PASSWORD.to_lowercase(), &PASSWORD.to_uppercase()] {
            assert_ne!(derive_share_proof(other, &metadata).unwrap(), proof, "{other:?}");
        }
    }

    #[tokio::test]
    async fn the_body_never_carries_a_removed_field_or_the_plaintext() {
        let (server, client) = setup(HonestCreate).await;
        create(&client, upload("text", b"the content that was shared", false, None, Some(true)), PASSWORD).await.unwrap();
        let body = bodies(&server).await.remove(0);
        for key in ["gated", "challengePlaintext", "encryptedChallenge", "challengeMetadata", "contentChecksum"] {
            assert!(body.get(key).is_none(), "{key}");
        }
        assert!(!body.to_string().contains("the content that was shared"));
    }

    #[tokio::test]
    async fn any_other_failure_surfaces_after_exactly_one_request() {
        let refusal_words = json!({"message": ["property gated should not exist"]});
        for (status, body) in [(400u16, Some(refusal_words)), (400, None), (500, None), (409, None), (403, None)] {
            let resp = match body {
                Some(b) => ResponseTemplate::new(status).set_body_json(b),
                None => ResponseTemplate::new(status),
            };
            let (server, client) = setup(resp).await;
            let err = create(&client, upload("text", b"x", false, Some("2030-01-01T00:00:00.000Z"), None), PASSWORD)
                .await
                .unwrap_err();
            assert!(format!("{err:?}").contains(&status.to_string()), "{err:?}");
            assert_eq!(bodies(&server).await.len(), 1, "{status}: no second request");
        }
    }

    /// Everything of an attempt that must be new in the next one.
    fn attempt_parts(body: &Value) -> Vec<(&'static str, Value)> {
        vec![
            ("shareId", body["shareId"].clone()),
            ("content salt", body["encryptionMetadata"]["salt"].clone()),
            ("content IV", body["encryptionMetadata"]["iv"].clone()),
            ("payload", body["encryptedPayload"].clone()),
            ("proof salt", body["proofMetadata"]["salt"].clone()),
            ("proof", body["passwordProof"].clone()),
        ]
    }

    #[tokio::test]
    async fn every_attempt_after_a_taken_id_is_a_whole_new_preparation_and_the_third_one_is_the_last() {
        let (server, client) = setup(CreateScript::new(vec![step(|_| taken())])).await;
        let err = create(&client, upload("text", b"same content", false, Some("2030-01-01T00:00:00.000Z"), None), PASSWORD).await.unwrap_err();
        assert_eq!(err.to_string(), NO_FREE_ID);
        let sent = bodies(&server).await;
        assert_eq!(sent.len(), MAX_ATTEMPTS, "three attempts, never a fourth");
        for pair in sent.windows(2) {
            for ((name, a), (_, b)) in attempt_parts(&pair[0]).into_iter().zip(attempt_parts(&pair[1])) {
                assert_ne!(a, b, "{name} must not be reused by the next attempt");
            }
        }
        // Each attempt is sealed for its own ID.
        for body in &sent {
            crate::envelope::open(&sealed_plaintext(body), body["shareId"].as_str().unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn a_taken_id_then_a_201_gives_the_second_attempts_share() {
        let (server, client) = setup(CreateScript::new(vec![step(|_| taken()), step(|r| ResponseTemplate::new(201).set_body_json(honest_answer(&proposed_id(r))))])).await;
        let made = create(&client, upload("text", b"x", false, Some("2030-01-01T00:00:00.000Z"), None), PASSWORD).await.unwrap();
        let sent = bodies(&server).await;
        assert_eq!(sent.len(), 2);
        assert_eq!(made.share_id, sent[1]["shareId"].as_str().unwrap());
        assert_ne!(made.share_id, sent[0]["shareId"].as_str().unwrap());
    }

    #[test]
    fn the_answer_check_wants_the_proposal_as_the_id_and_as_the_owner_codes_prefix_with_a_secret_and_no_second_at() {
        let answer = |id: Option<&str>, owner: Option<&str>| CreateShareResponse {
            share_id: id.map(str::to_owned),
            share_url: None,
            owner_code: owner.map(str::to_owned),
            expires_at: None,
        };
        let p = "k7m29xqp";
        assert_eq!(checked_owner_code(p, &answer(Some(p), Some("k7m29xqp@q4x9z0secret"))), Some("k7m29xqp@q4x9z0secret"));
        for (label, bad) in [
            ("another shareId", answer(Some("h7k9m2np"), Some("k7m29xqp@s"))),
            ("upper case", answer(Some("K7M29XQP"), Some("k7m29xqp@s"))),
            ("missing shareId", answer(None, Some("k7m29xqp@s"))),
            ("owner code of another share", answer(Some(p), Some("h7k9m2np@s"))),
            ("owner code with a longer ID", answer(Some(p), Some("k7m29xqp4@s"))),
            ("owner code with no @", answer(Some(p), Some("k7m29xqp"))),
            ("owner code with no secret", answer(Some(p), Some("k7m29xqp@"))),
            ("owner code with a second @", answer(Some(p), Some("k7m29xqp@a@b"))),
            ("owner code missing", answer(Some(p), None)),
            ("owner code that starts with the proposal but has no @ after it", answer(Some(p), Some("k7m29xqpsecret"))),
        ] {
            assert_eq!(checked_owner_code(p, &bad), None, "{label}");
        }
    }

    #[tokio::test]
    async fn every_create_answer_row_is_accepted_or_refused_as_the_contract_says() {
        let rows: Value = serde_json::from_str(include_str!("../../tests/fixtures/share-binding-id-vectors.json")).unwrap();
        for row in rows["createAnswers"].as_array().unwrap() {
            let label = row["label"].as_str().unwrap();
            let proposal = row["proposal"].as_str().unwrap();
            let answer: CreateShareResponse = serde_json::from_value(row["answer"].clone()).expect("the row's answer parses as a create-share response");
            assert_eq!(checked_owner_code(proposal, &answer).is_some(), row["idsAccepted"].as_bool().unwrap(), "{label}");
        }
    }

    #[tokio::test]
    async fn a_201_that_fails_the_check_is_one_request_and_an_error_that_shows_nothing() {
        let (server, client) = setup(CreateScript::new(vec![step(|r| {
            let mut answer = honest_answer(&proposed_id(r));
            answer["shareId"] = json!("h7k9m2np");
            ResponseTemplate::new(201).set_body_json(answer)
        })]))
        .await;
        let err = create(&client, upload("text", b"x", false, None, Some(true)), PASSWORD).await.unwrap_err();
        assert_eq!(err.to_string(), ANSWER_MISMATCH);
        assert!(!err.to_string().contains("ownersecret"));
        assert_eq!(bodies(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn a_header_over_the_limit_stops_before_any_request() {
        let (server, client) = setup(HonestCreate).await;
        let _limit = crate::envelope::lower_sender_limit_for_test(30);
        let err = create(&client, upload("file", b"x", true, None, Some(true)), PASSWORD).await.unwrap_err();
        assert!(err.to_string().contains("file name is too long"), "{err}");
        assert!(bodies(&server).await.is_empty());
    }
}
