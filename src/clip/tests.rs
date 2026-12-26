//! Tests of the web clip (task 364), against the leader's three data files, copied byte for byte into
//! `tests/fixtures/html-share/`.

use super::{image_type, read};
use crate::envelope::EnvelopeError;
use serde_json::Value;

pub(crate) const ALLOW_LIST_JSON: &str = include_str!("../../tests/fixtures/html-share/allow-list.json");
pub(crate) const FRAGMENTS_JSON: &str = include_str!("../../tests/fixtures/html-share/fragments.json");
pub(crate) const VECTORS_JSON: &str = include_str!("../../tests/fixtures/html-share/vectors.json");
/// The file the code embeds (the release builds copy `src/` only, so it cannot sit under `tests/`).
const EMBEDDED_ALLOW_LIST: &str = include_str!("allow-list.json");
fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A container as the contract lays it out, written by hand (the CLI has no writer).
pub(crate) fn container(fragment: &[u8], images: &[&[u8]]) -> Vec<u8> {
    let mut out = b"NSC1".to_vec();
    out.extend_from_slice(&(fragment.len() as u32).to_be_bytes());
    out.extend_from_slice(&(images.len() as u16).to_be_bytes());
    for image in images {
        out.extend_from_slice(&(image.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(fragment);
    for image in images {
        out.extend_from_slice(image);
    }
    out
}

pub(crate) const PNG: &[u8] = b"\x89PNG\r\n\x1a\n-png-";

/// A vector's container: its bytes, or those of its recipe (checked against the recorded SHA-256).
pub(crate) fn container_of(case: &Value) -> Vec<u8> {
    if let Some(hex) = case["hex"].as_str() {
        return unhex(hex);
    }
    let recipe = &case["recipe"];
    let part = &recipe["fragment"];
    let fragment = format!(
        "{}{}{}",
        part["head"].as_str().unwrap(),
        part["fill"].as_str().unwrap().repeat(part["count"].as_u64().unwrap() as usize),
        part["tail"].as_str().unwrap()
    );
    let image = unhex(recipe["images"]["hex"].as_str().unwrap());
    let images = vec![image.as_slice(); recipe["images"]["count"].as_u64().unwrap() as usize];
    let out = container(fragment.as_bytes(), &images);
    assert_eq!(out.len() as u64, case["containerBytes"].as_u64().unwrap(), "{}", case["name"]);
    assert_eq!(crate::crypto::sha256_bytes(&out), case["containerSha256"].as_str().unwrap(), "{}", case["name"]);
    out
}

// ── The data files ───────────────────────────────────────────────────────────

#[test]
fn the_copies_of_the_data_files_have_the_hashes_of_their_readme() {
    for (name, copy, hash) in [
        ("allow-list.json", ALLOW_LIST_JSON, "5e3e44e620819101388527c02853ceb7ce612dc40e65a46e211234c659f75082"),
        ("fragments.json", FRAGMENTS_JSON, "46a1a82e041f507c9c287ac32781403af130d02351fa39e0ccb770b4da7a544c"),
        ("vectors.json", VECTORS_JSON, "0a65ff168a3dbaee380e33f776f4975185389e99b40999375410c3af925465da"),
    ] {
        assert_eq!(crate::crypto::sha256_bytes(copy.as_bytes()), hash, "{name}");
    }
    assert_eq!(EMBEDDED_ALLOW_LIST, ALLOW_LIST_JSON, "the embedded copy is the same file");
}

// ── The container (contract section 3) ───────────────────────────────────────

#[test]
fn every_valid_vector_is_read_as_the_vector_says() {
    let vectors = json(VECTORS_JSON);
    let valid = vectors["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 14);
    for case in valid {
        let name = case["name"].as_str().unwrap();
        let bytes = container_of(case);
        let clip = read(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let expect = &case["expect"];
        assert_eq!(clip.images.len() as u64, expect["imageCount"].as_u64().unwrap(), "{name}");
        match expect["fragment"].as_str() {
            Some(fragment) => assert_eq!(clip.fragment, fragment, "{name}"),
            None => {
                assert_eq!(clip.fragment.len() as u64, expect["fragmentBytes"].as_u64().unwrap(), "{name}");
                assert_eq!(crate::crypto::sha256_bytes(clip.fragment.as_bytes()), expect["fragmentSha256"].as_str().unwrap(), "{name}");
            }
        }
        let each = &expect["eachImage"];
        for (i, image) in clip.images.iter().enumerate() {
            let want = if each.is_null() { &expect["images"][i] } else { each };
            assert_eq!(image.len() as u64, want["size"].as_u64().unwrap(), "{name} image {i}");
            assert_eq!(crate::crypto::sha256_bytes(image), want["sha256"].as_str().unwrap(), "{name} image {i}");
            assert_eq!(image_type(image), want["type"].as_str(), "{name} image {i}");
        }
    }
}

#[test]
fn every_broken_vector_is_refused_as_damaged() {
    let vectors = json(VECTORS_JSON);
    let broken = vectors["broken"].as_array().unwrap();
    assert_eq!(broken.len(), 18);
    for case in broken {
        let name = case["name"].as_str().unwrap();
        assert_eq!(read(&container_of(case)).map(|_| ()), Err(EnvelopeError::Damaged), "{name}");
    }
}

#[test]
fn the_formatting_pattern_counts_any_case_and_every_separator_the_list_names() {
    let tags = |one: &str, n: usize| container(one.repeat(n).as_bytes(), &[]);
    for one in ["<B x>", "<fOnT\tx>", "<strong\nx>", "<em/x>", "<tt\rx>", "<u\u{c}x>", "<nobr >"] {
        assert!(read(&tags(one, 10)).is_ok(), "{one:?}");
        assert_eq!(read(&tags(one, 11)).map(|_| ()), Err(EnvelopeError::Damaged), "{one:?}");
    }
    // Not a formatting start tag with an attribute: not counted, however many.
    for one in ["<b>", "<blockquote x>", "<br x>", "</b x>", "< b x>", "<ſ x>"] {
        assert!(read(&tags(one, 11)).is_ok(), "{one:?}");
    }
}

/// Review 359, M2: the inputs that kept a cleaner busy or ran it out of memory are refused by the
/// reader, so nothing parses them.
#[test]
fn the_inputs_of_review_359_that_exhaust_a_parser_are_refused_before_parsing() {
    for (n, m) in [(500, 500), (1000, 1000), (4000, 4000), (24_500, 24_500)] {
        let fragment = format!("<p>{}{}", "<b x=i>".repeat(n), "<p>x".repeat(m));
        assert_eq!(read(&container(fragment.as_bytes(), &[])).map(|_| ()), Err(EnvelopeError::Damaged), "{n} and {m}");
    }
}

// ── Helpers for the flow tests ───────────────────────────────────────────────

/// The plaintext of an `html` share: the `NSH1` header as for a text share, then the container.
pub(crate) fn html_plaintext(share_id: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(r#"{{"contentType":"html","shareId":"{share_id}"}}"#);
    let mut out = b"NSH1".to_vec();
    out.extend_from_slice(&(header.len() as u16).to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

/// The bodies of the `open` requests a fake core saw, in order.
pub(crate) async fn open_bodies(server: &wiremock::MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().ends_with("/open"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

/// A one-time `html` share holding `body`: `access`, then `open` as the contract has it: a right
/// proof without `accepts: ["html"]` is a 409, with it the share; a wrong proof is a 401.
pub(crate) async fn html_core(share_id: &str, password: &str, body: &[u8]) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let server = MockServer::start().await;
    let proof = crate::share_proof::create_share_proof(password);
    let access = serde_json::json!({
        "shareId": share_id, "expiresAt": null, "oneTimeRead": true,
        "proofMetadata": serde_json::to_value(&proof.proof_metadata).unwrap()
    });
    Mock::given(method("GET"))
        .and(path(format!("/shares/{share_id}/access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(access))
        .mount(&server)
        .await;
    let sealed = crate::crypto::encrypt_bytes(&html_plaintext(share_id, body), password);
    let m = &sealed.encryption_metadata;
    let opened = serde_json::json!({
        "encryptedPayload": sealed.encrypted_payload,
        "encryptionMetadata": {"algorithm": m.algorithm, "kdf": m.kdf, "iterations": m.iterations, "salt": m.salt, "iv": m.iv},
        "contentType": "html", "oneTimeRead": true,
    });
    Mock::given(method("POST"))
        .and(path(format!("/shares/{share_id}/open")))
        .respond_with(move |r: &Request| {
            let sent: Value = serde_json::from_slice(&r.body).unwrap();
            if sent["proof"] != proof.password_proof.as_str() {
                ResponseTemplate::new(401).set_body_json(serde_json::json!({"code": "wrong_password", "retryAfterSeconds": 5}))
            } else if sent["accepts"] == serde_json::json!(["html"]) {
                ResponseTemplate::new(200).set_body_json(opened.clone())
            } else {
                ResponseTemplate::new(409).set_body_json(serde_json::json!({"code": "type_not_accepted", "contentType": "html"}))
            }
        })
        .mount(&server)
        .await;
    server
}
