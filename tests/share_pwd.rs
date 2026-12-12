//! The real `nullseal` binary, `share --pwd` / `-t pwd`, against a local fake core (task 246).
//!
//! `main.rs` once handed the wire word `"password"` to `share`, which only knows the flag word
//! `"pwd"`, so a password share was created as `text`. These tests read what the fake core
//! receives: the clear `contentType` field of `POST /shares` and the content type sealed in the
//! record's header (the sealed plaintext is opened here with the design's formulas, not the
//! crate's code). Only 127.0.0.1 servers started here are contacted.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::Sha256;
use std::process::Output;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PASSWORD: &str = "a long enough password";

async fn core() -> MockServer {
    let server = MockServer::start().await;
    // The CLI proposes its own ID; the answer echoes nothing it depends on beyond the shape.
    Mock::given(method("POST"))
        .and(path("/shares"))
        .respond_with(|req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            ResponseTemplate::new(200).set_body_json(json!({
                "shareId": body["shareId"],
                "shareUrl": format!("https://core.test/s/{}", body["shareId"].as_str().unwrap()),
                "ownerCode": format!("{}@ownersecret", body["shareId"].as_str().unwrap()),
                "expiresAt": "2099-01-01T00:00:00Z"
            }))
        })
        .mount(&server)
        .await;
    server
}

async fn nullseal(server: &MockServer, args: &[&str]) -> Output {
    tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_nullseal"))
            .args(args)
            .envs([
                ("CLI_APPS_CORE_URL", server.uri()),
                ("NO_PROXY", "127.0.0.1".to_owned()),
                ("no_proxy", "127.0.0.1".to_owned()),
            ])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("nullseal did not finish within 120 s")
    .unwrap()
}

async fn create_body(server: &MockServer) -> Value {
    let posts: Vec<_> = server.received_requests().await.unwrap().into_iter().filter(|r| r.method.as_str() == "POST" && r.url.path() == "/shares").collect();
    assert_eq!(posts.len(), 1, "exactly one create request");
    serde_json::from_slice(&posts[0].body).unwrap()
}

/// The header JSON of the sealed envelope: `NSH1`, two bytes of length, the header, the content.
fn sealed_header(body: &Value) -> Value {
    let meta = &body["encryptionMetadata"];
    let salt = B64.decode(meta["salt"].as_str().unwrap()).unwrap();
    let iv = B64.decode(meta["iv"].as_str().unwrap()).unwrap();
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(PASSWORD.as_bytes(), &salt, meta["iterations"].as_u64().unwrap() as u32, &mut key);
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let plain = cipher.decrypt(&Nonce::try_from(iv.as_slice()).unwrap(), B64.decode(body["encryptedPayload"].as_str().unwrap()).unwrap().as_slice()).unwrap();
    assert_eq!(&plain[..4], b"NSH1");
    let len = u16::from_be_bytes([plain[4], plain[5]]) as usize;
    serde_json::from_slice(&plain[6..6 + len]).unwrap()
}

async fn share_with(flags: &[&str]) -> (Value, Value, Output) {
    let server = core().await;
    let mut args = vec!["share", "s3cret", "-p", PASSWORD];
    args.extend_from_slice(flags);
    let out = nullseal(&server, &args).await;
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let body = create_body(&server).await;
    let header = sealed_header(&body);
    (body, header, out)
}

#[tokio::test]
async fn share_pwd_and_type_pwd_create_a_password_share() {
    for flags in [&["--pwd"][..], &["-t", "pwd"][..]] {
        let (body, header, _) = share_with(flags).await;
        assert_eq!(body["contentType"], "password", "{flags:?}: the clear field");
        assert_eq!(header["contentType"], "password", "{flags:?}: the sealed header");
    }
}

#[tokio::test]
async fn share_text_stays_a_text_share() {
    for flags in [&["--text"][..], &[][..]] {
        let (body, header, _) = share_with(flags).await;
        assert_eq!(body["contentType"], "text", "{flags:?}");
        assert_eq!(header["contentType"], "text", "{flags:?}");
    }
}
