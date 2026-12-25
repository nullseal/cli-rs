//! The real `nullseal` binary, `get`, against a local fake core (task 120).
//!
//! This is what executes the lines `main.rs` gained: the password is no longer
//! asked for before the command runs, and `get::run` receives `-p` and a way to
//! ask. Everything the fake needs is computed here from the design's formulas,
//! independently of the crate's own code: the proof is
//! `hex(SHA-256("nullseal-share-proof-v1" || PBKDF2-HMAC-SHA256(password, salt, 250000)))`
//! and the content is AES-256-GCM under a PBKDF2 key.
//!
//! Only 127.0.0.1 servers started here are contacted.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::process::Output;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PASSWORD: &str = "  Mixed Case Pw  ";
const ID: &str = "k7m9xq2pa";
const ITERATIONS: u32 = 250_000;
const PROOF_SALT: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

fn derive(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ITERATIONS, &mut key);
    key
}

fn proof_of(password: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"nullseal-share-proof-v1");
    hash.update(derive(password, &PROOF_SALT));
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn sealed(plaintext: &[u8], password: &str) -> (String, Value) {
    let (salt, iv) = ([9u8; 16], [7u8; 12]);
    let cipher = Aes256Gcm::new_from_slice(&derive(password, &salt)).unwrap();
    let ciphertext = cipher.encrypt(&Nonce::try_from(&iv[..]).unwrap(), plaintext).unwrap();
    (
        B64.encode(ciphertext),
        json!({"algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": ITERATIONS, "salt": B64.encode(salt), "iv": B64.encode(iv)}),
    )
}

/// The sealed plaintext of an upload share (task 165), written by hand here, not by the crate:
/// `NSH1`, the header's length (two bytes, big-endian), the header JSON, the content.
fn envelope(header: &str, body: &[u8]) -> Vec<u8> {
    let mut out = b"NSH1".to_vec();
    out.extend_from_slice(&(header.len() as u16).to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

/// A share holding `top secret`. `wait` is the seconds `access` reports.
async fn core(wait: Option<u64>) -> MockServer {
    core_with_header(&format!(r#"{{"contentType":"text","shareId":"{ID}"}}"#), wait).await
}

/// The same share, with `header` as the sealed header of its content.
async fn core_with_header(header: &str, wait: Option<u64>) -> MockServer {
    let server = MockServer::start().await;
    let mut access = json!({
        "shareId": ID, "expiresAt": null, "oneTimeRead": true,
        "proofMetadata": {"salt": B64.encode(PROOF_SALT), "iterations": ITERATIONS, "kdf": "PBKDF2"}
    });
    if let Some(secs) = wait {
        access["retryAfterSeconds"] = json!(secs);
    }
    Mock::given(method("GET"))
        .and(path(format!("/shares/{ID}/access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(access))
        .mount(&server)
        .await;
    let (payload, metadata) = sealed(&envelope(header, b"top secret"), PASSWORD);
    Mock::given(method("POST"))
        .and(path(format!("/shares/{ID}/open")))
        .and(body_partial_json(json!({"proof": proof_of(PASSWORD)})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "encryptedPayload": payload, "encryptionMetadata": metadata, "contentType": "text", "oneTimeRead": true
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/shares/{ID}/open")))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"code": "wrong_password", "retryAfterSeconds": 5})))
        .mount(&server)
        .await;
    server
}

/// Run the real binary with these arguments against `server`; no terminal, no
/// stdin, so a prompt that wrongly happened would fail rather than wait.
async fn nullseal(server: &MockServer, args: &[&str]) -> Output {
    // Bounded: a run that hangs fails here, with its name, instead of stalling the suite.
    tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_nullseal"))
            .args(args)
            .envs([
                ("CLI_APPS_CORE_URL", server.uri()),
                // The fake is on 127.0.0.1: never reach it through a proxy from the developer's environment.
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

async fn seen(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test]
async fn get_opens_a_share_with_the_right_password_and_prints_the_text_to_stdout() {
    let server = core(None).await;
    let out = nullseal(&server, &["get", ID, "-p", PASSWORD]).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), "top secret");
    assert_eq!(seen(&server).await, [format!("GET /shares/{ID}/access"), format!("POST /shares/{ID}/open")]);
}

/// Task 191 (R5): the record core serves was sealed for another share, not for the ID that was
/// asked for. The binary refuses it: exit 1, nothing printed, the output folder untouched, also
/// with `--replace-delete`.
#[tokio::test]
async fn get_refuses_a_record_sealed_for_another_share_and_prints_and_saves_nothing() {
    let header = r#"{"contentType":"text","shareId":"h7k0m2n1"}"#;
    for extra in [&[][..], &["--replace-delete", "-y"][..]] {
        let server = core_with_header(header, None).await;
        let out_dir = tempfile::tempdir().unwrap();
        std::fs::write(out_dir.path().join("precious.txt"), b"keep me").unwrap();
        let mut args = vec!["get", ID, "-p", PASSWORD, "-o", out_dir.path().to_str().unwrap()];
        args.extend_from_slice(extra);
        let out = nullseal(&server, &args).await;
        assert_eq!(out.status.code(), Some(1), "{extra:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{extra:?}: nothing printed: {}", String::from_utf8_lossy(&out.stdout));
        let err = stderr(&out);
        assert!(err.contains("sealed for another share") && err.contains("nothing was saved"), "{extra:?}: {err}");
        assert!(!err.contains("top secret"), "no content in the message: {err}");
        let left: Vec<String> = std::fs::read_dir(out_dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(left, ["precious.txt"], "{extra:?}: the output folder is untouched");
        assert_eq!(std::fs::read(out_dir.path().join("precious.txt")).unwrap(), b"keep me");
    }
}

/// Task 253 (row 16): the IV in core's answer is not 12 bytes. The record is refused as a failed
/// decryption (exit 1, the usual sentence), never a panic (exit 101); nothing is printed or saved.
#[tokio::test]
async fn get_with_an_iv_that_is_not_12_bytes_fails_cleanly_and_saves_nothing() {
    let server = core(None).await;
    server.reset().await;
    Mock::given(method("GET"))
        .and(path(format!("/shares/{ID}/access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "shareId": ID, "expiresAt": null, "oneTimeRead": true,
            "proofMetadata": {"salt": B64.encode(PROOF_SALT), "iterations": ITERATIONS, "kdf": "PBKDF2"}
        })))
        .mount(&server)
        .await;
    let (payload, mut metadata) = sealed(&envelope(&format!(r#"{{"contentType":"text","shareId":"{ID}"}}"#), b"top secret"), PASSWORD);
    metadata["iv"] = json!(B64.encode([7u8; 11]));
    Mock::given(method("POST"))
        .and(path(format!("/shares/{ID}/open")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "encryptedPayload": payload, "encryptionMetadata": metadata, "contentType": "text", "oneTimeRead": true
        })))
        .mount(&server)
        .await;
    let out_dir = tempfile::tempdir().unwrap();
    let out = nullseal(&server, &["get", ID, "-p", PASSWORD, "-o", out_dir.path().to_str().unwrap()]).await;
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("Wrong password or corrupted data"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    assert!(out.stdout.is_empty(), "nothing printed: {}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(std::fs::read_dir(out_dir.path()).unwrap().count(), 0, "nothing saved");
}

/// Task 191 (R5, the bug itself): a record whose header names no share (the task 165 format)
/// is not bound to any ID, so a dishonest core could have served it for any link. It is refused as
/// damaged, with no fallback.
#[tokio::test]
async fn get_refuses_a_record_that_names_no_share_and_prints_nothing() {
    let server = core_with_header(r#"{"contentType":"text"}"#, None).await;
    let out = nullseal(&server, &["get", ID, "-p", PASSWORD]).await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "nothing printed: {}", String::from_utf8_lossy(&out.stdout));
    assert!(stderr(&out).contains("not in the expected form"), "{}", stderr(&out));
}

#[tokio::test]
async fn get_with_a_wrong_password_prints_cores_wait_and_exits_one() {
    let server = core(None).await;
    let out = nullseal(&server, &["get", ID, "-p", "another password"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("Wrong password. Try again in 5 seconds."), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn get_during_a_wait_exits_one_without_opening() {
    let server = core(Some(61)).await;
    let out = nullseal(&server, &["get", ID, "-p", PASSWORD]).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("Too many wrong passwords. Try again in 2 minutes."), "{}", stderr(&out));
    assert_eq!(seen(&server).await, [format!("GET /shares/{ID}/access")]);
}

#[tokio::test]
async fn pipe_mode_without_a_password_looks_the_share_up_first_and_then_refuses_the_empty_password() {
    let server = core(None).await;
    let out = nullseal(&server, &["--pipe", "get", ID]).await;
    assert_eq!(out.status.code(), Some(1));
    // Pipe mode prints only the result: no "Password:" prompt, no error text.
    assert_eq!(stderr(&out), "", "pipe mode writes nothing to stderr");
    assert!(out.stdout.is_empty(), "pipe mode writes nothing to stdout");
    assert_eq!(seen(&server).await, [format!("GET /shares/{ID}/access")], "no open with an empty password");
}

#[tokio::test]
async fn get_local_with_a_password_given_still_runs_its_own_flow() {
    // No sender listens on port 1: the local flow fails at once. What matters is
    // that the password given with -p reached it (no prompt, no hang).
    let server = core(None).await;
    let out = nullseal(&server, &["get", "--local", "-a", "127.0.0.1:1", "-p", PASSWORD]).await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(seen(&server).await.is_empty(), "a local get never talks to core");
    // What the failure is: the local flow's own connection failure — not the
    // length check refusing an empty answer from a prompt that ignored -p.
    let err = stderr(&out);
    assert!(err.contains("Connecting to 127.0.0.1:1"), "{err}");
    assert!(err.contains("Connection refused"), "{err}");
    assert!(!err.contains("Password must be at least"), "{err}");
}

// ── Task 174: `manage`, the real binary ──────────────────────────────────────

/// The owner's check and the delete: a fake core that accepts the owner code `ID@secret`.
async fn core_for_the_owner() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/shares/manage/verify"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "shareId": ID, "contentType": "text", "oneTimeRead": false, "expiresAt": null, "createdAt": "2026-06-20T00:00:00.000Z"
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE")).and(path(format!("/shares/{ID}"))).respond_with(ResponseTemplate::new(204)).mount(&server).await;
    server
}

#[tokio::test]
async fn manage_destroy_without_yes_and_without_a_terminal_refuses_and_sends_nothing() {
    let server = core_for_the_owner().await;
    let owner = format!("{ID}@secret");
    let out = nullseal(&server, &["manage", &owner, "--destroy"]).await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stderr(&out), "  Refusing to destroy without confirmation. Re-run with --yes.\n");
    assert!(seen(&server).await.is_empty(), "nothing is asked of core before a confirmation");
}

#[tokio::test]
async fn manage_destroy_with_yes_checks_ownership_and_deletes_once() {
    let server = core_for_the_owner().await;
    let owner = format!("{ID}@secret");
    let out = nullseal(&server, &["manage", &owner, "--destroy", "--yes"]).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stderr(&out), "  ✓ Share destroyed.\n");
    assert_eq!(seen(&server).await, ["POST /shares/manage/verify".to_owned(), format!("DELETE /shares/{ID}")]);
}

/// The server comes from the environment (shown above, where the binary is given its address only there) or
/// the value compiled in; with neither, `manage` stops before any request. Needs a build without
/// `CLI_APPS_CORE_URL` compiled in: with one, there is a server to reach, and this test contacts nothing.
#[tokio::test]
async fn manage_with_no_server_at_all_exits_one_with_the_unset_message_and_contacts_nothing() {
    if option_env!("CLI_APPS_CORE_URL").is_some() {
        eprintln!("skipped: this build has CLI_APPS_CORE_URL compiled in, so `manage` has a server to reach and the test sends nothing to it");
        return;
    }
    let fake = core_for_the_owner().await;
    let owner = format!("{ID}@secret");
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_nullseal"))
            .args(["manage", &owner, "--destroy", "--yes"])
            .env_remove("CLI_APPS_CORE_URL")
            .env("NULLSEAL_TEST_UNREAD_CORE_URL", fake.uri())
            .envs([("NO_PROXY", "127.0.0.1"), ("no_proxy", "127.0.0.1")])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("nullseal did not finish within 120 s")
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stderr(&out), "  ✗ CLI_APPS_CORE_URL environment variable is not set\n");
    // The fake's address is in the child's environment under a name the CLI does not read: were the child to
    // find a server some other way, the fake would see it.
    assert!(seen(&fake).await.is_empty(), "nothing reached the fake");
}

/// Task 296: a one-time file share `note.txt` holding `top secret`, on a fake core.
async fn file_core() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/shares/{ID}/access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "shareId": ID, "expiresAt": null, "oneTimeRead": true,
            "proofMetadata": {"salt": B64.encode(PROOF_SALT), "iterations": ITERATIONS, "kdf": "PBKDF2"}
        })))
        .mount(&server)
        .await;
    let header = format!(r#"{{"contentType":"file","shareId":"{ID}","filename":"note.txt","mimeType":"text/plain"}}"#);
    let (payload, metadata) = sealed(&envelope(&header, b"top secret"), PASSWORD);
    Mock::given(method("POST"))
        .and(path(format!("/shares/{ID}/open")))
        .and(body_partial_json(json!({"proof": proof_of(PASSWORD)})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "encryptedPayload": payload, "encryptionMetadata": metadata, "contentType": "file", "oneTimeRead": true,
            "fileMetadata": {"filename": "note.txt", "mimeType": "text/plain", "size": 10, "extension": ".txt"}
        })))
        .mount(&server)
        .await;
    server
}

/// Task 296 (inventory row 120): `-o` is a folder that does not exist, two levels deep. The binary
/// makes it, saves the file in it, exits 0, and leaves nothing else there.
#[tokio::test]
async fn get_into_a_missing_folder_saves_the_file_and_exits_zero() {
    let server = file_core().await;
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("new/deeper");
    let out = nullseal(&server, &["get", ID, "-p", PASSWORD, "-o", target.to_str().unwrap()]).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(std::fs::read(target.join("note.txt")).unwrap(), b"top secret");
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 1, "the write check left nothing");
}

/// Task 296: `-o` is a file. The binary stops before its first request: exit 1, the sentence, no
/// request at all, so the one-time share is still there.
#[tokio::test]
async fn get_with_an_output_that_is_a_file_exits_one_and_makes_no_request() {
    let server = file_core().await;
    let parent = tempfile::tempdir().unwrap();
    let file = parent.path().join("a-file");
    std::fs::write(&file, b"keep me").unwrap();
    let out = nullseal(&server, &["get", ID, "-p", PASSWORD, "-o", file.to_str().unwrap()]).await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("is a file, not a folder. Choose another -o. Nothing was received."), "{}", stderr(&out));
    assert!(seen(&server).await.is_empty(), "no request, not even the access check");
    assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
}

// ── Task 349: what `get` refuses on its arguments alone ──────────────────────

/// A listener on 127.0.0.1 that closes what it accepts, and how often something connected.
#[cfg(unix)]
async fn counting_listener() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    (address, count)
}

#[cfg(unix)]
extern "C" {
    /// POSIX `setsid(2)`, from the C library that every Unix program links.
    fn setsid() -> i32;
}

/// `args` with core at a listener, in a session of its own so that there is no terminal to wait
/// at: exit 1, `sentence`, nothing asked, nothing printed, and nothing connected, neither to core
/// nor to `other`.
#[cfg(unix)]
async fn refused_with_no_request(args: &[&str], sentence: &str, other: Option<&std::sync::atomic::AtomicUsize>) {
    use std::os::unix::process::CommandExt;
    use std::sync::atomic::Ordering::SeqCst;
    let (core, connected) = counting_listener().await;
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nullseal"));
    command.args(args).env("CLI_APPS_CORE_URL", format!("http://{core}"));
    command.env("NO_PROXY", "127.0.0.1").env("no_proxy", "127.0.0.1");
    command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    // SAFETY: `setsid` is async-signal-safe and takes nothing; nothing else runs before `exec`.
    unsafe {
        command.pre_exec(|| if setsid() == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let child = tokio::process::Command::from(command).kill_on_drop(true).spawn().unwrap();
    let out = tokio::time::timeout(std::time::Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("the call did not end")
        .unwrap();
    // A connection the child made is waiting to be accepted by now.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
    assert!(err.contains(sentence), "{args:?}: {err}");
    assert!(!err.contains("Password"), "{args:?}: {err}");
    assert!(out.stdout.is_empty(), "{args:?}");
    assert_eq!(connected.load(SeqCst), 0, "{args:?}: something connected to core");
    assert_eq!(other.map_or(0, |count| count.load(SeqCst)), 0, "{args:?}: something connected to the address");
}

#[cfg(unix)]
#[tokio::test]
async fn get_with_yes_and_without_replace_delete_is_refused_with_no_request() {
    refused_with_no_request(&["get", "s/k7m29xqp4tna", "-y"], "-y/--yes only applies to --replace-delete", None).await;
}

#[cfg(unix)]
#[tokio::test]
async fn get_with_an_address_and_no_local_is_refused_with_no_request() {
    let (address, connected) = counting_listener().await;
    let args = ["get", "s/k7m29xqp4tna", "-a", &address, "-p", PASSWORD];
    refused_with_no_request(&args, "-a/--address requires --local", Some(&connected)).await;
}

#[cfg(unix)]
#[tokio::test]
async fn get_with_no_link_and_no_local_is_refused_with_no_request() {
    refused_with_no_request(&["get"], "Missing <URL>. Provide a share URL or use --local for local discovery.", None).await;
}
