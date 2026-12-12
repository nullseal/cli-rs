//! The real `nullseal` binary, `get`, against a local fake core that lies about
//! the file name (task 144).
//!
//! On an upload share the server stores `fileMetadata` in the clear, so a
//! dishonest server chooses the name the CLI saves under. The CLI must refuse a
//! name that is not one plain name — before anything is written — and say so.
//! The fake computes the sealed payload from the documented formulas, independent
//! of the crate: AES-256-GCM under a PBKDF2-HMAC-SHA256 key (250,000 iterations),
//! and the share proof `hex(SHA-256("nullseal-share-proof-v1" || key))`.
//!
//! Only 127.0.0.1 servers started here are contacted.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Output;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PASSWORD: &str = "a received-name password";
const ID: &str = "n4m3s9xq2";
const ITERATIONS: u32 = 250_000;
const PROOF_SALT: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const BODY: &[u8] = b"the payload the server wants written outside -o";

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

/// The sealed plaintext of an upload share (task 165), written by hand here: `NSH1`, the
/// header's length (two bytes, big-endian), the header JSON, the content.
fn envelope(filename: &str) -> Vec<u8> {
    let header = json!({"contentType": "file", "shareId": ID, "filename": filename, "mimeType": "text/plain"}).to_string();
    let mut out = b"NSH1".to_vec();
    out.extend_from_slice(&(header.len() as u16).to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(BODY);
    out
}

/// A file share whose `fileMetadata` names the file `filename`, and whose sender sealed the same name.
async fn core_naming(filename: &str) -> MockServer {
    core_reporting(filename, filename).await
}

/// A file share whose `fileMetadata` reports `reported` and whose sender sealed `sealed`.
async fn core_reporting(reported: &str, sealed_name: &str) -> MockServer {
    let filename = reported;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/shares/{ID}/access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "shareId": ID, "expiresAt": null, "oneTimeRead": true,
            "proofMetadata": {"salt": B64.encode(PROOF_SALT), "iterations": ITERATIONS, "kdf": "PBKDF2"}
        })))
        .mount(&server)
        .await;
    let (payload, metadata) = sealed(&envelope(sealed_name), PASSWORD);
    Mock::given(method("POST"))
        .and(path(format!("/shares/{ID}/open")))
        .and(body_partial_json(json!({"proof": proof_of(PASSWORD)})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "encryptedPayload": payload, "encryptionMetadata": metadata, "contentType": "file",
            "oneTimeRead": true,
            "fileMetadata": {"filename": filename, "mimeType": "text/plain", "size": BODY.len(), "extension": ".txt"}
        })))
        .mount(&server)
        .await;
    server
}

/// Run `nullseal get` with `-o <out>`; no terminal and no stdin, so a prompt
/// that wrongly happened would fail rather than wait.
async fn get_into(server: &MockServer, out: &Path) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_nullseal"))
        .args(["get", ID, "-p", PASSWORD, "-o", out.to_str().unwrap()])
        .envs([
            ("CLI_APPS_CORE_URL", server.uri()),
            // The fake is on 127.0.0.1: never reach it through a proxy from the developer's environment.
            ("NO_PROXY", "127.0.0.1".to_owned()),
            ("no_proxy", "127.0.0.1".to_owned()),
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap()
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn a_dishonest_server_naming_the_file_dot_dot_outside_is_refused_and_nothing_is_written() {
    let arena = tempfile::tempdir().unwrap();
    let out = arena.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let server = core_naming("../outside.txt").await;

    let result = get_into(&server, &out).await;

    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("Refused the received file name \"../outside.txt\""), "{stderr}");
    assert!(stderr.contains("\"..\" traversal") && stderr.contains("Nothing was written."), "{stderr}");
    assert!(!arena.path().join("outside.txt").exists(), "the file must not be written beside -o");
    assert!(names_in(&out).is_empty(), "-o must stay empty: {:?}", names_in(&out));
    assert_eq!(names_in(arena.path()), ["out"], "nothing may appear beside -o");
    assert!(result.stdout.is_empty());
}

#[tokio::test]
async fn a_dishonest_server_naming_the_file_with_a_non_portable_name_is_refused_and_nothing_is_written() {
    // Task 158: the portable rule on the real binary's upload path. One name of each
    // class the rule adds; `-o` holds a sentinel that must stay as it was.
    for (name, reason) in [
        ("notes.txt::$DATA", "colon"),
        ("notes.txt.", "trailing dot or space"),
        ("NUL.txt", "reserved Windows device name"),
        ("bell\u{7}.txt", "control character"),
    ] {
        let arena = tempfile::tempdir().unwrap();
        let out = arena.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("sentinel.txt"), b"keep").unwrap();
        let server = core_naming(name).await;

        let result = get_into(&server, &out).await;

        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert_eq!(result.status.code(), Some(1), "{name:?}: {stderr}");
        assert!(stderr.contains("Refused the received file name") && stderr.contains(reason), "{name:?}: {stderr}");
        assert!(stderr.contains("Nothing was written."), "{name:?}: {stderr}");
        assert_eq!(names_in(&out), ["sentinel.txt"], "{name:?}: -o must be as it was");
        assert_eq!(std::fs::read(out.join("sentinel.txt")).unwrap(), b"keep");
        assert!(result.stdout.is_empty());
    }
}

#[tokio::test]
async fn a_server_reporting_another_name_than_the_sender_sealed_is_refused_and_nothing_is_written() {
    // Task 165: the sealed name is "inside.txt"; the server says "other.txt". The real
    // binary prints the "changed" refusal, exits 1 and leaves -o as it was.
    let arena = tempfile::tempdir().unwrap();
    let out = arena.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("sentinel.txt"), b"keep").unwrap();
    let server = core_reporting("other.txt", "inside.txt").await;

    let result = get_into(&server, &out).await;

    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("not the one the sender sealed") && stderr.contains("nothing was saved"), "{stderr}");
    assert_eq!(names_in(&out), ["sentinel.txt"]);
    assert_eq!(names_in(arena.path()), ["out"]);
    assert!(result.stdout.is_empty());
}

#[tokio::test]
async fn the_same_share_named_inside_dot_txt_is_saved_inside_the_output_dir() {
    let arena = tempfile::tempdir().unwrap();
    let out = arena.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let server = core_naming("inside.txt").await;

    let result = get_into(&server, &out).await;

    assert_eq!(result.status.code(), Some(0), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(std::fs::read(out.join("inside.txt")).unwrap(), BODY);
    assert_eq!(names_in(&out), ["inside.txt"]);
    assert_eq!(names_in(arena.path()), ["out"]);
}

// ── under a pseudo-terminal (fix pass 1) ─────────────────────────────────────
//
// `confirm_unsafe_file` prompts about an uncommon extension only when stdin is a
// terminal, so only a terminal run can show that the name check comes BEFORE
// that prompt: a refused name must never be asked about. `script(1)` gives the child
// a pseudo-terminal: macOS's (`script -q /dev/null <command>`) and util-linux's on Linux
// (`script -qec "<command>" /dev/null`, task 174). Elsewhere the two tests are ignored (reported as
// "ignored", never as passed), and `save_received_file_checks_the_name_before_the_prompt_and_the_write`
// in `commands/get.rs` proves the order from the source on every platform.

/// What `nullseal get` printed and returned when it ran with a terminal as stdin.
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct TerminalRun {
    /// The terminal's whole output (stdout and stderr share it).
    output: String,
    code: Option<i32>,
}

/// Run `nullseal get` under `script(1)`: `script -q /dev/null <command>` on macOS, `script -qec "<command>"
/// /dev/null` (util-linux) on Linux. A held-open stdin carries one
/// answer (the tests that do not ask about it give "n"), so a prompt that wrongly appears is
/// declined rather than waited on.
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn get_under_a_terminal(server: &MockServer, out: &Path, answer: &[u8]) -> TerminalRun {
    use tokio::io::AsyncWriteExt;
    #[cfg(target_os = "macos")]
    assert!(
        Path::new("/usr/bin/script").exists(),
        "script(1) is missing, so the pseudo-terminal tests cannot run here: run them where it exists"
    );
    #[cfg(target_os = "macos")]
    let mut child = tokio::process::Command::new("/usr/bin/script")
        .args(["-q", "/dev/null", env!("CARGO_BIN_EXE_nullseal"), "get", ID, "-p", PASSWORD, "-o", out.to_str().unwrap()])
        .envs([
            ("CLI_APPS_CORE_URL", server.uri()),
            ("NO_PROXY", "127.0.0.1".to_owned()),
            ("no_proxy", "127.0.0.1".to_owned()),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    // util-linux `script`: the command is one shell string, so each word is single-quoted.
    #[cfg(target_os = "linux")]
    let mut child = {
        assert!(
            ["/usr/bin/script", "/bin/script"].iter().any(|p| Path::new(p).exists()),
            "script(1) (util-linux) is missing, so the pseudo-terminal tests cannot run here: install it or run them where it exists"
        );
        let quote = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let command = [env!("CARGO_BIN_EXE_nullseal"), "get", ID, "-p", PASSWORD, "-o", out.to_str().unwrap()].map(quote).join(" ");
        tokio::process::Command::new("script")
            .args(["-qec", command.as_str(), "/dev/null"])
            // `-c` runs `$SHELL`: a user's shell startup file must not change the address or the proxy.
            .env("SHELL", "/bin/sh")
            .envs([
                ("CLI_APPS_CORE_URL", server.uri()),
                ("NO_PROXY", "127.0.0.1".to_owned()),
                ("no_proxy", "127.0.0.1".to_owned()),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };
    // Kept alive until the child ends: closing it early would end the terminal session.
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(answer).await;
    let finished = tokio::time::timeout(std::time::Duration::from_secs(120), child.wait_with_output())
        .await
        .expect("nullseal under a terminal did not finish")
        .unwrap();
    drop(stdin);
    TerminalRun {
        output: String::from_utf8_lossy(&finished.stdout).into_owned() + &String::from_utf8_lossy(&finished.stderr),
        code: finished.status.code(),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn a_refused_name_is_never_asked_about_under_a_terminal() {
    let arena = tempfile::tempdir().unwrap();
    let out = arena.path().join("out");
    std::fs::create_dir(&out).unwrap();
    // `.exe` is an uncommon extension: were the prompt to come first, it would appear.
    let server = core_naming("../outside.exe").await;

    let run = get_under_a_terminal(&server, &out, b"n\n").await;

    assert!(!run.output.contains("uncommon extension"), "the extension prompt came before the name check: {}", run.output);
    assert!(!run.output.contains("Save anyway"), "{}", run.output);
    assert!(run.output.contains("Refused the received file name \"../outside.exe\""), "{}", run.output);
    assert!(run.output.contains("Nothing was written."), "{}", run.output);
    assert_eq!(run.code, Some(1), "{}", run.output);
    assert!(!arena.path().join("outside.exe").exists());
    assert_eq!(names_in(arena.path()), ["out"], "nothing may appear beside -o");
    assert!(names_in(&out).is_empty(), "-o must stay empty: {:?}", names_in(&out));
}

/// The control: the same terminal run with an honest `.exe` name DOES show the
/// prompt, so its absence above means something. The answer "n" declines it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn an_honest_uncommon_name_is_asked_about_under_a_terminal_and_declining_writes_nothing() {
    let arena = tempfile::tempdir().unwrap();
    let out = arena.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let server = core_naming("inside.exe").await;

    let run = get_under_a_terminal(&server, &out, b"n\n").await;

    assert!(run.output.contains("uncommon extension"), "the terminal run must show the prompt: {}", run.output);
    assert!(run.output.contains("Aborted."), "{}", run.output);
    assert_eq!(run.code, Some(1), "{}", run.output);
    assert!(names_in(&out).is_empty(), "declining must write nothing: {:?}", names_in(&out));
}

/// Task 215 (row 28): the sender, the web and core accept an extensionless name and the env family,
/// so receiving one is not an "uncommon extension": no question, saved, exit 0 (answer "n" is given
/// and must not be needed).
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn an_extensionless_name_is_saved_under_a_terminal_without_the_uncommon_extension_question() {
    for name in ["Dockerfile", ".env.local"] {
        let arena = tempfile::tempdir().unwrap();
        let out = arena.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let server = core_naming(name).await;

        let run = get_under_a_terminal(&server, &out, b"n\n").await;

        assert!(!run.output.contains("uncommon extension"), "{name}: {}", run.output);
        assert!(!run.output.contains("Aborted."), "{name}: {}", run.output);
        assert_eq!(run.code, Some(0), "{name}: {}", run.output);
        assert_eq!(names_in(&out), [name], "{name}");
    }
}

/// Task 174: the answers the extension prompt takes. Only `y` (either case) saves the file; anything
/// else, including an empty line and the word "yes", declines it.
// Linux only: these were written and run on Linux, and have not been run on macOS.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_honest_uncommon_name_answered_y_in_either_case_is_saved_where_it_was_asked_about() {
    for answer in [&b"y\n"[..], &b"Y\n"[..]] {
        let arena = tempfile::tempdir().unwrap();
        let out = arena.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let server = core_naming("inside.exe").await;

        let run = get_under_a_terminal(&server, &out, answer).await;

        assert!(run.output.contains("uncommon extension"), "{answer:?}: {}", run.output);
        assert!(!run.output.contains("Aborted."), "{answer:?}: {}", run.output);
        assert_eq!(run.code, Some(0), "{answer:?}: {}", run.output);
        assert_eq!(names_in(&out), ["inside.exe"], "{answer:?}");
        assert_eq!(std::fs::read(out.join("inside.exe")).unwrap(), BODY, "{answer:?}");
    }
}

// Linux only: these were written and run on Linux, and have not been run on macOS.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn pins_todays_behaviour_the_word_yes_and_an_empty_line_decline_the_extension_prompt() {
    for answer in [&b"yes\n"[..], &b"\n"[..], &b"n\n"[..]] {
        let arena = tempfile::tempdir().unwrap();
        let out = arena.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let server = core_naming("inside.exe").await;

        let run = get_under_a_terminal(&server, &out, answer).await;

        assert!(run.output.contains("Aborted."), "{answer:?}: {}", run.output);
        assert_eq!(run.code, Some(1), "{answer:?}: {}", run.output);
        assert!(names_in(&out).is_empty(), "{answer:?}: {:?}", names_in(&out));
    }
}

// Linux only: these were written and run on Linux, and have not been run on macOS.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_answer_that_is_not_text_ends_the_run_with_the_read_error_and_writes_nothing() {
    let arena = tempfile::tempdir().unwrap();
    let out = arena.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let server = core_naming("inside.exe").await;

    let run = get_under_a_terminal(&server, &out, b"\xff\xfe\n").await;

    assert!(run.output.contains("stream did not contain valid UTF-8"), "{}", run.output);
    assert_eq!(run.code, Some(1), "{}", run.output);
    assert!(names_in(&out).is_empty(), "{:?}", names_in(&out));
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
#[test]
#[ignore = "needs a pseudo-terminal from script(1) (macOS or Linux); the source-order test in commands/get.rs covers the order here"]
fn a_refused_name_is_never_asked_about_under_a_terminal() {}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
#[test]
#[ignore = "needs a pseudo-terminal from script(1) (macOS or Linux); the source-order test in commands/get.rs covers the order here"]
fn an_honest_uncommon_name_is_asked_about_under_a_terminal_and_declining_writes_nothing() {}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
#[test]
#[ignore = "needs a pseudo-terminal from script(1) (macOS or Linux); the unit test `an_extension_is_safe_when_listed_in_any_case` covers the rule here"]
fn an_extensionless_name_is_saved_under_a_terminal_without_the_uncommon_extension_question() {}
