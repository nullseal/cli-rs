//! The real `nullseal` binary, `get`, on a web clip (`html` share, task 364) and, unchanged, on the
//! three other types, against a local fake core. The fake keeps the guard of the contract's section 2;
//! the sealing is written here by hand, not with the crate's code.
//!
//! Only 127.0.0.1 servers started here are contacted.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::process::Output;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const PASSWORD: &str = "clip password";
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

/// `NSH1`, the header's length, the header JSON, the content.
fn envelope(header: &str, body: &[u8]) -> Vec<u8> {
    let mut out = b"NSH1".to_vec();
    out.extend_from_slice(&(header.len() as u16).to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

/// `NSC1`, the fragment's length, the number of images, their sizes, the fragment, the images.
fn container(fragment: &str, images: &[&[u8]]) -> Vec<u8> {
    let mut out = b"NSC1".to_vec();
    out.extend_from_slice(&(fragment.len() as u32).to_be_bytes());
    out.extend_from_slice(&(images.len() as u16).to_be_bytes());
    for image in images {
        out.extend_from_slice(&(image.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(fragment.as_bytes());
    for image in images {
        out.extend_from_slice(image);
    }
    out
}

/// A PNG of one pixel: its header whole, so that it has a size.
const PNG: &[u8] =
    b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0\x3a\x7e\x9b\x55";

/// Words that are in the clip and may be in no output; some carry the control characters that
/// drive a terminal.
const CANARIES: [&str; 5] = [
    "CANARY-heading",
    "CANARY-alt",
    "CANARY-hover",
    "canary.example.test",
    "CANARY-gone",
];

fn clip_fragment() -> String {
    "<h1>CANARY-heading</h1><p><a href=\"https://canary.example.test/p\" title=\"CANARY-hover\u{1b}]0;x\u{7}\">CANARY-heading\u{1b}[31m\u{9b}2J\u{202e}</a>\
     <img src=\"image:0\" alt=\"CANARY-alt\u{1b}[2J\u{85}\"><img src=\"image:1\" alt=\"CANARY-gone\u{1b}c\r\"></p>"
        .to_owned()
}

/// A share of this type holding `body`; an `html` one answers 409 until the client accepts it.
async fn core(
    content_type: &'static str,
    header_extra: &str,
    body: &[u8],
    file: Option<Value>,
) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/shares/{ID}/access")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "shareId": ID, "expiresAt": null, "oneTimeRead": true,
            "proofMetadata": {"salt": B64.encode(PROOF_SALT), "iterations": ITERATIONS, "kdf": "PBKDF2"}
        })))
        .mount(&server)
        .await;
    let header = format!(r#"{{"contentType":"{content_type}","shareId":"{ID}"{header_extra}}}"#);
    let (salt, iv) = ([9u8; 16], [7u8; 12]);
    let cipher = Aes256Gcm::new_from_slice(&derive(PASSWORD, &salt)).unwrap();
    let ciphertext = cipher
        .encrypt(
            &Nonce::try_from(&iv[..]).unwrap(),
            envelope(&header, body).as_slice(),
        )
        .unwrap();
    let mut opened = json!({
        "encryptedPayload": B64.encode(ciphertext),
        "encryptionMetadata": {"algorithm": "AES-GCM", "kdf": "PBKDF2", "iterations": ITERATIONS, "salt": B64.encode(salt), "iv": B64.encode(iv)},
        "contentType": content_type, "oneTimeRead": true
    });
    if let Some(file) = file {
        opened["fileMetadata"] = file;
    }
    let proof = proof_of(PASSWORD);
    Mock::given(method("POST"))
        .and(path(format!("/shares/{ID}/open")))
        .respond_with(move |r: &Request| {
            let sent: Value = serde_json::from_slice(&r.body).unwrap();
            if sent["proof"] != proof.as_str() {
                ResponseTemplate::new(401)
                    .set_body_json(json!({"code": "wrong_password", "retryAfterSeconds": 5}))
            } else if content_type != "html" || sent["accepts"] == json!(["html"]) {
                ResponseTemplate::new(200).set_body_json(opened.clone())
            } else {
                ResponseTemplate::new(409)
                    .set_body_json(json!({"code": "type_not_accepted", "contentType": "html"}))
            }
        })
        .mount(&server)
        .await;
    server
}

/// Run the real binary with these arguments against `server`; no terminal, no stdin.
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

/// Each request as `METHOD path body`.
async fn seen(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r.method,
                r.url.path(),
                String::from_utf8_lossy(&r.body)
            )
        })
        .collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn get_of_a_clip_prints_nothing_of_it_in_every_output_mode() {
    let fragment = clip_fragment();
    for mode in [&[][..], &["--pipe"][..], &["--verbose"][..]] {
        // The second image is of no known type: its `alt` text takes its place.
        let server = core("html", "", &container(&fragment, &[PNG, b"<svg>"]), None).await;
        let out_dir = tempfile::tempdir().unwrap();
        let mut args = vec![
            "get",
            ID,
            "-p",
            PASSWORD,
            "-o",
            out_dir.path().to_str().unwrap(),
        ];
        args.extend_from_slice(mode);
        let out = nullseal(&server, &args).await;
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{mode:?}: {err}");
        assert!(out.stdout.is_empty(), "{mode:?}: {}", text(&out.stdout));
        for canary in CANARIES {
            assert!(!err.contains(canary), "{mode:?} {canary}: {err}");
        }
        // No control character of any kind reaches the terminal (only the line ends of our own lines).
        assert!(
            !err.chars()
                .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'),
            "{mode:?}: {err:?}"
        );
        let saved = out_dir.path().join(format!("nullseal-{ID}.html"));
        assert!(saved.is_file(), "{mode:?}");
        match mode.first() {
            Some(&"--pipe") => assert!(err.is_empty(), "nothing at all: {err}"),
            Some(&"--verbose") => assert!(
                err.contains("web clip:") && err.contains("2 image(s)"),
                "{err}"
            ),
            _ => assert!(
                err.contains(&format!("Saved: {}", saved.display())),
                "{err}"
            ),
        }
    }
}

/// What a run says after saving a clip is what it says after saving a file: the same lines but for
/// the name and the size.
#[tokio::test]
async fn after_saving_a_clip_get_says_what_it_says_after_saving_a_file() {
    let out_dir = tempfile::tempdir().unwrap();
    let dir = out_dir.path().to_str().unwrap();
    let server = core("html", "", &container("<p>x</p>", &[]), None).await;
    let clip = text(
        &nullseal(&server, &["get", ID, "-p", PASSWORD, "-o", dir])
            .await
            .stderr,
    );
    let server = core(
        "file",
        r#","filename":"a.html","mimeType":"text/html""#,
        b"<p>x</p>",
        Some(
            json!({"filename": "a.html", "mimeType": "text/html", "size": 8, "extension": ".html"}),
        ),
    )
    .await;
    let file = text(
        &nullseal(&server, &["get", ID, "-p", PASSWORD, "-o", dir])
            .await
            .stderr,
    );
    let size = |s: &str| {
        s.split("Decrypted successfully (")
            .nth(1)
            .unwrap()
            .split(')')
            .next()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        clip.replace(&format!("nullseal-{ID}.html"), "NAME")
            .replace(&size(&clip), "SIZE"),
        file.replace("a.html", "NAME").replace(&size(&file), "SIZE")
    );
}

/// Point 7 (task 364): the three other types open as on the base, the same requests and the same
/// output, byte for byte. The expected lines are those of 0.22.1 (the test was run on it too).
#[tokio::test]
async fn a_text_a_password_and_a_file_open_exactly_as_before() {
    let access = format!("GET /shares/{ID}/access ");
    let open = format!(
        r#"POST /shares/{ID}/open {{"proof":"{}"}}"#,
        proof_of(PASSWORD)
    );
    for content_type in ["text", "password"] {
        let server = core(content_type, "", b"top secret", None).await;
        let out = nullseal(&server, &["get", ID, "-p", PASSWORD]).await;
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(text(&out.stdout), "top secret\n", "{content_type}");
        assert_eq!(
            text(&out.stderr),
            "  › Checking password…\n  ✓ Decrypted successfully (10 B)\n",
            "{content_type}"
        );
        assert_eq!(
            seen(&server).await,
            [access.clone(), open.clone()],
            "{content_type}"
        );
    }
    let server = core(
        "file",
        r#","filename":"a.txt","mimeType":"text/plain""#,
        b"file bytes",
        Some(
            json!({"filename": "a.txt", "mimeType": "text/plain", "size": 10, "extension": ".txt"}),
        ),
    )
    .await;
    let out_dir = tempfile::tempdir().unwrap();
    let dir = out_dir.path().to_str().unwrap();
    let out = nullseal(&server, &["get", ID, "-p", PASSWORD, "-o", dir]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert_eq!(
        text(&out.stderr),
        format!(
            "  › Checking password…\n  ✓ Decrypted successfully (10 B)\n  › Saved: {dir}/a.txt\n"
        )
    );
    assert_eq!(seen(&server).await, [access, open]);
    assert_eq!(
        std::fs::read(out_dir.path().join("a.txt")).unwrap(),
        b"file bytes"
    );
}

/// What one run of the binary cost: from the moment core was asked to `open` to its end, and its peak
/// memory (Linux only; 0 elsewhere).
struct Cost {
    out: Output,
    after_open: std::time::Duration,
    peak_kib: u64,
}

async fn measured(server: &MockServer, args: &[&str]) -> Cost {
    let binary = env!("CARGO_BIN_EXE_nullseal");
    let mut child = tokio::process::Command::new(binary)
        .args(args)
        .envs([
            ("CLI_APPS_CORE_URL", server.uri()),
            ("NO_PROXY", "127.0.0.1".to_owned()),
            ("no_proxy", "127.0.0.1".to_owned()),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let proc = format!("/proc/{}/status", child.id().unwrap());
    let (mut peak_kib, mut opened) = (0u64, None);
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        while child.try_wait().unwrap().is_none() {
            if let Ok(status) = std::fs::read_to_string(&proc) {
                let high = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
                let kib = high.and_then(|l| l.trim().trim_end_matches(" kB").parse().ok());
                peak_kib = peak_kib.max(kib.unwrap_or(0));
            }
            if opened.is_none() && seen(server).await.iter().any(|r| r.contains("/open ")) {
                opened = Some(std::time::Instant::now());
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("nullseal did not finish within 120 s");
    let after_open = opened.map_or(std::time::Duration::ZERO, |at| at.elapsed());
    let out = child.wait_with_output().await.unwrap();
    Cost {
        out,
        after_open,
        peak_kib,
    }
}

/// Task 364 review, M1: a 1 MiB image named 16 times is saved; named 17 times, or 1,000, the clip is
/// refused as damaged, under 100 MiB of memory.
#[tokio::test]
async fn an_image_named_past_16_mib_is_refused_quickly_with_little_memory() {
    let mut image = PNG.to_vec();
    image.resize(1024 * 1024, 0);
    let plain = r#"<img src="image:0">"#;
    // The second recipe hides each `img` from a count of the raw text: the count at each embed refuses it.
    let hidden = r#"<style><!--</style><img src="image:0">-->"#;
    for (recipe, names) in [
        (plain, 16usize),
        (plain, 17),
        (plain, 1_000),
        (hidden, 1_000),
    ] {
        let fragment = recipe.repeat(names);
        let server = core("html", "", &container(&fragment, &[&image]), None).await;
        let out_dir = tempfile::tempdir().unwrap();
        let dir = out_dir.path().to_str().unwrap();
        let cost = measured(&server, &["get", ID, "-p", PASSWORD, "-o", dir]).await;
        let err = text(&cost.out.stderr);
        let files = std::fs::read_dir(out_dir.path()).unwrap().count();
        if names == 16 {
            assert_eq!(cost.out.status.code(), Some(0), "{err}");
            assert_eq!(files, 1, "{err}");
            continue;
        }
        assert_eq!(cost.out.status.code(), Some(1), "{names}: {err}");
        assert!(
            err.contains("not in the expected form, so nothing was saved"),
            "{names}: {err}"
        );
        assert_eq!(files, 0, "{names}");
        eprintln!(
            "{names} names: {:?} after open, peak {} KiB",
            cost.after_open, cost.peak_kib
        );
        // Not the second: this test's binary is unoptimised, and reading core's 1.4 MB answer alone takes
        // most of one. The reader's own second is held in `clip::tests`; this bounds a hang.
        assert!(
            cost.after_open < std::time::Duration::from_secs(20),
            "{names}: {:?}",
            cost.after_open
        );
        if cfg!(target_os = "linux") {
            assert!(
                cost.peak_kib > 0 && cost.peak_kib < 100 * 1024,
                "{names}: {} KiB",
                cost.peak_kib
            );
        }
    }
}

/// Task 374, inventory row 220: a long title on a link round 24,000 paragraphs wrote a file of 1.2 GB
/// with 3.4 GiB of memory. It is refused before anything parses it, under 32 MB.
#[tokio::test]
async fn a_long_title_copied_into_every_paragraph_is_refused_with_under_32_mb() {
    let fragment = format!(
        r#"<p><a title="{}">{}</a></p>"#,
        "a".repeat(50_000),
        "<p>x</p>".repeat(24_000)
    );
    let server = core("html", "", &container(&fragment, &[]), None).await;
    let out_dir = tempfile::tempdir().unwrap();
    let dir = out_dir.path().to_str().unwrap();
    let cost = measured(&server, &["get", ID, "-p", PASSWORD, "-o", dir]).await;
    let err = text(&cost.out.stderr);
    assert_eq!(cost.out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("not in the expected form, so nothing was saved"),
        "{err}"
    );
    assert!(!err.contains("Decrypted successfully"), "{err}");
    assert_eq!(std::fs::read_dir(out_dir.path()).unwrap().count(), 0);
    eprintln!(
        "row 220: {:?} after open, peak {} KiB",
        cost.after_open, cost.peak_kib
    );
    // 32 MB, of the release binary, which the gates run too; the unoptimised one of a debug test run
    // takes twice as much for itself. The peak is read on Linux only.
    let most = if cfg!(debug_assertions) {
        64 * 1024
    } else {
        32_000_000 / 1024
    };
    assert!(cost.peak_kib < most, "{} KiB", cost.peak_kib);
}
