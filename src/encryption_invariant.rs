//! Regression tests for the encryption invariant (CLAUDE.md): **nothing leaves
//! the process unencrypted — including metadata**.
//!
//! The invariant is enforced two ways, and this file is the second one:
//!
//! 1. **By the compiler.** `crate::crypto::{Ciphertext, Sealed}` are newtypes
//!    with private fields; `Sealed` is the only argument type the byte-oriented
//!    transports accept (`webrtc::{Sender,Receiver}Peer::send_binary`,
//!    `p2p::sender_adapter::SenderTransport::send_binary`,
//!    `commands::sync_tcp::write_sealed_for`). Handing one of them a `Vec<u8>` of
//!    plaintext does not compile.
//! 2. **By these tests.** They run each transfer path with the real
//!    `StreamCipher`, capture the *exact bytes* the code hands to the
//!    transport, and assert a distinctive plaintext marker — in the file
//!    **content** and in the file **name** — never appears in them.
//!
//! Both halves matter. The types stop a plaintext `send_binary` from being
//! written; these tests stop a "sealed" path from being quietly hollowed out
//! (e.g. sealing an empty buffer, or adding a new frame that skips the sealer).
//!
//! Kept in one file on purpose: it is the single place a reviewer can read to
//! see what the guarantee actually covers.

use anyhow::Result;
use serde_json::json;

use crate::crypto::{contains_bytes, Ciphertext, Sealed, StreamCipher, STREAM_CHUNK_SIZE};
use crate::p2p::sender_adapter::{SenderAdapter, SenderCipherT, SenderTransport};
use crate::p2p::sender_engine::SenderEngine;

/// Distinctive strings that must never show up on a wire. Chosen so a substring
/// search cannot match by accident.
const SECRET_BODY: &[u8] = b"NULLSEAL-PLAINTEXT-CANARY-file-body-must-never-appear";
const SECRET_NAME: &str = "NULLSEAL-CANARY-filename-must-never-appear.txt";
const PASSWORD: &str = "correct horse battery staple";

// ── Shared harness: the single-payload P2P sender pipeline ───────────────────

/// The `SenderCipherT` the CLI actually uses (`share.rs`), reproduced here so
/// the test drives the production sealing path, not a stand-in.
struct RealCipher(StreamCipher);

impl SenderCipherT for RealCipher {
    fn metadata(&self) -> serde_json::Value {
        serde_json::to_value(self.0.metadata()).unwrap()
    }
    fn chunk_index(&self) -> u64 {
        self.0.chunk_index()
    }
    fn skip_to(&mut self, index: u64) {
        self.0.skip_to(index);
    }
    fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<Ciphertext> {
        // `StreamCipher::encrypt_chunk` cannot fail for a chunk this size, so there is no
        // error to map here (share.rs maps it; no input reaches that arm).
        Ok(self.0.encrypt_chunk(plaintext).unwrap())
    }
}

/// Records the exact bytes handed to the transport — this is the wire tap.
#[derive(Default)]
struct CaptureTransport {
    text: Vec<String>,
    binary: Vec<Vec<u8>>,
}

impl SenderTransport for CaptureTransport {
    fn send_text(&mut self, s: String) {
        self.text.push(s);
    }
    fn send_binary(&mut self, b: Sealed) {
        self.binary.push(b.into_bytes());
    }
}

/// Everything the single-payload sender put on the wire for `payload`.
///
/// Mirrors `share.rs`: real `StreamCipher`, real `SenderEngine`, real
/// `SenderAdapter`, and the same `meta_extra` shape (`fileMetadata` included).
fn capture_single_payload(payload: &[u8], filename: &str) -> CaptureTransport {
    let cipher = StreamCipher::new(PASSWORD, payload.len() as u64);
    let total_chunks = cipher.metadata().total_chunks as u64;
    let file_metadata = crate::api::FileMetadata {
        filename: filename.to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        size: payload.len() as u64,
        extension: ".txt".to_owned(),
    };
    // The production builder `share.rs` uses, so the tap and production cannot drift.
    let meta_extra = crate::p2p::sender_adapter::single_payload_extra(
        "file",
        Some(&file_metadata),
        &crate::crypto::sha256_bytes(payload),
    );


    let mut adapter = SenderAdapter::new(
        SenderEngine::new(total_chunks, 256),
        RealCipher(cipher),
        CaptureTransport::default(),
        payload,
        STREAM_CHUNK_SIZE,
        total_chunks,
        meta_extra,
    );
    // A window of 256 covers these payloads, so one `start` emits metadata,
    // every chunk and the end frame.
    adapter.start(0);
    assert!(
        adapter.transport_mut().binary.len() as u64 >= total_chunks,
        "the harness must capture every chunk"
    );
    std::mem::take(adapter.transport_mut())
}

/// Assert a marker appears in none of the captured frames.
fn assert_absent(frames: &[Vec<u8>], marker: &[u8], what: &str) {
    for (i, frame) in frames.iter().enumerate() {
        assert!(
            !contains_bytes(frame, marker),
            "{what} appeared in plaintext in frame {i} ({} bytes) — the encryption invariant is broken",
            frame.len()
        );
    }
}

/// The four base64 spellings (standard, no padding, URL-safe, URL-safe no padding) of `bytes`.
fn base64_spellings(what: &str, bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    vec![
        (format!("{what} in base64"), STANDARD.encode(bytes).into_bytes()),
        (format!("{what} in unpadded base64"), STANDARD_NO_PAD.encode(bytes).into_bytes()),
        (format!("{what} in URL-safe base64"), URL_SAFE.encode(bytes).into_bytes()),
        (format!("{what} in unpadded URL-safe base64"), URL_SAFE_NO_PAD.encode(bytes).into_bytes()),
    ]
}

/// Each needle, and for one of 16 bytes or longer also its first and last half, so a
/// truncated copy is caught as well (as `digest_spellings` does for content).
fn with_halves(needles: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    let mut all = Vec::new();
    for (what, bytes) in needles {
        if bytes.len() >= 16 {
            let mid = bytes.len() / 2;
            all.push((format!("{what}, its first half"), bytes[..mid].to_vec()));
            all.push((format!("{what}, its last half"), bytes[mid..].to_vec()));
        }
        all.push((what, bytes));
    }
    all
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn halves_are_added_only_for_a_needle_of_16_bytes_or_longer() {
    let out = with_halves(vec![("short".to_owned(), vec![1; 15]), ("long".to_owned(), (0..16).collect())]);
    let names: Vec<&str> = out.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["short", "long, its first half", "long, its last half", "long"]);
    assert_eq!(out[1].1, (0..8).collect::<Vec<u8>>());
    assert_eq!(out[2].1, (8..16).collect::<Vec<u8>>());
}

/// The password in every spelling a frame could carry it: as typed, its UTF-8 bytes in
/// lower and upper hex, and base64 (four variants); whole and in halves.
fn password_spellings_of(password: &str) -> Vec<(String, Vec<u8>)> {
    let hex = lower_hex(password.as_bytes());
    let mut all = vec![
        ("the password".to_owned(), password.as_bytes().to_vec()),
        ("the password in hex".to_owned(), hex.clone().into_bytes()),
        ("the password in upper-case hex".to_owned(), hex.to_uppercase().into_bytes()),
    ];
    all.extend(base64_spellings("the password", password.as_bytes()));
    with_halves(all)
}

/// The password proof (the SHA-256 of the password, 64 hex characters) in every
/// spelling a frame could carry it: lower and upper hex, the 32 raw bytes, and base64
/// (four variants) of the raw bytes and of the hex string; whole and in halves.
/// Nothing derived from the password crosses the DataChannel unencrypted
/// (CLAUDE.md, 2026-11-25), so none of these may appear in a captured frame.
fn proof_spellings_of(password: &str) -> Vec<(String, Vec<u8>)> {
    use sha2::{Digest, Sha256};
    let hex = crate::crypto::sha256_hex(password);
    let raw = Sha256::digest(password.as_bytes()).to_vec();
    proof_spellings(&hex, &raw)
}

/// The spellings of a 64-hex proof and of the 32 bytes it spells.
fn proof_spellings(hex: &str, raw: &[u8]) -> Vec<(String, Vec<u8>)> {
    let raw = raw.to_vec();
    let mut all = vec![
        ("the password proof in hex".to_owned(), hex.to_owned().into_bytes()),
        ("the password proof in upper-case hex".to_owned(), hex.to_uppercase().into_bytes()),
        ("the password proof as raw bytes".to_owned(), raw.clone()),
    ];
    all.extend(base64_spellings("the password proof (raw bytes)", &raw));
    all.extend(base64_spellings("the password proof (hex string)", hex.as_bytes()));
    with_halves(all)
}

/// A derived key in every spelling: raw, lower and upper hex, base64 (four variants); whole and in halves.
fn key_spellings(key: &[u8]) -> Vec<(String, Vec<u8>)> {
    let hex = lower_hex(key);
    let mut all = vec![
        ("the derived key, raw".to_owned(), key.to_vec()),
        ("the derived key in hex".to_owned(), hex.clone().into_bytes()),
        ("the derived key in upper-case hex".to_owned(), hex.to_uppercase().into_bytes()),
    ];
    all.extend(base64_spellings("the derived key", key));
    with_halves(all)
}

/// Everything derived from the password that a frame must not carry, besides the key.
fn secret_spellings_of(password: &str) -> Vec<(String, Vec<u8>)> {
    let mut all = password_spellings_of(password);
    all.extend(proof_spellings_of(password));
    all
}

/// Assert the password proof is in none of the captured frames.
fn assert_no_proof(frames: &[Vec<u8>], whose: &str) {
    for (what, bytes) in secret_spellings_of(PASSWORD) {
        assert_absent(frames, &bytes, &format!("{whose}: {what}"));
    }
}

/// The text frames, as the byte frames the search takes.
fn text_frames(text: &[String]) -> Vec<Vec<u8>> {
    text.iter().map(|t| t.as_bytes().to_vec()).collect()
}

// ── 1. Single-file P2P (`--p2p` / `--local`, one payload) ────────────────────

#[test]
fn single_file_p2p_puts_no_plaintext_on_the_binary_wire() {
    let mut payload = Vec::new();
    // Bigger than one chunk, so the multi-chunk nonce path is exercised too.
    // The name is embedded in the content as well, so the name assertion below
    // is non-vacuous on the binary frames rather than passing by construction.
    while payload.len() < 3 * STREAM_CHUNK_SIZE {
        payload.extend_from_slice(SECRET_BODY);
        payload.extend_from_slice(SECRET_NAME.as_bytes());
    }
    let captured = capture_single_payload(&payload, SECRET_NAME);

    assert!(!captured.binary.is_empty(), "nothing was captured");
    assert_absent(&captured.binary, SECRET_BODY, "the file content");
    assert_absent(&captured.binary, SECRET_NAME.as_bytes(), "the file name");

    // The metadata string frame is the one unsealed message on this wire; it
    // must not carry content either. Its field set is pinned separately by
    // `the_unsealed_p2p_metadata_frame_carries_only_its_known_fields`.
    for frame in &captured.text {
        assert!(
            !contains_bytes(frame.as_bytes(), SECRET_BODY),
            "the file content leaked into the metadata frame"
        );
    }

    // No password proof, on either kind of frame (task 153).
    assert_no_proof(&captured.binary, "a chunk frame");
    assert_no_proof(&text_frames(&captured.text), "the metadata frame");
}

// ── 2. `--zip` (a packed folder, riding the same single-payload pipeline) ────

#[test]
fn zip_share_seals_the_archive_including_its_entry_names() {
    // A zip stores every entry name in the clear *inside the archive*, so this
    // is the case where an unsealed byte would leak the shape of a workspace.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("canary-folder");
    std::fs::create_dir_all(src.join("nested")).unwrap();
    std::fs::write(src.join(SECRET_NAME), SECRET_BODY).unwrap();
    std::fs::write(src.join("nested").join("other.bin"), vec![0xA5; 4096]).unwrap();

    let archive = tmp.path().join("packed.zip");
    crate::archive::pack_with_excludes(&src, &archive, &[]).unwrap();
    let bytes = std::fs::read(&archive).unwrap();

    // Sanity: the plaintext archive really does contain both markers, so the
    // assertions below are meaningful rather than vacuous.
    assert!(contains_bytes(&bytes, SECRET_BODY), "fixture: the zip must contain the body");
    assert!(
        contains_bytes(&bytes, SECRET_NAME.as_bytes()),
        "fixture: the zip must contain the entry name"
    );

    let captured = capture_single_payload(&bytes, "canary-folder.zip");
    assert!(!captured.binary.is_empty(), "nothing was captured");
    assert_absent(&captured.binary, SECRET_BODY, "an archived file's content");
    assert_absent(&captured.binary, SECRET_NAME.as_bytes(), "an archived file's name");
    assert_no_proof(&captured.binary, "a zip chunk frame");
    assert_no_proof(&text_frames(&captured.text), "the zip's metadata frame");
}

// ── 3. `--sync` (direct multi-file transfer) ─────────────────────────────────

/// A `Wire` that seals exactly as `SenderWire` / `TcpWire` do, and taps every
/// sealed message on the way out.
struct TappedWire {
    sealer: crate::commands::sync_flow::Sealer,
    sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    unsealer: crate::commands::sync_flow::Unsealer,
}

impl crate::commands::sync_flow::Wire for TappedWire {
    async fn send(&mut self, frame: &crate::transfer::protocol::Frame) -> Result<()> {
        let encoded = crate::transfer::protocol::encode_frame(frame)?;
        // Sealing cannot fail (AES-GCM accepts any frame this size); `unwrap` keeps the
        // harness free of an error arm no input reaches.
        let bytes = self.sealer.seal(&encoded).unwrap().into_bytes();
        self.sent.lock().unwrap().push(bytes.clone());
        self.tx.send(bytes).map_err(|_| anyhow::anyhow!("tapped wire closed"))
    }
    async fn recv(&mut self) -> Result<crate::transfer::protocol::Frame> {
        match self.rx.recv().await {
            Some(bytes) => {
                Ok(crate::transfer::protocol::decode_message(&self.unsealer.unseal(&bytes)?)?)
            }
            None => anyhow::bail!("tapped wire closed"),
        }
    }
}

#[tokio::test]
async fn sync_seals_every_frame_including_the_manifest_and_file_names() {
    use crate::commands::sync_flow::{run_receiver, run_sender, scan_source, Sealer, SyncOptions};

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("canary-src");
    let out = tmp.path().join("out");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join(SECRET_NAME), SECRET_BODY).unwrap();
    std::fs::write(src.join("plain.bin"), vec![0x5Au8; 40_000]).unwrap();

    // Two sealed directions, wired to each other — the same construction
    // `sync_tcp::wire_from` performs after a handshake.
    let mut sender_sealer = Sealer::new(PASSWORD);
    let mut receiver_sealer = Sealer::new(PASSWORD);
    let sender_meta = sender_sealer.metadata();
    let receiver_meta = receiver_sealer.metadata();
    let sender_opens = sender_sealer.unsealer_for(&receiver_meta, PASSWORD).unwrap();
    let receiver_opens = receiver_sealer.unsealer_for(&sender_meta, PASSWORD).unwrap();
    let (a_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
    let sender_tap = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let receiver_tap = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let mut sender_wire = TappedWire {
        sealer: sender_sealer,
        sent: sender_tap.clone(),
        tx: a_tx,
        rx: a_rx,
        unsealer: sender_opens,
    };
    let mut receiver_wire = TappedWire {
        sealer: receiver_sealer,
        sent: receiver_tap.clone(),
        tx: b_tx,
        rx: b_rx,
        unsealer: receiver_opens,
    };

    let (files, _) = scan_source(&src, &[]).unwrap();
    let src_owned = src.clone();
    let out_owned = out.clone();
    let send = async move { run_sender(&mut sender_wire, &src_owned, files, 16 * 1024).await };
    let recv =
        async move { run_receiver(&mut receiver_wire, &out_owned, SyncOptions::default()).await };
    let (sent_summary, recv_summary) = tokio::join!(send, recv);
    sent_summary.unwrap();
    recv_summary.unwrap();

    // The run really happened, so the tap is not empty by accident.
    assert_eq!(
        std::fs::read(out.join("canary-src").join(SECRET_NAME)).unwrap(),
        SECRET_BODY,
        "the file must have arrived — otherwise this test proves nothing"
    );

    for (label, tap) in [("sender", &sender_tap), ("receiver", &receiver_tap)] {
        let frames = tap.lock().unwrap();
        assert!(!frames.is_empty(), "{label}: nothing was captured");
        assert_absent(&frames, SECRET_BODY, &format!("{label}: the file content"));
        // The manifest, FileBegin and FileOk frames all name this file — sealed.
        assert_absent(&frames, SECRET_NAME.as_bytes(), &format!("{label}: the file name"));
        // The source folder name rides the Hello frame; it is user data too.
        assert_absent(&frames, b"canary-src", &format!("{label}: the folder name"));
        assert_no_proof(&frames, label);
    }
}

// ── 3c. The real first frames, built by the production functions (task 153 fp1) ──
//
// Production and the taps build every first frame through one function per
// frame kind (`single_payload_extra` + `single_payload_metadata_frame`,
// `sync_handshake_frame`, `sync_answer_frame`). Each is pinned to its exact key
// list here (the builders take no password, so what they could carry is a
// field they add themselves). That nothing derived from the password reaches a
// DataChannel at all is proved by the end-to-end tap in `control_plane`, which
// reads every frame the real flows write.

fn sorted_keys(v: &serde_json::Value) -> Vec<&str> {
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

/// The key-agreement parameters (exception 1) inside `streamEncryptionMetadata`.
const STREAM_METADATA_KEYS: [&str; 8] =
    ["algorithm", "baseIv", "chunkSize", "iterations", "kdf", "salt", "totalChunks", "totalPlaintextSize"];

/// The key-agreement fields of a `--sync` hello (task 187, bug 7): exception 1 and nothing else.
const SYNC_HELLO_KEYS: [&str; 4] = ["baseIv", "iterations", "kdf", "salt"];

#[test]
fn the_single_payload_first_frame_has_exactly_the_documented_keys_for_a_file_and_for_text() {
    let fm = crate::api::FileMetadata {
        filename: "a.txt".into(),
        mime_type: "text/plain".into(),
        size: 3,
        extension: ".txt".into(),
    };
    let cipher = StreamCipher::new(PASSWORD, 3);
    for (content_type, file_metadata) in [("file", Some(&fm)), ("text", None)] {
        let extra = crate::p2p::sender_adapter::single_payload_extra(content_type, file_metadata, "00ff");
        assert_eq!(sorted_keys(&extra), ["contentChecksum", "contentType", "fileMetadata"]);
        let frame = crate::p2p::sender_adapter::single_payload_metadata_frame(
            &extra,
            serde_json::to_value(cipher.metadata()).unwrap(),
            1,
            0,
        );
        assert_eq!(
            sorted_keys(&frame),
            [
                "contentChecksum",
                "contentType",
                "fileMetadata",
                "resumeFromChunk",
                "streamEncryptionMetadata",
                "totalChunks",
                "type"
            ],
            "the first frame grew a key — every byte here is clear on the wire"
        );
        assert_eq!(sorted_keys(&frame["streamEncryptionMetadata"]), STREAM_METADATA_KEYS);
        assert_eq!(frame["fileMetadata"].is_null(), file_metadata.is_none());
    }
}

#[test]
fn the_first_frame_the_adapter_sends_equals_an_independently_written_expectation() {
    // The expectation is written out here, field by field, not built by the production function.
    let captured = capture_single_payload(SECRET_BODY, SECRET_NAME);
    assert_eq!(captured.text.len(), 1);
    let sent: serde_json::Value = serde_json::from_str(&captured.text[0]).unwrap();
    let expected = json!({
        "type": "metadata",
        "contentType": "file",
        "fileMetadata": {
            "filename": SECRET_NAME,
            "mimeType": "application/octet-stream",
            "size": SECRET_BODY.len(),
            "extension": ".txt",
        },
        "contentChecksum": crate::crypto::sha256_bytes(SECRET_BODY),
        "streamEncryptionMetadata": sent["streamEncryptionMetadata"].clone(),
        "totalChunks": 1,
        "resumeFromChunk": 0,
    });
    assert_eq!(sent, expected);
}

#[test]
fn the_sync_handshake_frames_have_exactly_the_documented_keys() {
    use crate::commands::sync_flow::{sync_answer_frame, sync_handshake_frame, Sealer};
    let meta = Sealer::new(PASSWORD).metadata();
    let handshake = sync_handshake_frame(&meta);
    let v: serde_json::Value = serde_json::from_str(&handshake).unwrap();
    assert_eq!(sorted_keys(&v), ["contentType", "streamEncryptionMetadata", "transferMode", "type"]);
    assert_eq!(sorted_keys(&v["streamEncryptionMetadata"]), SYNC_HELLO_KEYS);

    let answer = sync_answer_frame(&meta);
    let v: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(sorted_keys(&v), ["streamEncryptionMetadata", "type"]);
    assert_eq!(sorted_keys(&v["streamEncryptionMetadata"]), SYNC_HELLO_KEYS);
}

// ── 3b. No `verify` frame carries the password proof (task 153) ─────────────

/// Until task 153 the CLI put `{type: "verify", proof}` — the SHA-256 of the password —
/// on the DataChannel as an unsealed text frame, ahead of `metadata`, on the
/// single-payload and the `--sync --p2p` paths. Core already checks the proof at
/// the join (HTTP `verify` for the recipient, the join payload for both), and a
/// wrong password fails the first chunk's GCM tag, so the frame bought nothing
/// and put a password-derived value on the wire.
///
/// The frame is gone on both sides. The captures above search every frame the
/// adapter and the wire hand to the transport; this scan covers what they
/// cannot see, the raw `SenderPeer` text API, by refusing the frame's type name
/// and its send method anywhere in the source.
fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The names of the files in `sources` (path, text) that spell the verify frame.
fn files_naming_the_verify_frame(sources: &[(String, String)]) -> Vec<String> {
    let frame_type = concat!("\"", "verify", "\"");
    let sender = concat!("send_", "verify");
    sources
        .iter()
        .filter(|(_, text)| text.contains(frame_type) || text.contains(sender))
        .map(|(name, _)| name.clone())
        .collect()
}

#[test]
fn no_source_file_puts_a_verify_frame_with_the_password_proof_on_the_data_channel() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_sources(&root.join("src"), &mut files);
    rust_sources(&root.join("crates"), &mut files);
    assert!(files.len() > 40, "the scan must see the whole tree");
    let sources: Vec<(String, String)> = files
        .iter()
        .filter(|f| !f.ends_with("src/encryption_invariant.rs"))
        .map(|f| (f.strip_prefix(root).unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(f).unwrap()))
        .collect();
    assert_eq!(files_naming_the_verify_frame(&sources), Vec::<String>::new());
}

#[test]
fn the_verify_frame_scan_sees_the_frame_and_its_send_method() {
    let frame = format!("json!({{ \"type\": \"{}\", \"proof\": proof }})", "verify");
    let method = format!("peer.send_{}(&proof)?;", "verify");
    let sources = vec![
        ("a.rs".to_owned(), frame),
        ("b.rs".to_owned(), method),
        ("c.rs".to_owned(), "fn verify_owner() { /p2p/sessions/{id}/verify }".to_owned()),
    ];
    assert_eq!(files_naming_the_verify_frame(&sources), ["a.rs", "b.rs"]);
}

// ── 4. Sealing is encryption, not obfuscation ───────────────────────────────

#[test]
fn sealed_bytes_differ_from_the_plaintext_and_round_trip() {
    use crate::crypto::{StreamDecryptor, StreamEncryptionMetadata};

    let plaintext = SECRET_BODY;
    let mut cipher = StreamCipher::new(PASSWORD, plaintext.len() as u64);
    let meta: StreamEncryptionMetadata = cipher.metadata();
    let sealed = crate::p2p::codec::seal_chunk(0, cipher.encrypt_chunk(plaintext).unwrap());
    let bytes = sealed.into_bytes();

    // Different from the plaintext, longer by exactly the header + GCM tag, and
    // sharing no prefix with it beyond the 9-byte frame header.
    assert_ne!(&bytes[9..], plaintext);
    assert_eq!(bytes.len(), 9 + plaintext.len() + 16, "header + ciphertext + GCM tag");
    assert!(!contains_bytes(&bytes, plaintext));

    // …and it is real encryption: the right password gets the bytes back.
    let mut dec = StreamDecryptor::from_metadata(&meta, PASSWORD).unwrap();
    assert_eq!(dec.decrypt_chunk_at(&bytes[9..], 0).unwrap(), plaintext);

    // The wrong one does not.
    let mut wrong = StreamDecryptor::from_metadata(&meta, "not the password").unwrap();
    assert!(wrong.decrypt_chunk_at(&bytes[9..], 0).is_err());
}

/// Two seals of the same plaintext must not be byte-identical — a constant
/// nonce (or no nonce at all) would make the "encryption" a lookup table.
#[test]
fn the_same_plaintext_seals_differently_at_every_index() {
    let mut cipher = StreamCipher::new(PASSWORD, 2 * SECRET_BODY.len() as u64);
    let first = cipher.encrypt_chunk(SECRET_BODY).unwrap().as_bytes().to_vec();
    let second = cipher.encrypt_chunk(SECRET_BODY).unwrap().as_bytes().to_vec();
    assert_ne!(first, second, "chunk nonces must differ");
}

// ── 5. The one unsealed frame on the P2P wire, pinned ───────────────────────

/// The P2P `metadata` frame is a JSON **string** frame and is not sealed: it
/// carries the public key parameters (salt / base IV) the recipient needs
/// *before* it can derive a key, plus the chunk bookkeeping.
///
/// On the shared web↔CLI wire format it also carries `fileMetadata`, which
/// includes the file name — user data that the invariant in CLAUDE.md says
/// should be sealed. Sealing it is a wire-format change spanning `user/` and
/// `core/`, so it is **escalated to the owner**, not fixed here.
///
/// This test pins the frame's field set so the clear-text surface cannot grow
/// silently: adding, say, a path list or a directory listing to `meta_extra`
/// fails here and forces the conversation.
#[test]
fn the_unsealed_p2p_metadata_frame_carries_only_its_known_fields() {
    let captured = capture_single_payload(SECRET_BODY, SECRET_NAME);
    assert_eq!(captured.text.len(), 1, "exactly one unsealed frame per stream start");

    let meta: serde_json::Value = serde_json::from_str(&captured.text[0]).unwrap();
    let mut fields: Vec<&str> = meta.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "contentChecksum",
            "contentType",
            "fileMetadata",
            "resumeFromChunk",
            "streamEncryptionMetadata",
            "totalChunks",
            "type",
        ],
        "the unsealed metadata frame grew a new field — every byte here is \
         visible to anyone on the path, so this needs an owner decision"
    );

    let mut file_fields: Vec<&str> =
        meta["fileMetadata"].as_object().unwrap().keys().map(String::as_str).collect();
    file_fields.sort_unstable();
    assert_eq!(
        file_fields,
        ["extension", "filename", "mimeType", "size"],
        "fileMetadata grew a new field — see the note above"
    );
}

// ── 6. The control plane: what the CLI says to core (task 103) ──────────────
//
// Core is untrusted and sees every signaling message. The tests above tap the
// DataChannel / TCP bytes; these run a whole flow, sender and recipient, against
// the scripted fake core (`crate::fake_core`) and read back EVERY event any
// socket sent (`FakeCore::signals`: any name, every argument).
//
// Two lines of defence. The first is an EXACT list: per peer, the events in
// order and every payload deep-equal to its expected value (the SDP text is
// matched by shape), so an extra message, key or argument fails without the
// test knowing what the leak looks like. The second is a search for the
// plaintext, names, digests (whole and half) and sizes.
//
// What a signaling message may carry, and why: docs/architecture/logic/cli-signaling.md.

/// The `log` callback the flows take: it keeps what a side printed as its result.
fn recorder(lines: &std::sync::Mutex<Vec<String>>) -> impl FnMut(&str) + '_ {
    |line: &str| lines.lock().unwrap().push(line.to_owned())
}

mod control_plane {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use base64::Engine;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    use super::{recorder, PASSWORD, SECRET_BODY, SECRET_NAME};
    use crate::commands::get::{self, ExtractOpts};
    use crate::commands::share;
    use crate::fake_core::{joined, start, FakeCore, Script, Signal, JOIN_EVENT};

    // ── the search (second line) ─────────────────────────────────────────

    /// Every spelling of a SHA-256 of `data` a developer might put in a field,
    /// whole, and its first and last half.
    fn digest_spellings(data: &[u8]) -> Vec<String> {
        let raw = Sha256::digest(data);
        let hex = crate::crypto::hex_lower(&raw);
        let mut all = vec![
            hex.to_uppercase(),
            hex.clone(),
            hex[..32].to_owned(),
            hex[32..].to_owned(),
            base64::engine::general_purpose::STANDARD.encode(raw),
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw),
            base64::engine::general_purpose::URL_SAFE.encode(raw),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw),
        ];
        all.push(all[3].to_uppercase());
        all
    }

    /// What must be absent from every message: text (searched as a substring of
    /// the serialised message) and numbers (compared with each JSON number and
    /// each string value, so an unrelated digit run inside an SDP cannot match;
    /// a string that merely STARTS with the size, like "5098 bytes", also counts).
    #[derive(Default)]
    struct Forbidden {
        text: Vec<(String, String)>,
        numbers: Vec<(String, u64)>,
        /// Small numbers (a file count): see [`mentions_count`].
        counts: Vec<(String, u64)>,
    }

    impl Forbidden {
        fn text(&mut self, what: &str, value: &str) {
            self.text.push((what.to_owned(), value.to_owned()));
        }
        fn digest_of(&mut self, what: &str, data: &[u8]) {
            for spelling in digest_spellings(data) {
                self.text.push((format!("a SHA-256 of {what}"), spelling));
            }
        }
        /// A count of things (the files of a sync): a number that small is a prefix of
        /// far too many random strings (the proof is 64 random hex characters), so it
        /// is searched as a JSON number or as a whole value (see [`mentions_count`]),
        /// never as a bare digit, and its digests are searched like a size's.
        fn count(&mut self, what: &str, n: u64) {
            self.counts.push((what.to_owned(), n));
            self.digest_of(&format!("{what} as text"), n.to_string().as_bytes());
            self.digest_of(&format!("sync:{what}"), format!("sync:{n}").as_bytes());
        }
        /// A size, as a number, as a decimal string, and as the digest of either
        /// the decimal string or `sync:<n>` (the form the sync sender sent before its totals were sealed).
        fn size(&mut self, what: &str, n: u64) {
            self.numbers.push((what.to_owned(), n));
            self.digest_of(&format!("{what} as text"), n.to_string().as_bytes());
            self.digest_of(&format!("sync:{what}"), format!("sync:{n}").as_bytes());
        }
    }

    fn mentions_number(value: &Value, n: u64) -> bool {
        match value {
            Value::Number(x) => x.as_u64() == Some(n),
            Value::String(s) => {
                let digits = n.to_string();
                // "5098", "5098 bytes", "5098B" — but not "50980" or "a=5098x" inside a longer run.
                s.strip_prefix(&digits).is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_digit()))
                    && !s.starts_with("a=")
            }
            Value::Array(items) => items.iter().any(|v| mentions_number(v, n)),
            Value::Object(map) => map.values().any(|v| mentions_number(v, n)),
            _ => false,
        }
    }

    /// Whether `value` states the count `n`: as a JSON number, or as a string that
    /// IS the digits (`"2"`) or the digits and a word (`"2 files"`, `"2\tfiles"`).
    /// A string that merely starts with the digits (a random hex proof, `"2f9c..."`)
    /// does not, which is what made the bare-digit search fail one run in sixteen.
    fn mentions_count(value: &Value, n: u64) -> bool {
        match value {
            Value::Number(x) => x.as_u64() == Some(n),
            Value::String(s) => {
                let digits = n.to_string();
                s == &digits || s.strip_prefix(&digits).is_some_and(|rest| rest.starts_with(char::is_whitespace))
            }
            Value::Array(items) => items.iter().any(|v| mentions_count(v, n)),
            Value::Object(map) => map.values().any(|v| mentions_count(v, n)),
            _ => false,
        }
    }

    /// Panics, naming the message and the secret, if any message leaks.
    fn assert_clean(signals: &[Signal], forbidden: &Forbidden) {
        for Signal { event, args, .. } in signals {
            let text = Value::Array(args.clone()).to_string();
            for (what, needle) in &forbidden.text {
                assert!(!text.contains(needle.as_str()), "{what} appeared in {event}: {text}");
            }
            for (what, n) in &forbidden.numbers {
                assert!(!args.iter().any(|a| mentions_number(a, *n)), "{what} ({n}) appeared in {event}: {text}");
            }
            for (what, n) in &forbidden.counts {
                assert!(!args.iter().any(|a| mentions_count(a, *n)), "{what} ({n}) appeared in {event}: {text}");
            }
        }
    }

    // ── the exact list (first line) ──────────────────────────────────────

    /// Stands for "any string" in an expected payload (an SDP text).
    const ANY: &str = "<any string>";

    /// Deep equality, except that [`ANY`] matches any string.
    fn matches(expected: &Value, actual: &Value) -> bool {
        match (expected, actual) {
            (Value::String(e), Value::String(_)) if e == ANY => true,
            (Value::Object(e), Value::Object(a)) => {
                e.len() == a.len() && e.iter().all(|(k, v)| a.get(k).is_some_and(|av| matches(v, av)))
            }
            (e, a) => e == a,
        }
    }

    /// One expected message: event name and all its arguments.
    type Expected = (&'static str, Vec<Value>);

    /// The events of each peer, in order, keyed by the role it joined with. A
    /// socket that never joined is keyed `unjoined:<n>`, so it cannot hide.
    fn per_peer(signals: &[Signal]) -> BTreeMap<String, Vec<(String, Vec<Value>)>> {
        let mut role_of: BTreeMap<&str, String> = BTreeMap::new();
        for s in signals.iter().filter(|s| s.event == JOIN_EVENT) {
            role_of.entry(&s.socket).or_insert_with(|| s.args[0]["role"].as_str().unwrap_or("no role").to_owned());
        }
        let mut out: BTreeMap<String, Vec<(String, Vec<Value>)>> = BTreeMap::new();
        for s in signals {
            let key = role_of.get(s.socket.as_str()).cloned().unwrap_or_else(|| format!("unjoined:{}", s.socket));
            out.entry(key).or_default().push((s.event.clone(), s.args.clone()));
        }
        out
    }

    /// Every peer sent exactly its expected list, nothing more and nothing else.
    fn assert_exact(signals: &[Signal], sender: Vec<Expected>, recipient: Vec<Expected>) {
        let actual = per_peer(signals);
        let want: BTreeMap<&str, Vec<Expected>> = BTreeMap::from([("sender", sender), ("recipient", recipient)]);
        let peers: Vec<&String> = actual.keys().collect();
        assert_eq!(peers, ["recipient", "sender"], "exactly two peers spoke, both joined: {actual:#?}");
        for (role, expected) in want {
            let got = &actual[role];
            let same = got.len() == expected.len()
                && got.iter().zip(&expected).all(|((ge, ga), (ee, ea))| {
                    ge == ee && ga.len() == ea.len() && ga.iter().zip(ea).all(|(g, e)| matches(e, g))
                });
            assert!(same, "the {role} sent something other than expected.\nexpected: {expected:#?}\nactual:   {got:#?}");
        }
    }

    fn join(role: &str) -> Expected {
        (JOIN_EVENT, vec![json!({"sessionId": "k7m9xq", "role": role, "proof": ANY})])
    }
    fn sdp(kind: &str) -> Value {
        json!({"sdp": {"type": kind, "sdp": ANY}})
    }
    fn complete(role: &str) -> Expected {
        ("p2p:complete", vec![json!({"role": role})])
    }
    fn expected_sender() -> Vec<Expected> {
        vec![join("sender"), ("p2p:offer", vec![sdp("offer")]), complete("sender"), ("p2p:delete", vec![json!({})])]
    }
    /// What a recipient tells core as soon as its channel is open, and then at
    /// most once a second while data arrives (task 153): the role, as the web
    /// recipient does, so core's state machine leaves NEGOTIATING.
    fn progress() -> Expected {
        ("p2p:progress", vec![json!({"role": "recipient"})])
    }
    fn expected_recipient() -> Vec<Expected> {
        vec![join("recipient"), ("p2p:answer", vec![sdp("answer")]), progress(), complete("recipient")]
    }

    /// The recipient's progress events, throttled: at least the one sent at channel
    /// open, never more than one a second (`elapsed` is the run's length, rounded
    /// up by the first), each `{role}` and nothing else. Returns the signals with
    /// all but that first one removed, because how many later ones a fast run
    /// sends depends on the clock; the first is what the exact list pins.
    fn without_repeated_progress(signals: Vec<Signal>, elapsed: Duration) -> Vec<Signal> {
        let is_progress = |s: &Signal| s.event == "p2p:progress";
        let count = signals.iter().filter(|s| is_progress(s)).count();
        assert!(count >= 1, "the recipient must tell core data is flowing: {:#?}", per_peer(&signals));
        assert!(
            count as u64 <= 1 + elapsed.as_secs(),
            "{count} progress events in {elapsed:?}: the throttle is one a second"
        );
        let mut seen = false;
        signals
            .into_iter()
            .filter(|s| {
                if !is_progress(s) {
                    return true;
                }
                assert_eq!(s.args, [json!({"role": "recipient"})], "progress carries the role and nothing else");
                !std::mem::replace(&mut seen, true)
            })
            .collect()
    }

    // ── running a flow ───────────────────────────────────────────────────

    /// Everything the fake core received once both completes have arrived.
    async fn wait_for_both_completes(core: &FakeCore) -> Vec<Signal> {
        // The poll always runs twice before it may stop, so the loop's two paths
        // (go round again, stop) both run on every run: no line of this helper
        // depends on whether the completes had already arrived.
        let enough = async {
            let mut polls = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                polls += 1;
                let seen = core.signals.lock().unwrap().clone();
                if polls >= 2 && seen.iter().filter(|s| s.event == "p2p:complete").count() >= 2 {
                    break;
                }
            }
            // Give a trailing delete or ack time to arrive: they follow the completes.
            tokio::time::sleep(Duration::from_millis(500)).await;
            core.signals.lock().unwrap().clone()
        };
        tokio::time::timeout(Duration::from_secs(30), enough)
            .await
            .expect("both sides must have sent p2p:complete")
    }

    /// A full online transfer between the real sender and recipient; returns
    /// everything the fake core received and what the recipient printed.
    async fn run_flow(mode_flag: &str, content: &str, dest: Option<String>) -> (Vec<Signal>, Vec<String>) {
        let core = start("k7m9xq", Script::new(|_| vec![joined()]).with_relay()).await;
        let sender_lines = std::sync::Mutex::new(Vec::new());
        let recipient_lines = std::sync::Mutex::new(Vec::new());
        let mut sender_log = recorder(&sender_lines);
        let mut recipient_log = recorder(&recipient_lines);
        let sender = share::run(content, PASSWORD, "p2p", mode_flag, Some(core.url.clone()), None, true, false, &mut sender_log);
        let recipient = async {
            while core.created.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, dest, Some(core.url.clone()), false, ExtractOpts::default(), &mut recipient_log).await
        };
        let both = async { tokio::join!(sender, recipient) };
        let started = std::time::Instant::now();
        let (sent, got) = tokio::time::timeout(Duration::from_secs(300), both)
            .await
            .expect("the flow must finish: a hang is the failure");
        sent.expect("the sender finishes");
        got.expect("the recipient finishes");
        let elapsed = started.elapsed();
        let signals = without_repeated_progress(wait_for_both_completes(&core).await, elapsed);
        let printed = recipient_lines.lock().unwrap().clone();
        // Task 156: core was created with the salted proof, and both roles joined
        // with exactly it, computed here independently of the code under test.
        let created = core.created.lock().unwrap()[0].clone();
        let expected = crate::share_proof::independent::proof_of_body(PASSWORD, &created);
        assert_eq!(created["passwordProof"], expected);
        let joins: Vec<&Signal> = signals.iter().filter(|s| s.event == JOIN_EVENT).collect();
        assert_eq!(joins.len(), 2, "both roles joined");
        for j in &joins {
            let proof = j.args[0]["proof"].as_str().expect("an online join carries a proof");
            assert_ne!(proof, crate::crypto::sha256_hex(PASSWORD), "the unsalted proof is on the wire");
        }
        assert!(joins.iter().all(|j| j.args[0]["proof"] == expected), "every join carries the salted proof");
        assert_eq!(core.verifies.lock().unwrap().len(), 1, "the recipient verified once");
        assert_eq!(core.verifies.lock().unwrap()[0]["proof"], expected);
        (signals, printed)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_single_file_transfer_puts_no_content_derived_value_on_the_signaling_channel() {
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let file = src_dir.path().join(SECRET_NAME);
        std::fs::write(&file, SECRET_BODY).unwrap();

        let (signals, _) = run_flow("file", file.to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), SECRET_BODY, "the file arrived");
        assert_exact(&signals, expected_sender(), expected_recipient());
        let mut forbidden = Forbidden::default();
        forbidden.text("the plaintext", std::str::from_utf8(SECRET_BODY).unwrap());
        forbidden.text("the file name", SECRET_NAME);
        forbidden.text("the password", PASSWORD);
        forbidden.digest_of("the content", SECRET_BODY);
        forbidden.size("the file size", SECRET_BODY.len() as u64);
        assert_clean(&signals, &forbidden);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_text_transfer_puts_no_content_derived_value_on_the_signaling_channel() {
        // A length of five digits: the search for the length as a number would find a two-digit
        // one inside a random 64-hex proof now and then (it did, at 51), a five-digit one almost never.
        let canary = "NULLSEAL-TEXT-CANARY-must-never-appear-in-signaling";
        let text = format!("{canary}{}", "-".repeat(10_111 - canary.len()));
        assert_eq!(text.len(), 10_111);
        let (signals, printed) = run_flow("txt", &text, None).await;
        assert_eq!(printed, [text.clone()], "the recipient printed the text");

        assert_exact(&signals, expected_sender(), expected_recipient());
        let mut forbidden = Forbidden::default();
        forbidden.text("the text", &text);
        // The canary itself and its digest too, so a partial leak of the content is still caught
        // (the long text above is only for the length).
        forbidden.text("the canary", canary);
        forbidden.digest_of("the canary", canary.as_bytes());
        forbidden.text("the password", PASSWORD);
        forbidden.digest_of("the text", text.as_bytes());
        forbidden.size("the text length", text.len() as u64);
        assert_clean(&signals, &forbidden);
    }

    /// Sizes chosen so no unrelated number in a message (a chunk count, a port
    /// in an SDP line, a protocol version) can equal one of them.
    const FIRST_SIZE: usize = 4321;
    const SECOND_SIZE: usize = 777;

    fn filled(marker: &[u8], len: usize) -> Vec<u8> {
        marker.iter().copied().cycle().take(len).collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_transfer_puts_no_name_size_or_digest_on_the_signaling_channel() {
        let src = tempfile::Builder::new().prefix("NULLSEAL-CANARY-folder-").tempdir().unwrap();
        let folder_name = src.path().file_name().unwrap().to_str().unwrap().to_owned();
        let first = filled(&[SECRET_BODY, b"-first-"].concat(), FIRST_SIZE);
        let second = filled(&[SECRET_BODY, b"-second-"].concat(), SECOND_SIZE);
        std::fs::write(src.path().join("NULLSEAL-CANARY-sync-first-name.txt"), &first).unwrap();
        std::fs::create_dir(src.path().join("NULLSEAL-CANARY-sync-subdir")).unwrap();
        std::fs::write(src.path().join("NULLSEAL-CANARY-sync-subdir").join("NULLSEAL-CANARY-sync-second-name.txt"), &second).unwrap();
        let dest = tempfile::tempdir().unwrap();

        let (signals, _) = run_flow("sync", src.path().to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        // The files really arrived, by content, so the sizes above were real and
        // `sha256("sync:0")` cannot pass as "nothing was sent".
        let root = dest.path().join(&folder_name);
        assert_eq!(std::fs::read(root.join("NULLSEAL-CANARY-sync-first-name.txt")).unwrap(), first);
        assert_eq!(std::fs::read(root.join("NULLSEAL-CANARY-sync-subdir").join("NULLSEAL-CANARY-sync-second-name.txt")).unwrap(), second);

        assert_exact(&signals, expected_sender(), expected_recipient());
        let mut forbidden = Forbidden::default();
        forbidden.text("the plaintext", std::str::from_utf8(SECRET_BODY).unwrap());
        forbidden.text("a file name", "NULLSEAL-CANARY-sync-first-name");
        forbidden.text("a file name", "NULLSEAL-CANARY-sync-second-name");
        forbidden.text("a directory name", "NULLSEAL-CANARY-sync-subdir");
        forbidden.text("the folder name", &folder_name);
        forbidden.text("the password", PASSWORD);
        forbidden.digest_of("the first file", &first);
        forbidden.digest_of("the second file", &second);
        forbidden.size("the first file's size", FIRST_SIZE as u64);
        forbidden.size("the second file's size", SECOND_SIZE as u64);
        forbidden.size("the total size", (FIRST_SIZE + SECOND_SIZE) as u64);
        forbidden.count("the file count", 2);
        assert_clean(&signals, &forbidden);
    }

    /// 64 chunks of 16 KiB is 1 MiB; the recipient acknowledges every 64th chunk, and its 1 s tick
    /// acknowledges a partial batch too (task 163), so a 71-chunk transfer puts `through: 63` on the
    /// wire and, depending on timing, other increasing acknowledgements, each with only `through`.
    const BIG: usize = 64 * 16 * 1024 + 100_000;

    #[tokio::test(flavor = "current_thread")]
    async fn a_transfer_over_one_mib_puts_only_chunk_acknowledgements_beyond_the_usual_messages() {
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let body = filled(SECRET_BODY, BIG);
        std::fs::write(src_dir.path().join(SECRET_NAME), &body).unwrap();
        let started = std::time::Instant::now();

        let (signals, _) = run_flow(
            "file",
            src_dir.path().join(SECRET_NAME).to_str().unwrap(),
            Some(dest.path().to_str().unwrap().to_owned()),
        )
        .await;
        eprintln!("the over-1-MiB flow took {:?}", started.elapsed());

        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), body, "the whole file arrived");
        let acks: Vec<u64> = signals
            .iter()
            .filter(|s| s.event == "p2p:ack")
            .map(|s| {
                assert_eq!(s.args.len(), 1, "an acknowledgement has one argument");
                let obj = s.args[0].as_object().expect("an object");
                assert_eq!(obj.keys().collect::<Vec<_>>(), ["through"], "an acknowledgement carries only `through`");
                obj["through"].as_u64().expect("a chunk index")
            })
            .collect();
        let mut increasing = acks.clone();
        increasing.sort_unstable();
        increasing.dedup();
        assert_eq!(increasing, acks, "acknowledgements only increase");
        assert!(acks.contains(&63), "the batch boundary is acknowledged: {acks:?}");
        assert!(acks.iter().all(|a| *a < BIG.div_ceil(16 * 1024) as u64), "no acknowledgement past the last chunk: {acks:?}");
        let others: Vec<Signal> = signals.iter().filter(|s| s.event != "p2p:ack").cloned().collect();
        assert_exact(
            &others,
            expected_sender(),
            vec![join("recipient"), ("p2p:answer", vec![sdp("answer")]), progress(), complete("recipient")],
        );
        let mut forbidden = Forbidden::default();
        forbidden.text("the plaintext", std::str::from_utf8(SECRET_BODY).unwrap());
        forbidden.text("the file name", SECRET_NAME);
        forbidden.digest_of("the content", &body);
        forbidden.size("the file size", BIG as u64);
        assert_clean(&signals, &forbidden);
    }

    // ── the DataChannel tap: every frame the event loops wrote (fix pass 2) ──
    //
    // The wire taps above build their own frames; these run the REAL flows and read
    // back, from `webrtc::dc_tap` (compiled in tests only), every frame the
    // sender's and the recipient's event loops handed to the DataChannel. So a
    // proof or password added at any call site, or a new text frame under any
    // name, cannot hide from them.

    use crate::commands::p2p_stages::calls;
    use crate::webrtc::dc_tap;

    /// The keys of the one clear frame a single payload starts with (exception 2's frame).
    const SINGLE_PAYLOAD_KEYS: [&str; 7] =
        ["contentChecksum", "contentType", "fileMetadata", "resumeFromChunk", "streamEncryptionMetadata", "totalChunks", "type"];
    /// The sync handshake the sender sends, and the answer the recipient sends back.
    const SYNC_HANDSHAKE_KEYS: [&str; 4] = ["contentType", "streamEncryptionMetadata", "transferMode", "type"];
    const SYNC_ANSWER_KEYS: [&str; 2] = ["streamEncryptionMetadata", "type"];

    /// Everything a flow put on the DataChannels, what the recipient printed, and how often
    /// `RecipientProgress` was called.
    struct Tapped {
        frames: Vec<dc_tap::Frame>,
        printed: Vec<String>,
        counts: calls::Counts,
    }

    /// A full online transfer through `script`'s fake core with the DataChannel tap on.
    async fn run_tapped(script: Script, mode_flag: &str, content: &str, dest: Option<String>) -> Tapped {
        let core = start("k7m9xq", script).await;
        let sender_lines = std::sync::Mutex::new(Vec::new());
        let recipient_lines = std::sync::Mutex::new(Vec::new());
        let mut sender_log = recorder(&sender_lines);
        let mut recipient_log = recorder(&recipient_lines);
        dc_tap::start();
        let _ = calls::take();
        let sender = share::run(content, PASSWORD, "p2p", mode_flag, Some(core.url.clone()), None, true, false, &mut sender_log);
        let recipient = async {
            while core.created.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, dest, Some(core.url.clone()), false, ExtractOpts::default(), &mut recipient_log).await
        };
        let (sent, got) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, recipient) })
            .await
            .expect("the flow must finish: a hang is the failure");
        sent.expect("the sender finishes");
        got.expect("the recipient finishes");
        let counts = calls::take();
        let frames = dc_tap::take();
        let printed = recipient_lines.lock().unwrap().clone();
        // The salted session proof core received (task 156) is nothing the channel
        // may carry either, in any spelling.
        let created = core.created.lock().unwrap()[0].clone();
        let session_proof = crate::share_proof::independent::proof_of_body(PASSWORD, &created);
        assert_eq!(created["passwordProof"], session_proof);
        let raw: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&session_proof[2 * i..2 * i + 2], 16).unwrap()).collect();
        for (name, needle) in super::proof_spellings(&session_proof, &raw) {
            for (i, (_, bytes)) in frames.iter().enumerate() {
                assert!(!crate::crypto::contains_bytes(bytes, &needle), "the session proof ({name}) is in DataChannel frame {i}");
            }
        }
        Tapped { frames, printed, counts }
    }

    fn relay() -> Script {
        Script::new(|_| vec![joined()]).with_relay()
    }

    /// The sorted keys of every clear (text) frame, in the order they were written.
    fn clear_frame_keys(frames: &[dc_tap::Frame]) -> Vec<Vec<String>> {
        frames
            .iter()
            .filter(|(binary, _)| !binary)
            .map(|(_, bytes)| {
                let v: Value = serde_json::from_slice(bytes).expect("every clear frame is JSON");
                let mut keys: Vec<String> = v.as_object().expect("a JSON object").keys().cloned().collect();
                keys.sort_unstable();
                keys
            })
            .collect()
    }

    fn owned(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|k| (*k).to_owned()).collect()
    }

    /// The salts (and their iteration counts) the clear frames announce.
    fn announced_salts(frames: &[dc_tap::Frame]) -> Vec<(Vec<u8>, u32)> {
        let mut salts: Vec<(Vec<u8>, u32)> = Vec::new();
        for (_, bytes) in frames.iter().filter(|(binary, _)| !binary) {
            let v: Value = serde_json::from_slice(bytes).expect("every clear frame is JSON");
            let meta = &v["streamEncryptionMetadata"];
            let salt = base64::engine::general_purpose::STANDARD.decode(meta["salt"].as_str().expect("a salt")).expect("base64");
            let iterations = meta["iterations"].as_u64().expect("an iteration count") as u32;
            if !salts.iter().any(|(s, _)| *s == salt) {
                salts.push((salt, iterations));
            }
        }
        salts
    }

    /// Everything derived from `password` that must never be on a DataChannel, in every
    /// spelling: the password, its proof and the PBKDF2 key of each clear salt.
    fn forbidden_on_the_channel(frames: &[dc_tap::Frame], password: &str) -> Vec<(String, Vec<u8>)> {
        let mut all = super::secret_spellings_of(password);
        for (salt, iterations) in announced_salts(frames) {
            all.extend(super::key_spellings(&crate::crypto::derive_key(password, &salt, iterations)));
        }
        all
    }

    /// No frame, binary or text, holds the password, its proof or its key.
    fn assert_nothing_derived_from_the_password(frames: &[dc_tap::Frame], password: &str, what: &str) {
        assert!(!frames.is_empty(), "{what}: the tap saw nothing");
        for (name, needle) in forbidden_on_the_channel(frames, password) {
            for (i, (binary, bytes)) in frames.iter().enumerate() {
                assert!(
                    !crate::crypto::contains_bytes(bytes, &needle),
                    "{what}: {name} is in DataChannel frame {i} ({}): the encryption invariant is broken",
                    if *binary { "binary" } else { "text" }
                );
            }
        }
    }

    /// The clear frames are exactly `expected`, in that order, each with exactly those keys.
    fn assert_clear_frames_are(frames: &[dc_tap::Frame], expected: &[Vec<String>], what: &str) {
        assert_eq!(clear_frame_keys(frames), expected, "{what}: the clear frames, in order, with their keys");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_text_transfer_puts_nothing_derived_from_the_password_on_the_data_channel() {
        let text = "NULLSEAL-TEXT-CANARY-on-the-data-channel";
        let run = run_tapped(relay(), "txt", text, None).await;
        assert_eq!(run.printed, [text]);
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "text");
        assert!(run.frames.iter().all(|(_, bytes)| !crate::crypto::contains_bytes(bytes, text.as_bytes())), "the text is sealed");
        assert_clear_frames_are(&run.frames, &[owned(&SINGLE_PAYLOAD_KEYS)], "text");
        assert!(!run.frames[0].0, "the clear frame is the first one written");
        assert_eq!((run.counts.opened, run.counts.data), (1, 1), "one open, one chunk");
        assert!(run.counts.emitted >= 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_file_transfer_puts_nothing_derived_from_the_password_on_the_data_channel() {
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let file = src_dir.path().join(SECRET_NAME);
        std::fs::write(&file, SECRET_BODY).unwrap();

        let run = run_tapped(relay(), "file", file.to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), SECRET_BODY, "the file arrived");
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "file");
        assert_clear_frames_are(&run.frames, &[owned(&SINGLE_PAYLOAD_KEYS)], "file");
        assert!(!run.frames[0].0, "the clear frame is the first one written");
        assert_eq!((run.counts.opened, run.counts.data), (1, 1));
    }

    /// The plaintext the recipient's decryptor makes of every chunk frame on the
    /// DataChannel, joined: what the sender sealed, opened with the password and the
    /// clear frame's `streamEncryptionMetadata`.
    fn decrypted_chunks(frames: &[dc_tap::Frame], password: &str) -> Vec<u8> {
        let first: Value = serde_json::from_slice(&frames.iter().find(|(binary, _)| !binary).expect("a clear first frame").1).unwrap();
        let metadata: crate::crypto::StreamEncryptionMetadata = serde_json::from_value(first["streamEncryptionMetadata"].clone()).unwrap();
        let mut decryptor = crate::crypto::StreamDecryptor::from_metadata(&metadata, password).unwrap();
        let mut plaintext = Vec::new();
        for (_, bytes) in frames.iter().filter(|(binary, _)| *binary) {
            if let Ok(crate::p2p::codec::Frame::Chunk { index, payload }) = crate::p2p::codec::decode(bytes) {
                plaintext.extend(decryptor.decrypt_chunk_at(payload, index).expect("the chunk opens with the password"));
            }
        }
        plaintext
    }

    /// Task 165: `--p2p` still seals the raw content, not the upload's NSH1 envelope.
    /// The sender's header limit is lowered to 10 bytes on this thread, so any envelope
    /// build or header precheck on the P2P path would refuse the share (a name cannot
    /// be made 900 bytes long on a disk); the transfer still runs, and what the tap's
    /// frames decrypt to is the content itself, byte for byte.
    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_transfer_still_seals_the_raw_content_with_no_envelope_even_under_a_tiny_header_limit() {
        let _limit = crate::envelope::lower_sender_limit_for_test(10);
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let file = src_dir.path().join("raw-p2p-name.txt");
        std::fs::write(&file, SECRET_BODY).unwrap();

        let run = run_tapped(relay(), "file", file.to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;
        assert_eq!(std::fs::read(dest.path().join("raw-p2p-name.txt")).unwrap(), SECRET_BODY, "the file arrived");
        let opened = decrypted_chunks(&run.frames, PASSWORD);
        assert_eq!(opened, SECRET_BODY, "the first chunk, decrypted, is the raw content");
        assert!(!opened.starts_with(b"NSH1"), "no envelope on --p2p");

        let text = "p2p text that is raw too";
        let run = run_tapped(relay(), "txt", text, None).await;
        assert_eq!(run.printed, [text]);
        assert_eq!(decrypted_chunks(&run.frames, PASSWORD), text.as_bytes(), "a P2P text is sealed raw too");
    }

    /// Task 165's carry-over (task 166 item 5a): the sibling that fails in milliseconds when the upload's
    /// header precheck is wrongly applied to `--p2p`. With the header limit at 10 bytes, a P2P share of a
    /// 16-byte name against an address nothing listens on fails on the connection, never with the "file
    /// name is too long" error (a precheck on the P2P path would refuse the share before any request).
    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_share_is_not_refused_for_a_long_name_by_the_upload_header_precheck() {
        let _limit = crate::envelope::lower_sender_limit_for_test(10);
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let file = src_dir.path().join("raw-p2p-name.txt");
        std::fs::write(&file, SECRET_BODY).unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        // Port 1 on loopback: nothing listens there, so the request is refused at once.
        let err = tokio::time::timeout(
            Duration::from_secs(60),
            share::run(file.to_str().unwrap(), PASSWORD, "p2p", "file", Some("http://127.0.0.1:1".to_owned()), None, true, false, &mut log),
        )
        .await
        .expect("the connection to a closed port fails promptly")
        .expect_err("nothing listens there");
        assert!(!err.to_string().contains("file name is too long"), "the upload header precheck ran on --p2p: {err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_zip_transfer_puts_nothing_derived_from_the_password_on_the_data_channel() {
        let src = tempfile::Builder::new().prefix("NULLSEAL-CANARY-folder-").tempdir().unwrap();
        std::fs::write(src.path().join(SECRET_NAME), SECRET_BODY).unwrap();
        let dest = tempfile::tempdir().unwrap();

        let run = run_tapped(relay(), "zip", src.path().to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert!(std::fs::read_dir(dest.path()).unwrap().next().is_some(), "the archive was received");
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "zip");
        assert_clear_frames_are(&run.frames, &[owned(&SINGLE_PAYLOAD_KEYS)], "zip");
        assert_eq!((run.counts.opened, run.counts.data), (1, 1));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_transfer_puts_nothing_derived_from_the_password_on_the_data_channel() {
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), SECRET_BODY).unwrap();
        let dest = tempfile::tempdir().unwrap();

        let run = run_tapped(relay(), "sync", src.path().to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "sync");
        assert_clear_frames_are(&run.frames, &[owned(&SYNC_HANDSHAKE_KEYS), owned(&SYNC_ANSWER_KEYS)], "sync");
        assert_eq!(run.counts.opened, 1);
        assert!(run.counts.data >= 1, "the sync recipient reports progress for the frames it receives");
        assert!(run.counts.emitted >= 1);
    }

    /// A file of this many chunks, with the sender's window cut to [`SMALL_WINDOW`] and the
    /// drop scripted on the first acknowledgement.
    const RESUME_BODY: usize = 275 * 16 * 1024 - 1000;
    const RESUME_CHUNKS: usize = 275;
    /// The recipient acknowledges every 64th chunk, so this is the smallest window that does
    /// not stall: the sender is never more than 64 chunks past the last acknowledgement.
    const SMALL_WINDOW: u64 = 64;

    #[tokio::test(flavor = "current_thread")]
    async fn a_transfer_that_drops_and_resumes_puts_nothing_derived_from_the_password_on_the_data_channel() {
        // Task 160 (on a loaded machine a test without this passed only about half the runs): the drop must come
        // while chunks are still unsent. The sender's window is cut to 64 chunks, so it cannot be
        // past chunk 127 when the first acknowledgement (through 63) has been answered, and it can
        // reach chunk 191 only after a second acknowledgement made a full round trip through the
        // recipient: the file is 275 chunks, and core's "your peer disconnected" is sent the moment
        // that first acknowledgement arrives (no timer), to both peers, so both re-join, the sender
        // re-offers, a second channel opens and the metadata is sent again.
        let _window = share::test_window(SMALL_WINDOW);
        let script = relay().with_peer_gone_after("p2p:ack", 0).with_peer_gone_reaching_both();
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let body = filled(SECRET_BODY, RESUME_BODY);
        assert_eq!(body.len().div_ceil(16 * 1024), RESUME_CHUNKS);
        assert!(RESUME_CHUNKS as u64 > 4 * SMALL_WINDOW, "far more chunks than the window lets the sender send before the drop");
        std::fs::write(src_dir.path().join(SECRET_NAME), &body).unwrap();

        let run = run_tapped(script, "file", src_dir.path().join(SECRET_NAME).to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), body, "the whole file arrived");
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "resume");
        let keys = clear_frame_keys(&run.frames);
        assert!(keys.len() >= 2, "the metadata was sent again for the resume");
        assert!(keys.iter().all(|k| *k == owned(&SINGLE_PAYLOAD_KEYS)), "every clear frame is the metadata frame: {:?}", keys);
        assert_eq!(run.counts.opened, keys.len(), "an emit at every open, the re-join's channel too");
        assert!(run.counts.data >= RESUME_CHUNKS, "every chunk is counted (more, with the re-sent ones): {:?}", run.counts);
        // The window property, directly (review M14): the sender cannot have been more than a window
        // past the last acknowledgement, so it had sent fewer than the file's chunks, by a window or
        // more, when the second metadata frame (the resume) went out. Without the small window the
        // first flush alone is 256 chunks.
        let second_metadata = run.frames.iter().enumerate().filter(|(_, (binary, _))| !binary).nth(1).map(|(i, _)| i).expect("a second metadata frame");
        let chunks_before = run.frames[..second_metadata].iter().filter(|(binary, bytes)| *binary && bytes.first() == Some(&crate::p2p::codec::FRAME_CHUNK)).count();
        assert!(chunks_before < RESUME_CHUNKS - SMALL_WINDOW as usize, "{chunks_before} of {RESUME_CHUNKS} chunks were sent before the resume");
    }

    // ── a sender that opens the channel and never comes back (task 160) ──

    /// The test is the sender, by hand: it joins, offers, opens the channel and closes it
    /// without a word and leaves. The recipient (the real `get::run`) had a channel, so its
    /// retry budget keeps climbing across re-joins: each retry waits for a fresh offer that
    /// never comes (the "no offer received" arm) until it gives up. Real time: the offer
    /// timeout (10 s) and the 1, 2 and 4 second backoffs, about 40 s.
    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_whose_sender_opened_the_channel_and_never_returns_gives_up_after_its_retries() {
        use nullseal_p2p_control::control::P2PControl;
        use nullseal_p2p_control::transport::SocketIoTransport;
        use nullseal_socketio::transport::TungsteniteWs;

        let core = start("k7m9xq", relay()).await;
        let proof = crate::share_proof::create_share_proof(PASSWORD);
        crate::api::ApiClient::new(&core.url).create_p2p_session(&proof, "p2p").await.unwrap();
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);

        let sender = async {
            let ws = TungsteniteWs::connect(&TungsteniteWs::build_url(&core.url).unwrap()).await.unwrap();
            let (transport, events) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
            let mut control = P2PControl::new(transport, events);
            let proof = proof.password_proof.clone();
            control.join("k7m9xq", "sender", Some(&proof)).unwrap();
            control.events.joined.recv().await.unwrap();
            control.events.both_ready.recv().await.unwrap();
            let mut peer = crate::webrtc::SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
            control.offer(&peer.offer_sdp_json()).unwrap();
            let answer = control.events.answer.recv().await.unwrap();
            peer.handle_answer(answer["sdp"].clone()).await.unwrap();
            // The candidates travel in the offer and the answer: nothing else to relay.
            assert_eq!(channel_opened(peer.next_event().await), true);
            peer.close_and_flush().await;
            peer.wait_closed().await;
            // `control` is dropped here: the sender is gone for good.
        };
        let recipient = async {
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log).await
        };
        let ((), outcome) = tokio::time::timeout(Duration::from_secs(240), async { tokio::join!(sender, recipient) })
            .await
            .expect("the recipient gives up within its retry budget");

        let err = outcome.unwrap_err().to_string();
        assert_eq!(err, "Sender did not reconnect after 3 retries.");
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0);
    }

    // ── a recipient that goes silent mid-transfer (task 160) ──

    /// The text of a channel event, if it is a text message.
    fn message_text(event: Option<crate::webrtc::LoopEvent>) -> Option<String> {
        match event {
            Some(crate::webrtc::LoopEvent::Message(text)) => Some(text),
            _ => None,
        }
    }

    fn channel_opened(event: Option<crate::webrtc::LoopEvent>) -> bool {
        match event {
            Some(crate::webrtc::LoopEvent::ChannelOpen) => true,
            _ => false,
        }
    }

    #[test]
    fn only_an_open_event_is_an_open_channel() {
        assert_eq!(channel_opened(Some(crate::webrtc::LoopEvent::ChannelOpen)), true);
        assert_eq!(channel_opened(Some(crate::webrtc::LoopEvent::Message(String::new()))), false);
    }

    #[test]
    fn only_a_text_message_has_text() {
        assert_eq!(message_text(Some(crate::webrtc::LoopEvent::Message("{}".into()))).as_deref(), Some("{}"));
        assert_eq!(message_text(Some(crate::webrtc::LoopEvent::ChannelOpen)), None);
        assert_eq!(message_text(None), None);
    }

    /// What the by-hand recipient does once its channel is open.
    enum HandMode {
        /// Mute the event loop; optionally say `p2p:complete` (a recipient that confirms the payload
        /// and then goes dark) and have core tell the sender its peer is gone.
        Silent { say_peer_gone: bool, completes: bool },
        /// Tell core it is gone, then send a sealed refusal over the still-open channel.
        LateRefusal,
        /// A FRESH recipient (core's checkpoint put the sender at 196 of 200): it mutes its loop (the
        /// sender's first flush, 4 chunks and the end, still fits in what the channel accepts), asks the
        /// sender to rewind to 0, and tells core it is gone during the re-send (which does not fit).
        AsksRewind,
        /// Read `frames` frames of the transfer, then die (the loop is muted) and have core say it is
        /// gone a second later: a recipient that got a little and left.
        ReadsThenDies { frames: usize },
    }

    /// The one place a hand-driven recipient joins: once the sender has created its session, a fresh
    /// socket joins as the recipient with the proof of the session's own parameters and reads core's
    /// answer.
    async fn joined_recipient(core: &FakeCore) -> nullseal_p2p_control::control::P2PControl<nullseal_p2p_control::transport::SocketIoTransport> {
        use nullseal_p2p_control::control::P2PControl;
        use nullseal_p2p_control::transport::SocketIoTransport;
        use nullseal_socketio::transport::TungsteniteWs;

        while core.created.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let created = core.created.lock().unwrap()[0].clone();
        let proof = crate::share_proof::independent::proof_of_body(PASSWORD, &created);
        let ws = TungsteniteWs::connect(&TungsteniteWs::build_url(&core.url).unwrap()).await.unwrap();
        let (transport, events) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
        let mut control = P2PControl::new(transport, events);
        control.join("k7m9xq", "recipient", Some(&proof)).unwrap();
        control.events.joined.recv().await.unwrap();
        control
    }

    /// The test is the recipient, by hand: it joins, answers the sender's offer, waits for
    /// its channel, then mutes its own event loop (`webrtc::event_loop::test_mute`: the
    /// loop stops without closing anything, as a process that died would) and, when
    /// `say_peer_gone`, emits the `p2p:progress` the script turns into core's "your peer
    /// disconnected" for the sender.
    async fn silent_recipient(core: &FakeCore, mode: HandMode, sender_done: tokio::sync::oneshot::Receiver<()>) {
        use nullseal_p2p_control::control::Role;

        let mut control = joined_recipient(core).await;
        let offer = control.events.offer.recv().await.unwrap();
        let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        let answer = peer.answer_sdp_json();
        control.answer(&answer).unwrap();
        assert_eq!(channel_opened(peer.next_event().await), true);
        let port: u16 = answer["sdp"]
            .as_str()
            .unwrap()
            .lines()
            .find(|l| l.starts_with("a=candidate:"))
            .and_then(|l| l.split_whitespace().nth(5))
            .and_then(|p| p.parse().ok())
            .expect("a candidate with a port");
        let mut muted = None;
        match mode {
            HandMode::Silent { say_peer_gone, completes } => {
                muted = Some(crate::webrtc::test_mute::mute(port));
                if completes {
                    control.complete(Role::Recipient).unwrap();
                }
                if say_peer_gone {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    control.progress(Role::Recipient).unwrap();
                }
            }
            HandMode::ReadsThenDies { frames } => {
                for _ in 0..frames {
                    assert!(peer.next_event().await.is_some(), "the channel carries the first frames");
                }
                muted = Some(crate::webrtc::test_mute::mute(port));
                tokio::time::sleep(Duration::from_secs(1)).await;
                control.progress(Role::Recipient).unwrap();
            }
            HandMode::AsksRewind => {
                muted = Some(crate::webrtc::test_mute::mute(port));
                control.request(0).unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
                control.progress(Role::Recipient).unwrap();
            }
            HandMode::LateRefusal => {
                // Read the sender's metadata, make the refusal ready (the key derivation is slow in a
                // debug build), tell core we are gone so the sender's loop ends on our departure, and
                // only then put the refusal on the channel: it can only be found by the search after
                // the loop (the call site of `refusal_before_unconfirmed_end`).
                // The first thing the sender writes on the channel is the metadata frame.
                let text = message_text(peer.next_event().await).expect("the sender wrote its metadata frame first");
                let frame: Value = serde_json::from_str(&text).unwrap();
                let stream: crate::crypto::StreamEncryptionMetadata = serde_json::from_value(frame["streamEncryptionMetadata"].clone()).unwrap();
                let mut reply = crate::crypto::StreamDecryptor::from_metadata(&stream, PASSWORD).unwrap().reply_cipher();
                let refusal = crate::p2p::refusal::seal_for_sender(&mut reply, "reserved Windows device name");
                control.progress(Role::Recipient).unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                peer.send_binary(refusal).await.unwrap();
            }
        }
        // Stay joined and silent until the sender is done with us.
        sender_done.await.unwrap();
        drop((peer, control, muted));
    }

    // ── a browser recipient answers with a burst of candidates (task 172) ──

    /// A candidate nobody can reach (TEST-NET-1): the sender applies it and its check goes nowhere.
    fn unreachable_candidate(i: usize) -> Value {
        json!({
            "candidate": format!("candidate:{i} 1 udp 2113937151 192.0.2.{} {} typ host", 1 + i % 250, 40000 + i),
            "sdpMid": "0",
            "sdpMLineIndex": 0,
        })
    }

    /// Wait for `wanted`; if `unwanted` finishes first, panic saying `what` and what it came to.
    /// (A test that must not spin or wait for a timeout when a thing it depends on has already
    /// failed: the failure is named at once.)
    async fn first_or_panic<T, U: std::fmt::Debug>(wanted: impl std::future::Future<Output = T>, unwanted: impl std::future::Future<Output = U>, what: &str) -> T {
        let wanted = async { Ok::<T, String>(wanted.await) };
        let unwanted = async { Err::<T, String>(format!("{what}: {:?}", unwanted.await)) };
        futures_util::future::select(Box::pin(wanted), Box::pin(unwanted)).await.factor_first().0.unwrap()
    }

    /// A control on a fresh socket that has joined nothing (core's scripted answers and relays
    /// need no join).
    async fn an_unjoined_control(core: &FakeCore) -> nullseal_p2p_control::control::P2PControl<nullseal_p2p_control::transport::SocketIoTransport> {
        use nullseal_socketio::transport::TungsteniteWs;

        let ws = TungsteniteWs::connect(&TungsteniteWs::build_url(&core.url).unwrap()).await.unwrap();
        let (transport, events) = nullseal_p2p_control::transport::SocketIoTransport::connect(ws, "p2p").await.unwrap();
        nullseal_p2p_control::control::P2PControl::new(transport, events)
    }

    /// A peer with nothing to say, for the helper's wait.
    async fn a_quiet_receiver_peer() -> crate::webrtc::ReceiverPeer {
        let sender = crate::webrtc::SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        crate::webrtc::ReceiverPeer::from_offer(sender.offer_sdp_json(), vec![], None, crate::webrtc::SessionMode::Online).await.unwrap()
    }

    /// A closed offer channel is not "the sender offered again" (the re-review's R10): the wait
    /// goes on to its limit and is reported as that.
    #[tokio::test(flavor = "current_thread")]
    #[should_panic(expected = "nothing arrived within the limit")]
    async fn a_closed_offer_channel_is_not_reported_as_the_sender_offering_again() {
        let core = start("k7m9xq", relay()).await;
        let mut control = an_unjoined_control(&core).await;
        control.events.offer.close();
        let mut peer = a_quiet_receiver_peer().await;
        next_event_unless_the_round_is_lost(&mut peer, &mut control, Duration::from_millis(300)).await;
    }

    /// And an offer that does arrive is the sender offering again: the wait ends at once, naming it.
    #[tokio::test(flavor = "current_thread")]
    #[should_panic(expected = "the sender offered again: it gave this round up")]
    async fn an_offer_that_arrives_is_reported_as_the_sender_offering_again() {
        let core = start("k7m9xq", relay().with_offer_answer(vec![("p2p:offer", json!({"type": "offer", "sdp": "v=0"}))])).await;
        let mut control = an_unjoined_control(&core).await;
        control.offer(&json!({"type": "offer", "sdp": "v=0"})).unwrap();
        let mut peer = a_quiet_receiver_peer().await;
        next_event_unless_the_round_is_lost(&mut peer, &mut control, Duration::from_secs(60)).await;
    }

    #[tokio::test]
    async fn first_or_panic_gives_the_wanted_value_when_it_comes_first() {
        assert_eq!(first_or_panic(async { 7 }, std::future::pending::<()>(), "never").await, 7);
    }

    #[tokio::test]
    #[should_panic(expected = "the other came first: 9")]
    async fn first_or_panic_names_the_failure_when_the_unwanted_one_comes_first() {
        first_or_panic(std::future::pending::<()>(), async { 9 }, "the other came first").await;
    }

    /// The next event of a recipient's peer, unless the round is lost first: the sender offers
    /// again (it gave this round up) or `limit` passes. A closed event channel of the peer is an
    /// event (`None`), which the caller's assertion names; it is never waited on. A closed *offer*
    /// channel is not an offer: it only means no offer can come, so it never ends the wait.
    async fn next_event_unless_the_round_is_lost<T: nullseal_p2p_control::transport::ControlTransport>(
        peer: &mut crate::webrtc::ReceiverPeer,
        control: &mut nullseal_p2p_control::control::P2PControl<T>,
        limit: Duration,
    ) -> Option<crate::webrtc::LoopEvent> {
        let offered_again = async {
            match control.events.offer.recv().await {
                Some(offer) => offer,
                None => std::future::pending::<Value>().await,
            }
        };
        let unlessoffered = first_or_panic(peer.next_event(), offered_again, "the sender offered again: it gave this round up");
        first_or_panic(unlessoffered, tokio::time::sleep(limit), "nothing arrived within the limit").await
    }

    /// One round as a browser recipient does it: take the sender's offer, answer it and, in the
    /// same instant, send `burst` candidates; then wait for the channel and for the sender's first
    /// frame. Only a sender that took the answer and every candidate, and kept this connection,
    /// sends a frame: a sender that gave the round up (it offers again) or whose event channel
    /// closed, ended or failed, makes this panic at once, saying which.
    ///
    /// With `flood_first` the candidates come before the answer, and the answer is held back until
    /// the sender has read a hundred of them (it logs each as it takes it while it waits for the
    /// answer). On a fast machine the channel opens a few milliseconds after the answer, before the
    /// sender has read the flood that follows it; a candidate read after the channel is open is
    /// dropped by the late-candidate path and never meets the bound, so only this order lets a test
    /// count on the bound being reached.
    ///
    /// It does not combine with a reconnect: the captured count is cumulative on the thread, so on a
    /// second round the wait would pass at once and prove nothing.
    async fn answer_with_a_burst<T: nullseal_p2p_control::transport::ControlTransport>(
        control: &mut nullseal_p2p_control::control::P2PControl<T>,
        burst: usize,
        flood_first: bool,
    ) -> String {
        let offer = tokio::time::timeout(Duration::from_secs(60), control.events.offer.recv()).await.expect("an offer arrives").unwrap();
        let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        let before_the_answer = if flood_first { burst } else { 0 };
        for i in 0..before_the_answer {
            control.ice(&unreachable_candidate(i)).unwrap();
        }
        // Core's socket holds 128 packets for a peer that is slow to read, so not all two hundred
        // reach the sender; a hundred is well past the bound of 64 and always arrives.
        let to_be_read = before_the_answer.min(100);
        tokio::time::timeout(Duration::from_secs(25), async {
            while crate::commands::log::captured_count("ICE candidate received") < to_be_read {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the sender reads a hundred candidates of the flood while it waits for the answer");
        control.answer(&peer.answer_sdp_json()).unwrap();
        for i in before_the_answer..burst {
            control.ice(&unreachable_candidate(i)).unwrap();
        }
        let limit = Duration::from_secs(120);
        let opened = next_event_unless_the_round_is_lost(&mut peer, control, limit).await;
        assert_eq!(channel_opened(opened), true, "the channel opens on the first round");
        let first = next_event_unless_the_round_is_lost(&mut peer, control, limit).await;
        message_text(first).expect("the sender's first frame is its metadata: not a closed channel, an error or the end")
    }

    /// The recipient by hand, `burst` candidates with every answer; with `reconnect` it drops its
    /// connection after the first frame (core tells both sides) and answers the sender's fresh
    /// offer the same way. Returns the frames it got, one per round.
    async fn burst_recipient(core: &FakeCore, burst: usize, reconnect: bool, flood_first: bool) -> Vec<String> {
        use nullseal_p2p_control::control::Role;

        let mut control = joined_recipient(core).await;
        let mut frames = vec![answer_with_a_burst(&mut control, burst, flood_first).await];
        if reconnect {
            control.progress(Role::Recipient).unwrap();
            control.events.peer_disconnected.recv().await.unwrap();
            // The old socket leaves and a fresh one joins, as a page that came back would.
            drop(control);
            let mut control = joined_recipient(core).await;
            frames.push(answer_with_a_burst(&mut control, burst, flood_first).await);
        }
        frames
    }

    /// Run a real sender against [`burst_recipient`]; the sender is dropped once the recipient has
    /// what it came for.
    async fn sender_against_a_burst_recipient(script: Script, burst: usize, reconnect: bool, flood_first: bool) -> (FakeCore, Vec<String>) {
        assert!(!(flood_first && reconnect), "the wait for the flood counts every line captured on this thread, so on a second round it would pass at once");
        let core = start("k7m9xq", script).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let _ = crate::commands::log::take_captured();
        let _ = crate::webrtc::test_abandoned::take();
        let frames = {
            let sender = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log);
            let recipient = burst_recipient(&core, burst, reconnect, flood_first);
            // The recipient's frames, or the sender's end (it must not end before them).
            first_or_panic(recipient, sender, "the sender ended before the recipient had its frames").await
        };
        (core, frames)
    }

    fn printed_lines_with(text: &str) -> Vec<String> {
        crate::commands::log::take_captured().into_iter().filter(|l| l.contains(text)).collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_whose_answer_comes_with_six_candidates_opens_the_channel_in_the_first_round() {
        let (core, frames) = sender_against_a_burst_recipient(relay(), 6, false, false).await;
        assert_eq!(frames.len(), 1, "the sender's first frame arrived on the first connection");
        assert_eq!(core.joins.lock().unwrap().len(), 2, "one join each: no round was lost and re-joined");
        assert_eq!(core.answers.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(printed_lines_with("retrying"), Vec::<String>::new(), "no retry line");
        assert_eq!(crate::webrtc::test_abandoned::take(), 0, "no round was given up");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_reconnect_round_whose_answer_comes_with_six_candidates_opens_the_channel_too() {
        let script = relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both();
        let (_core, frames) = sender_against_a_burst_recipient(script, 6, true, false).await;
        assert_eq!(frames.len(), 2, "a first frame on each connection: the resume's round was not lost");
        assert_eq!(crate::webrtc::test_abandoned::take(), 0, "no round was given up");
    }

    /// The flood: a peer sends two hundred candidates while the sender waits for its answer. The
    /// sender takes the first 64, ignores the rest (and says so once), and the transfer goes on:
    /// the answer is applied and the first frame arrives.
    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_of_candidates_is_cut_at_the_bound_and_the_transfer_goes_on() {
        let (core, frames) = sender_against_a_burst_recipient(relay(), 200, false, true).await;
        assert_eq!(frames.len(), 1);
        assert_eq!(core.joins.lock().unwrap().len(), 2, "no lost round");
        assert_eq!(printed_lines_with("ignoring ICE candidates beyond the first 64").len(), 1, "said once");
        assert_eq!(crate::webrtc::test_abandoned::take(), 0);
    }

    // ── a round that never connects, and what the sender says about it (task 172, fix pass 1) ──

    /// The recipient by hand: the first connection opens and carries a frame; core then says the
    /// peer is gone, and the recipient answers each of the sender's next `rounds` offers with an
    /// answer that never connects. Returns the instants the offers arrived at.
    async fn recipient_that_connects_once_then_answers_without_connecting(core: &FakeCore, rounds: usize, sender_done: tokio::sync::oneshot::Receiver<()>) -> Vec<std::time::Instant> {
        use nullseal_p2p_control::control::Role;

        let mut control = joined_recipient(core).await;
        answer_with_a_burst(&mut control, 0, false).await;
        control.progress(Role::Recipient).unwrap();
        control.events.peer_disconnected.recv().await.unwrap();
        drop(control);
        let mut control = joined_recipient(core).await;
        let mut offered_at = Vec::new();
        for _ in 0..rounds {
            tokio::time::timeout(Duration::from_secs(60), control.events.offer.recv()).await.expect("the sender offers again").unwrap();
            offered_at.push(std::time::Instant::now());
            control.answer(&json!({"type": "answer", "sdp": "not-an-sdp"})).unwrap();
        }
        sender_done.await.unwrap();
        offered_at
    }

    /// A genuine failure after a connection that did open: the first channel opens and carries a
    /// frame, the recipient drops, and its answers to the next three offers never connect. What the
    /// user sees is what it was before task 172: one "retrying" line per lost round (the first for
    /// the interruption, then one per round whose channel did not open), the back-off between rounds
    /// (2 s, then 4 s, after each round's 10 s wait), and at the end the sentence
    /// `WebRTC connection failed after 3 retries.`; and every round given up has its peer closed.
    /// The lines are captured in their verbose form (`Connection interrupted, retrying (n/3) —
    /// reason`: `log::attempt` records that form whatever the verbosity). The default-level form is
    /// what `--verbose` adds the reason to; stderr cannot be captured here, so the test asserts
    /// that cutting each captured line before its reason gives the literal default sentence.
    /// Real time: about 40 s.
    #[tokio::test(flavor = "current_thread")]
    async fn three_lost_rounds_after_a_first_connection_print_the_same_lines_back_off_and_end_with_the_same_sentence() {
        let script = relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both();
        let core = start("k7m9xq", script).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let _ = crate::commands::log::take_captured();
        let _ = crate::webrtc::test_abandoned::take();
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, offered_at) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, recipient_that_connects_once_then_answers_without_connecting(&core, 3, sender_done)) })
            .await
            .expect("the sender gives up within its retry budget");

        assert_eq!(sent.unwrap_err().to_string(), "WebRTC connection failed after 3 retries.");
        let verbose_retries = printed_lines_with("retrying");
        assert_eq!(
            verbose_retries,
            [
                "Connection interrupted, retrying (1/3) — transfer interrupted: receiver disconnected",
                "Connection interrupted, retrying (2/3) — channel open failed…",
                "Connection interrupted, retrying (3/3) — channel open failed…",
            ]
        );
        assert_eq!(crate::webrtc::test_abandoned::take(), 3, "each of the three given-up rounds had its peer closed");
        // (`retries` was taken above; the default-level lines are the verbose ones up to the reason.)
        let default_level: Vec<&str> = verbose_retries.iter().map(|l| l.split(" — ").next().unwrap()).collect();
        assert_eq!(
            default_level,
            ["Connection interrupted, retrying (1/3)", "Connection interrupted, retrying (2/3)", "Connection interrupted, retrying (3/3)"]
        );
        // Each offer came a channel wait (10 s) and the back-off (2 s, then 4 s) after the last.
        let gaps: Vec<Duration> = offered_at.windows(2).map(|w| w[1].duration_since(w[0])).collect();
        assert!(gaps[0] >= Duration::from_secs(12), "{gaps:?}");
        assert!(gaps[1] >= Duration::from_secs(14), "{gaps:?}");
    }

    // ── a flood of candidates during a transfer (task 172, fix pass 1) ──

    /// Pause 20 ms, look, and go on pausing while `pending()` says so (a look after every pause,
    /// the first included: with no branch for "already there", the same code runs whatever the
    /// machine's speed).
    async fn wait_while(pending: impl Fn() -> bool) {
        use futures_util::StreamExt;

        futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Some(((), ()))
        })
        .take_while(|()| std::future::ready(pending()))
        .count()
        .await;
    }

    /// Wait until a flood of `flood` candidates has gone through `core` (each was handed to a
    /// socket or refused by its full buffer: a refused one is lost, as a real core's would be),
    /// then until the process under test has dropped every one that was **delivered**. Returns
    /// that number, which must be large enough to mean something (a short count under load is the
    /// machine's, but a count of a few is no test). No sleep is an assertion: the waits end when
    /// the counters say so, and the timeouts only turn a hang into a failure.
    async fn the_delivered_flood_is_dropped(core: &FakeCore, flood: usize) -> usize {
        use std::sync::atomic::Ordering::SeqCst;

        // Each wait pauses and then looks, so a wait whose answer is already there at the first
        // look costs one pause and not a different path through the code.
        tokio::time::timeout(Duration::from_secs(120), wait_while(|| core.flood_delivered.load(SeqCst) + core.flood_refused.load(SeqCst) < flood))
            .await
            .expect("core handled the whole flood");
        let delivered = core.flood_delivered.load(SeqCst);
        eprintln!("flood of {flood}: {delivered} delivered, {} refused", core.flood_refused.load(SeqCst));
        assert!(delivered >= 1_000, "{delivered} candidates delivered: too few to prove anything");
        tokio::time::timeout(Duration::from_secs(120), wait_while(|| crate::commands::p2p_stages::late_dropped::count() < delivered))
            .await
            .expect("the process drops every candidate it was handed");
        delivered
    }

    /// A recipient by hand whose loop goes dark (the sender's flush blocks on the full channel) and
    /// which then floods the sender with `flood` candidates. Waits until the sender has dropped
    /// every one core delivered (it is still blocked in its flush: only the flush's own arm can
    /// have), then confirms and leaves, which ends the sender's flush with success. Returns the
    /// number delivered.
    async fn flooding_recipient(core: &FakeCore, flood: usize, sender_done: tokio::sync::oneshot::Receiver<()>) -> usize {
        use nullseal_p2p_control::control::Role;

        let mut control = joined_recipient(core).await;
        let offer = control.events.offer.recv().await.unwrap();
        let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        let answer = peer.answer_sdp_json();
        control.answer(&answer).unwrap();
        assert_eq!(channel_opened(peer.next_event().await), true);
        let port: u16 = answer["sdp"]
            .as_str()
            .unwrap()
            .lines()
            .find(|l| l.starts_with("a=candidate:"))
            .and_then(|l| l.split_whitespace().nth(5))
            .and_then(|p| p.parse().ok())
            .expect("a candidate with a port");
        let _muted = crate::webrtc::test_mute::mute(port);
        let _ = crate::commands::p2p_stages::late_dropped::take();
        for i in 0..flood {
            control.ice(&unreachable_candidate(i)).unwrap();
        }
        let delivered = the_delivered_flood_is_dropped(core, flood).await;
        control.complete(Role::Recipient).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        control.progress(Role::Recipient).unwrap();
        sender_done.await.unwrap();
        drop(peer);
        delivered
    }

    /// 10,000 candidates reach a sender whose channel is open and whose flush is blocked: it drops
    /// them as they arrive, so its signalling queue does not hold them, and the transfer ends. (Task 166: the
    /// recipient's `p2p:complete` is core's word, not a confirmation, and the flush never finished, so the end is
    /// "unconfirmed", never a success.)
    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_of_candidates_during_a_blocked_flush_is_dropped_as_it_arrives_and_the_transfer_ends() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, delivered) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, flooding_recipient(&core, 10_000, sender_done)) })
            .await
            .expect("the sender ends");
        assert_eq!(sent.expect_err("a `complete` without the recipient's sealed confirmation is no success").to_string(), share::ENDED_EARLY);
        assert_eq!(crate::commands::p2p_stages::late_dropped::take(), delivered, "every late candidate core delivered was dropped, none applied or kept");
    }

    /// A whole flow (a real sender, a real recipient, a file of 10 chunks of which the sender
    /// resumes at the seventh) in which core floods one side with `flood` candidates once the
    /// recipient reports progress, and loses the recipient's requests for the missing chunks until
    /// the test releases them: the transfer cannot end, so it is open for as long as the flood
    /// takes, however loaded the machine is. The test releases the requests only when the process
    /// has dropped every candidate core delivered. Returns that number and the number dropped.
    async fn a_flow_held_open_while_core_floods(script: Script, flood: usize) -> (usize, usize) {
        const CHUNKS: usize = 10;
        let core = start("k7m9xq", script.with_lost_until_released("p2p:request")).await;
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let body = filled(SECRET_BODY, CHUNKS * 16 * 1024 - 1000);
        let source = src_dir.path().join(SECRET_NAME);
        std::fs::write(&source, &body).unwrap();
        let (sender_lines, recipient_lines) = (std::sync::Mutex::new(Vec::new()), std::sync::Mutex::new(Vec::new()));
        let (mut sender_log, mut recipient_log) = (recorder(&sender_lines), recorder(&recipient_lines));
        let _ = crate::commands::p2p_stages::late_dropped::take();

        let sender = share::run(source.to_str().unwrap(), PASSWORD, "p2p", "file", Some(core.url.clone()), None, true, false, &mut sender_log);
        let recipient = async {
            session_created(&core).await;
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut recipient_log).await
        };
        let release = async {
            let delivered = the_delivered_flood_is_dropped(&core, flood).await;
            core.release();
            delivered
        };
        let (sent, got, delivered) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, recipient, release) })
            .await
            .expect("the flow ends once the requests are released: a hang is the failure");
        sent.expect("the sender finishes");
        got.expect("the recipient finishes");
        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), body, "the whole file arrived");
        (delivered, crate::commands::p2p_stages::late_dropped::take())
    }

    /// 10,000 candidates reach the recipient while a transfer is under way: the recipient drops
    /// every one core delivered as it arrives (the transfer is held open until it has) and the file
    /// arrives.
    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_of_candidates_during_a_receive_is_dropped_as_it_arrives_and_the_file_arrives() {
        let script = Script::new(|_| vec![("p2p:joined", json!({"state": "JOINED", "lastChunkOffset": 6}))])
            .with_relay()
            .with_ice_flood_to_the_sender_of("p2p:progress", 10_000);
        let (delivered, dropped) = a_flow_held_open_while_core_floods(script, 10_000).await;
        assert_eq!(dropped, delivered, "every late candidate core delivered was dropped as it arrived");
    }

    /// The same flood the other way: 10,000 candidates reach the sender while it waits, its payload
    /// handed over, for the recipient's confirmation (held back until the sender has dropped every
    /// one core delivered): the wait drops them as they arrive.
    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_of_candidates_during_a_send_is_dropped_as_it_arrives_and_the_file_arrives() {
        let script = Script::new(|_| vec![("p2p:joined", json!({"state": "JOINED", "lastChunkOffset": 6}))])
            .with_relay()
            .with_ice_flood_to_the_peer_of("p2p:progress", 10_000);
        let (delivered, dropped) = a_flow_held_open_while_core_floods(script, 10_000).await;
        assert_eq!(dropped, delivered, "every late candidate core delivered was dropped as it arrived");
    }

    /// The pinned send (fix pass 2, the re-review's probe): the same flood into a blocked flush, but
    /// the recipient then reports progress and leaves **without** confirming. The flush never handed
    /// the frame in flight over (the late-candidate arm must not cancel it: a cancelled send loses
    /// its frame, and the "everything was sent" latch would then be set on a payload the recipient
    /// does not have), so this is an interruption: the sender prints a retry line, never ends with
    /// "Transfer complete.", and sends neither `p2p:complete` nor `p2p:delete`. (If the sender ended,
    /// the test names that at once.)
    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_into_a_blocked_flush_then_a_recipient_that_leaves_unconfirmed_is_a_retry_not_a_completion() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let _ = crate::commands::log::take_captured();
        let sender = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log);
        let recipient = async {
            let mut control = joined_recipient(&core).await;
            let offer = control.events.offer.recv().await.unwrap();
            let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
            let answer = peer.answer_sdp_json();
            control.answer(&answer).unwrap();
            assert_eq!(channel_opened(peer.next_event().await), true);
            let port: u16 = answer["sdp"]
                .as_str()
                .unwrap()
                .lines()
                .find(|l| l.starts_with("a=candidate:"))
                .and_then(|l| l.split_whitespace().nth(5))
                .and_then(|p| p.parse().ok())
                .expect("a candidate with a port");
            let _muted = crate::webrtc::test_mute::mute(port);
            let _ = crate::commands::p2p_stages::late_dropped::take();
            for i in 0..5_000 {
                control.ice(&unreachable_candidate(i)).unwrap();
            }
            // The sender is blocked in its flush and has dropped every candidate core delivered.
            the_delivered_flood_is_dropped(&core, 5_000).await;
            control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
            tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    if crate::commands::log::take_captured().iter().any(|l| l.contains("retrying (1/3)")) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the sender prints a retry line");
            drop(peer);
        };
        first_or_panic(recipient, sender, "the sender ENDED instead of retrying (a false \"Transfer complete.\")").await;
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert!(!events.iter().any(|e| e == "p2p:complete" || e == "p2p:delete"), "the sender ended nobody's session: {events:?}");
    }

    // ── a recipient gives a round up (task 172, fix pass 1) ──

    /// Returns once the sender has created its session.
    async fn session_created(core: &FakeCore) {
        while core.created.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Core loses the recipient's answer (once), so the sender never applies it and the recipient's
    /// channel never opens: its wait runs out (10 s), it says so on its retry line, and the peer of
    /// that round is closed at once, not left answering ICE checks.
    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_whose_channel_never_opens_closes_that_rounds_peer() {
        let core = start("k7m9xq", relay().with_first_dropped("p2p:answer")).await;
        let (_dir, file) = silent_body_file();
        let dest = tempfile::tempdir().unwrap();
        let sender_lines = std::sync::Mutex::new(Vec::new());
        let recipient_lines = std::sync::Mutex::new(Vec::new());
        let mut sender_log = recorder(&sender_lines);
        let mut recipient_log = recorder(&recipient_lines);
        let _ = crate::commands::log::take_captured();
        let _ = crate::webrtc::test_abandoned_receiver::take();

        let sender = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut sender_log);
        let mut no_prompt = String::new;
        let recipient = futures_util::FutureExt::then(session_created(&core), |()| {
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut no_prompt, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut recipient_log)
        });
        // Until the recipient has given its first round up; neither side may end before.
        let given_up = async {
            tokio::time::timeout(Duration::from_secs(60), async {
                while crate::webrtc::test_abandoned_receiver::count() == 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the recipient gives its round up");
        };
        first_or_panic(given_up, futures_util::future::join(sender, recipient), "both ended before the recipient gave its round up").await;

        assert_eq!(crate::webrtc::test_abandoned_receiver::take(), 1, "the given-up round's peer was closed");
        // Task 215: no channel has ever opened, so the line counts attempts and names no limit.
        let lines = crate::commands::log::take_captured();
        assert!(!lines.iter().any(|l| l.contains("retrying")), "{lines:?}");
        let attempts: Vec<&String> = lines.iter().filter(|l| l.contains("Could not connect")).collect();
        assert_eq!(
            attempts,
            ["Could not connect to the sender (attempt 1); still waiting until the session expires — channel open failed…"]
        );
    }

    /// 200 chunks: all inside the sender's window (so it counts as fully handed over before it
    /// flushes), and far more than the data channel takes without acknowledgements from a
    /// recipient that has stopped answering.
    const SILENT_BODY: usize = 200 * 16 * 1024;

    fn silent_body_file() -> (tempfile::TempDir, String) {
        let dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let file = dir.path().join(SECRET_NAME);
        std::fs::write(&file, filled(SECRET_BODY, SILENT_BODY)).unwrap();
        let path = file.to_str().unwrap().to_owned();
        (dir, path)
    }

    /// A recipient that goes silent without leaving: the sender's own ICE agent gives up
    /// ("WebRTC error during transfer"), it retries, and with nobody answering the retry's offer it
    /// ends with the answer-timeout sentence. (The send failing at the end of the ICE timeout is
    /// not a recipient that left: the wait reads the loop's own error and retries at once.) Real
    /// time: the ICE timeout (about 20 s), then the answer timeout (30 s).
    #[tokio::test(flavor = "current_thread")]
    async fn a_sender_whose_recipient_goes_silent_retries_after_its_ice_error_and_ends_when_nobody_answers_the_retry() {
        let core = start("k7m9xq", relay()).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, silent_recipient(&core, HandMode::Silent { say_peer_gone: false, completes: false }, sender_done)) })
            .await
            .expect("the sender gives up");
        // The retry offers again and the by-hand recipient never answers: the sender's answer timeout ends it.
        let err = sent.unwrap_err().to_string();
        assert!(err.starts_with("No answer from the recipient after 30s"), "{err}");
    }

    /// Core tells the sender its recipient is gone while the sender is blocked writing to a channel
    /// nobody answers, with the last chunks only queued (task 163, fix pass 1): the flush has not
    /// handed the payload over, so the recipient leaving is an interruption, not a completion. The
    /// sender retries at once and ends honestly (nobody answers the retry's offer). It must not say
    /// "Transfer complete", and must send neither `p2p:complete` nor `p2p:delete`: either would end
    /// the session of a recipient that got 7 of 201 frames. (Found by the review: the latch was set
    /// when the last chunk was queued, so the sender returned Ok and deleted the session.)
    #[tokio::test(flavor = "current_thread")]
    async fn a_sender_blocked_on_a_silent_channel_whose_recipient_is_gone_mid_flush_retries_and_never_claims_success() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, silent_recipient(&core, HandMode::Silent { say_peer_gone: true, completes: false }, sender_done)) })
            .await
            .expect("the sender ends");
        let err = sent.expect_err("a recipient that left mid-flush has not got the payload: no success").to_string();
        assert!(err.starts_with("No answer from the recipient after 30s"), "the retry's offer went unanswered: {err}");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 2, "the sender retried: a second offer");
        assert!(!events.iter().any(|e| e == "p2p:complete" || e == "p2p:delete"), "the sender ended nobody's session: {events:?}");
    }

    /// A recipient that says `p2p:complete` and then goes dark and is reported gone, while the sender is
    /// blocked in its flush (task 166): core's word is not the recipient's sealed confirmation, so this is
    /// never a success. The flush's `peer_disconnected` arm ends the round, the settling finds core's
    /// `complete` still queued, the channel silent, and ends it unconfirmed, with no retry (core said the
    /// recipient is done) and no `p2p:delete`. (It ended with success before: "the web recipient
    /// completes, then disconnects".)
    #[tokio::test(flavor = "current_thread")]
    async fn a_sender_blocked_in_its_flush_whose_recipient_said_complete_and_left_ends_unconfirmed_never_complete() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, silent_recipient(&core, HandMode::Silent { say_peer_gone: true, completes: true }, sender_done)) })
            .await
            .expect("the sender ends");
        // The flush never handed the payload over (7 of 201 frames): the sentence says so.
        assert_eq!(sent.expect_err("core's complete is not a confirmation").to_string(), share::ENDED_EARLY);
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "no retry: core said the recipient is done: {events:?}");
        assert_eq!(events.iter().filter(|e| *e == "p2p:complete").count(), 1, "only the recipient's own: {events:?}");
        assert!(!events.iter().any(|e| e == "p2p:delete"), "the sender deleted nobody's session: {events:?}");
    }

    /// The same `complete`, but the sender learns nothing else: its send fails when its own ICE agent
    /// gives up. With core's word in hand and no confirmation that is an end, unconfirmed (it was a
    /// success before task 166), not a retry of a session core says is over, and not a success.
    #[tokio::test(flavor = "current_thread")]
    async fn a_sender_whose_blocked_send_fails_after_the_recipient_said_complete_ends_unconfirmed_never_complete() {
        let core = start("k7m9xq", relay()).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, silent_recipient(&core, HandMode::Silent { say_peer_gone: false, completes: true }, sender_done)) })
            .await
            .expect("the sender ends");
        assert_eq!(sent.expect_err("core's complete is not a confirmation").to_string(), share::ENDED_EARLY);
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "no retry: {events:?}");
        assert!(!events.iter().any(|e| e == "p2p:delete"), "the sender deleted nobody's session: {events:?}");
    }

    /// A recipient that reads a few frames of a 200-chunk transfer and then dies, with core telling the
    /// sender so: the event loop reads no command while its queue to SCTP is full, so the sender's
    /// flush is blocked there (real backpressure), the latch is not set, and the sender retries and
    /// ends honestly: no "Transfer complete", no `p2p:complete`, no `p2p:delete` (the re-check's
    /// probe: with an unbounded intake the flush "completed" with 2 of 200 chunks delivered and the
    /// sender deleted the session).
    #[tokio::test(flavor = "current_thread")]
    async fn a_sender_whose_recipient_read_some_frames_and_died_retries_and_never_claims_success() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, silent_recipient(&core, HandMode::ReadsThenDies { frames: 3 }, sender_done)) })
            .await
            .expect("the sender ends");
        let err = sent.expect_err("the recipient got 3 frames of 201: no success").to_string();
        assert!(err.starts_with("No answer from the recipient after 30s"), "{err}");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 2, "the sender retried: {events:?}");
        assert!(!events.iter().any(|e| e == "p2p:complete" || e == "p2p:delete"), "the sender ended nobody's session: {events:?}");
    }

    /// A rewind request means the recipient has not finished, so a recipient that leaves during the
    /// re-send is not done: the sender retries and ends honestly, and sends neither `p2p:complete` nor
    /// `p2p:delete` (the re-review's probe: it used to return Ok and send both). Since task 166 no
    /// latch decides this (a recipient that leaves is an interruption whatever was handed over, and
    /// only the sealed confirmation completes); the test keeps pinning the behaviour.
    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_that_asked_for_a_rewind_and_left_during_the_resend_is_not_a_completed_transfer() {
        let script = Script::new(|_| vec![("p2p:joined", json!({"state": "JOINED", "lastChunkOffset": 196}))])
            .with_relay()
            .with_peer_gone_after("p2p:progress", 0)
            .with_peer_gone_reaching_both();
        let core = start("k7m9xq", script).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, silent_recipient(&core, HandMode::AsksRewind, sender_done)) })
            .await
            .expect("the sender ends");
        let err = sent.expect_err("the recipient never got the file: no success").to_string();
        assert!(err.starts_with("No answer from the recipient after 30s"), "{err}");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert!(events.iter().any(|e| e == "p2p:request"), "the recipient asked for a rewind: {events:?}");
        assert!(!events.iter().any(|e| e == "p2p:complete" || e == "p2p:delete"), "the sender ended nobody's session: {events:?}");
    }

    /// Review M05 (reworded by task 166): the recipient's departure ends the sender's loop and the sealed
    /// refusal reaches the channel only afterwards: the look at the channel the sender makes before it
    /// decides how an interrupted round ends (a retry, or unconfirmed) is what finds it. (Before task 166
    /// the departure after a full send read as a success, which the refusal then overturned.)
    #[tokio::test(flavor = "current_thread")]
    async fn a_refusal_that_arrives_after_the_recipient_left_is_found_before_the_sender_decides_how_the_round_ends() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let file = src_dir.path().join("nul.txt");
        std::fs::write(&file, SECRET_BODY).unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(file.to_str().unwrap(), PASSWORD, "file", core.url.clone(), &mut log).await;
            done.send(()).unwrap();
            sent
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, silent_recipient(&core, HandMode::LateRefusal, sender_done)) })
            .await
            .expect("the sender ends");
        let err = sent.unwrap_err();
        assert!(err.downcast_ref::<crate::transfer::engine::PeerRefused>().is_some(), "{err:#}");
        assert_eq!(err.to_string(), crate::transfer::engine::peer_refused_sentence("reserved Windows device name"));
    }

    // ── the recipient refuses a name (task 160) ──────────────────────────

    /// What a transfer whose recipient refuses the name left behind.
    struct Refused {
        sent: anyhow::Result<()>,
        got: anyhow::Result<()>,
        frames: Vec<dc_tap::Frame>,
        /// Every control-plane event name either peer sent core, in order.
        events: Vec<String>,
    }

    /// A full online transfer of `content` (the sender without its own name check, as a
    /// hostile sender) to a CLI recipient writing into `dest`, the data channel tapped.
    async fn run_refused(mode_flag: &str, content: &str, dest: &std::path::Path) -> Refused {
        let core = start("k7m9xq", relay()).await;
        let sender_lines = std::sync::Mutex::new(Vec::new());
        let recipient_lines = std::sync::Mutex::new(Vec::new());
        let mut sender_log = recorder(&sender_lines);
        let mut recipient_log = recorder(&recipient_lines);
        dc_tap::start();
        let sender = share::run_p2p_unchecked(content, PASSWORD, mode_flag, core.url.clone(), &mut sender_log);
        let recipient = async {
            while core.created.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let dest = Some(dest.to_str().unwrap().to_owned());
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, dest, Some(core.url.clone()), false, ExtractOpts::default(), &mut recipient_log).await
        };
        let (sent, got) = tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, recipient) })
            .await
            .expect("both ends must end: a refusal that never reaches the sender is a hang or a false success");
        let events = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        Refused { sent, got, frames: dc_tap::take(), events }
    }

    /// The refusal frames on the channel: binary, tag 3.
    fn refusal_frames(frames: &[dc_tap::Frame]) -> Vec<&Vec<u8>> {
        frames.iter().filter(|(binary, bytes)| *binary && bytes.first() == Some(&crate::p2p::codec::FRAME_REFUSAL)).map(|(_, b)| b).collect()
    }

    /// The one refusal on the channel, checked: its header, that it is exactly the reason
    /// plus the GCM tag, that nothing readable is in it, and that it opens under the
    /// stream's key (the password) to the reason and under no other.
    fn assert_the_refusal_is_sealed(frames: &[dc_tap::Frame], reason: &str, name: &str) {
        let refusals = refusal_frames(frames);
        assert_eq!(refusals.len(), 1, "exactly one refusal frame");
        let frame = refusals[0];
        assert_eq!(frame[0], crate::p2p::codec::FRAME_REFUSAL, "the header is a tag and the nonce index");
        let index = u64::from_be_bytes(frame[1..9].try_into().unwrap());
        assert_eq!(index >> 63, 1, "a reply index: the top bit, then 63 random bits");
        assert_eq!(frame.len(), 9 + crate::transfer::engine::REASON_PAD_BYTES + 16, "a fixed-size body and a 16-byte tag, whatever the reason");
        for (what, needle) in [("the reason", reason.as_bytes()), ("the file name", name.as_bytes()), ("the word refused", b"refus")] {
            assert!(!crate::crypto::contains_bytes(frame, needle), "{what} is readable in the refusal frame");
        }
        // It opens under the stream's own key: the clear metadata frame names the salt.
        let metadata = frames.iter().find(|(binary, _)| !binary).expect("the metadata frame");
        let meta: Value = serde_json::from_slice(&metadata.1).unwrap();
        let stream: crate::crypto::StreamEncryptionMetadata = serde_json::from_value(meta["streamEncryptionMetadata"].clone()).unwrap();
        let mut key = crate::crypto::StreamDecryptor::from_metadata(&stream, PASSWORD).unwrap();
        assert_eq!(crate::transfer::engine::unpad_reason(&key.open_reply(index, &frame[9..]).unwrap()).as_deref(), Some(reason));
        let mut other = crate::crypto::StreamDecryptor::from_metadata(&stream, "not-the-password").unwrap();
        assert!(other.open_reply(index, &frame[9..]).is_err(), "no other password opens it");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_recipient_that_refuses_the_name_tells_the_sender_in_a_sealed_frame() {
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let file = src_dir.path().join("nul.txt");
        std::fs::write(&file, SECRET_BODY).unwrap();

        let run = run_refused("file", file.to_str().unwrap(), dest.path()).await;

        let reason = "reserved Windows device name";
        let sent = run.sent.as_ref().unwrap_err();
        assert!(sent.downcast_ref::<crate::transfer::engine::PeerRefused>().is_some(), "{sent:#}");
        assert_eq!(sent.to_string(), crate::transfer::engine::peer_refused_sentence(reason));
        assert!(!sent.to_string().contains("Transfer complete"));
        assert_eq!(
            run.got.as_ref().unwrap_err().to_string(),
            format!("Refused the received file name \"nul.txt\": {reason}. Nothing was written.")
        );
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "the recipient wrote nothing");
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "refusal");
        assert_clear_frames_are(&run.frames, &[owned(&SINGLE_PAYLOAD_KEYS)], "refusal: no new clear frame");
        assert_the_refusal_is_sealed(&run.frames, reason, "nul.txt");
        assert!(confirmation_frames(&run.frames).is_empty(), "a recipient never confirms after a refusal");
    }

    /// A refusal while the sender's first window of chunks is already on its way: the recipient's
    /// wait after the refusal (it keeps reading until its loop ends, so the sealed refusal leaves
    /// before the process does) takes those chunk frames and drops them. Whether any frame arrives
    /// in that wait is a matter of timing for a one-chunk file, so this one has 20 chunks: they are
    /// sent in the same flush as the first frame and are certainly queued behind it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_recipient_that_refuses_the_name_drops_the_chunks_already_on_their_way() {
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let file = src_dir.path().join("nul.txt");
        std::fs::write(&file, filled(SECRET_BODY, 20 * 16 * 1024)).unwrap();

        let run = run_refused("file", file.to_str().unwrap(), dest.path()).await;

        let reason = "reserved Windows device name";
        assert_eq!(run.sent.as_ref().unwrap_err().to_string(), crate::transfer::engine::peer_refused_sentence(reason));
        assert_eq!(
            run.got.as_ref().unwrap_err().to_string(),
            format!("Refused the received file name \"nul.txt\": {reason}. Nothing was written.")
        );
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "the recipient wrote nothing");
        assert_the_refusal_is_sealed(&run.frames, reason, "nul.txt");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_recipient_that_refuses_a_zip_folder_name_tells_the_sender_the_same_way() {
        let work = tempfile::tempdir().unwrap();
        let folder = work.path().join(".hidden-project");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("a.txt"), SECRET_BODY).unwrap();
        let dest = tempfile::tempdir().unwrap();

        let run = run_refused("zip", folder.to_str().unwrap(), dest.path()).await;

        let reason = "a folder whose name starts with a dot is refused";
        assert_eq!(run.sent.as_ref().unwrap_err().to_string(), crate::transfer::engine::peer_refused_sentence(reason));
        assert!(run.got.as_ref().unwrap_err().to_string().ends_with(&format!("{reason}. Nothing was written.")));
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "nothing extracted, no archive kept");
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "zip refusal");
        assert_the_refusal_is_sealed(&run.frames, reason, ".hidden-project");
        assert!(confirmation_frames(&run.frames).is_empty(), "a recipient never confirms after a refusal");
    }

    // ── "Transfer complete" only on the recipient's sealed confirmation (task 166) ──

    /// The recipient's sealed confirmation frames on the channel: binary, tag 4.
    fn confirmation_frames(frames: &[dc_tap::Frame]) -> Vec<&Vec<u8>> {
        frames.iter().filter(|(binary, bytes)| *binary && bytes.first() == Some(&crate::p2p::codec::FRAME_CONFIRMATION)).map(|(_, b)| b).collect()
    }

    /// The stream metadata the sender announced in its first frame on the channel.
    fn announced_stream(frames: &[dc_tap::Frame]) -> crate::crypto::StreamEncryptionMetadata {
        let (_, text) = frames.iter().find(|(binary, _)| !binary).expect("the sender's first frame");
        let frame: Value = serde_json::from_slice(text).unwrap();
        serde_json::from_value(frame["streamEncryptionMetadata"].clone()).unwrap()
    }

    /// An honest CLI to CLI transfer: the sender says "Transfer complete." and the recipient exits 0, and
    /// on the channel there is exactly one confirmation frame, 57 bytes, tag 4, a reply index, sealed
    /// under the password's key to the SHA-256 of the content, after the End frame; nothing in the
    /// clear is derived from the password (the whole tap is checked as for every transfer).
    #[tokio::test(flavor = "current_thread")]
    async fn a_cli_to_cli_transfer_ends_on_one_sealed_57_byte_confirmation_frame() {
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let body = filled(SECRET_BODY, 3 * 16 * 1024 + 5);
        let file = src_dir.path().join("note.txt");
        std::fs::write(&file, &body).unwrap();
        let _ = crate::commands::display::take_captured();

        let run = run_tapped(relay(), "file", file.to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert_eq!(std::fs::read(dest.path().join("note.txt")).unwrap(), body, "the file was saved");
        assert!(crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")), "the sender said so, after the frame");
        let confirmations = confirmation_frames(&run.frames);
        assert_eq!(confirmations.len(), 1, "one confirmation per completed receive");
        let frame = confirmations[0];
        assert_eq!(frame.len(), 57);
        assert_eq!(u64::from_be_bytes(frame[1..9].try_into().unwrap()) >> 63, 1, "a reply index, never a chunk's");
        let end_at = run.frames.iter().position(|(binary, b)| *binary && b[0] == crate::p2p::codec::FRAME_END).expect("the End frame");
        let at = run.frames.iter().position(|(_, b)| b == frame).unwrap();
        assert!(at > end_at, "the confirmation follows the End frame");
        let mut opener = crate::p2p::reply::ReplyOpener::new(PASSWORD, crate::crypto::sha256_raw(&body));
        opener.add_round(announced_stream(&run.frames));
        assert_eq!(opener.read(frame), Some(crate::p2p::reply::Reply::Confirmed), "it opens, under the stream's key, to the content's digest");
        assert!(!crate::crypto::contains_bytes(frame, &crate::crypto::sha256_raw(&body)), "the digest is not in the clear");
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "the confirmation");
    }

    /// The recipient cannot save: a zip share whose folder name is taken by a regular file inside `-o`,
    /// so the zip is saved and then the extraction is refused (task 296: a `-o` that is unusable from
    /// the start is now refused before anything is requested, so this failure is one the check cannot
    /// see). It ends with the error and sends NO confirmation frame (a confirmation before the save
    /// would be on the tap), the End frame did cross the channel (the whole transfer ran), and the
    /// sender, which got no confirmation, does not say "Transfer complete." (it has retried by then,
    /// or still waits: the recipient's end is what this test waits for).
    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_recipient_that_cannot_save_the_file_sends_no_confirmation() {
        let core = start("k7m9xq", relay()).await;
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let shared = src_dir.path().join("proj");
        std::fs::create_dir(&shared).unwrap();
        std::fs::write(shared.join("note.txt"), SECRET_BODY).unwrap();
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("proj"), b"x").unwrap();
        let (sender_lines, recipient_lines) = (std::sync::Mutex::new(Vec::new()), std::sync::Mutex::new(Vec::new()));
        let (mut sender_log, mut recipient_log) = (recorder(&sender_lines), recorder(&recipient_lines));
        let _ = crate::commands::display::take_captured();
        dc_tap::start();
        let sender = share::run_p2p_unchecked(shared.to_str().unwrap(), PASSWORD, "zip", core.url.clone(), &mut sender_log);
        let recipient = async {
            session_created(&core).await;
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(out.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut recipient_log).await
        };
        let got = tokio::time::timeout(Duration::from_secs(120), first_or_panic(recipient, sender, "the sender ENDED before the recipient failed to save"))
            .await
            .expect("the recipient ends");
        let frames = dc_tap::take();
        let why = got.expect_err("nothing could be extracted").to_string();
        assert!(why.contains("The received archive was kept at"), "the extraction was refused after the zip was saved: {why}");
        assert!(frames.iter().any(|(binary, b)| *binary && b[0] == crate::p2p::codec::FRAME_END), "the End frame crossed the channel: the whole transfer ran");
        assert!(confirmation_frames(&frames).is_empty(), "no confirmation: the content was not safe");
        assert!(!crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")), "the sender did not complete");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert!(!events.iter().any(|e| e == "p2p:complete"), "and the recipient did not say complete either: {events:?}");
    }

    /// Task 166, item 6: the save and extraction run off the async thread while core hears the recipient
    /// is still working. A save that takes 3.5 s makes the recipient say `p2p:progress` about every
    /// second during it (the existing event at its existing cadence); the same transfer with an instant
    /// save says it once or twice (at open, and with the chunks).
    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_that_takes_long_to_save_keeps_core_informed_with_its_usual_progress() {
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let body = filled(SECRET_BODY, 16 * 1024 + 7);
        let file = src_dir.path().join("note.txt");
        std::fs::write(&file, &body).unwrap();
        let mut emitted = Vec::new();
        for pause in [None, Some(Duration::from_millis(3500))] {
            let dest = tempfile::tempdir().unwrap();
            let _pause = get::save_pause_for_test(pause);
            let run = run_tapped(relay(), "file", file.to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;
            assert_eq!(std::fs::read(dest.path().join("note.txt")).unwrap(), body);
            assert_eq!(confirmation_frames(&run.frames).len(), 1, "the confirmation follows the slow save, once");
            emitted.push(run.counts.emitted);
        }
        assert!(emitted[0] <= 2, "an instant save says progress at open and with the chunks only: {emitted:?}");
        assert!(emitted[1] >= emitted[0] + 3, "three seconds of saving are three more progress events: {emitted:?}");
    }

    /// What a hand-driven recipient reads of one round: the sender's announced stream and where it ended.
    struct Round {
        meta: crate::crypto::StreamEncryptionMetadata,
    }

    /// Answer the sender's next offer, wait for the channel, and read the sender's frames up to its End
    /// frame (the window holds the whole small payload, so nothing is acknowledged).
    async fn hand_recipient_round(
        control: &mut nullseal_p2p_control::control::P2PControl<nullseal_p2p_control::transport::SocketIoTransport>,
    ) -> (crate::webrtc::ReceiverPeer, Round) {
        let offer = tokio::time::timeout(Duration::from_secs(120), control.events.offer.recv()).await.expect("an offer").unwrap();
        let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        control.answer(&peer.answer_sdp_json()).unwrap();
        assert_eq!(channel_opened(peer.next_event().await), true);
        let mut meta = None;
        loop {
            let event = tokio::time::timeout(Duration::from_secs(60), peer.next_event()).await.expect("the sender's frames keep coming");
            assert!(!channel_ended(&event), "the channel closed before the End frame");
            if let Some(text) = text_of(&event) {
                let frame: Value = serde_json::from_str(&text).unwrap();
                meta = Some(serde_json::from_value(frame["streamEncryptionMetadata"].clone()).unwrap());
            }
            if binary_frame_has_tag(&event, crate::p2p::codec::FRAME_END) {
                break;
            }
        }
        (peer, Round { meta: meta.expect("the metadata frame came first") })
    }

    fn confirmation_under(meta: &crate::crypto::StreamEncryptionMetadata, content: &[u8]) -> crate::crypto::Sealed {
        let mut reply = crate::crypto::StreamDecryptor::from_metadata(meta, PASSWORD).unwrap().reply_cipher();
        crate::p2p::reply::seal_confirmation(&mut reply, &crate::crypto::sha256_raw(content))
    }

    /// The channel's own end: its `Done`, or its events ending.
    fn channel_ended(event: &Option<crate::webrtc::LoopEvent>) -> bool {
        match event {
            Some(crate::webrtc::LoopEvent::Done) | None => true,
            Some(_) => false,
        }
    }

    /// The text of a text frame, if the event is one.
    fn text_of(event: &Option<crate::webrtc::LoopEvent>) -> Option<String> {
        match event {
            Some(crate::webrtc::LoopEvent::Message(text)) => Some(text.clone()),
            _ => None,
        }
    }

    /// Whether the event is a binary frame of this tag.
    fn binary_frame_has_tag(event: &Option<crate::webrtc::LoopEvent>, tag: u8) -> bool {
        match event {
            Some(crate::webrtc::LoopEvent::BinaryData(data)) => data.first() == Some(&tag),
            _ => false,
        }
    }

    /// The three helpers above read every kind of event the way their names say.
    #[test]
    fn the_event_helpers_of_the_hand_driven_peers_read_each_kind_of_event() {
        use crate::webrtc::LoopEvent::{BinaryData, ChannelOpen, Done, Message};
        assert_eq!([channel_ended(&Some(Done)), channel_ended(&None), channel_ended(&Some(ChannelOpen))], [true, true, false]);
        assert_eq!([text_of(&Some(Message("t".into()))), text_of(&Some(ChannelOpen)), text_of(&None)], [Some("t".to_owned()), None, None]);
        assert_eq!(
            [binary_frame_has_tag(&Some(BinaryData(vec![4, 0])), 4), binary_frame_has_tag(&Some(BinaryData(vec![])), 4), binary_frame_has_tag(&Some(BinaryData(vec![2])), 4), binary_frame_has_tag(&None, 4)],
            [true, false, false, false]
        );
    }

    /// A sealed message of exactly these bytes (a tag, an index, a body), for a hand-driven recipient that
    /// sends what no honest one would. Test-only: `Ciphertext::test_only_from_bytes` is the one door.
    fn raw_frame(frame: Vec<u8>) -> crate::crypto::Sealed {
        crate::crypto::Ciphertext::test_only_from_bytes(frame[9..].to_vec()).into_sealed_frame(&frame[..9])
    }

    /// A small file for the hand-driven recipients, and its bytes.
    fn small_file() -> (tempfile::TempDir, String, Vec<u8>) {
        let dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let body = filled(SECRET_BODY, 3 * 16 * 1024 + 11);
        let file = dir.path().join("note.txt");
        std::fs::write(&file, &body).unwrap();
        let path = file.to_str().unwrap().to_owned();
        (dir, path, body)
    }

    /// Run the sender in `core` against `recipient` (which gets the sender's result channel's
    /// "done" signal last) and give back both results.
    async fn sender_against<'a, T, F: std::future::Future<Output = T> + 'a>(
        core: &'a FakeCore,
        file: &str,
        recipient: impl FnOnce(&'a FakeCore, tokio::sync::oneshot::Receiver<()>) -> F,
    ) -> (anyhow::Result<()>, T) {
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (done, sender_done) = tokio::sync::oneshot::channel();
        let sender = async {
            let sent = share::run_p2p_unchecked(file, PASSWORD, "file", core.url.clone(), &mut log).await;
            let _ = done.send(());
            sent
        };
        tokio::time::timeout(Duration::from_secs(300), async { tokio::join!(sender, recipient(core, sender_done)) }).await.expect("the sender ends")
    }

    /// Core's word that the recipient is done is not a confirmation: the sender waits 3 more seconds for
    /// the frame, then ends unconfirmed (exit 1), never "Transfer complete.", and sends neither
    /// `p2p:complete` nor `p2p:delete`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_complete_from_core_without_the_confirmation_ends_unconfirmed_after_three_seconds() {
        let core = start("k7m9xq", relay()).await;
        let (_dir, file, _body) = small_file();
        let _ = crate::commands::display::take_captured();
        let started = std::sync::Mutex::new(None);
        let started_ref = &started;
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, _round) = hand_recipient_round(&mut control).await;
            *started_ref.lock().unwrap() = Some(std::time::Instant::now());
            control.complete(nullseal_p2p_control::control::Role::Recipient).unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        let waited = started.lock().unwrap().unwrap().elapsed();
        assert_eq!(sent.expect_err("core's complete is not a confirmation").to_string(), share::UNCONFIRMED);
        // The wait is 3 s, then the sender closes its channel (up to 3 s more): not shorter than the wait
        // (a sender that gave up at once would still take the close's 3 s, so this lower bound is the
        // loosest; `a_confirmation_that_follows_cores_complete_by_two_seconds_still_completes` pins the
        // wait from below) and not an unbounded one.
        assert!(waited >= Duration::from_millis(2900), "the sender waited for the frame: {waited:?}");
        assert!(waited < Duration::from_secs(15), "the wait for the frame is 3 seconds, not more: {waited:?}");
        assert!(!crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")));
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "final: no retry: {events:?}");
        assert!(!events.iter().any(|e| e == "p2p:delete"), "the sender deleted nobody's session: {events:?}");
        assert_eq!(events.iter().filter(|e| *e == "p2p:complete").count(), 1, "only the recipient's own: {events:?}");
    }

    /// The 3 seconds are real: a confirmation that follows core's `complete` by two seconds (it was still
    /// in flight, or being saved) still completes the transfer.
    #[tokio::test(flavor = "current_thread")]
    async fn a_confirmation_that_follows_cores_complete_by_two_seconds_still_completes() {
        let core = start("k7m9xq", relay()).await;
        let (_dir, file, body) = small_file();
        let body_ref = &body;
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, round) = hand_recipient_round(&mut control).await;
            // The frame is made first (its key derivation is slow in a debug build and must not eat the 2 s).
            let confirmation = confirmation_under(&round.meta, body_ref);
            control.complete(nullseal_p2p_control::control::Role::Recipient).unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            peer.send_binary(confirmation).await.unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        sent.expect("the frame came inside the 3 seconds: complete");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "no retry: {events:?}");
    }

    /// Review 166a, item 1: core's own word ends the wait. Its stall timer (`transfer_stalled`) is only a
    /// `p2p:error`; with the channel open and both sockets alive nothing else ended the sender's wait. An
    /// interruption: the sender looks at the channel, then retries (a second offer, which this hand-driven
    /// recipient never answers: the answer timeout ends it), never "Transfer complete.".
    #[tokio::test(flavor = "current_thread")]
    async fn a_transfer_stalled_from_core_while_the_sender_waits_is_an_interruption_never_a_completion() {
        let core = start("k7m9xq", relay().with_code_when("p2p:progress", "transfer_stalled")).await;
        let (_dir, file, _body) = small_file();
        let _ = crate::commands::display::take_captured();
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, _round) = hand_recipient_round(&mut control).await;
            control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        let err = sent.expect_err("a stall is not a completion").to_string();
        assert!(err.starts_with("No answer from the recipient after 30s"), "the retry's offer went unanswered: {err}");
        assert!(!crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")));
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 2, "an interruption: a retry: {events:?}");
        assert!(!events.iter().any(|e| e == "p2p:delete"), "{events:?}");
    }

    /// The same code with the recipient's confirmation already on the channel: it wins.
    #[tokio::test(flavor = "current_thread")]
    async fn a_confirmation_already_queued_wins_over_core_s_transfer_stalled() {
        let core = start("k7m9xq", relay().with_code_when("p2p:progress", "transfer_stalled")).await;
        let (_dir, file, body) = small_file();
        let body_ref = &body;
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, round) = hand_recipient_round(&mut control).await;
            let confirmation = confirmation_under(&round.meta, body_ref);
            peer.send_binary(confirmation).await.unwrap();
            control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        sent.expect("the frame that was received wins");
    }

    /// A session core ends while the sender waits (its expiry: `session_deleted`) is final: unconfirmed
    /// (everything was handed over), no retry, in bounded time.
    #[tokio::test(flavor = "current_thread")]
    async fn a_session_that_core_ends_while_the_sender_waits_is_unconfirmed_and_final() {
        let core = start("k7m9xq", relay().with_code_when("p2p:progress", "session_deleted")).await;
        let (_dir, file, _body) = small_file();
        let _ = crate::commands::display::take_captured();
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, _round) = hand_recipient_round(&mut control).await;
            control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        assert_eq!(sent.expect_err("an ended session is not a completion").to_string(), share::UNCONFIRMED);
        assert!(!crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")));
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "final: no retry: {events:?}");
    }

    // ── core ends a live transfer (task 185) ──
    //
    // `p2p:error` with a code `ends_a_live_transfer` accepts (here `session_deleted`)
    // ends the three paths that never read it before: the `--sync --p2p` sender and recipient, and the
    // single-payload recipient. Core is scripted to say it when the hand-driven side's `p2p:ack`
    // arrives (an event no honest CLI sends mid-run), so it is said after the transfer started.

    /// A hand-driven sender up to an open channel: the session is created in `mode`, joined, offered
    /// and answered.
    async fn hand_sender_channel(
        core: &FakeCore,
        mode: &str,
    ) -> (nullseal_p2p_control::control::P2PControl<nullseal_p2p_control::transport::SocketIoTransport>, crate::webrtc::SenderPeer) {
        use nullseal_p2p_control::control::P2PControl;
        use nullseal_p2p_control::transport::SocketIoTransport;
        use nullseal_socketio::transport::TungsteniteWs;

        let proof = crate::share_proof::create_share_proof(PASSWORD);
        crate::api::ApiClient::new(&core.url).create_p2p_session(&proof, mode).await.unwrap();
        let ws = TungsteniteWs::connect(&TungsteniteWs::build_url(&core.url).unwrap()).await.unwrap();
        let (transport, events) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
        let mut control = P2PControl::new(transport, events);
        let proof = proof.password_proof.clone();
        control.join("k7m9xq", "sender", Some(&proof)).unwrap();
        control.events.joined.recv().await.unwrap();
        control.events.both_ready.recv().await.unwrap();
        let mut peer = crate::webrtc::SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        control.offer(&peer.offer_sdp_json()).unwrap();
        let answer = control.events.answer.recv().await.unwrap();
        peer.handle_answer(answer["sdp"].clone()).await.unwrap();
        assert_eq!(channel_opened(peer.next_event().await), true);
        (control, peer)
    }

    /// Core that says `session_deleted` to every socket when a `p2p:ack` arrives.
    fn core_that_ends_on_an_ack() -> Script {
        core_that_says_on_an_ack("session_deleted")
    }

    fn core_that_says_on_an_ack(code: &'static str) -> Script {
        relay().with_code_when("p2p:ack", code)
    }

    /// The `--sync --p2p` sender is mid-transfer (it has sent its list and waits for the recipient's):
    /// core ends the session, and the sender ends on it as a lost channel ends it: non-zero, having
    /// closed its channel (`share::run` returns only after it), no retry.
    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_sender_ends_when_core_says_the_session_is_deleted_mid_transfer() {
        let core = start("k7m9xq", core_that_ends_on_an_ack()).await;
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), SECRET_BODY).unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            tokio::time::timeout(Duration::from_secs(25), share::run(src.path().to_str().unwrap(), PASSWORD, "p2p", "sync", Some(core.url.clone()), None, true, false, &mut log)).await
        };
        let recipient = async {
            let mut control = joined_recipient(&core).await;
            let offer = control.events.offer.recv().await.unwrap();
            let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
            control.answer(&peer.answer_sdp_json()).unwrap();
            assert_eq!(channel_opened(peer.next_event().await), true);
            // The sender's handshake, then our answer: the sender is in its sealed stream.
            loop {
                let event = tokio::time::timeout(Duration::from_secs(60), peer.next_event()).await.expect("the handshake");
                if text_of(&event).is_some() {
                    break;
                }
            }
            peer.send_frame(crate::commands::sync_flow::sync_answer_frame(&crate::commands::sync_flow::Sealer::new(PASSWORD).metadata())).await.unwrap();
            // Say nothing more (the sender waits for our list); core ends the session.
            control.ack(0).unwrap();
            // (Kept open: the sender must end on core's word, not on a channel we dropped.)
            (control, peer)
        };
        let (sent, _kept) = tokio::join!(sender, recipient);
        let err = sent.expect("the sender ended on core's word, not by waiting for ever").expect_err("a session core ended is not a completed sync").to_string();
        assert!(err.contains("session_deleted"), "{err}");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "no retry: {events:?}");
    }

    /// R4 (task 187, fix pass 1), `--sync --p2p`, a REAL old recipient: it cannot parse the four-field
    /// hello (its own parse wants the whole stream metadata), so it never answers and its channel goes
    /// away. The new sender cannot tell that from a lost network, so what it ends with carries the
    /// version hint.
    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_sender_whose_hello_an_old_recipient_cannot_parse_ends_with_the_version_hint() {
        let core = start("k7m9xq", relay()).await;
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), SECRET_BODY).unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            tokio::time::timeout(Duration::from_secs(120), share::run(src.path().to_str().unwrap(), PASSWORD, "p2p", "sync", Some(core.url.clone()), None, true, false, &mut log)).await
        };
        let recipient = async {
            let mut control = joined_recipient(&core).await;
            let offer = control.events.offer.recv().await.unwrap();
            let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
            control.answer(&peer.answer_sdp_json()).unwrap();
            assert_eq!(channel_opened(peer.next_event().await), true);
            let hello = loop {
                let event = tokio::time::timeout(Duration::from_secs(60), peer.next_event()).await.expect("the handshake");
                if let Some(text) = text_of(&event) {
                    break text;
                }
            };
            // What the old build did with it: parse the whole stream metadata, fail, and go away.
            let v: Value = serde_json::from_str(&hello).unwrap();
            let old_parse = serde_json::from_value::<crate::crypto::StreamEncryptionMetadata>(v["streamEncryptionMetadata"].clone());
            assert!(old_parse.unwrap_err().to_string().contains("missing field `algorithm`"));
            peer.close();
            control
        };
        let (sent, _control) = tokio::join!(sender, recipient);
        let err = sent.expect("the sender ended, not waited for ever").expect_err("a recipient that never answers is not a sync").to_string();
        assert!(err.contains(crate::commands::sync_flow::HANDSHAKE_UNANSWERED), "{err}");
    }

    /// R4 (task 187), `--sync --p2p`: a recipient that answers with a crafted old-format hello (the whole
    /// stream metadata) ends the sender with the one sentence: no retry, no hang.
    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_sender_ends_with_the_one_sentence_on_an_old_format_recipient() {
        let core = start("k7m9xq", relay()).await;
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), SECRET_BODY).unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            tokio::time::timeout(Duration::from_secs(25), share::run(src.path().to_str().unwrap(), PASSWORD, "p2p", "sync", Some(core.url.clone()), None, true, false, &mut log)).await
        };
        let recipient = async {
            let mut control = joined_recipient(&core).await;
            let offer = control.events.offer.recv().await.unwrap();
            let mut peer = crate::webrtc::ReceiverPeer::from_offer(offer, vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
            control.answer(&peer.answer_sdp_json()).unwrap();
            assert_eq!(channel_opened(peer.next_event().await), true);
            loop {
                let event = tokio::time::timeout(Duration::from_secs(60), peer.next_event()).await.expect("the handshake");
                if text_of(&event).is_some() {
                    break;
                }
            }
            let old = json!({"type": "syncMeta", "streamEncryptionMetadata": crate::commands::sync_flow::Sealer::new(PASSWORD).metadata()});
            peer.send_frame(old.to_string()).await.unwrap();
            (control, peer)
        };
        let (sent, _kept) = tokio::join!(sender, recipient);
        let err = sent.expect("the sender ended, not waited for ever").expect_err("an old-format recipient is refused").to_string();
        assert!(err.contains(crate::commands::sync_flow::OLDER_PEER), "{err}");
    }

    /// R4 (task 187), `--sync --p2p`: a sender whose hello is an older build's ends the recipient with
    /// the one sentence, with nothing written and no re-join.
    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_recipient_ends_with_the_one_sentence_on_an_old_format_sender() {
        let core = start("k7m9xq", relay()).await;
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            let (control, peer) = hand_sender_channel(&core, "sync").await;
            let old = json!({"type": "metadata", "contentType": "sync", "transferMode": "sync", "streamEncryptionMetadata": crate::commands::sync_flow::Sealer::new(PASSWORD).metadata()});
            peer.send_frame(old.to_string()).await.unwrap();
            (control, peer)
        };
        let recipient = async {
            session_created(&core).await;
            tokio::time::timeout(Duration::from_secs(25), get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log)).await
        };
        let ((_control, _peer), got) = tokio::join!(sender, recipient);
        let err = got.expect("the recipient ended, not waited for ever").expect_err("an old-format sender is refused").to_string();
        assert!(err.contains(crate::commands::sync_flow::OLDER_PEER), "{err}");
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "nothing was written");
        let joins: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap_or("").to_owned()).collect();
        assert_eq!(joins.iter().filter(|r| *r == "recipient").count(), 1, "no re-join: {joins:?}");
    }

    /// The `--sync --p2p` recipient has answered the handshake and waits for the sender's list: core
    /// ends the session, and the recipient ends on it, non-zero, with nothing written.
    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_recipient_ends_when_core_says_the_session_is_deleted_mid_transfer() {
        let core = start("k7m9xq", core_that_ends_on_an_ack()).await;
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            let (control, mut peer) = hand_sender_channel(&core, "sync").await;
            let sealer = crate::commands::sync_flow::Sealer::new(PASSWORD);
            peer.send_frame(crate::commands::sync_flow::sync_handshake_frame(&sealer.metadata())).await.unwrap();
            loop {
                let event = tokio::time::timeout(Duration::from_secs(60), peer.next_event()).await.expect("the recipient answers");
                assert!(!channel_ended(&event));
                if text_of(&event).is_some() {
                    break;
                }
            }
            control.ack(0).unwrap();
            (control, peer)
        };
        let recipient = async {
            session_created(&core).await;
            tokio::time::timeout(Duration::from_secs(25), get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log)).await
        };
        let ((_control, _peer), got) = tokio::join!(sender, recipient);
        let err = got.expect("the recipient ended on core's word, not by waiting for ever").expect_err("a session core ended is not a completed sync").to_string();
        assert!(err.contains("session_deleted"), "{err}");
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "nothing was written");
        let joins: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap_or("").to_owned()).collect();
        assert_eq!(joins.iter().filter(|r| *r == "recipient").count(), 1, "no re-join: {joins:?}");
    }

    /// The single-payload recipient has the first frame and a chunk but not the End frame: core ends
    /// the session with each code that says it is gone, and the recipient ends on it at once (no
    /// retry, no re-join), non-zero, with core's sentence, its receiver closed and nothing written.
    #[tokio::test(flavor = "current_thread")]
    async fn a_single_payload_recipient_ends_on_each_code_that_says_the_session_is_gone_mid_transfer() {
        for (code, said) in [
            ("session_deleted", "signaling error during transfer: session_deleted".to_owned()),
            ("evicted", "signaling error during transfer: evicted".to_owned()),
            ("invalid_payload", "signaling error during transfer: invalid_payload".to_owned()),
            ("session_unavailable", crate::answers::SESSION_UNAVAILABLE.to_owned()),
        ] {
            let core = start("k7m9xq", core_that_says_on_an_ack(code)).await;
            let dest = tempfile::tempdir().unwrap();
            let lines = std::sync::Mutex::new(Vec::new());
            let mut log = recorder(&lines);
            let _ = crate::webrtc::test_closed::take();
            let sender = async {
                let (control, peer) = hand_sender_channel(&core, "p2p").await;
                let payload = filled(SECRET_BODY, 3 * 16 * 1024 + 11);
                let frames = super::capture_single_payload(&payload, "hold.txt");
                for text in frames.text {
                    peer.send_frame(text).await.unwrap();
                }
                // Every frame but the last (the End frame).
                let last = frames.binary.len() - 1;
                for binary in frames.binary.into_iter().take(last) {
                    peer.send_binary(raw_frame(binary)).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
                control.ack(0).unwrap();
                (control, peer)
            };
            let recipient = async {
                session_created(&core).await;
                tokio::time::timeout(Duration::from_secs(25), get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log)).await
            };
            let ((_control, _peer), got) = tokio::join!(sender, recipient);
            let err = got.expect("the recipient ended on core's word, not by waiting for ever").expect_err("a session core ended is not a completed transfer").to_string();
            assert_eq!(err, said, "{code}");
            assert_eq!(crate::webrtc::test_closed::take(), 1, "{code}: the recipient closed its receiver");
            assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "{code}: nothing was written");
            let joins: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap_or("").to_owned()).collect();
            assert_eq!(joins.iter().filter(|r| *r == "recipient").count(), 1, "{code}: no re-join: {joins:?}");
        }
    }

    /// A sender wire that, once the Nth chunk is on its way, runs `trip` (core's word) and gives the
    /// other side a moment, then goes on sending: what a sender mid-file does while core ends the session.
    struct Trip<'t, W> {
        inner: W,
        chunks_until_trip: usize,
        trip: Option<Box<dyn FnOnce() + 't>>,
    }

    impl<W: crate::commands::sync_flow::Wire> crate::commands::sync_flow::Wire for Trip<'_, W> {
        async fn send(&mut self, frame: &crate::transfer::protocol::Frame) -> anyhow::Result<()> {
            if matches!(frame, crate::transfer::protocol::Frame::Chunk(_)) {
                self.chunks_until_trip = self.chunks_until_trip.saturating_sub(1);
                if self.chunks_until_trip == 0 {
                    if let Some(trip) = self.trip.take() {
                        // The recipient has the file's first chunks by now.
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        trip();
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
            self.inner.send(frame).await
        }
        async fn recv(&mut self) -> anyhow::Result<crate::transfer::protocol::Frame> {
            self.inner.recv().await
        }
    }

    /// R2: a `--sync --p2p` recipient that core stops in the middle of a file ends as a lost channel
    /// ends it: the run's own clean-up removes the file in flight's `.nullseal-part`, nothing of it is
    /// committed, no retry, the message is core's.
    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_recipient_that_core_stops_mid_file_leaves_no_part_file_and_commits_nothing() {
        use crate::commands::sync_flow::{run_sender, scan_source, SenderWire, Sealer};

        let core = start("k7m9xq", core_that_ends_on_an_ack()).await;
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        std::fs::write(src.path().join("big.bin"), vec![0x5Au8; 60 * 16 * 1024]).unwrap();
        let folder = src.path().file_name().unwrap().to_str().unwrap().to_owned();
        let (files, _) = scan_source(src.path(), &[]).unwrap();
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            let (control, mut peer) = hand_sender_channel(&core, "sync").await;
            let mut sealer = Sealer::new(PASSWORD);
            peer.send_frame(crate::commands::sync_flow::sync_handshake_frame(&sealer.metadata())).await.unwrap();
            let answer = loop {
                let event = tokio::time::timeout(Duration::from_secs(60), peer.next_event()).await.expect("the recipient answers");
                assert!(!channel_ended(&event));
                if let Some(text) = text_of(&event) {
                    break text;
                }
            };
            let answer: Value = serde_json::from_str(&answer).unwrap();
            let meta = crate::commands::sync_flow::read_sync_key_agreement(&answer["streamEncryptionMetadata"]).unwrap();
            let (_silent_tx, mut silent_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
            let unsealer = sealer.unsealer_for(&meta, PASSWORD).unwrap();
            let wire = SenderWire { peer: &mut peer, sealer, unsealer, core: crate::commands::sync_flow::CoreWatch::new(&mut silent_rx) };
            let control_ref = &control;
            let part_path = dest.path().join(&folder).join(format!("big.bin{}", crate::commands::sync_flow::PART_SUFFIX));
            let trip = move || {
                assert!(part_path.exists(), "the file is in flight: its part file is on the recipient's disk");
                control_ref.ack(0).unwrap();
            };
            let mut wire = Trip { inner: wire, chunks_until_trip: 5, trip: Some(Box::new(trip)) };
            // The sender runs on until the recipient has ended (the test drops it then).
            let _ = run_sender(&mut wire, src.path(), files, 16 * 1024).await;
        };
        let recipient = async {
            session_created(&core).await;
            tokio::time::timeout(Duration::from_secs(25), get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log)).await
        };
        let got = tokio::select! {
            got = recipient => got,
            _ = sender => panic!("the hand-driven sender ended before the recipient did"),
        };
        let err = got.expect("the recipient ended on core's word, not by waiting for ever").expect_err("a session core ended is not a completed sync").to_string();
        assert!(err.contains("session_deleted"), "{err}");
        let root = dest.path().join(&folder);
        assert!(!root.join("big.bin").exists(), "nothing of the file in flight was committed");
        assert!(!root.join(format!("big.bin{}", crate::commands::sync_flow::PART_SUFFIX)).exists(), "the part file is removed, as a lost channel's is");
        let left: Vec<String> = std::fs::read_dir(&root).map(|d| d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
        assert!(left.is_empty(), "nothing is left in the sync folder: {left:?}");
        let joins: Vec<String> = core.joins.lock().unwrap().iter().map(|j| j["role"].as_str().unwrap_or("").to_owned()).collect();
        assert_eq!(joins.iter().filter(|r| *r == "recipient").count(), 1, "no re-join: {joins:?}");
    }

    /// N3 through the loop: each code that says the session is gone (`answers::ends_a_live_transfer`)
    /// while the sender waits ends final (one offer, never "Transfer complete."), with the CLI's own
    /// message for that code. A lock and a rate limit are not among them (task 186, decision F4).
    #[tokio::test(flavor = "current_thread")]
    async fn each_code_that_ends_the_session_while_the_sender_waits_ends_with_its_own_message() {
        for (code, said) in [
            ("evicted", "signaling error: evicted".to_owned()),
            ("invalid_payload", "signaling error: invalid_payload".to_owned()),
            ("session_unavailable", share::UNCONFIRMED.to_owned()),
        ] {
            let core = start("k7m9xq", relay().with_code_when("p2p:progress", code)).await;
            let (_dir, file, _body) = small_file();
            let _ = crate::commands::display::take_captured();
            let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
                let mut control = joined_recipient(core).await;
                let (peer, _round) = hand_recipient_round(&mut control).await;
                control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
                sender_done.await.unwrap();
                drop((peer, control));
            })
            .await;
            assert_eq!(sent.expect_err("an ended session is not a completion").to_string(), said, "{code}");
            assert!(!crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")), "{code}");
            let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
            assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "final, no retry ({code}): {events:?}");
        }
    }

    /// Task 186 through the loop: a lock or a rate limit while the sender waits for the confirmation
    /// does not end it; the recipient's confirmation does, and no retry happened.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lock_or_a_rate_limit_while_the_sender_waits_does_not_end_it() {
        for code in ["session_locked", "rate_limited"] {
            let core = start("k7m9xq", relay().with_code_when("p2p:progress", code)).await;
            let (_dir, file, body) = small_file();
            let _ = crate::commands::display::take_captured();
            let body_ref = &body;
            let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
                let mut control = joined_recipient(core).await;
                let (peer, round) = hand_recipient_round(&mut control).await;
                control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
                // Long enough for the sender to have read core's word.
                tokio::time::sleep(Duration::from_millis(700)).await;
                peer.send_binary(confirmation_under(&round.meta, body_ref)).await.unwrap();
                sender_done.await.unwrap();
                drop((peer, control));
            })
            .await;
            sent.unwrap_or_else(|e| panic!("{code} must not end the sender: {e}"));
            let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
            assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "no retry ({code}): {events:?}");
        }
    }

    /// Review 166a, item 2: core said done, then the recipient left, inside the 3 seconds. The
    /// peer's departure after core's word is not a confirmation: unconfirmed, no retry, never complete.
    #[tokio::test(flavor = "current_thread")]
    async fn core_said_done_and_then_the_recipient_left_inside_the_wait_is_unconfirmed_never_complete() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let (_dir, file, _body) = small_file();
        let _ = crate::commands::display::take_captured();
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, _round) = hand_recipient_round(&mut control).await;
            control.complete(nullseal_p2p_control::control::Role::Recipient).unwrap();
            // Core's `complete` reaches the sender before the departure it is then told of.
            tokio::time::sleep(Duration::from_millis(500)).await;
            control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        assert_eq!(sent.expect_err("a departure after core's word is no confirmation").to_string(), share::UNCONFIRMED);
        assert!(!crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")));
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "final: no retry: {events:?}");
        assert!(!events.iter().any(|e| e == "p2p:delete"), "{events:?}");
    }

    /// Review 166a, item 3, through the loop: the recipient leaves after the End frame, and core answers the
    /// sender's re-join with the end of the session, in either of the two codes it uses: unconfirmed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_re_join_refused_because_the_session_is_gone_after_everything_was_sent_is_unconfirmed() {
        for code in ["session_deleted", "session_unavailable"] {
            let script = Script::new(move |n| if n >= 3 { vec![("p2p:error", json!({ "code": code }))] } else { vec![joined()] }).with_relay();
            let core = start("k7m9xq", script).await;
            let (_dir, file, _body) = small_file();
            let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
                let mut control = joined_recipient(core).await;
                let (peer, _round) = hand_recipient_round(&mut control).await;
                peer.close_and_flush().await;
                drop(peer);
                sender_done.await.unwrap();
                drop(control);
            })
            .await;
            assert_eq!(sent.expect_err("the session is gone").to_string(), share::UNCONFIRMED, "{code}");
        }
    }

    /// A last ACK through the final chunk ends nothing and starts no timer (the contract's own row),
    /// and what is not a confirmation of this content (another content's, a refusal's frame re-tagged,
    /// garbage of the right size, a chunk's index) says nothing. Only the right frame ends it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_last_ack_and_frames_that_are_not_the_confirmation_end_nothing_and_the_right_frame_does() {
        let core = start("k7m9xq", relay()).await;
        let (_dir, file, body) = small_file();
        let body_ref = &body;
        let (sent, ()) = sender_against(&core, &file, move |core, mut sender_done| async move {
            let body = body_ref;
            let mut control = joined_recipient(core).await;
            let (peer, round) = hand_recipient_round(&mut control).await;
            control.ack(3).unwrap(); // through the last of the 4 chunks
            let mut refusal = {
                let mut reply = crate::crypto::StreamDecryptor::from_metadata(&round.meta, PASSWORD).unwrap().reply_cipher();
                crate::p2p::refusal::seal_for_sender(&mut reply, "windows drive prefix").into_bytes()
            };
            refusal[0] = crate::p2p::codec::FRAME_CONFIRMATION;
            let other = confirmation_under(&round.meta, b"another content").into_bytes();
            let mut as_chunk = confirmation_under(&round.meta, body).into_bytes();
            as_chunk[1] = 0;
            let mut garbage = vec![0x55u8; 57];
            garbage[0] = crate::p2p::codec::FRAME_CONFIRMATION;
            garbage[1] = 0x80;
            for junk in [refusal, other, as_chunk, garbage] {
                peer.send_binary(raw_frame(junk)).await.unwrap();
            }
            // Far more than a 3 second timer plus the sender's own close (up to 3 more seconds) would
            // take: nothing has ended it.
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert_eq!(sender_done.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty), "the sender is still waiting on the open channel");
            peer.send_binary(confirmation_under(&round.meta, body)).await.unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        sent.expect("the confirmation ended it");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "no retry cost: {events:?}");
    }

    /// Core tells the sender its recipient is gone FIRST, and the recipient's confirmation reaches the
    /// channel only afterwards: the round ends on the departure, and it is the look at the channel after
    /// it (`settle`) that finds the frame, which wins over the event that ended the round.
    #[tokio::test(flavor = "current_thread")]
    async fn a_confirmation_that_arrives_after_core_said_the_recipient_is_gone_is_found_by_the_look_and_wins() {
        let core = start("k7m9xq", relay().with_peer_gone_after("p2p:progress", 0).with_peer_gone_reaching_both()).await;
        let (_dir, file, body) = small_file();
        let body_ref = &body;
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, round) = hand_recipient_round(&mut control).await;
            let confirmation = confirmation_under(&round.meta, body_ref);
            control.progress(nullseal_p2p_control::control::Role::Recipient).unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            peer.send_binary(confirmation).await.unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        sent.expect("the confirmation was received before the sender decided: complete");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 1, "no retry: {events:?}");
    }

    /// The channel closes after everything was sent and before any confirmation: an ordinary
    /// interruption, never a success. The sender retries (a second offer), a recipient that comes back
    /// gets the content again and confirms, and the sender completes. The confirmation of the second
    /// round is sealed under `under`'s key: the sender announced both rounds' streams (a CLI sender makes
    /// a new cipher for every round) and opens a reply under either.
    async fn a_recipient_that_leaves_after_the_end_and_comes_back_confirms(under_the_first_rounds_key: bool) {
        let core = start("k7m9xq", relay()).await;
        let (_dir, file, body) = small_file();
        let _ = crate::commands::display::take_captured();
        let body_ref = &body;
        let (sent, ()) = sender_against(&core, &file, move |core, sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (peer, first) = hand_recipient_round(&mut control).await;
            peer.close_and_flush().await; // everything was handed over; the recipient leaves unconfirmed
            drop(peer);
            let (peer, second) = hand_recipient_round(&mut control).await;
            assert_ne!(first.meta.salt, second.meta.salt, "a new cipher every round");
            let key = if under_the_first_rounds_key { &first.meta } else { &second.meta };
            peer.send_binary(confirmation_under(key, body_ref)).await.unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        sent.expect("the returning recipient confirmed: complete");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 2, "one retry, not a success at the drop: {events:?}");
        assert!(crate::commands::display::take_captured().iter().any(|l| l.contains("Transfer complete.")));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_drop_after_everything_was_sent_is_retried_and_a_returning_recipient_confirms_under_its_rounds_key() {
        a_recipient_that_leaves_after_the_end_and_comes_back_confirms(false).await;
    }

    /// Item 7: the confirmation of the second round sealed under the FIRST round's key, as a recipient
    /// that received the End frame on the first round and sends on the channel it has open now.
    #[tokio::test(flavor = "current_thread")]
    async fn a_confirmation_sealed_under_the_first_rounds_key_on_the_second_rounds_channel_completes_the_transfer() {
        a_recipient_that_leaves_after_the_end_and_comes_back_confirms(true).await;
    }

    /// The test is a SENDER, by hand, for the real CLI recipient: it creates the session, joins, offers,
    /// opens the channel and puts a whole small payload (a file `hold.txt`) on it. Returns its control
    /// and peer, and the digest of the content.
    async fn hand_sender_delivers(
        core: &FakeCore,
        named: bool,
    ) -> (nullseal_p2p_control::control::P2PControl<nullseal_p2p_control::transport::SocketIoTransport>, crate::webrtc::SenderPeer, [u8; 32]) {
        use nullseal_p2p_control::control::P2PControl;
        use nullseal_p2p_control::transport::SocketIoTransport;
        use nullseal_socketio::transport::TungsteniteWs;

        let proof = crate::share_proof::create_share_proof(PASSWORD);
        crate::api::ApiClient::new(&core.url).create_p2p_session(&proof, "p2p").await.unwrap();
        let ws = TungsteniteWs::connect(&TungsteniteWs::build_url(&core.url).unwrap()).await.unwrap();
        let (transport, events) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
        let mut control = P2PControl::new(transport, events);
        let proof = proof.password_proof.clone();
        control.join("k7m9xq", "sender", Some(&proof)).unwrap();
        control.events.joined.recv().await.unwrap();
        control.events.both_ready.recv().await.unwrap();
        let mut peer = crate::webrtc::SenderPeer::new(vec![], None, crate::webrtc::SessionMode::Online).await.unwrap();
        control.offer(&peer.offer_sdp_json()).unwrap();
        let answer = control.events.answer.recv().await.unwrap();
        peer.handle_answer(answer["sdp"].clone()).await.unwrap();
        assert_eq!(channel_opened(peer.next_event().await), true);
        let payload = b"a payload the hand-driven sender delivers".to_vec();
        let frames = super::capture_single_payload(&payload, "hold.txt");
        // Two string frames a recipient ignores (not JSON; JSON of another type) come first.
        peer.send_frame("not json".to_owned()).await.unwrap();
        peer.send_frame(json!({"type": "hello"}).to_string()).await.unwrap();
        for text in frames.text {
            // (A `file` payload that names nothing is printed, not saved: the recipient's other branch.)
            let text = if named {
                text
            } else {
                let mut frame: Value = serde_json::from_str(&text).unwrap();
                frame["fileMetadata"] = Value::Null;
                frame.to_string()
            };
            peer.send_frame(text).await.unwrap();
        }
        for binary in frames.binary {
            peer.send_binary(raw_frame(binary)).await.unwrap();
        }
        (control, peer, crate::crypto::sha256_raw(&payload))
    }

    /// Wait on the sender's channel for the recipient's confirmation frame; the instant it arrived.
    async fn confirmation_arrives(peer: &mut crate::webrtc::SenderPeer) -> std::time::Instant {
        let mut confirmed = false;
        while !confirmed {
            let event = tokio::time::timeout(Duration::from_secs(60), peer.next_event()).await.expect("the recipient confirms");
            assert!(!channel_ended(&event), "the channel closed before the recipient's confirmation");
            confirmed = binary_frame_has_tag(&event, crate::p2p::codec::FRAME_CONFIRMATION);
        }
        std::time::Instant::now()
    }

    /// A recipient that confirmed holds its channel for the sender to close it (task 166), for at most five
    /// seconds: a sender that neither closes nor deletes is waited for the five seconds (the recipient's
    /// own result does not depend on it) and not for longer. (The hold's other effect, the channel still
    /// open for the sender, cannot be seen from this stack: it sends no close notice a peer could read
    /// before its own ICE timeout; the order is pinned by the source-shape test in `get.rs`.)
    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_that_confirmed_waits_for_the_sender_to_close_but_at_most_five_seconds() {
        let core = start("k7m9xq", relay()).await;
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let (confirmed_tx, confirmed_rx) = tokio::sync::oneshot::channel();
        let sender = async {
            let (control, mut peer, _digest) = hand_sender_delivers(&core, true).await;
            let confirmed = confirmation_arrives(&mut peer).await;
            confirmed_tx.send(confirmed).unwrap();
            // Neither closes nor deletes: held until the recipient is done.
            (control, peer)
        };
        let recipient = async {
            session_created(&core).await;
            let got = get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log).await;
            (got, std::time::Instant::now())
        };
        let (_held, (got, ended)) = tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(sender, recipient) }).await.expect("both end");
        got.expect("the recipient finishes");
        // The recipient's own record: it closed its channel about five seconds after the confirmation, not at once.
        let held = crate::commands::get::hold_seen::take().expect("the recipient confirmed and closed");
        assert!(held >= Duration::from_secs(4) && held <= Duration::from_secs(9), "the channel was held about 5 seconds for the sender: {held:?}");
        let waited = ended.duration_since(confirmed_rx.await.unwrap());
        assert_eq!(std::fs::read(dest.path().join("hold.txt")).unwrap(), b"a payload the hand-driven sender delivers");
        assert!(waited >= Duration::from_secs(4) && waited <= Duration::from_secs(9), "the recipient waited about five seconds for the sender: {waited:?}");
    }

    /// A `file` payload with no file details is not saved: the recipient prints it, and confirms.
    #[tokio::test(flavor = "current_thread")]
    async fn a_file_payload_that_names_nothing_is_printed_and_confirmed() {
        let core = start("k7m9xq", relay()).await;
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            let (control, mut peer, _digest) = hand_sender_delivers(&core, false).await;
            confirmation_arrives(&mut peer).await;
            control.delete().unwrap();
            (control, peer)
        };
        let recipient = async {
            session_created(&core).await;
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, None, Some(core.url.clone()), false, ExtractOpts::default(), &mut log).await
        };
        let (_held, got) = tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(sender, recipient) }).await.expect("both end");
        got.expect("the recipient finishes");
        assert_eq!(*lines.lock().unwrap(), ["a payload the hand-driven sender delivers"]);
    }

    /// When core says the session is deleted (the real sender sends `p2p:delete` right after it closed the
    /// channel) the recipient does not wait out its five seconds: a CLI sender's close is not seen
    /// from the other side, so the deletion is what ends the CLI to CLI hold.
    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_that_confirmed_ends_as_soon_as_core_says_the_session_is_deleted() {
        let core = start("k7m9xq", relay()).await;
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sender = async {
            let (control, mut peer, _digest) = hand_sender_delivers(&core, true).await;
            confirmation_arrives(&mut peer).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            control.delete().unwrap();
            let deleted_at = std::time::Instant::now();
            (control, peer, deleted_at)
        };
        let recipient = async {
            session_created(&core).await;
            let got = get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log).await;
            (got, std::time::Instant::now())
        };
        let ((_control, _peer, deleted_at), (got, ended)) = tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(sender, recipient) }).await.expect("both end");
        got.expect("the recipient finishes");
        let held = crate::commands::get::hold_seen::take().expect("the recipient confirmed and closed");
        assert!(held >= Duration::from_millis(400), "the channel was held until core's deletion, not closed at once: {held:?}");
        let after = ended.saturating_duration_since(deleted_at);
        assert!(after < Duration::from_secs(3), "the recipient waited on after core deleted the session: {after:?}");
    }

    /// The sender's control socket dies while it waits for the confirmation (core drops it): that is an
    /// interruption, never an end (it ended the wait as a normal end before task 166, the review R8 of
    /// task 172). The sender retries, and the recipient, who confirms only on the second round, ends
    /// it: one retry (a second offer), "Transfer complete." only after the confirmation.
    #[tokio::test(flavor = "current_thread")]
    async fn a_dead_control_socket_while_the_sender_waits_is_an_interruption_and_the_returning_recipient_confirms() {
        let core = start("k7m9xq", relay().with_first_socket_dropped_after(5000)).await;
        let (_dir, file, body) = small_file();
        let _ = crate::commands::display::take_captured();
        let body_ref = &body;
        let (sent, ()) = sender_against(&core, &file, move |core, mut sender_done| async move {
            let mut control = joined_recipient(core).await;
            let (first_peer, _first) = hand_recipient_round(&mut control).await;
            // Say nothing until the sender has joined again on a new socket: its old one was dropped.
            first_or_panic(
                async { while core.joins.lock().unwrap().len() < 3 { tokio::time::sleep(Duration::from_millis(100)).await; } },
                &mut sender_done,
                "the sender ended while the recipient had confirmed nothing",
            )
            .await;
            drop(first_peer);
            let (peer, second) = hand_recipient_round(&mut control).await;
            peer.send_binary(confirmation_under(&second.meta, body_ref)).await.unwrap();
            sender_done.await.unwrap();
            drop((peer, control));
        })
        .await;
        sent.expect("the confirmation of the second round ended it");
        let events: Vec<String> = core.signals.lock().unwrap().iter().map(|s| s.event.clone()).collect();
        assert_eq!(events.iter().filter(|e| *e == "p2p:offer").count(), 2, "one retry: {events:?}");
    }

    // ── the CLI recipient's receive state (task 163) ─────────────────────

    /// A checksum the content does not have, in the sender's first frame: the recipient's end is
    /// final. Every sender counts the transfer as done once everything was sent, so a retry could
    /// never succeed (the web recipient's task 162). The recipient writes nothing, does not ask the
    /// sender again (one metadata frame on the channel, no re-join) and ends with the sentence. Before,
    /// it re-joined and waited for an offer that never came: "Sender did not reconnect after 3 retries".
    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_recipient_whose_content_does_not_match_the_checksum_ends_at_once_and_writes_nothing() {
        let _wrong = share::test_checksum(&"0".repeat(64));
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let file = src_dir.path().join("note.txt");
        std::fs::write(&file, SECRET_BODY).unwrap();

        let run = run_refused("file", file.to_str().unwrap(), dest.path()).await;

        let got = run.got.as_ref().unwrap_err();
        assert_eq!(
            got.to_string(),
            "The received content did not match the sender's checksum, so nothing was saved. Ask the sender to share again."
        );
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "nothing saved, no temporary file");
        assert_clear_frames_are(&run.frames, &[owned(&SINGLE_PAYLOAD_KEYS)], "a mismatch is not retried: one metadata frame");
        assert_nothing_derived_from_the_password(&run.frames, PASSWORD, "checksum mismatch");
        assert!(!run.events.iter().any(|e| e == "p2p:complete"), "a mismatch is not a completion: {:?}", run.events);
        assert!(confirmation_frames(&run.frames).is_empty(), "a mismatch sends no confirmation (tasks 162, 163, 166)");
        // What the sender then shows is not this test's business: real core tells it its recipient
        // left (it counts the transfer as done, `is_done!`); the fake core does not, so the sender
        // here waits out its ICE timeout and a retry's answer timeout.
        drop(run.sent);
    }

    /// A recipient that holds nothing, and a sender that resumes at chunk 6 (core's cached
    /// checkpoint of an earlier attempt): the recipient's buffer is the truth, so it asks once for
    /// chunk 0, the sender answers with a new first frame and the whole file arrives. Before, the
    /// recipient took the sender's word, kept chunks 6 to 9 as the start of the file and ended on a
    /// checksum mismatch.
    #[tokio::test(flavor = "current_thread")]
    async fn a_fresh_p2p_recipient_that_the_sender_resumes_ahead_of_asks_once_and_gets_the_whole_file() {
        const CHUNKS: usize = 10;
        let script = Script::new(|_| vec![("p2p:joined", json!({"state": "JOINED", "lastChunkOffset": 6}))]).with_relay();
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let body = filled(SECRET_BODY, CHUNKS * 16 * 1024 - 1000);
        std::fs::write(src_dir.path().join(SECRET_NAME), &body).unwrap();

        let run = run_tapped(script, "file", src_dir.path().join(SECRET_NAME).to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), body, "the whole file, in order");
        let resumes: Vec<u64> = run
            .frames
            .iter()
            .filter(|(binary, _)| !binary)
            .map(|(_, bytes)| serde_json::from_slice::<Value>(bytes).unwrap()["resumeFromChunk"].as_u64().unwrap())
            .collect();
        assert_eq!(resumes, vec![6, 0], "the first frame resumes at 6; the one request is answered by one frame resuming at 0");
    }

    /// A chunk the transport holds back for longer than the recipient's stall timeout (an SCTP
    /// retransmission after a lost datagram, task 260) is waited for: no gap was asked for, so the
    /// stall pulse asks for no rewind. The whole file arrives and core sees no `p2p:request`. Real
    /// time: the stall timeout is 5 s, the hold is 7 s.
    #[tokio::test(flavor = "current_thread")]
    async fn a_chunk_the_transport_holds_past_the_stall_timeout_is_waited_for_and_never_asked_for_again() {
        let core = start("k7m9xq", relay()).await;
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let payload = filled(SECRET_BODY, 2 * 16 * 1024 + 11);
        let sender = async {
            let (control, peer) = hand_sender_channel(&core, "p2p").await;
            let frames = super::capture_single_payload(&payload, "hold.txt");
            for text in frames.text {
                peer.send_frame(text).await.unwrap();
            }
            let mut binary = frames.binary.into_iter();
            // Chunks 0 and 1 of 3 arrive; chunk 2 and the End frame are held for 7 s.
            for frame in binary.by_ref().take(2) {
                peer.send_binary(raw_frame(frame)).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(7)).await;
            for frame in binary {
                peer.send_binary(raw_frame(frame)).await.unwrap();
            }
            (control, peer)
        };
        let recipient = async {
            session_created(&core).await;
            tokio::time::timeout(Duration::from_secs(40), get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log)).await
        };
        let ((_control, _peer), got) = tokio::join!(sender, recipient);
        got.expect("the recipient finished").expect("the held chunk was waited for");
        assert_eq!(std::fs::read(dest.path().join("hold.txt")).unwrap(), payload, "the whole file, in order");
        let requests: Vec<Vec<Value>> = core.signals.lock().unwrap().iter().filter(|s| s.event == "p2p:request").map(|s| s.args.clone()).collect();
        assert!(requests.is_empty(), "no rewind was asked for: {requests:?}");
    }

    /// The same ahead-resume, with the recipient's one `p2p:request` lost on the way (task 163, fix
    /// pass 1): the engine's stall tick asks again after its stall timeout and the file still
    /// arrives. Real time: the stall timeout is 5 s.
    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_request_that_is_lost_is_asked_again_and_the_transfer_completes() {
        const CHUNKS: usize = 10;
        let script = Script::new(|_| vec![("p2p:joined", json!({"state": "JOINED", "lastChunkOffset": 6}))]).with_relay().with_first_dropped("p2p:request");
        let src_dir = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let body = filled(SECRET_BODY, CHUNKS * 16 * 1024 - 1000);
        std::fs::write(src_dir.path().join(SECRET_NAME), &body).unwrap();

        let run = run_tapped(script, "file", src_dir.path().join(SECRET_NAME).to_str().unwrap(), Some(dest.path().to_str().unwrap().to_owned())).await;

        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), body, "the whole file, in order");
        let resumes: Vec<u64> = run
            .frames
            .iter()
            .filter(|(binary, _)| !binary)
            .map(|(_, bytes)| serde_json::from_slice::<Value>(bytes).unwrap()["resumeFromChunk"].as_u64().unwrap())
            .collect();
        assert_eq!(resumes, vec![6, 0], "the first request was lost; the second was answered by one frame resuming at 0");
    }

    // ── a session's expiry ends the first waits, through the callers (task 163, fix pass 1) ──

    /// Core's clock is 5 hours ahead of this machine's and the session lasts 4 seconds on it: the
    /// wait ends after 4 seconds, not 5 hours (the deadline is measured on core's clock, from the
    /// `Date` of the answer that carried `expiresAt`).
    const HOURS_AHEAD: i64 = 5 * 3_600_000;

    #[tokio::test(flavor = "current_thread")]
    async fn a_sender_that_waits_for_a_recipient_ends_when_the_session_expires_on_cores_clock() {
        let core = start("k7m9xq", relay().with_session_clock(HOURS_AHEAD, 4)).await;
        let (_dir, file) = silent_body_file();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let sent = tokio::time::timeout(Duration::from_secs(120), share::run_p2p_unchecked(&file, PASSWORD, "file", core.url.clone(), &mut log))
            .await
            .expect("the wait ends at the session's expiry, not hours later");
        assert_eq!(sent.unwrap_err().to_string(), crate::commands::p2p_stages::EXPIRED_BEFORE_RECIPIENT);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_that_waits_for_a_sender_ends_when_the_session_expires_on_cores_clock() {
        let core = start("k7m9xq", relay().with_session_clock(HOURS_AHEAD, 4)).await;
        let dest = tempfile::tempdir().unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let mut log = recorder(&lines);
        let got = tokio::time::timeout(
            Duration::from_secs(120),
            get::run("k7m-9xq", Some(PASSWORD.to_owned()), &mut String::new, Some(dest.path().to_str().unwrap().to_owned()), Some(core.url.clone()), false, ExtractOpts::default(), &mut log),
        )
        .await
        .expect("the wait ends at the session's expiry, not hours later");
        assert_eq!(got.unwrap_err().to_string(), crate::commands::p2p_stages::EXPIRED_BEFORE_SENDER);
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0);
    }

    /// Review MINOR-2: every message of these files that shows a path, or text the peer chose, goes
    /// through `escape_name` / `escape_path`: no production line formats a path with `.display()` or
    /// puts a name-like field in a format string by its bare name. (The files' own tests are cut off.)
    #[test]
    fn no_production_message_shows_a_path_or_a_peer_chosen_name_without_the_escaping_helper() {
        fn production(text: &str) -> String {
            let cut = text.find("\n#[cfg(test)]\nmod tests {").unwrap_or(text.len());
            text[..cut].lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
        }
        let files = [
            ("get.rs", include_str!("commands/get.rs")),
            ("get_route.rs", include_str!("get_route.rs")),
            ("sync_flow.rs", include_str!("commands/sync_flow.rs")),
            ("archive.rs", include_str!("archive.rs")),
            ("share.rs", include_str!("commands/share.rs")),
        ];
        // Three format strings build a name or a path, not a message; one shows the sender's own
        // content type (`text` or `file`, resolved from its flag), not anything a peer chose.
        let not_messages = ["{prefix}/{name}", "{path}{PART_SUFFIX}", "{name}.zip", "encrypting {} ({content_type})"];
        for (name, text) in files {
            let code = production(text);
            assert_eq!(code.matches(".display()").count(), 0, "{name}: a path shown without escape_path");
            for token in ["{path}", "{rel}", "{folder}", "{reason}", "{name}", "{file}", "{content_type}", "{filename}", "{filepath", "{name:?}", "{path:?}"] {
                let bare = code.lines().filter(|l| l.contains(token) && !not_messages.iter().any(|ok| l.contains(ok))).count();
                assert_eq!(bare, 0, "{name}: `{token}` in a format string: use escape_name");
            }
        }
        // The scan sees what it is meant to.
        assert_eq!(production("fn a() { x.display() }\n#[cfg(test)]\nmod tests { y.display() }").matches(".display()").count(), 1);
    }

    /// The new messages have exactly one way onto each wire, and it is a sealing one.
    /// The recipient never writes a clear (text) frame of its own but the sync answer;
    /// the refusal and confirmation frame tags are built in one place (`codec`); the
    /// `--local` message is only ever handed to the sealing `LocalWire::send`. (Task 166: the
    /// recipient's two binary frames are the sealed refusal and the sealed confirmation.)
    #[test]
    fn the_refusal_has_no_way_onto_a_wire_but_the_sealed_ones() {
        fn production(text: &str) -> String {
            let cut = text.find("\n#[cfg(test)]\nmod tests {").unwrap_or(text.len());
            text[..cut].lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
        }
        let get = production(include_str!("commands/get.rs"));
        let local = production(include_str!("commands/local_tcp.rs"));
        let share = production(include_str!("commands/share.rs"));
        let codec = production(include_str!("p2p/codec.rs"));
        let refusal = production(include_str!("p2p/refusal.rs"));
        let reply = production(include_str!("p2p/reply.rs"));

        // The P2P recipient: one text frame in all of get.rs, the sync answer; two binary
        // frames, and they are the sealed refusal and the sealed confirmation.
        assert_eq!(get.matches(".send_frame(").count(), 1, "the recipient adds no clear frame");
        assert!(get.contains(".send_frame(\n            super::sync_flow::sync_answer_frame("), "and it is the sync answer");
        assert_eq!(get.matches(".send_binary(").count(), 2);
        assert!(get.contains("seal_for_sender(") && get.contains("receiver.send_binary(sealed)"));
        assert_eq!(get.matches("seal_for_sender(").count(), 1);
        assert!(get.contains("receiver.send_binary(crate::p2p::reply::seal_confirmation(sealer, &digest))"));
        assert_eq!(get.matches("seal_confirmation(").count(), 1, "the one confirmation, built from a sealed digest");
        // The tag: built by the codec's sealing function from a `Ciphertext`, read by one function.
        for (name, text) in [("get", &get), ("local_tcp", &local), ("share", &share), ("refusal", &refusal), ("reply", &reply)] {
            assert_eq!(text.matches("FRAME_REFUSAL").count(), 0, "{name}.rs does not frame a refusal itself");
            assert_eq!(text.matches("FRAME_CONFIRMATION").count(), 0, "{name}.rs does not frame a confirmation itself");
        }
        assert_eq!(codec.matches("FRAME_CONFIRMATION").count(), 3, "the constant, seal_confirmation and confirmation_ciphertext");
        assert!(codec.contains("pub fn seal_confirmation(index: u64, ciphertext: Ciphertext) -> Sealed"));
        assert!(reply.contains("codec::seal_confirmation(index, ciphertext)") && reply.contains("seal_reply("));
        assert_eq!(codec.matches("FRAME_REFUSAL").count(), 3, "the constant, seal_refusal and refusal_ciphertext");
        assert!(codec.contains("pub fn seal_refusal(index: u64, ciphertext: Ciphertext) -> Sealed"));
        assert!(refusal.contains("codec::seal_refusal(index, ciphertext)") && refusal.contains("seal_reply("));
        // `--local`: `Msg::Refused` is built once, as the argument of the sealing send.
        assert_eq!(local.matches("Msg::Refused { reason:").count(), 1, "built in one place: the recipient's refusal");
        assert!(local.contains("wire.send(&Msg::Refused { reason: refusal.reason().to_owned() })"));
        // The sender reads a reply only through the key-checked opener.
        assert_eq!(share.matches("replies.read(&data)").count(), 1, "the in-loop read");
        assert_eq!(share.matches("opener.read(&data)").count(), 1, "and the wait after it, both the key-checked opener");
    }

    // The checker must be able to see a leak.

    fn text_frame(v: Value) -> dc_tap::Frame {
        (false, v.to_string().into_bytes())
    }

    fn metadata_frame_with(extra: Option<(&str, Value)>) -> dc_tap::Frame {
        let cipher = crate::crypto::StreamCipher::new(PASSWORD, 3);
        let mut v = crate::p2p::sender_adapter::single_payload_metadata_frame(
            &crate::p2p::sender_adapter::single_payload_extra("text", None, "00ff"),
            serde_json::to_value(cipher.metadata()).unwrap(),
            1,
            0,
        );
        if let Some((key, value)) = extra {
            v[key] = value;
        }
        text_frame(v)
    }

    fn leak_is_caught(frames: Vec<dc_tap::Frame>) -> bool {
        std::panic::catch_unwind(|| assert_nothing_derived_from_the_password(&frames, PASSWORD, "x")).is_err()
    }

    #[test]
    fn the_data_channel_check_passes_a_clean_metadata_frame_and_fails_on_an_empty_tap() {
        assert!(!leak_is_caught(vec![metadata_frame_with(None), (true, vec![1, 2, 3])]));
        assert!(leak_is_caught(vec![]), "an empty tap proves nothing");
    }

    #[test]
    fn the_data_channel_check_sees_the_proof_the_password_and_the_key_in_any_spelling() {
        let hex = crate::crypto::sha256_hex(PASSWORD);
        assert!(leak_is_caught(vec![metadata_frame_with(Some(("pp", json!(hex.clone()))))]), "the proof, a field");
        assert!(leak_is_caught(vec![metadata_frame_with(Some(("pp", json!(hex.to_uppercase()))))]), "the proof, upper case");
        assert!(leak_is_caught(vec![metadata_frame_with(Some(("mimeType", json!(PASSWORD))))]), "the password");
        assert!(leak_is_caught(vec![metadata_frame_with(None), (true, Sha256::digest(PASSWORD.as_bytes()).to_vec())]), "the raw proof, binary");

        let frame = metadata_frame_with(None);
        let (salt, iterations) = announced_salts(std::slice::from_ref(&frame)).remove(0);
        assert_eq!(announced_salts(&[frame.clone(), frame.clone()]).len(), 1, "a salt announced twice is derived once");
        let key = crate::crypto::derive_key(PASSWORD, &salt, iterations);
        let hex_key = key.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert!(leak_is_caught(vec![frame.clone(), (true, [&[9u8, 9][..], &key[..]].concat())]), "the key, raw");
        assert!(leak_is_caught(vec![frame.clone(), (true, hex_key.clone().into_bytes())]), "the key, hex");
        assert!(leak_is_caught(vec![frame.clone(), (true, hex_key.to_uppercase().into_bytes())]), "the key, upper-case hex");
        assert!(
            leak_is_caught(vec![frame, (false, base64::engine::general_purpose::STANDARD.encode(key).into_bytes())]),
            "the key, base64"
        );
    }

    #[test]
    fn the_data_channel_check_catches_every_spelling_it_lists_whole_and_in_halves() {
        let frame = metadata_frame_with(None);
        let (salt, iterations) = announced_salts(std::slice::from_ref(&frame)).remove(0);
        let key = crate::crypto::derive_key(PASSWORD, &salt, iterations);
        let listed = forbidden_on_the_channel(std::slice::from_ref(&frame), PASSWORD);
        // A list that silently shrank would prove less: name the spellings it must hold.
        let names: Vec<&str> = listed.iter().map(|(n, _)| n.as_str()).collect();
        for expected in [
            "the password",
            "the password in hex",
            "the password in upper-case hex",
            "the password in base64",
            "the password in unpadded base64",
            "the password in URL-safe base64",
            "the password in unpadded URL-safe base64",
            "the password, its first half",
            "the password proof in hex",
            "the password proof in upper-case hex",
            "the password proof as raw bytes",
            "the password proof (raw bytes) in base64",
            "the password proof (raw bytes) in unpadded base64",
            "the password proof (raw bytes) in URL-safe base64",
            "the password proof (raw bytes) in unpadded URL-safe base64",
            "the password proof (hex string) in base64",
            "the password proof (hex string) in unpadded base64",
            "the password proof (hex string) in URL-safe base64",
            "the password proof (hex string) in unpadded URL-safe base64",
            "the password proof in hex, its last half",
            "the password proof as raw bytes, its first half",
            "the derived key, raw",
            "the derived key in hex",
            "the derived key in upper-case hex",
            "the derived key in base64",
            "the derived key in unpadded base64",
            "the derived key in URL-safe base64",
            "the derived key in unpadded URL-safe base64",
            "the derived key in hex, its last half",
        ] {
            assert!(names.contains(&expected), "the list lacks: {expected}");
        }
        assert!(listed.iter().any(|(_, b)| *b == key.to_vec()), "the key itself is searched");
        for (name, needle) in &listed {
            let hidden_in_binary = [&[7u8, 7, 7][..], needle, &[8u8, 8][..]].concat();
            assert!(leak_is_caught(vec![frame.clone(), (true, hidden_in_binary.clone())]), "{name}: in a binary frame");
            assert!(leak_is_caught(vec![frame.clone(), (false, hidden_in_binary)]), "{name}: in a text frame");
        }
        // the very spellings the leader's mutations used: a base64 proof / password in a text field
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let proof_raw = Sha256::digest(PASSWORD.as_bytes());
        assert!(leak_is_caught(vec![metadata_frame_with(Some(("mimeType", json!(b64(&proof_raw)))))]), "proof base64 in mimeType");
        assert!(leak_is_caught(vec![metadata_frame_with(Some(("mimeType", json!(b64(PASSWORD.as_bytes())))))]), "password base64 in mimeType");
        let truncated = &b64(&proof_raw)[..24];
        assert!(leak_is_caught(vec![metadata_frame_with(Some(("mimeType", json!(truncated))))]), "a truncated base64 proof");
        // and a value that merely looks alike is not a leak
        assert!(!leak_is_caught(vec![metadata_frame_with(Some(("mimeType", json!("application/octet-stream"))))]));
    }

    #[test]
    fn the_clear_frame_list_sees_an_extra_key_an_extra_frame_and_a_reordering() {
        let single = vec![owned(&SINGLE_PAYLOAD_KEYS)];
        assert_clear_frames_are(&[metadata_frame_with(None), (true, vec![0])], &single, "ok");
        let result = std::panic::catch_unwind(|| assert_clear_frames_are(&[metadata_frame_with(Some(("pp", json!("x"))))], &single, "x"));
        assert!(result.is_err(), "an extra key");
        let result = std::panic::catch_unwind(|| {
            assert_clear_frames_are(&[metadata_frame_with(None), text_frame(json!({"type": "check"}))], &[owned(&SINGLE_PAYLOAD_KEYS)], "x")
        });
        assert!(result.is_err(), "an extra frame under a new name");
        let two = vec![owned(&SYNC_HANDSHAKE_KEYS), owned(&SYNC_ANSWER_KEYS)];
        let swapped = [
            text_frame(json!({"type": 1, "streamEncryptionMetadata": 1})),
            text_frame(json!({"type": 1, "streamEncryptionMetadata": 1, "transferMode": 1, "contentType": 1})),
        ];
        let result = std::panic::catch_unwind(|| assert_clear_frames_are(&swapped, &two, "x"));
        assert!(result.is_err(), "the order of frames");
    }

    // ── the tap and the exact list must be able to see a leak ────────────

    fn sig(socket: &str, event: &str, args: Vec<Value>) -> Signal {
        Signal { socket: socket.to_owned(), event: event.to_owned(), args }
    }

    fn leaking(payload: Value) -> Vec<Signal> {
        vec![sig("s", "p2p:complete", vec![payload])]
    }

    #[test]
    #[should_panic(expected = "a SHA-256 of the content appeared in p2p:complete")]
    fn the_tap_sees_a_content_hash_in_hex() {
        let mut forbidden = Forbidden::default();
        forbidden.digest_of("the content", b"body");
        assert_clean(&leaking(json!({"role": "x", "checksum": crate::crypto::sha256_bytes(b"body")})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "a SHA-256 of the content appeared in p2p:complete")]
    fn the_tap_sees_half_a_content_hash() {
        let mut forbidden = Forbidden::default();
        forbidden.digest_of("the content", b"body");
        assert_clean(&leaking(json!({"h": crate::crypto::sha256_bytes(b"body")[..32]})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "a SHA-256 of the content appeared in p2p:complete")]
    fn the_tap_sees_a_content_hash_in_base64() {
        let mut forbidden = Forbidden::default();
        forbidden.digest_of("the content", b"body");
        let b64 = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"body"));
        assert_clean(&leaking(json!({"role": "x", "checksum": b64})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "a SHA-256 of sync:the total size appeared in p2p:complete")]
    fn the_tap_sees_the_sync_digest_of_the_total() {
        let mut forbidden = Forbidden::default();
        forbidden.size("the total size", 5098);
        assert_clean(&leaking(json!({"role": "x", "checksum": crate::crypto::sha256_hex("sync:5098")})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "the total size (5098) appeared in p2p:complete")]
    fn the_tap_sees_a_size_as_a_number_nested_anywhere() {
        let mut forbidden = Forbidden::default();
        forbidden.size("the total size", 5098);
        assert_clean(&leaking(json!({"role": "x", "extra": [{"n": 5098}]})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "the total size (5098) appeared in p2p:complete")]
    fn the_tap_sees_a_size_as_a_decimal_string() {
        let mut forbidden = Forbidden::default();
        forbidden.size("the total size", 5098);
        assert_clean(&leaking(json!({"role": "x", "extra": "5098"})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "the total size (5098) appeared in p2p:complete")]
    fn the_tap_sees_a_size_written_with_a_unit() {
        let mut forbidden = Forbidden::default();
        forbidden.size("the total size", 5098);
        assert_clean(&leaking(json!({"note": "5098 bytes"})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "the file count (2) appeared in p2p:complete")]
    fn the_tap_sees_a_count_as_a_number_nested_anywhere() {
        let mut forbidden = Forbidden::default();
        forbidden.count("the file count", 2);
        assert_clean(&leaking(json!({"role": "x", "extra": [{"files": 2}]})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "the file count (2) appeared in p2p:complete")]
    fn the_tap_sees_a_count_as_a_whole_string() {
        let mut forbidden = Forbidden::default();
        forbidden.count("the file count", 2);
        assert_clean(&leaking(json!({"role": "x", "n": "2"})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "the file count (2) appeared in p2p:complete")]
    fn the_tap_sees_a_count_written_with_a_word() {
        let mut forbidden = Forbidden::default();
        forbidden.count("the file count", 2);
        assert_clean(&leaking(json!({"note": "2 files"})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "a SHA-256 of sync:the file count appeared in p2p:complete")]
    fn the_tap_sees_the_sync_digest_of_a_count() {
        let mut forbidden = Forbidden::default();
        forbidden.count("the file count", 2);
        assert_clean(&leaking(json!({"role": "x", "checksum": crate::crypto::sha256_hex("sync:2")})), &forbidden);
    }

    /// The false positive: a proof is 64 random hex characters, and one that starts
    /// with a `2` (or `2` and a letter) is not the count. Every first two characters,
    /// so the test does not depend on the run.
    #[test]
    fn a_random_hex_proof_is_never_mistaken_for_a_small_count() {
        let mut forbidden = Forbidden::default();
        forbidden.count("the file count", 2);
        for first in "0123456789abcdef".chars() {
            for second in "0123456789abcdef".chars() {
                let proof = format!("{first}{second}{}", "b3".repeat(31));
                let join = vec![sig("s", JOIN_EVENT, vec![json!({"sessionId": "k7m9xq", "role": "sender", "proof": proof})])];
                assert_clean(&join, &forbidden);
            }
        }
        // Other values that begin with the digit but are not the count.
        assert_clean(&leaking(json!({"a": "2a", "b": "22", "c": "20 ", "d": "x2", "e": 20, "f": "a=2", "g": null, "h": true})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "a file name appeared in p2p:complete")]
    fn the_tap_sees_a_name() {
        let mut forbidden = Forbidden::default();
        forbidden.text("a file name", "secret-name.txt");
        assert_clean(&leaking(json!({"role": "x", "name": "secret-name.txt"})), &forbidden);
    }

    #[test]
    #[should_panic(expected = "a file name appeared in p2p:integrity")]
    fn the_tap_reads_the_second_argument_of_an_unknown_event() {
        let mut forbidden = Forbidden::default();
        forbidden.text("a file name", "secret-name.txt");
        assert_clean(&[sig("s", "p2p:integrity", vec![json!({}), json!({"n": "secret-name.txt"})])], &forbidden);
    }

    #[test]
    fn the_tap_passes_a_message_that_carries_only_the_role_and_sdp_digits() {
        let mut forbidden = Forbidden::default();
        forbidden.size("the total size", 5098);
        forbidden.text("a file name", "secret-name.txt");
        // 50980 and "a=5098x" contain the digits but are not the number.
        let signals = vec![
            sig("s", "p2p:complete", vec![json!({"role": "sender"})]),
            sig("s", "p2p:offer", vec![json!({"sdp": {"sdp": "a=5098x", "n": 50980, "t": true}})]),
        ];
        assert_clean(&signals, &forbidden);
    }

    fn the_expected_run() -> Vec<Signal> {
        let mut out = Vec::new();
        for (socket, list) in [("a", expected_sender()), ("b", expected_recipient())] {
            for (event, args) in list {
                // An SDP text stands in for the ANY marker.
                let args = args.iter().map(|v| serde_json::from_str(&v.to_string().replace(ANY, "v=0")).unwrap()).collect();
                out.push(sig(socket, event, args));
            }
        }
        out
    }

    fn progress_signal(args: Value) -> Signal {
        sig("b", "p2p:progress", vec![args])
    }

    #[test]
    fn the_progress_check_keeps_the_first_event_and_drops_the_throttled_rest() {
        let role = json!({"role": "recipient"});
        let mut run = the_expected_run();
        run.insert(run.len() - 1, progress_signal(role.clone()));
        run.insert(run.len() - 1, progress_signal(role));
        let kept = without_repeated_progress(run, Duration::from_secs(2));
        assert_eq!(kept.iter().filter(|s| s.event == "p2p:progress").count(), 1);
        assert_exact(&kept, expected_sender(), expected_recipient());
    }

    #[test]
    #[should_panic(expected = "the recipient must tell core data is flowing")]
    fn the_progress_check_rejects_a_recipient_that_never_says_so() {
        let run: Vec<Signal> = the_expected_run().into_iter().filter(|s| s.event != "p2p:progress").collect();
        without_repeated_progress(run, Duration::from_secs(1));
    }

    #[test]
    #[should_panic(expected = "the throttle is one a second")]
    fn the_progress_check_rejects_more_than_one_a_second() {
        let mut run = the_expected_run();
        run.insert(run.len() - 1, progress_signal(json!({"role": "recipient"})));
        without_repeated_progress(run, Duration::from_millis(900));
    }

    #[test]
    #[should_panic(expected = "progress carries the role and nothing else")]
    fn the_progress_check_rejects_a_count_in_the_payload() {
        let mut run = the_expected_run();
        run.insert(run.len() - 1, progress_signal(json!({"role": "recipient", "chunkIndex": 5})));
        without_repeated_progress(run, Duration::from_secs(5));
    }

    #[test]
    fn the_exact_list_accepts_the_expected_run() {
        assert_exact(&the_expected_run(), expected_sender(), expected_recipient());
    }

    #[test]
    #[should_panic(expected = "the sender sent something other than expected")]
    fn the_exact_list_rejects_an_extra_message() {
        let mut run = the_expected_run();
        run.insert(2, sig("a", "p2p:metadata", vec![json!({"h": "abc"})]));
        assert_exact(&run, expected_sender(), expected_recipient());
    }

    #[test]
    #[should_panic(expected = "the sender sent something other than expected")]
    fn the_exact_list_rejects_an_unknown_event_name() {
        let mut run = the_expected_run();
        run.insert(0, sig("a", "p2p:integrity", vec![json!({"checksum": "x"})]));
        assert_exact(&run, expected_sender(), expected_recipient());
    }

    #[test]
    #[should_panic(expected = "the recipient sent something other than expected")]
    fn the_exact_list_rejects_an_extra_key() {
        let mut run = the_expected_run();
        let last = run.len() - 1;
        run[last].args = vec![json!({"role": "recipient", "checksum": "x"})];
        assert_exact(&run, expected_sender(), expected_recipient());
    }

    #[test]
    #[should_panic(expected = "the recipient sent something other than expected")]
    fn the_exact_list_rejects_an_extra_argument() {
        let mut run = the_expected_run();
        let last = run.len() - 1;
        run[last].args.push(json!({"size": 5098}));
        assert_exact(&run, expected_sender(), expected_recipient());
    }

    #[test]
    #[should_panic(expected = "the sender sent something other than expected")]
    fn the_exact_list_rejects_a_non_string_where_a_string_is_expected() {
        let mut run = the_expected_run();
        run[1].args = vec![json!({"sdp": {"type": "offer", "sdp": 5098}})];
        assert_exact(&run, expected_sender(), expected_recipient());
    }

    #[test]
    #[should_panic(expected = "exactly two peers spoke, both joined")]
    fn the_exact_list_rejects_a_socket_that_never_joined() {
        let mut run = the_expected_run();
        run.insert(0, sig("raw", "p2p:integrity", vec![json!({"checksum": "x"})]));
        assert_exact(&run, expected_sender(), expected_recipient());
    }

    // ── task 296: a missing -o is made before the first request, on every path ──

    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_file_lands_in_an_output_folder_that_did_not_exist() {
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let file = src.path().join("note.txt");
        std::fs::write(&file, SECRET_BODY).unwrap();
        let dest = tempfile::tempdir().unwrap();
        let missing = dest.path().join("new/deeper");
        let run = run_tapped(relay(), "file", file.to_str().unwrap(), Some(missing.to_str().unwrap().to_owned())).await;
        assert_eq!(std::fs::read(missing.join("note.txt")).unwrap(), SECRET_BODY);
        assert_eq!(confirmation_frames(&run.frames).len(), 1, "one confirmation");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_folder_lands_in_an_output_folder_that_did_not_exist() {
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        let shared = src.path().join("proj");
        std::fs::create_dir(&shared).unwrap();
        std::fs::write(shared.join("a.txt"), SECRET_BODY).unwrap();
        let dest = tempfile::tempdir().unwrap();
        let missing = dest.path().join("new");
        let run = run_tapped(relay(), "zip", shared.to_str().unwrap(), Some(missing.to_str().unwrap().to_owned())).await;
        assert_eq!(std::fs::read(missing.join("proj/a.txt")).unwrap(), SECRET_BODY);
        assert_eq!(confirmation_frames(&run.frames).len(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_sync_into_a_missing_two_level_output_folder_still_works() {
        let src = tempfile::Builder::new().prefix("src-").tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), SECRET_BODY).unwrap();
        let dest = tempfile::tempdir().unwrap();
        let missing = dest.path().join("new/deeper");
        let _ = run_tapped(relay(), "sync", src.path().to_str().unwrap(), Some(missing.to_str().unwrap().to_owned())).await;
        let mut found = Vec::new();
        fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() { walk(&p, found) } else { found.push(p.file_name().unwrap().to_string_lossy().into_owned()) }
            }
        }
        walk(&missing, &mut found);
        assert_eq!(found, ["a.txt"], "synced, and the write check left nothing");
    }

}

// ── 7. The `--local` recipient, through the embedded relay (task 103) ───────
//
// `--local` has no core: the sender hosts the relay. The sender's own entry
// point also starts mDNS, which a unit test must not do, so the sender half is
// built here from the same production pieces, minus the broadcast. The
// recipient is the real `get::run_local` with a direct address (no discovery).
// A third socket joins the relay's room and records every frame it relays.

mod local_relay {
    use std::time::Duration;

    use serde_json::{json, Value};

    use super::{recorder, PASSWORD, SECRET_BODY, SECRET_NAME};
    use crate::commands::get::{self, ExtractOpts};
    use crate::commands::{p2p_stages, sync_flow, sync_tcp};
    use crate::crypto::{sha256_bytes, sha256_hex, STREAM_CHUNK_SIZE};
    use nullseal_p2p_control::control::P2PControl;
    use nullseal_p2p_control::transport::SocketIoTransport;
    use nullseal_socketio::transport::TungsteniteWs;

    /// Poll `cond` every 50 ms, at most `tries` times; true once it held.
    async fn wait_until(cond: &mut dyn FnMut() -> bool, tries: u32) -> bool {
        for _ in 0..tries {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    /// A bind hook that records it was called and announces the port unchanged.
    fn recording_bind(bound: &std::sync::atomic::AtomicBool) -> impl FnOnce(u16) -> std::future::Ready<u16> + '_ {
        move |port| {
            bound.store(true, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(port)
        }
    }

    #[tokio::test]
    async fn wait_until_polls_until_the_condition_holds_and_gives_up_when_it_never_does() {
        let mut calls = 0;
        assert!(wait_until(&mut || { calls += 1; calls == 3 }, 5).await);
        assert_eq!(calls, 3);
        assert!(!wait_until(&mut || false, 2).await);
    }

    #[tokio::test]
    async fn the_recording_bind_hook_records_the_call_and_passes_the_port_through() {
        let bound = std::sync::atomic::AtomicBool::new(false);
        assert_eq!(recording_bind(&bound)(4321).await, 4321);
        assert!(bound.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A third peer in the relay's room (a socket that joins the relay is sent
    /// every relayed message). It joins through the typed API and reads every
    /// typed channel the relay can fill: the relay forwards a fixed list of
    /// events and nothing else.
    struct Tap {
        control: P2PControl<SocketIoTransport>,
    }

    impl Tap {
        async fn join(addr: std::net::SocketAddr) -> Tap {
            Tap { control: join(addr, "observer").await }
        }

        /// What peers said (the relay's own announcements are not read), sorted by event name.
        fn said(&mut self) -> Vec<(String, Vec<Value>)> {
            let e = &mut self.control.events;
            let mut said: Vec<(String, Vec<Value>)> = Vec::new();
            for (name, channel) in [
                ("p2p:offer", &mut e.offer),
                ("p2p:answer", &mut e.answer),
                ("p2p:ice", &mut e.ice),
                ("p2p:metadata", &mut e.metadata),
                ("p2p:progress", &mut e.progress),
                ("p2p:complete", &mut e.complete),
                ("p2p:ack", &mut e.ack),
                ("p2p:request", &mut e.request),
                ("p2p:dc-status", &mut e.dc_status),
            ] {
                while let Ok(payload) = channel.try_recv() {
                    said.push((name.to_owned(), vec![payload]));
                }
            }
            said.sort_by(|a, b| a.0.cmp(&b.0));
            said
        }

        /// The relay announces `deleted` after the last thing a peer says.
        async fn wait_for_deleted(&mut self) {
            tokio::time::timeout(Duration::from_secs(30), self.control.events.deleted.recv()).await.unwrap().unwrap();
        }
    }

    async fn join(addr: std::net::SocketAddr, role: &str) -> P2PControl<SocketIoTransport> {
        let ws = TungsteniteWs::connect(&format!("ws://{addr}/socket.io/?EIO=4&transport=websocket")).await.unwrap();
        let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
        let control = P2PControl::new(transport, evts);
        control.join("local", role, None).unwrap();
        control
    }

    /// The real `--local` recipient on its own thread and runtime. The sender
    /// half here derives keys (seconds of CPU in a debug build); on one shared
    /// thread that starves the relay's connection to the sender past the engine
    /// ping timeout, which a loaded machine makes likely. Production runs the two
    /// in different processes.
    fn recipient_on_its_own_thread(addr: std::net::SocketAddr, dest: String) -> impl std::future::Future<Output = anyhow::Result<()>> {
        recipient_with_password_on_its_own_thread(addr, dest, PASSWORD.to_owned())
    }

    fn assert_nothing_content_derived(said: &[(String, Vec<Value>)], secrets: &[(&str, String)]) {
        let text = json!(said).to_string();
        for (what, needle) in secrets {
            assert!(!text.contains(needle.as_str()), "{what} appeared on the relay: {text}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_sync_recipient_says_complete_with_only_its_role() {
        let (addr, _relay) = crate::local_server::start("127.0.0.1").await.unwrap();
        let mut tap = Tap::join(addr).await;

        let src = tempfile::Builder::new().prefix("NULLSEAL-CANARY-local-folder-").tempdir().unwrap();
        let body = SECRET_BODY.repeat(3);
        std::fs::write(src.path().join("NULLSEAL-CANARY-local-name.txt"), &body).unwrap();
        let source = src.path().canonicalize().unwrap();
        let folder = source.file_name().unwrap().to_owned();
        let dest = tempfile::tempdir().unwrap();
        let (files, _) = sync_flow::scan_source(&source, &[]).unwrap();

        // The sender half of `run_sync_local`, from the same building blocks, minus mDNS.
        let mut control = join(addr, "sender").await;
        control.events.joined.recv().await.unwrap();
        let sender = async {
            assert!(p2p_stages::await_ready(&mut control.events, true, None).await.unwrap());
            let listener = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            control.metadata(&sync_tcp::announce("127.0.0.1", port)).unwrap();
            let mut wire = sync_tcp::accept_data(listener, PASSWORD).await.unwrap();
            let summary = sync_flow::run_sender(&mut wire, &source, files, STREAM_CHUNK_SIZE).await;
            wire.shutdown().await;
            summary.unwrap();
            let seen = tokio::time::timeout(Duration::from_secs(30), control.events.complete.recv()).await.unwrap().unwrap();
            control.delete().unwrap(); // ends the recipient's wait for `deleted` at once
            (seen, port)
        };
        let recipient = recipient_on_its_own_thread(addr, dest.path().to_str().unwrap().to_owned());

        let ((seen_by_sender, port), got) = tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(sender, recipient) }).await.unwrap();
        got.unwrap();
        assert_eq!(seen_by_sender, json!({"role": "recipient"}));
        assert_eq!(std::fs::read(dest.path().join(&folder).join("NULLSEAL-CANARY-local-name.txt")).unwrap(), body);

        // The tap hears the last relayed frame a moment after the peers finish.
        tap.wait_for_deleted().await;
        let said = tap.said();
        assert_eq!(
            said,
            vec![
                ("p2p:complete".to_owned(), vec![json!({"role": "recipient"})]),
                ("p2p:metadata".to_owned(), vec![json!({"type": sync_tcp::ANNOUNCE_KIND, "transferMode": "sync", "contentType": "sync", "host": "127.0.0.1", "port": port})]),
            ]
        );
        let folder_name = folder.to_str().unwrap().to_owned();
        assert_nothing_content_derived(&said, &[
            ("the plaintext", String::from_utf8(SECRET_BODY.to_vec()).unwrap()),
            ("a file name", "NULLSEAL-CANARY-local-name".to_owned()),
            ("the folder name", folder_name),
            ("a digest of the content", sha256_bytes(&body)),
            ("a digest of sync:<bytes>", sha256_hex(&format!("sync:{}", body.len()))),
        ]);
    }

    /// What a tapped `--local` single-payload transfer left on the two sockets
    /// the CLI uses: every event the relay RECEIVED from the two peers (signalling,
    /// as sent, with its payload) and the TCP data connection (both directions,
    /// byte for byte).
    struct LocalRun {
        /// `(role, event, payload)` the relay received, in arrival order, without
        /// the observer's own `join` and `delete` (the test's third peer).
        heard: Vec<(String, String, Value)>,
        /// The relay's `both-ready` as the observer saw it.
        ready: Value,
        proxy_port: u16,
        up: Vec<u8>,
        down: Vec<u8>,
        sent: anyhow::Result<()>,
        got: anyhow::Result<()>,
    }

    impl LocalRun {
        /// What one role said to the relay, as `(event, payload)`.
        fn said_by(&self, role: &str) -> Vec<(&str, &Value)> {
            self.heard.iter().filter(|(r, _, _)| r == role).map(|(_, e, p)| (e.as_str(), p)).collect()
        }
    }

    /// A tapped transfer of `body` as `name`, the recipient holding `recipient_password`.
    /// The sender half is the real `share::serve_local_payload` (everything
    /// `run_local_with_excludes` does after its relay is up), the recipient is the
    /// real `get::run_local`, the relay records what it receives, and the data
    /// connection goes through a recording proxy. `expect_complete`: wait for the
    /// recipient's `complete` to reach the relay before the test ends the session.
    async fn tapped_local_transfer(name: &str, body: &[u8], recipient_password: &str, dest: &std::path::Path, expect_complete: bool) -> LocalRun {
        tapped_local_transfer_as(name, "application/octet-stream", body, recipient_password, dest, expect_complete).await
    }

    /// [`tapped_local_transfer`] with the `mimeType` the sender declares (a folder share's is `archive::FOLDER_MIME`).
    async fn tapped_local_transfer_as(name: &str, mime: &str, body: &[u8], recipient_password: &str, dest: &std::path::Path, expect_complete: bool) -> LocalRun {
        use crate::commands::local_tcp;

        let (addr, _relay, received) = crate::local_server::start_recording("127.0.0.1").await.unwrap();
        let mut tap = Tap::join(addr).await;
        // The relay does not acknowledge an observer's join (only a sender or a recipient is told
        // `joined`), and it is handled on its own task: a sender and a recipient that join at once
        // can be both-ready before the observer is in the room, and then it is never told. Wait
        // until the relay has heard the join. On the relay's task there is no `await` between recording
        // the join and entering the room, but this test runs on several threads, so the window is not
        // closed, only far shorter than the sender's round trip.
        assert!(wait_until(&mut || received.lock().unwrap().iter().any(|(role, event, _)| role == "observer" && event == "p2p:join"), 200).await, "the relay heard the observer join");

        let mut control = join(addr, "sender").await;
        control.events.joined.recv().await.unwrap();
        let (tap_made, tap_ready) = tokio::sync::oneshot::channel();
        let sender = async {
            let job = local_tcp::SendJob {
                bytes: body,
                content_type: "file",
                file_metadata: Some(json!({"filename": name, "mimeType": mime, "size": body.len(), "extension": ".txt"})),
            };
            // The sender binds its data listener itself (after the version
            // check); the recording proxy goes in front of it and its port is
            // the one announced.
            let sent = crate::commands::share::serve_local_payload(&mut control, "127.0.0.1", PASSWORD, &job, |bound_port| async move {
                let data_tap = local_tcp::tap::tapped(format!("127.0.0.1:{bound_port}")).await;
                let proxy_port: u16 = data_tap.addr.rsplit(':').next().unwrap().parse().unwrap();
                let _ = tap_made.send(data_tap);
                proxy_port
            })
            .await;
            let data_tap = tap_ready.await.expect("the sender announced a port, so the tap exists");
            let proxy_port: u16 = data_tap.addr.rsplit(':').next().unwrap().parse().unwrap();
            if expect_complete {
                // The recipient says `complete` after it has written the file.
                wait_until(&mut || received.lock().unwrap().iter().any(|(r, e, _)| r == "recipient" && e == "p2p:complete"), 200).await;
            }
            data_tap.settle().await;
            (proxy_port, data_tap.up(), data_tap.down(), sent)
        };
        let recipient = recipient_with_password_on_its_own_thread(addr, dest.to_str().unwrap().to_owned(), recipient_password.to_owned());

        let ((proxy_port, up, down, sent), got) = tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(sender, recipient) }).await.unwrap();
        // The observer (not a CLI peer) ends the session: the recipient waits for `deleted`.
        tap.control.delete().unwrap();
        tap.wait_for_deleted().await;
        let ready = tap.control.events.both_ready.try_recv().expect("the observer heard both-ready");
        let heard = received.lock().unwrap().iter().filter(|(role, _, _)| role != "observer").cloned().collect();
        LocalRun { heard, ready, proxy_port, up, down, sent, got }
    }

    /// The real recipient with a given password (see `recipient_on_its_own_thread`).
    fn recipient_with_password_on_its_own_thread(addr: std::net::SocketAddr, dest: String, password: String) -> impl std::future::Future<Output = anyhow::Result<()>> {
        let (done, result) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let printed = std::sync::Mutex::new(Vec::new());
            let mut log = recorder(&printed);
            let outcome = runtime.block_on(get::run_local(password, Some(dest), Some(addr.to_string()), ExtractOpts::default(), &mut log));
            let _ = done.send(outcome);
        });
        async { result.await.unwrap() }
    }

    /// Nothing derived from the content, and not the password, is on either socket.
    fn assert_both_sockets_clean(run: &LocalRun, body: &[u8], secrets: &[(&str, Vec<u8>)]) {
        let signalling = json!({"heard": run.heard, "ready": run.ready}).to_string();
        let digest = sha256_bytes(body);
        let digest_raw: Vec<u8> = (0..digest.len()).step_by(2).map(|i| u8::from_str_radix(&digest[i..i + 2], 16).unwrap()).collect();
        let size = body.len();
        let mut needles: Vec<(String, Vec<u8>)> = secrets.iter().map(|(what, n)| (what.to_string(), n.clone())).collect();
        needles.extend([
            ("the SHA-256 in hex".to_owned(), digest.clone().into_bytes()),
            ("the SHA-256 as raw bytes".to_owned(), digest_raw),
            ("the plaintext size in decimal".to_owned(), size.to_string().into_bytes()),
            ("the plaintext size as 8 bytes".to_owned(), (size as u64).to_be_bytes().to_vec()),
        ]);
        for (what, needle) in &needles {
            assert!(!signalling.as_bytes().windows(needle.len()).any(|w| w == &needle[..]), "{what} appeared on the relay: {signalling}");
            for (direction, bytes) in [("recipient to sender", &run.up), ("sender to recipient", &run.down)] {
                assert!(!crate::commands::local_tcp::tap::contains(bytes, needle), "{what} appeared on the data connection ({direction})");
            }
        }
        crate::commands::local_tcp::tap::assert_only_the_handshake_is_unsealed("recipient to sender", &run.up);
        crate::commands::local_tcp::tap::assert_only_the_handshake_is_unsealed("sender to recipient", &run.down);
    }

    /// 1,234,567 bytes of canary content: a size no port number or counter is
    /// likely to spell.
    fn canary_body() -> Vec<u8> {
        SECRET_BODY.iter().copied().cycle().take(1_234_567).collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_single_payload_transfer_puts_nothing_but_the_handshake_in_the_clear_on_either_socket() {
        let dest = tempfile::tempdir().unwrap();
        let body = canary_body();
        let run = tapped_local_transfer(SECRET_NAME, &body, PASSWORD, dest.path(), true).await;
        run.sent.as_ref().unwrap();
        run.got.as_ref().unwrap();
        assert_eq!(std::fs::read(dest.path().join(SECRET_NAME)).unwrap(), body, "the file arrived");

        // Signalling: the exact set of events the relay RECEIVED, per role.
        // The recipient: its join (with the transport marker) and its complete.
        assert_eq!(
            run.said_by("recipient"),
            [
                ("p2p:join", &json!({"sessionId": "local", "role": "recipient", "localData": {"transport": "tcp", "version": 2}})),
                ("p2p:complete", &json!({"role": "recipient"})),
            ]
        );
        // The sender: its join, the data-port announcement (an address and
        // nothing else) and its complete.
        assert_eq!(
            run.said_by("sender"),
            [
                ("p2p:join", &json!({"sessionId": "local", "role": "sender"})),
                ("p2p:metadata", &json!({"type": "localTcp", "host": "127.0.0.1", "port": run.proxy_port})),
                ("p2p:complete", &json!({"role": "sender"})),
            ]
        );
        assert_eq!(run.heard.len(), 5, "nobody else said anything");
        assert_eq!(run.ready["recipientLocalData"], json!({"transport": "tcp", "version": 2}));

        assert_both_sockets_clean(&run, &body, &[
            ("the file name", SECRET_NAME.as_bytes().to_vec()),
            ("the content", SECRET_BODY[..16].to_vec()),
            ("the password", PASSWORD.as_bytes().to_vec()),
            ("the password's digest", sha256_hex(PASSWORD).into_bytes()),
        ]);
    }

    /// The data listener is bound only once a recipient has joined and passed the
    /// version check: for one that fails it, nothing is bound and no port is
    /// announced, so strays cannot queue up on a port nobody will serve.
    #[tokio::test]
    async fn a_sender_binds_no_data_listener_for_a_recipient_that_fails_the_version_check() {
        let (addr, _relay) = crate::local_server::start("127.0.0.1").await.unwrap();
        let mut control = join(addr, "sender").await;
        control.events.joined.recv().await.unwrap();
        // The control crate's own join carries no marker: a recipient that does not speak the TCP transport.
        let _old_recipient = join(addr, "recipient").await;
        let job = crate::commands::local_tcp::SendJob { bytes: b"abc", content_type: "text", file_metadata: None };
        let bound = std::sync::atomic::AtomicBool::new(false);
        let outcome = crate::commands::share::serve_local_payload(&mut control, "127.0.0.1", PASSWORD, &job, recording_bind(&bound)).await;
        assert_eq!(outcome.unwrap_err().to_string(), crate::commands::local_tcp::OLD_RECIPIENT);
        assert!(!bound.load(std::sync::atomic::Ordering::SeqCst), "no listener was bound before the version check passed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_recipient_refuses_a_name_a_sender_offers_and_writes_nothing() {
        // Task 158 fix pass 1: the real sender now refuses such a name before it
        // binds anything, so the recipient is driven by `serve_local_payload`
        // directly (no send-side check): a hostile sender. The recipient
        // refuses each name, with the reason, and its output folder stays empty.
        // Task 160: and it tells the sender, who ends with the sentence instead of
        // "Transfer complete"; the refusal crosses the data connection sealed.
        for (name, reason) in [("nul.txt", "reserved Windows device name"), ("a:b.txt", "windows drive prefix"), ("what?.txt", "character Windows")] {
            let dest = tempfile::tempdir().unwrap();
            let run = tapped_local_transfer(name, b"offered", PASSWORD, dest.path(), false).await;
            let err = run.got.as_ref().unwrap_err().to_string();
            assert!(err.contains("Refused the received file name") && err.contains(reason), "{name:?}: {err}");
            assert!(err.ends_with("Nothing was written."), "{name:?}: {err}");
            assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "{name:?}: nothing was written");

            let sent = run.sent.as_ref().unwrap_err().to_string();
            assert!(sent.starts_with("The recipient refused this transfer") && sent.contains(reason), "{name:?}: {sent}");
            assert!(sent.contains("Nothing was saved.") && !sent.contains("Transfer complete"), "{name:?}: {sent}");
            assert_eq!(run.said_by("sender").len(), 2, "{name:?}: the sender said join and the announcement, no complete");
            assert!(run.said_by("recipient").iter().all(|(event, _)| *event != "p2p:complete"), "{name:?}: no complete either");

            // The refusal is on the data connection, sealed: neither the reason nor the name,
            // and only the two hellos are in the clear, in both directions.
            for (what, needle) in [("the reason", reason.as_bytes()), ("the file name", name.as_bytes())] {
                for (direction, bytes) in [("recipient to sender", &run.up), ("sender to recipient", &run.down)] {
                    assert!(!crate::commands::local_tcp::tap::contains(bytes, needle), "{name:?}: {what} is readable on the data connection ({direction})");
                }
            }
            crate::commands::local_tcp::tap::assert_only_the_handshake_is_unsealed("recipient to sender", &run.up);
            crate::commands::local_tcp::tap::assert_only_the_handshake_is_unsealed("sender to recipient", &run.down);
        }
    }

    /// A name the recipient accepts but cannot save (task 296: a missing output folder is made now, so
    /// the failure is an extraction the check cannot see, a regular file named like the folder inside
    /// `-o`): the recipient reports the error, nothing was refused, and (task 166) the sender is NOT
    /// told "complete": the sealed `Done` means "saved", so it ends unconfirmed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_recipient_that_accepts_the_name_but_cannot_write_reports_the_io_error() {
        let work = tempfile::tempdir().unwrap();
        let zip = packed_proj(work.path());
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("proj"), b"x").unwrap();
        let run = tapped_local_transfer_as("proj.zip", crate::archive::FOLDER_MIME, &zip, PASSWORD, out.path(), false).await;
        let got = run.got.as_ref().unwrap_err().to_string();
        assert!(!got.contains("Refused the received file name"), "{got}");
        assert!(got.contains("The received archive was kept at"), "the extraction was refused after the zip was saved: {got}");
        assert_eq!(run.sent.as_ref().unwrap_err().to_string(), crate::commands::local_tcp::unconfirmed_error());
        assert_eq!(std::fs::read(out.path().join("proj")).unwrap(), b"x");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_recipient_refuses_a_zip_folder_name_and_tells_the_sender() {
        let dest = tempfile::tempdir().unwrap();
        let run = tapped_local_transfer_as(".hidden-folder.zip", crate::archive::FOLDER_MIME, b"PK-offered", PASSWORD, dest.path(), false).await;
        let reason = "a folder whose name starts with a dot is refused";
        assert!(run.got.as_ref().unwrap_err().to_string().contains(reason));
        assert_eq!(run.sent.as_ref().unwrap_err().to_string(), crate::transfer::engine::peer_refused_sentence(reason));
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0, "nothing extracted, no archive kept");
        for bytes in [&run.up, &run.down] {
            assert!(!crate::commands::local_tcp::tap::contains(bytes, reason.as_bytes()));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_single_payload_transfer_with_a_wrong_password_leaks_nothing_on_either_socket() {
        let dest = tempfile::tempdir().unwrap();
        let body = canary_body();
        let wrong = "not-the-password-0000";
        let run = tapped_local_transfer(SECRET_NAME, &body, wrong, dest.path(), false).await;
        assert!(run.sent.as_ref().unwrap_err().to_string().starts_with("Wrong password"));
        assert!(run.got.as_ref().unwrap_err().to_string().starts_with("Wrong password"));
        assert!(!dest.path().join(SECRET_NAME).exists(), "nothing was written");

        // The relay heard the two joins and the announcement, and no completion.
        assert_eq!(run.said_by("recipient").iter().map(|(e, _)| *e).collect::<Vec<_>>(), ["p2p:join"]);
        assert_eq!(run.said_by("sender").iter().map(|(e, _)| *e).collect::<Vec<_>>(), ["p2p:join", "p2p:metadata"]);

        assert_both_sockets_clean(&run, &body, &[
            ("the file name", SECRET_NAME.as_bytes().to_vec()),
            ("the content", SECRET_BODY[..16].to_vec()),
            ("the password", PASSWORD.as_bytes().to_vec()),
            ("the wrong password", wrong.as_bytes().to_vec()),
        ]);
    }

    // ── task 296: a missing -o is made before the first request, on --local ──

    /// The zip bytes of a folder `proj` (readme.txt) as a folder share sends them.
    fn packed_proj(work: &std::path::Path) -> Vec<u8> {
        let folder = work.join("proj");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("readme.txt"), b"read me").unwrap();
        let zip = work.join("fixture.zip");
        crate::archive::pack(&folder, &zip).unwrap();
        std::fs::read(&zip).unwrap()
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_file_lands_in_an_output_folder_that_did_not_exist() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("new/deeper");
        let run = tapped_local_transfer("note.txt", b"offered", PASSWORD, &missing, true).await;
        run.got.as_ref().unwrap();
        run.sent.as_ref().unwrap();
        assert_eq!(std::fs::read(missing.join("note.txt")).unwrap(), b"offered");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_local_folder_lands_in_an_output_folder_that_did_not_exist() {
        let work = tempfile::tempdir().unwrap();
        let zip = packed_proj(work.path());
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("new");
        let run = tapped_local_transfer_as("proj.zip", crate::archive::FOLDER_MIME, &zip, PASSWORD, &missing, true).await;
        run.got.as_ref().unwrap();
        assert_eq!(std::fs::read(missing.join("proj/readme.txt")).unwrap(), b"read me");
    }
}

// ── Task 140: the tap itself, and the resume path, are tested ───────────────

#[test]
#[should_panic(expected = "appeared in plaintext in frame 1 (13 bytes)")]
fn the_wire_tap_fails_loudly_when_a_marker_is_in_a_frame() {
    // A tap that never fails proves nothing: show it does fail on a leak.
    assert_absent(&[vec![1, 2, 3], b"xx-CANARY-xxx".to_vec()], b"CANARY", "the marker");
}

#[test]
fn the_wire_tap_passes_frames_without_the_marker_and_an_empty_capture() {
    assert_absent(&[vec![1, 2, 3], b"nothing to see".to_vec()], b"CANARY", "the marker");
    assert_absent(&[], b"CANARY", "the marker");
}

#[test]
fn a_resumed_single_payload_is_sealed_under_the_nonce_of_each_chunks_own_index() {
    use crate::crypto::StreamDecryptor;
    let payload: Vec<u8> = (0..(STREAM_CHUNK_SIZE * 3 + 100)).map(|i| (i % 251) as u8).collect();
    let cipher = StreamCipher::new(PASSWORD, payload.len() as u64);
    let meta = cipher.metadata();
    let total_chunks = meta.total_chunks as u64;
    assert_eq!(total_chunks, 4);

    let mut adapter = SenderAdapter::new(
        SenderEngine::new(total_chunks, 256),
        RealCipher(cipher),
        CaptureTransport::default(),
        &payload,
        STREAM_CHUNK_SIZE,
        total_chunks,
        json!({ "contentType": "file" }),
    );
    adapter.start(2); // a resume: chunks 2 and 3 only
    let wire = std::mem::take(adapter.transport_mut());
    assert_eq!(wire.text.len(), 1);

    let mut decryptor = StreamDecryptor::from_metadata(&meta, PASSWORD).unwrap();
    let chunk_frames: Vec<&Vec<u8>> = wire.binary.iter().filter(|f| f[0] == 0x01).collect();
    assert_eq!(chunk_frames.len(), 2);
    for (frame, index) in chunk_frames.iter().zip([2u64, 3]) {
        assert_eq!(u64::from_be_bytes(frame[1..9].try_into().unwrap()), index);
        let plain = decryptor.decrypt_chunk_at(&frame[9..], index).unwrap();
        let start = index as usize * STREAM_CHUNK_SIZE;
        let end = (start + STREAM_CHUNK_SIZE).min(payload.len());
        assert_eq!(plain, payload[start..end], "chunk {index} must decrypt under its own nonce");
    }
    // A decryptor that is told the wrong index cannot open the frame.
    let first = chunk_frames[0];
    assert!(decryptor.decrypt_chunk_at(&first[9..], 3).is_err());
}

mod tapped_wire {
    use anyhow::Result;

    use super::{TappedWire, PASSWORD};
    use crate::commands::sync_flow::{Sealer, Wire};
    use crate::transfer::protocol::{Frame, MAX_FRAME_BYTES};

    /// A wire whose two channels the test holds the other ends of.
    fn wire() -> (
        TappedWire,
        tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        Sealer,
    ) {
        let mut own = Sealer::new(PASSWORD);
        let mut peer = Sealer::new(PASSWORD);
        let unsealer = own.unsealer_for(&peer.metadata(), PASSWORD).unwrap();
        peer.bind(&own.metadata()).unwrap();
        let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel();
        let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel();
        let wire = TappedWire {
            unsealer,
            sealer: own,
            sent: Default::default(),
            tx: out_tx,
            rx: in_rx,
        };
        (wire, out_rx, in_tx, peer)
    }

    fn text(result: Result<Frame>) -> String {
        format!("{:#}", result.unwrap_err())
    }

    #[tokio::test]
    async fn a_frame_sent_on_the_wire_is_tapped_sealed_and_delivered() {
        let (mut wire, mut out_rx, _in_tx, _peer) = wire();
        wire.send(&Frame::Chunk(vec![1, 2, 3])).await.unwrap();
        let tapped = wire.sent.lock().unwrap().clone();
        assert_eq!(tapped.len(), 1);
        assert_eq!(out_rx.recv().await.unwrap(), tapped[0], "the tap holds exactly what was delivered");
        // The first sealed frame carries the session echo: the peer's salt and base IV (task 187).
        assert_eq!(tapped[0].len(), 8 + (2 + 24 + 2 + 16) + 5 + 3 + 16, "index, echo, frame header, payload, GCM tag");
    }

    #[tokio::test]
    async fn sending_to_a_closed_wire_fails_and_the_tap_still_saw_the_bytes() {
        let (mut wire, out_rx, _in_tx, _peer) = wire();
        drop(out_rx);
        let err = wire.send(&Frame::Chunk(vec![1])).await.unwrap_err();
        assert_eq!(err.to_string(), "tapped wire closed");
        assert_eq!(wire.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn sending_a_frame_over_the_size_limit_is_refused_before_anything_is_sealed() {
        let (mut wire, _out_rx, _in_tx, _peer) = wire();
        let err = wire.send(&Frame::Chunk(vec![0u8; MAX_FRAME_BYTES + 1])).await.unwrap_err();
        assert!(err.to_string().starts_with("frame payload too large: "), "{err}");
        assert!(wire.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn receiving_unseals_and_decodes_and_refuses_garbage_at_each_layer() {
        let (mut wire, _out_rx, in_tx, mut peer) = wire();
        // A well-formed sealed frame from the peer arrives intact.
        let frame = crate::transfer::protocol::encode_frame(&Frame::Chunk(vec![9, 9])).unwrap();
        in_tx.send(peer.seal(&frame).unwrap().into_bytes()).unwrap();
        assert_eq!(wire.recv().await.unwrap(), Frame::Chunk(vec![9, 9]));

        // Too short to carry an index.
        in_tx.send(vec![1, 2, 3]).unwrap();
        assert_eq!(text(wire.recv().await), "sealed transfer frame is truncated");

        // Sealed correctly, but not a frame of this protocol (unknown tag 9).
        in_tx.send(peer.seal(&[9, 0, 0, 0, 0]).unwrap().into_bytes()).unwrap();
        assert_eq!(text(wire.recv().await), "unknown frame tag 9");
    }

    #[tokio::test]
    async fn receiving_from_a_closed_wire_fails() {
        let (mut wire, _out_rx, in_tx, _peer) = wire();
        drop(in_tx);
        assert_eq!(text(wire.recv().await), "tapped wire closed");
    }
}

// ── 3d. `--sync --local` over TCP: the hello is the only clear message, four key fields (task 187) ──

mod sync_tcp_hello {
    use super::*;
    use std::time::Duration;
    use crate::commands::sync_tcp::{self, recorded};
    use crate::commands::sync_flow::{run_receiver, run_sender, scan_source, SyncOptions};

    /// Split a recorded half into its length-prefixed messages.
    fn messages(mut bytes: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        while bytes.len() >= 4 {
            let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
            out.push(&bytes[4..4 + len]);
            bytes = &bytes[4 + len..];
        }
        assert!(bytes.is_empty(), "the half ends on a message boundary");
        out
    }

    /// One real session through a recording relay: both halves, byte for byte. The hello of each is
    /// exactly the four key fields and its labels, everything after it is sealed (the file name,
    /// folder name and content, canaries all, appear nowhere), and each half's second message is the
    /// first sealed frame at index 0.
    #[tokio::test]
    async fn on_the_sync_tcp_wire_each_hello_is_exactly_four_key_fields_and_the_rest_is_sealed() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("canary-folder");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join(SECRET_NAME), SECRET_BODY).unwrap();
        let out = tmp.path().join("out");
        let listener = sync_tcp::bind_data_listener("127.0.0.1").await.unwrap();
        let (relay_addr, relayed) = recorded::relay(listener.local_addr().unwrap().to_string()).await;
        let (files, _) = scan_source(&src, &[]).unwrap();
        let send = async {
            let mut wire = sync_tcp::accept_data(listener, PASSWORD).await.unwrap();
            let r = run_sender(&mut wire, &src, files, 16 * 1024).await;
            wire.shutdown().await;
            r
        };
        let recv = async {
            let mut wire = sync_tcp::connect_data(&relay_addr, PASSWORD).await.unwrap();
            let r = run_receiver(&mut wire, &out, SyncOptions::default()).await;
            wire.shutdown().await;
            r
        };
        let (sent, got) = tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(send, recv) }).await.unwrap();
        sent.unwrap();
        got.unwrap();
        let halves = relayed.await.unwrap();
        for (label, half) in [("sender", &halves.from_listener), ("recipient", &halves.from_connector)] {
            let msgs = messages(half);
            assert!(msgs.len() > 2, "{label}: the hello and sealed frames");
            let hello: serde_json::Value = serde_json::from_slice(msgs[0]).unwrap();
            assert_eq!(sorted_keys(&hello), ["magic", "streamEncryptionMetadata", "version"], "{label}");
            assert_eq!(sorted_keys(&hello["streamEncryptionMetadata"]), SYNC_HELLO_KEYS, "{label}");
            for (n, frame) in msgs[1..].iter().enumerate() {
                assert_eq!(frame[..8], (n as u64).to_be_bytes(), "{label}: frame {n} is sealed and counted");
                assert!(serde_json::from_slice::<serde_json::Value>(frame).is_err(), "{label}: frame {n} parses as JSON");
            }
            for (what, needle) in [("content", SECRET_BODY), ("name", SECRET_NAME.as_bytes()), ("folder", b"canary-folder".as_slice())] {
                assert!(!contains_bytes(half, needle), "{label}: the file {what} is in the clear");
            }
        }
    }
}
