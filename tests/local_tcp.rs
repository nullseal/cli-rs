//! The real `nullseal` binary, `share --local` and `get --local` against each
//! other on 127.0.0.1 (task 128).
//!
//! A single-payload local transfer moves its data over one plain TCP connection:
//! no ICE, no UDP. These tests run both real processes with `--verbose`, check the
//! bytes and that neither prints an `ICE` line, and exercise the two update
//! sentences against a peer of the 0.17.1 kind (one that sends no join marker, one
//! that offers WebRTC). Only 127.0.0.1 is contacted.

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;

use nullseal_p2p_control::control::P2PControl;
use nullseal_p2p_control::transport::SocketIoTransport;
use nullseal_socketio::transport::TungsteniteWs;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const PASSWORD: &str = "local-tcp-binary-pw";

fn base_command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nullseal"));
    command
        .args(args)
        // Everything here is on 127.0.0.1: never go through a developer's proxy.
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

/// Drop the ANSI colour codes the share box carries.
fn plain(line: &str) -> String {
    let mut out = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A running `share --local`: its address (read off the share box) and, once it
/// exits, everything it printed.
struct Share {
    child: Child,
    address: String,
    rest: tokio::task::JoinHandle<String>,
}

impl Share {
    async fn start(args: &[&str]) -> Share {
        let mut command = base_command(args);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut head = String::new();
        let address = loop {
            let line = tokio::time::timeout(Duration::from_secs(60), lines.next_line())
                .await
                .expect("the sender printed its address")
                .unwrap()
                .expect("the sender is still running");
            let line = plain(&line);
            head.push_str(&line);
            head.push('\n');
            if let Some(found) = line.split("get --local -a ").nth(1) {
                break found.split_whitespace().next().unwrap().to_owned();
            }
        };
        let rest = tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                head.push_str(&plain(&line));
                head.push('\n');
            }
            head
        });
        Share { child, address, rest }
    }

    /// Wait for the sender to exit; its exit code and everything it printed.
    async fn finish(mut self) -> (Option<i32>, String) {
        let status = tokio::time::timeout(Duration::from_secs(120), self.child.wait())
            .await
            .expect("the sender exits")
            .unwrap();
        (status.code(), self.rest.await.unwrap())
    }
}

/// Run `get --local` against `address` to its end.
async fn get(address: &str, extra: &[&str]) -> (Option<i32>, String, String) {
    let mut args = vec!["get", "--local", "-a", address];
    args.extend_from_slice(extra);
    let out = tokio::time::timeout(Duration::from_secs(120), base_command(&args).output())
        .await
        .expect("the recipient exits")
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 253) as u8).collect()
}

#[tokio::test]
async fn a_text_transfer_runs_over_tcp_and_neither_side_prints_an_ice_line() {
    let sender = Share::start(&["--verbose", "share", "hello over plain tcp", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).await;
    let (code, stdout, stderr) = get(&sender.address, &["--verbose", "-p", PASSWORD]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout.trim_end(), "hello over plain tcp");

    let (sender_code, sender_out) = sender.finish().await;
    assert_eq!(sender_code, Some(0), "{sender_out}");
    for (who, output) in [("sender", &sender_out), ("recipient", &stderr)] {
        assert!(!output.contains("ICE"), "{who} printed an ICE line:\n{output}");
        assert!(!output.contains("candidate") && !output.contains("DataChannel"), "{who}:\n{output}");
    }
    assert!(sender_out.contains("data listener on 127.0.0.1:") && sender_out.contains("(plain TCP)"), "{sender_out}");
    assert!(stderr.contains("data connection to 127.0.0.1:") && stderr.contains("(plain TCP)"), "{stderr}");
    // The line the e2e suite's tripwire (3.2.4) reads: type, size, resume point.
    assert!(stderr.contains("metadata received (text, 20 B, resume from chunk 0)"), "{stderr}");
}

#[tokio::test]
async fn a_file_arrives_byte_for_byte_with_its_name_in_the_output_directory() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("report.bin");
    let bytes = payload(3 * 1024 * 1024 + 17);
    std::fs::write(&input, &bytes).unwrap();
    let out_dir = dir.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();

    let sender = Share::start(&["share", input.to_str().unwrap(), "--file", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).await;
    let (code, _, stderr) = get(&sender.address, &["-p", PASSWORD, "-o", out_dir.to_str().unwrap()]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(std::fs::read(out_dir.join("report.bin")).unwrap(), bytes);
    assert_eq!(sender.finish().await.0, Some(0));
}

/// Task 296 (inventory row 120): `-o` does not exist, two levels deep. The recipient makes it, the
/// file arrives, and both ends exit 0 (the sender gets its `Done`).
#[tokio::test]
async fn a_file_arrives_in_an_output_folder_that_did_not_exist() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("report.bin");
    let bytes = payload(64 * 1024 + 5);
    std::fs::write(&input, &bytes).unwrap();
    let out_dir = dir.path().join("new/deeper");

    let sender = Share::start(&["share", input.to_str().unwrap(), "--file", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).await;
    let (code, _, stderr) = get(&sender.address, &["-p", PASSWORD, "-o", out_dir.to_str().unwrap()]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(std::fs::read(out_dir.join("report.bin")).unwrap(), bytes);
    let (sender_code, sender_out) = sender.finish().await;
    assert_eq!(sender_code, Some(0), "{sender_out}");
}

#[tokio::test]
async fn a_file_whose_name_the_recipient_would_refuse_is_refused_by_the_sender_before_any_listener() {
    // Tasks 144 and 158: a backslash (or a colon, a device name, ...) is a legal file
    // name on Unix, so a user can try to send one; the recipient would refuse it and
    // the sender would say "Transfer complete". The sender runs the receive rule
    // first: it exits 1 with a sentence, and never prints the share box (so it
    // bound nothing and announced nothing).
    let dir = tempfile::tempdir().unwrap();
    for name in ["a\\b.txt", "x::$DATA.txt", "nul.txt", "notes.txt."] {
        let input = dir.path().join(name);
        std::fs::write(&input, b"offered under a name a recipient refuses").unwrap();
        let out = tokio::time::timeout(
            Duration::from_secs(60),
            base_command(&["share", input.to_str().unwrap(), "--file", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).output(),
        )
        .await
        .expect("a refused name ends the command at once")
        .unwrap();
        let stderr = plain(&String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(1), "{name:?}: {stderr}");
        assert!(stderr.contains("a recipient would refuse it") && stderr.contains("Rename it"), "{name:?}: {stderr}");
        assert!(!stderr.contains("get --local -a"), "{name:?}: no share box, so no listener: {stderr}");
        assert!(out.stdout.is_empty(), "{name:?}");
    }

    // A folder holding such a name inside it: the archive's entries are checked too.
    let folder = dir.path().join("proj");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("nul.txt"), b"x").unwrap();
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        base_command(&["share", folder.to_str().unwrap(), "--zip", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).output(),
    )
    .await
    .expect("a refused folder ends the command at once")
    .unwrap();
    let stderr = plain(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("\"nul.txt\": reserved Windows device name") && stderr.contains("--exclude"), "{stderr}");
    assert!(!stderr.contains("get --local -a"), "{stderr}");
}

#[tokio::test]
async fn a_wrong_password_ends_both_processes_with_exit_one() {
    let sender = Share::start(&["share", "secret words", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).await;
    let (code, stdout, stderr) = get(&sender.address, &["-p", "another-password"]).await;
    assert_eq!(code, Some(1));
    assert!(stderr.contains("Wrong password"), "{stderr}");
    assert!(stdout.is_empty(), "nothing was delivered: {stdout}");
    let (sender_code, sender_out) = sender.finish().await;
    assert_eq!(sender_code, Some(1), "{sender_out}");
    assert!(sender_out.contains("Wrong password"), "{sender_out}");
}

#[tokio::test]
async fn a_sender_stops_at_once_for_a_recipient_without_the_join_marker() {
    let sender = Share::start(&["share", "secret words", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).await;

    // A 0.17.1 recipient joins with `{sessionId, role}` and nothing else.
    let ws = TungsteniteWs::connect(&format!("ws://{}/socket.io/?EIO=4&transport=websocket", sender.address)).await.unwrap();
    let (transport, events) = SocketIoTransport::connect(ws, "p2p").await.unwrap();
    let control = P2PControl::new(transport, events);
    control.join("local", "recipient", None).unwrap();

    let (code, output) = sender.finish().await;
    assert_eq!(code, Some(1), "{output}");
    assert!(
        output.contains("The recipient runs an older nullseal that does not support this local transfer. Update it and try again."),
        "{output}"
    );
    drop(control);
}

/// The relay of a 0.17.1 sender, as far as a recipient can tell: it answers the
/// join and offers WebRTC at once.
async fn old_sender_relay() -> SocketAddr {
    use socketioxide::extract::{Data, SocketRef};
    use socketioxide::SocketIo;

    let (layer, io) = SocketIo::new_layer();
    io.ns("/p2p", |socket: SocketRef| async move {
        socket.on("p2p:join", |socket: SocketRef, Data(_): Data<serde_json::Value>| async move {
            let _ = socket.emit("p2p:joined", &serde_json::json!({"state": "JOINED", "generation": 0, "lastChunkOffset": 0}));
            let _ = socket.emit("p2p:offer", &serde_json::json!({"sdp": {"type": "offer", "sdp": "v=0"}}));
        });
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(axum::serve(listener, axum::Router::new().layer(layer)).into_future());
    addr
}

#[tokio::test]
async fn a_recipient_offered_webrtc_stops_at_once_with_the_update_sentence() {
    let relay = old_sender_relay().await;
    let (code, stdout, stderr) = get(&relay.to_string(), &["-p", PASSWORD]).await;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("The sender runs an older nullseal that does not support this local transfer. Update it and try again."),
        "{stderr}"
    );
    assert!(stdout.is_empty());
}

/// Task 165: the upload share's `NSH1` envelope is for server uploads only. `--local`
/// still seals the raw content: the file the recipient saves is the content itself,
/// byte for byte, and does not start with the envelope's magic.
#[tokio::test]
async fn a_local_transfer_still_carries_the_raw_content_with_no_nsh1_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("raw-local.bin");
    let bytes = payload(70_000);
    assert!(!bytes.starts_with(b"NSH1"), "the content itself must not look like an envelope");
    std::fs::write(&input, &bytes).unwrap();
    let out_dir = dir.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();

    let sender = Share::start(&["share", input.to_str().unwrap(), "--file", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).await;
    let (code, _, stderr) = get(&sender.address, &["-p", PASSWORD, "-o", out_dir.to_str().unwrap()]).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(sender.finish().await.0, Some(0));

    let saved = std::fs::read(out_dir.join("raw-local.bin")).unwrap();
    assert_eq!(saved.len(), bytes.len(), "no header bytes in front of the content");
    assert_eq!(saved, bytes);
    assert!(!saved.starts_with(b"NSH1"));
    assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 1, "one file, nothing else");
}

// ── Task 349: the arguments of `get --local` ─────────────────────────────────

/// A listener on 127.0.0.1 that closes what it accepts, and how often something connected.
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

/// Run `args` to its end with core at a listener, and on Unix in a session of its own, so that
/// there is no terminal to wait at. Also how often something connected to core.
async fn with_counted_core(args: &[&str]) -> (std::process::Output, usize) {
    let (core, connected) = counting_listener().await;
    let mut command = base_command(args);
    command.env("CLI_APPS_CORE_URL", format!("http://{core}"));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    // SAFETY: `setsid` is async-signal-safe and takes nothing; nothing else runs before `exec`.
    unsafe {
        command.pre_exec(|| if setsid() == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let out = tokio::time::timeout(Duration::from_secs(60), command.output())
        .await
        .expect("the recipient exits")
        .unwrap();
    // A connection the child made is waiting to be accepted by now.
    tokio::time::sleep(Duration::from_millis(200)).await;
    (out, connected.load(std::sync::atomic::Ordering::SeqCst))
}

#[tokio::test]
async fn a_link_with_local_is_ignored_with_a_warning_and_core_gets_no_request() {
    let (address, connected) = counting_listener().await;
    let (out, at_core) = with_counted_core(&["get", "s/k7m29xqp4tna", "--local", "-a", &address, "-p", PASSWORD]).await;
    let err = plain(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("Ignoring URL argument — using local transfer."), "{err}");
    assert_eq!(at_core, 0, "core got a request");
    assert_eq!(connected.load(std::sync::atomic::Ordering::SeqCst), 1, "the local flow went to the address: {err}");
}

/// With `--pipe` there is no question: the password is empty, the length check refuses it before
/// any connection, and nothing is written.
#[tokio::test]
async fn pipe_get_local_without_a_password_ends_with_no_question_and_no_connection() {
    let (address, connected) = counting_listener().await;
    let (out, at_core) = with_counted_core(&["--pipe", "get", "--local", "-a", &address]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "", "no question and, with --pipe, no sentence");
    assert!(out.stdout.is_empty());
    assert_eq!((at_core, connected.load(std::sync::atomic::Ordering::SeqCst)), (0, 0));
}
