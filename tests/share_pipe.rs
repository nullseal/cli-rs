//! The real `nullseal` binary, `share --pipe` (task 299): stdout is the link and then the owner
//! code, nothing else, and stderr is empty. A fake core runs on 127.0.0.1 (HTTP for the upload and
//! the P2P session, a Socket.IO namespace that answers the sender's join and then stays silent);
//! only 127.0.0.1 is contacted.

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::process::{Output, Stdio};
use std::time::Duration;

use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, Command};

const PASSWORD: &str = "a long enough password";
const SITE: &str = "https://site.test";
/// The address `build.rs` compiled into the binary, if any; this file is built with the same values.
const BUILT_IN_SITE: Option<&str> = option_env!("CLI_APPS_USER_URL");

/// A fake core. `share_url` is what the upload answer calls its URL.
async fn core(share_url: &'static str) -> SocketAddr {
    use socketioxide::extract::{Data, SocketRef};
    use socketioxide::SocketIo;

    let (layer, io) = SocketIo::new_layer();
    io.ns("/p2p", |socket: SocketRef| async move {
        socket.on("p2p:join", |socket: SocketRef, Data(_): Data<Value>| async move {
            let _ = socket.emit("p2p:joined", &json!({"state": "JOINED", "generation": 0, "lastChunkOffset": 0}));
        });
    });
    let app = Router::new()
        .route(
            "/shares",
            post(move |Json(body): Json<Value>| async move {
                let id = body["shareId"].as_str().unwrap().to_owned();
                Json(json!({
                    "shareId": id,
                    "shareUrl": if share_url.is_empty() { Value::Null } else { json!(format!("{share_url}/{id}")) },
                    "ownerCode": format!("{id}@ownersecret"),
                    "expiresAt": "2099-01-01T00:00:00Z"
                }))
            }),
        )
        .route(
            "/p2p/sessions",
            post(|Json(body): Json<Value>| async move {
                let (id, seg) = if body["mode"] == "sync" { ("k7m9xq", "sync") } else { ("k7m9xq", "p2p") };
                Json(json!({
                    "sessionId": id,
                    "shareUrl": format!("https://core.test/{seg}/{id}"),
                    "expiresAt": "2099-01-01T00:00:00Z",
                    "status": "WAITING"
                }))
            }),
        )
        .route("/p2p/ice-servers", get(|| async { Json(json!([])) }))
        .layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(axum::serve(listener, app).into_future());
    addr
}

/// `site`: the runtime site address; `None` removes it (the CLI then uses the built-in one, else
/// core's origin).
fn command(core: SocketAddr, site: Option<&str>, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nullseal"));
    command
        .args(args)
        .env("CLI_APPS_CORE_URL", format!("http://{core}"))
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .env_remove("CLI_APPS_USER_URL")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    if let Some(site) = site {
        command.env("CLI_APPS_USER_URL", site);
    }
    command
}

async fn run(core: SocketAddr, site: Option<&str>, args: &[&str]) -> Output {
    tokio::time::timeout(Duration::from_secs(120), command(core, site, args).output())
        .await
        .expect("nullseal finished within 120 s")
        .unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// stdout is the link under the built-in address, then the owner code, and nothing else.
fn assert_built_in_link(stdout: &str, built_in: &str) {
    let base = built_in.trim_end_matches('/');
    let first = stdout.lines().next().unwrap_or_default();
    let id = first.strip_prefix(&format!("{base}/s/")).expect("the link is built from the built-in address");
    assert!(!id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()), "{stdout:?}");
    assert_eq!(stdout, format!("{base}/s/{id}\n{id}@ownersecret\n"));
}

/// A sender that keeps waiting: its first stdout line, read while it still runs, then everything
/// else both streams carry once it is stopped.
async fn first_line_then_stop(core: SocketAddr, site: Option<&str>, args: &[&str]) -> (String, String, String) {
    let mut child: Child = command(core, site, args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = child.stderr.take().unwrap();
    let mut first = String::new();
    tokio::time::timeout(Duration::from_secs(60), stdout.read_line(&mut first))
        .await
        .expect("the sender printed its line while it waits")
        .unwrap();
    // It is still waiting for a recipient: it has not exited.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(child.try_wait().unwrap().is_none(), "the sender is still waiting");
    child.kill().await.unwrap();
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).await.unwrap();
    let mut error = String::new();
    stderr.read_to_string(&mut error).await.unwrap();
    // Under --pipe neither stream carries the password.
    assert!(!first.contains(PASSWORD) && !rest.contains(PASSWORD) && !error.contains(PASSWORD));
    (first, rest, error)
}

fn share_args<'a>(content: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["share", content, "-p", PASSWORD, "--pipe"];
    args.extend_from_slice(extra);
    args
}

#[tokio::test]
async fn an_upload_prints_the_link_then_the_owner_code_and_stderr_is_empty() {
    let core = core("https://core.test/s").await;
    let o = run(core, Some(SITE), &share_args("hello", &[])).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let stdout = out(&o);
    let lines: Vec<&str> = stdout.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 2, "{stdout:?}");
    let id = lines[0].trim_end().strip_prefix("https://site.test/s/").expect("the link is built from the site address");
    assert_eq!(id.len(), id.trim_matches(|c: char| !c.is_ascii_alphanumeric()).len(), "{stdout:?}");
    assert!(!id.contains('-'), "an ID is never written with a dash: {stdout:?}");
    assert_eq!(stdout, format!("{SITE}/s/{id}\n{id}@ownersecret\n"));
    assert_eq!(err(&o), "", "stderr is empty");
    assert!(!stdout.contains(PASSWORD) && !err(&o).contains(PASSWORD), "the password is never printed");
}

#[tokio::test]
async fn an_upload_with_no_runtime_site_address_links_to_the_built_in_one_or_cores_origin() {
    let core = core("https://core.test/s").await;
    let o = run(core, None, &share_args("hello", &[])).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let stdout = out(&o);
    assert_eq!(err(&o), "");
    // Two kinds of build: with an address compiled in, "no site address known" cannot happen.
    if let Some(built_in) = BUILT_IN_SITE {
        assert_built_in_link(&stdout, built_in);
        return;
    }
    let first = stdout.lines().next().unwrap();
    assert!(first.starts_with("https://core.test/s/"), "{stdout:?}");
    assert_eq!(stdout.lines().count(), 2);
}

#[tokio::test]
async fn an_upload_that_core_answers_no_url_for_prints_the_built_in_link_or_the_bare_id() {
    // Core answers no URL. With no site address known, no link can be built.
    let core = core("").await;
    let o = run(core, None, &share_args("hello", &[])).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let stdout = out(&o);
    assert_eq!(err(&o), "");
    // Two kinds of build: with an address compiled in there is always a link.
    if let Some(built_in) = BUILT_IN_SITE {
        assert_built_in_link(&stdout, built_in);
        return;
    }
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout:?}");
    assert!(!lines[0].is_empty() && !lines[0].contains('/') && !lines[0].contains(':'), "the bare ID: {stdout:?}");
    assert_eq!(lines[1], format!("{}@ownersecret", lines[0]));
    assert!(stdout.ends_with('\n'));
}

#[tokio::test]
async fn an_upload_survives_a_closed_stdout_and_still_exits_zero() {
    // The reader of stdout is gone before the program writes (what `| head -1` does when it has
    // had its line): the share exists, so the run still ends 0 and nothing panics.
    let core = core("https://core.test/s").await;
    let mut child = command(core, Some(SITE), &share_args("hello", &[])).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    drop(child.stdout.take());
    let mut stderr = child.stderr.take().unwrap();
    let status = tokio::time::timeout(Duration::from_secs(120), child.wait()).await.expect("exits").unwrap();
    let mut error = String::new();
    stderr.read_to_string(&mut error).await.unwrap();
    assert_eq!(status.code(), Some(0), "{error}");
    assert!(!error.contains("panicked"), "{error}");
    assert_eq!(error, "", "stderr is empty");
}

#[tokio::test]
async fn a_p2p_share_prints_one_line_at_once_and_then_waits() {
    let core = core("https://core.test/s").await;
    let (first, rest, error) = first_line_then_stop(core, Some(SITE), &share_args("hello", &["--p2p"])).await;
    assert_eq!(first, format!("{SITE}/p2p/k7m9xq\n"));
    assert_eq!(rest, "", "no second line: a P2P session has no owner code");
    assert_eq!(error, "", "stderr is empty");
}

#[tokio::test]
async fn a_p2p_sync_share_prints_the_sync_link_and_nothing_else() {
    let dir = tempfile::Builder::new().prefix("shared").tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
    let core = core("https://core.test/s").await;
    let (first, rest, error) = first_line_then_stop(core, Some(SITE), &share_args(dir.path().to_str().unwrap(), &["--sync", "--p2p"])).await;
    assert_eq!(first, format!("{SITE}/sync/k7m9xq\n"));
    assert_eq!(rest, "");
    assert_eq!(error, "");
}

#[tokio::test]
async fn a_local_share_prints_its_address_at_once_and_then_waits() {
    let core = core("https://core.test/s").await;
    let (first, rest, error) = first_line_then_stop(core, None, &share_args("hello", &["--local", "-a", "127.0.0.1"])).await;
    let addr = first.strip_suffix('\n').expect("the line ends with a newline");
    let (ip, port) = addr.rsplit_once(':').expect("<ip>:<port>");
    assert_eq!(ip, "127.0.0.1");
    assert!(port.parse::<u16>().unwrap() > 0, "{first:?}");
    assert_eq!(rest, "");
    assert_eq!(error, "");
}

#[tokio::test]
async fn a_local_sync_share_prints_its_address_and_nothing_else() {
    let dir = tempfile::Builder::new().prefix("shared").tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
    let core = core("https://core.test/s").await;
    let args = share_args(dir.path().to_str().unwrap(), &["--sync", "--local", "-a", "127.0.0.1"]);
    let (first, rest, error) = first_line_then_stop(core, None, &args).await;
    let addr = first.strip_suffix('\n').expect("the line ends with a newline");
    assert!(addr.starts_with("127.0.0.1:") && addr.rsplit_once(':').unwrap().1.parse::<u16>().is_ok(), "{first:?}");
    assert_eq!(rest, "");
    assert_eq!(error, "");
    assert!(!first.contains(PASSWORD));
}

// ── without --pipe: the box on stderr, stdout empty ──────────────────────────

#[tokio::test]
async fn without_pipe_an_upload_keeps_its_box_on_stderr_and_stdout_stays_empty() {
    let core = core("https://core.test/s").await;
    let o = run(core, Some(SITE), &["share", "hello", "-p", PASSWORD]).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert_eq!(out(&o), "");
    let stderr = err(&o);
    assert!(stderr.contains("Share created successfully") && stderr.contains("Owner") && stderr.contains("QR Code:"), "{stderr}");
    assert!(!stderr.contains(PASSWORD));
}

#[tokio::test]
async fn without_pipe_a_p2p_share_keeps_its_box_on_stderr_and_stdout_stays_empty() {
    let core = core("https://core.test/s").await;
    let mut child = command(core, Some(SITE), &["share", "hello", "-p", PASSWORD, "--p2p"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut seen = String::new();
    loop {
        let line = tokio::time::timeout(Duration::from_secs(60), lines.next_line()).await.expect("a line").unwrap().expect("still running");
        seen.push_str(&line);
        if line.contains("Waiting for recipient") {
            break;
        }
    }
    child.kill().await.unwrap();
    let mut stdout = String::new();
    child.stdout.take().unwrap().read_to_string(&mut stdout).await.unwrap();
    assert!(seen.contains("P2P session created") && seen.contains("QR Code:"), "{seen}");
    assert_eq!(stdout, "");
}

#[tokio::test]
async fn without_pipe_a_local_share_keeps_its_box_on_stderr_and_stdout_stays_empty() {
    let core = core("https://core.test/s").await;
    let mut child = command(core, None, &["share", "hello", "-p", PASSWORD, "--local", "-a", "127.0.0.1"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut seen = String::new();
    loop {
        let line = tokio::time::timeout(Duration::from_secs(60), lines.next_line()).await.expect("a line").unwrap().expect("still running");
        seen.push_str(&line);
        if line.contains("Waiting for recipient") {
            break;
        }
    }
    child.kill().await.unwrap();
    let mut stdout = String::new();
    child.stdout.take().unwrap().read_to_string(&mut stdout).await.unwrap();
    assert!(seen.contains("Local share ready") && seen.contains("get --local"), "{seen}");
    assert_eq!(stdout, "");
}

// ── a failure under --pipe still prints nothing on stdout (green before and after) ─

#[tokio::test]
async fn a_failed_upload_under_pipe_prints_nothing_on_stdout_and_exits_non_zero() {
    // Nothing listens on 127.0.0.1:1: the create request is refused.
    let nowhere: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let o = run(nowhere, Some(SITE), &share_args("hello", &[])).await;
    assert_ne!(o.status.code(), Some(0));
    assert_eq!(out(&o), "");
}
