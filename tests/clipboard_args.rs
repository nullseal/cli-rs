//! `share --clipboard` (task 319) and `get --clipboard` (tasks 320, 321), the real `nullseal` binary.
//!
//! **Nothing here may reach a clipboard: this suite runs on people's own computers.** So the
//! binary is started with the option only in calls its arguments refuse, without `DISPLAY` and
//! `WAYLAND_DISPLAY`, with core at a dead port on 127.0.0.1. The two options have one name; the
//! command tells them apart. `get` with it is started only on Linux, which refuses it before it
//! opens a clipboard: `on_linux`, at the end. No other file in `tests/` may name the option; two
//! tests hold these rules.

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

/// Run a refused call. `stdin` stays open and silent: a command that read it first would hang.
async fn refused(args: &[&str]) -> Output {
    // Port 9 (discard) on the loopback: nothing listens there.
    refused_with_core(args, "http://127.0.0.1:9").await
}

async fn refused_with_core(args: &[&str], core: &str) -> Output {
    // However the call is spelled in the source: elsewhere it could write to a real clipboard.
    let writes = args.contains(&GET) && args.contains(&"--clipboard");
    assert!(cfg!(target_os = "linux") || !writes, "`get` with the option is tried on Linux only");
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_nullseal"))
        .args(args)
        .env("CLI_APPS_CORE_URL", core)
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let _open = child.stdin.take();
    tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("the call was not refused before stdin was read")
        .unwrap()
}

fn assert_refused(out: &Output, sentence: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(sentence), "{stderr}");
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn stdin_before_the_command_is_refused_before_stdin_is_read() {
    let out = refused(&["--stdin", "share", "--clipboard", "-p", "made-up-pw"]).await;
    assert_refused(&out, "--clipboard and --stdin are mutually exclusive");
}

/// `--stdin` is passed as well: if the `-t` refusal ever broke, the `--stdin` one would still
/// refuse, or the open stdin would block, before a real clipboard is opened (on a Mac or
/// Windows, removing `DISPLAY` protects nothing).
#[tokio::test]
async fn the_type_aliases_of_the_conflicting_flags_are_refused() {
    for t in ["file", "zip", "sync"] {
        let out = refused(&["--stdin", "share", "--clipboard", "-t", t, "-p", "made-up-pw"]).await;
        assert_refused(&out, "--clipboard shares a text or a password");
    }
}

/// The command that writes to the clipboard, spelled so that this file's own text is not a call of it.
const GET: &str = concat!("g", "et");

/// The files under `dir` that name `option`.
fn naming(option: &str, dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(naming(option, &path));
        } else if String::from_utf8_lossy(&std::fs::read(&path).unwrap()).contains(option) {
            found.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    found
}

fn tests_folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")
}

#[test]
fn no_other_test_file_names_the_option() {
    assert_eq!(naming("--clipboard", &tests_folder()), ["clipboard_args.rs"]);
}

/// On macOS and Windows `get` with the option would write to the clipboard of whoever runs the suite.
#[test]
fn get_is_called_only_in_the_module_for_linux() {
    let source = std::fs::read_to_string(tests_folder().join("clipboard_args.rs")).unwrap().replace('\r', "");
    let (before, module) = source.split_once("\n#[cfg(target_os = \"linux\")]\nmod on_linux {\n").expect("the module");
    for (part, uses) in [(before, false), (module, true)] {
        assert_eq!(part.contains(&format!("\"{GET}\"")), uses);
    }
    // The module is the end of the file: the first line that closes at the margin is the last.
    assert_eq!(module.find("\n}").map(|at| &module[at..]), Some("\n}\n"));
}

#[cfg(target_os = "linux")]
mod on_linux {
    use super::*;

    #[tokio::test]
    async fn get_with_the_option_is_refused_with_no_question_and_no_request() {
        let core = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = core.local_addr().unwrap().to_string();
        for args in [&["get", "s/k7m29xqp4tna", "--clipboard"][..], &["get", "p2p/k7m9xq", "--clipboard"], &["get", "--local", "-a", &address, "--clipboard"]] {
            let out = refused_with_core(args, &format!("http://{address}")).await;
            assert_refused(
                &out,
                "get --clipboard does not work on Linux yet: a copied text is gone when the command ends. Run get without --clipboard to print the text.",
            );
            assert!(!String::from_utf8_lossy(&out.stderr).contains("Password"), "{args:?}");
            let connected = tokio::time::timeout(Duration::from_millis(200), core.accept()).await;
            assert!(connected.is_err(), "{args:?}: something connected");
        }
    }
}
