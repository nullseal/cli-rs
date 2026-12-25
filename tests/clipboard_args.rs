//! `share --clipboard` (task 319) and `get --clipboard` (tasks 320, 321), the real `nullseal` binary.
//!
//! **Nothing here may reach a clipboard: this suite runs on people's own computers.** Core is at
//! a dead port or at a listener of the test's own, on 127.0.0.1. The two options have one name;
//! the command tells them apart. On every system the binary is started with the option only in
//! calls its arguments refuse, without `DISPLAY` and `WAYLAND_DISPLAY`. Only Linux, in `on_linux`
//! at the end, goes further: `get` with it, which Linux refuses before it opens a clipboard, and
//! two fenced calls of `share` with it that the arguments accept. Those are made by one helper,
//! with no Wayland and with either no display at all or a display that names a host, at a listener
//! of the test's own. No other file in `tests/` may name the option; three tests hold these rules.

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
    // `share` with it reads a real clipboard if its refusal breaks: the open stdin must block it first.
    let reads = args.contains(&"share") && args.contains(&"--clipboard") && !args.contains(&"--stdin");
    assert!(!reads, "`share` with the option is started with --stdin only");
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

#[tokio::test]
#[should_panic(expected = "started with --stdin only")]
async fn a_bare_share_with_the_option_is_not_started() {
    refused(&["share", "--clipboard", "-p", "made-up-pw"]).await;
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

/// A call of `share` with the option that the arguments accept is made by one helper, in the module
/// for Linux, and a display is set for no other call. The names are put together here so that this
/// test does not count itself.
#[test]
fn a_share_that_reads_is_started_only_by_the_fenced_helper() {
    let source = std::fs::read_to_string(tests_folder().join("clipboard_args.rs")).unwrap().replace('\r', "");
    let (before, module) = source.split_once("\n#[cfg(target_os = \"linux\")]\nmod on_linux {\n").expect("the module");
    // One start outside the module, the guarded one, and one inside, the fenced one.
    let start = concat!("Command::", "new(");
    assert_eq!((before.matches(start).count(), module.matches(start).count()), (1, 1));
    let sets_display = concat!(".env(\"DISP", "LAY\"");
    assert_eq!((before.matches(sets_display).count(), module.matches(sets_display).count()), (0, 1));
    // The only display that is set names a host, and it comes after all three variables are removed.
    let fenced = concat!(".env(\"DISP", "LAY\", format!(\"127.0.0.1:{number}\"))");
    let removed = concat!("for name in [\"DISP", "LAY\", \"WAYLAND_DISPLAY\", \"WAYLAND_SOCKET\"");
    let at = |part: &str| module.find(part).expect(part);
    assert!(at(removed) < at(fenced));
}

#[cfg(target_os = "linux")]
mod on_linux {
    use super::*;

    extern "C" {
        /// POSIX `setsid(2)`, from the C library that every Unix program links.
        fn setsid() -> i32;
    }

    /// `share --clipboard` as a user would call it, fenced: core at a dead port, no terminal, no
    /// Wayland, and no display at all, or the display `127.0.0.1:N` of the given `N`. So it can
    /// reach no desktop: at most the listener that the caller holds for `N`.
    async fn fenced_share(display: Option<u16>) -> Output {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nullseal"));
        command.args(["share", "--clipboard", "-p", "made-up-pw"]);
        command.env("CLI_APPS_CORE_URL", "http://127.0.0.1:9").env("NO_PROXY", "127.0.0.1").env("no_proxy", "127.0.0.1");
        for name in ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"] {
            command.env_remove(name);
        }
        // Should a broken program connect to the display, it has no cookie of the user's to send.
        command.env("XAUTHORITY", "/dev/null");
        if let Some(number) = display {
            command.env("DISPLAY", format!("127.0.0.1:{number}"));
        }
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // SAFETY: `setsid` is async-signal-safe and takes nothing; nothing else runs before `exec`.
        unsafe {
            command.pre_exec(|| if setsid() == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
        }
        let child = tokio::process::Command::from(command).kill_on_drop(true).spawn().unwrap();
        tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
            .await
            .expect("the call did not end")
            .unwrap()
    }

    /// Exit 1 with `sentence`, nothing read and nothing asked.
    fn assert_ends_unread(out: &Output, sentence: &str) {
        assert_refused(out, sentence);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("Read from the clipboard"), "{stderr}");
        assert!(!stderr.contains("Password"), "{stderr}");
    }

    /// `DISPLAY` is read on Linux: one that names a host is refused, and nothing connects to it.
    #[tokio::test]
    async fn a_display_that_names_a_host_is_refused_and_nothing_connects_to_it() {
        // An X11 display `N` of a host listens on port 6000 + N.
        let (number, listener) = (100..2000u16)
            .find_map(|n| std::net::TcpListener::bind(("127.0.0.1", 6000 + n)).ok().map(|l| (n, l)))
            .expect("a free display number");
        let connected = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = connected.clone();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        // What is accepted is closed at once, so that a program that did connect does not wait.
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let out = fenced_share(Some(number)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_ends_unread(&out, "This display may be on another computer, and its clipboard could cross the network unencrypted.");
        assert_eq!(connected.load(std::sync::atomic::Ordering::SeqCst), 0, "something connected to the display");
    }

    #[tokio::test]
    async fn a_read_with_no_display_at_all_says_that_there_is_no_desktop_session() {
        let out = fenced_share(None).await;
        assert_ends_unread(&out, "There is no desktop session here, so there is no clipboard to read.");
    }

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
