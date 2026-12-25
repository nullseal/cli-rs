//! A wrong `share` call is refused before the password is asked, and a right one goes on to the
//! transfer (task 337): the real `nullseal` binary. Nothing here names the clipboard option: see `clipboard_args.rs`.
//!
//! Unix only. Should the order break, the binary asks for the password at its terminal, so each
//! call is started in a session of its own: it has no terminal to wait at or to change.
#![cfg(unix)]

use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::time::Duration;

extern "C" {
    /// POSIX `setsid(2)`, from the C library that every Unix program links.
    fn setsid() -> i32;
}

/// Port 9 (discard) on the loopback: nothing listens there.
const DEAD: &str = "http://127.0.0.1:9";

/// A call that ends with exit 1 and `sentence`, with nothing asked and nothing on stdout.
async fn ends_with_no_question(args: &[&str], sentence: &str) {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nullseal"));
    command.args(args).env("CLI_APPS_CORE_URL", DEAD).env("CLI_APPS_USER_URL", DEAD);
    command.env("NO_PROXY", "127.0.0.1").env("no_proxy", "127.0.0.1");
    for proxy in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        command.env_remove(proxy);
    }
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // SAFETY: `setsid` is async-signal-safe and takes nothing; nothing else runs before `exec`.
    unsafe {
        command.pre_exec(|| if setsid() == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let child = tokio::process::Command::from(command).kill_on_drop(true).spawn().unwrap();
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("the call did not end")
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(sentence), "{stderr}");
    assert!(!stderr.contains("Password"), "{stderr}");
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn an_unknown_content_type_is_refused_before_the_password_is_asked() {
    ends_with_no_question(&["share", "x", "-t", "bogus"], "Unknown content type: bogus.").await;
}

#[tokio::test]
async fn a_ttl_of_an_unknown_form_is_refused_before_the_password_is_asked() {
    ends_with_no_question(&["share", "x", "-T", "bogus"], "Invalid TTL format: \"bogus\".").await;
}

#[tokio::test]
async fn a_right_p2p_call_goes_on_to_core() {
    // The dead port: the call ends there.
    ends_with_no_question(&["share", "x", "-p", "made-up-pw", "--p2p"], "127.0.0.1:9").await;
}
