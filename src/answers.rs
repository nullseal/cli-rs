//! P2P sessions on the CLI side (task 095): understanding the answers a session
//! gives —
//! `session_locked`, `rate_limited`, HTTP 429 `too_many_misses`, and a 404 on
//! `verify` after the session has been closed.
//!
//! Everything here is a small pure decision or a thin loop over channels; the
//! flows in `commands/` only call it. The password proof is never formatted
//! into any message in this module.

use anyhow::{bail, Result};
use serde_json::Value;

use crate::api::{ApiError, P2PVerifyError};
use nullseal_p2p_control::events::P2PEvents;

/// A session ended after too many wrong passwords. Shown to either role,
/// and to a recipient whose `verify` finds the session gone.
pub const SESSION_CLOSED: &str = "This session was closed after too many wrong passwords. \
     The sender must start a new share.";

/// A join (or a wait) found the session ended: expired, closed, or deleted.
/// Real core answers a join to an ended session with `session_unavailable`;
/// `session_locked` only ever reaches sockets already in the room.
pub const SESSION_UNAVAILABLE: &str = "This session is no longer available — it expired or was \
     closed. The sender must start a new share.";

/// The `message` of core's 403 on a wrong owner code (task 248).
pub const CORE_OWNER_CODE_MESSAGE: &str = "Invalid owner code.";

/// What the user sees for it: no connectivity hint, since the server answered.
pub const OWNER_CODE_REFUSED: &str = "Invalid owner code. Check the code printed when the share was created.";

/// A session lookup answered 404: a mistyped code, or a session that expired or
/// was closed. Not a connectivity problem, so no `check server` hint.
pub const NO_SESSION: &str =
    "No session with this code. Check the code — it may have expired or been closed.";

/// `open` named a share type this build does not know (contract html-share §2). Core consumed nothing.
pub const NEWER_VERSION_NEEDED: &str = "This share needs a newer version of NullSeal. It was not used up.";

/// Core refused a join from this connection or address after too many failures.
pub const RATE_LIMITED: &str =
    "Too many failed attempts from this network. Try again in a few minutes.";

// ── Signaling errors ──────────────────────────────────────────────────────────

/// What a signaling `p2p:error` code means for the CLI.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Signal {
    /// The session was closed after too many wrong passwords.
    Locked,
    /// The session ended (expired, closed, deleted): a join is refused.
    Unavailable,
    /// Too many failed joins from this connection or address.
    RateLimited,
    /// The session is gone or was taken over: nothing to wait for.
    Fatal,
    /// A transient state-machine timeout: keep waiting or retry.
    Recoverable,
}

pub fn classify_signal(code: &str) -> Signal {
    match code {
        "session_locked" => Signal::Locked,
        "rate_limited" => Signal::RateLimited,
        "session_unavailable" => Signal::Unavailable,
        "session_deleted" | "evicted" | "invalid_payload" => Signal::Fatal,
        _ => Signal::Recoverable,
    }
}

/// Whether a `p2p:error` read while a transfer is running ends it (task 185): the session is gone
/// (`session_deleted`, `evicted`, `invalid_payload`, `session_unavailable`). A lock or a rate limit
/// does not: both peers proved the password before the channel opened, so a stranger's wrong guesses
/// must not kill a running transfer (decision F4, `a_lock_during_a_running_transfer_does_not_stop_it`).
/// A recoverable code (`transfer_stalled`, `negotiation_timeout`, ...) does not either.
pub fn ends_a_live_transfer(code: &str) -> bool {
    matches!(classify_signal(code), Signal::Fatal | Signal::Unavailable)
}

/// The text for a terminal signaling error. The two new codes get a message of
/// their own; any other code keeps the existing `"<prefix>: <code>"` form.
pub fn failure_message(code: &str, prefix: &str) -> String {
    match classify_signal(code) {
        Signal::Locked => SESSION_CLOSED.to_owned(),
        Signal::RateLimited => RATE_LIMITED.to_owned(),
        Signal::Unavailable => SESSION_UNAVAILABLE.to_owned(),
        Signal::Fatal | Signal::Recoverable => format!("{prefix}: {}", crate::transfer::engine::escape_name(code)),
    }
}

/// Wait for the `p2p:joined` acknowledgement, but stop on a terminal error
/// instead of waiting for ever (a rejected join never produces `joined`).
/// A recoverable code is ignored. `Ok(None)` means a channel closed.
///
/// A closed `joined` channel does not hide a terminal code that is already
/// queued: that code is the reason the wait ended, so it is reported first.
pub async fn await_joined(events: &mut P2PEvents) -> Result<Option<Value>> {
    loop {
        tokio::select! {
            biased;
            joined = events.joined.recv() => {
                if joined.is_none() {
                    fail_on_terminal_with(&mut events.error, "signaling error before joined")?;
                }
                return Ok(joined);
            }
            err = events.error.recv() => match err {
                None => return Ok(None),
                Some(code) => {
                    if classify_signal(&code) != Signal::Recoverable {
                        bail!(failure_message(&code, "signaling error before joined"));
                    }
                }
            },
        }
    }
}

/// Empty the error queue and return the first terminal code in it, if any.
/// A re-join path must not throw the queue away: a terminal code in it is a
/// session that has ended and must not be lost.
pub fn drain_errors(rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> Option<String> {
    let mut first = None;
    while let Ok(code) = rx.try_recv() {
        if first.is_none() && classify_signal(&code) != Signal::Recoverable {
            first = Some(code);
        }
    }
    first
}

/// `drain_errors`, turned into the command's error.
pub fn fail_on_terminal(rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> Result<()> {
    fail_on_terminal_with(rx, "signaling error")
}

/// [`fail_on_terminal`] with the stage named in the message for codes that have
/// no sentence of their own.
fn fail_on_terminal_with(rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>, prefix: &str) -> Result<()> {
    match drain_errors(rx) {
        Some(code) => bail!(failure_message(&code, prefix)),
        None => Ok(()),
    }
}

// ── Session lookup answers ────────────────────────────────────────────────────

/// A 404 on a session lookup, by its body's `message`: core answers "not found"
/// with `share_unavailable` (or `share_destroyed`); any other 404 (a wrong URL, a
/// proxy, a body that is not core's) is a plain failure and keeps the hint.
pub fn not_found_error(message: Option<&str>, url: String) -> ApiError {
    match message {
        Some("share_unavailable" | "share_destroyed") => ApiError::SessionNotFound,
        _ => ApiError::RequestFailed { status: 404, url },
    }
}

/// The error for a failed session lookup: core's own not-found says the session
/// was not found (no connectivity hint); anything else keeps the usual hint.
pub fn lookup_error(e: ApiError) -> anyhow::Error {
    match e {
        ApiError::SessionNotFound => anyhow::anyhow!(NO_SESSION),
        other => crate::commands::with_conn_hint(other),
    }
}

// ── HTTP 429 and verify answers ───────────────────────────────────────────────

/// Seconds from a `Retry-After` header; `None` for anything that is not a whole
/// number of seconds (an HTTP date is not used by core).
pub fn parse_retry_after(header: Option<&str>) -> Option<u64> {
    header.and_then(|h| h.trim().parse().ok())
}

/// An HTTP 429 from an ID lookup: `{code: "too_many_misses"}` becomes
/// [`ApiError::TooManyMisses`]; any other body keeps the generic failure.
pub fn throttle_error(code: Option<&str>, retry_after: Option<&str>, url: String) -> ApiError {
    if code == Some("too_many_misses") {
        ApiError::TooManyMisses { retry_after_secs: parse_retry_after(retry_after) }
    } else {
        ApiError::RequestFailed { status: 429, url }
    }
}

/// A wait as a person reads it: whole seconds under a minute, whole minutes
/// (rounded up) up to an hour, whole hours (rounded up) from an hour. Never zero.
pub fn format_wait(secs: u64) -> String {
    if secs < 60 {
        let secs = secs.max(1);
        format!("{secs} second{}", if secs == 1 { "" } else { "s" })
    } else if secs < 3600 {
        let mins = secs.div_ceil(60);
        format!("{mins} minute{}", if mins == 1 { "" } else { "s" })
    } else {
        let hours = secs.div_ceil(3600);
        format!("{hours} hour{}", if hours == 1 { "" } else { "s" })
    }
}

/// The sentence after a wrong proof (task 119): core checked it and it was
/// wrong. `retry_after_secs` is core's number, never computed here.
pub fn wrong_password_message(retry_after_secs: Option<u64>) -> String {
    match retry_after_secs {
        Some(secs) => format!("Wrong password. Try again in {}.", format_wait(secs)),
        None => "Wrong password.".to_owned(),
    }
}

/// The sentence for a try made during a wait (task 119), whether core refused it
/// unchecked or `access` reported the wait before any password was asked for.
pub fn wait_running_message(retry_after_secs: Option<u64>) -> String {
    match retry_after_secs {
        Some(secs) => format!("Too many wrong passwords. Try again in {}.", format_wait(secs)),
        None => "Too many wrong passwords. Try again later.".to_owned(),
    }
}

/// The sentence when core's create budget is spent (task 191): the wait in whole minutes,
/// rounded up, from core's seconds; without seconds, "a few minutes".
pub fn too_many_creates_message(retry_after_secs: Option<u64>) -> String {
    let wait = match retry_after_secs {
        Some(secs) => {
            let mins = secs.div_ceil(60).max(1);
            format!("{mins} minute{}", if mins == 1 { "" } else { "s" })
        }
        None => "a few minutes".to_owned(),
    };
    format!("Too many shares were created from this address in a short time. Try again in {wait}.")
}

/// What a no-expiry share the server will not make is called (task 080, 191).
pub const NO_EXPIRY_REFUSED: &str = "This server does not allow no-expiry shares.";

pub fn too_many_misses_message(retry_after_secs: Option<u64>) -> String {
    match retry_after_secs {
        Some(secs) => format!(
            "Too many codes tried from this network. Try again in {}.",
            format_wait(secs)
        ),
        None => "Too many codes tried from this network. Try again in a few minutes.".to_owned(),
    }
}

/// The message for a failed `verify`. A session that answers 404 existed when it
/// was looked up, so the cap closed it in between: say so rather than "server
/// returned HTTP 404".
pub fn verify_error_message(e: P2PVerifyError) -> String {
    match e {
        P2PVerifyError::WrongPassword { attempts_left } => {
            format!("Wrong password. {attempts_left} attempt(s) left.")
        }
        P2PVerifyError::IpBlocked => "Too many failed attempts. Try again in 1 hour.".to_owned(),
        P2PVerifyError::Api(ApiError::RequestFailed { status: 404, .. }) => {
            SESSION_CLOSED.to_owned()
        }
        P2PVerifyError::Api(other) => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    /// A wait that must end: a misclassified code would otherwise hang the test.
    async fn soon<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(5), wait)
            .await
            .expect("the wait must end within 5 s")
    }

    fn failed(status: u16) -> ApiError {
        ApiError::RequestFailed { status, url: "http://core/p2p/sessions".into() }
    }

    // ── classify_signal / failure_message ────────────────────────────────

    #[test]
    fn classify_signal_names_the_two_new_codes() {
        assert_eq!(classify_signal("session_locked"), Signal::Locked);
        assert_eq!(classify_signal("rate_limited"), Signal::RateLimited);
    }

    #[test]
    fn classify_signal_keeps_the_existing_fatal_codes() {
        for code in ["session_deleted", "evicted", "invalid_payload"] {
            assert_eq!(classify_signal(code), Signal::Fatal, "{code}");
        }
        assert_eq!(classify_signal("session_unavailable"), Signal::Unavailable);
    }

    #[test]
    fn classify_signal_treats_everything_else_as_recoverable() {
        for code in ["peer_timeout", "negotiation_timeout", "transfer_stalled", "invalid_state", "unknown", ""] {
            assert_eq!(classify_signal(code), Signal::Recoverable, "{code}");
        }
    }

    #[test]
    fn only_a_code_that_says_the_session_is_gone_ends_a_live_transfer() {
        for code in ["session_deleted", "evicted", "invalid_payload", "session_unavailable"] {
            assert!(ends_a_live_transfer(code), "{code}");
        }
        for code in ["session_locked", "rate_limited", "transfer_stalled", "negotiation_timeout", "peer_timeout", "unknown", ""] {
            assert!(!ends_a_live_transfer(code), "{code}");
        }
    }

    #[test]
    fn failure_message_explains_a_locked_session() {
        let m = failure_message("session_locked", "signaling error");
        assert_eq!(m, SESSION_CLOSED);
        assert!(m.contains("too many wrong passwords"));
        assert!(m.contains("sender must start a new share"));
    }

    #[test]
    fn failure_message_explains_rate_limiting() {
        let m = failure_message("rate_limited", "signaling error");
        assert_eq!(m, RATE_LIMITED);
        assert!(m.contains("Too many failed attempts from this network"));
    }

    #[test]
    fn failure_message_says_an_ended_session_is_no_longer_available() {
        let m = failure_message("session_unavailable", "signaling error before joined");
        assert_eq!(m, SESSION_UNAVAILABLE);
        assert!(m.contains("expired or was closed"));
    }

    #[test]
    fn failure_message_keeps_the_existing_form_for_other_codes() {
        assert_eq!(
            failure_message("session_deleted", "signaling error while waiting for recipient"),
            "signaling error while waiting for recipient: session_deleted"
        );
        assert_eq!(failure_message("peer_timeout", "signaling error"), "signaling error: peer_timeout");
    }

    #[test]
    fn failure_message_escapes_the_code_core_sent() {
        let shown = failure_message("x\u{1b}[2J\u{202e}", "signaling error");
        assert!(!shown.contains('\u{1b}') && !shown.contains('\u{202e}'), "{shown:?}");
        assert!(shown.contains("x\\u{1b}[2J\\u{202e}"), "{shown}");
    }

    // ── drain_errors / fail_on_terminal ──────────────────────────────────

    #[test]
    fn drain_errors_returns_the_first_terminal_code_and_empties_the_queue() {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        for c in ["peer_timeout", "session_locked", "session_unavailable"] {
            tx.send(c.into()).unwrap();
        }
        assert_eq!(drain_errors(&mut rx).as_deref(), Some("session_locked"));
        assert!(rx.try_recv().is_err(), "the queue is empty afterwards");
    }

    #[test]
    fn drain_errors_with_only_recoverable_codes_or_nothing_is_none() {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        assert_eq!(drain_errors(&mut rx), None);
        tx.send("peer_timeout".into()).unwrap();
        assert_eq!(drain_errors(&mut rx), None);
        assert!(rx.try_recv().is_err(), "the recoverable code was discarded");
    }

    #[test]
    fn fail_on_terminal_turns_a_terminal_code_into_its_message() {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        tx.send("session_locked".into()).unwrap();
        assert_eq!(fail_on_terminal(&mut rx).unwrap_err().to_string(), SESSION_CLOSED);
        tx.send("peer_timeout".into()).unwrap();
        assert!(fail_on_terminal(&mut rx).is_ok());
    }

    // ── session lookup answers ───────────────────────────────────────────

    #[test]
    fn only_cores_own_not_found_body_is_a_missing_session() {
        for m in ["share_unavailable", "share_destroyed"] {
            assert_eq!(format!("{:?}", not_found_error(Some(m), "u".into())), "SessionNotFound");
        }
        for m in [Some("Cannot GET /p2p/sessions/x"), Some(""), None] {
            assert_eq!(
                format!("{:?}", not_found_error(m, "http://proxy/x".into())),
                r#"RequestFailed { status: 404, url: "http://proxy/x" }"#
            );
        }
    }

    #[test]
    fn a_404_session_lookup_says_no_session_with_that_code_and_no_hint() {
        let msg = lookup_error(ApiError::SessionNotFound).to_string();
        assert_eq!(msg, NO_SESSION);
        assert!(!msg.contains("check server"));
    }

    #[test]
    fn a_404_that_is_not_cores_keeps_the_connectivity_hint() {
        let msg = lookup_error(failed(404)).to_string();
        assert!(msg.starts_with("server returned HTTP 404"));
        assert!(msg.contains("nullseal check server"));
    }

    #[test]
    fn other_lookup_failures_keep_the_connectivity_hint() {
        let msg = lookup_error(failed(500)).to_string();
        assert!(msg.starts_with("server returned HTTP 500"));
        assert!(msg.contains("nullseal check server"));
        assert_eq!(
            lookup_error(ApiError::TooManyMisses { retry_after_secs: Some(30) }).to_string(),
            "Too many codes tried from this network. Try again in 30 seconds."
        );
    }

    // ── await_joined ─────────────────────────────────────────────────────

    struct Feeds {
        joined: mpsc::UnboundedSender<Value>,
        error: mpsc::UnboundedSender<String>,
    }

    fn events() -> (Feeds, P2PEvents) {
        let (joined_tx, joined) = mpsc::unbounded_channel();
        let (error_tx, error) = mpsc::unbounded_channel();
        let (_bt, both_ready) = mpsc::unbounded_channel();
        let (_ot, offer) = mpsc::unbounded_channel();
        let (_at, answer) = mpsc::unbounded_channel();
        let (_it, ice) = mpsc::unbounded_channel();
        let (_mt, metadata) = mpsc::unbounded_channel();
        let (_pt, progress) = mpsc::unbounded_channel();
        let (_ct, complete) = mpsc::unbounded_channel();
        let (_bct, both_completed) = mpsc::unbounded_channel();
        let (_pdt, peer_disconnected) = mpsc::unbounded_channel();
        let (_prt, peer_reconnected) = mpsc::unbounded_channel();
        let (_akt, ack) = mpsc::unbounded_channel();
        let (_rqt, request) = mpsc::unbounded_channel();
        let (_dst, dc_status) = mpsc::unbounded_channel();
        let (_dt, deleted) = mpsc::unbounded_channel();
        let ev = P2PEvents {
            joined, both_ready, offer, answer, ice, metadata, progress, complete,
            both_completed, peer_disconnected, peer_reconnected, ack,
            request, dc_status, deleted, error,
        };
        (Feeds { joined: joined_tx, error: error_tx }, ev)
    }

    #[tokio::test]
    async fn await_joined_returns_the_joined_payload() {
        let (feeds, mut ev) = events();
        feeds.joined.send(serde_json::json!({"lastChunkOffset": 7})).unwrap();
        let j = soon(await_joined(&mut ev)).await.unwrap().unwrap();
        assert_eq!(j["lastChunkOffset"], 7);
    }

    #[tokio::test]
    async fn await_joined_stops_on_session_locked() {
        let (feeds, mut ev) = events();
        feeds.error.send("session_locked".into()).unwrap();
        let err = soon(await_joined(&mut ev)).await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_CLOSED);
    }

    #[tokio::test]
    async fn await_joined_stops_on_rate_limited() {
        let (feeds, mut ev) = events();
        feeds.error.send("rate_limited".into()).unwrap();
        let err = soon(await_joined(&mut ev)).await.unwrap_err();
        assert_eq!(err.to_string(), RATE_LIMITED);
    }

    #[tokio::test]
    async fn await_joined_stops_on_a_fatal_code_instead_of_hanging() {
        let (feeds, mut ev) = events();
        feeds.error.send("session_deleted".into()).unwrap();
        let err = soon(await_joined(&mut ev)).await.unwrap_err();
        assert_eq!(err.to_string(), "signaling error before joined: session_deleted");
    }

    #[tokio::test]
    async fn await_joined_says_a_session_that_ended_is_no_longer_available() {
        let (feeds, mut ev) = events();
        feeds.error.send("session_unavailable".into()).unwrap();
        let err = soon(await_joined(&mut ev)).await.unwrap_err();
        assert_eq!(err.to_string(), SESSION_UNAVAILABLE);
    }

    #[tokio::test]
    async fn await_joined_reports_a_queued_terminal_code_when_the_socket_has_closed() {
        // Core sends `rate_limited` and then drops the socket: both channels are
        // closed, but the code is already queued and is the reason.
        let (feeds, mut ev) = events();
        let Feeds { joined, error } = feeds;
        error.send("rate_limited".into()).unwrap();
        drop(joined);
        drop(error);
        let err = soon(await_joined(&mut ev)).await.unwrap_err();
        assert_eq!(err.to_string(), RATE_LIMITED);
    }

    #[tokio::test]
    async fn a_code_found_after_a_closed_channel_names_the_stage_like_any_other() {
        let (feeds, mut ev) = events();
        let Feeds { joined, error } = feeds;
        error.send("session_deleted".into()).unwrap();
        drop(joined);
        drop(error);
        let err = soon(await_joined(&mut ev)).await.unwrap_err();
        assert_eq!(err.to_string(), "signaling error before joined: session_deleted");
    }

    #[tokio::test]
    async fn await_joined_with_only_a_recoverable_code_queued_and_the_socket_closed_is_none() {
        let (feeds, mut ev) = events();
        let Feeds { joined, error } = feeds;
        error.send("peer_timeout".into()).unwrap();
        drop(joined);
        drop(error);
        assert!(soon(await_joined(&mut ev)).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn await_joined_skips_a_recoverable_code_that_arrives_first() {
        let (feeds, mut ev) = events();
        let waiter = tokio::spawn(async move { soon(await_joined(&mut ev)).await });
        feeds.error.send("peer_timeout".into()).unwrap();
        tokio::task::yield_now().await;
        feeds.joined.send(serde_json::json!({"ok": true})).unwrap();
        let j = waiter.await.unwrap().unwrap().unwrap();
        assert_eq!(j["ok"], true);
    }

    #[tokio::test]
    async fn await_joined_reports_a_closed_error_channel_as_none() {
        let (feeds, mut ev) = events();
        // Keep `joined` open and silent, close only the error channel.
        let Feeds { joined, error } = feeds;
        drop(error);
        let out = soon(await_joined(&mut ev)).await.unwrap();
        assert!(out.is_none());
        drop(joined);
    }

    #[tokio::test]
    async fn await_joined_reports_a_closed_joined_channel_as_none() {
        let (feeds, mut ev) = events();
        let Feeds { joined, error } = feeds;
        drop(joined);
        let out = soon(await_joined(&mut ev)).await.unwrap();
        assert!(out.is_none());
        drop(error);
    }

    // ── 429 ──────────────────────────────────────────────────────────────

    #[test]
    fn parse_retry_after_reads_whole_seconds() {
        assert_eq!(parse_retry_after(Some("30")), Some(30));
        assert_eq!(parse_retry_after(Some(" 120 ")), Some(120));
    }

    #[test]
    fn parse_retry_after_ignores_a_missing_or_unreadable_header() {
        assert_eq!(parse_retry_after(None), None);
        assert_eq!(parse_retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")), None);
        assert_eq!(parse_retry_after(Some("")), None);
    }

    #[test]
    fn throttle_error_recognises_too_many_misses_with_retry_after() {
        let e = throttle_error(Some("too_many_misses"), Some("45"), "u".into());
        assert_eq!(format!("{e:?}"), "TooManyMisses { retry_after_secs: Some(45) }");
    }

    #[test]
    fn throttle_error_recognises_too_many_misses_without_a_header() {
        let e = throttle_error(Some("too_many_misses"), None, "u".into());
        assert_eq!(format!("{e:?}"), "TooManyMisses { retry_after_secs: None }");
    }

    #[test]
    fn throttle_error_keeps_the_generic_failure_for_another_or_no_code() {
        for code in [Some("ip_blocked"), Some("other"), None] {
            let e = throttle_error(code, Some("45"), "http://core/x".into());
            assert_eq!(
                format!("{e:?}"),
                r#"RequestFailed { status: 429, url: "http://core/x" }"#,
                "{code:?}"
            );
        }
    }

    #[test]
    fn too_many_misses_message_names_the_wait() {
        assert_eq!(
            too_many_misses_message(Some(45)),
            "Too many codes tried from this network. Try again in 45 seconds."
        );
        assert_eq!(
            too_many_misses_message(Some(1)),
            "Too many codes tried from this network. Try again in 1 second."
        );
        assert_eq!(
            too_many_misses_message(Some(0)),
            "Too many codes tried from this network. Try again in 1 second."
        );
        assert_eq!(
            too_many_misses_message(Some(60)),
            "Too many codes tried from this network. Try again in 1 minute."
        );
        assert_eq!(
            too_many_misses_message(Some(61)),
            "Too many codes tried from this network. Try again in 2 minutes."
        );
        assert_eq!(
            too_many_misses_message(None),
            "Too many codes tried from this network. Try again in a few minutes."
        );
    }

    #[test]
    fn format_wait_units_at_their_edges() {
        for (secs, want) in [
            (0, "1 second"),
            (1, "1 second"),
            (5, "5 seconds"),
            (59, "59 seconds"),
            (60, "1 minute"),
            (61, "2 minutes"),
            (1260, "21 minutes"),
            (3599, "60 minutes"),
            (3600, "1 hour"),
            (3601, "2 hours"),
            (10_800, "3 hours"),
            (86_400, "24 hours"),
        ] {
            assert_eq!(format_wait(secs), want, "{secs}");
        }
    }

    #[test]
    fn the_wrong_password_sentence_names_core_s_wait_or_none() {
        assert_eq!(wrong_password_message(Some(5)), "Wrong password. Try again in 5 seconds.");
        assert_eq!(wrong_password_message(Some(1)), "Wrong password. Try again in 1 second.");
        assert_eq!(wrong_password_message(Some(1260)), "Wrong password. Try again in 21 minutes.");
        assert_eq!(wrong_password_message(Some(10_800)), "Wrong password. Try again in 3 hours.");
        assert_eq!(wrong_password_message(None), "Wrong password.");
    }

    #[test]
    fn the_wait_running_sentence_names_core_s_wait_or_later() {
        assert_eq!(wait_running_message(Some(5)), "Too many wrong passwords. Try again in 5 seconds.");
        assert_eq!(wait_running_message(Some(60)), "Too many wrong passwords. Try again in 1 minute.");
        assert_eq!(wait_running_message(Some(61)), "Too many wrong passwords. Try again in 2 minutes.");
        assert_eq!(wait_running_message(Some(3599)), "Too many wrong passwords. Try again in 60 minutes.");
        assert_eq!(wait_running_message(Some(3600)), "Too many wrong passwords. Try again in 1 hour.");
        assert_eq!(wait_running_message(Some(86_400)), "Too many wrong passwords. Try again in 24 hours.");
        assert_eq!(wait_running_message(None), "Too many wrong passwords. Try again later.");
    }

    #[test]
    fn the_blocked_address_message_keeps_its_minutes_and_gains_the_hours_step() {
        assert_eq!(
            too_many_misses_message(Some(3599)),
            "Too many codes tried from this network. Try again in 60 minutes."
        );
        assert_eq!(
            too_many_misses_message(Some(3600)),
            "Too many codes tried from this network. Try again in 1 hour."
        );
    }

    // ── verify_error_message ─────────────────────────────────────────────

    #[test]
    fn verify_error_wrong_password_keeps_its_message() {
        assert_eq!(
            verify_error_message(P2PVerifyError::WrongPassword { attempts_left: 2 }),
            "Wrong password. 2 attempt(s) left."
        );
    }

    #[test]
    fn verify_error_ip_blocked_keeps_its_message() {
        assert_eq!(
            verify_error_message(P2PVerifyError::IpBlocked),
            "Too many failed attempts. Try again in 1 hour."
        );
    }

    #[test]
    fn verify_404_says_the_session_was_closed() {
        let m = verify_error_message(P2PVerifyError::Api(failed(404)));
        assert_eq!(m, SESSION_CLOSED);
    }

    #[test]
    fn verify_other_api_errors_keep_their_message() {
        let m = verify_error_message(P2PVerifyError::Api(failed(500)));
        assert_eq!(m, "server returned HTTP 500 for http://core/p2p/sessions");
        let m = verify_error_message(
            P2PVerifyError::Api(ApiError::TooManyMisses { retry_after_secs: Some(30) }),
        );
        assert_eq!(m, "Too many codes tried from this network. Try again in 30 seconds.");
    }

    // ── guard: no unlisted call of the control `join` ────────────────────

    /// The number of `#`s of a raw string that starts at `i` (`r"` is 0, `r#"` is 1).
    fn raw_string_hashes(chars: &[char], i: usize) -> Option<usize> {
        let hashes = chars[i + 1..].iter().take_while(|h| **h == '#').count();
        (chars[i] == 'r' && chars.get(i + 1 + hashes) == Some(&'"')).then_some(hashes)
    }

    /// `src` with comments blanked out and, if `strings` is set, the inside of
    /// string and char literals too (same length), so a call mentioned in a
    /// comment or a string is not a call.
    fn blank(src: &str, strings: bool) -> String {
        // Same BYTE length: a blanked char becomes that many spaces.
        let fill = |c: char| if !strings || c == '\n' { c.to_string() } else { " ".repeat(c.len_utf8()) };
        let chars: Vec<char> = src.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if c == '/' && next == Some('/') {
                while i < chars.len() && chars[i] != '\n' {
                    out.push_str(&" ".repeat(chars[i].len_utf8()));
                    i += 1;
                }
            } else if c == '/' && next == Some('*') {
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    out.push_str(&if chars[i] == '\n' { "\n".to_owned() } else { " ".repeat(chars[i].len_utf8()) });
                    i += 1;
                }
                out.push_str("  ");
                i += 2;
            } else if let Some(hashes) = raw_string_hashes(&chars, i) {
                // a raw string: r"…" or r#"…"#
                let close: Vec<char> = std::iter::once('"').chain(std::iter::repeat('#').take(hashes)).collect();
                out.push(c);
                i += 1 + hashes + 1;
                out.push_str(&"#".repeat(hashes));
                out.push('"');
                while i < chars.len() && chars[i..].iter().take(close.len()).copied().collect::<Vec<_>>() != close {
                    out.push_str(&fill(chars[i]));
                    i += 1;
                }
                out.push_str(&close.iter().collect::<String>());
                i += close.len();
            } else if c == '"' {
                out.push('"');
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' {
                        out.push_str(&fill(chars[i]));
                        i += 1;
                    }
                    out.push_str(&fill(chars[i]));
                    i += 1;
                }
                out.push('"');
                i += 1;
            } else if c == '\'' && chars.get(i + 2) == Some(&'\'') && next != Some('\\') {
                out.push('\'');
                out.push_str(&fill(chars[i + 1]));
                out.push('\'');
                i += 3;
            } else if c == '\'' && next == Some('\\') && chars.get(i + 3) == Some(&'\'') {
                out.push('\'');
                out.push_str(&fill(chars[i + 1]));
                out.push_str(&fill(chars[i + 2]));
                out.push('\'');
                i += 4;
            } else {
                out.push(c);
                i += 1;
            }
        }
        out
    }

    /// Every call of a function named `join` with the control `join`'s arity, as
    /// its three arguments after the receiver: `x.join(a, b, c)`, `x.join (a, b, c)`
    /// and the path form `P2PControl::join(x, a, b, c)`. Across lines. A path
    /// `join` (one argument) and a definition are not calls of it.
    fn control_joins(code: &str) -> Vec<Vec<String>> {
        control_joins_in(code, code)
    }

    /// `search` is `code` with its literals blanked (same length): calls are found
    /// there, their arguments read from `code`.
    fn control_joins_in(search: &str, code: &str) -> Vec<Vec<String>> {
        let mut calls = Vec::new();
        let mut at = 0;
        while let Some(found) = search[at..].find("join") {
            let start = at + found;
            at = start + 4;
            let before: String = search[..start].chars().rev().skip_while(|c| c.is_whitespace()).take(2).collect();
            let after_name = search[at..].trim_start();
            if !after_name.starts_with('(') || search[..start].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let is_method = before.starts_with('.');
            let is_path = before == "::";
            if !is_method && !is_path {
                continue; // `fn join(` and friends
            }
            let body_start = at + (search[at..].len() - after_name.len()) + 1;
            let body = &code[body_start..];
            let mut depth = 1;
            let mut in_str = false;
            let mut args = vec![String::new()];
            for c in body.chars() {
                match c {
                    '"' => in_str = !in_str,
                    '(' | '[' | '{' if !in_str => depth += 1,
                    ')' | ']' | '}' if !in_str => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
                if c == ',' && depth == 1 && !in_str {
                    args.push(String::new());
                } else {
                    args.last_mut().unwrap().push(c);
                }
            }
            let mut args: Vec<String> = args.iter().map(|a| a.split_whitespace().collect::<String>()).collect();
            if args.last().is_some_and(|a| a.is_empty()) {
                args.pop(); // a trailing comma
            }
            if is_path && !args.is_empty() {
                args.remove(0); // the receiver
            }
            if args.len() == 3 {
                calls.push(args);
            }
        }
        calls
    }

    fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// Files allowed to name the join event: the control crate's own `join`, the
    /// two servers (the local relay and the fake core) that RECEIVE it, and
    /// `local_tcp.rs`, whose `join_as_recipient` is the `--local` recipient's join
    /// with the transport marker (task 128; the control crate's `join` cannot
    /// carry an extra field). That join carries no proof, like every `--local` one.
    /// `encryption_invariant.rs` names it only as the EXPECTED value in its
    /// assertion on what the relay received (task 128): it emits nothing, and its
    /// `control_joins_in` calls are still checked below.
    const JOIN_EVENT_FILES: [&str; 5] = [
        "crates/p2p-control/src/control.rs",
        "src/local_server.rs",
        "src/fake_core.rs",
        "src/commands/local_tcp.rs",
        "src/encryption_invariant.rs",
    ];

    /// Every call of the control `join` anywhere under `src/` and `crates/`
    /// (every `.rs` file, this one included, scanned at test time; comments and
    /// strings do not count) is on this list: a `--local` join passing no proof,
    /// or an online join passing the proof. A new call that is neither —
    /// including a re-join in a reconnect path, a `P2PControl::join(c, …)` path
    /// call, or `c.join (…)` — fails here. So does naming the join event as a
    /// string anywhere but the files that define or receive it: a raw
    /// `emit("p2p:join", …)` would bypass `join` altogether. The VALUE sent is
    /// asserted by the flow tests in `fake_core`, not here.
    #[test]
    fn every_call_of_the_control_join_is_on_the_list() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
        rust_files(&root.join("crates"), &mut files);
        assert!(files.len() > 40);

        let join_event = concat!("\"p2p:", "join\"");
        let (mut online, mut local, mut definition_tests, mut by_hand) = (0, 0, 0, 0);
        let mut checked: Vec<(String, bool)> = Vec::new();
        for file in files {
            let name = file.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            let src = std::fs::read_to_string(&file).unwrap();
            let names_the_event = blank(&src, false).contains(join_event);
            checked.push((format!("{name}: names the join event"), !names_the_event || JOIN_EVENT_FILES.contains(&name.as_str())));
            for args in control_joins_in(&blank(&src, true), &blank(&src, false)) {
                let is_local = args[0] == "\"local\"" && args[2] == "None";
                let is_online = !is_local
                    && args[2] == "Some(&proof)"
                    && (name == "src/commands/share.rs" || name == "src/commands/get.rs");
                // Task 160: two invariant tests play the other peer by hand against the fake core.
                let is_by_hand = !is_local && !is_online && args[2] == "Some(&proof)" && name == "src/encryption_invariant.rs";
                let is_definition_test = !is_local
                    && !is_online
                    && !is_by_hand
                    && name == "crates/p2p-control/src/control.rs"
                    && (args[2] == "None" || args[2].starts_with("Some(\""));
                local += usize::from(is_local);
                online += usize::from(is_online);
                by_hand += usize::from(is_by_hand);
                definition_tests += usize::from(is_definition_test);
                checked.push((format!("{name}: {args:?}"), is_local || is_online || is_by_hand || is_definition_test));
            }
        }
        let unlisted: Vec<&String> = checked.iter().filter(|(_, listed)| !listed).map(|(call, _)| call).collect();
        // Nothing unlisted; 3 recipient + 4 sender online joins (sync first join,
        // first join, 2 re-joins); every --local join (4 since task 128 removed the
        // local re-join paths: the two senders, and one in each of the relay's and
        // the invariant's test helpers — the recipient's join with the marker is
        // `local_tcp::join_as_recipient`, listed in `JOIN_EVENT_FILES`); the 2
        // payload tests in the control crate.
        assert_eq!(unlisted, Vec::<&String>::new());
        assert_eq!(online, 7);
        assert_eq!(by_hand, 4, "the three hand-driven senders (task 160's never-returning one, task 166's delivering one, task 185's) and the one hand-driven recipient of the invariant's peer tests");
        assert_eq!(local, 4);
        assert_eq!(definition_tests, 2);

        // `local_tcp.rs` is on the list for ONE join, the recipient's with its
        // marker: outside its test modules it names the event exactly once, so a
        // second, unmarked or proof-carrying join cannot hide in it.
        let local_tcp = std::fs::read_to_string(root.join("src/commands/local_tcp.rs")).unwrap();
        let production = local_tcp.split("#[cfg(test)]").next().unwrap();
        assert_eq!(blank(production, false).matches(join_event).count(), 1);
    }

    #[test]
    fn the_join_scanner_reads_arguments_across_lines_and_skips_path_joins() {
        let src = "a.join(\"local\", role, None); p.join(\"x\"); c.join(\n  &s,\n  \"sender\",\n  Some(&proof),\n)?;";
        let calls = control_joins(src);
        assert_eq!(calls, vec![
            vec!["\"local\"".to_owned(), "role".into(), "None".into()],
            vec!["&s".to_owned(), "\"sender\"".into(), "Some(&proof)".into()],
        ]);
    }

    #[test]
    fn the_join_scanner_sees_a_space_before_the_parenthesis_and_the_path_form() {
        let calls = control_joins("c.join (&id, \"sender\", None); P2PControl::join(c, &id, \"sender\", None); fn join(&self, a: &str, b: &str, c: Option<&str>) {}");
        assert_eq!(calls, vec![
            vec!["&id".to_owned(), "\"sender\"".into(), "None".into()],
            vec!["&id".to_owned(), "\"sender\"".into(), "None".into()],
        ]);
    }

    #[test]
    fn commas_inside_brackets_do_not_split_arguments() {
        let calls = control_joins("x.join(f(1, 2), \"a,b\", [1, 2]);");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0][0], "f(1,2)");
        assert_eq!(calls[0][2], "[1,2]");
    }

    #[test]
    fn comments_and_literals_are_blanked_so_a_mention_is_not_a_call() {
        let src = "// c.join(a, b, c)\n/* c.join(a, b, c) */ let s = \"c.join(a, b, c)\"; let r = r#\"c.join(a, b, c)\"#; let q = '\"'; real.join(a, b, c);";
        let calls = control_joins_in(&blank(src, true), &blank(src, false));
        assert_eq!(calls, vec![vec!["a".to_owned(), "b".into(), "c".into()]]);
    }

    #[test]
    fn blanking_keeps_the_length_and_the_line_structure() {
        let src = "a\n// x\n\"b\\\"c\" 'd' '\\n' /* e\nf */ g";
        let blank = blank(src, true);
        assert_eq!(blank.len(), src.len());
        assert_eq!(blank.matches('\n').count(), src.matches('\n').count());
        assert!(blank.starts_with("a\n") && blank.ends_with(" g"));
    }
}
