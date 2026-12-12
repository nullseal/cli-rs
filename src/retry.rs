//! Shared retry policy for P2P transfers.
//!
//! Centralizes constants, backoff logic, and the manual retry prompt
//! used by both sender (`share.rs`) and receiver (`get.rs`).

/// Retry policy configuration. The backoff/exhaustion *logic* now lives in the
/// shared `ConnectionMachine` (task 013); this struct just carries the constants
/// (`max_retries`, `backoff_ms`) the machine is constructed from.
pub struct RetryPolicy {
    pub max_retries: u32,
    pub backoff_ms: &'static [u64],
}

/// Default policy: 3 auto-retries with [1s, 2s, 4s] backoff.
pub const DEFAULT: RetryPolicy = RetryPolicy {
    max_retries: 3,
    backoff_ms: &[1000, 2000, 4000],
};

/// Timeout waiting for `p2p:both-ready` or SDP offer on retry attempts.
pub const PEER_TIMEOUT_SECS: u64 = 10;

/// Timeout waiting for DataChannel to open (ICE + DTLS).
pub const CHANNEL_TIMEOUT_SECS: u64 = 10;

/// Timeout waiting for the recipient's SDP answer after our offer went out.
///
/// Deliberately more generous than `PEER_TIMEOUT_SECS`/`CHANNEL_TIMEOUT_SECS`:
/// by this point the recipient is already known to be present (`p2p:both-ready`
/// fired), and before it can answer it must bind a UDP socket and, online, wait
/// out a TURN allocation. What this bounds is the pathological case — the
/// recipient never negotiates at all — which, unbounded, would leave the sender
/// silent for ever at every verbosity.
pub const ANSWER_TIMEOUT_SECS: u64 = 30;

/// Timeout for the `--sync --local` TCP data connection (task 062): the sender
/// waiting to `accept`, the receiver waiting to `connect` + finish the handshake.
///
/// By this point signaling has already succeeded, so the only thing left that can
/// stall is the data port itself (a firewall or endpoint agent dropping the SYN).
/// Bounded on purpose: an unbounded wait here would be the unbounded first wait of task 060
/// (a peer that never comes keeps the command waiting for ever).
pub const SYNC_DATA_TIMEOUT_SECS: u64 = 30;

/// Prompt user to manually retry after auto-retries are exhausted.
/// Returns `true` if user wants to retry, `false` to abort.
/// In non-interactive mode (piped stdin), returns `false`.
pub async fn prompt_manual() -> bool {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return false;
    }
    // Pipe mode is machine-driven (stdin is not a TTY there anyway), but guard
    // explicitly so we never write the interactive prompt to a piped stderr.
    if crate::commands::log::is_pipe() {
        return false;
    }
    // Same margin as the log column this prompt interrupts. (task 067)
    let margin = crate::commands::log::MARGIN;
    eprintln!("{margin}\x1b[1;33m\u{26a0}\x1b[0m The connection was not successful.");
    eprint!("{margin}Press Enter to retry or Ctrl+C to quit\u{2026} ");
    let mut buf = String::new();
    let mut reader = tokio::io::BufReader::new(tokio::io::stdin());
    use tokio::io::AsyncBufReadExt;
    match reader.read_line(&mut buf).await {
        Ok(0) | Err(_) => false,
        Ok(_) => {
            // Immediate feedback so a manual retry visibly does something (the web
            // shows "Reconnecting"); the next stage then waits for the peer.
            crate::commands::log::step_glyph("\x1b[1;34m\u{21bb}\x1b[0m", "Reconnecting\u{2026}");
            true
        }
    }
}

/// Log a retry attempt through the leveled logger (Normal + Verbose; suppressed
/// in Pipe). The reason is a verbose-ish detail, but the attempt count itself is
/// a Normal-mode signal, so the whole line goes at `attempt` level.
pub fn log_retry(attempt: u32, max: u32, reason: &str) {
    crate::commands::log::attempt(attempt, max, reason);
}

/// What to check when no connection has ever opened. Said once, with the first such line.
pub const UNCONNECTED_HINT: &str = "Check that UDP is permitted between the two hosts and that a VPN, \
firewall or endpoint protection is not blocking it.";

/// Log a failed round while no channel has ever opened (task 215, decision 21 option A). `n` is a
/// display counter kept beside the machine, which resets its own attempt at each re-join until a
/// channel has opened. `peer` is "recipient" or "sender". The hint comes once, with the first line.
pub fn log_unconnected_retry(n: u32, peer: &str, reason: &str) {
    crate::commands::log::unconnected_attempt(n, peer, reason);
    if n == 1 {
        crate::commands::log::step(UNCONNECTED_HINT);
    }
}

// Backoff/exhaustion logic moved to `crate::p2p::connection::ConnectionMachine`
// (task 013); its 11 unit tests cover the retry budget + backoff semantics.

#[cfg(test)]
mod unconnected_tests {
    use super::*;

    #[test]
    fn before_any_channel_the_line_counts_up_with_no_limit_and_the_hint_comes_once() {
        let _ = crate::commands::log::take_captured();
        for n in 1..=3 {
            log_unconnected_retry(n, "recipient", "channel open failed\u{2026}");
        }
        let lines = crate::commands::log::take_captured();
        let attempts: Vec<&String> = lines.iter().filter(|l| l.starts_with("Could not connect")).collect();
        assert_eq!(attempts.len(), 3, "{lines:?}");
        for (i, l) in attempts.iter().enumerate() {
            assert!(
                l.starts_with(&format!("Could not connect to the recipient (attempt {}); still waiting until the session expires", i + 1)),
                "{l}"
            );
            assert!(!l.contains("/3"), "{l}");
        }
        assert_eq!(lines.iter().filter(|l| l.contains("UDP")).count(), 1, "the hint once: {lines:?}");
    }

    #[test]
    fn the_recipient_side_names_the_sender() {
        let _ = crate::commands::log::take_captured();
        log_unconnected_retry(2, "sender", "no offer received\u{2026}");
        let lines = crate::commands::log::take_captured();
        assert!(lines[0].starts_with("Could not connect to the sender (attempt 2); still waiting until the session expires"), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("UDP")), "no hint after the first line: {lines:?}");
    }
}
