//! Leveled logger for the CLI — three output modes (Pipe / Normal / Verbose).
//!
//! All human-facing status goes through this logger so a single verbosity knob
//! controls what reaches the terminal:
//!
//! - **Pipe** (`--pipe`): machine-friendly. The *only* thing emitted is the
//!   `result(...)` payload (received content for `get`, share URL for `share`)
//!   plus any pre-existing stderr contract (e.g. the share-result box). All
//!   `step`/`progress`/`attempt`/`event`/`error` calls are suppressed.
//! - **Normal** *(default)*: main milestones + progress bar + retry attempts +
//!   errors. What a human needs, not a firehose.
//! - **Verbose** (`--verbose`): everything Normal shows **plus** the full
//!   lifecycle/transport event stream (per-chunk KB/MB, error codes, …).
//!
//! The verbosity is a process-global set once in `main` (`init`), so the deep
//! retry loops in `share.rs`/`get.rs`/`p2p_stages.rs` can log without threading a
//! handle through every call. ANSI styling is suppressed automatically when the
//! target stream is not a TTY (piped output), independent of the mode.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// The one left margin every human-facing line is written at (task 067).
///
/// `display.rs` has always indented its result boxes and status lines two
/// columns, while the `step`/`error`/`event` family started at column 0 — so a
/// real run had a ragged left edge with two competing columns. Everything a
/// human reads now hangs off this margin: steps, errors, warnings, retries,
/// verbose events, the progress counter and the spinner. Pipe mode is exempt by
/// construction — it emits only [`result`] on stdout, which never gets a margin.
pub const MARGIN: &str = "  ";

/// The step glyph. Every milestone carries one so the glyph column is uniform:
/// a bare line among prefixed ones reads as misaligned even at the right indent.
pub const GLYPH_STEP: &str = "›";

/// Output verbosity, derived from the `--pipe` / `--verbose` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    /// `--pipe`: result only, no logs.
    Pipe,
    /// default: milestones + progress + attempts + errors.
    Normal,
    /// `--verbose`: Normal + the full event firehose.
    Verbose,
}

impl Verbosity {
    fn from_u8(v: u8) -> Verbosity {
        match v {
            0 => Verbosity::Pipe,
            2 => Verbosity::Verbose,
            _ => Verbosity::Normal,
        }
    }
    fn as_u8(self) -> u8 {
        match self {
            Verbosity::Pipe => 0,
            Verbosity::Normal => 1,
            Verbosity::Verbose => 2,
        }
    }
}

/// Tests that assert printed output need the process-wide verbosity to stay at
/// its default while they run; the one test that changes it takes the write side.
#[cfg(test)]
static MODE_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Hold off any test that changes the verbosity while the caller asserts output.
#[cfg(test)]
pub fn hold_normal_mode() -> std::sync::RwLockReadGuard<'static, ()> {
    MODE_LOCK.read().unwrap()
}

/// Change the verbosity in a test: no output-asserting test runs meanwhile.
#[cfg(test)]
pub fn exclusive_mode() -> std::sync::RwLockWriteGuard<'static, ()> {
    MODE_LOCK.write().unwrap()
}

#[cfg(test)]
thread_local! {
    /// Every line each logging function would print, at any verbosity (tests
    /// only), so a test can assert that a secret was never handed to the logger.
    /// A `current_thread` test runtime keeps a flow and its assertions on one thread.
    static CAPTURED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Take (and clear) the lines captured on this thread.
#[cfg(test)]
pub fn take_captured() -> Vec<String> {
    CAPTURED.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// How many captured lines on this thread contain `text`, leaving them in place (tests only).
#[cfg(test)]
pub fn captured_count(text: &str) -> usize {
    CAPTURED.with(|c| c.borrow().iter().filter(|l| l.contains(text)).count())
}

/// Record one line. Called first in every printing function, before any
/// verbosity check, so the capture is the Verbose firehose whatever the mode.
#[cfg(test)]
fn capture(line: String) {
    CAPTURED.with(|c| c.borrow_mut().push(line));
}

// Default to Normal until `init` is called (keeps unit tests / early errors sane).
static VERBOSITY: AtomicU8 = AtomicU8::new(1);

// True while a live (TTY, `\r`-rewritten) progress line is pending without a
// trailing newline. Any other stderr write must terminate it first so messages
// don't run on (e.g. "Sending: 25 MB/112 MBReceiver disconnected…"). (task 033)
static PROGRESS_ACTIVE: AtomicBool = AtomicBool::new(false);

/// If a live progress line is pending, end it with a newline before other output.
fn finish_progress() {
    if PROGRESS_ACTIVE.swap(false, Ordering::Relaxed) {
        eprintln!();
    }
}

/// Set the process-global verbosity from the parsed flags. Call once in `main`.
pub fn init(verbosity: Verbosity) {
    VERBOSITY.store(verbosity.as_u8(), Ordering::Relaxed);
}

/// Current process-global verbosity.
pub fn verbosity() -> Verbosity {
    Verbosity::from_u8(VERBOSITY.load(Ordering::Relaxed))
}

/// Whether logs (anything but `result`) are suppressed — i.e. Pipe mode.
pub fn is_pipe() -> bool {
    verbosity() == Verbosity::Pipe
}

/// Whether the verbose event firehose is enabled.
pub fn is_verbose() -> bool {
    verbosity() == Verbosity::Verbose
}

/// Whether stderr is a TTY (drives ANSI styling for log streams).
pub fn stderr_is_tty() -> bool {
    std::io::stderr().is_terminal()
}

/// The piped result of `get` (the payload). Always written to **stdout**.
/// `share --pipe` writes its lines through `display::write_pipe_text` instead.
pub fn result(s: &str) {
    #[cfg(test)]
    capture(s.to_owned());
    println!("{s}");
}

/// A blank separator line on stderr (cosmetic). Suppressed in Pipe so piped
/// stderr stays empty.
pub fn blank() {
    #[cfg(test)]
    capture(String::new());
    if is_pipe() {
        return;
    }
    finish_progress();
    eprintln!();
}

/// A main milestone (e.g. "Creating session…", "Transfer complete").
/// Shown in Normal + Verbose; suppressed in Pipe.
///
/// Rendered at [`MARGIN`] with the [`GLYPH_STEP`] prefix. Call sites pass the
/// message only — never their own glyph — so the column stays uniform. (067)
pub fn step(s: &str) {
    step_glyph(GLYPH_STEP, s);
}

/// A milestone that carries a glyph other than `›` — `↻` for resume/reconnect,
/// `✓` for a completed sub-step. Same margin as [`step`]; only the glyph differs.
/// The `glyph` may embed its own ANSI styling.
pub fn step_glyph(glyph: &str, s: &str) {
    #[cfg(test)]
    capture(format_line(glyph, s));
    if is_pipe() {
        return;
    }
    finish_progress();
    eprintln!("{}", format_line(glyph, s));
}

/// Compose one human-facing line: margin, glyph, message. (Pure — for testing.)
fn format_line(glyph: &str, s: &str) -> String {
    format!("{MARGIN}{glyph} {s}")
}

/// Format the retry-attempt line. The technical `reason` is appended only in
/// Verbose; Normal shows a clean `Connection interrupted, retrying (n/max)`.
/// (Pure — for testing.)
fn format_attempt(n: u32, max: u32, reason: &str, verbose: bool) -> String {
    if verbose {
        format!("Connection interrupted, retrying ({n}/{max}) — {reason}")
    } else {
        format!("Connection interrupted, retrying ({n}/{max})")
    }
}

/// The retry line while no channel has ever opened (task 215): the count is true but no limit is
/// named, because the share stays open until the session expires. (Pure — for testing.)
fn format_unconnected_attempt(n: u32, peer: &str, reason: &str, verbose: bool) -> String {
    let line = format!("Could not connect to the {peer} (attempt {n}); still waiting until the session expires");
    if verbose { format!("{line} \u{2014} {reason}") } else { line }
}

/// The retry line for a round that failed before any channel ever opened.
pub fn unconnected_attempt(n: u32, peer: &str, reason: &str) {
    #[cfg(test)]
    capture(format_unconnected_attempt(n, peer, reason, true));
    if is_pipe() {
        return;
    }
    finish_progress();
    let line = format_unconnected_attempt(n, peer, reason, is_verbose());
    if stderr_is_tty() {
        eprintln!("{MARGIN}\x1b[1;33m\u{21bb}\x1b[0m {line}");
    } else {
        eprintln!("{MARGIN}\u{21bb} {line}");
    }
}

/// A retry attempt notice. Shown in Normal + Verbose; suppressed in Pipe.
/// The technical `reason` (e.g. "transfer interrupted: DataChannel closed…") is
/// only shown in **Verbose** — Normal stays a clean
/// `Connection interrupted, retrying (n/max)`.
///
/// Marked with `↻`, the same glyph as "Resuming from chunk N" — retry and resume
/// are two halves of one interrupted run, and `⟳`/`↻` were visually
/// indistinguishable at terminal size anyway. (task 066)
pub fn attempt(n: u32, max: u32, reason: &str) {
    #[cfg(test)]
    capture(format_attempt(n, max, reason, true));
    if is_pipe() {
        return;
    }
    finish_progress();
    let line = format_attempt(n, max, reason, is_verbose());
    if stderr_is_tty() {
        eprintln!("{MARGIN}\x1b[1;33m↻\x1b[0m {line}");
    } else {
        eprintln!("{MARGIN}↻ {line}");
    }
}

/// A lifecycle / transport event (the debug firehose). Verbose only.
///
/// Shares the standard [`MARGIN`]: verbose lines interleave with the very
/// milestones they explain, so hanging them at column 0 would rebuild the exact
/// ragged edge 067 removed. The dim `·` glyph already sets them apart. (067)
pub fn event(s: &str) {
    #[cfg(test)]
    capture(format_line("·", s));
    if !is_verbose() {
        return;
    }
    finish_progress();
    if stderr_is_tty() {
        eprintln!("{MARGIN}\x1b[2m·\x1b[0m {s}");
    } else {
        eprintln!("{MARGIN}· {s}");
    }
}

/// An error message. Shown on stderr in Normal + Verbose; suppressed in Pipe
/// (Pipe signals failure via exit code only).
///
/// Shares the standard [`MARGIN`]. The bold-red `✗` carries the emphasis; two
/// columns of whitespace would not add any, and a flush-left error next to an
/// indented step reads as a layout bug rather than a warning. (067)
pub fn error(s: &str) {
    #[cfg(test)]
    capture(format_line("✗", s));
    if is_pipe() {
        return;
    }
    finish_progress();
    if stderr_is_tty() {
        eprintln!("{MARGIN}\x1b[1;31m✗\x1b[0m {s}");
    } else {
        eprintln!("{MARGIN}✗ {s}");
    }
}

/// Inline send progress (overwrites the current line). Normal + Verbose.
/// No-op in Pipe; plain (no carriage-return rewrite) when stderr isn't a TTY.
pub fn progress_send(sent: usize, total: usize) {
    progress("Sending", sent, total);
}

/// Inline receive progress (overwrites the current line). Normal + Verbose.
pub fn progress_recv(received: usize, total: usize) {
    progress("Receiving", received, total);
}

fn progress(label: &str, done: usize, total: usize) {
    #[cfg(test)]
    capture(format_line(
        GLYPH_STEP,
        &format!("{label}: {}/{}", super::format_size(done), super::format_size(total)),
    ));
    if is_pipe() {
        return;
    }
    let done = super::format_size(done);
    let total = super::format_size(total);
    let mut err = std::io::stderr();
    if stderr_is_tty() {
        // Overwrite the current line with the live counter.
        // Margin + step glyph, same as every milestone: a bare counter sitting
        // between two `›` lines reads as misaligned. (task 067)
        let _ = write!(err, "\r{MARGIN}{GLYPH_STEP} {label}: {done}/{total}\x1b[K");
        let _ = err.flush();
        // A live line is now pending (no trailing newline) — mark it so the next
        // non-progress write terminates it. On the final tick, end it here. (task 033)
        if done == total {
            let _ = writeln!(err);
            PROGRESS_ACTIVE.store(false, Ordering::Relaxed);
        } else {
            PROGRESS_ACTIVE.store(true, Ordering::Relaxed);
        }
    } else {
        // Non-TTY: emit one line per update would flood; only emit at the end
        // (done == total) so piped logs stay readable without ANSI rewrites.
        if done == total {
            let _ = writeln!(err, "{}", format_line(GLYPH_STEP, &format!("{label}: {done}/{total}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbosity_round_trips_through_u8() {
        for v in [Verbosity::Pipe, Verbosity::Normal, Verbosity::Verbose] {
            assert_eq!(Verbosity::from_u8(v.as_u8()), v);
        }
    }

    #[test]
    fn unknown_u8_defaults_to_normal() {
        assert_eq!(Verbosity::from_u8(99), Verbosity::Normal);
    }

    #[test]
    fn attempt_reason_only_in_verbose() {
        // Normal: clean line, no technical reason. Verbose: full reason. (Task 030)
        assert_eq!(
            format_attempt(1, 3, "DataChannel closed", false),
            "Connection interrupted, retrying (1/3)"
        );
        assert_eq!(
            format_attempt(1, 3, "DataChannel closed", true),
            "Connection interrupted, retrying (1/3) — DataChannel closed"
        );
    }

    #[test]
    fn step_lines_carry_the_margin_and_step_glyph() {
        // Task 067: one left margin, one glyph column. A step never starts at
        // column 0 and never goes out bare.
        assert_eq!(format_line(GLYPH_STEP, "Finishing up…"), "  › Finishing up…");
        assert!(format_line(GLYPH_STEP, "x").starts_with(MARGIN));
    }

    #[test]
    fn every_glyph_shares_one_margin() {
        // ✓ / ↻ / ✗ / ⚠ / · all hang off the same two columns, so the glyph
        // column stays vertically aligned across a whole run.
        for glyph in [GLYPH_STEP, "✓", "↻", "✗", "⚠", "·"] {
            let line = format_line(glyph, "msg");
            assert!(line.starts_with(MARGIN), "{glyph} line must be indented");
            assert_eq!(
                line.chars().take_while(|c| *c == ' ').count(),
                MARGIN.len(),
                "{glyph} line must use exactly the standard margin"
            );
        }
    }

    #[test]
    fn margin_is_two_columns() {
        // display.rs boxes are drawn at this indent; the log column must match.
        assert_eq!(MARGIN, "  ");
    }

    #[test]
    fn init_sets_and_reads_back() {
        // Exclusive: no output-asserting test runs while the mode is changed.
        let _exclusive = MODE_LOCK.write().unwrap();
        init(Verbosity::Verbose);
        assert_eq!(verbosity(), Verbosity::Verbose);
        assert!(is_verbose());
        assert!(!is_pipe());

        init(Verbosity::Pipe);
        assert_eq!(verbosity(), Verbosity::Pipe);
        assert!(is_pipe());
        assert!(!is_verbose());

        // Restore default so other tests in the binary aren't affected.
        init(Verbosity::Normal);
        assert_eq!(verbosity(), Verbosity::Normal);
    }

    #[test]
    fn every_logging_function_is_captured_at_any_verbosity() {
        // Hold the mode steady: the capture must not depend on it.
        let _normal = hold_normal_mode();
        let _ = take_captured();
        result("payload");
        blank();
        step("a step");
        step_glyph("✓", "a done step");
        attempt(2, 3, "reason");
        event("verbose only");
        error("an error");
        progress_send(1, 2);
        progress_recv(2, 2);
        assert_eq!(
            take_captured(),
            [
                "payload",
                "",
                "  › a step",
                "  ✓ a done step",
                "Connection interrupted, retrying (2/3) — reason",
                "  · verbose only",
                "  ✗ an error",
                "  › Sending: 1 B/2 B",
                "  › Receiving: 2 B/2 B",
            ]
        );
        assert_eq!(take_captured(), Vec::<String>::new(), "taking clears it");
    }

    // ── Task 174: what each level prints, to which stream, with and without a terminal ──────
    //
    // `eprintln!` cannot be read back inside the process, so each mode runs as a child: this test
    // binary again, filtered to one `child_…` test, with its stderr (and stdout) piped, or on a
    // pseudo-terminal from `script(1)` when the terminal branches are the point.

    /// One line of every kind, in an order that leaves a live progress line pending and then ends it.
    fn print_one_of_everything() {
        result("payload");
        blank();
        step("a step");
        step_glyph("✓", "a done step");
        attempt(2, 3, "reason");
        event("verbose only");
        error("an error");
        progress_send(1, 2);
        step("after a pending counter");
        progress_send(2, 2);
        progress_recv(1, 2);
        progress_recv(2, 2);
    }

    #[test]
    #[ignore = "asserts nothing on its own: the parent tests run it in a child process (--ignored --exact) and assert on what it prints; it changes the global verbosity"]
    fn child_prints_one_of_everything_in_pipe_mode() {
        let _exclusive = exclusive_mode();
        init(Verbosity::Pipe);
        print_one_of_everything();
        init(Verbosity::Normal);
    }

    #[test]
    #[ignore = "asserts nothing on its own: the parent tests run it in a child process (--ignored --exact) and assert on what it prints; it changes the global verbosity"]
    fn child_prints_one_of_everything_in_normal_mode() {
        let _exclusive = exclusive_mode();
        init(Verbosity::Normal);
        print_one_of_everything();
    }

    #[test]
    #[ignore = "asserts nothing on its own: the parent tests run it in a child process (--ignored --exact) and assert on what it prints; it changes the global verbosity"]
    fn child_prints_one_of_everything_in_verbose_mode() {
        let _exclusive = exclusive_mode();
        init(Verbosity::Verbose);
        print_one_of_everything();
        init(Verbosity::Normal);
    }

    /// What the child wrote: its stdout and stderr, or (on a terminal) the one stream both share.
    struct ChildOutput {
        stdout: String,
        stderr: String,
    }

    /// The full name of a test of this module, as the test binary lists it.
    fn full_name(name: &str) -> String {
        format!("{}::{name}", module_path!().split_once("::").unwrap().1)
    }

    /// Run the named `#[ignore]`d test of this module in a child process: this test binary again.
    async fn run_child(name: &str) -> ChildOutput {
        let exe = std::env::current_exe().unwrap();
        let mut command = tokio::process::Command::new(exe);
        command.args([full_name(name).as_str(), "--ignored", "--exact", "--nocapture", "--test-threads=1"]);
        finish(command).await
    }

    /// Start `command` with a held-open stdin (closing it early would end a terminal session), wait for it
    /// at most two minutes and read what it wrote.
    async fn finish(mut command: tokio::process::Command) -> ChildOutput {
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let finished = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
            .await
            .expect("the child test did not finish")
            .unwrap();
        drop(stdin);
        assert!(finished.status.success(), "{}{}", String::from_utf8_lossy(&finished.stdout), String::from_utf8_lossy(&finished.stderr));
        ChildOutput {
            stdout: String::from_utf8_lossy(&finished.stdout).replace("\r\n", "\n"),
            stderr: String::from_utf8_lossy(&finished.stderr).replace("\r\n", "\n"),
        }
    }

    /// The same child on a pseudo-terminal: util-linux `script -qec "<command>" /dev/null`. Every word is
    /// single-quoted (a `'` escaped), and `-c` runs `$SHELL`, so the child is given `/bin/sh`: a user's shell
    /// startup file cannot change what runs.
    #[cfg(target_os = "linux")]
    async fn run_child_on_a_terminal(name: &str) -> ChildOutput {
        let quote = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let exe = std::env::current_exe().unwrap();
        let command = [exe.to_str().unwrap(), full_name(name).as_str(), "--ignored", "--exact", "--nocapture", "--test-threads=1"].map(quote).join(" ");
        let mut script = tokio::process::Command::new("script");
        script.args(["-qec", command.as_str(), "/dev/null"]).env("SHELL", "/bin/sh");
        finish(script).await
    }

    use std::time::Duration;

    #[tokio::test]
    async fn pipe_mode_prints_only_the_result_on_stdout_and_nothing_on_stderr() {
        let out = run_child("child_prints_one_of_everything_in_pipe_mode").await;
        assert!(out.stdout.contains("payload\n"), "{}", out.stdout);
        assert_eq!(out.stderr, "");
        // Stdout holds the result and the test harness's own lines, no logger glyph and none of the texts logged.
        for glyph in ["›", "✓", "↻", "✗", "·"] {
            assert!(!out.stdout.contains(glyph), "{glyph}: {:?}", out.stdout);
        }
        for text in ["a step", "a done step", "Connection interrupted", "verbose only", "an error", "after a pending counter", "Sending", "Receiving"] {
            assert!(!out.stdout.contains(text), "{text}: {:?}", out.stdout);
        }
    }

    #[tokio::test]
    async fn normal_mode_prints_milestones_attempts_errors_and_the_final_counters_but_no_events() {
        let out = run_child("child_prints_one_of_everything_in_normal_mode").await;
        assert!(out.stdout.contains("payload\n"), "the result goes to stdout: {}", out.stdout);
        assert_eq!(
            out.stderr,
            "\n  › a step\n  ✓ a done step\n  ↻ Connection interrupted, retrying (2/3)\n  ✗ an error\n  › after a pending counter\n  › Sending: 2 B/2 B\n  › Receiving: 2 B/2 B\n"
        );
    }

    #[tokio::test]
    async fn verbose_mode_adds_the_event_and_the_reason_of_the_attempt() {
        let out = run_child("child_prints_one_of_everything_in_verbose_mode").await;
        assert!(out.stdout.contains("payload\n"), "{}", out.stdout);
        assert_eq!(
            out.stderr,
            "\n  › a step\n  ✓ a done step\n  ↻ Connection interrupted, retrying (2/3) — reason\n  · verbose only\n  ✗ an error\n  › after a pending counter\n  › Sending: 2 B/2 B\n  › Receiving: 2 B/2 B\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn on_a_terminal_normal_mode_colours_the_glyphs_and_rewrites_the_counter_in_place() {
        let out = run_child_on_a_terminal("child_prints_one_of_everything_in_normal_mode").await;
        assert_eq!(out.stderr, "");
        let want = "\n  › a step\n  ✓ a done step\n  \x1b[1;33m↻\x1b[0m Connection interrupted, retrying (2/3)\n  \x1b[1;31m✗\x1b[0m an error\n\
                    \r  › Sending: 1 B/2 B\x1b[K\n  › after a pending counter\n\
                    \r  › Sending: 2 B/2 B\x1b[K\n\
                    \r  › Receiving: 1 B/2 B\x1b[K\r  › Receiving: 2 B/2 B\x1b[K\n";
        assert!(out.stdout.contains(want), "{:?}", out.stdout);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn on_a_terminal_verbose_mode_dims_the_event_glyph_and_shows_the_reason() {
        let out = run_child_on_a_terminal("child_prints_one_of_everything_in_verbose_mode").await;
        let want = "  \x1b[1;33m↻\x1b[0m Connection interrupted, retrying (2/3) — reason\n  \x1b[2m·\x1b[0m verbose only\n  \x1b[1;31m✗\x1b[0m an error\n";
        assert!(out.stdout.contains(want), "{:?}", out.stdout);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn on_a_terminal_pipe_mode_is_still_silent_but_for_the_result() {
        let out = run_child_on_a_terminal("child_prints_one_of_everything_in_pipe_mode").await;
        assert!(out.stdout.contains("payload\n"), "{:?}", out.stdout);
        for glyph in ["›", "✓", "↻", "✗", "·"] {
            assert!(!out.stdout.contains(glyph), "{glyph}: {:?}", out.stdout);
        }
    }

    /// The logger prints what it is given. A name or message that came from a peer or from core is
    /// escaped by its caller (`transfer::engine::escape_name` and friends), not here.
    #[test]
    fn pins_todays_behaviour_the_logger_does_not_escape_what_it_is_given() {
        let _normal = hold_normal_mode();
        let _ = take_captured();
        step("a\u{1b}[2Jb");
        error("c\u{202e}d");
        assert_eq!(take_captured(), ["  › a\u{1b}[2Jb", "  ✗ c\u{202e}d"]);
    }
}
