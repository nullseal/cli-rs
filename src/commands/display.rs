/// Rich terminal output for share results.

// ANSI color helpers
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RESET: &str = "\x1b[0m";

const BOX_H: &str = "─";
const BOX_TL: &str = "┌";
const BOX_TR: &str = "┐";
const BOX_BL: &str = "└";
const BOX_BR: &str = "┘";
const BOX_V: &str = "│";

fn hline(width: usize) -> String {
    BOX_H.repeat(width)
}

/// Visible column width of one char.
///
/// The old rule — "non-ASCII means width 2" — was only ever right because the
/// only non-ASCII the boxes carried were emoji. Task 066 replaced those with
/// narrow glyphs (`›`, `↻`, `…`, box drawing), which a terminal renders in
/// **one** column; counting them as two would over-pad every box line by one
/// column per glyph. So: genuinely wide characters (emoji, CJK, fullwidth
/// forms) are 2, everything else is 1.
fn char_width(c: char) -> usize {
    let cp = c as u32;
    let wide = matches!(cp,
        // East Asian Wide / Fullwidth
        0x1100..=0x115F        // Hangul Jamo
        | 0x2E80..=0x303E      // CJK radicals, Kangxi, CJK symbols & punctuation
        | 0x3041..=0x33FF      // Hiragana, Katakana, Bopomofo, CJK compatibility
        | 0x3400..=0x4DBF      // CJK unified ideographs ext A
        | 0x4E00..=0x9FFF      // CJK unified ideographs
        | 0xA000..=0xA4CF      // Yi
        | 0xAC00..=0xD7A3      // Hangul syllables
        | 0xF900..=0xFAFF      // CJK compatibility ideographs
        | 0xFE30..=0xFE6F      // CJK compatibility forms, small form variants
        | 0xFF00..=0xFF60      // Fullwidth forms
        | 0xFFE0..=0xFFE6      // Fullwidth signs
        // Emoji presentation (the ranges that default to a double-width cell)
        | 0x231A..=0x231B      // ⌚ ⌛
        | 0x23E9..=0x23F3      // ⏩ … ⏳
        | 0x25FD..=0x25FE
        | 0x2614..=0x2615
        | 0x2648..=0x2653
        | 0x267F | 0x2693 | 0x26A1
        | 0x26AA..=0x26AB
        | 0x26BD..=0x26BE
        | 0x26C4..=0x26C5
        | 0x26CE | 0x26D4 | 0x26EA
        | 0x26F2..=0x26F3
        | 0x26F5 | 0x26FA | 0x26FD
        | 0x2705
        | 0x270A..=0x270B
        | 0x2728 | 0x274C | 0x274E
        | 0x2753..=0x2755
        | 0x2757
        | 0x2795..=0x2797
        | 0x27B0 | 0x27BF
        | 0x2B1B..=0x2B1C
        | 0x2B50 | 0x2B55
        | 0x1F300..=0x1F64F    // symbols & pictographs, emoticons
        | 0x1F680..=0x1F6FF    // transport & map
        | 0x1F900..=0x1F9FF    // supplemental symbols & pictographs
        | 0x1FA70..=0x1FAFF    // symbols & pictographs extended-A
    );
    if wide {
        2
    } else {
        1
    }
}

/// Approximate visible column width of a string (see [`char_width`]).
fn display_width(s: &str) -> usize {
    s.chars().map(char_width).sum()
}

/// Strip ANSI escape sequences for width calculation.
fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut in_escape = false;
    for c in s.chars() {
        if in_escape {
            if c.is_ascii_alphabetic() {
                in_escape = false;
            }
        } else if c == '\x1b' {
            in_escape = true;
        } else {
            out.push(c);
        }
    }
    out
}

/// The lines of one boxed section (kept apart from printing so the exact box
/// can be asserted in tests).
fn boxed_section_lines<V: AsRef<str>>(title: &str, rows: &[(&str, V)], width: usize) -> Vec<String> {
    let inner = width - 2;
    let mut lines = vec![format!("  {BOX_TL}{}{BOX_TR}", hline(inner))];
    // title — account for emoji width
    let title_w = display_width(title);
    let pad = inner.saturating_sub(title_w + 1);
    lines.push(format!("  {BOX_V} {BOLD}{title}{RESET}{}{BOX_V}", " ".repeat(pad)));
    lines.push(format!("  {BOX_V}{}{BOX_V}", hline(inner)));
    // rows
    for (label, value) in rows {
        let value = value.as_ref();
        let plain_value = strip_ansi(value);
        let visible_len = label.len() + 3 + display_width(&plain_value);
        let pad = inner.saturating_sub(visible_len);
        lines.push(format!("  {BOX_V}  {DIM}{label}{RESET} {value}{}{BOX_V}", " ".repeat(pad)));
    }
    lines.push(format!("  {BOX_BL}{}{BOX_BR}", hline(inner)));
    lines
}

#[cfg(test)]
thread_local! {
    /// Everything `emit` wrote on this thread (tests only), so a flow test can
    /// assert what the user was shown. A `current_thread` test runtime keeps a
    /// flow and its assertions on one thread.
    static CAPTURED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Take (and clear) the lines `emit` captured on this thread.
#[cfg(test)]
pub fn take_captured() -> Vec<String> {
    CAPTURED.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// Write one line to stderr — the single place this module prints a line.
fn emit(line: &str) {
    #[cfg(test)]
    CAPTURED.with(|c| c.borrow_mut().push(line.to_owned()));
    eprintln!("{line}");
}

fn emit_all(lines: &[String]) {
    for line in lines {
        emit(line);
    }
}

/// Rows of the upload share box: an upload share ID is never written with a dash
/// (task 119), so the ID, the link the CLI built from it (task 191), and the hint all carry it
/// plain, `k7m9xq2p`. With no link (no site configured and no usable base in core's answer) the
/// URL row is left out.
fn server_share_rows(share_id: &str, share_url: Option<&str>) -> Vec<(&'static str, String)> {
    // The ID is the one the CLI drew; the row and the hint print it plain all the same.
    let share_id = crate::ids::plain_id(share_id);
    let mut rows = vec![("ID:", share_id.clone())];
    rows.extend(share_url.map(|url| ("URL:", url.to_owned())));
    rows.push(("CLI:", format!("{CYAN}{}{RESET}", crate::ids::get_hint(&share_id))));
    rows
}

/// Rows of the P2P / sync session box: a session code is never written with a
/// dash either (task 119), so the ID line, the URL and the `get` hint carry it
/// plain, `k7m9xq`.
fn p2p_session_rows(session_id: &str, p2p_url: &str) -> Vec<(&'static str, String)> {
    let session_id = crate::ids::plain_id(session_id);
    vec![
        ("ID:", session_id.clone()),
        ("URL:", p2p_url.to_owned()),
        ("CLI:", format!("{CYAN}{}{RESET}", crate::ids::get_hint(&session_id))),
    ]
}

/// What `--pipe` writes for a share (task 299): line 1, then line 2 if there is one, each ending
/// in `\n`. No label, colour, box, QR code or blank line.
fn pipe_share_text(first: &str, second: Option<&str>) -> String {
    match second {
        Some(second) => format!("{first}\n{second}\n"),
        None => format!("{first}\n"),
    }
}

/// The upload's pipe text: the link, or the bare ID when no link could be built, then the owner
/// code.
fn server_pipe_text(share_id: &str, share_url: Option<&str>, owner_code: &str) -> String {
    let first = share_url.map_or_else(|| crate::ids::plain_id(share_id), str::to_owned);
    pipe_share_text(&first, Some(owner_code))
}

/// Write `text` in one write and flush it. A failure (a closed stdout, `EPIPE`) is ignored: the
/// share already exists, so the run must still end 0. Never `println!` here: it panics on a
/// closed pipe (`nullseal share … --pipe | head -1`).
fn write_pipe_text(out: &mut impl std::io::Write, text: &str) {
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// Every line `print_server_share_result` writes, in order.
fn server_share_lines(share_id: &str, share_url: Option<&str>, owner_code: &str, manage_url: &str) -> Vec<String> {
    let width = 60;
    let mut lines = vec![
        String::new(),
        format!("  {GREEN}{BOLD}✓ Share created successfully{RESET}"),
        String::new(),
    ];
    lines.extend(boxed_section_lines("Share", &server_share_rows(share_id, share_url), width));
    lines.push(String::new());
    lines.extend(boxed_section_lines(
        "Owner",
        &[("Code:", owner_code), ("Manage:", manage_url)],
        width,
    ));
    if let Some(url) = share_url {
        lines.push(String::new());
        lines.extend(qr_lines(url));
    }
    lines
}

pub fn print_server_share_result(
    share_id: &str,
    share_url: Option<&str>,
    owner_code: &str,
    manage_url: &str,
) {
    if super::log::is_pipe() {
        write_pipe_text(&mut std::io::stdout().lock(), &server_pipe_text(share_id, share_url, owner_code));
        return;
    }
    emit_all(&server_share_lines(share_id, share_url, owner_code, manage_url));
}

/// Every line `print_p2p_share_result` writes, in order.
fn p2p_share_lines(session_id: &str, p2p_url: &str) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        format!("  {GREEN}{BOLD}✓ P2P session created{RESET}"),
        String::new(),
    ];
    lines.extend(boxed_section_lines("P2P Session", &p2p_session_rows(session_id, p2p_url), 60));
    lines.push(String::new());
    lines.extend(qr_lines(p2p_url));
    lines.push(String::new());
    lines.push(format!("  {YELLOW}› Waiting for recipient…{RESET}"));
    lines
}

pub fn print_p2p_share_result(session_id: &str, p2p_url: &str) {
    if super::log::is_pipe() {
        write_pipe_text(&mut std::io::stdout().lock(), &pipe_share_text(p2p_url, None));
        return;
    }
    emit_all(&p2p_share_lines(session_id, p2p_url));
}

fn local_share_lines(addr: &str) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        format!("  {GREEN}{BOLD}✓ Local share ready{RESET}"),
        String::new(),
    ];
    lines.extend(boxed_section_lines(
        "Local Transfer",
        &[
            ("Address:", addr.to_owned()),
            ("CLI:", format!("{CYAN}nullseal get --local{RESET}")),
            ("Direct:", format!("{CYAN}nullseal get --local -a {addr}{RESET}")),
        ],
        60,
    ));
    lines.push(String::new());
    lines.push(format!("  {YELLOW}› Waiting for recipient…{RESET}"));
    lines
}

pub fn print_local_share_result(addr: &str) {
    if super::log::is_pipe() {
        write_pipe_text(&mut std::io::stdout().lock(), &pipe_share_text(addr, None));
        return;
    }
    emit_all(&local_share_lines(addr));
}

/// The QR block for `url`, on stderr's two-column indent. Empty QR text (a URL
/// the encoder rejects) leaves just the caption.
fn qr_lines(url: &str) -> Vec<String> {
    let mut lines = vec![format!("  {DIM}QR Code:{RESET}")];
    // qr2term prints to stdout; we want it on stderr, so take the string.
    if let Ok(qr_string) = qr2term::generate_qr_string(url) {
        lines.extend(qr_string.lines().map(|l| format!("  {l}")));
    }
    lines
}

// ── Semantic status helpers ───────────────────────────────────────────────────

/// The line `status` writes, or `None` in Pipe mode. `tty` picks the coloured tick.
fn status_line(msg: &str, pipe: bool, tty: bool) -> Option<String> {
    if pipe {
        return None;
    }
    let margin = super::log::MARGIN;
    Some(if tty {
        format!("{margin}\x1b[1;32m✓\x1b[0m {msg}")
    } else {
        format!("{margin}✓ {msg}")
    })
}

/// Print a success status message (a milestone). Routed through the leveled
/// logger: shown in Normal + Verbose, suppressed in Pipe.
///
/// Written at `log::MARGIN`, like every other human-facing line. (067)
pub fn status(msg: &str) {
    status_with(msg, super::log::is_pipe(), super::log::stderr_is_tty());
}

/// `status` with the mode decided by the caller.
fn status_with(msg: &str, pipe: bool, tty: bool) {
    if let Some(line) = status_line(msg, pipe, tty) {
        emit(&line);
    }
}

/// The line `warn` writes, or `None` in Pipe mode.
fn warn_line(msg: &str, pipe: bool, tty: bool) -> Option<String> {
    if pipe {
        return None;
    }
    let margin = super::log::MARGIN;
    Some(if tty {
        format!("{margin}\x1b[1;33m⚠\x1b[0m {msg}")
    } else {
        format!("{margin}⚠ {msg}")
    })
}

/// Print a warning message (a milestone). Suppressed in Pipe.
///
/// Same margin as everything else — the bold-yellow `⚠` is the emphasis. (067)
pub fn warn(msg: &str) {
    warn_with(msg, super::log::is_pipe(), super::log::stderr_is_tty());
}

/// `warn` with the mode decided by the caller.
fn warn_with(msg: &str, pipe: bool, tty: bool) {
    if let Some(line) = warn_line(msg, pipe, tty) {
        emit(&line);
    }
}

/// Print inline transfer progress (overwrites current line). Routed through the
/// logger so it's suppressed in Pipe and avoids ANSI on a non-TTY.
pub fn transfer_progress(sent: usize, total: usize) {
    super::log::progress_send(sent, total);
}

/// Print inline receive progress (overwrites current line).
pub fn receive_progress(received: usize, total: usize) {
    super::log::progress_recv(received, total);
}

/// A spinner that runs on a background thread, showing a message with animation.
/// Stops and clears the line when dropped.
pub struct Spinner {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Spinner {
    /// Start a spinner with the given message. The spinner runs until dropped.
    ///
    /// In Pipe mode (or when stderr isn't a TTY) the animation is suppressed — a
    /// spinner is meaningless to a machine consumer and would corrupt piped logs.
    pub fn start(msg: &str) -> Self {
        Self::start_if(!super::log::is_pipe() && super::log::stderr_is_tty(), msg)
    }

    /// `start`, with the decision whether to animate made by the caller.
    fn start_if(animate: bool, msg: &str) -> Self {
        if !animate {
            return Self { stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)), handle: None };
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = stop.clone();
        let msg = msg.to_owned();
        let margin = super::log::MARGIN;
        let handle = std::thread::spawn(move || {
            let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            let mut i = 0;
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                eprint!("\r{margin}\x1b[1;36m{}\x1b[0m {}\x1b[K", frames[i % frames.len()], msg);
                i += 1;
                std::thread::sleep(std::time::Duration::from_millis(80));
            }
            eprint!("\r\x1b[K");
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_escape_codes() {
        let colored = format!("{CYAN}hello{RESET}");
        assert_eq!(strip_ansi(&colored), "hello");
    }

    #[test]
    fn strip_ansi_plain_text_unchanged() {
        assert_eq!(strip_ansi("hello world"), "hello world");
    }

    #[test]
    fn display_width_ascii() {
        assert_eq!(display_width("hello"), 5);
    }

    #[test]
    fn display_width_emoji() {
        // Genuinely wide chars still count as 2 columns.
        assert_eq!(display_width("📡"), 2);
        assert_eq!(display_width("⏳"), 2);
        assert_eq!(display_width("漢"), 2);
    }

    #[test]
    fn display_width_every_emoji_block_is_two_columns() {
        // transport, supplemental pictographs, extended-A pictographs
        for wide in ["🚀", "🤖", "🪐"] {
            assert_eq!(display_width(wide), 2);
        }
    }

    #[test]
    fn display_width_mixed() {
        assert_eq!(display_width("a📡b"), 4); // 1 + 2 + 1
    }

    #[test]
    fn display_width_narrow_glyphs_are_one_column() {
        // Task 066: the CLI's status glyphs are single-width. Counting them as 2
        // (the old "non-ASCII ⇒ wide" rule) over-padded every boxed line.
        for g in ["›", "↻", "✓", "✗", "⚠", "·", "…", "─", "│"] {
            assert_eq!(display_width(g), 1, "{g} must be one column");
        }
    }

    #[test]
    fn display_width_box_titles_are_plain_ascii() {
        // Titles carry no glyph any more, so their width is just their length.
        for t in ["Share", "Owner", "P2P Session", "Local Transfer"] {
            assert_eq!(display_width(t), t.len());
        }
    }

    #[test]
    fn hline_generates_correct_width() {
        assert_eq!(hline(5), "─────");
    }

    #[test]
    fn hline_zero_is_empty() {
        assert_eq!(hline(0), "");
    }

    // ── Result boxes: no ID is written with a dash (tasks 095, 119) ──

    /// Lines with the ANSI colour codes removed.
    fn plain(lines: Vec<String>) -> Vec<String> {
        lines.iter().map(|l| strip_ansi(l)).collect()
    }

    const BLANK: &str = "";
    const TOP: &str = "  ┌──────────────────────────────────────────────────────────┐";
    const RULE: &str = "  │──────────────────────────────────────────────────────────│";
    const BOTTOM: &str = "  └──────────────────────────────────────────────────────────┘";

    #[test]
    fn no_upload_share_line_has_a_dash_in_its_id_for_any_length() {
        for id in ["k7m9xq2p", "k7m9xq2pd", "k7m9xq2pdh", "k7m29xqp4tna", "abcdefghijklmno"] {
            let out = plain(server_share_lines(id, Some(&format!("https://nullseal.com/s/{id}")), "oc@owner", "https://nullseal.com/manage"));
            let share_box: Vec<&String> = out.iter().filter(|l| l.contains("ID:") || l.contains("URL:") || l.contains("CLI:")).collect();
            assert_eq!(share_box.len(), 3);
            for line in share_box {
                assert!(!line.contains('-'), "{line}");
            }
        }
    }

    #[test]
    fn upload_share_output_shows_a_twelve_character_id_plain() {
        let out = plain(server_share_lines(
            "k7m29xqp4tna",
            Some("https://nullseal.com/s/k7m29xqp4tna"),
            "k7m29xqp4tna@owner",
            "https://nullseal.com/manage",
        ));
        assert_eq!(
            &out[..17],
            [
                BLANK,
                "  ✓ Share created successfully",
                BLANK,
                TOP,
                "  │ Share                                                    │",
                RULE,
                "  │  ID: k7m29xqp4tna                                        │",
                "  │  URL: https://nullseal.com/s/k7m29xqp4tna                │",
                "  │  CLI: nullseal get k7m29xqp4tna                          │",
                BOTTOM,
                BLANK,
                TOP,
                "  │ Owner                                                    │",
                RULE,
                "  │  Code: k7m29xqp4tna@owner                                │",
                "  │  Manage: https://nullseal.com/manage                     │",
                BOTTOM,
            ]
        );
        assert_eq!(out[17], BLANK);
        assert_eq!(out[18], "  QR Code:");
        assert!(out.len() > 20, "the QR block follows");
    }

    #[test]
    fn p2p_session_output_shows_a_six_character_id_plain() {
        let out = plain(p2p_share_lines("k7m9xq", "https://nullseal.com/p2p/k7m9xq"));
        assert_eq!(
            &out[..9],
            [
                BLANK,
                "  ✓ P2P session created",
                BLANK,
                TOP,
                "  │ P2P Session                                              │",
                RULE,
                "  │  ID: k7m9xq                                              │",
                "  │  URL: https://nullseal.com/p2p/k7m9xq                    │",
                "  │  CLI: nullseal get k7m9xq                                │",
            ]
        );
        assert_eq!(out[9], BOTTOM);
        assert_eq!(out[10], BLANK);
        assert_eq!(out[11], "  QR Code:");
        assert_eq!(out[out.len() - 2], BLANK);
        assert_eq!(out[out.len() - 1], "  › Waiting for recipient…");
    }

    #[test]
    fn no_session_line_has_a_dash_in_its_id() {
        let out = plain(p2p_share_lines("k7m9xq", "https://nullseal.com/p2p/k7m9xq"));
        let id_lines: Vec<&String> = out.iter().filter(|l| l.contains("ID:") || l.contains("URL:") || l.contains("CLI:")).collect();
        assert_eq!(id_lines.len(), 3);
        for line in id_lines {
            assert!(!line.contains('-'), "{line}");
        }
    }

    #[test]
    fn with_no_link_the_url_row_and_the_qr_code_are_left_out_and_the_id_owner_code_and_hint_still_print() {
        let out = plain(server_share_lines("k7m29xqp", None, "k7m29xqp@secret", "https://nullseal.com/manage"));
        let all = out.join("\n");
        assert!(all.contains("ID: k7m29xqp") && all.contains("CLI: nullseal get k7m29xqp") && all.contains("Code: k7m29xqp@secret"), "{all}");
        assert!(!all.contains("URL:") && !all.contains("QR Code"), "{all}");
        let rows = server_share_rows("k7m29xqp", None);
        assert_eq!(rows.iter().map(|r| r.0).collect::<Vec<_>>(), ["ID:", "CLI:"]);
        let with = server_share_rows("k7m29xqp", Some("https://x/s/k7m29xqp"));
        assert_eq!(with.iter().map(|r| r.0).collect::<Vec<_>>(), ["ID:", "URL:", "CLI:"]);
    }

    #[test]
    fn a_dashed_id_field_from_a_server_is_printed_plain_in_the_row_and_the_hint() {
        // H4: whatever core put in the `ID:` field, the CLI writes no dash.
        let out = plain(server_share_lines("k7m2-9xqp-4tna", Some("https://x/s/k7m29xqp4tna"), "o", "m"));
        assert!(out.contains(&"  │  ID: k7m29xqp4tna                                        │".to_owned()), "{out:?}");
        assert!(out.iter().any(|l| l.contains("CLI: nullseal get k7m29xqp4tna")), "{out:?}");
        let rows = server_share_rows("K7M2 9XQP-4TNA", Some("u"));
        assert_eq!(rows[0].1, "K7M29XQP4TNA");
        assert_eq!(rows[2].1, format!("{CYAN}nullseal get K7M29XQP4TNA{RESET}"));

        let out = plain(p2p_share_lines("k7m-9xq", "https://x/p2p/k7m9xq"));
        assert!(out.iter().any(|l| l.contains("ID: k7m9xq ")), "{out:?}");
        assert!(out.iter().any(|l| l.contains("CLI: nullseal get k7m9xq")), "{out:?}");
        assert!(!out.iter().any(|l| l.contains("k7m-9xq")), "{out:?}");
    }

    #[test]
    fn the_hint_row_is_coloured_cyan() {
        let rows = p2p_session_rows("k7m9xq", "u");
        assert_eq!(rows[2].1, format!("{CYAN}nullseal get k7m9xq{RESET}"));
    }

    #[test]
    fn the_local_box_is_unchanged() {
        let out = plain(local_share_lines("10.0.0.2:4000"));
        assert_eq!(out[1], "  ✓ Local share ready");
        assert_eq!(out[4], "  │ Local Transfer                                           │");
        assert_eq!(out[6], "  │  Address: 10.0.0.2:4000                                  │");
        assert_eq!(out[7], "  │  CLI: nullseal get --local                               │");
        assert_eq!(out[8], "  │  Direct: nullseal get --local -a 10.0.0.2:4000           │");
        assert_eq!(out[10], BLANK);
        assert_eq!(out[11], "  › Waiting for recipient…");
    }

    #[test]
    fn the_qr_block_has_a_caption_and_two_column_indented_rows() {
        let out = qr_lines("https://nullseal.com/p2p/k7m9xq");
        assert_eq!(strip_ansi(&out[0]), "  QR Code:");
        assert!(out.len() > 5);
        assert!(out[1..].iter().all(|l| l.starts_with("  ")));
    }

    #[test]
    fn a_url_the_qr_encoder_rejects_leaves_only_the_caption() {
        let out = qr_lines(&"x".repeat(5000));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn the_printers_write_exactly_the_lines_they_build() {
        let _ = take_captured();
        print_server_share_result("k7m29xqp4tna", Some("https://s/s/k7m29xqp4tna"), "o", "m");
        assert_eq!(take_captured(), server_share_lines("k7m29xqp4tna", Some("https://s/s/k7m29xqp4tna"), "o", "m"));
        print_p2p_share_result("k7m9xq", "https://s/p2p/k7m9xq");
        assert_eq!(take_captured(), p2p_share_lines("k7m9xq", "https://s/p2p/k7m9xq"));
        print_local_share_result("127.0.0.1:4000");
        assert_eq!(take_captured(), local_share_lines("127.0.0.1:4000"));
    }

    // ── status and warn ──────────────────────────────────────────────────

    #[test]
    fn status_and_warn_lines_by_mode() {
        assert_eq!(status_line("done", true, true), None);
        assert_eq!(warn_line("careful", true, false), None);
        assert_eq!(status_line("done", false, false).unwrap(), "  ✓ done");
        assert_eq!(status_line("done", false, true).unwrap(), "  \x1b[1;32m✓\x1b[0m done");
        assert_eq!(warn_line("careful", false, false).unwrap(), "  ⚠ careful");
        assert_eq!(warn_line("careful", false, true).unwrap(), "  \x1b[1;33m⚠\x1b[0m careful");
    }

    #[test]
    fn status_and_warn_write_nothing_in_pipe_mode() {
        let _ = take_captured();
        status_with("hidden", true, false);
        warn_with("hidden", true, true);
        assert_eq!(take_captured(), Vec::<String>::new());
        status_with("shown", false, false);
        warn_with("shown", false, true);
        assert_eq!(take_captured(), ["  ✓ shown", "  \x1b[1;33m⚠\x1b[0m shown"]);
    }

    #[test]
    fn the_public_status_and_warn_are_silent_under_pipe() {
        // The wrappers pass the process-wide mode: under `--pipe` nothing is written.
        let _exclusive = super::super::log::exclusive_mode();
        super::super::log::init(super::super::log::Verbosity::Pipe);
        let _ = take_captured();
        status("hidden");
        warn("hidden");
        let written = take_captured();
        super::super::log::init(super::super::log::Verbosity::Normal);
        assert_eq!(written, Vec::<String>::new());
    }

    #[test]
    fn status_and_warn_write_their_line_in_each_colour_mode() {
        // Explicit modes: what the test runner's stderr is (a pipe or a terminal)
        // must not matter.
        let _ = take_captured();
        status_with("synced", false, false);
        warn_with("heads up", false, false);
        status_with("synced", false, true);
        warn_with("heads up", false, true);
        assert_eq!(
            take_captured(),
            [
                "  ✓ synced",
                "  ⚠ heads up",
                "  \x1b[1;32m✓\x1b[0m synced",
                "  \x1b[1;33m⚠\x1b[0m heads up",
            ]
        );
    }

    #[test]
    fn a_spinner_that_does_not_animate_starts_no_thread() {
        let spinner = Spinner::start_if(false, "working");
        assert!(spinner.handle.is_none());
        assert!(spinner.stop.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn an_animating_spinner_runs_a_thread_until_dropped() {
        let spinner = Spinner::start_if(true, "working");
        assert!(spinner.handle.is_some());
        let stop = spinner.stop.clone();
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(!stop.load(std::sync::atomic::Ordering::Relaxed), "still spinning");
        drop(spinner);
        assert!(stop.load(std::sync::atomic::Ordering::Relaxed), "drop stops it");
    }

    // Task 299, byte-for-byte guard: the non-pipe lines, for fixed inputs, equal what the code at
    // 6aa74de (v0.19.3) wrote. The fixtures were captured from that untouched code (a throwaway
    // test wrote `lines.join("\n")` of each builder), then this test was added.
    #[test]
    fn the_non_pipe_share_lines_are_byte_identical_to_v0_19_3() {
        let fixture = |text: &str| text.to_owned();
        let join = |lines: Vec<String>| lines.join("\n");
        assert_eq!(
            join(server_share_lines("k7m9xq2p", Some("https://site.test/s/k7m9xq2p"), "k7m9xq2p@ownersecret", "https://site.test/manage")),
            fixture(include_str!("../../tests/fixtures/share_lines/server_with_link.txt"))
        );
        assert_eq!(
            join(server_share_lines("k7m9xq2p", None, "k7m9xq2p@ownersecret", "")),
            fixture(include_str!("../../tests/fixtures/share_lines/server_no_link.txt"))
        );
        assert_eq!(
            join(p2p_share_lines("k7m9xq", "https://site.test/p2p/k7m9xq")),
            fixture(include_str!("../../tests/fixtures/share_lines/p2p.txt"))
        );
        assert_eq!(
            join(local_share_lines("192.0.2.7:4321")),
            fixture(include_str!("../../tests/fixtures/share_lines/local.txt"))
        );
    }

    // ── task 299: the pipe text ──────────────────────────────────────────────────

    #[test]
    fn the_pipe_text_is_the_link_and_the_owner_code_for_an_upload() {
        assert_eq!(
            server_pipe_text("k7m9xq2p", Some("https://site.test/s/k7m9xq2p"), "k7m9xq2p@ownersecret"),
            "https://site.test/s/k7m9xq2p\nk7m9xq2p@ownersecret\n"
        );
    }

    #[test]
    fn the_pipe_text_without_a_link_is_the_bare_id_and_the_owner_code() {
        assert_eq!(server_pipe_text("k7m9xq2p", None, "k7m9xq2p@ownersecret"), "k7m9xq2p\nk7m9xq2p@ownersecret\n");
        // An ID is never written with a dash.
        assert_eq!(server_pipe_text("k7m9-xq2p", None, "c"), "k7m9xq2p\nc\n");
    }

    #[test]
    fn the_pipe_text_for_p2p_and_local_is_one_line() {
        assert_eq!(pipe_share_text("https://site.test/p2p/k7m9xq", None), "https://site.test/p2p/k7m9xq\n");
        assert_eq!(pipe_share_text("https://site.test/sync/k7m9xq", None), "https://site.test/sync/k7m9xq\n");
        assert_eq!(pipe_share_text("192.0.2.7:4321", None), "192.0.2.7:4321\n");
    }

    #[test]
    fn the_pipe_text_has_no_colour_box_label_or_blank_line() {
        let text = server_pipe_text("k7m9xq2p", Some("https://site.test/s/k7m9xq2p"), "k7m9xq2p@ownersecret");
        assert!(!text.contains('\x1b') && !text.contains('│') && !text.contains("URL:") && !text.contains("\n\n"));
        assert!(text.ends_with('\n') && !text.ends_with("\n\n") && text.lines().count() == 2);
    }

    /// A writer that records what it is given and can refuse it.
    struct Sink {
        writes: Vec<Vec<u8>>,
        flushes: usize,
        fail: bool,
    }

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.writes.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            if self.fail {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            Ok(())
        }
    }

    #[test]
    fn the_pipe_text_goes_out_in_one_write_and_is_flushed() {
        let mut sink = Sink { writes: vec![], flushes: 0, fail: false };
        write_pipe_text(&mut sink, "link\ncode\n");
        assert_eq!(sink.writes, vec![b"link\ncode\n".to_vec()]);
        assert_eq!(sink.flushes, 1);
    }

    #[test]
    fn a_failing_stdout_is_ignored_without_a_panic() {
        let mut sink = Sink { writes: vec![], flushes: 0, fail: true };
        write_pipe_text(&mut sink, "link\ncode\n");
        assert_eq!(sink.flushes, 1, "the flush is tried all the same");
    }
}
