//! Pure decision engines for the direct multi-file transfer (task 058).
//!
//! No I/O: the sender's plan is a function of two manifests, the receiver's
//! verdicts are functions of paths and hashes handed in by the caller. SHA-256
//! lives here because hashing bytes is arithmetic, not I/O — the *reading* of
//! those bytes happens in `commands::sync_flow`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::protocol::{
    batch_list, ControlFrame, FileEntry, PathHash, TransferError, TransferMode, MANIFEST_BATCH,
    MAX_LIST_PAYLOAD, PROTO_VERSION,
};

/// SHA-256 of `data` as lower-case hex (same encoding as `crypto::sha256_bytes`,
/// duplicated here so the pure module has no dependency on the crypto adapter).
/// One-shot counterpart of [`Hasher`], which the streaming file paths use.
#[allow(dead_code)]
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    crate::crypto::hex_lower(&Sha256::digest(data))
}

/// Streaming SHA-256 so a large file can be hashed without being buffered whole.
#[derive(Default)]
pub struct Hasher(Sha256);

impl Hasher {
    pub fn new() -> Self {
        Self(Sha256::new())
    }
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    pub fn finish(self) -> String {
        crate::crypto::hex_lower(&self.0.finalize())
    }
}

/// Validate one incoming relative path, mirroring 051's zip-slip guard.
///
/// Rejects absolute paths, `..`, `.`, empty paths and empty components, nul
/// bytes, backslashes (a Windows separator would escape on POSIX and vice versa)
/// and Windows drive prefixes. A rejection aborts the whole run — a partial file
/// is never applied.
pub fn validate_rel_path(path: &str) -> Result<(), TransferError> {
    validate_rel_path_escape(path)?;
    for component in path.split('/') {
        if let Some(reason) = non_portable_component(component) {
            return Err(TransferError::UnsafePath { path: path.to_string(), reason: reason.to_string() });
        }
    }
    Ok(())
}

/// The escape checks alone (the checks [`validate_rel_path`] makes before its portability ones, task 158):
/// empty, NUL, backslash, absolute, drive prefix, `.`/`..`/empty components. A
/// path that fails these could leave the folder it is applied under. A delete
/// announced by the peer is checked with this and with membership in the
/// receiver's own listing, not with the portable classes (task 158, fix pass 1):
/// a stale `Icon\r` already on the receiver's disk must not abort a sync.
pub fn validate_rel_path_escape(path: &str) -> Result<(), TransferError> {
    let bad = |reason: &str| {
        Err(TransferError::UnsafePath { path: path.to_string(), reason: reason.to_string() })
    };
    if path.is_empty() {
        return bad("empty path");
    }
    if path.contains('\0') {
        return bad("nul byte");
    }
    if path.contains('\\') {
        return bad("backslash");
    }
    if path.starts_with('/') {
        return bad("absolute path");
    }
    // C:, c:\… — a drive-qualified path is absolute on Windows.
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return bad("windows drive prefix");
    }
    for component in path.split('/') {
        match component {
            "" => return bad("empty path component"),
            "." => return bad("\".\" component"),
            ".." => return bad("\"..\" traversal"),
            _ => {}
        }
    }
    Ok(())
}

/// The portable-name rule for one component (task 158): what Windows cannot
/// hold, refused on **every** platform so that a name one CLI accepts, every CLI
/// accepts (and so the rule is the same, and tested, on macOS). Returns the
/// reason, or `None` for a portable name.
///
/// Refuses: a colon anywhere (`a:b`, `x::$DATA` — a stream suffix); a trailing
/// dot or space (Win32 trims it, so `...` can resolve to the folder itself);
/// a Windows reserved device name, case-insensitive, with or without an
/// extension (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`,
/// `CONIN$`, `CONOUT$`, and `COM`/`LPT` followed by `¹`, `²` or `³`).
/// Control characters and `< > " | ? *` (Windows file-name characters) are refused too.
fn non_portable_component(component: &str) -> Option<&'static str> {
    if component.chars().any(|c| c.is_control()) {
        return Some("control character");
    }
    if component.contains(':') {
        return Some("colon (a Windows drive or stream marker)");
    }
    if component.contains(['<', '>', '"', '|', '?', '*']) {
        return Some("character Windows does not allow (< > \" | ? *)");
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Some("trailing dot or space");
    }
    // The device name is what precedes the first dot, without trailing spaces:
    // `nul.txt` and `NUL .txt` both open the device.
    let stem = component.split('.').next().unwrap_or("").trim_end_matches(' ');
    if is_reserved_device_name(stem) {
        return Some("reserved Windows device name");
    }
    None
}

fn is_reserved_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            let mut chars = rest.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                return c.is_ascii_digit() || "\u{b9}\u{b2}\u{b3}".contains(c);
            }
        }
    }
    false
}

/// A folder that is received into `-o` (a folder share, a `--sync` root) may not
/// be hidden (task 158): `.ssh.zip` with `-o ~` and `--replace-delete` would
/// prune `~/.ssh`. Dot-names inside a folder, and dot-files received as files,
/// are not affected.
fn refuse_hidden_folder(name: &str) -> Result<(), TransferError> {
    if name.starts_with('.') {
        return Err(TransferError::UnsafePath {
            path: name.to_string(),
            reason: "a folder whose name starts with a dot is refused".to_string(),
        });
    }
    Ok(())
}

/// Validate one **single path component** — the shared folder's name (task 064).
///
/// Stricter than [`validate_rel_path`] on exactly one point: a component may not
/// contain a separator. Everything else (`..`, `.`, empty, nul, backslash,
/// absolute, Windows drive prefix) is rejected by the shared rules, so the two
/// stay in lockstep by construction.
///
/// The name arrives **from the peer** and decides where files land, so a
/// violation must abort the sync rather than be sanitised away.
pub fn validate_path_component(name: &str) -> Result<(), TransferError> {
    validate_rel_path(name)?;
    if name.contains('/') {
        return Err(TransferError::UnsafePath {
            path: name.to_string(),
            reason: "path separator".to_string(),
        });
    }
    Ok(())
}

/// The receiver's sync root: `<output_dir>/<folder>`.
///
/// Pure — it only validates and joins; creating the directory (and refusing a
/// non-directory already sitting there) is the caller's I/O job. Because
/// `folder` is a validated single component, the result is always exactly one
/// level below `output_dir`: no traversal, no absolute redirect.
pub fn sync_root(output_dir: &Path, folder: &str) -> Result<PathBuf, TransferError> {
    validate_path_component(folder)?;
    refuse_hidden_folder(folder)?;
    Ok(output_dir.join(folder))
}

/// Where a received file is saved: `<output_dir>/<filename>` (task 144).
///
/// Pure — it only validates and joins. `filename` comes **from the other side**
/// (the server on an upload, the sender on `--p2p` and `--local`), so it must be
/// one plain name: [`validate_path_component`] refuses an absolute path, `..`,
/// a separator of either kind, a drive prefix, an empty name and a NUL, the same
/// rule `--sync` applies to its folder name. The result is always exactly one
/// level below `output_dir`. A violation is refused, never sanitised: keeping
/// only the last component would quietly save a file the sender did not name.
pub fn received_file_path(output_dir: &Path, filename: &str) -> Result<PathBuf, TransferError> {
    validate_path_component(filename)?;
    Ok(output_dir.join(filename))
}

/// Where a received folder share is extracted: `<output_dir>/<name without .zip>`
/// (task 144).
///
/// Pure, like [`received_file_path`]. The folder name is the archive's name
/// without its final `.zip` (matched case-insensitively); that stem must itself
/// be one plain name, so `.zip`, `..zip` and `...zip` — whose stems are empty,
/// `.` and `..` — are refused: they would extract into `output_dir` itself or
/// its parent, where `--replace-delete` then deletes what the archive lacks. The
/// refusal says which: "the folder it would extract into is empty" (or `"."`,
/// `".."`).
/// A name that does not end in `.zip` is validated whole.
pub fn received_folder_root(output_dir: &Path, archive_name: &str) -> Result<PathBuf, TransferError> {
    const SUFFIX: &str = ".zip";
    let split = archive_name.len().wrapping_sub(SUFFIX.len());
    let stem = if archive_name.len() >= SUFFIX.len()
        && archive_name.is_char_boundary(split)
        && archive_name[split..].eq_ignore_ascii_case(SUFFIX)
    {
        &archive_name[..split]
    } else {
        archive_name
    };
    // Say what the share would extract into, not only that a rule failed: a
    // stripped `.zip` that leaves nothing, `.` or `..` is `-o` itself or its parent.
    if stem.len() != archive_name.len() {
        let what = match stem {
            "" => Some("empty"),
            "." => Some("\".\""),
            ".." => Some("\"..\""),
            _ => None,
        };
        if let Some(what) = what {
            return Err(TransferError::UnsafePath {
                path: stem.to_string(),
                reason: format!("the folder it would extract into is {what}"),
            });
        }
    }
    validate_path_component(stem)?;
    refuse_hidden_folder(stem)?;
    Ok(output_dir.join(stem))
}

/// The reason a name rule gave (task 158: shared by the receive refusal and the
/// send-side check), without the raw path [`TransferError`]'s `Display` prints.
pub fn refusal_reason(error: &TransferError) -> String {
    match error {
        TransferError::UnsafePath { reason, .. } => reason.clone(),
        other => other.to_string(),
    }
}

/// The one-line refusal shown when a received name is not safe (task 144).
///
/// `name` is attacker-chosen, so it appears only through [`escape_name`] — a raw
/// name could carry terminal escape sequences. The reason comes from the
/// refusing rule, which is a fixed string.
pub fn received_name_refusal(name: &str, error: &TransferError) -> String {
    let reason = refusal_reason(error);
    format!("Refused the received file name \"{}\": {reason}. Nothing was written.", escape_name(name))
}

/// Whether `c` must not reach a terminal as itself: every control character
/// (C0, DEL, C1: an ESC starts a terminal sequence, a CR overwrites the line), the line
/// and paragraph separators and every format character (General_Category Cf: the
/// bidirectional controls that make a name read as another name, the zero-width
/// characters, a soft hyphen, a byte-order mark, the tag characters), which `std` has
/// no test for, so they are listed.
fn is_unprintable(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}

/// Task 160: a name that came from the other side, ready to print. Every character
/// [`is_unprintable`] holds, and the backslash itself (so an escape written out as text
/// cannot be mistaken for an escaped character), is shown as `\u{<hex>}` (an ESC as
/// `\u{1b}`); everything else, quotes and non-ASCII letters included, is shown as it is.
/// The one helper every message that shows a received name, an archive entry name or
/// other text the peer chose goes through (`Saved:`, the extension prompt, the symlink
/// warning, `Extracted into`, `archive kept`, the refusals, an unsafe entry name, a peer's
/// abort reason, a content type, a folder name).
pub fn escape_name(name: &str) -> String {
    escape_with(name, true)
}

fn escape_with(name: &str, backslash: bool) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if is_unprintable(c) || (backslash && c == '\\') {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// [`escape_name`] for a path. Where the separator is a backslash (Windows) it is left as
/// it is: it is the path, not a character of a name.
pub fn escape_path(path: &Path) -> String {
    escape_with(&path.display().to_string(), std::path::MAIN_SEPARATOR != '\\')
}

/// The sealed refusal carries its reason padded to this many bytes, so the length of the
/// sealed message says nothing about which rule refused (task 160).
pub const REASON_PAD_BYTES: usize = 256;

/// The reason as exactly [`REASON_PAD_BYTES`] bytes: cut on a character boundary if it is
/// longer (no rule's is), then padded with NULs (a reason has none).
pub fn pad_reason(reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(REASON_PAD_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = reason.as_bytes()[..end].to_vec();
    out.resize(REASON_PAD_BYTES, 0);
    out
}

/// The reason in a padded body, or `None` unless the body is exactly [`REASON_PAD_BYTES`]
/// long and text.
pub fn unpad_reason(body: &[u8]) -> Option<String> {
    if body.len() != REASON_PAD_BYTES {
        return None;
    }
    let end = body.iter().rposition(|b| *b != 0).map_or(0, |last| last + 1);
    String::from_utf8(body[..end].to_vec()).ok()
}

/// Task 160: a received name the recipient refuses, before anything is written.
/// `Display` is the recipient's own one-line message ([`received_name_refusal`]);
/// [`NameRefusal::reason`] is what the sender is told, sealed: the fixed reason of
/// the rule and nothing else, never a path of this machine.
#[derive(Debug)]
pub struct NameRefusal {
    reason: String,
    message: String,
}

impl NameRefusal {
    pub fn new(name: &str, error: &TransferError) -> NameRefusal {
        NameRefusal { reason: refusal_reason(error), message: received_name_refusal(name, error) }
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Display for NameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NameRefusal {}

/// The error a sender ends with when the recipient refused the name (task 160):
/// typed, so a retry loop can tell it from a dropped connection. `Display` is
/// [`peer_refused_sentence`].
#[derive(Debug)]
pub struct PeerRefused(String);

impl PeerRefused {
    pub fn new(reason: &str) -> PeerRefused {
        PeerRefused(peer_refused_sentence(reason))
    }
}

impl std::fmt::Display for PeerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PeerRefused {}

/// The longest reason the sender accepts from a recipient, in bytes. Every reason
/// the rules give is far shorter; a longer one is cut (and still escaped) so a
/// peer cannot fill the terminal.
pub const MAX_PEER_REASON_BYTES: usize = REASON_PAD_BYTES;

/// What a sender ends with when the recipient refused the name (task 160). The
/// reason came from the other side, so it is escaped and cut like a name.
pub fn peer_refused_sentence(reason: &str) -> String {
    let mut end = reason.len().min(MAX_PEER_REASON_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    let cut = if end < reason.len() { "\u{2026}" } else { "" };
    format!(
        "The recipient refused this transfer: it will not accept the name of what you are sending ({}{cut}). Rename it and try again. Nothing was saved.",
        escape_name(&reason[..end])
    )
}

/// Shared hello check: the version must match exactly and the declared mode must
/// be the one this side is running. Used by sender and receiver alike.
pub fn check_hello(
    proto_version: u16,
    mode: TransferMode,
    expected: TransferMode,
) -> Result<(), TransferError> {
    if proto_version != PROTO_VERSION {
        return Err(TransferError::VersionMismatch { ours: PROTO_VERSION, theirs: proto_version });
    }
    if mode != expected {
        return Err(TransferError::ModeMismatch { expected, actual: mode });
    }
    Ok(())
}

/// Our own hello frame. `folder` is the shared directory's base name on the
/// sender side and `None` on the receiver side (it has nothing to announce).
pub fn hello_frame(mode: TransferMode, folder: Option<String>) -> ControlFrame {
    ControlFrame::Hello { proto_version: PROTO_VERSION, mode, folder }
}

/// What the sender does after a `FileFail`: one retry per file, then abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailAction {
    Retry,
    Abort,
}

/// Sender side: owns the source manifest and derives the transfer plan from the
/// receiver's answer (equal hash → skipped; new/changed → sent; receiver-extra →
/// announced for pruning).
pub struct SenderEngine {
    manifest: Vec<FileEntry>,
    plan: Vec<FileEntry>,
    delete_paths: Vec<String>,
    skipped: usize,
    retried: BTreeSet<String>,
}

impl SenderEngine {
    /// `files` must be sorted+deduplicated by path (the walker guarantees both).
    pub fn new(files: Vec<FileEntry>) -> Self {
        Self {
            manifest: files,
            plan: Vec::new(),
            delete_paths: Vec::new(),
            skipped: 0,
            retried: BTreeSet::new(),
        }
    }

    /// The full source list, split into wire-sized batches. Always sent — even
    /// when the diff turns out empty — because `--replace-delete` cannot compute
    /// the prune set without it (spec §4).
    pub fn manifest_batches(&self) -> Vec<ControlFrame> {
        let empty = ControlFrame::Manifest { files: Vec::new(), more: false };
        let runs = batch_list(&self.manifest, MANIFEST_BATCH, MAX_LIST_PAYLOAD, &empty);
        let count = runs.len();
        runs.into_iter()
            .enumerate()
            .map(|(i, run)| ControlFrame::Manifest { files: run.to_vec(), more: i + 1 < count })
            .collect()
    }

    /// Diff the receiver's `{path, hash}` list against the source manifest.
    pub fn on_manifest_ack(&mut self, remote: &[PathHash]) {
        let remote_map: BTreeMap<&str, &str> =
            remote.iter().map(|p| (p.path.as_str(), p.hash.as_str())).collect();
        let source: BTreeSet<&str> = self.manifest.iter().map(|f| f.path.as_str()).collect();

        self.plan.clear();
        self.skipped = 0;
        for entry in &self.manifest {
            match remote_map.get(entry.path.as_str()) {
                // Equal hash → skipped. This is the whole point of the mode: a
                // steady-state re-run transfers nothing.
                Some(hash) if *hash == entry.hash => self.skipped += 1,
                _ => self.plan.push(entry.clone()),
            }
        }
        self.delete_paths = remote
            .iter()
            .map(|p| p.path.clone())
            .filter(|p| !source.contains(p.as_str()))
            .collect();
        self.delete_paths.sort();
    }

    /// Files that must actually travel, in manifest order.
    pub fn plan(&self) -> &[FileEntry] {
        &self.plan
    }

    /// Destination files absent from the source (the receiver decides whether to
    /// act on them — see [`ReceiverEngine::delete_decision`]).
    pub fn delete_paths(&self) -> &[String] {
        &self.delete_paths
    }

    /// [`Self::delete_paths`] as the `Delete` frames that carry it: as many as `max_payload` (what
    /// one message of the transport carries) needs, with no entry limit; none for an empty list.
    pub fn delete_batches(&self, max_payload: usize) -> Vec<ControlFrame> {
        if self.delete_paths.is_empty() {
            return Vec::new();
        }
        batch_list(&self.delete_paths, usize::MAX, max_payload, &ControlFrame::Delete { paths: Vec::new() })
            .into_iter()
            .map(|run| ControlFrame::Delete { paths: run.to_vec() })
            .collect()
    }

    /// Files the receiver already had byte-identical.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    /// Total bytes the plan will move.
    pub fn planned_bytes(&self) -> u64 {
        self.plan.iter().map(|f| f.size).sum()
    }

    /// One retry per file, then a typed abort.
    pub fn on_file_fail(&mut self, path: &str) -> FailAction {
        if self.retried.insert(path.to_string()) {
            FailAction::Retry
        } else {
            FailAction::Abort
        }
    }
}

/// Why a prune request was not carried out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepReason {
    /// The receiver was not invoked with `--replace-delete`.
    NotRequested,
    /// The sender's manifest was empty while the destination was not — almost
    /// certainly a wrong source directory (spec §4). `--yes` overrides.
    FatFingerGuard,
}

/// Outcome of a `Delete` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteDecision {
    /// Remove exactly these paths.
    Prune(Vec<String>),
    /// Leave `count` stale files in place, for this reason.
    Keep { count: usize, reason: KeepReason },
}

/// Receiver side: validates every incoming path, verifies every file hash, and
/// gates the prune set.
pub struct ReceiverEngine {
    local: Vec<PathHash>,
    /// The paths of `local`: all a prune may ever touch.
    listed: BTreeSet<String>,
    /// What the `Delete` frames so far asked about, waiting for `Done`: listed paths only,
    /// each once, and why they stay if they do. `None` until a frame arrives.
    prune: Option<(BTreeSet<String>, Option<KeepReason>)>,
    allow_delete: bool,
    confirm_delete_all: bool,
    source: BTreeSet<String>,
    manifest_complete: bool,
}

impl ReceiverEngine {
    /// `local` is the destination's current `{path, hash}` list; `allow_delete`
    /// is `--replace-delete`; `confirm_delete_all` is `--yes` (bypasses the
    /// fat-finger guard only).
    pub fn new(local: Vec<PathHash>, allow_delete: bool, confirm_delete_all: bool) -> Self {
        Self {
            listed: local.iter().map(|p| p.path.clone()).collect(),
            local,
            prune: None,
            allow_delete,
            confirm_delete_all,
            source: BTreeSet::new(),
            manifest_complete: false,
        }
    }

    /// Accumulate one manifest batch, validating every path up front.
    pub fn on_manifest(&mut self, files: &[FileEntry], more: bool) -> Result<(), TransferError> {
        for f in files {
            validate_rel_path(&f.path)?;
            self.source.insert(f.path.clone());
        }
        if !more {
            self.manifest_complete = true;
        }
        Ok(())
    }

    pub fn manifest_complete(&self) -> bool {
        self.manifest_complete
    }

    /// Number of files the sender declared.
    pub fn source_count(&self) -> usize {
        self.source.len()
    }

    /// Our answer to the manifest, in wire-sized batches.
    pub fn ack_batches(&self) -> Vec<ControlFrame> {
        let empty = ControlFrame::ManifestAck { files: Vec::new(), more: false };
        let runs = batch_list(&self.local, MANIFEST_BATCH, MAX_LIST_PAYLOAD, &empty);
        let count = runs.len();
        runs.into_iter()
            .enumerate()
            .map(|(i, run)| ControlFrame::ManifestAck { files: run.to_vec(), more: i + 1 < count })
            .collect()
    }

    /// Validate a `FileBegin` path before a single byte is written. A file delivered in this run
    /// is never pruned: its path leaves the listing and whatever the `Delete` frames collected.
    pub fn on_file_begin(&mut self, path: &str) -> Result<(), TransferError> {
        validate_rel_path(path)?;
        self.listed.remove(path);
        if let Some((collected, _)) = self.prune.as_mut() {
            collected.remove(path);
        }
        Ok(())
    }

    /// Verify a finished file: `expected` from `FileEnd`, `actual` computed over
    /// the bytes received.
    pub fn verify(&self, path: &str, expected: &str, actual: &str) -> Result<(), TransferError> {
        if expected == actual {
            Ok(())
        } else {
            Err(TransferError::HashMismatch { path: path.to_string() })
        }
    }

    /// Gate the sender's prune set.
    ///
    /// - Not `--replace-delete` → keep everything (and the caller logs
    ///   "N stale files kept").
    /// - Empty source manifest + non-empty destination → refuse unless `--yes`.
    /// - Any unsafe path in the request aborts the run.
    pub fn delete_decision(&self, requested: &[String]) -> Result<DeleteDecision, TransferError> {
        // Only the escape checks, and only paths the receiver itself lists: a stale
        // name the portable rule would refuse is already on this disk and must
        // still be keepable or prunable (task 158, fix pass 1).
        for p in requested {
            validate_rel_path_escape(p)?;
        }
        if !self.allow_delete {
            return Ok(DeleteDecision::Keep {
                count: requested.len(),
                reason: KeepReason::NotRequested,
            });
        }
        // Fat-finger guard: an empty source against a populated destination is
        // almost always a mistyped source directory, not a request to wipe.
        if self.source.is_empty() && !self.local.is_empty() && !self.confirm_delete_all {
            return Ok(DeleteDecision::Keep {
                count: requested.len(),
                reason: KeepReason::FatFingerGuard,
            });
        }
        // A path the receiver does not list is not its file to delete.
        Ok(DeleteDecision::Prune(self.only_listed(requested)))
    }

    fn only_listed(&self, requested: &[String]) -> Vec<String> {
        requested.iter().filter(|p| self.listed.contains(p.as_str())).cloned().collect()
    }

    /// One `Delete` frame as it arrives: checked like a whole request
    /// ([`Self::delete_decision`]) and collected. Nothing is deleted before [`Self::take_prune`],
    /// so an unsafe path in any frame leaves every frame unapplied. A frame that had to be kept
    /// keeps the whole prune.
    pub fn on_delete(&mut self, requested: &[String]) -> Result<(), TransferError> {
        let (paths, keep) = match self.delete_decision(requested)? {
            DeleteDecision::Prune(paths) => (paths, None),
            DeleteDecision::Keep { reason, .. } => (self.only_listed(requested), Some(reason)),
        };
        let (collected, kept_for) = self.prune.get_or_insert_with(Default::default);
        collected.extend(paths);
        *kept_for = kept_for.or(keep);
        Ok(())
    }

    /// What to do with all the collected frames, to be called once, at `Done`; `None` when no
    /// `Delete` frame arrived.
    pub fn take_prune(&mut self) -> Option<DeleteDecision> {
        self.prune.take().map(|(paths, keep)| match keep {
            Some(reason) => DeleteDecision::Keep { count: paths.len(), reason },
            None => DeleteDecision::Prune(paths.into_iter().collect()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(path: &str, hash: &str) -> FileEntry {
        FileEntry { path: path.into(), size: 10, mode: 0o644, hash: hash.into() }
    }
    fn ph(path: &str, hash: &str) -> PathHash {
        PathHash { path: path.into(), hash: hash.into() }
    }
    /// The `(files, more)` of a manifest frame; anything else carries no files.
    fn manifest_parts(frame: &ControlFrame) -> (Vec<FileEntry>, bool) {
        match frame {
            ControlFrame::Manifest { files, more } => (files.clone(), *more),
            _ => (Vec::new(), false),
        }
    }
    /// The files of a manifest-ack frame; anything else carries none.
    fn ack_files(frame: &ControlFrame) -> Vec<PathHash> {
        match frame {
            ControlFrame::ManifestAck { files, .. } => files.clone(),
            _ => Vec::new(),
        }
    }
    fn plan_paths(e: &SenderEngine) -> Vec<&str> {
        e.plan().iter().map(|f| f.path.as_str()).collect()
    }

    // ── hashing ──────────────────────────────────────────────────────────

    #[test]
    fn sha256_matches_the_known_vector_and_the_streaming_hasher() {
        // echo -n "abc" | shasum -a 256
        let expect = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_hex_bytes(b"abc"), expect);
        let mut h = Hasher::new();
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(h.finish(), expect, "streaming must equal one-shot");
    }

    // ── path validation ──────────────────────────────────────────────────

    #[test]
    fn safe_relative_paths_are_accepted() {
        for p in ["a.txt", "sub/b.txt", "sub/deep/c.bin", ".nullsealignore", "tệp.txt", "a..b/c"] {
            assert_eq!(validate_rel_path(p), Ok(()), "{p} should be safe");
        }
    }

    #[test]
    fn every_unsafe_path_shape_is_rejected() {
        let cases = [
            ("", "empty path"),
            ("/etc/passwd", "absolute path"),
            ("../escape.txt", "\"..\" traversal"),
            ("sub/../../escape.txt", "\"..\" traversal"),
            ("..", "\"..\" traversal"),
            (".", "\".\" component"),
            ("./a.txt", "\".\" component"),
            ("sub//b.txt", "empty path component"),
            ("sub/", "empty path component"),
            ("a\0b", "nul byte"),
            ("sub\\evil.txt", "backslash"),
            ("C:/Windows/x.dll", "windows drive prefix"),
            ("c:evil", "windows drive prefix"),
        ];
        for (path, reason) in cases {
            assert_eq!(
                validate_rel_path(path),
                Err(TransferError::UnsafePath { path: path.to_string(), reason: reason.to_string() }),
                "wrong verdict for {path:?}"
            );
        }
    }

    // ── folder name / sync root (task 064) ───────────────────────────────

    #[test]
    fn a_plain_folder_name_is_accepted_as_a_component() {
        for name in ["abc", "proj", "tài-liệu", ".hidden", "a..b", "with space"] {
            assert_eq!(validate_path_component(name), Ok(()), "{name} should be a safe component");
        }
    }

    #[test]
    fn every_escaping_folder_name_is_rejected() {
        // A component is stricter than a relative path: a separator is illegal
        // here even though "sub/b.txt" is a perfectly good relative path.
        let cases = [
            ("sub/b.txt", "path separator"),
            ("a/b", "path separator"),
            ("../../.ssh", "\"..\" traversal"),
            ("..", "\"..\" traversal"),
            (".", "\".\" component"),
            ("", "empty path"),
            ("/etc", "absolute path"),
            ("/", "absolute path"),
            ("evil\\x", "backslash"),
            ("C:\\Windows", "backslash"),
            ("C:Windows", "windows drive prefix"),
            ("a\0b", "nul byte"),
        ];
        for (name, reason) in cases {
            assert_eq!(
                validate_path_component(name),
                Err(TransferError::UnsafePath { path: name.to_string(), reason: reason.to_string() }),
                "wrong verdict for {name:?}"
            );
            assert!(
                sync_root(Path::new("/out"), name).is_err(),
                "{name:?} must never resolve to a sync root"
            );
        }
    }

    #[test]
    fn a_sync_root_is_always_exactly_one_level_under_the_output_dir() {
        assert_eq!(sync_root(Path::new("/out"), "abc").unwrap(), PathBuf::from("/out/abc"));
        assert_eq!(sync_root(Path::new("."), "abc").unwrap(), PathBuf::from("./abc"));
        let root = sync_root(Path::new("/out"), "abc").unwrap();
        assert_eq!(root.parent(), Some(Path::new("/out")), "the root may not escape -o");
    }

    // ── received names (task 144) ────────────────────────────────────────

    #[test]
    fn a_plain_received_file_name_lands_exactly_one_level_under_the_output_dir() {
        for name in ["report.pdf", "a b.txt", "ünïcode.txt", ".hidden", "..notes.txt", "x..y.txt", "proj.zip"] {
            let path = received_file_path(Path::new("/out"), name);
            assert_eq!(path, Ok(PathBuf::from("/out").join(name)), "{name:?} should be accepted");
            let path = path.unwrap();
            assert_eq!(path.parent(), Some(Path::new("/out")), "{name:?} may not escape -o");
        }
    }

    #[test]
    fn every_escaping_received_file_name_is_refused_with_its_reason() {
        let cases = [
            ("", "empty path"),
            (".", "\".\" component"),
            ("..", "\"..\" traversal"),
            ("../x.txt", "\"..\" traversal"),
            ("a/../x.txt", "\"..\" traversal"),
            ("a/b.txt", "path separator"),
            ("/abs.txt", "absolute path"),
            ("a\\b.txt", "backslash"),
            ("C:x.txt", "windows drive prefix"),
            ("a\0b.txt", "nul byte"),
        ];
        for (name, reason) in cases {
            assert_eq!(
                received_file_path(Path::new("/out"), name),
                Err(TransferError::UnsafePath { path: name.to_string(), reason: reason.to_string() }),
                "wrong verdict for {name:?}"
            );
        }
    }

    #[test]
    fn a_folder_share_is_extracted_into_its_name_without_the_final_zip() {
        for (name, folder) in [
            ("proj.zip", "proj"),
            ("Proj.ZIP", "Proj"),
            ("a b.Zip", "a b"),
            ("ünïcode.zip", "ünïcode"),
            ("a.zip.zip", "a.zip"),
            ("x..y.zip", "x..y"),
            // Not ending in `.zip`: the whole name is the folder.
            ("proj", "proj"),
            ("zip", "zip"),
        ] {
            let root = received_folder_root(Path::new("/out"), name);
            assert_eq!(root, Ok(PathBuf::from("/out").join(folder)), "wrong root for {name:?}");
            let root = root.unwrap();
            assert_eq!(root.parent(), Some(Path::new("/out")), "{name:?} may not escape -o");
        }
    }

    #[test]
    fn every_escaping_folder_share_name_is_refused_with_its_reason() {
        // (archive name, the folder name left after `.zip`, the reason). The
        // stems of the first three are "", "." and ".." — `-o` itself and its parent.
        let cases = [
            (".zip", "", "the folder it would extract into is empty"),
            ("..zip", ".", "the folder it would extract into is \".\""),
            ("...zip", "..", "the folder it would extract into is \"..\""),
            ("...ZIP", "..", "the folder it would extract into is \"..\""),
            ("../x.zip", "../x", "\"..\" traversal"),
            ("a/b.zip", "a/b", "path separator"),
            ("/abs.zip", "/abs", "absolute path"),
            ("a\\b.zip", "a\\b", "backslash"),
            ("C:x.zip", "C:x", "windows drive prefix"),
            ("a\0b.zip", "a\0b", "nul byte"),
            // Shorter than ".zip", so no suffix to strip: the name is checked whole.
            ("", "", "empty path"),
            ("..", "..", "\"..\" traversal"),
        ];
        for (name, stem, reason) in cases {
            assert_eq!(
                received_folder_root(Path::new("/out"), name),
                Err(TransferError::UnsafePath { path: stem.to_string(), reason: reason.to_string() }),
                "wrong verdict for {name:?}"
            );
        }
    }

    #[test]
    fn a_multibyte_received_name_never_panics_the_zip_test() {
        // The last four bytes may start inside a character: the name must be
        // judged, not sliced into a panic.
        for name in ["ß", "ïp", "日日", "日本.zİp", "aïp", "ßßß", "日本.zip", "ünï.ZIP"] {
            let _ = received_folder_root(Path::new("/out"), name);
            let _ = received_file_path(Path::new("/out"), name);
        }
        assert_eq!(
            received_folder_root(Path::new("/out"), "日本.zip"),
            Ok(PathBuf::from("/out/日本"))
        );
        assert_eq!(
            received_folder_root(Path::new("/out"), "日本.zİp"),
            Ok(PathBuf::from("/out/日本.zİp")),
            "a dotted capital I is not ASCII 'i': this is not a .zip name"
        );
        assert_eq!(received_folder_root(Path::new("/out"), "日日"), Ok(PathBuf::from("/out/日日")));
    }

    #[test]
    fn the_refusal_names_the_reason_and_shows_the_name_escaped() {
        let err = received_file_path(Path::new("/out"), "../x.txt").unwrap_err();
        assert_eq!(
            received_name_refusal("../x.txt", &err),
            "Refused the received file name \"../x.txt\": \"..\" traversal. Nothing was written."
        );
        // An attacker-chosen name with an escape sequence is shown escaped, never raw.
        let hostile = "\u{1b}[31m/x";
        let err = received_file_path(Path::new("/out"), hostile).unwrap_err();
        let text = received_name_refusal(hostile, &err);
        assert!(!text.contains('\u{1b}'), "no raw ESC byte may reach the terminal: {text:?}");
        assert!(text.contains("\\u{1b}[31m/x"), "{text}");
        // An error that is not a path refusal is described by its own text.
        let text = received_name_refusal("x", &TransferError::MissingFolder);
        assert!(text.contains("did not name the shared folder"), "{text}");
    }

    // ── names shown to the user (task 160) ───────────────────────────────

    /// Every character the helper must not let through, one at a time: the controls, and the
    /// format characters (General_Category Cf) `std` cannot name.
    fn unprintable_chars() -> Vec<char> {
        let mut all: Vec<char> = (0u32..=0x1f).chain(0x7f..=0x9f).filter_map(char::from_u32).collect();
        all.extend(['\u{00AD}', '\u{0600}', '\u{0605}', '\u{061C}', '\u{06DD}', '\u{070F}', '\u{0890}', '\u{08E2}', '\u{180E}']);
        all.extend('\u{200B}'..='\u{200F}');
        all.extend('\u{2028}'..='\u{202E}');
        all.extend('\u{2060}'..='\u{2064}');
        all.extend('\u{2066}'..='\u{206F}');
        all.extend(['\u{FEFF}', '\u{FFF9}', '\u{FFFA}', '\u{FFFB}', '\u{110BD}', '\u{13430}', '\u{1BCA0}', '\u{1D173}', '\u{E0001}', '\u{E0020}', '\u{E0041}', '\u{E007F}']);
        all
    }

    #[test]
    fn the_name_helper_escapes_every_control_and_format_character_and_the_backslash_and_nothing_else() {
        let all = unprintable_chars();
        assert!(all.len() > 100);
        for c in all {
            let expected = format!("a\\u{{{:x}}}b", c as u32);
            assert_eq!(escape_name(&format!("a{c}b")), expected);
        }
        assert_eq!(escape_name("\u{1b}[31mred\u{1b}[0m"), "\\u{1b}[31mred\\u{1b}[0m");
        assert_eq!(escape_name("a\r\nb\tc\0d"), "a\\u{d}\\u{a}b\\u{9}c\\u{0}d");
        // The backslash too, so a typed escape cannot pass for a real one.
        assert_eq!(escape_name("\\u{1b}"), "\\u{5c}u{1b}");
        // Everything printable stays as it is: quotes, non-ASCII letters, dots, spaces, and look-alikes
        // of the refused characters that are letters or spaces, not format characters.
        for plain in ["report.pdf", "a b.txt", "ünïcode \u{65e5}\u{672c}.txt", ".hidden", "q\"uote", "", "\u{1F600}", "\u{3164}", "\u{202F}", "\u{2065}"] {
            assert_eq!(escape_name(plain), plain);
        }
        assert_eq!(escape_path(Path::new("/out/a\u{1b}b")), "/out/a\\u{1b}b");
    }

    #[test]
    fn a_reason_is_padded_to_a_fixed_size_and_comes_back_unpadded_only_from_exactly_that_size() {
        for reason in ["", "r", "reserved Windows device name"] {
            let body = pad_reason(reason);
            assert_eq!(body.len(), REASON_PAD_BYTES);
            assert_eq!(unpad_reason(&body).as_deref(), Some(reason));
        }
        // A reason longer than the size is cut on a character boundary, never in the middle of one.
        let straddling = format!("a{}", "\u{e9}".repeat(REASON_PAD_BYTES));
        let body = pad_reason(&straddling);
        assert_eq!(body.len(), REASON_PAD_BYTES);
        assert_eq!(unpad_reason(&body).unwrap(), format!("a{}", "\u{e9}".repeat(REASON_PAD_BYTES / 2 - 1)));
        // Any other size is not a padded reason; neither is a body that is not text.
        assert_eq!(unpad_reason(&[]), None);
        assert_eq!(unpad_reason(&body[1..]), None);
        assert_eq!(unpad_reason(&[b'a'; REASON_PAD_BYTES + 1]), None);
        assert_eq!(unpad_reason(&[0xff; REASON_PAD_BYTES]), None);
    }

    #[test]
    fn a_refusal_carries_the_reason_alone_and_shows_the_name_escaped() {
        let hostile = "x\u{1b}[2J/y";
        let err = received_file_path(Path::new("/out"), hostile).unwrap_err();
        let refusal = NameRefusal::new(hostile, &err);
        assert_eq!(refusal.reason(), "control character");
        assert!(!refusal.reason().contains("/out") && !refusal.reason().contains("x\u{1b}"), "no path, no name in the reason");
        let shown = refusal.to_string();
        assert_eq!(shown, "Refused the received file name \"x\\u{1b}[2J/y\": control character. Nothing was written.");
        assert!(!shown.contains('\u{1b}'));
    }

    #[test]
    fn the_sentence_a_sender_ends_with_names_the_reason_and_escapes_what_the_peer_sent() {
        assert_eq!(
            peer_refused_sentence("reserved Windows device name"),
            "The recipient refused this transfer: it will not accept the name of what you are sending (reserved Windows device name). Rename it and try again. Nothing was saved."
        );
        let hostile = peer_refused_sentence("\u{1b}[31mgotcha\u{1b}[0m");
        assert!(!hostile.contains('\u{1b}') && hostile.contains("\\u{1b}[31mgotcha"), "{hostile}");
        // A long reason is cut at the limit, on a character boundary, and says so.
        let long = "\u{e9}".repeat(MAX_PEER_REASON_BYTES);
        let cut = peer_refused_sentence(&long);
        assert!(cut.contains(&format!("({}\u{2026})", "\u{e9}".repeat(MAX_PEER_REASON_BYTES / 2))), "{cut}");
        // A cut that falls inside a character backs up to the one before it.
        let odd = format!("a{}", "\u{e9}".repeat(MAX_PEER_REASON_BYTES));
        assert!(peer_refused_sentence(&odd).contains(&format!("(a{}\u{2026})", "\u{e9}".repeat(MAX_PEER_REASON_BYTES / 2 - 1))));
        let exact = peer_refused_sentence(&"a".repeat(MAX_PEER_REASON_BYTES));
        assert!(!exact.contains('\u{2026}'), "a reason of exactly the limit is not cut");
        assert_eq!(PeerRefused::new("r").to_string(), peer_refused_sentence("r"));
    }

    // ── hello / version negotiation ──────────────────────────────────────

    #[test]
    fn hello_matches_on_same_version_and_mode() {
        check_hello(PROTO_VERSION, TransferMode::Sync, TransferMode::Sync).unwrap();
        assert_eq!(
            hello_frame(TransferMode::Sync, Some("proj".into())),
            ControlFrame::Hello {
                proto_version: PROTO_VERSION,
                mode: TransferMode::Sync,
                folder: Some("proj".into()),
            }
        );
        // The receiver announces no folder of its own.
        assert_eq!(
            hello_frame(TransferMode::Sync, None),
            ControlFrame::Hello {
                proto_version: PROTO_VERSION,
                mode: TransferMode::Sync,
                folder: None,
            }
        );
    }

    #[test]
    fn version_mismatch_aborts_with_a_typed_error() {
        let err = check_hello(PROTO_VERSION + 1, TransferMode::Sync, TransferMode::Sync)
            .unwrap_err();
        assert_eq!(
            err,
            TransferError::VersionMismatch { ours: PROTO_VERSION, theirs: PROTO_VERSION + 1 }
        );
        assert!(err.to_string().contains("Update nullseal on both machines"), "{err}");
    }

    #[test]
    fn mode_mismatch_aborts_with_a_typed_error() {
        // A /sync/ link that reaches a plain file transfer: the hello wins and
        // the mismatch is reported, never guessed at.
        let err = check_hello(PROTO_VERSION, TransferMode::File, TransferMode::Sync).unwrap_err();
        assert_eq!(
            err,
            TransferError::ModeMismatch {
                expected: TransferMode::Sync,
                actual: TransferMode::File,
            }
        );
    }

    // ── the diff matrix ──────────────────────────────────────────────────

    #[test]
    fn diff_covers_new_changed_equal_and_receiver_extra() {
        let mut e = SenderEngine::new(vec![
            f("changed.txt", "h-new"),
            f("equal.txt", "h-same"),
            f("new.txt", "h-new2"),
        ]);
        e.on_manifest_ack(&[
            ph("changed.txt", "h-old"),
            ph("equal.txt", "h-same"),
            ph("stale.txt", "h-stale"),
        ]);
        assert_eq!(plan_paths(&e), vec!["changed.txt", "new.txt"]);
        assert_eq!(e.skipped(), 1);
        assert_eq!(e.delete_paths(), &["stale.txt".to_string()]);
        assert_eq!(e.planned_bytes(), 20);
    }

    #[test]
    fn unchanged_tree_transfers_nothing() {
        let files = vec![f("a.txt", "h1"), f("sub/b.txt", "h2")];
        let mut e = SenderEngine::new(files.clone());
        e.on_manifest_ack(&files.iter().map(|x| ph(&x.path, &x.hash)).collect::<Vec<_>>());
        assert!(e.plan().is_empty(), "an identical tree must plan zero transfers");
        assert_eq!(e.planned_bytes(), 0);
        assert_eq!(e.skipped(), 2);
        assert!(e.delete_paths().is_empty());
    }

    #[test]
    fn empty_receiver_transfers_everything() {
        let mut e = SenderEngine::new(vec![f("a", "h1"), f("b", "h2")]);
        e.on_manifest_ack(&[]);
        assert_eq!(plan_paths(&e), vec!["a", "b"]);
        assert_eq!(e.skipped(), 0);
    }

    #[test]
    fn empty_source_plans_nothing_and_prunes_everything() {
        let mut e = SenderEngine::new(vec![]);
        e.on_manifest_ack(&[ph("x", "h"), ph("y", "h")]);
        assert!(e.plan().is_empty());
        assert_eq!(e.delete_paths(), &["x".to_string(), "y".to_string()]);
    }

    #[test]
    fn manifest_is_batched_and_always_sent() {
        // Empty manifest still produces exactly one terminal frame.
        let e = SenderEngine::new(vec![]);
        assert_eq!(
            e.manifest_batches(),
            vec![ControlFrame::Manifest { files: vec![], more: false }]
        );

        let files: Vec<FileEntry> =
            (0..MANIFEST_BATCH + 3).map(|i| f(&format!("f{i}"), "h")).collect();
        let batches = SenderEngine::new(files.clone()).manifest_batches();
        assert_eq!(
            batches,
            vec![
                ControlFrame::Manifest { files: files[..MANIFEST_BATCH].to_vec(), more: true },
                ControlFrame::Manifest { files: files[MANIFEST_BATCH..].to_vec(), more: false },
            ]
        );
    }

    #[test]
    fn manifest_ack_is_batched_the_same_way() {
        let local: Vec<PathHash> =
            (0..MANIFEST_BATCH + 1).map(|i| ph(&format!("f{i}"), "h")).collect();
        let e = ReceiverEngine::new(local, false, false);
        let batches = e.ack_batches();
        assert_eq!(batches.len(), 2);
        assert_eq!(
            batches[0],
            ControlFrame::ManifestAck { files: e.local[..MANIFEST_BATCH].to_vec(), more: true }
        );
        assert_eq!(
            batches[1],
            ControlFrame::ManifestAck { files: e.local[MANIFEST_BATCH..].to_vec(), more: false }
        );

        let empty = ReceiverEngine::new(vec![], false, false);
        assert_eq!(
            empty.ack_batches(),
            vec![ControlFrame::ManifestAck { files: vec![], more: false }]
        );
    }

    #[test]
    fn receiver_accumulates_batched_manifests_and_rejects_unsafe_paths() {
        let mut e = ReceiverEngine::new(vec![], false, false);
        e.on_manifest(&[f("a", "h")], true).unwrap();
        assert!(!e.manifest_complete());
        e.on_manifest(&[f("b", "h")], false).unwrap();
        assert!(e.manifest_complete());
        assert_eq!(e.source_count(), 2);

        let mut e = ReceiverEngine::new(vec![], false, false);
        let err = e.on_manifest(&[f("../evil", "h")], false).unwrap_err();
        assert_eq!(
            err,
            TransferError::UnsafePath { path: "../evil".into(), reason: "\"..\" traversal".into() }
        );
        assert!(!e.manifest_complete(), "a rejected manifest must not complete the run");
    }

    // ── per-file verification / retry ────────────────────────────────────

    #[test]
    fn hash_verification_accepts_equal_and_rejects_different() {
        let e = ReceiverEngine::new(vec![], false, false);
        e.verify("a.txt", "hash", "hash").unwrap();
        assert_eq!(
            e.verify("a.txt", "want", "got").unwrap_err(),
            TransferError::HashMismatch { path: "a.txt".into() }
        );
    }

    #[test]
    fn file_begin_validates_the_path() {
        let mut e = ReceiverEngine::new(vec![], false, false);
        e.on_file_begin("sub/ok.txt").unwrap();
        assert_eq!(
            e.on_file_begin("/etc/passwd"),
            Err(TransferError::UnsafePath { path: "/etc/passwd".into(), reason: "absolute path".into() })
        );
    }

    #[test]
    fn a_failed_file_is_retried_once_then_aborts() {
        let mut e = SenderEngine::new(vec![f("a", "h")]);
        assert_eq!(e.on_file_fail("a"), FailAction::Retry);
        assert_eq!(e.on_file_fail("a"), FailAction::Abort);
        // The budget is per file.
        assert_eq!(e.on_file_fail("b"), FailAction::Retry);
    }

    // ── delete gating ────────────────────────────────────────────────────

    #[test]
    fn prune_only_happens_with_replace_delete() {
        let requested = vec!["stale.txt".to_string()];
        let off = ReceiverEngine::new(vec![ph("stale.txt", "h")], false, false);
        assert_eq!(
            off.delete_decision(&requested).unwrap(),
            DeleteDecision::Keep { count: 1, reason: KeepReason::NotRequested }
        );

        let mut on = ReceiverEngine::new(vec![ph("stale.txt", "h")], true, false);
        on.on_manifest(&[f("kept.txt", "h")], false).unwrap();
        assert_eq!(
            on.delete_decision(&requested).unwrap(),
            DeleteDecision::Prune(requested.clone())
        );
    }

    #[test]
    fn fat_finger_guard_refuses_to_wipe_on_an_empty_source() {
        let mut e = ReceiverEngine::new(vec![ph("mine.txt", "h")], true, false);
        e.on_manifest(&[], false).unwrap(); // sender's source was empty
        assert_eq!(
            e.delete_decision(&["mine.txt".to_string()]).unwrap(),
            DeleteDecision::Keep { count: 1, reason: KeepReason::FatFingerGuard }
        );

        // --yes overrides the guard…
        let mut yes = ReceiverEngine::new(vec![ph("mine.txt", "h")], true, true);
        yes.on_manifest(&[], false).unwrap();
        assert_eq!(
            yes.delete_decision(&["mine.txt".to_string()]).unwrap(),
            DeleteDecision::Prune(vec!["mine.txt".to_string()])
        );

        // …and an empty source against an empty destination is not a guard case.
        let mut empty_dest = ReceiverEngine::new(vec![], true, false);
        empty_dest.on_manifest(&[], false).unwrap();
        assert_eq!(empty_dest.delete_decision(&[]).unwrap(), DeleteDecision::Prune(vec![]));
    }

    #[test]
    fn an_unsafe_delete_path_aborts_even_without_replace_delete() {
        let e = ReceiverEngine::new(vec![], false, false);
        assert_eq!(
            e.delete_decision(&["../../etc/passwd".to_string()]),
            Err(TransferError::UnsafePath {
                path: "../../etc/passwd".into(),
                reason: "\"..\" traversal".into()
            })
        );
    }

    // ── two-engine loopback (no I/O): the full converge → re-run story ────

    #[test]
    fn loopback_first_run_transfers_all_then_re_run_transfers_nothing() {
        let source = vec![f("a.txt", "h-a"), f("sub/b.txt", "h-b")];

        // Run 1 — empty destination.
        let mut sender = SenderEngine::new(source.clone());
        let mut receiver = ReceiverEngine::new(vec![], true, false);
        for batch in sender.manifest_batches() {
            let (files, more) = manifest_parts(&batch);
            receiver.on_manifest(&files, more).unwrap();
        }
        let acks: Vec<PathHash> =
            receiver.ack_batches().iter().flat_map(ack_files).collect();
        sender.on_manifest_ack(&acks);
        assert_eq!(sender.plan().len(), 2);
        assert!(sender.delete_paths().is_empty());

        // Run 2 — destination now mirrors the source, plus one stale extra.
        let mut sender = SenderEngine::new(source.clone());
        let local: Vec<PathHash> = source
            .iter()
            .map(|x| ph(&x.path, &x.hash))
            .chain(std::iter::once(ph("stale.txt", "h-stale")))
            .collect();
        let mut receiver = ReceiverEngine::new(local, true, false);
        for batch in sender.manifest_batches() {
            let (files, more) = manifest_parts(&batch);
            receiver.on_manifest(&files, more).unwrap();
        }
        let acks: Vec<PathHash> =
            receiver.ack_batches().iter().flat_map(ack_files).collect();
        sender.on_manifest_ack(&acks);
        assert!(sender.plan().is_empty(), "steady state must transfer nothing");
        assert_eq!(sender.planned_bytes(), 0, "zero bytes planned on a re-run");
        assert_eq!(sender.skipped(), 2);
        assert_eq!(
            receiver.delete_decision(sender.delete_paths()).unwrap(),
            DeleteDecision::Prune(vec!["stale.txt".to_string()])
        );
    }

    // ── Task 140: vectors, boundaries and the remaining branches ─────────────

    #[test]
    fn sha256_agrees_with_the_published_fips_180_vectors_one_shot_and_streaming() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(sha256_hex_bytes(b""), empty);
        assert_eq!(Hasher::new().finish(), empty);
        assert_eq!(Hasher::default().finish(), empty, "Default is the same fresh state");
        // The two-block message from FIPS 180-2 appendix B.2.
        let two_blocks = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let expect = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(sha256_hex_bytes(two_blocks), expect);
        let mut h = Hasher::new();
        for part in two_blocks.chunks(7) {
            h.update(part);
        }
        assert_eq!(h.finish(), expect, "any split of the input hashes the same");
    }

    #[test]
    fn the_path_rules_reject_each_listed_shape_for_its_own_reason_and_accept_look_alikes() {
        for (path, reason) in [
            ("a/./b", "\".\" component"),
            ("a/../b", "\"..\" traversal"),
            ("a/b/..", "\"..\" traversal"),
            ("a//b", "empty path component"),
            ("/", "absolute path"),
            ("a/b\\c", "backslash"),
            ("a/b\0", "nul byte"),
            ("z:", "windows drive prefix"),
            ("Z:/x", "windows drive prefix"),
        ] {
            assert_eq!(
                validate_rel_path(path),
                Err(TransferError::UnsafePath { path: path.to_string(), reason: reason.to_string() }),
                "{path:?}"
            );
        }
        for path in ["..a", ".a", "a b", "é/ü", "a/.b", "console.txt", "com10"] {
            assert_eq!(validate_rel_path(path), Ok(()), "{path:?}");
        }
    }

    #[test]
    fn a_one_letter_prefix_before_a_colon_and_a_component_of_dots_or_spaces_are_both_refused() {
        // Task 158 (was pinned as accepted by task 144's review): `a:b` reads as a drive
        // prefix, and `...`, `.. ` and ` ` are what Win32 trims to `..` or nothing.
        assert_eq!(
            validate_rel_path("a:b"),
            Err(TransferError::UnsafePath { path: "a:b".into(), reason: "windows drive prefix".into() })
        );
        for name in ["...", ".. ", " ", "a.", "a "] {
            assert_eq!(
                validate_rel_path(name),
                Err(TransferError::UnsafePath { path: name.into(), reason: "trailing dot or space".into() }),
                "{name:?}"
            );
        }
    }

    #[test]
    fn a_component_is_a_relative_path_without_a_separator_and_the_root_is_one_level_down() {
        assert_eq!(validate_path_component("a b"), Ok(()));
        assert_eq!(
            validate_path_component("a/b"),
            Err(TransferError::UnsafePath { path: "a/b".into(), reason: "path separator".into() })
        );
        assert_eq!(sync_root(Path::new("/out"), "a b"), Ok(PathBuf::from("/out/a b")));
        assert_eq!(
            sync_root(Path::new("/out"), "../x"),
            Err(TransferError::UnsafePath { path: "../x".into(), reason: "\"..\" traversal".into() })
        );
    }

    // ── the portable rule, on every platform (task 158) ──────────────────

    const COLON: &str = "colon (a Windows drive or stream marker)";
    const TRAILING: &str = "trailing dot or space";
    const DEVICE: &str = "reserved Windows device name";
    const WINCHARS: &str = "character Windows does not allow (< > \" | ? *)";

    fn refusal<T>(name: &str, reason: &str) -> Result<T, TransferError> {
        Err(TransferError::UnsafePath { path: name.to_string(), reason: reason.to_string() })
    }

    #[test]
    fn every_non_portable_class_is_refused_for_its_own_reason_as_a_name_and_inside_a_path() {
        let mut cases: Vec<(String, &str)> = vec![
            ("c:notes.txt".into(), "windows drive prefix"),
            ("a:b".into(), "windows drive prefix"),
            ("ab:c".into(), COLON),
            ("x::$DATA".into(), "windows drive prefix"),
            ("notes.txt::$DATA".into(), COLON),
            ("file.txt:stream".into(), COLON),
            ("notes.".into(), TRAILING),
            ("notes ".into(), TRAILING),
            ("...".into(), TRAILING),
            ("a\\x".into(), "backslash"),
            ("a\u{1}b".into(), "control character"),
            ("tab\there".into(), "control character"),
            ("a<b".into(), WINCHARS),
            ("a>b".into(), WINCHARS),
            ("a\"b".into(), WINCHARS),
            ("a|b".into(), WINCHARS),
            ("what?.txt".into(), WINCHARS),
            ("star*".into(), WINCHARS),
            ("new\nline".into(), "control character"),
            ("esc\u{1b}[31m".into(), "control character"),
            ("del\u{7f}".into(), "control character"),
        ];
        let mut devices: Vec<String> = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].map(String::from).into();
        for n in 0..=9 {
            devices.push(format!("COM{n}"));
            devices.push(format!("LPT{n}"));
        }
        for sup in ["\u{b9}", "\u{b2}", "\u{b3}"] {
            devices.push(format!("COM{sup}"));
            devices.push(format!("LPT{sup}"));
        }
        for d in devices {
            for name in [
                d.clone(),
                d.to_lowercase(),
                format!("{d}.txt"),
                format!("{}.tar.gz", d.to_lowercase()),
                format!("{d} .txt"),
            ] {
                cases.push((name, DEVICE));
            }
        }
        for (name, reason) in &cases {
            assert_eq!(validate_path_component(name), refusal(name, reason), "{name:?}");
            assert_eq!(received_file_path(Path::new("/out"), name), refusal(name, reason), "{name:?}");
            let nested = format!("dir/{name}");
            if !name.contains('\\') && !name.contains(':') {
                assert_eq!(validate_rel_path(&nested), refusal(&nested, reason), "{nested:?}");
            }
        }
    }

    #[test]
    fn look_alikes_of_the_refused_classes_are_still_accepted() {
        for name in [
            "console.txt", "com10", "COM10", "lpt", "com", "a.b.c", "CONTRACT.md", "NULL", "auxiliary",
            "prn1", "con1", "comma", "COM¹x", "xCOM1", "a b", ".hidden", "..notes", "ünïcode.txt", "日本語.txt",
            "a;b", "a$b", "CONIN", "CONOUT",
        ] {
            assert_eq!(validate_path_component(name), Ok(()), "{name:?} must stay accepted");
        }
    }

    #[test]
    fn the_portable_rule_holds_for_every_component_of_a_sync_path() {
        assert_eq!(validate_rel_path("src/nul.txt"), refusal("src/nul.txt", DEVICE));
        assert_eq!(validate_rel_path("a./b"), refusal("a./b", TRAILING));
        assert_eq!(validate_rel_path("a/x::$DATA"), refusal("a/x::$DATA", COLON));
        assert_eq!(validate_rel_path("src/.gitignore"), Ok(()));
        assert_eq!(validate_rel_path("src/con10/readme.md"), Ok(()));
    }

    #[test]
    fn a_hidden_top_level_folder_is_refused_for_a_folder_share_and_a_sync_root_but_not_as_a_file() {
        let hidden = "a folder whose name starts with a dot is refused";
        for name in [".ssh.zip", ".config.ZIP", ".hidden.zip", "..notes.zip", ".git"] {
            let stem = name.strip_suffix(".zip").or_else(|| name.strip_suffix(".ZIP")).unwrap_or(name);
            assert_eq!(received_folder_root(Path::new("/out"), name), refusal(stem, hidden), "{name:?}");
        }
        for name in [".ssh", ".hidden", "..notes"] {
            assert_eq!(sync_root(Path::new("/out"), name), refusal(name, hidden), "{name:?}");
        }
        // A dot-file received as a file, and a dot-name inside a folder, stay allowed.
        assert_eq!(received_file_path(Path::new("/out"), ".gitignore"), Ok(PathBuf::from("/out/.gitignore")));
        assert_eq!(received_file_path(Path::new("/out"), ".ssh.zip"), Ok(PathBuf::from("/out/.ssh.zip")));
        assert_eq!(validate_rel_path(".git/.gitignore"), Ok(()));
        assert_eq!(received_folder_root(Path::new("/out"), "proj.zip"), Ok(PathBuf::from("/out/proj")));
    }

    #[test]
    fn a_non_portable_folder_share_name_is_refused_with_the_portable_reason() {
        assert_eq!(received_folder_root(Path::new("/out"), "nul.zip"), refusal("nul", DEVICE));
        assert_eq!(received_folder_root(Path::new("/out"), "a:b.zip"), refusal("a:b", "windows drive prefix"));
        assert_eq!(received_folder_root(Path::new("/out"), "x::$DATA.zip"), refusal("x::$DATA", "windows drive prefix"));
        assert_eq!(received_folder_root(Path::new("/out"), "ab:c.zip"), refusal("ab:c", COLON));
        assert_eq!(received_folder_root(Path::new("/out"), "notes .zip"), refusal("notes ", TRAILING));
    }

    #[test]
    fn the_hello_check_accepts_only_the_exact_version_and_the_expected_mode() {
        assert_eq!(check_hello(PROTO_VERSION, TransferMode::File, TransferMode::File), Ok(()));
        assert_eq!(
            check_hello(PROTO_VERSION - 1, TransferMode::Sync, TransferMode::Sync),
            Err(TransferError::VersionMismatch { ours: PROTO_VERSION, theirs: PROTO_VERSION - 1 })
        );
        // The version is checked before the mode: both wrong reports the version.
        assert_eq!(
            check_hello(0, TransferMode::File, TransferMode::Sync),
            Err(TransferError::VersionMismatch { ours: PROTO_VERSION, theirs: 0 })
        );
        assert_eq!(
            check_hello(PROTO_VERSION, TransferMode::Sync, TransferMode::File),
            Err(TransferError::ModeMismatch { expected: TransferMode::File, actual: TransferMode::Sync })
        );
    }

    #[test]
    fn manifests_split_at_exactly_the_batch_size() {
        let exact: Vec<FileEntry> = (0..MANIFEST_BATCH).map(|i| f(&format!("f{i}"), "h")).collect();
        assert_eq!(
            SenderEngine::new(exact.clone()).manifest_batches(),
            vec![ControlFrame::Manifest { files: exact, more: false }],
            "exactly one batch's worth is one frame, and it is the last"
        );
        let two: Vec<FileEntry> = (0..2 * MANIFEST_BATCH).map(|i| f(&format!("f{i}"), "h")).collect();
        let batches = SenderEngine::new(two.clone()).manifest_batches();
        assert_eq!(
            batches,
            vec![
                ControlFrame::Manifest { files: two[..MANIFEST_BATCH].to_vec(), more: true },
                ControlFrame::Manifest { files: two[MANIFEST_BATCH..].to_vec(), more: false },
            ]
        );
        let one = SenderEngine::new(vec![f("only", "h")]).manifest_batches();
        assert_eq!(one, vec![ControlFrame::Manifest { files: vec![f("only", "h")], more: false }]);
    }

    #[test]
    fn the_diff_prunes_exactly_the_receiver_extras_sorted_and_never_a_path_the_source_has() {
        let mut e = SenderEngine::new(vec![f("keep", "h1"), f("sub/x", "h2")]);
        e.on_manifest_ack(&[ph("zeta", "z"), ph("keep", "different"), ph("alpha", "a"), ph("sub/x", "h2")]);
        assert_eq!(e.delete_paths(), &["alpha".to_string(), "zeta".to_string()]);
        assert_eq!(plan_paths(&e), vec!["keep"], "a changed hash is re-sent, never pruned");
        assert_eq!(e.skipped(), 1);
        assert_eq!(e.planned_bytes(), 10);
    }

    #[test]
    fn a_second_manifest_ack_replaces_the_first_one_s_plan() {
        let mut e = SenderEngine::new(vec![f("a", "h1"), f("b", "h2")]);
        e.on_manifest_ack(&[]);
        assert_eq!(plan_paths(&e), vec!["a", "b"]);
        e.on_manifest_ack(&[ph("a", "h1")]);
        assert_eq!(plan_paths(&e), vec!["b"]);
        assert_eq!(e.skipped(), 1, "the skipped count restarts too");
    }

    #[test]
    fn the_receiver_counts_each_declared_path_once_and_an_unsafe_path_in_a_later_batch_aborts() {
        let mut e = ReceiverEngine::new(vec![], false, false);
        e.on_manifest(&[f("a", "h"), f("a", "h2")], true).unwrap();
        assert_eq!(e.source_count(), 1);
        assert_eq!(
            e.on_manifest(&[f("ok", "h"), f("/abs", "h")], false),
            Err(TransferError::UnsafePath { path: "/abs".into(), reason: "absolute path".into() })
        );
        assert!(!e.manifest_complete());
        assert_eq!(e.source_count(), 2, "paths validated before the bad one were recorded");
    }

    #[test]
    fn verification_compares_the_hashes_exactly() {
        let e = ReceiverEngine::new(vec![], false, false);
        assert_eq!(e.verify("p", "", ""), Ok(()));
        assert_eq!(e.verify("p", "ab", "AB"), Err(TransferError::HashMismatch { path: "p".into() }));
        assert_eq!(e.verify("p", "ab", "abc"), Err(TransferError::HashMismatch { path: "p".into() }));
    }

    #[test]
    fn the_delete_decision_validates_every_path_first_then_applies_the_gates_in_order() {
        // An unsafe path aborts even when deletion is off and the source is empty.
        let off = ReceiverEngine::new(vec![ph("x", "h")], false, false);
        assert_eq!(
            off.delete_decision(&["ok".to_string(), "../bad".to_string()]),
            Err(TransferError::UnsafePath { path: "../bad".into(), reason: "\"..\" traversal".into() })
        );
        // Deletion off wins over the fat-finger guard: the reason is NotRequested.
        assert_eq!(
            off.delete_decision(&["a".to_string(), "b".to_string()]),
            Ok(DeleteDecision::Keep { count: 2, reason: KeepReason::NotRequested })
        );
        // A non-empty source never trips the guard; the request is returned in order, unsorted.
        let mut on = ReceiverEngine::new(vec![ph("x", "h"), ph("z", "h"), ph("a", "h")], true, false);
        on.on_manifest(&[f("src", "h")], false).unwrap();
        assert_eq!(
            on.delete_decision(&["z".to_string(), "a".to_string()]),
            Ok(DeleteDecision::Prune(vec!["z".to_string(), "a".to_string()]))
        );
    }

    #[test]
    fn a_delete_is_checked_for_escape_and_listing_not_for_portability() {
        // Fix pass 1: names already on the receiver's disk that the portable rule
        // refuses (a stale `Icon\r`, `aux.go`, `Notes 11:26.txt`) must not abort a
        // sync; they are pruned with --replace-delete and kept without it.
        let stale = ["Icon\r", "aux.go", "Notes 11:26.txt", "what?.txt", "trail."];
        let local: Vec<PathHash> = stale.iter().map(|p| ph(p, "h")).chain([ph("keep.txt", "h")]).collect();
        let requested: Vec<String> = stale.iter().map(|p| p.to_string()).collect();
        let mut on = ReceiverEngine::new(local.clone(), true, false);
        on.on_manifest(&[f("keep.txt", "h")], false).unwrap();
        assert_eq!(on.delete_decision(&requested), Ok(DeleteDecision::Prune(requested.clone())));
        let off = ReceiverEngine::new(local, false, false);
        assert_eq!(off.delete_decision(&requested), Ok(DeleteDecision::Keep { count: 5, reason: KeepReason::NotRequested }));
        // The escape checks still apply, and a path the receiver does not list is not pruned.
        for bad in ["../x", "/abs", "a\\b", "a//b", ".", "", "c:x", "a\0b"] {
            assert!(on.delete_decision(&[bad.to_string()]).is_err(), "{bad:?}");
        }
        assert_eq!(on.delete_decision(&["unlisted.txt".to_string()]), Ok(DeleteDecision::Prune(vec![])));
    }

    #[test]
    fn a_second_failure_of_the_same_file_aborts_even_after_other_files_failed_once() {
        let mut e = SenderEngine::new(vec![]);
        assert_eq!(e.on_file_fail("a"), FailAction::Retry);
        assert_eq!(e.on_file_fail("b"), FailAction::Retry);
        assert_eq!(e.on_file_fail("b"), FailAction::Abort);
        assert_eq!(e.on_file_fail("a"), FailAction::Abort);
    }

    #[test]
    fn the_helper_frames_in_these_tests_ignore_other_frame_types() {
        let other = ControlFrame::FileOk { path: "p".into() };
        assert_eq!(manifest_parts(&other), (Vec::new(), false));
        assert_eq!(ack_files(&other), Vec::new());
    }

    // ── task 313: list frames are cut by encoded size as well as by count ──

    fn payload_len(frame: &ControlFrame) -> usize {
        let bytes = crate::transfer::protocol::encode_frame(&crate::transfer::protocol::Frame::Control(frame.clone())).unwrap();
        bytes.len() - crate::transfer::protocol::FRAME_HEADER_LEN
    }

    /// Every frame within the limit, the entries all there in order, `more` on all but the last,
    /// and each frame full: the next entry would not have fitted, or the count limit was reached.
    fn assert_cut_well<T: Clone + PartialEq + std::fmt::Debug + serde::Serialize>(
        frames: &[ControlFrame],
        parts: fn(&ControlFrame) -> (Vec<T>, bool),
        all: &[T],
    ) {
        let mut joined = Vec::new();
        for (i, frame) in frames.iter().enumerate() {
            let (files, more) = parts(frame);
            assert!(payload_len(frame) <= MAX_LIST_PAYLOAD, "frame {i} holds {} bytes", payload_len(frame));
            assert!(files.len() <= MANIFEST_BATCH, "frame {i} holds {} entries", files.len());
            assert_eq!(more, i + 1 < frames.len(), "`more` of frame {i}");
            joined.extend(files);
            if i + 1 < frames.len() && parts(frame).0.len() < MANIFEST_BATCH {
                let next = serde_json::to_vec(&all[joined.len()]).unwrap().len();
                // +1: `false` is a byte longer than `true`; +1: the comma.
                assert!(payload_len(frame) + 2 + next > MAX_LIST_PAYLOAD, "frame {i} is not full");
            }
        }
        assert_eq!(joined, all);
    }

    fn manifest_items(frame: &ControlFrame) -> (Vec<FileEntry>, bool) {
        manifest_parts(frame)
    }

    fn ack_items(frame: &ControlFrame) -> (Vec<PathHash>, bool) {
        match frame {
            ControlFrame::ManifestAck { files, more } => (files.clone(), *more),
            _ => (Vec::new(), false),
        }
    }

    fn long_names(count: usize) -> Vec<String> {
        (0..count).map(|i| format!("{i:05}{}", "n".repeat(195))).collect()
    }

    fn check_both_lists(names: &[String]) {
        let files: Vec<FileEntry> = names.iter().map(|n| f(n, &"ab".repeat(32))).collect();
        let frames = SenderEngine::new(files.clone()).manifest_batches();
        assert!(frames.len() > 1);
        assert_cut_well(&frames, manifest_items, &files);

        let local: Vec<PathHash> = names.iter().map(|n| ph(n, &"ab".repeat(32))).collect();
        let frames = ReceiverEngine::new(local.clone(), false, false).ack_batches();
        assert!(frames.len() > 1);
        assert_cut_well(&frames, ack_items, &local);
    }

    #[test]
    fn a_list_of_long_names_is_cut_by_size_in_both_directions() {
        check_both_lists(&long_names(MANIFEST_BATCH));
    }

    #[test]
    fn the_size_limit_is_on_the_encoded_bytes_not_on_the_path_length() {
        // Quotes and backslashes double, a control character takes six bytes, and the non-ASCII
        // letters are more than one byte each.
        let odd: Vec<String> = (0..1500)
            .map(|i| format!("{i}{}", "\"\\\u{1}\u{1f}\té漢😀".repeat(8)))
            .collect();
        check_both_lists(&odd);
    }

    #[test]
    fn a_batch_of_exactly_the_limit_fits_and_one_byte_more_is_a_second_frame() {
        let hash = "ab".repeat(32);
        let envelope = payload_len(&ControlFrame::Manifest { files: Vec::new(), more: false });
        let bare = serde_json::to_vec(&f("", &hash)).unwrap().len();
        // Two entries and one comma.
        let room = MAX_LIST_PAYLOAD - envelope - 1 - 2 * bare;
        let (first, second) = (room / 2, room - room / 2);
        let pair = |extra: usize| vec![f(&"a".repeat(first), &hash), f(&"b".repeat(second + extra), &hash)];

        let fits = SenderEngine::new(pair(0)).manifest_batches();
        assert_eq!(fits.len(), 1);
        assert_eq!(payload_len(&fits[0]), MAX_LIST_PAYLOAD);
        let over = SenderEngine::new(pair(1)).manifest_batches();
        assert_cut_well(&over, manifest_items, &pair(1));
        assert_eq!(over.len(), 2);
    }

    #[test]
    fn short_names_keep_the_batches_of_512() {
        let files: Vec<FileEntry> = (0..1300).map(|i| f(&format!("f{i}"), "h")).collect();
        let sizes: Vec<usize> = SenderEngine::new(files).manifest_batches().iter().map(|b| manifest_parts(b).0.len()).collect();
        assert_eq!(sizes, [512, 512, 276]);
    }

    #[test]
    fn one_entry_over_the_limit_travels_alone_and_nothing_is_dropped() {
        let big = "x".repeat(MAX_LIST_PAYLOAD + 100);
        let files = vec![f("a", "h"), f(&big, "h"), f("z", "h")];
        let frames = SenderEngine::new(files.clone()).manifest_batches();
        let parts: Vec<(Vec<FileEntry>, bool)> = frames.iter().map(manifest_parts).collect();
        assert_eq!(
            parts,
            [(vec![files[0].clone()], true), (vec![files[1].clone()], true), (vec![files[2].clone()], false)]
        );
        let alone = SenderEngine::new(vec![files[1].clone()]).manifest_batches();
        assert_eq!(alone.len(), 1);
        assert_eq!(manifest_parts(&alone[0]), (vec![files[1].clone()], false));
        // An empty list is still one frame.
        let none = SenderEngine::new(Vec::new()).manifest_batches();
        assert_eq!(none, [ControlFrame::Manifest { files: Vec::new(), more: false }]);
        assert_eq!(
            ReceiverEngine::new(Vec::new(), false, false).ack_batches(),
            [ControlFrame::ManifestAck { files: Vec::new(), more: false }]
        );
    }
}
