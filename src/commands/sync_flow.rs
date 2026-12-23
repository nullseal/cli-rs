//! I/O half of the direct multi-file transfer (task 058): walk + hash the
//! source, stream files through a [`Wire`], write them atomically on the far
//! side, and prune what `--replace-delete` allows.
//!
//! Every protocol decision lives in the pure `crate::transfer` module — this
//! file only turns those decisions into filesystem and DataChannel calls. The
//! split is the same one the P2P v2 engines/adapters use.
//!
//! Frames ride the existing encrypted DataChannel as opaque payload: each frame
//! is length-prefixed by `transfer::protocol`, then sealed with the session's
//! `StreamCipher` (one keyed stream per direction, so nonces never repeat).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::safe_dir::{self, Dir};
use crate::crypto::{Sealed, StreamCipher, StreamDecryptor, StreamEncryptionMetadata};
use crate::transfer::engine::{
    hello_frame, sync_root, DeleteDecision, Hasher, KeepReason,
    ReceiverEngine, SenderEngine,
};
use crate::transfer::protocol::{
    decode_message, encode_frame, ControlFrame, FileEntry, Frame, PathHash, TransferError,
    TransferMode, MAX_DELETE_PAYLOAD_P2P, MAX_LIST_PAYLOAD, PROTO_VERSION,
};

/// Suffix of the temp file a received file occupies until its hash verifies.
/// An interrupted run therefore never leaves a truncated file under a real name.
pub const PART_SUFFIX: &str = ".nullseal-part";

/// Receiver-side flags.
#[derive(Clone, Copy, Default, Debug)]
pub struct SyncOptions {
    /// `--replace-delete`: prune destination files absent from the source.
    pub replace_delete: bool,
    /// `--yes`: bypass the empty-source fat-finger guard.
    pub confirm_all: bool,
}

/// What a finished run did — printed by both sides.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncSummary {
    pub files_sent: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub deleted: u64,
    /// Stale destination files left in place (no `--replace-delete`, or the
    /// fat-finger guard fired).
    pub kept: u64,
    /// Files whose write replaced an existing file (receiver side only).
    pub overwritten: u64,
}

// ── Wire ──────────────────────────────────────────────────────────────────────

/// A bidirectional frame channel. Implemented over the real DataChannel peers
/// and over an in-memory pair in tests.
pub trait Wire {
    fn send(&mut self, frame: &Frame) -> impl std::future::Future<Output = Result<()>>;
    /// Next frame from the peer; `Err` when the channel closed or the peer sent
    /// something unparseable.
    fn recv(&mut self) -> impl std::future::Future<Output = Result<Frame>>;
    /// Largest `Delete` payload to put in one frame on this wire.
    fn max_delete_payload(&self) -> usize {
        MAX_LIST_PAYLOAD
    }
}

/// Per-direction frame sealing: `[frame index u64 BE][AES-GCM ciphertext]`.
///
/// The index is explicit on the wire so decryption never depends on both sides
/// having counted the same number of messages.
///
/// `seal` returns [`Sealed`], the only type the sync transports accept — so
/// every sync frame (manifest, file names, control frames, file bytes) is
/// ciphertext by construction, not by convention.
pub struct Sealer {
    cipher: StreamCipher,
    index: u64,
    /// What this side's first sealed frame carries ahead of the frame: the peer's `salt` and
    /// `baseIv` exactly as the peer's hello gave them (task 187). `None` until the hello is read, and
    /// the first frame cannot be sealed before.
    echo: Option<Vec<u8>>,
}

/// The two values a hello's key agreement names, as the text it carries them in: the echo a first
/// sealed frame holds and the opener of it expects (`[len u16 BE][salt][len u16 BE][base IV]`).
fn echo_of(meta: &StreamEncryptionMetadata) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for field in [&meta.salt, &meta.base_iv] {
        let len = u16::try_from(field.len()).map_err(|_| anyhow::anyhow!("a hello's key parameter is far too long"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    Ok(out)
}

impl Sealer {
    pub fn new(password: &str) -> Self {
        // total_plaintext_size is only used for the metadata's chunk bookkeeping,
        // which the sync path does not use — the nonce derivation is what matters.
        Self { cipher: StreamCipher::new(password, 0), index: 0, echo: None }
    }
    pub fn metadata(&self) -> StreamEncryptionMetadata {
        self.cipher.metadata()
    }
    /// Bind this side's stream to the peer's hello (task 187): the first frame sealed from now on
    /// carries the peer's `salt` and `baseIv` exactly as given, which only a side that read this very
    /// hello can write. Another hello bound later replaces it (a stray's, in an accept loop).
    pub fn bind(&mut self, peer: &StreamEncryptionMetadata) -> Result<()> {
        self.echo = Some(echo_of(peer)?);
        Ok(())
    }
    /// The opener of the peer's stream, and the binding to the peer's hello in one step (the two are
    /// never one without the other): the opener expects the peer's first frame to echo OUR `salt` and
    /// `baseIv`. A hello that gives no usable key binds nothing.
    pub fn unsealer_for(&mut self, peer: &StreamEncryptionMetadata, password: &str) -> Result<Unsealer> {
        let unsealer = Unsealer::new(peer, &self.metadata(), password)?;
        self.bind(peer)?;
        Ok(unsealer)
    }
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Sealed> {
        self.cipher.skip_to(self.index);
        let first;
        let body = if self.index == 0 {
            let echo = self
                .echo
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("the first sealed frame cannot be sealed before the peer's hello is bound"))?;
            first = [echo.as_slice(), plaintext].concat();
            first.as_slice()
        } else {
            plaintext
        };
        let ct = self
            .cipher
            .encrypt_chunk(body)
            .map_err(|e| anyhow::anyhow!("failed to encrypt a transfer frame: {e}"))?;
        let sealed = ct.into_sealed_frame(&self.index.to_be_bytes());
        self.index += 1;
        Ok(sealed)
    }
}

/// The sender's in-channel sync handshake frame (`--sync --p2p`): the sync mode
/// and this direction's four key-agreement fields (task 187), nothing else. The one builder
/// production and the wire-tap tests share.
pub fn sync_handshake_frame(metadata: &StreamEncryptionMetadata) -> String {
    serde_json::json!({
        "type": "metadata",
        "contentType": "sync",
        "transferMode": "sync",
        "streamEncryptionMetadata": metadata.sync_key_agreement(),
    })
    .to_string()
}

/// The recipient's answer to [`sync_handshake_frame`]: its own direction's
/// key-agreement parameters, nothing else.
pub fn sync_answer_frame(metadata: &StreamEncryptionMetadata) -> String {
    serde_json::json!({
        "type": "syncMeta",
        "streamEncryptionMetadata": metadata.sync_key_agreement(),
    })
    .to_string()
}

/// What a peer on another build version is told (either side, both `--sync` wires and the `--local`
/// data connection): one sentence naming the cause, in place of a decryption error or a silence.
pub(crate) const OLDER_PEER: &str = "The other side runs an older NullSeal; update both sides to the same version.";

/// Appended to the failures of a P2P sync handshake that was never answered: an older build's receiver
/// cannot parse the four-field hello, fails and goes away, which looks like a lost network (task 187).
pub(crate) const HANDSHAKE_UNANSWERED: &str = "If the other side runs another NullSeal version, update both sides to the same version.";

/// The same for a peer that speaks a newer version than this build.
pub(crate) const NEWER_PEER: &str = "The other side runs a newer NullSeal; update both sides to the same version.";

/// A hello that is a NullSeal peer's but of another version or format ([`OLDER_PEER`] or
/// [`NEWER_PEER`]): unlike LAN noise, it ends the wait for a connection with its sentence.
#[derive(Debug)]
pub(crate) struct OtherVersion(pub &'static str);

impl std::fmt::Display for OtherVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for OtherVersion {}

/// Why a `--sync` hello's key-agreement object was not taken.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyFieldsRefusal {
    /// A field beyond the four: the hello of an older (or foreign) build, which carried the whole
    /// stream metadata ([`OLDER_PEER`]).
    Older,
    /// Not the four fields, or not usable values (the parse error).
    Invalid(String),
}

/// Read the key-agreement object of a `--sync` hello (TCP, and the DataChannel's `metadata` and
/// `syncMeta` frames): exactly `kdf`, `iterations`, `salt` and `baseIv`; the receiver's own constants
/// fill the rest ([`crate::crypto::SyncKeyAgreement::into_metadata`]).
pub(crate) fn read_sync_key_agreement(value: &serde_json::Value) -> Result<StreamEncryptionMetadata, KeyFieldsRefusal> {
    const FIELDS: [&str; 4] = ["kdf", "iterations", "salt", "baseIv"];
    if value.as_object().is_some_and(|o| o.keys().any(|k| !FIELDS.contains(&k.as_str()))) {
        return Err(KeyFieldsRefusal::Older);
    }
    serde_json::from_value::<crate::crypto::SyncKeyAgreement>(value.clone())
        .map(crate::crypto::SyncKeyAgreement::into_metadata)
        .map_err(|e| KeyFieldsRefusal::Invalid(e.to_string()))
}

/// A sealed frame that opens (so the peer sealed it) but is not the next one in the peer's run:
/// a repeat, a gap or a frame out of order (task 179). The message is the one the user sees.
#[derive(Debug)]
pub struct OutOfOrder {
    pub expected: u64,
    pub got: u64,
}

impl std::fmt::Display for OutOfOrder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "A sealed frame arrived out of order (expected frame {}, got frame {}): the connection was altered on the way (a frame was repeated, lost or moved), so the transfer was stopped.",
            self.expected, self.got
        )
    }
}

impl std::error::Error for OutOfOrder {}

/// The peer's first sealed frame echoes a `salt` and `baseIv` that are not this side's: it was sealed
/// for another session (a recorded half of an earlier one, task 187). The message is the one the user sees.
#[derive(Debug)]
pub struct WrongSession;

impl std::fmt::Display for WrongSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "The other side's first frame belongs to another session: the transfer was stopped.")
    }
}

impl std::error::Error for WrongSession {}

/// The peer's [`Sealer`] counterpart.
///
/// The peer's frames are numbered 0, 1, 2, … and this opens them **in that order only**: the frame
/// that opens is the one whose index is exactly the next expected. A repeat, a gap or a reordering
/// of frames that were authentically sealed is [`OutOfOrder`], and moves nothing.
///
/// Task 187 closes the replay of a whole earlier session, hellos included, to either side that uses
/// the same password: the peer's first frame (index 0) must echo this side's own `salt` and `baseIv`
/// (the ones this side's hello gave), and the check is the first thing done with that frame, before
/// anything in it is read. A recording was sealed for another session's values: [`WrongSession`].
pub struct Unsealer {
    decryptor: StreamDecryptor,
    /// The index the next frame must carry.
    next: u64,
    /// What the peer's first frame must start with: this side's own hello values ([`echo_of`]).
    echo: Vec<u8>,
}

impl Unsealer {
    /// The opener of the peer's stream (`peer`: its hello's parameters). `own` is this side's hello
    /// metadata ([`Sealer::metadata`]): the values the peer's first frame has to echo.
    pub fn new(peer: &StreamEncryptionMetadata, own: &StreamEncryptionMetadata, password: &str) -> Result<Self> {
        Ok(Self {
            decryptor: StreamDecryptor::from_metadata(peer, password)
                .map_err(|e| anyhow::anyhow!("failed to init the transfer decryptor: {e}"))?,
            next: 0,
            echo: echo_of(own)?,
        })
    }
    pub fn unseal(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        if msg.len() < 8 {
            bail!("sealed transfer frame is truncated");
        }
        let mut idx = [0u8; 8];
        idx.copy_from_slice(&msg[..8]);
        let index = u64::from_be_bytes(idx);
        // Opened first, so that the order is judged only for a frame the peer really sealed: one that
        // does not open (another password, a changed byte, a changed index) is not an order error.
        let plaintext = self
            .decryptor
            .decrypt_chunk_at(&msg[8..], index)
            .map_err(|e| anyhow::anyhow!("cannot decrypt transfer frame {index}: {e}"))?;
        if index != self.next {
            return Err(OutOfOrder { expected: self.next, got: index }.into());
        }
        // The session binding, before the frame is looked at: the first frame names this side's hello.
        let plaintext = if index == 0 {
            match plaintext.strip_prefix(self.echo.as_slice()) {
                Some(frame) => frame.to_vec(),
                None => return Err(WrongSession.into()),
            }
        } else {
            plaintext
        };
        self.next += 1;
        Ok(plaintext)
    }
}

/// Open one sealed message from the sender into a frame, as `ReceiverWire` and the tests' receiving
/// wire do: a message that does not open reads as a wrong password, an authentic one out of order
/// as itself.
pub(crate) fn open_from_sender(unsealer: &mut Unsealer, data: &[u8]) -> Result<Frame> {
    let plaintext = unsealer.unseal(data).map_err(unseal_failure)?;
    Ok(decode_message(&plaintext)?)
}

/// The same for the sender's side of the wire (`SenderWire`): the failure text is `unseal`'s own.
pub(crate) fn open_from_receiver(unsealer: &mut Unsealer, data: &[u8]) -> Result<Frame> {
    Ok(decode_message(&unsealer.unseal(data)?)?)
}

/// What an `unseal` failure means to the user, for every wire that reads sealed frames: an
/// authentic frame out of order, or one sealed for another session, says so; anything else that does
/// not open is a wrong password.
pub(crate) fn unseal_failure(e: anyhow::Error) -> anyhow::Error {
    if e.downcast_ref::<OutOfOrder>().is_some() || e.downcast_ref::<WrongSession>().is_some() {
        e
    } else {
        anyhow::anyhow!(super::sync_tcp::wrong_password_error())
    }
}

// ── source / destination scanning ─────────────────────────────────────────────

/// Walk + hash the shared folder. `patterns` is the fully-resolved exclude list
/// (`--exclude-from` files then `--exclude`, see `share::resolve_exclude_patterns`);
/// `.nullsealignore` at the folder root is applied by the walker itself.
///
/// Directories are not manifest entries — the receiver creates parents as needed.
/// Symlinks are skipped and returned so the caller can warn (as 051).
pub fn scan_source(dir: &Path, patterns: &[String]) -> Result<(Vec<FileEntry>, Vec<String>)> {
    let walk = crate::walker::walk(dir, patterns)?;
    let mut files = Vec::new();
    for entry in walk.entries.iter().filter(|e| !e.is_dir) {
        let path = dir.join(&entry.rel_path);
        let hash = hash_file(&path)?;
        files.push(FileEntry {
            path: entry.rel_path.clone(),
            size: entry.size,
            mode: entry.mode,
            hash,
        });
    }
    Ok((files, walk.skipped_symlinks))
}

/// Hash every file already in the destination tree, through the held root `root`.
///
/// Deliberately does **not** apply ignore rules: a mirror must see everything
/// that is really there, otherwise a `.nullsealignore` copied into the
/// destination would hide files and make them re-transfer on every run. Stale
/// `.nullseal-part` files and symlinks are ignored; nothing is entered by a path, so a
/// folder swapped for a link meanwhile is not entered and a prune never reaches outside the root
/// (task 170: the folders are held by handle, see [`scan_in`]).
pub fn scan_dest_in(root: &Dir) -> Result<Vec<PathHash>> {
    scan_in(root).map(|found| found.into_iter().map(|(p, _)| p).collect())
}

/// `root` opened once for a test: the folder given by path (its own last name is not followed).
/// `None` for a link, a file or a missing folder there (nothing to look at); any other failure to
/// open it is an error naming it.
#[cfg(test)]
fn open_existing_root(root: &Path) -> Result<Option<Dir>> {
    match Dir::open_root(root) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || safe_dir::refusal(&e).is_some() => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read directory \"{}\"", crate::transfer::engine::escape_path(root))),
    }
}

/// [`scan_dest_in`] for a root given by path (tests). A root that is a link (or not a folder) is
/// not entered: the scan is empty.
#[cfg(test)]
pub fn scan_dest(root: &Path) -> Result<Vec<PathHash>> {
    open_existing_root(root)?.map_or(Ok(Vec::new()), |dir| scan_dest_in(&dir))
}

fn hash_file(path: &Path) -> Result<String> {
    let mut f = BufReader::new(
        File::open(path).with_context(|| format!("cannot read \"{}\"", crate::transfer::engine::escape_path(&path)))?,
    );
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("cannot read \"{}\"", crate::transfer::engine::escape_path(&path)))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish())
}

/// Remove leftover `*.nullseal-part` files from an interrupted run, below the held root `root`.
///
/// Task 170: depth first through handles, like [`scan_in`] (one folder held at a time, one step
/// up checked): a folder swapped for a link meanwhile is not entered, and a part is unlinked in
/// the folder the walk came down through, never by a path looked up again.
pub fn discard_stale_parts_in(root: &Dir) -> Result<usize> {
    let mut removed = 0;
    walk_tree(root, |dir, _prefix| discard_parts_here(dir, &mut removed))?;
    Ok(removed)
}

/// [`discard_stale_parts_in`] for a root given by path (tests); a root that is a link, not a
/// folder or missing has nothing to discard.
#[cfg(test)]
pub fn discard_stale_parts(root: &Path) -> Result<usize> {
    open_existing_root(root)?.map_or(Ok(0), |dir| discard_stale_parts_in(&dir))
}

/// Unlink the parts in one folder (a `*.nullseal-part` link is unlinked itself, never its
/// target: task 164); returns the subfolders to go into.
fn discard_parts_here(dir: &Dir, removed: &mut usize) -> Result<Vec<std::ffi::OsString>> {
    let mut folders = Vec::new();
    let list = dir
        .list()
        .with_context(|| format!("cannot read directory \"{}\"", crate::transfer::engine::escape_path(dir.shown())))?;
    for name in list {
        let meta = dir
            .stat(&name)
            .with_context(|| format!("cannot stat \"{}\"", crate::transfer::engine::escape_path(&dir.shown().join(&name))))?;
        if meta.kind == safe_dir::Kind::Folder {
            folders.push(name);
        } else if name.to_string_lossy().ends_with(PART_SUFFIX) {
            dir.remove_file(&name)
                .with_context(|| format!("cannot remove \"{}\"", crate::transfer::engine::escape_path(&dir.shown().join(&name))))?;
            *removed += 1;
        }
    }
    Ok(folders)
}

// ── the shared folder's name ──────────────────────────────────────────────────

/// The base name of the shared directory — the single path component the
/// receiver turns into its sync root (`<output_dir>/<name>`, task 064).
///
/// The caller canonicalizes first, so `./abc/` and `/x/y/abc` both yield `abc`.
/// A directory with no usable base name (a filesystem root) is a hard error:
/// there is nothing to scope the receiver to, and defaulting to the bare output
/// directory is exactly the behaviour this replaces.
pub fn source_folder_name(dir: &Path) -> Result<String> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "cannot derive a folder name from \"{}\" — share a named directory, \
                 not a filesystem root",
                crate::transfer::engine::escape_path(&dir)
            )
        })?
        .to_string();
    // The receiver's own rule (a plain, portable, non-hidden name), so a folder it
    // would refuse is refused here, before anything is created (task 158).
    if let Err(e) = sync_root(Path::new(""), &name) {
        anyhow::bail!(
            "Cannot send \"{}\": a recipient would refuse the folder name ({}). Rename it (or copy it to a new name) and try again. Nothing was sent.",
            crate::transfer::engine::escape_name(&name),
            crate::transfer::engine::refusal_reason(&e)
        );
    }
    Ok(name)
}

// ── sender ────────────────────────────────────────────────────────────────────

/// Drive one whole send: hello → manifest → diff → the changed files → prune
/// announcement → done. Any failure returns `Err` (non-zero exit), which is the
/// documented cron story: re-running resumes, and the hash diff makes the repeat
/// near-free (spec §7.3).
pub async fn run_sender<W: Wire>(
    wire: &mut W,
    source_dir: &Path,
    files: Vec<FileEntry>,
    chunk_size: usize,
) -> Result<SyncSummary> {
    let source_count = files.len();
    let source_bytes: u64 = files.iter().map(|f| f.size).sum();
    let mut engine = SenderEngine::new(files);

    // The receiver scopes its entire run to `<its -o>/<folder>`, so the name
    // travels in the very first frame — before it touches the disk.
    let folder = source_folder_name(source_dir)?;
    wire.send(&Frame::Control(hello_frame(TransferMode::Sync, Some(folder.clone())))).await?;
    super::log::event(&format!(
        "hello sent (protocol v{PROTO_VERSION}, mode sync, folder \"{}\")",
        crate::transfer::engine::escape_name(&folder)
    ));
    let mut batches = 0usize;
    for batch in engine.manifest_batches() {
        wire.send(&Frame::Control(batch)).await?;
        batches += 1;
    }
    super::log::event(&format!(
        "file list sent — {source_count} file(s), {}, in {batches} batch(es)",
        super::format_size(source_bytes as usize),
    ));

    // Await the peer's hello + its complete file list. This is the long pause on
    // a big tree: the recipient is hashing its own copy before it can answer.
    super::log::step("Comparing with the recipient…");
    super::log::event("waiting for the recipient's hello + file list (it is hashing its copy)");
    let mut acks: Vec<PathHash> = Vec::new();
    let (mut got_hello, mut got_ack) = (false, false);
    while !(got_hello && got_ack) {
        match wire.recv().await? {
            // The recipient announces no folder of its own — the name is the
            // sender's to give.
            Frame::Control(ControlFrame::Hello { proto_version, mode, folder: _ }) => {
                if let Err(e) =
                    crate::transfer::engine::check_hello(proto_version, mode, TransferMode::Sync)
                {
                    abort(wire, &e.wire_text()).await;
                    return Err(e.into());
                }
                got_hello = true;
                super::log::event(&format!(
                    "recipient hello received (protocol v{proto_version}, mode {mode})"
                ));
            }
            Frame::Control(ControlFrame::ManifestAck { files, more }) => {
                acks.extend(files);
                got_ack = !more;
            }
            Frame::Control(ControlFrame::Abort { reason }) => {
                return Err(TransferError::PeerAbort(reason).into())
            }
            other => return Err(unexpected(&other, "hello/manifest ack")),
        }
    }

    super::log::event(&format!("recipient's file list received — {} entry(ies)", acks.len()));
    engine.on_manifest_ack(&acks);
    let plan: Vec<FileEntry> = engine.plan().to_vec();
    let delete_paths: Vec<String> = engine.delete_paths().to_vec();
    super::log::step(&format!(
        "Syncing {} file(s) ({}); {} unchanged, {} stale on the receiver",
        plan.len(),
        super::format_size(engine.planned_bytes() as usize),
        engine.skipped(),
        delete_paths.len(),
    ));

    let mut summary = SyncSummary {
        skipped: engine.skipped() as u64,
        kept: delete_paths.len() as u64,
        ..Default::default()
    };

    if !plan.is_empty() {
        super::log::step(&format!("Transferring {} file(s)…", plan.len()));
    }
    for (n, entry) in plan.iter().enumerate() {
        loop {
            super::log::event(&format!(
                "sending {} ({}) [{}/{}]",
                crate::transfer::engine::escape_name(&entry.path),
                super::format_size(entry.size as usize),
                n + 1,
                plan.len(),
            ));
            let sent = send_one_file(wire, source_dir, entry, chunk_size).await?;
            super::log::event(&format!("{} sent; waiting for the recipient to verify", crate::transfer::engine::escape_name(&entry.path)));
            match wire.recv().await? {
                Frame::Control(ControlFrame::FileOk { path }) => {
                    check_ack_names(wire, &entry.path, &path).await?;
                    super::log::event(&format!("{} verified and committed by the recipient", crate::transfer::engine::escape_name(&path)));
                    summary.files_sent += 1;
                    summary.bytes += sent;
                    super::display::transfer_progress(
                        summary.bytes as usize,
                        engine.planned_bytes() as usize,
                    );
                    break;
                }
                Frame::Control(ControlFrame::FileFail { path, reason }) => {
                    check_ack_names(wire, &entry.path, &path).await?;
                    super::display::warn(&format!("Receiver rejected \"{}\": {}", crate::transfer::engine::escape_name(&path), crate::transfer::engine::escape_name(&reason)));
                    match engine.on_file_fail(&path) {
                        crate::transfer::engine::FailAction::Retry => {
                            super::log::step(&format!("Retrying \"{}\"…", crate::transfer::engine::escape_name(&path)));
                            continue;
                        }
                        crate::transfer::engine::FailAction::Abort => {
                            let msg = format!("\"{}\" failed twice: {}", crate::transfer::engine::escape_name(&path), crate::transfer::engine::escape_name(&reason));
                            abort(wire, &msg).await;
                            bail!("Transfer aborted — {msg}");
                        }
                    }
                }
                Frame::Control(ControlFrame::Abort { reason }) => {
                    return Err(TransferError::PeerAbort(reason).into())
                }
                other => return Err(unexpected(&other, "file ack")),
            }
        }
    }

    if !delete_paths.is_empty() {
        super::log::event(&format!(
            "announcing {} stale path(s) to the recipient (it prunes only with --replace-delete)",
            delete_paths.len(),
        ));
        for batch in engine.delete_batches(wire.max_delete_payload()) {
            wire.send(&Frame::Control(batch)).await?;
        }
    }
    super::log::step("Finishing up…");
    wire.send(&Frame::Control(ControlFrame::Done {
        files_sent: summary.files_sent,
        bytes: summary.bytes,
        deleted: 0,
        skipped: summary.skipped,
    }))
    .await?;

    // The receiver's own Done carries what it actually deleted.
    super::log::event("done frame sent; waiting for the recipient's summary");
    match wire.recv().await? {
        Frame::Control(ControlFrame::Done { deleted, .. }) => {
            super::log::event(&format!(
                "recipient's summary received ({deleted} deleted there)"
            ));
            summary.deleted = deleted;
            summary.kept = summary.kept.saturating_sub(deleted);
        }
        Frame::Control(ControlFrame::Abort { reason }) => {
            return Err(TransferError::PeerAbort(reason).into())
        }
        // No FileOk is waited for any more: the receiver acknowledges each file once, and
        // every file was settled before the Done. One now is not "late" — it is refused here
        // like any other frame that has no place (task 179).
        other => return Err(unexpected(&other, "done")),
    }
    Ok(summary)
}

async fn send_one_file<W: Wire>(
    wire: &mut W,
    source_dir: &Path,
    entry: &FileEntry,
    chunk_size: usize,
) -> Result<u64> {
    let path = source_dir.join(&entry.path);
    let mut f = BufReader::new(
        File::open(&path).with_context(|| format!("cannot read \"{}\"", crate::transfer::engine::escape_path(&path)))?,
    );
    wire.send(&Frame::Control(ControlFrame::FileBegin {
        path: entry.path.clone(),
        size: entry.size,
        mode: entry.mode,
    }))
    .await?;

    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; chunk_size];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("cannot read \"{}\"", crate::transfer::engine::escape_path(&path)))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
        wire.send(&Frame::Chunk(buf[..n].to_vec())).await?;
    }
    // The hash is recomputed while streaming rather than reused from the scan:
    // the file may have changed since it was walked, and the receiver must verify
    // what actually travelled.
    wire.send(&Frame::Control(ControlFrame::FileEnd { hash: hasher.finish() })).await?;
    Ok(total)
}

// ── receiver ──────────────────────────────────────────────────────────────────

/// One file being written to its `.nullseal-part` temp name.
struct PartFile {
    rel: String,
    /// The folder the part file lives in, held from `FileBegin` to `FileEnd` (task 170): the part
    /// is written, renamed and removed through it, never by a path looked up again. One at a time.
    parent: Dir,
    /// The part file's name and the target's, each one name in `parent`.
    part_name: std::ffi::OsString,
    target_name: std::ffi::OsString,
    /// The part file as shown in messages.
    part: PathBuf,
    /// `(device, inode)` of the part file this run created: it is renamed or removed only while the
    /// name still leads to it.
    id: Option<crate::archive::FileId>,
    file: File,
    hasher: Hasher,
    mode: u32,
    existed: bool,
    /// Declared size, and bytes in so far — the live `Receiving:` counter, which
    /// is the only thing on screen during a multi-hundred-MB file.
    declared: u64,
    received: u64,
}

/// Read the sender's hello and turn it into this run's sync root.
///
/// This happens **before a single byte of the destination is read**, because the
/// root is what bounds everything that follows: the scan, every write, every
/// `.nullseal-part`, and the `--replace-delete` prune. `output_dir` itself is
/// never the root — sharing `./abc` always lands in `<output_dir>/abc` (task
/// 064), which is what makes escaping the output directory structurally
/// impossible instead of merely guarded.
async fn resolve_sync_root<W: Wire>(wire: &mut W, output_dir: &Path) -> Result<Dir> {
    let folder = match wire.recv().await? {
        Frame::Control(ControlFrame::Hello { proto_version, mode, folder }) => {
            if let Err(e) = crate::transfer::engine::check_hello(proto_version, mode, TransferMode::Sync)
            {
                abort(wire, &e.wire_text()).await;
                return Err(e.into());
            }
            let Some(folder) = folder else {
                let e = TransferError::MissingFolder;
                abort(wire, &e.wire_text()).await;
                return Err(e.into());
            };
            super::log::event(&format!(
                "sender hello received (protocol v{proto_version}, mode {mode}, folder \"{}\")",
                crate::transfer::engine::escape_name(&folder)
            ));
            folder
        }
        Frame::Control(ControlFrame::Abort { reason }) => {
            return Err(TransferError::PeerAbort(reason).into())
        }
        other => {
            let e = TransferError::Unexpected(format!(
                "{} while expecting the sender's hello",
                frame_label(&other)
            ));
            abort(wire, &e.wire_text()).await;
            return Err(e.into());
        }
    };

    // The name is attacker-controlled: it decides where files land. A separator,
    // a `..`, an absolute path or a drive prefix aborts the run — no sanitising,
    // no falling back to the bare output directory.
    let root = match sync_root(output_dir, &folder) {
        Ok(root) => root,
        Err(e) => {
            abort(wire, &e.wire_text()).await;
            return Err(e.into());
        }
    };

    // Something that is not a directory already sitting at the root would be
    // clobbered by `create_dir_all`'s failure path or, worse, redirect the whole
    // run through a symlink. Refuse both, loudly.
    if let Ok(meta) = fs::symlink_metadata(&root) {
        if !meta.is_dir() {
            let e = SyncFolderBlocked {
                folder: folder.clone(),
                abs: crate::transfer::engine::escape_path(&root),
                what: if meta.file_type().is_symlink() { "a symlink" } else { "a file" },
            };
            abort(wire, &e.peer_reason()).await;
            return Err(e.into());
        }
    }
    // Task 170: the root is opened once, here, and held for the whole run: the folder is made
    // (and the missing folders above it: `-o` is the user's own choice) and opened without
    // following a link at its own name. A link or a file put there since the check above is
    // refused the same way, and everything below the root goes through this handle.
    let dir = match safe_dir::Root::create(&root) {
        Ok(made) => made.dir,
        Err(e) => {
            let Some(r) = safe_dir::refusal(&e) else {
                return Err(e).with_context(|| {
                    format!("cannot create the sync folder \"{}\"", crate::transfer::engine::escape_path(&root))
                });
            };
            let blocked = SyncFolderBlocked {
                folder: folder.clone(),
                abs: crate::transfer::engine::escape_path(&root),
                what: if r.link { "a symlink" } else { "a file" },
            };
            abort(wire, &blocked.peer_reason()).await;
            return Err(blocked.into());
        }
    };
    // Resolve it now that it exists: a destructive operation must print the absolute path it is
    // about to work on, not a relative "." . The path is only what is shown (and measured against
    // the path limit): the held handle is what is worked on, never this path.
    // Only the folders above the root are resolved; its own name is joined as it is and never
    // followed (a link put there now must not turn the shown path into an outside one).
    #[cfg(test)]
    let _ = safe_dir::fire("resolve", &root);
    let above = root.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let shown = match (fs::canonicalize(above), root.file_name()) {
        (Ok(real), Some(name)) => real.join(name),
        _ => root,
    };
    Ok(dir.with_shown(shown))
}

/// Drive one whole receive. The sender's hello names the shared folder, so the
/// run is scoped to `<output_dir>/<folder>` (created if absent) and touches
/// nothing outside it (a symlink already inside the root is refused, never written
/// or deleted through: task 164); the resolved root is returned for the run summary.
///
/// Files are written to `.nullseal-part` temp names and atomically renamed only
/// after their hash verifies; a populated root is merge-overwritten silently
/// (spec §3), and extras are only removed with `--replace-delete`.
pub async fn run_receiver<W: Wire>(
    wire: &mut W,
    output_dir: &Path,
    opts: SyncOptions,
) -> Result<(PathBuf, SyncSummary)> {
    let root = resolve_sync_root(wire, output_dir).await?;
    let dest_root_buf = root.shown().to_path_buf();
    let dest_root = dest_root_buf.as_path();
    let stale = discard_stale_parts_in(&root)?;
    if stale > 0 {
        super::log::event(&format!("discarded {stale} stale .nullseal-part file(s)"));
    }
    // Hashing the root is the receiver's longest silent stretch on a big mirror —
    // announce it before, not after, and name the absolute path it is bounded to.
    super::log::step(&format!("Scanning {}…", crate::transfer::engine::escape_path(&dest_root)));
    let local = scan_dest_in(&root)?;
    super::log::event(&format!(
        "destination holds {} file(s) (hashed for the diff)",
        local.len()
    ));
    let mut engine = ReceiverEngine::new(local, opts.replace_delete, opts.confirm_all);

    wire.send(&Frame::Control(hello_frame(TransferMode::Sync, None))).await?;
    super::log::event(&format!("hello sent (protocol v{PROTO_VERSION}, mode sync)"));
    super::log::step("Comparing with the sender…");

    let mut summary = SyncSummary::default();
    let mut current: Option<PartFile> = None;
    let mut acked = false;
    let mut files_started = 0u64;
    // Task 315: the identity of every file delivered in this run. The prune never deletes one of
    // them: on a volume that ignores case or Unicode form a stale spelling leads to the new file.
    let mut delivered = BTreeSet::new();
    // And their paths: the guard for a volume whose identities are not stable (see `prune_in`).
    let mut delivered_paths = BTreeSet::new();

    let result: Result<()> = async {
        loop {
            match wire.recv().await? {
                Frame::Control(ControlFrame::Manifest { files, more }) => {
                    if let Err(e) = engine.on_manifest(&files, more) {
                        abort(wire, &e.wire_text()).await;
                        return Err(e.into());
                    }
                    // Before the ack: a link in the root refuses the run with nothing written.
                    for f in &files {
                        if let Err(e) = check_no_link(dest_root, &f.path) {
                            let e = e.say_nothing_written(files_started == 0);
                            abort(wire, &e.peer_reason()).await;
                            return Err(e.into());
                        }
                    }
                    if engine.manifest_complete() && !acked {
                        acked = true;
                        super::log::event(&format!(
                            "sender declared {} file(s)",
                            engine.source_count()
                        ));
                        let mut batches = 0usize;
                        for batch in engine.ack_batches() {
                            wire.send(&Frame::Control(batch)).await?;
                            batches += 1;
                        }
                        super::log::event(&format!(
                            "our file list sent back in {batches} batch(es); waiting for the sender's decision"
                        ));
                    }
                }
                Frame::Control(ControlFrame::FileBegin { path, size, mode }) => {
                    if let Err(e) = engine.on_file_begin(&path) {
                        abort(wire, &e.wire_text()).await;
                        return Err(e.into());
                    }
                    let target = dest_root.join(&path);
                    // Task 164: never write through a link already in the root.
                    // The part name is checked as a path too: a planted link there is refused.
                    let part_rel = format!("{path}{PART_SUFFIX}");
                    for rel in [path.as_str(), part_rel.as_str()] {
                        if let Err(e) = check_no_link(dest_root, rel) {
                            let e = e.say_nothing_written(files_started == 0);
                            abort(wire, &e.peer_reason()).await;
                            return Err(e.into());
                        }
                    }
                    // A path longer than the platform allows is refused here, as the by-path
                    // `create_dir_all` always did: one name at a time has no limit of its own, and
                    // no other tool could handle such a tree. Unix only (the fallback keeps no limit).
                    #[cfg(unix)]
                    {
                        // The part file is the target's path plus the suffix.
                        if target.as_os_str().len() + PART_SUFFIX.len() >= safe_dir::PATH_LIMIT {
                            bail!(
                                "cannot write \"{}{PART_SUFFIX}\": the path is too long for this system (a path may be at most {} bytes)",
                                crate::transfer::engine::escape_path(&target),
                                safe_dir::PATH_LIMIT - 1
                            );
                        }
                    }
                    // Every folder is opened (or made) from the held root one name at a time, never
                    // following a link; the part file is created exclusively in the last one.
                    let names = Path::new(&path);
                    let folders = safe_dir::parts(names.parent().unwrap_or(Path::new("")));
                    let target_name = names.file_name().unwrap_or_default().to_os_string();
                    let parent_shown = target.parent().unwrap_or(dest_root);
                    let parent = match root.ensure_path(&folders, &mut Vec::new()) {
                        Ok(parent) => parent,
                        Err(e) => {
                            // A link (or a file) took the place of a folder since `check_no_link`.
                            if let Some(r) = safe_dir::refusal(&e) {
                                let e = link_refusal(&path, r).say_nothing_written(files_started == 0);
                                abort(wire, &e.peer_reason()).await;
                                return Err(e.into());
                            }
                            return Err(e).with_context(|| {
                                format!("cannot create \"{}\"", crate::transfer::engine::escape_path(&parent_shown))
                            });
                        }
                    };
                    // Whether the target exists is read through the held folder, before the part is made.
                    let existed = parent.stat(&target_name).is_ok();
                    let mut part_name = target_name.clone();
                    part_name.push(PART_SUFFIX);
                    let part = parent.shown().join(&part_name);
                    // `create_file` is exclusive and never follows a link: a planted
                    // `<name>.nullseal-part` (link or file) is never followed or truncated.
                    let file = parent
                        .create_file(&part_name, false)
                        .with_context(|| format!("cannot write \"{}\"", crate::transfer::engine::escape_path(&part)))?;
                    let id = crate::archive::file_id(&file);
                    if files_started == 0 {
                        super::log::step("Receiving files…");
                    }
                    files_started += 1;
                    super::log::event(&format!(
                        "receiving {} ({}) [#{files_started}]",
                        crate::transfer::engine::escape_name(&path),
                        super::format_size(size as usize)
                    ));
                    current = Some(PartFile {
                        rel: path,
                        existed,
                        parent,
                        part_name,
                        target_name,
                        part,
                        id,
                        file,
                        hasher: Hasher::new(),
                        mode,
                        declared: size,
                        received: 0,
                    });
                }
                Frame::Chunk(bytes) => {
                    let Some(part) = current.as_mut() else {
                        let e = TransferError::Unexpected("file chunk before FileBegin".into());
                        abort(wire, &e.wire_text()).await;
                        return Err(e.into());
                    };
                    part.file
                        .write_all(&bytes)
                        .with_context(|| format!("cannot write \"{}\"", crate::transfer::engine::escape_path(&part.part)))?;
                    part.hasher.update(&bytes);
                    // Inline overwrite on a TTY, one line per finished file when
                    // piped — never per chunk (see `log::progress`).
                    part.received += bytes.len() as u64;
                    super::display::receive_progress(
                        part.received as usize,
                        part.declared.max(part.received) as usize,
                    );
                }
                Frame::Control(ControlFrame::FileEnd { hash }) => {
                    let Some(part) = current.take() else {
                        let e = TransferError::Unexpected("FileEnd before FileBegin".into());
                        abort(wire, &e.wire_text()).await;
                        return Err(e.into());
                    };
                    match commit_part(&engine, part, &hash) {
                        Ok((rel, bytes, existed, id)) => {
                            delivered.extend(id);
                            delivered_paths.insert(rel.clone());
                            summary.files_sent += 1;
                            summary.bytes += bytes;
                            if existed {
                                summary.overwritten += 1;
                            }
                            super::log::event(&format!(
                                "{} verified ({}) and moved into place{}",
                                crate::transfer::engine::escape_name(&rel),
                                super::format_size(bytes as usize),
                                if existed { ", replacing the previous copy" } else { "" },
                            ));
                            wire.send(&Frame::Control(ControlFrame::FileOk { path: rel })).await?;
                        }
                        Err((rel, reason)) => {
                            super::log::event(&format!("{} rejected: {}", crate::transfer::engine::escape_name(&rel), crate::transfer::engine::escape_name(&reason)));
                            wire.send(&Frame::Control(ControlFrame::FileFail {
                                path: rel,
                                reason,
                            }))
                            .await?;
                        }
                    }
                }
                Frame::Control(ControlFrame::Delete { paths }) => {
                    super::log::event(&format!(
                        "sender announced {} stale path(s)",
                        paths.len()
                    ));
                    // Checked now, carried out at `Done` (the list may be several frames).
                    if let Err(e) = engine.on_delete(&paths) {
                        abort(wire, &e.wire_text()).await;
                        return Err(e.into());
                    }
                }
                Frame::Control(ControlFrame::Done { skipped, .. }) => {
                    super::log::event("sender's done frame received; sending our summary");
                    summary.skipped = skipped;
                    match engine.take_prune() {
                        Some(DeleteDecision::Prune(list)) => {
                            super::log::step(&format!("Pruning {} stale file(s)…", list.len()));
                            summary.deleted = prune_in(&root, &list, &delivered, &delivered_paths)? as u64;
                        }
                        Some(DeleteDecision::Keep { count, reason }) => {
                            summary.kept = count as u64;
                            match reason {
                                KeepReason::NotRequested => super::log::step(&format!(
                                    "{count} stale file(s) kept (pass --replace-delete to mirror deletions)"
                                )),
                                KeepReason::FatFingerGuard => super::display::warn(&format!(
                                    "Refusing to delete {count} file(s): the sender's file list is empty while \"{}\" is not. Re-run with --yes if that is really intended.",
                                    crate::transfer::engine::escape_path(&dest_root)
                                )),
                            }
                        }
                        None => {}
                    }
                    wire.send(&Frame::Control(ControlFrame::Done {
                        files_sent: summary.files_sent,
                        bytes: summary.bytes,
                        deleted: summary.deleted,
                        skipped: summary.skipped,
                    }))
                    .await?;
                    return Ok(());
                }
                Frame::Control(ControlFrame::Abort { reason }) => {
                    return Err(TransferError::PeerAbort(reason).into())
                }
                other => {
                    let e = TransferError::Unexpected(frame_label(&other));
                    abort(wire, &e.wire_text()).await;
                    return Err(e.into());
                }
            }
        }
    }
    .await;

    // Never leave a truncated file behind under a real name, on any exit path.
    if let Some(part) = current.take() {
        drop(part.file);
        remove_own(&part.parent, &part.part_name, part.id);
    }
    result?;
    Ok((dest_root.to_path_buf(), summary))
}

/// A file moved into place: its path, its size, whether it replaced a file, and the identity of the
/// file as it stands under its final name.
type Committed = (String, u64, bool, Option<crate::archive::FileId>);

/// Verify a finished part file and atomically move it into place.
/// `Err((rel, reason))` means the file was discarded and a `FileFail` is due.
///
/// **`received != declared` is deliberately not an error.** The declared size comes
/// from `FileBegin`, i.e. from the manifest scan; the sender recomputes the hash
/// *while streaming* precisely because the file may have changed since it was
/// walked (see `send_one_file`). The `FileEnd` hash therefore describes what
/// actually travelled, and checking it is strictly stronger than any length
/// comparison — a truncated transfer fails the hash. Rejecting on a size
/// difference would instead turn that documented, benign race into a spurious
/// failure. The mismatch is worth *saying* at `--verbose`, which is what it is
/// used for below.
///
/// Fields are bound explicitly rather than with `..` on purpose: a future field
/// added to `PartFile` must break this destructure and be decided about here.
fn commit_part(
    engine: &ReceiverEngine,
    part: PartFile,
    expected_hash: &str,
) -> std::result::Result<Committed, (String, String)> {
    let PartFile { rel, parent, part_name, target_name, part: _, id, file, hasher, mode, existed, declared, received } =
        part;
    if received != declared {
        super::log::event(&format!(
            "{}: {} arrived but the manifest declared {} — the source changed while it was \
             being read; the FileEnd hash decides",
            crate::transfer::engine::escape_name(&rel),
            super::format_size(received as usize),
            super::format_size(declared as usize),
        ));
    }
    let bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
    // The mode goes on the open handle, never by path (task 164).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(mode & 0o777));
    }
    #[cfg(not(unix))]
    let _ = mode;
    if let Err(e) = file.sync_all() {
        remove_own(&parent, &part_name, id);
        return Err((rel, format!("cannot flush the received file: {e}")));
    }
    drop(file);

    let actual = hasher.finish();
    if let Err(e) = engine.verify(&rel, expected_hash, &actual) {
        remove_own(&parent, &part_name, id);
        return Err((rel, e.to_string()));
    }
    // Only the file this run wrote is moved into place (the reason goes to the peer: no path in it).
    if !is_own(&parent, &part_name, id) {
        super::display::warn(&format!(
            "Left in place: \"{}\" is no longer the file this run wrote",
            crate::transfer::engine::escape_path(&parent.shown().join(&part_name))
        ));
        return Err((rel, "cannot move the file into place: the temporary file was replaced while it was received".to_string()));
    }
    // Both names are in the held folder: the rename is relative to it, never by path.
    if let Err(e) = parent.rename(&part_name, &parent, &target_name) {
        remove_own(&parent, &part_name, id);
        return Err((rel, format!("cannot move the file into place: {e}")));
    }
    // Read after the rename, through the held folder: what the final name leads to now. `None`, or
    // an identity that does not hold, on a volume or platform without stable file ids: the prune
    // also goes by the delivered path (task 315).
    let placed = parent.stat(&target_name).ok().and_then(|m| m.id);
    Ok((rel, bytes, existed, placed))
}

/// Whether `name` in `parent` is still the file this run created (its `(device, inode)` was
/// taken from the open file when it was created, `id`): a name given to another file, a link or
/// a folder since is not (task 170).
fn is_own(parent: &Dir, name: &std::ffi::OsStr, id: Option<crate::archive::FileId>) -> bool {
    parent.stat(name).is_ok_and(|m| m.kind == safe_dir::Kind::File && m.id == id)
}

/// Remove the part file `name` this run created, through the folder it was created in, and only
/// while the name still leads to that file; anything else is left, and said so.
fn remove_own(parent: &Dir, name: &std::ffi::OsStr, id: Option<crate::archive::FileId>) {
    if is_own(parent, name, id) {
        let _ = parent.remove_file(name);
    } else if parent.stat(name).is_ok() {
        super::display::warn(&format!(
            "Left in place: \"{}\" is no longer the file this run wrote",
            crate::transfer::engine::escape_path(&parent.shown().join(name))
        ));
    }
}

/// A [`LinkInSyncFolder`] for a refusal the handle walk found: `rel` is the manifest path, `r` the
/// step that was refused (its path is the local one; only `rel` is ever sent to the peer).
fn link_refusal(rel: &str, r: &safe_dir::Refusal) -> LinkInSyncFolder {
    LinkInSyncFolder {
        rel: rel.to_string(),
        abs: crate::transfer::engine::escape_path(&r.path),
        what: if r.link { "a symlink sits inside the sync folder" } else { "a file sits where a folder is needed" }.into(),
        written: "",
    }
}

/// Task 168: something that is not a folder already sits where the sync folder must go.
/// `Display` is the local message (absolute path and the remedy);
/// [`SyncFolderBlocked::peer_reason`] is what the sender is told: the folder name it sent
/// in its hello and what is in the way, never the receiver's absolute path or user name.
#[derive(Debug, thiserror::Error)]
#[error("cannot sync into \"{abs}\": {what} already exists there. Move it aside or choose a different -o.")]
pub struct SyncFolderBlocked {
    folder: String,
    abs: String,
    what: &'static str,
}

impl SyncFolderBlocked {
    /// The `Abort` reason (not escaped: the sender's own `PeerAbort` display escapes it once).
    pub fn peer_reason(&self) -> String {
        format!(
            "the receiver cannot sync into \"{}\": {} already exists there",
            self.folder, self.what
        )
    }
}

/// Task 164: the receiver found a symlink (or a non-folder where a folder is
/// needed) on a path below the sync folder. `Display` is the local message (absolute
/// path and the remedy); [`LinkInSyncFolder::peer_reason`] is what the sender is
/// told: the relative path only, never the receiver's absolute path or user name.
#[derive(Debug, thiserror::Error)]
#[error("{what}: \"{abs}\". Remove the link or choose another output folder.{written}")]
pub struct LinkInSyncFolder {
    rel: String,
    abs: String,
    what: String,
    written: &'static str,
}

impl LinkInSyncFolder {
    /// `nothing_written`: true when the refusal came before any file was started.
    fn say_nothing_written(mut self, nothing_written: bool) -> Self {
        self.written = if nothing_written { " Nothing was written." } else { "" };
        self
    }

    /// The `Abort` reason: the relative path and nothing of this machine's layout.
    pub fn peer_reason(&self) -> String {
        format!(
            "the receiver's sync folder holds a symlink or non-folder at \"{}\"; it refuses to write through it",
            self.rel
        )
    }
}

/// Task 164: every existing component of `rel` below `root` is inspected with
/// `symlink_metadata`. A symlink (dangling included, the final component too), or
/// anything that is not a folder where a folder is needed, refuses the path.
/// Components that do not exist yet are fine (they will be created as real folders).
fn check_no_link(root: &Path, rel: &str) -> std::result::Result<(), LinkInSyncFolder> {
    let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    let mut cur = root.to_path_buf();
    let refuse = |cur: &Path, what: String| LinkInSyncFolder {
        rel: rel.to_string(),
        abs: crate::transfer::engine::escape_path(&cur),
        what,
        written: "",
    };
    for (i, c) in comps.iter().enumerate() {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(refuse(&cur, "a symlink sits inside the sync folder".into()))
            }
            Ok(m) if i + 1 < comps.len() && !m.is_dir() => {
                return Err(refuse(&cur, "a file sits where a folder is needed".into()))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(refuse(&cur, format!("cannot inspect the path ({e})"))),
        }
    }
    Ok(())
}

#[cfg(test)]
fn with_part_suffix(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(PART_SUFFIX);
    target.with_file_name(name)
}

/// Delete the pruned paths (files only; the caller has already confirmed this), for a root
/// given by path (tests): it is opened once, without following a link at its own name, and
/// [`prune_in`] does the rest. Nothing to delete from a root that is not there.
///
/// Task 170: each path is walked from the handle one name at a time, so a link in the middle (or a
/// file where a folder is needed) refuses that path with task 164's message and nothing is
/// looked up by path again; the early `check_no_link` of the receive is only the first, whole-path
/// refusal, and this walk is what makes it race-free.
/// A folder that cannot be inspected now says `Cannot delete "<path>": <error>`.
#[cfg(test)]
pub fn prune(root: &Path, paths: &[String]) -> Result<usize> {
    match Dir::open_root(root) {
        Ok(dir) => prune_in(&dir, paths, &BTreeSet::new(), &BTreeSet::new()),
        // Nothing to delete from a root that is not there.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => {
            super::display::warn(&format!("Not deleting from \"{}\": {e}", crate::transfer::engine::escape_path(root)));
            Ok(0)
        }
    }
}

/// Delete the pruned paths below a root already held (what the receive and `--replace-delete` of a
/// zip share call). Every path is walked from the handle one name at a time
/// (a link, or a file where a folder is needed, refuses the path with task 164's message);
/// no path is looked up again by name, so none is limited by the platform's path length.
///
/// Another spelling of a file this run delivered is not deleted and not counted (task 315). Two
/// guards, either one keeps it:
/// - the file the name leads to is one of `written`, the identities of the delivered files;
/// - the name equals a path of `written_paths` but for case, and the folder does not list both
///   ([`told_apart`]). This one needs no identity: on a volume or platform without stable file ids
///   (exFAT) each spelling may have its own. Names that differ only in Unicode form are guarded by
///   the identity alone.
fn prune_in(
    root: &Dir,
    paths: &[String],
    written: &BTreeSet<crate::archive::FileId>,
    written_paths: &BTreeSet<String>,
) -> Result<usize> {
    let mut deleted = 0;
    let mut folded: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for path in written_paths {
        folded.entry(fold(path)).or_default().push(path);
    }
    let mut listings = Listings::new();
    for rel in paths {
        let path = root.shown().join(rel);
        let (rel_shown, path_shown) = (crate::transfer::engine::escape_name(rel), crate::transfer::engine::escape_path(&path));
        let warn_refused = |abs: &Path, link: bool| {
            let what = if link { "a symlink sits inside the sync folder" } else { "a file sits where a folder is needed" };
            let refused = LinkInSyncFolder {
                rel: rel.to_string(),
                abs: crate::transfer::engine::escape_path(abs),
                what: what.into(),
                written: "",
            };
            super::display::warn(&format!("Not deleting \"{rel_shown}\": {refused}"));
        };
        let names: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
        /// What became of one announced name.
        enum Pruned {
            Deleted,
            /// The final name is a link, which is never deleted (task 164).
            Link(std::path::PathBuf),
            /// The file the name leads to was just delivered (task 315).
            JustWritten,
        }
        let outcome = (|| {
            let (name, folders) = names
                .split_last()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
            let parent = root.open_path(folders)?;
            let name = std::ffi::OsStr::new(name);
            // Asked before the `stat`: that one, the identity check and the deletion stay together.
            for other in folded.get(&fold(rel)).into_iter().flatten() {
                if !told_apart(root, &mut listings, rel, other)? {
                    return Ok(Pruned::JustWritten);
                }
            }
            let meta = parent.stat(name)?;
            if meta.kind == safe_dir::Kind::Link {
                return Ok(Pruned::Link(parent.shown().join(name)));
            }
            if meta.id.is_some_and(|id| written.contains(&id)) {
                return Ok(Pruned::JustWritten);
            }
            parent.remove_file(name).map(|()| Pruned::Deleted)
        })();
        match outcome {
            Ok(Pruned::Deleted) => {
                super::log::event(&format!("deleted {rel_shown}"));
                deleted += 1;
            }
            Ok(Pruned::Link(link)) => warn_refused(&link, true),
            Ok(Pruned::JustWritten) => super::log::event(&format!(
                "not deleting {rel_shown}: it is the file just received, under another spelling"
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => match safe_dir::refusal(&e) {
                Some(r) => warn_refused(&r.path, r.link),
                None => super::display::warn(&format!("Cannot delete \"{path_shown}\": {e}")),
            },
        }
    }
    Ok(deleted)
}

/// A path as a volume that ignores case compares it: by upper case (`ſ` and `s` are one letter
/// there). A fold that matches too much does no harm: the folder listing decides.
fn fold(path: &str) -> String {
    path.to_uppercase().to_lowercase()
}

/// The names of the folders [`told_apart`] asked about, the last one at each depth: the paths come
/// sorted, so a folder is listed once, not once for every name in it. A listing may be older than
/// the deletions this prune made itself, which is sound: two spellings listed once are two files.
type Listings = BTreeMap<usize, (String, BTreeSet<std::ffi::OsString>)>;

/// Whether the folder lists both spellings where `a` and `b` (equal but for case) differ: two files.
fn told_apart(root: &Dir, listings: &mut Listings, a: &str, b: &str) -> std::io::Result<bool> {
    let (a, b): (Vec<&str>, Vec<&str>) = (a.split('/').collect(), b.split('/').collect());
    for (depth, (x, y)) in a.iter().zip(&b).enumerate() {
        if x == y {
            continue;
        }
        let folder = a[..depth].join("/");
        if !matches!(listings.get(&depth), Some((have, _)) if *have == folder) {
            let names = root.open_path(&a[..depth])?.list()?.into_iter().collect();
            listings.insert(depth, (folder.clone(), names));
        }
        let listed = |name: &str| listings.get(&depth).is_some_and(|(_, names)| names.contains(std::ffi::OsStr::new(name)));
        if listed(x) && listed(y) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every file below the held folder `dir` with its hash and `(device, inode)`, in path
/// order. Like the old by-path scan, but through handles: a folder that became a link meanwhile is
/// not entered, a file that did is not read (task 170).
fn scan_in(dir: &Dir) -> Result<Vec<(PathHash, Option<crate::archive::FileId>)>> {
    let mut out = Vec::new();
    walk_tree(dir, |here, prefix| collect_in(here, prefix, &mut out))?;
    out.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    Ok(out)
}

/// Visit every folder below the held `root` (and `root` itself), depth first, calling
/// `visit(folder, its path below root as names)`; `visit` returns the subfolders to go into.
///
/// Not recursive, one folder handle at a time and no walk from the root: the folder being visited
/// is held (`cur`); going into a subfolder opens it from `cur` and notes the identity of `cur`;
/// coming back is one step up with `..`, accepted only if it is the folder that was noted
/// (`Dir::open_parent`), else the walk stops with an error. A subfolder that was swapped for a
/// link (or a file) since the listing is not entered. The work is linear in the entries and in the
/// depth (task 170).
fn walk_tree(
    root: &Dir,
    mut visit: impl FnMut(&Dir, &[String]) -> Result<Vec<std::ffi::OsString>>,
) -> Result<()> {
    let mut cur = root.try_clone()?;
    let mut prefix: Vec<String> = Vec::new();
    // Per level: the subfolders still to enter, and (below the root) the identity of the folder
    // it was entered from.
    let mut todo = vec![(visit(&cur, &prefix)?, None)];
    while let Some((folders, entered)) = todo.last_mut() {
        match folders.pop() {
            Some(name) => {
                let came_from = cur.id()?;
                match cur.open_dir(&name) {
                    Ok(child) => {
                        prefix.push(name.to_string_lossy().into_owned());
                        cur = child;
                        todo.push((visit(&cur, &prefix)?, Some(came_from)));
                    }
                    // Swapped for a link since the listing: not entered.
                    Err(e) if safe_dir::refusal(&e).is_some() => {}
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("cannot read directory \"{}\"", crate::transfer::engine::escape_path(&cur.shown().join(&name)))
                        })
                    }
                }
            }
            None => {
                let entered = entered.take();
                todo.pop();
                if let Some(came_from) = entered {
                    prefix.pop();
                    let shown = cur.shown().to_path_buf();
                    cur = cur.open_parent(came_from).with_context(|| {
                        format!("cannot read directory \"{}\"", crate::transfer::engine::escape_path(&shown))
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// The files of one folder (`prefix`: where it is below the scan's root); returns its subfolders.
fn collect_in(
    dir: &Dir,
    prefix: &[String],
    out: &mut Vec<(PathHash, Option<crate::archive::FileId>)>,
) -> Result<Vec<std::ffi::OsString>> {
    let shown = dir.shown();
    let mut folders = Vec::new();
    let list = dir
        .list()
        .with_context(|| format!("cannot read directory \"{}\"", crate::transfer::engine::escape_path(shown)))?;
    for name in list {
        let text = name.to_string_lossy().into_owned();
        let rel = prefix.iter().chain(std::iter::once(&text)).cloned().collect::<Vec<_>>().join("/");
        let path = shown.join(&name);
        let meta = dir
            .stat(&name)
            .with_context(|| format!("cannot stat \"{}\"", crate::transfer::engine::escape_path(&path)))?;
        match meta.kind {
            safe_dir::Kind::Link => {}
            safe_dir::Kind::Folder => folders.push(name),
            _ if text.ends_with(PART_SUFFIX) => {}
            _ => match dir.open_file(&name) {
                Ok(file) => {
                    // Only a regular file is read, judged on the file that is open (not on the
                    // earlier `stat`): a FIFO or a device is neither hashed nor listed.
                    if !is_regular(&file) {
                        continue;
                    }
                    let id = crate::archive::file_id(&file);
                    out.push((PathHash { path: rel, hash: hash_open_file(file, &path)? }, id));
                }
                // Swapped for a link since the listing: not read.
                Err(e) if safe_dir::refusal(&e).is_some() => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("cannot read \"{}\"", crate::transfer::engine::escape_path(&path)))
                }
            },
        }
    }
    Ok(folders)
}

/// Whether the open `file` is a regular file (the kind is read from the open descriptor, not from an
/// earlier look at the name): only those are hashed.
fn is_regular(file: &File) -> bool {
    file.metadata().is_ok_and(|m| m.is_file())
}

/// Hash an open file (`shown` names it in errors).
fn hash_open_file(file: File, shown: &Path) -> Result<String> {
    let mut f = BufReader::new(file);
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("cannot read \"{}\"", crate::transfer::engine::escape_path(shown)))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish())
}

/// `--replace-delete` on a **zip** folder share: after extraction, remove
/// destination files that the archive did not contain (spec §3).
///
/// A file the archive just delivered is never pruned, even when its name on disk
/// is not the delivered spelling (a case-only rename on a case-insensitive file
/// system): `kept_ids` holds the `(device, inode)` of every written file (task 159), and `kept`
/// their paths, for a volume without stable ids (task 315).
///
/// Task 170: the destination is held open (`root`, the handle `extract` returns), so its
/// name is never looked up again and the scan and every removal go through that handle.
pub fn prune_extras_in(
    root: &Dir,
    kept: &BTreeSet<String>,
    kept_ids: &BTreeSet<crate::archive::FileId>,
) -> Result<usize> {
    let extras: Vec<String> = scan_in(root)?
        .into_iter()
        .filter(|(p, _)| !kept.contains(&p.path))
        .filter(|(_, id)| !id.is_some_and(|id| kept_ids.contains(&id)))
        .map(|(p, _)| p.path)
        .collect();
    prune_in(root, &extras, kept_ids, kept)
}

/// [`prune_extras_in`] for a destination given by path (tests): it is opened once, without
/// following a link at its own name. A link or a missing folder there prunes nothing; any
/// other failure to open it is an error, not "nothing to delete".
#[cfg(test)]
pub fn prune_extras(
    dest: &Path,
    kept: &BTreeSet<String>,
    kept_ids: &BTreeSet<crate::archive::FileId>,
) -> Result<usize> {
    open_existing_root(dest)?.map_or(Ok(0), |root| prune_extras_in(&root, kept, kept_ids))
}

// ── shared helpers ────────────────────────────────────────────────────────────

/// What the peer is told when an acknowledgement names another file: no path in it.
const ACK_MISMATCH_ABORT: &str = "the sender received an acknowledgement for a file it was not waiting for";

/// The sender waits for one acknowledgement at a time, for the file it just sent. A `FileOk` or
/// `FileFail` that names another path is not an answer to it: the transfer ends (the peer is told,
/// without the path, which is its own to show).
async fn check_ack_names<W: Wire>(wire: &mut W, expected: &str, named: &str) -> Result<()> {
    if named == expected {
        return Ok(());
    }
    abort(wire, ACK_MISMATCH_ABORT).await;
    bail!(
        "Transfer aborted — the recipient acknowledged \"{}\" while \"{}\" was the file being sent",
        crate::transfer::engine::escape_name(named),
        crate::transfer::engine::escape_name(expected),
    )
}

async fn abort<W: Wire>(wire: &mut W, reason: &str) {
    let _ = wire.send(&Frame::Control(ControlFrame::Abort { reason: reason.to_string() })).await;
}

fn frame_label(frame: &Frame) -> String {
    match frame {
        Frame::Chunk(b) => format!("unexpected {}-byte chunk", b.len()),
        Frame::Control(c) => format!("unexpected control frame {c:?}"),
    }
}

fn unexpected(frame: &Frame, expecting: &str) -> anyhow::Error {
    TransferError::Unexpected(format!("{} while expecting {expecting}", frame_label(frame))).into()
}

/// Format the mandatory run summary. Always names the destination — the only
/// mitigation for a mistyped `-o` now that a populated destination is accepted
/// silently (spec §3).
pub fn format_receiver_summary(dest: &Path, s: &SyncSummary) -> String {
    format!(
        "Synced into {} — {} written ({} overwritten), {} unchanged, {} deleted, {} stale kept",
        crate::transfer::engine::escape_path(&dest),
        s.files_sent,
        s.overwritten,
        s.skipped,
        s.deleted,
        s.kept,
    )
}

/// Sender-side counterpart of [`format_receiver_summary`].
pub fn format_sender_summary(source: &Path, s: &SyncSummary) -> String {
    format!(
        "Synced {} — {} file(s) sent ({}), {} unchanged, {} deleted, {} stale kept",
        crate::transfer::engine::escape_path(&source),
        s.files_sent,
        super::format_size(s.bytes as usize),
        s.skipped,
        s.deleted,
        s.kept,
    )
}

// ── real DataChannel wires ────────────────────────────────────────────────────

/// What a DataChannel wire reads of core's `p2p:error` while a sync is running (task 185). A code
/// that says the session is gone (`answers::ends_a_live_transfer`: `session_deleted`, `evicted`,
/// `invalid_payload`, `session_unavailable`) ends the wire as a lost channel does: its `send` and
/// `recv` fail, so the run unwinds through its own clean-up (part files, messages, summary) and
/// nothing retries. Any other code is dropped: a recoverable one (`transfer_stalled`,
/// `negotiation_timeout`, ...) so a sync's slow save is not cut, and a lock or rate limit (decision
/// F4: a stranger's wrong guesses must not kill a running transfer).
pub struct CoreWatch<'a> {
    rx: &'a mut tokio::sync::mpsc::UnboundedReceiver<String>,
    open: bool,
    /// The word that ended it: once said, every later look says it again.
    said: Option<String>,
}

impl<'a> CoreWatch<'a> {
    pub fn new(rx: &'a mut tokio::sync::mpsc::UnboundedReceiver<String>) -> Self {
        CoreWatch { rx, open: true, said: None }
    }

    /// The error the wire ends with for core's word `code` (the existing message form).
    fn ended(code: &str) -> anyhow::Error {
        anyhow::anyhow!(crate::answers::failure_message(code, "signaling error during transfer"))
    }

    /// Wait for a code that ends the session; never finishes if none comes (a closed channel is
    /// not a word from core, it only stops the watch).
    async fn fatal(&mut self) -> anyhow::Error {
        loop {
            if let Some(code) = &self.said {
                return Self::ended(code);
            }
            if !self.open {
                std::future::pending::<()>().await;
            }
            match self.rx.recv().await {
                Some(code) if crate::answers::ends_a_live_transfer(&code) => {
                    self.said = Some(code)
                }
                Some(_) => {}
                None => self.open = false,
            }
        }
    }

    /// Without waiting: `Err` if core has already said the session is over.
    fn check(&mut self) -> Result<()> {
        while self.said.is_none() {
            match self.rx.try_recv() {
                Ok(code) if crate::answers::ends_a_live_transfer(&code) => {
                    self.said = Some(code)
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        match &self.said {
            Some(code) => Err(Self::ended(code)),
            None => Ok(()),
        }
    }
}

/// Sender-side wire over the WebRTC DataChannel.
pub struct SenderWire<'a> {
    pub peer: &'a mut crate::webrtc::SenderPeer,
    pub sealer: Sealer,
    pub unsealer: Unsealer,
    pub core: CoreWatch<'a>,
}

impl Wire for SenderWire<'_> {
    fn max_delete_payload(&self) -> usize {
        MAX_DELETE_PAYLOAD_P2P
    }
    async fn send(&mut self, frame: &Frame) -> Result<()> {
        // Core's word is looked at before each frame, so a long file stops within a chunk.
        self.core.check()?;
        let sealed = self.sealer.seal(&encode_frame(frame)?)?;
        self.peer.send_binary(sealed).await
    }
    async fn recv(&mut self) -> Result<Frame> {
        loop {
            let event = tokio::select! {
                biased;
                ended = self.core.fatal() => return Err(ended),
                event = self.peer.next_event() => event,
            };
            match event {
                Some(crate::webrtc::LoopEvent::BinaryData(data)) => {
                    return open_from_receiver(&mut self.unsealer, &data)
                }
                Some(crate::webrtc::LoopEvent::Message(_)) => continue,
                Some(crate::webrtc::LoopEvent::Error(e)) => {
                    bail!("WebRTC error during transfer: {e}")
                }
                Some(crate::webrtc::LoopEvent::Done) | None => {
                    bail!("DataChannel closed before the transfer finished")
                }
                _ => continue,
            }
        }
    }
}

/// Receiver-side wire over the WebRTC DataChannel.
pub struct ReceiverWire<'a> {
    pub peer: &'a mut crate::webrtc::ReceiverPeer,
    pub sealer: Sealer,
    pub unsealer: Unsealer,
    /// Called for every sealed frame that arrives (task 153): the recipient's
    /// throttled `p2p:progress` hangs on it, so core sees the sync is alive.
    pub on_data: &'a mut dyn FnMut(),
    pub core: CoreWatch<'a>,
}

impl Wire for ReceiverWire<'_> {
    async fn send(&mut self, frame: &Frame) -> Result<()> {
        self.core.check()?;
        let sealed = self.sealer.seal(&encode_frame(frame)?)?;
        self.peer.send_binary(sealed).await
    }
    async fn recv(&mut self) -> Result<Frame> {
        loop {
            let event = tokio::select! {
                biased;
                ended = self.core.fatal() => return Err(ended),
                event = self.peer.next_event() => event,
            };
            match event {
                Some(crate::webrtc::LoopEvent::BinaryData(data)) => {
                    (self.on_data)();
                    // The first sealed frame that does not open means the sender sealed it
                    // under another password (core accepted a wrong one): say so, as the
                    // TCP wire does, instead of a bare AEAD error.
                    return open_from_sender(&mut self.unsealer, &data)
                }
                Some(crate::webrtc::LoopEvent::Message(_)) => continue,
                Some(crate::webrtc::LoopEvent::Error(e)) => {
                    bail!("WebRTC error during transfer: {e}")
                }
                Some(crate::webrtc::LoopEvent::Done) | None => {
                    bail!("DataChannel closed before the transfer finished")
                }
                _ => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::prune_fixture::{prune_over, DeleteTap};
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    /// In-memory wire pair. Frames go through the real `encode_frame` /
    /// `decode_message`, so framing is exercised; sealing is covered separately
    /// (it would cost two PBKDF2 derivations per test).
    struct Loopback {
        tx: UnboundedSender<Vec<u8>>,
        rx: UnboundedReceiver<Vec<u8>>,
        /// Bytes of file payload this side put on the wire — the assertion that
        /// a steady-state re-run moves nothing.
        chunk_bytes: Arc<AtomicU64>,
        chunk_frames: Arc<AtomicU64>,
    }

    fn loopback_pair() -> (Loopback, Loopback) {
        let (a_tx, b_rx) = unbounded_channel();
        let (b_tx, a_rx) = unbounded_channel();
        (
            Loopback {
                tx: a_tx,
                rx: a_rx,
                chunk_bytes: Arc::new(AtomicU64::new(0)),
                chunk_frames: Arc::new(AtomicU64::new(0)),
            },
            Loopback {
                tx: b_tx,
                rx: b_rx,
                chunk_bytes: Arc::new(AtomicU64::new(0)),
                chunk_frames: Arc::new(AtomicU64::new(0)),
            },
        )
    }

    impl Wire for Loopback {
        async fn send(&mut self, frame: &Frame) -> Result<()> {
            if let Frame::Chunk(b) = frame {
                self.chunk_bytes.fetch_add(b.len() as u64, Ordering::Relaxed);
                self.chunk_frames.fetch_add(1, Ordering::Relaxed);
            }
            let bytes = encode_frame(frame)?;
            self.tx.send(bytes).map_err(|_| anyhow::anyhow!("loopback closed"))
        }
        async fn recv(&mut self) -> Result<Frame> {
            match self.rx.recv().await {
                Some(bytes) => Ok(decode_message(&bytes)?),
                None => bail!("loopback closed"),
            }
        }
    }

    /// Run a whole sender+receiver session concurrently over a loopback pair.
    /// Returns both summaries plus the byte/frame counters the sender produced.
    ///
    /// `out` is the receiver's **output dir**, not its sync root: the run lands in
    /// `out/<source base name>`, which is what [`sync_root_is`] resolves.
    async fn sync_once(
        source: &Path,
        out: &Path,
        opts: SyncOptions,
    ) -> Result<(SyncSummary, SyncSummary, u64, u64)> {
        let (mut a, mut b) = loopback_pair();
        let bytes = a.chunk_bytes.clone();
        let frames = a.chunk_frames.clone();
        let (files, _) = scan_source(source, &[])?;
        let src = source.to_path_buf();
        let dst = out.to_path_buf();
        let send = async move { run_sender(&mut a, &src, files, 16 * 1024).await };
        let recv = async move { run_receiver(&mut b, &dst, opts).await };
        let (s, r) = tokio::join!(send, recv);
        Ok((s?, r?.1, bytes.load(Ordering::Relaxed), frames.load(Ordering::Relaxed)))
    }

    /// Where a sync of `source` into output dir `out` actually lands.
    fn sync_root_is(out: &Path, source: &Path) -> PathBuf {
        out.join(source.file_name().unwrap())
    }

    fn write(path: &Path, body: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, body).unwrap();
    }

    fn fixture(root: &Path) {
        write(&root.join("a.txt"), b"alpha");
        write(&root.join("sub/b.txt"), b"beta");
        write(&root.join("sub/deep/c.bin"), &vec![7u8; 40_000]);
    }

    #[tokio::test]
    async fn first_run_materialises_the_whole_tree_inside_the_named_root() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let out = tmp.path().join("out");
        fixture(&src);

        let (s, r, bytes, _) = sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        let root = sync_root_is(&out, &src);
        assert_eq!(s.files_sent, 3);
        assert_eq!(r.files_sent, 3);
        assert_eq!(s.skipped, 0);
        assert_eq!(bytes, 5 + 4 + 40_000);
        // Everything lands under `<out>/src`, never directly in `<out>`.
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(root.join("sub/b.txt")).unwrap(), b"beta");
        assert_eq!(fs::read(root.join("sub/deep/c.bin")).unwrap(), vec![7u8; 40_000]);
        assert!(!out.join("a.txt").exists(), "-o itself must stay untouched");
        assert_eq!(
            fs::read_dir(&out).unwrap().count(),
            1,
            "the run may create exactly one entry in -o: the sync root"
        );
        // No temp files survive a clean run.
        assert!(scan_dest(&root).unwrap().iter().all(|p| !p.path.ends_with(PART_SUFFIX)));
    }

    #[tokio::test]
    async fn the_sync_root_is_created_when_it_does_not_exist() {
        // The owner's case: `get` with no `-o`, into a directory that has never
        // seen this folder. The root must be created, and only the root.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("abc");
        let out = tmp.path().join("cwd");
        fixture(&src);
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("unrelated.txt"), b"mine").unwrap();

        let (_, r, _, _) = sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        assert_eq!(r.files_sent, 3);
        assert!(out.join("abc").is_dir(), "the sync root must be created when absent");
        assert_eq!(fs::read(out.join("abc/a.txt")).unwrap(), b"alpha");
        assert_eq!(
            fs::read(out.join("unrelated.txt")).unwrap(),
            b"mine",
            "a file beside the root is not part of the sync"
        );
    }

    /// Task 168: drive a receiver whose sync folder `abc` is blocked by `blocker`
    /// (made by the caller inside `out`); returns the `Abort` reason the sender is
    /// shown on the wire and the receiver's own error.
    async fn blocked_root_run(out: &Path) -> (String, String) {
        let (mut a, mut b) = loopback_pair();
        let out2 = out.to_path_buf();
        let recv = tokio::spawn(async move {
            run_receiver(&mut b, &out2, SyncOptions::default()).await
        });
        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("abc".into())))).await.unwrap();
        let frame = a.recv().await.unwrap();
        // Anything but an Abort leaves the reason empty, and the callers' asserts fail on it.
        let reason = if let Frame::Control(ControlFrame::Abort { reason }) = frame { reason } else { String::new() };
        let local = format!("{:#}", recv.await.unwrap().unwrap_err());
        (reason, local)
    }

    fn assert_blocked_texts(tmp: &Path, what: &str, wire: &str, local: &str) {
        let abs = tmp.to_str().unwrap();
        assert!(wire.contains("\"abc\"") && wire.contains(what), "{wire}");
        assert!(!wire.contains(abs), "the receiver's path reached the sender: {wire}");
        for part in tmp.components().filter_map(|c| c.as_os_str().to_str()) {
            if part.len() > 3 {
                assert!(!wire.contains(part), "path component {part:?} reached the sender: {wire}");
            }
        }
        assert!(local.contains(abs), "{local}");
        assert!(local.contains(what), "{local}");
        assert!(local.contains("Move it aside or choose a different -o."), "{local}");
    }

    #[tokio::test]
    async fn a_file_sitting_at_the_root_path_errors_instead_of_being_clobbered() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("abc"), b"i am a file, not a folder").unwrap();

        let (wire, local) = blocked_root_run(&out).await;
        assert_blocked_texts(tmp.path(), "a file", &wire, &local);
        assert_eq!(
            fs::read(out.join("abc")).unwrap(),
            b"i am a file, not a folder",
            "the existing file must survive untouched"
        );
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1, "nothing written beside it");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_sitting_at_the_root_path_tells_the_sender_no_path() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&out).unwrap();
        std::os::unix::fs::symlink(&outside, out.join("abc")).unwrap();

        let (wire, local) = blocked_root_run(&out).await;
        assert_blocked_texts(tmp.path(), "a symlink", &wire, &local);
        assert!(fs::symlink_metadata(out.join("abc")).unwrap().file_type().is_symlink());
        assert!(fs::read_dir(&outside).unwrap().next().is_none(), "nothing written through it");
    }

    #[tokio::test]
    async fn the_sender_reads_the_blocked_folder_abort_as_a_clear_sentence() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("abc");
        let out = tmp.path().join("out");
        fixture(&src);
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("abc"), b"x").unwrap();
        let (mut a, mut b) = loopback_pair();
        let (files, _) = scan_source(&src, &[]).unwrap();
        let src2 = src.clone();
        let out2 = out.clone();
        let send = async move { run_sender(&mut a, &src2, files, 16 * 1024).await };
        let recv = async move { run_receiver(&mut b, &out2, SyncOptions::default()).await };
        let (s, _) = tokio::join!(send, recv);
        let shown = format!("{:#}", s.unwrap_err());
        assert_eq!(
            shown,
            "the peer aborted the transfer: the receiver cannot sync into \"abc\": a file already exists there"
        );
    }

    #[tokio::test]
    async fn re_run_over_an_unchanged_tree_transfers_zero_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let out = tmp.path().join("out");
        let dst = sync_root_is(&out, &src);
        fixture(&src);
        sync_once(&src, &out, SyncOptions::default()).await.unwrap();

        // Second run: same tree on both sides.
        let (s, r, bytes, frames) = sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        assert_eq!(frames, 0, "no chunk frame may be sent for an unchanged tree");
        assert_eq!(bytes, 0, "no file bytes may cross the wire on a steady-state re-run");
        assert_eq!(s.files_sent, 0);
        assert_eq!(s.bytes, 0);
        assert_eq!(s.skipped, 3);
        assert_eq!(r.files_sent, 0);
        assert_eq!(r.overwritten, 0);
        // The destination is still intact.
        assert_eq!(fs::read(dst.join("sub/b.txt")).unwrap(), b"beta");
    }

    #[tokio::test]
    async fn only_changed_and_new_files_travel_on_a_re_run() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let out = tmp.path().join("out");
        let dst = sync_root_is(&out, &src);
        fixture(&src);
        sync_once(&src, &out, SyncOptions::default()).await.unwrap();

        write(&src.join("sub/b.txt"), b"beta-changed");
        write(&src.join("new.txt"), b"n");
        let (s, r, bytes, _) = sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        assert_eq!(s.files_sent, 2, "only the changed + new file");
        assert_eq!(s.skipped, 2);
        assert_eq!(bytes, "beta-changed".len() as u64 + 1);
        assert_eq!(r.overwritten, 1, "the changed file replaced an existing one");
        assert_eq!(fs::read(dst.join("sub/b.txt")).unwrap(), b"beta-changed");
        assert_eq!(fs::read(dst.join("new.txt")).unwrap(), b"n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_subfolder_in_the_root_is_never_written_through() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("a.txt"), b"first, honest");
        write(&src.join("link/pwn.txt"), b"PWNED");
        let out = tmp.path().join("out");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(out.join("proj")).unwrap();
        std::os::unix::fs::symlink(&outside, out.join("proj/link")).unwrap();
        let r = sync_once(&src, &out, SyncOptions::default()).await;
        let err = format!("{:#}", r.unwrap_err());
        assert!(err.contains("link/pwn.txt"), "the sender is told which path: {err}");
        assert!(
            !err.contains(tmp.path().to_str().unwrap()),
            "the receiver's absolute path never reaches the sender: {err}"
        );
        assert!(!outside.join("pwn.txt").exists());
        assert!(
            fs::read_dir(out.join("proj")).unwrap().count() == 1,
            "nothing written under the root either (refused at the manifest)"
        );
        assert!(fs::read_dir(&outside).unwrap().next().is_none(), "nothing at all outside");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_dangling_link_and_a_file_where_a_folder_is_needed_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("dang/x.txt"), b"x");
        let out = tmp.path().join("out");
        fs::create_dir_all(out.join("proj")).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("nowhere"), out.join("proj/dang")).unwrap();
        assert!(sync_once(&src, &out, SyncOptions::default()).await.is_err());
        assert!(!tmp.path().join("nowhere").exists());

        let out2 = tmp.path().join("out2");
        write(&out2.join("proj/dang"), b"i am a file");
        assert!(sync_once(&src, &out2, SyncOptions::default()).await.is_err());
        assert_eq!(fs::read(out2.join("proj/dang")).unwrap(), b"i am a file");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_planted_part_link_is_unlinked_at_startup_and_its_target_is_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("notes.txt"), b"honest");
        let out = tmp.path().join("out");
        let victim = tmp.path().join("victim.txt");
        write(&victim, b"precious");
        fs::create_dir_all(out.join("proj")).unwrap();
        let part = out.join("proj/notes.txt.nullseal-part");
        std::os::unix::fs::symlink(&victim, &part).unwrap();
        sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert!(fs::symlink_metadata(&part).is_err(), "the link is gone, not followed");
        assert_eq!(fs::read(out.join("proj/notes.txt")).unwrap(), b"honest");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_at_the_target_name_is_refused_and_its_target_is_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("notes.txt"), b"honest");
        let out = tmp.path().join("out");
        let victim = tmp.path().join("victim.txt");
        write(&victim, b"precious");
        fs::create_dir_all(out.join("proj")).unwrap();
        std::os::unix::fs::symlink(&victim, out.join("proj/notes.txt")).unwrap();
        let err = format!("{:#}", sync_once(&src, &out, SyncOptions::default()).await.unwrap_err());
        assert!(err.contains("notes.txt"), "{err}");
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
    }

    /// The receiver's reason for rejecting a file is the peer's text: the sender shows
    /// it (and the path) escaped, retries once, and ends with the reason in the abort
    /// it also sends the receiver (task 160).
    #[tokio::test]
    async fn a_receiver_that_rejects_a_file_twice_ends_the_sender_with_its_reason_escaped() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("a.txt"), b"x");
        let (files, _) = scan_source(&src, &[]).unwrap();
        let (mut a, mut b) = loopback_pair();
        let send = async { run_sender(&mut a, &src, files, 16 * 1024).await };
        let receiver = async {
            let mut rejected = 0;
            loop {
                match b.recv().await.unwrap() {
                    Frame::Control(ControlFrame::Manifest { more: false, .. }) => {
                        b.send(&Frame::Control(hello_frame(TransferMode::Sync, None))).await.unwrap();
                        b.send(&Frame::Control(ControlFrame::ManifestAck { files: vec![], more: false })).await.unwrap();
                    }
                    Frame::Control(ControlFrame::FileEnd { .. }) => {
                        rejected += 1;
                        let fail = ControlFrame::FileFail { path: "a.txt".into(), reason: "bad \u{1b}[31mhash".into() };
                        b.send(&Frame::Control(fail)).await.unwrap();
                    }
                    Frame::Control(ControlFrame::Abort { reason }) => return (rejected, reason),
                    _ => {}
                }
            }
        };
        let (sent, (rejected, abort)) = tokio::join!(send, receiver);
        assert_eq!(rejected, 2, "one retry, then the abort");
        assert_eq!(abort, "\"a.txt\" failed twice: bad \\u{1b}[31mhash");
        let text = format!("{:#}", sent.unwrap_err());
        assert_eq!(text, "Transfer aborted \u{2014} \"a.txt\" failed twice: bad \\u{1b}[31mhash");
    }

    /// Task 160: `--sync` already tells the sender when the receiver refuses a name: the
    /// receiver's `Abort` frame (sealed on both transports) carries the reason, and the
    /// sender ends with it. A sender that offered the path (a hostile one: the
    /// real scan does not) ends with exit != 0, naming the path and the rule, not
    /// "sync complete"; the receiver wrote nothing.
    #[tokio::test]
    async fn a_receiver_that_refuses_a_manifest_path_ends_the_sender_with_the_reason() {
        for (path, reason, shown) in [
            ("nul.txt", "reserved Windows device name", "nul.txt"),
            ("a:b.txt", "windows drive prefix", "a:b.txt"),
            ("sub/what?.txt", "character Windows does not allow (< > \" | ? *)", "sub/what?.txt"),
            ("x\u{1b}[2Jy.txt", "control character", "x\\u{1b}[2Jy.txt"),
            ("../out.txt", "\"..\" traversal", "../out.txt"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("proj");
            fs::create_dir_all(&src).unwrap();
            let out = tmp.path().join("out");
            let entry = FileEntry { path: path.to_owned(), size: 1, mode: 0o644, hash: "0".repeat(64) };
            let (mut a, mut b) = loopback_pair();
            let out2 = out.clone();
            let send = async { run_sender(&mut a, &src, vec![entry], 16 * 1024).await };
            let recv = async move { run_receiver(&mut b, &out2, SyncOptions::default()).await };
            let (sent, got) = tokio::join!(send, recv);

            let text = format!("{:#}", sent.unwrap_err());
            assert_eq!(
                text,
                format!("the peer aborted the transfer: unsafe path \"{shown}\" ({reason}) \u{2014} transfer aborted, nothing was applied"),
                "{path:?}"
            );
            assert!(!text.contains('\u{1b}'), "{path:?}: nothing raw reaches the sender's terminal");
            let local = format!("{:#}", got.unwrap_err());
            assert!(local.contains(&format!("unsafe path \"{shown}\" ({reason})")), "{path:?}: {local}");
            assert!(!local.contains(tmp.path().to_str().unwrap()), "{path:?}: no path of the receiver's machine: {local}");
            let leftovers: Vec<_> = fs::read_dir(out.join("proj")).unwrap().collect();
            assert!(leftovers.is_empty(), "{path:?}: the receiver wrote nothing");
        }
    }

    /// A part-name link planted after the startup discard (a `FileBegin` for a path
    /// that was not in the manifest) is refused with an `Abort`, never followed.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_part_link_planted_after_startup_is_refused_at_file_begin() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let victim = tmp.path().join("victim.txt");
        write(&victim, b"precious");
        fs::create_dir_all(out.join("proj")).unwrap();
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv = tokio::spawn(async move {
            run_receiver(&mut b, &out2, SyncOptions::default()).await
        });
        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("proj".into())))).await.unwrap();
        a.send(&Frame::Control(ControlFrame::Manifest { files: vec![], more: false })).await.unwrap();
        for _ in 0..2 {
            a.recv().await.unwrap();
        }
        std::os::unix::fs::symlink(&victim, out.join("proj/late.txt.nullseal-part")).unwrap();
        a.send(&Frame::Control(ControlFrame::FileBegin { path: "late.txt".into(), size: 1, mode: 0o644 }))
            .await
            .unwrap();
        let abort = match a.recv().await.unwrap() {
            Frame::Control(ControlFrame::Abort { reason }) => reason,
            other => panic!("expected an Abort, got {other:?}"),
        };
        assert!(abort.contains("late.txt.nullseal-part"), "{abort}");
        assert!(!abort.contains(tmp.path().to_str().unwrap()), "{abort}");
        let local = format!("{:#}", recv.await.unwrap().unwrap_err());
        assert!(local.contains("Remove the link or choose another output folder"), "{local}");
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
    }

    #[cfg(unix)]
    #[test]
    fn discard_stale_parts_unlinks_a_part_link_and_never_its_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let victim = tmp.path().join("victim.txt");
        write(&victim, b"precious");
        write(&root.join("sub/real.nullseal-part"), b"x");
        std::os::unix::fs::symlink(&victim, root.join("sub/l.nullseal-part")).unwrap();
        std::os::unix::fs::symlink(&victim, root.join("other-link")).unwrap();
        assert_eq!(discard_stale_parts(&root).unwrap(), 2);
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert!(fs::symlink_metadata(root.join("other-link")).is_ok(), "other links stay");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_received_mode_is_applied_to_the_committed_file() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("run.sh"), b"#!/bin/sh");
        fs::set_permissions(src.join("run.sh"), fs::Permissions::from_mode(0o750)).unwrap();
        let out = tmp.path().join("out");
        sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        let mode = fs::metadata(out.join("proj/run.sh")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750);
    }

    /// A folder the receiver cannot inspect refuses the path (the "cannot inspect"
    /// arm); skipped when permissions do not bind us (root).
    #[cfg(unix)]
    #[test]
    fn check_no_link_refuses_a_folder_it_cannot_inspect() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        fs::create_dir_all(root.join("d")).unwrap();
        fs::set_permissions(root.join("d"), fs::Permissions::from_mode(0o000)).unwrap();
        let bound = fs::read_dir(root.join("d")).is_err();
        let r = check_no_link(&root, "d/x.txt");
        fs::set_permissions(root.join("d"), fs::Permissions::from_mode(0o755)).unwrap();
        // Branch-free so the test has no uncovered arm: as root (`bound` false) the
        // path is simply fine and no refusal is expected.
        assert_eq!(r.is_err(), bound);
        let msg = r.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(msg.contains("cannot inspect"), bound, "{msg}");
        let peer = r.as_ref().err().map(|e| e.peer_reason()).unwrap_or_default();
        assert_eq!(peer.contains("d/x.txt"), bound);
    }

    /// A stale part that cannot be removed fails the run loudly, link or file.
    #[cfg(unix)]
    #[test]
    fn discard_stale_parts_reports_a_part_it_cannot_remove() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim.txt");
        write(&victim, b"precious");
        let mut probes = Vec::new();
        for kind in ["link", "file"] {
            let root = tmp.path().join(kind);
            fs::create_dir_all(&root).unwrap();
            if kind == "link" {
                std::os::unix::fs::symlink(&victim, root.join("a.nullseal-part")).unwrap();
            } else {
                write(&root.join("a.nullseal-part"), b"x");
            }
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            // `bound`: permissions bind us here (false only when running as root).
            let bound = fs::write(root.join("probe"), b"").is_err();
            probes.push((bound, discard_stale_parts(&root)));
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        }
        for (bound, r) in probes {
            assert_eq!(r.is_err(), bound);
        }
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
    }

    /// Refused after a file already started: the message does not claim "Nothing
    /// was written."
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_refused_after_a_file_started_does_not_claim_nothing_was_written() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(out.join("proj")).unwrap();
        std::os::unix::fs::symlink(&outside, out.join("proj/link")).unwrap();
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv = tokio::spawn(async move {
            run_receiver(&mut b, &out2, SyncOptions::default()).await
        });
        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("proj".into())))).await.unwrap();
        a.send(&Frame::Control(ControlFrame::Manifest { files: vec![], more: false })).await.unwrap();
        for _ in 0..2 {
            a.recv().await.unwrap();
        }
        a.send(&Frame::Control(ControlFrame::FileBegin { path: "ok.txt".into(), size: 1, mode: 0o644 }))
            .await
            .unwrap();
        a.send(&Frame::Control(ControlFrame::FileBegin { path: "link/x.txt".into(), size: 1, mode: 0o644 }))
            .await
            .unwrap();
        let local = format!("{:#}", recv.await.unwrap().unwrap_err());
        assert!(local.contains("Remove the link"), "{local}");
        assert!(!local.contains("Nothing was written"), "{local}");
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_sender_delete_through_a_symlinked_subfolder_removes_nothing_outside() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let outside = tmp.path().join("outside");
        write(&outside.join("victim.txt"), b"precious");
        fs::create_dir_all(out.join("proj")).unwrap();
        write(&out.join("proj/own.txt"), b"o");
        std::os::unix::fs::symlink(&outside, out.join("proj/link")).unwrap();
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv = tokio::spawn(async move {
            run_receiver(&mut b, &out2, SyncOptions { replace_delete: true, confirm_all: true })
                .await
        });
        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("proj".into())))).await.unwrap();
        a.send(&Frame::Control(ControlFrame::Manifest { files: vec![], more: false })).await.unwrap();
        for _ in 0..2 {
            a.recv().await.unwrap();
        }
        a.send(&Frame::Control(ControlFrame::Delete { paths: vec!["link/victim.txt".into()] }))
            .await
            .unwrap();
        a.send(&Frame::Control(ControlFrame::Done { files_sent: 0, bytes: 0, deleted: 0, skipped: 0 }))
            .await
            .unwrap();
        let _ = recv.await.unwrap();
        assert!(outside.join("victim.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn prune_itself_refuses_a_path_through_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        write(&outside.join("victim.txt"), b"precious");
        write(&root.join("real.txt"), b"r");
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let n = prune(&root, &["link/victim.txt".into(), "real.txt".into()]).unwrap();
        assert_eq!(n, 1);
        assert!(outside.join("victim.txt").exists());
        assert!(!root.join("real.txt").exists());
    }

    #[test]
    fn check_no_link_allows_new_paths_and_refuses_a_file_in_a_folder_position() {
        let tmp = tempfile::tempdir().unwrap();
        write(&tmp.path().join("f"), b"x");
        assert!(check_no_link(tmp.path(), "new/deep/a.txt").is_ok());
        assert!(check_no_link(tmp.path(), "f").is_ok());
        let e = check_no_link(tmp.path(), "f/a.txt").unwrap_err();
        assert!(e.peer_reason().contains("f/a.txt") && !e.peer_reason().contains(tmp.path().to_str().unwrap()));
    }

    #[tokio::test]
    async fn a_populated_destination_is_merge_overwritten_silently() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let out = tmp.path().join("out");
        let dst = sync_root_is(&out, &src);
        fixture(&src);
        write(&dst.join("a.txt"), b"mine-old");
        write(&dst.join("unrelated.txt"), b"keep me");

        let (_, r, _, _) = sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"alpha", "collision overwritten");
        assert_eq!(
            fs::read(dst.join("unrelated.txt")).unwrap(),
            b"keep me",
            "extras are left alone without --replace-delete"
        );
        assert_eq!(r.kept, 1, "the stale extra is reported, not deleted");
        assert_eq!(r.overwritten, 1);
    }

    #[tokio::test]
    async fn replace_delete_prunes_destination_extras() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let out = tmp.path().join("out");
        let dst = sync_root_is(&out, &src);
        fixture(&src);
        write(&dst.join("stale.txt"), b"gone soon");
        write(&dst.join("old/deep.txt"), b"gone too");

        let opts = SyncOptions { replace_delete: true, confirm_all: false };
        let (s, r, _, _) = sync_once(&src, &out, opts).await.unwrap();
        assert_eq!(r.deleted, 2);
        assert_eq!(s.deleted, 2, "the sender's summary reflects the receiver's deletions");
        assert!(!dst.join("stale.txt").exists());
        assert!(!dst.join("old/deep.txt").exists());
        assert!(dst.join("a.txt").exists());
    }

    #[tokio::test]
    async fn replace_delete_cannot_reach_anything_outside_the_sync_root() {
        // The catastrophic case the scoping exists to make impossible: run
        // `--replace-delete` with the output dir full of unrelated files and
        // prove the prune is confined to `<out>/<folder>`.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let out = tmp.path().join("out");
        let dst = sync_root_is(&out, &src);
        fixture(&src);
        // Sentinels *beside* the root — a file, and a whole sibling tree.
        write(&out.join("precious.txt"), b"do not delete");
        write(&out.join("photos/holiday.jpg"), b"jpeg");
        // …and a real stale extra *inside* the root, which must go.
        write(&dst.join("stale.txt"), b"gone soon");

        let opts = SyncOptions { replace_delete: true, confirm_all: true };
        let (_, r, _, _) = sync_once(&src, &out, opts).await.unwrap();
        assert_eq!(r.deleted, 1, "only the extra inside the root may be pruned");
        assert!(!dst.join("stale.txt").exists());
        assert_eq!(fs::read(out.join("precious.txt")).unwrap(), b"do not delete");
        assert_eq!(fs::read(out.join("photos/holiday.jpg")).unwrap(), b"jpeg");
    }

    #[tokio::test]
    async fn stale_non_portable_names_already_in_the_destination_do_not_abort_a_sync() {
        // Fix pass 1 (review M1): the receiver's own disk may hold names the portable
        // rule refuses (a macOS `Icon\r`, a `aux.go`, a name with a colon). The sync
        // completes; with --replace-delete they are pruned, without it kept.
        let stale = ["Icon\r", "aux.go", "Notes 11:26.txt", "what?.txt"];
        for replace_delete in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("src");
            let out = tmp.path().join("out");
            let dst = sync_root_is(&out, &src);
            fixture(&src);
            for name in stale {
                write(&dst.join(name), b"old");
            }
            let opts = SyncOptions { replace_delete, confirm_all: true };
            let (_, r, _, _) = sync_once(&src, &out, opts).await.unwrap();
            assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"alpha");
            for name in stale {
                assert_eq!(dst.join(name).exists(), !replace_delete, "{name:?} replace_delete={replace_delete}");
            }
            assert_eq!(r.deleted, if replace_delete { 4 } else { 0 });
            assert_eq!(r.kept, if replace_delete { 0 } else { 4 });
        }
    }

    #[tokio::test]
    async fn an_escaping_folder_name_aborts_before_anything_is_written() {
        // A hostile sender picks the name, so it is validated as a single path
        // component. None of these may create, write or delete anything.
        for hostile in ["../escape", "../../.ssh", "/etc", "sub/dir", "..", ".", "", "C:\\Windows"]
        {
            let tmp = tempfile::tempdir().unwrap();
            let out = tmp.path().join("out");
            fs::create_dir_all(&out).unwrap();
            write(&out.join("precious.txt"), b"mine");
            write(&tmp.path().join("escape.txt"), b"outside");

            let (mut a, mut b) = loopback_pair();
            let out2 = out.clone();
            let recv = tokio::spawn(async move {
                run_receiver(&mut b, &out2, SyncOptions { replace_delete: true, confirm_all: true })
                    .await
            });
            a.send(&Frame::Control(ControlFrame::Hello {
                proto_version: PROTO_VERSION,
                mode: TransferMode::Sync,
                folder: Some(hostile.to_string()),
            }))
            .await
            .unwrap();

            let err = recv.await.unwrap().unwrap_err().to_string();
            assert!(err.contains("unsafe path"), "{hostile:?} → {err}");
            // Nothing created, nothing deleted, nothing escaped.
            assert_eq!(fs::read(out.join("precious.txt")).unwrap(), b"mine");
            assert_eq!(fs::read(tmp.path().join("escape.txt")).unwrap(), b"outside");
            assert!(!tmp.path().join("escape").exists());
            assert_eq!(fs::read_dir(&out).unwrap().count(), 1, "{hostile:?} created something");

            // …and the peer was told why.
            let mut aborted = None;
            while let Ok(frame) = a.recv().await {
                if let Frame::Control(ControlFrame::Abort { reason }) = frame {
                    aborted = Some(reason);
                    break;
                }
            }
            assert!(
                aborted.is_some_and(|r| r.contains("unsafe path")),
                "the receiver must send a typed abort for {hostile:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_sync_hello_without_a_folder_name_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv =
            tokio::spawn(async move { run_receiver(&mut b, &out2, SyncOptions::default()).await });
        a.send(&Frame::Control(ControlFrame::Hello {
            proto_version: PROTO_VERSION,
            mode: TransferMode::Sync,
            folder: None,
        }))
        .await
        .unwrap();
        let err = recv.await.unwrap().unwrap_err().to_string();
        assert!(err.contains("did not name the shared folder"), "{err}");
        assert!(!out.exists(), "a folder-less hello may not create the output dir");
    }

    #[test]
    fn the_shared_folder_name_is_the_directory_base_name() {
        assert_eq!(source_folder_name(Path::new("/x/y/abc")).unwrap(), "abc");
        assert_eq!(source_folder_name(Path::new("/x/y/abc/")).unwrap(), "abc");
        // A filesystem root cannot name a sync root — refuse rather than fall
        // back to the bare output directory.
        assert!(source_folder_name(Path::new("/")).is_err());
    }

    #[tokio::test]
    async fn fat_finger_guard_keeps_files_when_the_source_is_empty() {
        // Now that the root is the *shared folder's* name, an empty source only
        // meets a populated root when it carries the same name — so the source is
        // an empty `proj` in its own parent, mirroring a wiped-out workspace.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("wiped/proj");
        let out = tmp.path().join("out");
        let dst = sync_root_is(&out, &src);
        fs::create_dir_all(&src).unwrap();
        write(&dst.join("precious.txt"), b"do not delete");

        let opts = SyncOptions { replace_delete: true, confirm_all: false };
        let (_, r, _, _) = sync_once(&src, &out, opts).await.unwrap();
        assert_eq!(r.deleted, 0);
        assert_eq!(r.kept, 1);
        assert_eq!(fs::read(dst.join("precious.txt")).unwrap(), b"do not delete");

        // --yes overrides the guard.
        let opts = SyncOptions { replace_delete: true, confirm_all: true };
        let (_, r, _, _) = sync_once(&src, &out, opts).await.unwrap();
        assert_eq!(r.deleted, 1);
        assert!(!dst.join("precious.txt").exists());
    }

    #[tokio::test]
    async fn an_unsafe_path_aborts_the_run_with_nothing_written() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let dst = out.join("proj");
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv = tokio::spawn(async move {
            run_receiver(&mut b, &out2, SyncOptions::default()).await.map(|_| ())
        });

        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("proj".into()))))
            .await
            .unwrap();
        a.send(&Frame::Control(ControlFrame::Manifest {
            files: vec![FileEntry {
                path: "../escape.txt".into(),
                size: 1,
                mode: 0o644,
                hash: "h".into(),
            }],
            more: false,
        }))
        .await
        .unwrap();

        let err = recv.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("unsafe path"), "{err}");
        assert!(!tmp.path().join("escape.txt").exists());
        assert!(!out.join("escape.txt").exists());
        assert!(scan_dest(&dst).unwrap().is_empty(), "nothing may be written");
        // …and the receiver told the peer why (after its own hello).
        let mut aborted = None;
        while let Ok(frame) = a.recv().await {
            if let Frame::Control(ControlFrame::Abort { reason }) = frame {
                aborted = Some(reason);
                break;
            }
        }
        let reason = aborted.expect("the receiver must send a typed abort");
        assert!(reason.contains("escape.txt"), "{reason}");
    }

    #[tokio::test]
    async fn a_version_mismatch_aborts_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv = tokio::spawn(async move {
            run_receiver(&mut b, &out2, SyncOptions::default()).await.map(|_| ())
        });
        a.send(&Frame::Control(ControlFrame::Hello {
            proto_version: 99,
            mode: TransferMode::Sync,
            folder: Some("proj".into()),
        }))
        .await
        .unwrap();
        let err = recv.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("version mismatch"), "{err}");
        assert!(!out.exists(), "a rejected hello may not create anything");
    }

    #[tokio::test]
    async fn a_hash_mismatch_is_rejected_and_leaves_no_file() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let dst = out.join("proj");
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv = tokio::spawn(async move { run_receiver(&mut b, &out2, SyncOptions::default()).await });

        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("proj".into()))))
            .await
            .unwrap();
        a.send(&Frame::Control(ControlFrame::Manifest { files: vec![], more: false }))
            .await
            .unwrap();
        // Drain the receiver's hello + ack.
        for _ in 0..2 {
            a.recv().await.unwrap();
        }
        a.send(&Frame::Control(ControlFrame::FileBegin {
            path: "corrupt.txt".into(),
            size: 3,
            mode: 0o644,
        }))
        .await
        .unwrap();
        a.send(&Frame::Chunk(b"abc".to_vec())).await.unwrap();
        a.send(&Frame::Control(ControlFrame::FileEnd { hash: "not-the-hash".into() }))
            .await
            .unwrap();
        match a.recv().await.unwrap() {
            Frame::Control(ControlFrame::FileFail { path, reason }) => {
                assert_eq!(path, "corrupt.txt");
                assert!(reason.contains("hash mismatch"), "{reason}");
            }
            other => panic!("expected FileFail, got {other:?}"),
        }
        assert!(!dst.join("corrupt.txt").exists(), "a failed file is never committed");
        assert!(
            !with_part_suffix(&dst.join("corrupt.txt")).exists(),
            "the temp part must be discarded"
        );

        a.send(&Frame::Control(ControlFrame::Done {
            files_sent: 0,
            bytes: 0,
            deleted: 0,
            skipped: 0,
        }))
        .await
        .unwrap();
        let (root, summary) = recv.await.unwrap().unwrap();
        assert_eq!(summary.files_sent, 0);
        assert_eq!(root.file_name().unwrap(), "proj", "the run reports its resolved root");
    }

    #[tokio::test]
    async fn a_file_that_shrank_since_the_scan_is_committed_on_its_hash_not_its_declared_size() {
        // The sender declares the size it saw when it walked the tree, but hashes
        // what it actually streams. A file edited in between therefore arrives
        // with a size that disagrees with the manifest — and that must NOT be an
        // error, or every log/db file under active write would fail the sync.
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let dst = out.join("proj");
        let (mut a, mut b) = loopback_pair();
        let out2 = out.clone();
        let recv =
            tokio::spawn(async move { run_receiver(&mut b, &out2, SyncOptions::default()).await });

        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("proj".into()))))
            .await
            .unwrap();
        a.send(&Frame::Control(ControlFrame::Manifest { files: vec![], more: false }))
            .await
            .unwrap();
        for _ in 0..2 {
            a.recv().await.unwrap(); // the receiver's hello + ack
        }
        // Declared 9_000 bytes, three actually sent — with the hash of the three.
        a.send(&Frame::Control(ControlFrame::FileBegin {
            path: "shrank.log".into(),
            size: 9_000,
            mode: 0o644,
        }))
        .await
        .unwrap();
        a.send(&Frame::Chunk(b"abc".to_vec())).await.unwrap();
        a.send(&Frame::Control(ControlFrame::FileEnd {
            hash: crate::transfer::engine::sha256_hex_bytes(b"abc"),
        }))
        .await
        .unwrap();

        match a.recv().await.unwrap() {
            Frame::Control(ControlFrame::FileOk { path }) => assert_eq!(path, "shrank.log"),
            other => panic!("a short-but-correctly-hashed file must commit, got {other:?}"),
        }
        assert_eq!(fs::read(dst.join("shrank.log")).unwrap(), b"abc");

        a.send(&Frame::Control(ControlFrame::Done {
            files_sent: 1,
            bytes: 3,
            deleted: 0,
            skipped: 0,
        }))
        .await
        .unwrap();
        assert_eq!(recv.await.unwrap().unwrap().1.files_sent, 1);
    }

    #[tokio::test]
    async fn stale_part_files_are_discarded_on_startup() {
        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("dst");
        write(&dst.join("keep.txt"), b"k");
        write(&dst.join(format!("interrupted.txt{PART_SUFFIX}")), b"half");
        write(&dst.join(format!("sub/deep.bin{PART_SUFFIX}")), b"half");

        assert_eq!(discard_stale_parts(&dst).unwrap(), 2);
        assert!(!dst.join(format!("interrupted.txt{PART_SUFFIX}")).exists());
        assert!(dst.join("keep.txt").exists());
        // A stale part never counts as destination content for the diff.
        assert_eq!(
            scan_dest(&dst).unwrap().iter().map(|p| p.path.clone()).collect::<Vec<_>>(),
            vec!["keep.txt".to_string()]
        );
    }

    #[test]
    fn scan_source_hashes_files_skips_dirs_and_reports_excludes() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fixture(&src);
        fs::create_dir_all(src.join("emptydir")).unwrap();
        write(&src.join("skip.log"), b"noise");

        let (files, links) = scan_source(&src, &["*.log".to_string()]).unwrap();
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["a.txt", "sub/b.txt", "sub/deep/c.bin"]);
        assert!(links.is_empty());
        let a = files.iter().find(|f| f.path == "a.txt").unwrap();
        assert_eq!(a.size, 5);
        assert_eq!(a.hash, crate::transfer::engine::sha256_hex_bytes(b"alpha"));
    }

    #[test]
    fn scan_dest_ignores_a_nullsealignore_in_the_destination() {
        // A mirror must see everything really present: an ignore file that
        // travelled with the sync must not hide destination files from the diff.
        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("dst");
        write(&dst.join(".nullsealignore"), b"*.log\n");
        write(&dst.join("app.log"), b"x");
        let paths: Vec<String> = scan_dest(&dst).unwrap().into_iter().map(|p| p.path).collect();
        assert_eq!(paths, vec![".nullsealignore".to_string(), "app.log".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn scan_dest_does_not_enter_a_symlinked_root_or_symlinked_subfolders() {
        // Task 159: both links point at a sibling folder inside the test's own temp dir.
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        write(&elsewhere.join("victim.txt"), b"v");
        let linked_root = tmp.path().join("root-link");
        std::os::unix::fs::symlink(&elsewhere, &linked_root).unwrap();
        assert!(scan_dest(&linked_root).unwrap().is_empty());
        let kept: BTreeSet<String> = BTreeSet::new();
        assert_eq!(prune_extras(&linked_root, &kept, &BTreeSet::new()).unwrap(), 0);
        assert!(elsewhere.join("victim.txt").exists(), "prune never reaches through a symlinked root");

        let real = tmp.path().join("real");
        write(&real.join("own.txt"), b"o");
        std::os::unix::fs::symlink(&elsewhere, real.join("sub-link")).unwrap();
        let paths: Vec<String> = scan_dest(&real).unwrap().into_iter().map(|p| p.path).collect();
        assert_eq!(paths, vec!["own.txt".to_string()]);
        assert_eq!(prune_extras(&real, &kept, &BTreeSet::new()).unwrap(), 1);
        assert!(elsewhere.join("victim.txt").exists());
        assert!(!real.join("own.txt").exists(), "real extras are still pruned");
    }

    #[test]
    fn sealed_frames_round_trip_and_reject_a_wrong_password() {
        let mut sealer = Sealer::new("sync-password");
        let meta = sealer.metadata();
        // The peer's hello this side seals for, and the metadata of this side's own (what the peer echoes).
        let ours = Sealer::new("sync-password").metadata();
        sealer.bind(&ours).unwrap();
        let f1 = sealer.seal(b"frame one").unwrap().into_bytes();
        let f2 = sealer.seal(b"frame two").unwrap().into_bytes();
        assert_ne!(&f1[8..], &f2[8..], "each frame gets its own nonce");
        assert_eq!(&f1[..8], &0u64.to_be_bytes());
        assert_eq!(&f2[..8], &1u64.to_be_bytes());
        // Not merely obfuscated: the plaintext is nowhere in the sealed frame.
        assert!(
            !crate::crypto::contains_bytes(&f1, b"frame one"),
            "sealed frame still contains its plaintext"
        );

        let mut unsealer = Unsealer::new(&meta, &ours, "sync-password").unwrap();
        assert_eq!(unsealer.unseal(&f1).unwrap(), b"frame one");
        assert_eq!(unsealer.unseal(&f2).unwrap(), b"frame two");

        let mut wrong = Unsealer::new(&meta, &ours, "not-the-password").unwrap();
        assert!(wrong.unseal(&f1).is_err());
        // A truncated envelope is a clean error, never a panic.
        assert!(Unsealer::new(&meta, &ours, "sync-password").unwrap().unseal(&[0u8; 4]).is_err());
    }

    #[test]
    fn prune_extras_removes_only_what_the_archive_did_not_contain() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("proj");
        write(&dest.join("readme.txt"), b"r");
        write(&dest.join("sub/keep.txt"), b"k");
        write(&dest.join("stale.txt"), b"s");

        let kept: BTreeSet<String> =
            ["readme.txt".to_string(), "sub/keep.txt".to_string()].into_iter().collect();
        assert_eq!(prune_extras(&dest, &kept, &BTreeSet::new()).unwrap(), 1);
        assert!(dest.join("readme.txt").exists());
        assert!(dest.join("sub/keep.txt").exists());
        assert!(!dest.join("stale.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn prune_extras_skips_a_file_the_archive_just_delivered_whatever_its_name() {
        // Task 159: on a case-insensitive volume `readme.txt` on disk, `README.txt`
        // delivered. Here the name differs and only the (device, inode) matches.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("proj");
        write(&dest.join("delivered-as-other-name.txt"), b"d");
        write(&dest.join("stale.txt"), b"s");
        let id = crate::archive::file_id(&fs::File::open(dest.join("delivered-as-other-name.txt")).unwrap()).unwrap();
        let ids: BTreeSet<_> = [id].into_iter().collect();
        assert_eq!(prune_extras(&dest, &BTreeSet::new(), &ids).unwrap(), 1);
        assert!(dest.join("delivered-as-other-name.txt").exists(), "the delivered file survives");
        assert!(!dest.join("stale.txt").exists(), "a real extra is still pruned");
    }

    #[test]
    fn summaries_name_the_destination_and_the_counts() {
        let s = SyncSummary {
            files_sent: 2,
            bytes: 2048,
            skipped: 5,
            deleted: 1,
            kept: 0,
            overwritten: 1,
        };
        let text = format_receiver_summary(Path::new("/tmp/mirror"), &s);
        assert!(text.contains("/tmp/mirror"), "{text}");
        assert!(text.contains("2 written (1 overwritten)"), "{text}");
        assert!(text.contains("5 unchanged"), "{text}");
        assert!(text.contains("1 deleted"), "{text}");
        let text = format_sender_summary(Path::new("/tmp/src"), &s);
        assert!(text.contains("/tmp/src") && text.contains("2 file(s) sent"), "{text}");
    }

    // ── what the peer chose, shown escaped (task 160 fix pass) ──

    fn printed_events() -> String {
        crate::commands::log::take_captured().join("\n")
    }

    /// The sender's hello names a folder; the verbose line about it is printed before the folder is
    /// checked, so it must already be escaped.
    #[tokio::test]
    async fn a_hello_folder_name_is_shown_escaped_before_it_is_validated() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut a, mut b) = loopback_pair();
        let _ = printed_events();
        a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("pro\u{1b}[2Jj".into())))).await.unwrap();
        let err = run_receiver(&mut b, tmp.path(), SyncOptions::default()).await.unwrap_err();
        assert!(format!("{err:#}").contains("control character"));
        let text = printed_events();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("folder \"pro\\u{1b}[2Jj\""), "{text}");
    }

    /// Names the rule accepts but a terminal must not show raw (a right-to-left override): in the
    /// receiver's and the sender's verbose lines, "Scanning" and "Synced into".
    #[tokio::test]
    async fn names_with_a_bidirectional_override_are_shown_escaped_through_a_whole_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("pro\u{202e}j");
        write(&src.join("a\u{202e}b.txt"), b"x");
        let out = tmp.path().join("out");
        let _ = printed_events();
        let (_, summary, _, _) = sync_once(&src, &out, SyncOptions::default()).await.unwrap();
        let text = printed_events();
        assert!(!text.contains('\u{202e}'), "{text:?}");
        for line in ["Scanning ", "receiving a\\u{202e}b.txt", "a\\u{202e}b.txt verified", "a\\u{202e}b.txt verified and committed", "folder \"pro\\u{202e}j\""] {
            assert!(text.contains(line), "`{line}` missing from: {text}");
        }
        let shown = format_receiver_summary(&out.join("pro\u{202e}j"), &summary);
        assert!(!shown.contains('\u{202e}') && shown.starts_with("Synced into "), "{shown:?}");
    }

    // ── task 170: the prune after a zip receive holds its folders by handle ─────────
    //
    // The `on_race` hook runs just before a system call, after the early `check_no_link`; the
    // test swaps a folder for a symlink to an "outside" folder (the real one moved aside first)
    // and asserts nothing outside is read, listed or deleted. All inside a temporary directory.

    /// `tmp/outside` holds `victim.txt`; the root is `tmp/root`.
    #[cfg(any(unix, windows))]
    fn race_world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        write(&outside.join("victim.txt"), b"precious");
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        (tmp, root, outside)
    }

    /// Move `folder` aside (`<name>.moved`) and put a symlink to `target` in its place.
    #[cfg(any(unix, windows))]
    fn swap_for_link(folder: &Path, target: &Path) -> PathBuf {
        let moved = folder.with_file_name(format!("{}.moved", folder.file_name().unwrap().to_string_lossy()));
        fs::rename(folder, &moved).unwrap();
        crate::safe_dir::test_link_dir(target, folder);
        moved
    }

    /// Run `act` the first time the operation `op` is about to run on `at`.
    #[cfg(any(unix, windows))]
    fn once_at(op: &'static str, at: PathBuf, mut act: impl FnMut() + 'static) -> crate::safe_dir::RaceGuard {
        let mut done = false;
        crate::safe_dir::on_race(move |o, shown| {
            if !done && o == op && shown == at {
                done = true;
                act();
            }
            Ok(())
        })
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_a_folder_swapped_for_a_link_before_the_delete_deletes_nothing_outside() {
        let (_tmp, root, outside) = race_world();
        write(&root.join("sub/victim.txt"), b"mine");
        let (sub, o) = (root.join("sub"), outside.clone());
        let _hook = once_at("remove_file", root.join("sub/victim.txt"), move || {
            swap_for_link(&sub, &o);
        });
        let n = prune(&root, &["sub/victim.txt".into()]).unwrap();
        assert_eq!(n, 1, "the file in the folder that was held is the one deleted");
        assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"precious");
        assert!(!root.join("sub.moved/victim.txt").exists());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_a_folder_swapped_for_a_link_before_it_is_opened_is_skipped_by_the_prune() {
        let (_tmp, root, outside) = race_world();
        write(&root.join("sub/victim.txt"), b"mine");
        let (sub, o) = (root.join("sub"), outside.clone());
        let _hook = once_at("open_dir", root.join("sub"), move || {
            swap_for_link(&sub, &o);
        });
        assert_eq!(prune(&root, &["sub/victim.txt".into()]).unwrap(), 0);
        assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"precious");
        assert_eq!(fs::read(root.join("sub.moved/victim.txt")).unwrap(), b"mine", "the held folder was never reached");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_a_folder_swapped_for_a_file_is_skipped_by_the_prune_with_its_own_reason() {
        let (_tmp, root, _outside) = race_world();
        write(&root.join("sub/victim.txt"), b"mine");
        let sub = root.join("sub");
        let _hook = once_at("open_dir", root.join("sub"), move || {
            fs::rename(&sub, sub.with_file_name("sub.moved")).unwrap();
            fs::write(&sub, b"a file now").unwrap();
        });
        assert_eq!(prune(&root, &["sub/victim.txt".into()]).unwrap(), 0);
        assert_eq!(fs::read(root.join("sub.moved/victim.txt")).unwrap(), b"mine");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn the_prune_of_a_root_that_is_a_link_or_missing_or_a_path_that_is_a_folder_deletes_nothing() {
        let (tmp, root, outside) = race_world();
        let linked = tmp.path().join("linked");
        crate::safe_dir::test_link_dir(&outside, &linked);
        assert_eq!(prune(&linked, &["victim.txt".into()]).unwrap(), 0);
        assert!(outside.join("victim.txt").exists(), "a root that is a link is never entered");
        assert_eq!(prune(&tmp.path().join("missing"), &["a.txt".into()]).unwrap(), 0);
        // A folder where a file is listed, and a path with no name: reported, nothing deleted.
        write(&root.join("dir/inner.txt"), b"keep");
        assert_eq!(prune(&root, &["dir".into(), "".into(), "gone.txt".into()]).unwrap(), 0);
        assert!(root.join("dir/inner.txt").exists());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_a_folder_swapped_for_a_link_before_the_scan_enters_it_is_not_scanned_or_pruned() {
        let (_tmp, root, outside) = race_world();
        write(&root.join("own.txt"), b"o");
        write(&root.join("sub/inner.txt"), b"i");
        let (sub, o) = (root.join("sub"), outside.clone());
        let _hook = once_at("open_dir", root.join("sub"), move || {
            swap_for_link(&sub, &o);
        });
        let kept: BTreeSet<String> = BTreeSet::new();
        assert_eq!(prune_extras(&root, &kept, &BTreeSet::new()).unwrap(), 1, "only own.txt");
        assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"precious");
        assert!(root.join("sub.moved/inner.txt").exists(), "what was behind the link was never reached");
    }

    #[cfg(unix)]
    #[test]
    fn race_a_file_swapped_for_a_link_before_it_is_read_is_not_read() {
        let (_tmp, root, outside) = race_world();
        write(&root.join("f.txt"), b"mine");
        write(&root.join("g.txt"), b"other");
        let (f, o) = (root.join("f.txt"), outside.join("victim.txt"));
        let _hook = once_at("open_file", root.join("f.txt"), move || {
            fs::remove_file(&f).unwrap();
            std::os::unix::fs::symlink(&o, &f).unwrap();
        });
        let dir = Dir::open_root(&root).unwrap();
        let paths: Vec<String> = scan_in(&dir).unwrap().into_iter().map(|(p, _)| p.path).collect();
        assert_eq!(paths, vec!["g.txt".to_string()], "the link is not read, so it is not listed");
    }

    #[cfg(unix)]
    #[test]
    fn race_swapping_the_folder_above_the_root_after_it_is_open_changes_nothing_for_the_prune() {
        let (tmp, _root, outside) = race_world();
        let base = tmp.path().join("base");
        write(&base.join("proj/stale.txt"), b"s");
        write(&base.join("proj/keep.txt"), b"k");
        write(&outside.join("proj/stale.txt"), b"precious too");
        let (b, o) = (base.clone(), outside.clone());
        let _hook = once_at("list", base.join("proj"), move || {
            swap_for_link(&b, &o);
        });
        let kept: BTreeSet<String> = ["keep.txt".to_string()].into_iter().collect();
        assert_eq!(prune_extras(&base.join("proj"), &kept, &BTreeSet::new()).unwrap(), 1);
        assert_eq!(fs::read(outside.join("proj/stale.txt")).unwrap(), b"precious too");
        assert!(!tmp.path().join("base.moved/proj/stale.txt").exists(), "deleted in the held root");
        assert!(tmp.path().join("base.moved/proj/keep.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_names_the_step_that_failed() {
        let (_tmp, root, _outside) = race_world();
        write(&root.join("sub/f.txt"), b"x");
        let dir = Dir::open_root(&root).unwrap();
        let text = |op: &'static str| {
            let _hook = crate::safe_dir::on_race(move |o, _| {
                if o == op { Err(std::io::Error::other("injected")) } else { Ok(()) }
            });
            format!("{:#}", scan_in(&dir).unwrap_err())
        };
        assert!(text("list").starts_with(&format!("cannot read directory \"{}\"", root.display())), "list");
        assert!(text("stat").starts_with(&format!("cannot stat \"{}\"", root.join("sub").display())), "stat");
        assert!(text("open_dir").starts_with(&format!("cannot read directory \"{}\"", root.join("sub").display())), "open_dir");
        assert!(text("open_file").starts_with(&format!("cannot read \"{}\"", root.join("sub/f.txt").display())), "open_file");
    }

    #[cfg(unix)]
    #[test]
    fn a_scan_that_fails_fails_the_prune_before_anything_is_deleted() {
        let (_tmp, root, _outside) = race_world();
        write(&root.join("own.txt"), b"o");
        let _hook = crate::safe_dir::on_race(|op, _| if op == "list" { Err(std::io::Error::other("injected")) } else { Ok(()) });
        let text = format!("{:#}", prune_extras(&root, &BTreeSet::new(), &BTreeSet::new()).unwrap_err());
        assert!(text.starts_with("cannot read directory") && text.ends_with("injected"), "{text}");
        assert!(root.join("own.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_skips_parts_and_links_and_reads_what_it_hashes() {
        let (_tmp, root, outside) = race_world();
        write(&root.join("a.txt"), b"alpha");
        write(&root.join("b.txt.nullseal-part"), b"half");
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let dir = Dir::open_root(&root).unwrap();
        let found = scan_in(&dir).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0.path, "a.txt");
        let mut hasher = Hasher::new();
        hasher.update(b"alpha");
        assert_eq!(found[0].0.hash, hasher.finish());
        assert!(found[0].1.is_some(), "the id of the file that was read");
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_fails_the_scan_naming_it() {
        let (_tmp, root, _o) = race_world();
        // A directory opens for reading but a read fails (EISDIR): the same failure as a read error.
        let dir_as_file = File::open(&root).unwrap();
        let text = format!("{:#}", hash_open_file(dir_as_file, &root.join("x")).unwrap_err());
        assert!(text.starts_with(&format!("cannot read \"{}\"", root.join("x").display())), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn prune_extras_hides_only_a_link_a_missing_folder_or_a_file_at_the_destination() {
        let (tmp, root, outside) = race_world();
        let kept = BTreeSet::new();
        write(&root.join("own.txt"), b"o");
        std::os::unix::fs::symlink(&outside, tmp.path().join("link")).unwrap();
        write(&tmp.path().join("file"), b"f");
        for dest in [tmp.path().join("link"), tmp.path().join("missing"), tmp.path().join("file")] {
            assert_eq!(prune_extras(&dest, &kept, &BTreeSet::new()).unwrap(), 0, "{dest:?}");
        }
        assert!(outside.join("victim.txt").exists() && tmp.path().join("file").exists());
        // Any other failure to open it is an error, naming the destination.
        let _hook = crate::safe_dir::on_race(|op, _| if op == "open_dir" { Err(std::io::Error::other("injected")) } else { Ok(()) });
        let text = format!("{:#}", prune_extras(&root, &kept, &BTreeSet::new()).unwrap_err());
        assert!(text.starts_with(&format!("cannot read directory \"{}\"", root.display())) && text.ends_with("injected"), "{text}");
        assert!(root.join("own.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_listed_path_whose_last_name_is_a_link_is_not_deleted_and_the_link_stays() {
        let (_tmp, root, outside) = race_world();
        std::os::unix::fs::symlink(outside.join("victim.txt"), root.join("link.txt")).unwrap();
        assert_eq!(prune(&root, &["link.txt".into()]).unwrap(), 0);
        assert!(fs::symlink_metadata(root.join("link.txt")).is_ok(), "the link itself is left");
        assert!(outside.join("victim.txt").exists());
    }

    /// `root/a/b/c/f.txt`, `root/keep/k.txt`; `outside/victim.txt` (from `race_world`).
    #[cfg(unix)]
    fn step_up_world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (tmp, root, outside) = race_world();
        write(&root.join("a/b/c/f.txt"), b"f");
        write(&root.join("keep/k.txt"), b"k");
        (tmp, root, outside)
    }

    /// Run `act`, once, when the step up into `above` is about to happen. The scan takes the
    /// folders of a level in the order the filesystem lists them (unsorted, on purpose), so a
    /// test names the step by the folder it comes back into, never by "the first" or a count.
    /// Also returns whether it did: a test asserts that, so a path that never matches fails it.
    #[cfg(unix)]
    fn at_the_step_up_into(above: PathBuf, act: impl FnOnce() + 'static) -> (crate::safe_dir::RaceGuard, std::rc::Rc<std::cell::Cell<bool>>) {
        let mut act = Some(act);
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = fired.clone();
        let hook = crate::safe_dir::on_race(move |op, path| {
            if op == "open_parent" && path == above {
                (act.take().unwrap())();
                flag.set(true);
            }
            Ok(())
        });
        (hook, fired)
    }

    #[cfg(unix)]
    fn paths_of(root: &Path) -> Result<Vec<String>> {
        let dir = Dir::open_root(root).unwrap();
        scan_in(&dir).map(|found| found.into_iter().map(|(p, _)| p.path).collect())
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_stops_when_the_folder_it_leaves_was_moved_elsewhere_inside_or_outside_the_root() {
        for outside_the_root in [false, true] {
            let (_tmp, root, outside) = step_up_world();
            let (from, to) = (root.join("a/b/c"), if outside_the_root { outside.join("c") } else { root.join("keep/c") });
            let (_hook, moved) = at_the_step_up_into(root.join("a/b"), move || std::fs::rename(&from, &to).unwrap());
            let text = format!("{:#}", paths_of(&root).unwrap_err());
            assert!(moved.get(), "the planted move happened at the step up into a/b");
            assert!(text.starts_with("cannot read directory") && text.ends_with("is no longer inside the folder it was entered from"), "{text}");
            assert_eq!(std::fs::read(outside.join("victim.txt")).unwrap(), b"precious");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_goes_on_through_the_folder_it_came_down_when_its_name_was_given_to_another_folder_or_a_link() {
        for link in [false, true] {
            let (_tmp, root, outside) = step_up_world();
            let (b, o) = (root.join("a/b"), outside.clone());
            let (_hook, moved) = at_the_step_up_into(root.join("a/b"), move || {
                std::fs::rename(&b, b.with_file_name("b.moved")).unwrap();
                if link {
                    std::os::unix::fs::symlink(&o, &b).unwrap();
                } else {
                    write(&b.join("other.txt"), b"not scanned");
                }
            });
            // The scan walked down through the original `b` and `c`; what took the name `b` is not read.
            assert_eq!(paths_of(&root).unwrap(), vec!["a/b/c/f.txt".to_string(), "keep/k.txt".to_string()], "link: {link}");
            assert!(moved.get(), "link: {link}: the planted move happened at the step up into a/b");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_takes_a_number_of_calls_that_follows_the_depth_not_its_square() {
        let calls_for = |depth: usize| {
            let (_tmp, root, _outside) = race_world();
            let mut cur = Dir::open_root(&root).unwrap();
            for i in 0..depth {
                cur = cur.ensure_path(&["a"], &mut Vec::new()).unwrap();
                drop(cur.create_file(std::ffi::OsStr::new(&format!("f{i}")), false).unwrap());
            }
            let dir = Dir::open_root(&root).unwrap();
            let counted = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let seen = counted.clone();
            let _hook = crate::safe_dir::on_race(move |_, _| {
                seen.set(seen.get() + 1);
                Ok(())
            });
            crate::safe_dir::count_open_dirs();
            assert_eq!(scan_in(&dir).unwrap().len(), depth);
            assert!(crate::safe_dir::most_open_dirs() <= 5, "handles held at once: {}", crate::safe_dir::most_open_dirs());
            counted.get()
        };
        let (small, large) = (calls_for(220), calls_for(440));
        eprintln!("scan: {small} calls at depth 220, {large} at depth 440");
        assert!(small <= 12 * 220 && large <= 12 * 440, "{small} {large}");
        assert!(large * 10 <= small * 23, "doubling the depth must not much more than double the calls: {small} -> {large}");
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_names_a_folder_whose_identity_cannot_be_taken() {
        let (_tmp, root, _outside) = race_world();
        write(&root.join("sub/f.txt"), b"x");
        let dir = Dir::open_root(&root).unwrap();
        let _hook = crate::safe_dir::on_race(|op, _| if op == "id" { Err(std::io::Error::other("injected id")) } else { Ok(()) });
        assert_eq!(scan_in(&dir).unwrap_err().to_string(), "injected id");
    }

    /// `root/a/b/c` with a file in each, `root/keep/k.txt`, `outside/other/o.txt`; at the step up
    /// from `c` into `b`, `a/b` is moved out of the root to `outside/b`, and back at the step up
    /// from `b` into `a` if `back`.
    #[cfg(unix)]
    fn ancestor_world(back: bool) -> (tempfile::TempDir, PathBuf, PathBuf, crate::safe_dir::RaceGuard, std::rc::Rc<std::cell::Cell<bool>>, std::rc::Rc<std::cell::Cell<bool>>) {
        let (tmp, root, outside) = race_world();
        for f in ["a/f.txt", "a/b/g.txt", "a/b/c/h.txt", "keep/k.txt"] {
            write(&root.join(f), b"x");
        }
        write(&outside.join("other/o.txt"), b"o");
        let (home, away) = (root.join("a/b"), outside.join("b"));
        let (into_b, into_a) = (root.join("a/b"), root.join("a"));
        let (went, came) = (std::rc::Rc::new(std::cell::Cell::new(false)), std::rc::Rc::new(std::cell::Cell::new(false)));
        let (went_flag, came_flag) = (went.clone(), came.clone());
        let hook = crate::safe_dir::on_race(move |op, path| {
            if op == "open_parent" {
                if path == into_b {
                    std::fs::rename(&home, &away).unwrap();
                    went_flag.set(true);
                } else if back && path == into_a {
                    std::fs::rename(&away, &home).unwrap();
                    came_flag.set(true);
                }
            }
            Ok(())
        });
        (tmp, root, outside, hook, went, came)
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_reads_inside_a_folder_it_came_down_through_that_was_moved_out_then_stops_at_the_step_up_to_the_root() {
        let (_tmp, root, outside, _hook, went, _came) = ancestor_world(false);
        let text = format!("{:#}", paths_of(&root).unwrap_err());
        assert!(went.get(), "the folder was moved out at the step up into a/b");
        assert!(text.starts_with("cannot read directory") && text.ends_with("is no longer inside the folder it was entered from"), "{text}");
        // Nothing of the sibling beside the moved folder was entered, and nothing was deleted.
        assert_eq!(std::fs::read(outside.join("other/o.txt")).unwrap(), b"o");
        assert_eq!(std::fs::read(outside.join("b/g.txt")).unwrap(), b"x");
        assert_eq!(std::fs::read(root.join("keep/k.txt")).unwrap(), b"x");
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_ends_ok_when_the_moved_folder_is_back_before_the_last_step_up() {
        let (_tmp, root, outside, _hook, went, came) = ancestor_world(true);
        let found = paths_of(&root).unwrap();
        assert!(went.get() && came.get(), "the folder was moved out at the step up into a/b and back at the step up into a");
        assert_eq!(found, vec!["a/b/c/h.txt".to_string(), "a/b/g.txt".to_string(), "a/f.txt".to_string(), "keep/k.txt".to_string()]);
        assert_eq!(std::fs::read(outside.join("other/o.txt")).unwrap(), b"o");
    }

    // ── task 170 part B: the `--sync` receive holds its folders by handle ─────────────
    //
    // A receiver of `<out>/proj` is driven by hand over a loopback pair. The `on_race` hook runs
    // just before a system call of the module (`open_dir`, `make_dir`, `create_file`, `stat`,
    // `rename`, `remove_file`, `list`, …), after the early `check_no_link`; the test swaps a folder
    // for a symlink to an "outside" folder at that moment (the real one moved aside first) and
    // asserts nothing outside is created, overwritten, deleted, renamed or read. Everything
    // happens inside one temporary directory; the runtime is single-threaded, so the hook of the
    // test's thread is the receiver's.

    /// A receiver driven by hand.
    #[cfg(unix)]
    struct Hand {
        a: Loopback,
        recv: tokio::task::JoinHandle<Result<(PathBuf, SyncSummary)>>,
        /// What the receiver sent while starting (its hello, the ack, or an `Abort`).
        started: Vec<Frame>,
    }

    #[cfg(unix)]
    impl Hand {
        /// Hello for the folder `proj`, an empty manifest.
        async fn start(out: &Path, opts: SyncOptions) -> Hand {
            Hand::start_listing(out, opts, &[]).await
        }

        /// [`Hand::start`] with a manifest that lists `listed` (sizes and hashes play no part on
        /// the receiver).
        async fn start_listing(out: &Path, opts: SyncOptions, listed: &[&str]) -> Hand {
            let files = listed.iter().map(|p| FileEntry { path: p.to_string(), size: 0, mode: 0o644, hash: String::new() }).collect();
            let (mut a, mut b) = loopback_pair();
            let out = out.to_path_buf();
            let recv = tokio::spawn(async move { run_receiver(&mut b, &out, opts).await });
            a.send(&Frame::Control(hello_frame(TransferMode::Sync, Some("proj".into())))).await.unwrap();
            a.send(&Frame::Control(ControlFrame::Manifest { files, more: false })).await.unwrap();
            let mut started = Vec::new();
            while let Ok(frame) = a.recv().await {
                let stop = matches!(frame, Frame::Control(ControlFrame::Abort { .. } | ControlFrame::ManifestAck { .. }));
                started.push(frame);
                if stop {
                    break;
                }
            }
            Hand { a, recv, started }
        }

        /// The reason of the `Abort` the receiver sent while starting, if it did.
        fn aborted(&self) -> Option<String> {
            self.started.iter().find_map(|f| match f {
                Frame::Control(ControlFrame::Abort { reason }) => Some(reason.clone()),
                _ => None,
            })
        }

        /// One file: begin, one chunk, end with `hash` (the body's own when `None`); the answer.
        async fn file_hashed(&mut self, rel: &str, body: &[u8], hash: Option<&str>) -> Frame {
            let size = body.len() as u64;
            let _ = self.a.send(&Frame::Control(ControlFrame::FileBegin { path: rel.into(), size, mode: 0o644 })).await;
            let _ = self.a.send(&Frame::Chunk(body.to_vec())).await;
            let mut hasher = Hasher::new();
            hasher.update(body);
            let hash = hash.map_or_else(|| hasher.finish(), str::to_string);
            let _ = self.a.send(&Frame::Control(ControlFrame::FileEnd { hash })).await;
            // A receiver that ended with a local error sends nothing more.
            self.a.recv().await.unwrap_or_else(|_| Frame::Control(ControlFrame::Abort { reason: "(the receiver ended)".into() }))
        }

        async fn file(&mut self, rel: &str, body: &[u8]) -> Frame {
            self.file_hashed(rel, body, None).await
        }

        async fn delete(&mut self, paths: &[&str]) {
            let paths = paths.iter().map(|p| p.to_string()).collect();
            let _ = self.a.send(&Frame::Control(ControlFrame::Delete { paths })).await;
        }

        /// What `run_receiver` returned for a run that ends by itself (an error of its own): a
        /// receiver that goes on waiting for frames fails the test instead of hanging it.
        async fn ended(self) -> Result<(PathBuf, SyncSummary)> {
            tokio::time::timeout(std::time::Duration::from_secs(30), self.recv)
                .await
                .expect("the receiver should have ended with an error of its own")
                .unwrap()
        }

        /// The sender's `Done`: the `deleted` of the receiver's own `Done`, and its summary.
        async fn finish_counting(mut self) -> (u64, SyncSummary) {
            let done = ControlFrame::Done { files_sent: 0, bytes: 0, deleted: 0, skipped: 0 };
            self.a.send(&Frame::Control(done)).await.unwrap();
            let Frame::Control(ControlFrame::Done { deleted, .. }) = self.a.recv().await.unwrap() else {
                panic!("the receiver answers Done with its own");
            };
            (deleted, self.recv.await.unwrap().unwrap().1)
        }

        /// The sender's `Done`, and what `run_receiver` returned.
        async fn finish(self) -> Result<(PathBuf, SyncSummary)> {
            let done = ControlFrame::Done { files_sent: 0, bytes: 0, deleted: 0, skipped: 0 };
            let _ = self.a.tx.send(encode_frame(&Frame::Control(done)).unwrap());
            self.recv.await.unwrap()
        }
    }

    #[cfg(unix)]
    fn is_ok_frame(frame: &Frame) -> bool {
        matches!(frame, Frame::Control(ControlFrame::FileOk { .. }))
    }

    /// Every file below `dir` as (relative path, bytes), sorted: what "unchanged" means.
    #[cfg(unix)]
    fn tree_of(dir: &Path) -> Vec<(String, Vec<u8>)> {
        fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let rel = path.strip_prefix(base).unwrap().display().to_string();
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    out.push((format!("{rel}/"), Vec::new()));
                    walk(&path, base, out);
                } else {
                    out.push((rel, fs::read(&path).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, dir, &mut out);
        out.sort();
        out
    }

    /// `tmp/out/proj/sub/` (the root, holding a folder `sub`) and `tmp/outside/` with a planted
    /// `victim.txt`, `f.txt` and `stale.nullseal-part`; what a swapped folder would lead to.
    #[cfg(unix)]
    fn receive_world() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        // The real path: the receiver shows its root under it, and the hook compares those paths.
        let base = fs::canonicalize(tmp.path()).unwrap();
        let out = base.join("out");
        let root = out.join("proj");
        fs::create_dir_all(root.join("sub")).unwrap();
        let outside = base.join("outside");
        for f in ["victim.txt", "f.txt", "stale.nullseal-part"] {
            write(&outside.join(f), b"precious");
        }
        (tmp, out, root, outside)
    }

    #[cfg(unix)]
    fn outside_is_untouched(outside: &Path) {
        let names: Vec<String> = tree_of(outside).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["f.txt", "stale.nullseal-part", "victim.txt"], "nothing was created or removed outside");
        for f in ["victim.txt", "f.txt", "stale.nullseal-part"] {
            assert_eq!(fs::read(outside.join(f)).unwrap(), b"precious", "{f} was overwritten");
        }
    }

    /// Runs `act` once, the first time `op` is about to run on `at`, and records that it did.
    #[cfg(unix)]
    fn swap_at(
        op: &'static str,
        at: PathBuf,
        act: impl FnMut() + 'static,
    ) -> (crate::safe_dir::RaceGuard, std::rc::Rc<std::cell::Cell<bool>>) {
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = fired.clone();
        let mut act = act;
        let mut done = false;
        let guard = crate::safe_dir::on_race(move |o, shown| {
            if !done && o == op && shown == at {
                done = true;
                flag.set(true);
                act();
            }
            Ok(())
        });
        (guard, fired)
    }

    // The stale-part discard ─────────────────────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn race_the_stale_part_discard_swapped_at_each_step_never_touches_the_outside() {
        // (the step the swap happens at, where, whether the discard still goes into the folder it held)
        for (op, entered) in [("open_dir", false), ("list", true), ("stat", true), ("remove_file", true)] {
            let (_tmp, _out, root, outside) = receive_world();
            write(&root.join("sub/stale.nullseal-part"), b"half");
            // Outside, the same name is a folder: a step that looked at it would see another kind.
            fs::remove_file(outside.join("stale.nullseal-part")).unwrap();
            write(&outside.join("stale.nullseal-part/inner.txt"), b"precious");
            let before = tree_of(&outside);
            let at = if op == "open_dir" || op == "list" { root.join("sub") } else { root.join("sub/stale.nullseal-part") };
            let (sub, o) = (root.join("sub"), outside.clone());
            let (_hook, fired) = swap_at(op, at, move || {
                swap_for_link(&sub, &o);
            });
            let dir = Dir::open_root(&root).unwrap();
            let removed = discard_stale_parts_in(&dir).unwrap();
            assert!(fired.get(), "{op}: the swap happened");
            assert_eq!(removed, usize::from(entered), "{op}");
            assert_eq!(tree_of(&outside), before, "{op}: nothing outside was touched");
            assert_eq!(root.join("sub.moved/stale.nullseal-part").exists(), !entered, "{op}: only the held folder was cleaned");
        }
    }

    #[cfg(unix)]
    #[test]
    fn race_the_stale_part_discard_swapped_at_the_step_up_stops_with_an_error_and_touches_nothing_outside() {
        let (_tmp, _out, root, outside) = receive_world();
        write(&root.join("sub/deeper/stale.nullseal-part"), b"half");
        let (from, to) = (root.join("sub/deeper"), outside.join("deeper"));
        let (_hook, fired) = swap_at("open_parent", root.join("sub"), move || fs::rename(&from, &to).unwrap());
        let dir = Dir::open_root(&root).unwrap();
        let text = format!("{:#}", discard_stale_parts_in(&dir).unwrap_err());
        assert!(fired.get());
        assert!(text.starts_with("cannot read directory") && text.ends_with("is no longer inside the folder it was entered from"), "{text}");
        // The part was removed inside the folder the walk held (it had been moved out meanwhile).
        assert!(!outside.join("deeper/stale.nullseal-part").exists());
        for f in ["victim.txt", "f.txt", "stale.nullseal-part"] {
            assert_eq!(fs::read(outside.join(f)).unwrap(), b"precious");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_stale_part_discard_says_which_step_failed() {
        let (_tmp, _out, root, _outside) = receive_world();
        write(&root.join("sub/stale.nullseal-part"), b"half");
        let dir = Dir::open_root(&root).unwrap();
        let text = |op: &'static str| {
            let _hook = crate::safe_dir::on_race(move |o, _| if o == op { Err(std::io::Error::other("injected")) } else { Ok(()) });
            format!("{:#}", discard_stale_parts_in(&dir).unwrap_err())
        };
        assert!(text("list").starts_with(&format!("cannot read directory \"{}\"", root.display())), "list");
        assert!(text("stat").starts_with(&format!("cannot stat \"{}\"", root.join("sub").display())), "stat");
        assert!(text("remove_file").starts_with(&format!("cannot remove \"{}\"", root.join("sub/stale.nullseal-part").display())), "remove");
        assert!(text("open_dir").starts_with(&format!("cannot read directory \"{}\"", root.join("sub").display())), "open_dir");
    }

    // The scan of the destination ────────────────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn race_the_destination_scan_swapped_at_each_step_never_reads_the_outside() {
        for (op, entered) in [("open_dir", false), ("list", true), ("stat", true), ("open_file", true)] {
            let (_tmp, _out, root, outside) = receive_world();
            write(&root.join("sub/inner.txt"), b"mine");
            let at = if op == "open_dir" || op == "list" { root.join("sub") } else { root.join("sub/inner.txt") };
            let (sub, o) = (root.join("sub"), outside.clone());
            let (_hook, fired) = swap_at(op, at, move || {
                swap_for_link(&sub, &o);
            });
            let dir = Dir::open_root(&root).unwrap();
            let paths: Vec<String> = scan_dest_in(&dir).unwrap().into_iter().map(|p| p.path).collect();
            assert!(fired.get(), "{op}: the swap happened");
            let expected: Vec<String> = if entered { vec!["sub/inner.txt".into()] } else { vec![] };
            assert_eq!(paths, expected, "{op}: what is behind the link is neither listed nor read");
            outside_is_untouched(&outside);
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_scan_and_discard_of_a_root_given_by_path_do_nothing_for_a_link_a_file_or_a_missing_folder() {
        let (tmp, _out, root, outside) = receive_world();
        write(&root.join("a.nullseal-part"), b"half");
        std::os::unix::fs::symlink(&outside, tmp.path().join("link")).unwrap();
        write(&tmp.path().join("file"), b"f");
        for dest in [tmp.path().join("link"), tmp.path().join("missing"), tmp.path().join("file")] {
            assert!(scan_dest(&dest).unwrap().is_empty(), "{dest:?}");
            assert_eq!(discard_stale_parts(&dest).unwrap(), 0, "{dest:?}");
        }
        outside_is_untouched(&outside);
        assert_eq!(discard_stale_parts(&root).unwrap(), 1);
    }

    // The root ────────────────────────────────────────────────────────────────────

    #[cfg(unix)]
    #[tokio::test]
    async fn race_the_sync_folder_swapped_for_a_link_after_the_early_check_refuses_the_run_and_tells_the_sender_no_path() {
        for (op, fresh) in [("open_dir", false), ("make_dir", true)] {
            let (tmp, out, root, outside) = receive_world();
            if fresh {
                fs::remove_dir_all(&root).unwrap();
            }
            let (r, o) = (root.clone(), outside.clone());
            let (_hook, fired) = swap_at(op, root.clone(), move || {
                if r.exists() {
                    swap_for_link(&r, &o);
                } else {
                    std::os::unix::fs::symlink(&o, &r).unwrap();
                }
            });
            let hand = Hand::start(&out, SyncOptions::default()).await;
            assert!(fired.get(), "{op}: the swap happened");
            let reason = hand.aborted().expect("the receiver refuses");
            assert_eq!(reason, "the receiver cannot sync into \"proj\": a symlink already exists there", "{op}");
            assert!(!reason.contains(tmp.path().to_str().unwrap()));
            let local = format!("{:#}", hand.finish().await.unwrap_err());
            assert!(local.contains("a symlink already exists there") && local.contains(root.to_str().unwrap()), "{local}");
            outside_is_untouched(&outside);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_the_sync_folder_swapped_for_a_file_after_the_early_check_is_refused_as_a_file() {
        let (_tmp, out, root, outside) = receive_world();
        let r = root.clone();
        let (_hook, fired) = swap_at("open_dir", root.clone(), move || {
            fs::rename(&r, r.with_file_name("proj.moved")).unwrap();
            fs::write(&r, b"a file now").unwrap();
        });
        let hand = Hand::start(&out, SyncOptions::default()).await;
        assert!(fired.get());
        assert_eq!(hand.aborted().unwrap(), "the receiver cannot sync into \"proj\": a file already exists there");
        assert!(hand.finish().await.is_err());
        outside_is_untouched(&outside);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_sync_folder_that_cannot_be_made_fails_with_its_own_error_and_no_abort_text_of_a_link() {
        let (_tmp, out, root, _outside) = receive_world();
        fs::remove_dir_all(&root).unwrap();
        let _hook = crate::safe_dir::on_race(|op, _| if op == "make_dir" { Err(std::io::Error::other("injected")) } else { Ok(()) });
        let hand = Hand::start(&out, SyncOptions::default()).await;
        assert!(hand.aborted().is_none(), "an error of ours is not a refusal the peer is told about");
        let local = format!("{:#}", hand.finish().await.unwrap_err());
        assert!(local.starts_with("cannot create the sync folder") && local.ends_with("injected"), "{local}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_swapping_the_folder_above_the_root_after_it_is_held_changes_nothing_for_the_whole_run() {
        // The folder `out` is swapped for a link to a tree that has nearly the same names: any
        // step of the run that looked the root up again by its path would read, write or delete in
        // it (`stale.txt` is only in the held root, `gone.txt` is in both).
        let (tmp, out, root, outside) = receive_world();
        write(&root.join("stale.txt"), b"mine");
        write(&root.join("gone.txt"), b"mine");
        write(&root.join("sub/old.nullseal-part"), b"half");
        let twin = tmp.path().join("twin");
        for f in ["proj/gone.txt", "proj/sub/old.nullseal-part", "proj/victim.txt", "proj/sub/new.txt"] {
            write(&twin.join(f), b"precious");
        }
        let before = tree_of(&twin);
        let (o, t) = (out.clone(), twin.clone());
        // Just as the root is opened (the folder above it is held by then): from here on every step
        // that looked the root up again by its path would be in the twin.
        let (_hook, fired) = swap_at("open_dir", root.clone(), move || {
            swap_for_link(&o, &t);
        });
        let opts = SyncOptions { replace_delete: true, confirm_all: true };
        let mut hand = Hand::start(&out, opts).await;
        assert!(fired.get());
        assert!(is_ok_frame(&hand.file("sub/new.txt", b"fresh").await));
        hand.delete(&["stale.txt", "gone.txt"]).await;
        let (_, summary) = hand.finish().await.unwrap();
        assert_eq!(summary.deleted, 2, "both are listed by the scan of the held root and pruned in it");
        assert_eq!(summary.overwritten, 0, "`sub/new.txt` of the twin is not the file that was replaced");
        assert_eq!(tree_of(&twin), before, "the tree the link leads to was never touched");
        let moved = tmp.path().join("out.moved/proj");
        assert_eq!(fs::read(moved.join("sub/new.txt")).unwrap(), b"fresh");
        assert!(!moved.join("stale.txt").exists() && !moved.join("gone.txt").exists(), "pruned in the held root");
        assert!(!moved.join("sub/old.nullseal-part").exists(), "discarded in the held root");
        outside_is_untouched(&outside);
    }

    // The parents made at `FileBegin`, the part file, the commit ─────────────────

    #[cfg(unix)]
    #[tokio::test]
    async fn race_a_folder_swapped_for_a_link_before_it_is_opened_at_file_begin_refuses_the_file_and_tells_the_sender_the_relative_path() {
        let (tmp, out, root, outside) = receive_world();
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let (sub, o) = (root.join("sub"), outside.clone());
        let (_hook, fired) = swap_at("open_dir", root.join("sub"), move || {
            swap_for_link(&sub, &o);
        });
        let reply = hand.file("sub/f.txt", b"mine").await;
        assert!(fired.get());
        let Frame::Control(ControlFrame::Abort { reason }) = reply else { panic!("expected an Abort, got {reply:?}") };
        assert_eq!(reason, "the receiver's sync folder holds a symlink or non-folder at \"sub/f.txt\"; it refuses to write through it");
        assert!(!reason.contains(tmp.path().to_str().unwrap()), "{reason}");
        let local = format!("{:#}", hand.finish().await.unwrap_err());
        assert!(local.contains("a symlink sits inside the sync folder") && local.contains(root.join("sub").to_str().unwrap()), "{local}");
        assert!(local.contains("Nothing was written."), "{local}");
        outside_is_untouched(&outside);
        assert!(fs::read_dir(root.join("sub.moved")).unwrap().next().is_none(), "nothing in the folder that was moved aside");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_a_folder_swapped_for_a_file_before_it_is_opened_at_file_begin_is_refused_as_a_file() {
        let (_tmp, out, root, outside) = receive_world();
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let sub = root.join("sub");
        let (_hook, fired) = swap_at("open_dir", root.join("sub"), move || {
            fs::rename(&sub, sub.with_file_name("sub.moved")).unwrap();
            fs::write(&sub, b"a file now").unwrap();
        });
        let reply = hand.file("sub/f.txt", b"mine").await;
        assert!(fired.get());
        let Frame::Control(ControlFrame::Abort { reason }) = reply else { panic!("expected an Abort, got {reply:?}") };
        assert!(reason.contains("symlink or non-folder at \"sub/f.txt\""), "{reason}");
        let local = format!("{:#}", hand.finish().await.unwrap_err());
        assert!(local.contains("a file sits where a folder is needed"), "{local}");
        outside_is_untouched(&outside);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_a_folder_swapped_for_a_link_after_it_is_held_still_receives_into_the_held_folder() {
        // The swap happens at each later step; the folder that was opened is the one that is used.
        for (op, name) in [
            ("stat", "f.txt"),                  // the check whether the target exists
            ("create_file", "f.txt.nullseal-part"),
            ("stat", "f.txt.nullseal-part"),    // the check before the move into place
            ("rename", "f.txt.nullseal-part"),
        ] {
            let (_tmp, out, root, outside) = receive_world();
            let mut hand = Hand::start(&out, SyncOptions::default()).await;
            let (sub, o) = (root.join("sub"), outside.clone());
            let (_hook, fired) = swap_at(op, root.join("sub").join(name), move || {
                swap_for_link(&sub, &o);
            });
            let reply = hand.file("sub/f.txt", b"mine").await;
            assert!(fired.get(), "{op} {name}: the swap happened");
            assert!(is_ok_frame(&reply), "{op} {name}: {reply:?}");
            let (_, summary) = hand.finish().await.unwrap();
            assert_eq!(summary.files_sent, 1);
            // The `f.txt` outside is not the file that was replaced: only the held folder was looked at.
            assert_eq!(summary.overwritten, 0, "{op} {name}");
            outside_is_untouched(&outside);
            assert_eq!(fs::read(root.join("sub.moved/f.txt")).unwrap(), b"mine", "{op} {name}: delivered in the held folder");
            assert!(!root.join("sub.moved/f.txt.nullseal-part").exists(), "{op} {name}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_a_folder_made_at_file_begin_and_swapped_for_a_link_before_the_next_step_is_still_the_held_one() {
        // `a` exists, `a/b` is made: the swap of `a` happens just before `mkdirat` of `b`.
        let (_tmp, out, root, outside) = receive_world();
        fs::create_dir_all(root.join("a")).unwrap();
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let (a, o) = (root.join("a"), outside.clone());
        let (_hook, fired) = swap_at("make_dir", root.join("a/b"), move || {
            swap_for_link(&a, &o);
        });
        assert!(is_ok_frame(&hand.file("a/b/f.txt", b"mine").await));
        assert!(fired.get());
        hand.finish().await.unwrap();
        outside_is_untouched(&outside);
        assert_eq!(fs::read(root.join("a.moved/b/f.txt")).unwrap(), b"mine");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_a_part_that_is_not_the_file_this_run_wrote_is_neither_moved_nor_removed() {
        // Replaced by another real file, by a link to a file outside, or by a folder.
        for how in ["file", "link", "folder"] {
            let (tmp, out, root, outside) = receive_world();
            let mut hand = Hand::start(&out, SyncOptions::default()).await;
            let part = root.join("sub/f.txt.nullseal-part");
            let (p, o) = (part.clone(), outside.join("victim.txt"));
            let (_hook, fired) = swap_at("stat", part.clone(), move || {
                // The new thing is made while the part still exists (so it cannot reuse its inode
                // number), then put in its place.
                let stand_in = p.with_file_name("stand-in");
                match how {
                    "file" => fs::write(&stand_in, b"not yours").unwrap(),
                    "link" => std::os::unix::fs::symlink(&o, &stand_in).unwrap(),
                    _ => fs::create_dir(&stand_in).unwrap(),
                }
                fs::remove_file(&p).unwrap();
                fs::rename(&stand_in, &p).unwrap();
            });
            let reply = hand.file("sub/f.txt", b"mine").await;
            assert!(fired.get(), "{how}: the swap happened");
            let Frame::Control(ControlFrame::FileFail { reason, .. }) = reply else { panic!("{how}: expected a FileFail, got {reply:?}") };
            assert_eq!(reason, "cannot move the file into place: the temporary file was replaced while it was received", "{how}");
            assert!(!reason.contains(tmp.path().to_str().unwrap()), "{how}: no path of the receiver's reaches the sender");
            hand.finish().await.unwrap();
            assert!(!root.join("sub/f.txt").exists(), "{how}: nothing was moved into place");
            assert!(fs::symlink_metadata(&part).is_ok(), "{how}: what took the name is left in place");
            if how == "file" {
                assert_eq!(fs::read(&part).unwrap(), b"not yours");
            }
            outside_is_untouched(&outside);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_a_corrupt_file_is_removed_only_in_the_folder_it_was_written_in() {
        // Wrong hash: the part is removed. The folder is swapped for a link to a folder holding a
        // part of the same name, at the check before the removal and at the removal itself.
        for op in ["stat", "remove_file"] {
            let (_tmp, out, root, outside) = receive_world();
            write(&outside.join("f.txt.nullseal-part"), b"precious");
            let part = root.join("sub/f.txt.nullseal-part");
            let (sub, o) = (root.join("sub"), outside.clone());
            // The first `stat` of the part is the check before the move; with a bad hash the check
            // before the removal is the first one too (the hash is verified before anything moves).
            let mut hand = Hand::start(&out, SyncOptions::default()).await;
            let (_hook, fired) = swap_at(op, part, move || {
                swap_for_link(&sub, &o);
            });
            let reply = hand.file_hashed("sub/f.txt", b"mine", Some(&"0".repeat(64))).await;
            assert!(fired.get(), "{op}: the swap happened");
            assert!(matches!(reply, Frame::Control(ControlFrame::FileFail { .. })), "{op}: {reply:?}");
            hand.finish().await.unwrap();
            assert_eq!(fs::read(outside.join("f.txt.nullseal-part")).unwrap(), b"precious", "{op}: the part outside was not removed");
            assert!(!root.join("sub.moved/f.txt.nullseal-part").exists(), "{op}: the part that was written was removed");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_part_file_that_is_left_when_the_run_ends_early_is_removed_through_its_folder() {
        // The sender goes away after `FileBegin`: the receiver removes the half-written part.
        let (_tmp, out, root, outside) = receive_world();
        write(&outside.join("f.txt.nullseal-part"), b"precious");
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let part = root.join("sub/f.txt.nullseal-part");
        let (sub, o) = (root.join("sub"), outside.clone());
        let (_hook, fired) = swap_at("remove_file", part.clone(), move || {
            swap_for_link(&sub, &o);
        });
        let _ = hand.a.send(&Frame::Control(ControlFrame::FileBegin { path: "sub/f.txt".into(), size: 4, mode: 0o644 })).await;
        let _ = hand.a.send(&Frame::Chunk(b"mi".to_vec())).await;
        let _ = hand.a.send(&Frame::Control(ControlFrame::Abort { reason: "stop".into() })).await;
        let err = format!("{:#}", hand.recv.await.unwrap().unwrap_err());
        assert!(fired.get() && err.contains("stop"), "{err}");
        assert_eq!(fs::read(outside.join("f.txt.nullseal-part")).unwrap(), b"precious");
        assert!(!root.join("sub.moved/f.txt.nullseal-part").exists());
    }

    // The prune ───────────────────────────────────────────────────────────────────

    #[cfg(unix)]
    #[tokio::test]
    async fn race_the_replace_delete_prune_swapped_at_each_step_deletes_nothing_outside() {
        for (op, at) in [("open_dir", "sub"), ("stat", "sub/stale.txt"), ("remove_file", "sub/stale.txt")] {
            let (_tmp, out, root, outside) = receive_world();
            write(&root.join("sub/stale.txt"), b"mine");
            write(&outside.join("stale.txt"), b"precious");
            let (sub, o) = (root.join("sub"), outside.clone());
            // Only the prune's own steps: the scan before it has already listed the file.
            let seen = std::rc::Rc::new(std::cell::Cell::new(false));
            let (armed, fired) = (seen.clone(), std::rc::Rc::new(std::cell::Cell::new(false)));
            let (flag, at) = (fired.clone(), root.join(at));
            let _hook = crate::safe_dir::on_race(move |o_, shown| {
                if armed.get() && !flag.get() && o_ == op && shown == at {
                    flag.set(true);
                    swap_for_link(&sub, &o);
                }
                Ok(())
            });
            let opts = SyncOptions { replace_delete: true, confirm_all: true };
            let mut hand = Hand::start(&out, opts).await;
            seen.set(true);
            hand.delete(&["sub/stale.txt"]).await;
            let (_, summary) = hand.finish().await.unwrap();
            assert!(fired.get(), "{op}: the swap happened");
            assert_eq!(summary.deleted, u64::from(op != "open_dir"), "{op}");
            assert_eq!(fs::read(outside.join("stale.txt")).unwrap(), b"precious", "{op}");
            assert!(root.join("sub.moved/stale.txt").exists() == (op == "open_dir"), "{op}");
        }
    }

    // What is held, and what it costs ──────────────────────────────────────────────

    /// `a/a/…/a` (`depth` names), the folder a file of the cost test goes into.
    #[cfg(unix)]
    fn deep(depth: usize) -> String {
        vec!["a"; depth].join("/")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_receive_holds_a_few_folders_at_once_and_pays_per_level_of_the_file_it_writes() {
        let measure = |depth: usize, files: usize| async move {
            let tmp = tempfile::tempdir().unwrap();
            let out = tmp.path().join("out");
            let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let seen = calls.clone();
            let _hook = crate::safe_dir::on_race(move |_, _| {
                seen.set(seen.get() + 1);
                Ok(())
            });
            crate::safe_dir::count_open_dirs();
            let mut hand = Hand::start(&out, SyncOptions::default()).await;
            let base = calls.get();
            let mut per_file = Vec::new();
            for i in 0..files {
                let before = calls.get();
                let rel = format!("{}/f{i}.txt", deep(depth));
                assert!(is_ok_frame(&hand.file(&rel, b"x").await));
                per_file.push(calls.get() - before);
            }
            hand.finish().await.unwrap();
            (base, per_file, crate::safe_dir::most_open_dirs())
        };
        // `cost.0`: the start (the root, the empty discard and scan); then the calls of each file.
        let (small, large) = (measure(120, 4).await, measure(240, 4).await);
        eprintln!("receive: depth 120 {small:?}, depth 240 {large:?}");
        for (depth, (base, per_file, held)) in [(120usize, &small), (240, &large)] {
            assert!(*base <= 12, "start-up costs a constant number of calls: {base}");
            // The first file makes every level: an open that fails, a make and an open each; the next
            // ones open each level once, then the part, the target check, the checks and the rename.
            assert!(per_file[0] <= 3 * depth + 12, "depth {depth}, first file: {per_file:?}");
            assert!(per_file[1..].iter().all(|n| *n <= depth + 12), "depth {depth}, next files: {per_file:?}");
            assert!(*held <= 6, "depth {depth}: {held} folders held at once");
        }
        assert!(large.1[1] * 10 <= small.1[1] * 25, "doubling the depth must not much more than double a file's calls: {:?} {:?}", small.1, large.1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_receive_of_many_files_in_many_folders_holds_the_same_few_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        crate::safe_dir::count_open_dirs();
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        for i in 0..60 {
            let rel = format!("d{i}/e{}/f.txt", i % 7);
            assert!(is_ok_frame(&hand.file(&rel, b"x").await));
        }
        let (_, summary) = hand.finish().await.unwrap();
        assert_eq!(summary.files_sent, 60);
        assert!(crate::safe_dir::most_open_dirs() <= 5, "{} folders held at once", crate::safe_dir::most_open_dirs());
    }

    #[cfg(unix)]
    #[test]
    fn the_stale_part_discard_takes_a_number_of_calls_that_follows_the_depth_and_holds_few_folders() {
        let calls_for = |depth: usize| {
            let (_tmp, _out, root, _outside) = receive_world();
            let mut cur = Dir::open_root(&root).unwrap();
            for i in 0..depth {
                cur = cur.ensure_path(&["a"], &mut Vec::new()).unwrap();
                drop(cur.create_file(std::ffi::OsStr::new(&format!("f{i}.nullseal-part")), false).unwrap());
            }
            let dir = Dir::open_root(&root).unwrap();
            let counted = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let seen = counted.clone();
            let _hook = crate::safe_dir::on_race(move |_, _| {
                seen.set(seen.get() + 1);
                Ok(())
            });
            crate::safe_dir::count_open_dirs();
            assert_eq!(discard_stale_parts_in(&dir).unwrap(), depth);
            assert!(crate::safe_dir::most_open_dirs() <= 5, "handles held at once: {}", crate::safe_dir::most_open_dirs());
            counted.get()
        };
        let (small, large) = (calls_for(220), calls_for(440));
        eprintln!("discard: {small} calls at depth 220, {large} at depth 440");
        assert!(small <= 12 * 220 && large <= 12 * 440, "{small} {large}");
        assert!(large * 10 <= small * 23, "doubling the depth must not much more than double the calls: {small} -> {large}");
    }

    // The length of a path ────────────────────────────────────────────────────────

    /// A relative path of exactly `len` bytes (`len` of at least 1): names of 50 bytes, then a last
    /// one of 1 to 51.
    #[cfg(unix)]
    fn rel_of_len(len: usize) -> String {
        let folders = (len - 1) / 51;
        format!("{}{}", format!("{}/", "n".repeat(50)).repeat(folders), "n".repeat(len - 51 * folders))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_path_the_platform_cannot_take_is_refused_at_file_begin_before_anything_is_made() {
        for (extra, refused) in [(0usize, false), (1, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let out = tmp.path().join("out");
            let mut hand = Hand::start(&out, SyncOptions::default()).await;
            let root = fs::canonicalize(out.join("proj")).unwrap();
            // The part file's whole path is exactly `PATH_LIMIT - 1` bytes (the longest the system
            // takes), then one more.
            let rel_len = crate::safe_dir::PATH_LIMIT - 1 + extra - root.as_os_str().len() - 1 - PART_SUFFIX.len();
            let rel = format!("{}/f", rel_of_len(rel_len - 2));
            assert_eq!(root.join(&rel).as_os_str().len() + PART_SUFFIX.len(), crate::safe_dir::PATH_LIMIT - 1 + extra);
            let reply = hand.file(&rel, b"x").await;
            let result = hand.finish().await;
            if refused {
                let text = format!("{:#}", result.unwrap_err());
                assert!(text.contains("the path is too long for this system") && text.contains(&format!("at most {} bytes", crate::safe_dir::PATH_LIMIT - 1)), "{text}");
                assert!(fs::read_dir(&root).unwrap().next().is_none(), "no folder was made");
            } else {
                assert!(is_ok_frame(&reply), "{reply:?}");
                assert!(result.is_ok());
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_receive_into_a_folder_with_a_part_planted_after_the_discard_is_never_followed_or_truncated() {
        // A real file at the part name (not a link): `create_file` is exclusive, the run fails there.
        let (_tmp, out, root, outside) = receive_world();
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        write(&root.join("sub/f.txt.nullseal-part"), b"planted");
        let _ = hand.a.send(&Frame::Control(ControlFrame::FileBegin { path: "sub/f.txt".into(), size: 1, mode: 0o644 })).await;
        let err = format!("{:#}", hand.ended().await.unwrap_err());
        assert!(err.starts_with("cannot write") && err.contains("f.txt.nullseal-part"), "{err}");
        assert_eq!(fs::read(root.join("sub/f.txt.nullseal-part")).unwrap(), b"planted");
        outside_is_untouched(&outside);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_that_cannot_be_made_at_file_begin_fails_with_its_own_error() {
        let (_tmp, out, root, _outside) = receive_world();
        let _hook = crate::safe_dir::on_race(|op, shown| {
            if op == "make_dir" && shown.ends_with("new") { Err(std::io::Error::other("injected")) } else { Ok(()) }
        });
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let _ = hand.a.send(&Frame::Control(ControlFrame::FileBegin { path: "new/f.txt".into(), size: 1, mode: 0o644 })).await;
        let err = format!("{:#}", hand.ended().await.unwrap_err());
        assert_eq!(err, format!("cannot create \"{}\": injected", root.join("new").display()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_cannot_be_moved_into_place_is_reported_without_a_path_and_its_part_is_removed() {
        // A folder with something in it is where the file goes: the rename fails.
        let (tmp, out, root, _outside) = receive_world();
        write(&root.join("sub/f.txt/inner.txt"), b"keep");
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let reply = hand.file("sub/f.txt", b"mine").await;
        let Frame::Control(ControlFrame::FileFail { reason, .. }) = reply else { panic!("expected a FileFail, got {reply:?}") };
        assert!(reason.starts_with("cannot move the file into place: "), "{reason}");
        assert!(!reason.contains(tmp.path().to_str().unwrap()), "{reason}");
        hand.finish().await.unwrap();
        assert!(!root.join("sub/f.txt.nullseal-part").exists(), "the part that was written is removed");
        assert_eq!(fs::read(root.join("sub/f.txt/inner.txt")).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_a_part_replaced_before_its_removal_after_a_bad_hash_is_left_in_place() {
        let (_tmp, out, root, outside) = receive_world();
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let part = root.join("sub/f.txt.nullseal-part");
        let p = part.clone();
        let (_hook, fired) = swap_at("stat", part.clone(), move || {
            let stand_in = p.with_file_name("stand-in");
            fs::write(&stand_in, b"not yours").unwrap();
            fs::remove_file(&p).unwrap();
            fs::rename(&stand_in, &p).unwrap();
        });
        let reply = hand.file_hashed("sub/f.txt", b"mine", Some(&"0".repeat(64))).await;
        assert!(fired.get());
        assert!(matches!(reply, Frame::Control(ControlFrame::FileFail { .. })), "{reply:?}");
        hand.finish().await.unwrap();
        assert_eq!(fs::read(&part).unwrap(), b"not yours", "what took the name is not removed");
        outside_is_untouched(&outside);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_start_whose_discard_or_scan_cannot_read_the_folder_fails_with_the_folder_named() {
        // The lists, in order: the discard of the root and of `sub`, then the scan of the root.
        for failing in [1usize, 3] {
            let (_tmp, out, root, _outside) = receive_world();
            let mut lists = 0;
            let _hook = crate::safe_dir::on_race(move |op, _| {
                lists += usize::from(op == "list");
                if op == "list" && lists == failing { Err(std::io::Error::other("injected")) } else { Ok(()) }
            });
            let hand = Hand::start(&out, SyncOptions::default()).await;
            let text = format!("{:#}", hand.ended().await.unwrap_err());
            assert_eq!(text, format!("cannot read directory \"{}\": injected", root.display()), "list {failing}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn race_the_sync_folder_swapped_for_a_link_just_before_its_path_is_resolved_is_still_shown_as_the_folder_in_the_output_dir() {
        for refused in [false, true] {
            let (tmp, out, root, outside) = receive_world();
            // Another folder, where a `sub` that is a link would refuse a file of the run.
            let other = fs::canonicalize(tmp.path()).unwrap().join("other");
            fs::create_dir_all(&other).unwrap();
            std::os::unix::fs::symlink(&outside, other.join("sub")).unwrap();
            let (r, o) = (root.clone(), other.clone());
            let (_hook, fired) = swap_at("resolve", root.clone(), move || {
                swap_for_link(&r, &o);
            });
            let mut hand = Hand::start(&out, SyncOptions::default()).await;
            assert!(fired.get());
            if refused {
                // The early check looks the path up by name (a stat, nothing is acted on): the
                // message names the folder in the output dir, not the folder the link leads to.
                let reply = hand.file("sub/f.txt", b"x").await;
                assert!(matches!(reply, Frame::Control(ControlFrame::Abort { .. })), "{reply:?}");
                let local = format!("{:#}", hand.finish().await.unwrap_err());
                assert!(local.contains(root.join("sub").to_str().unwrap()), "{local}");
                assert!(!local.contains(other.to_str().unwrap()), "{local}");
            } else {
                let (shown, _) = hand.finish().await.unwrap();
                assert_eq!(shown, root, "the summary names <-o>/<folder>, not where the link leads");
            }
            outside_is_untouched(&outside);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_part_replaced_before_file_end_tells_the_user_it_was_left_in_place() {
        let (_tmp, out, root, _outside) = receive_world();
        let mut hand = Hand::start(&out, SyncOptions::default()).await;
        let part = root.join("sub/f.txt.nullseal-part");
        let p = part.clone();
        let (_hook, fired) = swap_at("stat", part.clone(), move || {
            let stand_in = p.with_file_name("stand-in");
            fs::write(&stand_in, b"not yours").unwrap();
            fs::remove_file(&p).unwrap();
            fs::rename(&stand_in, &p).unwrap();
        });
        let _ = crate::commands::display::take_captured();
        let reply = hand.file("sub/f.txt", b"mine").await;
        assert!(fired.get() && matches!(reply, Frame::Control(ControlFrame::FileFail { .. })), "{reply:?}");
        let shown = crate::commands::display::take_captured().join("\n");
        assert!(shown.contains(&format!("Left in place: \"{}\" is no longer the file this run wrote", part.display())), "{shown}");
        hand.finish().await.unwrap();
    }

    // ── Sealed frames in order, and acknowledgements that name their file (task 179) ──

    /// What an `Unsealer` says about a frame that is not the next one.
    fn out_of_order_text(err: &anyhow::Error, expected: u64, got: u64) -> bool {
        let t = err.to_string();
        t.contains("out of order") && t.contains(&format!("expected frame {expected}, got frame {got}"))
    }

    #[test]
    fn an_unsealer_opens_the_next_index_only_a_repeat_a_gap_and_a_reordering_are_refused() {
        let mut sealer = Sealer::new("order-password");
        let meta = sealer.metadata();
        let ours = Sealer::new("order-password").metadata();
        sealer.bind(&ours).unwrap();
        let f: Vec<Vec<u8>> = (0..5).map(|i| sealer.seal(format!("frame {i}").as_bytes()).unwrap().into_bytes()).collect();

        // In order: opens, and the same frame again (a repeat) does not.
        let mut u = Unsealer::new(&meta, &ours, "order-password").unwrap();
        assert_eq!(u.unseal(&f[0]).unwrap(), b"frame 0");
        assert!(out_of_order_text(&u.unseal(&f[0]).unwrap_err(), 1, 0));
        // A refused frame does not move the count: the right one still opens.
        assert_eq!(u.unseal(&f[1]).unwrap(), b"frame 1");
        // A gap (2 never came).
        assert!(out_of_order_text(&u.unseal(&f[3]).unwrap_err(), 2, 3));
        // A reordering (4 before 2).
        assert!(out_of_order_text(&u.unseal(&f[4]).unwrap_err(), 2, 4));
        assert_eq!(u.unseal(&f[2]).unwrap(), b"frame 2");
        assert_eq!(u.unseal(&f[3]).unwrap(), b"frame 3");

        // The first frame must be 0.
        let mut late = Unsealer::new(&meta, &ours, "order-password").unwrap();
        assert!(out_of_order_text(&late.unseal(&f[1]).unwrap_err(), 0, 1));
        // A frame that does not open (wrong password) is not an order error, and moves nothing.
        let mut wrong = Unsealer::new(&meta, &ours, "not-the-password").unwrap();
        let err = wrong.unseal(&f[0]).unwrap_err();
        assert!(!err.to_string().contains("out of order"), "{err}");
        // A truncated envelope moves nothing either.
        assert!(late.unseal(&[0u8; 3]).is_err());
        assert_eq!(late.unseal(&f[0]).unwrap(), b"frame 0");
    }

    /// A wire that seals and opens exactly as `SenderWire` / `ReceiverWire` do (the same `Sealer`,
    /// `Unsealer` and error mapping), over in-memory channels, with a hand on the path in between: what
    /// it sends can be repeated, dropped, reordered or cut, as someone on the network path could.
    struct SealedLoop {
        tx: Option<UnboundedSender<Vec<u8>>>,
        rx: UnboundedReceiver<Vec<u8>>,
        sealer: Sealer,
        unsealer: Unsealer,
        /// True on the receiving side: its failures read as `ReceiverWire`'s.
        as_receiver: bool,
        sent: u64,
        /// What happens to frame `n` this side seals: the bytes that reach the other side.
        tamper: Option<Box<dyn FnMut(u64, Vec<u8>) -> Vec<Vec<u8>> + Send>>,
        /// From this frame on nothing is delivered and the connection is closed.
        cut_at: Option<u64>,
    }

    fn sealed_pair(pw: &str) -> (SealedLoop, SealedLoop) {
        let (a_tx, b_rx) = unbounded_channel();
        let (b_tx, a_rx) = unbounded_channel();
        let (mut sa, mut sb) = (Sealer::new(pw), Sealer::new(pw));
        let (ma, mb) = (sa.metadata(), sb.metadata());
        let (ua, ub) = (sa.unsealer_for(&mb, pw).unwrap(), sb.unsealer_for(&ma, pw).unwrap());
        let a = SealedLoop {
            tx: Some(a_tx), rx: a_rx, sealer: sa, unsealer: ua,
            as_receiver: false, sent: 0, tamper: None, cut_at: None,
        };
        let b = SealedLoop {
            tx: Some(b_tx), rx: b_rx, sealer: sb, unsealer: ub,
            as_receiver: true, sent: 0, tamper: None, cut_at: None,
        };
        (a, b)
    }

    impl Wire for SealedLoop {
        async fn send(&mut self, frame: &Frame) -> Result<()> {
            let bytes = self.sealer.seal(&encode_frame(frame)?)?.into_bytes();
            let n = self.sent;
            self.sent += 1;
            if self.cut_at.is_some_and(|c| n >= c) {
                self.tx = None;
                return Ok(());
            }
            let out = match self.tamper.as_mut() {
                Some(t) => t(n, bytes),
                None => vec![bytes],
            };
            if let Some(tx) = &self.tx {
                for o in out {
                    let _ = tx.send(o);
                }
            }
            Ok(())
        }
        async fn recv(&mut self) -> Result<Frame> {
            let Some(bytes) = self.rx.recv().await else { bail!("loopback closed") };
            if self.as_receiver {
                open_from_sender(&mut self.unsealer, &bytes)
            } else {
                open_from_receiver(&mut self.unsealer, &bytes)
            }
        }
    }

    /// What each side of a sealed session reported, and the folders it ran in.
    struct Session {
        sender: Result<SyncSummary>,
        receiver: Result<(PathBuf, SyncSummary)>,
        _tmp: tempfile::TempDir,
        dest: PathBuf,
    }

    /// One file `a.txt` to send and one stale file `stale.txt` on the receiver, so the sender's frames
    /// are: hello 0, manifest 1, FileBegin 2, chunk 3, FileEnd 4, Delete 5, Done 6. The receiver's:
    /// hello 0, ack 1, FileOk 2, Done 3.
    async fn sealed_session(
        sender_hand: impl FnOnce(&mut SealedLoop),
        receiver_hand: impl FnOnce(&mut SealedLoop),
        replace_delete: bool,
    ) -> Session {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("a.txt"), b"alpha");
        let out = tmp.path().join("out");
        write(&out.join("proj/stale.txt"), b"stale");
        let (mut a, mut b) = sealed_pair("tamper-pass");
        sender_hand(&mut a);
        receiver_hand(&mut b);
        let (files, _) = scan_source(&src, &[]).unwrap();
        let opts = SyncOptions { replace_delete, confirm_all: false };
        let dst = out.clone();
        let send = async move { run_sender(&mut a, &src, files, 16 * 1024).await };
        let recv = async move { run_receiver(&mut b, &dst, opts).await };
        let both = async { tokio::join!(send, recv) };
        let (sender, receiver) = tokio::time::timeout(std::time::Duration::from_secs(60), both)
            .await
            .expect("a tampered session must end, not hang");
        Session { sender, receiver, _tmp: tmp, dest: out.join("proj") }
    }

    // ── Task 187: a recorded half of an earlier session is refused by either side ─────────────

    /// What one side of a sealed session put on the wire: its key-agreement parameters (the hello, which
    /// travels beside the sealed frames) and every sealed frame in order.
    struct Half {
        meta: StreamEncryptionMetadata,
        frames: Vec<Vec<u8>>,
    }

    /// The opener of the peer's stream, as production builds it: from the peer's parameters, and this
    /// side's own `sealer` (whose salt and base IV the peer must echo in its first frame).
    fn unsealer_of(peer: &StreamEncryptionMetadata, own: &mut Sealer, pw: &str) -> Unsealer {
        own.unsealer_for(peer, pw).unwrap()
    }

    /// One honest session over `SealedLoop` with both directions recorded: (sender's half, receiver's half).
    async fn record_sealed_session() -> (Half, Half) {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("a.txt"), b"alpha");
        let out = tmp.path().join("out");
        write(&out.join("proj/stale.txt"), b"stale");
        let (mut a, mut b) = sealed_pair("replay-pass");
        let (ma, mb) = (a.sealer.metadata(), b.sealer.metadata());
        let (rec_a, rec_b) = (Arc::new(std::sync::Mutex::new(Vec::new())), Arc::new(std::sync::Mutex::new(Vec::new())));
        for (wire, rec) in [(&mut a, rec_a.clone()), (&mut b, rec_b.clone())] {
            wire.tamper = Some(Box::new(move |_, bytes| {
                rec.lock().unwrap().push(bytes.clone());
                vec![bytes]
            }));
        }
        let (files, _) = scan_source(&src, &[]).unwrap();
        let opts = SyncOptions { replace_delete: true, confirm_all: false };
        let dst = out.clone();
        let send = async move { run_sender(&mut a, &src, files, 16 * 1024).await };
        let recv = async move { run_receiver(&mut b, &dst, opts).await };
        let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(60), async { tokio::join!(send, recv) }).await.unwrap();
        sent.unwrap();
        received.unwrap();
        let (fa, fb) = (rec_a.lock().unwrap().clone(), rec_b.lock().unwrap().clone());
        (Half { meta: ma, frames: fa }, Half { meta: mb, frames: fb })
    }

    /// A wire whose peer is a recording of one side of an earlier session: this side seals fresh keys
    /// (the new session's own), reads the recorded hello's parameters and then the recorded frames.
    fn replaying(pw: &str, recorded: &Half, as_receiver: bool) -> (SealedLoop, UnboundedReceiver<Vec<u8>>) {
        let (rtx, rrx) = unbounded_channel();
        for f in &recorded.frames {
            rtx.send(f.clone()).unwrap();
        }
        drop(rtx);
        let (tx, kept) = unbounded_channel();
        let mut sealer = Sealer::new(pw);
        let unsealer = unsealer_of(&recorded.meta, &mut sealer, pw);
        let wire = SealedLoop { tx: Some(tx), rx: rrx, sealer, unsealer, as_receiver, sent: 0, tamper: None, cut_at: None };
        (wire, kept)
    }

    /// The binding itself (task 187): the first frame carries the peer's hello values and is judged
    /// against this side's own; a sealer that was never bound cannot seal; later frames carry no echo.
    #[test]
    fn the_first_sealed_frame_echoes_the_peers_hello_and_an_unbound_sealer_cannot_seal() {
        let pw = "echo-pass";
        let mut theirs = Sealer::new(pw);
        let mut ours = Sealer::new(pw);
        let (their_meta, our_meta) = (theirs.metadata(), ours.metadata());
        // Never bound: the first frame cannot be sealed.
        assert!(theirs.seal(b"first").is_err());
        let mut open = ours.unsealer_for(&their_meta, pw).unwrap();
        theirs.bind(&our_meta).unwrap();
        let first = theirs.seal(b"first").unwrap().into_bytes();
        let second = theirs.seal(b"second").unwrap().into_bytes();
        assert_eq!(open.unseal(&first).unwrap(), b"first");
        assert_eq!(open.unseal(&second).unwrap(), b"second", "later frames carry no echo");
        // A first frame bound to another hello's values is refused as another session, not as a wrong password.
        let mut other = Sealer::new(pw);
        other.bind(&Sealer::new(pw).metadata()).unwrap();
        let other_meta = other.metadata();
        let stray = other.seal(b"first").unwrap().into_bytes();
        let mut fresh = Sealer::new(pw).unsealer_for(&other_meta, pw).unwrap();
        let err = fresh.unseal(&stray).unwrap_err();
        assert!(err.downcast_ref::<WrongSession>().is_some(), "{err}");
        assert!(err.to_string().contains("belongs to another session"));
        // The helper that names failures for the user keeps this one as it is.
        assert!(unseal_failure(err).to_string().contains("another session"));
    }

    const ANOTHER_SESSION: &str = "another session";

    /// R2 on the P2P wires: the sender's recorded half, replayed to a new receiver, moves nothing.
    #[tokio::test]
    async fn a_recorded_sender_half_replayed_to_a_p2p_sync_receiver_is_refused_and_writes_nothing() {
        let (sender_half, _) = record_sealed_session().await;
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        write(&out.join("proj/stale.txt"), b"stale");
        let (mut wire, _kept) = replaying("replay-pass", &sender_half, true);
        let opts = SyncOptions { replace_delete: true, confirm_all: false };
        let result = tokio::time::timeout(std::time::Duration::from_secs(60), run_receiver(&mut wire, &out, opts)).await.expect("the replay ends");
        let err = result.expect_err("a replayed sender must not be obeyed");
        assert!(err.to_string().contains(ANOTHER_SESSION), "{err}");
        assert!(!out.join("proj/a.txt").exists(), "nothing was written");
        assert_eq!(fs::read(out.join("proj/stale.txt")).unwrap(), b"stale", "nothing was pruned");
    }

    /// R2 on the P2P wires: the receiver's recorded half, replayed to a new sender, is no delivery.
    #[tokio::test]
    async fn a_recorded_receiver_half_replayed_to_a_p2p_sync_sender_is_refused() {
        let (_, receiver_half) = record_sealed_session().await;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("a.txt"), b"alpha");
        let (files, _) = scan_source(&src, &[]).unwrap();
        let (mut wire, _kept) = replaying("replay-pass", &receiver_half, false);
        let result = tokio::time::timeout(std::time::Duration::from_secs(60), run_sender(&mut wire, &src, files, 16 * 1024)).await.expect("the replay ends");
        let err = result.expect_err("a replayed receiver must not make a delivery");
        assert!(err.to_string().contains(ANOTHER_SESSION), "{err}");
    }

    #[tokio::test]
    async fn an_honest_sealed_session_over_the_same_wires_succeeds() {
        let s = sealed_session(|_| {}, |_| {}, true).await;
        let sender = s.sender.unwrap();
        assert_eq!((sender.files_sent, sender.deleted), (1, 1));
        s.receiver.unwrap();
        assert_eq!(fs::read(s.dest.join("a.txt")).unwrap(), b"alpha");
        assert!(!s.dest.join("stale.txt").exists());
    }

    #[tokio::test]
    async fn a_repeated_sealed_frame_ends_the_session_on_both_sides() {
        // The chunk (3) is delivered twice.
        let s = sealed_session(
            |a| a.tamper = Some(Box::new(|n, b| if n == 3 { vec![b.clone(), b] } else { vec![b] })),
            |_| {},
            false,
        )
        .await;
        let err = s.receiver.unwrap_err();
        assert!(out_of_order_text(&err, 4, 3), "{err}");
        assert!(s.sender.is_err(), "the sender never reports success");
        assert!(!s.dest.join("a.txt").exists(), "nothing was committed from a tampered run");
    }

    #[tokio::test]
    async fn a_dropped_delete_is_caught_by_the_done_that_follows_it() {
        // The Delete (5) never arrives; the Done (6) does. Without the order check the receiver would
        // finish "successfully" having skipped the prune the sender announced.
        let s = sealed_session(
            |a| a.tamper = Some(Box::new(|n, b| if n == 5 { vec![] } else { vec![b] })),
            |_| {},
            true,
        )
        .await;
        let err = s.receiver.unwrap_err();
        assert!(out_of_order_text(&err, 5, 6), "{err}");
        assert!(s.sender.is_err(), "the sender never reports success");
        assert!(s.dest.join("stale.txt").exists(), "nothing was pruned on a tampered run");
    }

    #[tokio::test]
    async fn two_frames_swapped_on_the_way_end_the_session() {
        // FileBegin (2) and the chunk (3) arrive the other way round.
        let mut held: Option<Vec<u8>> = None;
        let s = sealed_session(
            move |a| {
                a.tamper = Some(Box::new(move |n, b| match n {
                    2 => {
                        held = Some(b);
                        vec![]
                    }
                    3 => vec![b, held.take().unwrap()],
                    _ => vec![b],
                }))
            },
            |_| {},
            false,
        )
        .await;
        let err = s.receiver.unwrap_err();
        assert!(out_of_order_text(&err, 2, 3), "{err}");
        assert!(s.sender.is_err());
    }

    #[tokio::test]
    async fn a_dropped_hello_of_the_receiver_is_caught_by_the_sender() {
        // The receiver's hello (0) is lost; its ack (1) arrives first: the sender's side of the check.
        let s = sealed_session(|_| {}, |b| b.tamper = Some(Box::new(|n, b| if n == 0 { vec![] } else { vec![b] })), false).await;
        let err = s.sender.unwrap_err();
        assert!(out_of_order_text(&err, 0, 1), "{err}");
        assert!(s.receiver.is_err());
    }

    #[tokio::test]
    async fn a_stream_cut_before_the_last_frame_is_never_a_success_on_either_side() {
        // The sender's Done (6) is cut off: the receiver never finishes, and neither does the sender.
        let s = sealed_session(|a| a.cut_at = Some(6), |_| {}, false).await;
        assert!(s.receiver.unwrap_err().to_string().contains("loopback closed"));
        assert!(s.sender.is_err());
    }

    #[tokio::test]
    async fn a_stream_cut_after_the_senders_last_frame_is_not_done_for_the_sender() {
        // The receiver's closing Done (3) is cut off: the sender has no confirmation, so it is not a
        // success for it, whatever the receiver (which did get the sender's Done) reports.
        let s = sealed_session(|_| {}, |b| b.cut_at = Some(3), false).await;
        let err = s.sender.unwrap_err();
        assert!(err.to_string().contains("loopback closed"), "{err}");
    }

    #[tokio::test]
    async fn a_dropped_file_ok_with_the_stream_cut_is_not_a_success_for_the_sender() {
        // The receiver's FileOk (2) never arrives and the connection closes.
        let s = sealed_session(|_| {}, |b| b.cut_at = Some(2), false).await;
        assert!(s.sender.is_err());
        assert!(s.receiver.is_err());
    }

    // ── The acknowledgement names the file in flight ──

    /// A scripted receiver for a sender that sends `a.txt` (no stale file): it answers the hello and
    /// the manifest, takes the file, replies `ack(path)` and then hands back every frame the sender
    /// sends next (until it hangs up), with what `run_sender` returned.
    async fn sender_given_ack(
        ack: impl FnOnce(&str) -> ControlFrame + Send + 'static,
    ) -> (Result<SyncSummary>, Vec<Frame>) {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("a.txt"), b"alpha");
        let (files, _) = scan_source(&src, &[]).unwrap();
        let (mut a, mut b) = loopback_pair();
        let script = tokio::spawn(async move {
            b.recv().await.unwrap(); // hello
            b.recv().await.unwrap(); // manifest
            b.send(&Frame::Control(hello_frame(TransferMode::Sync, None))).await.unwrap();
            b.send(&Frame::Control(ControlFrame::ManifestAck { files: vec![], more: false })).await.unwrap();
            // FileBegin, chunk, FileEnd
            let Frame::Control(ControlFrame::FileBegin { path, .. }) = b.recv().await.unwrap() else { panic!("FileBegin") };
            b.recv().await.unwrap();
            b.recv().await.unwrap();
            b.send(&Frame::Control(ack(&path))).await.unwrap();
            let mut next = Vec::new();
            while let Ok(f) = b.recv().await {
                next.push(f);
                if next.len() == 2 {
                    break;
                }
            }
            next
        });
        let sender = tokio::time::timeout(std::time::Duration::from_secs(30), run_sender(&mut a, &src, files, 16 * 1024))
            .await
            .expect("the sender must end");
        drop(a);
        (sender, script.await.unwrap())
    }

    #[tokio::test]
    async fn a_file_ok_for_another_path_ends_the_transfer() {
        let (sender, next) = sender_given_ack(|_| ControlFrame::FileOk { path: "b.txt".into() }).await; // as long as "a.txt"
        let err = sender.unwrap_err().to_string();
        assert!(err.contains("\"b.txt\"") && err.contains("\"a.txt\""), "{err}");
        assert!(err.contains("acknowledged"), "{err}");
        // It told the peer and stopped: no Delete or Done follows.
        let [Frame::Control(ControlFrame::Abort { reason })] = next.as_slice() else { panic!("{next:?}") };
        assert_eq!(reason, ACK_MISMATCH_ABORT);
        assert!(!reason.contains("a.txt") && !reason.contains("b.txt"), "{reason}");
    }

    #[tokio::test]
    async fn a_file_fail_for_another_path_ends_the_transfer_without_a_retry() {
        let (sender, next) =
            sender_given_ack(|_| ControlFrame::FileFail { path: "other.txt".into(), reason: "bad".into() }).await;
        let err = sender.unwrap_err().to_string();
        assert!(err.contains("other.txt") && err.contains("acknowledged"), "{err}");
        let [Frame::Control(ControlFrame::Abort { reason })] = next.as_slice() else {
            panic!("no FileBegin is sent again for another file's failure: {next:?}")
        };
        assert_eq!(reason, ACK_MISMATCH_ABORT);
        assert!(!reason.contains("a.txt") && !reason.contains("other.txt"), "{reason}");
    }

    #[tokio::test]
    async fn a_second_file_ok_after_the_done_is_refused() {
        // The honest receiver acknowledges each file once: a FileOk after the last one is not "late",
        // it is not the receiver's. (Before task 179 it was ignored.)
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        write(&src.join("a.txt"), b"alpha");
        let (files, _) = scan_source(&src, &[]).unwrap();
        let (mut a, mut b) = loopback_pair();
        let script = tokio::spawn(async move {
            b.recv().await.unwrap();
            b.recv().await.unwrap();
            b.send(&Frame::Control(hello_frame(TransferMode::Sync, None))).await.unwrap();
            b.send(&Frame::Control(ControlFrame::ManifestAck { files: vec![], more: false })).await.unwrap();
            for _ in 0..3 {
                b.recv().await.unwrap();
            }
            b.send(&Frame::Control(ControlFrame::FileOk { path: "a.txt".into() })).await.unwrap();
            b.recv().await.unwrap(); // Done
            b.send(&Frame::Control(ControlFrame::FileOk { path: "a.txt".into() })).await.unwrap();
            // The sender ends; a Done sent now is not read.
            let _ = b.send(&Frame::Control(ControlFrame::Done { files_sent: 1, bytes: 5, deleted: 0, skipped: 0 })).await;
        });
        let sender = tokio::time::timeout(std::time::Duration::from_secs(30), run_sender(&mut a, &src, files, 16 * 1024))
            .await
            .expect("the sender must end");
        script.await.unwrap();
        let err = sender.unwrap_err().to_string();
        assert!(err.contains("unexpected control frame FileOk") && err.contains("while expecting done"), "{err}");
    }

    #[test]
    fn the_receivers_helper_names_a_wrong_password_and_the_senders_keeps_the_cipher_text() {
        let mut theirs = Sealer::new("sealed-under-this");
        let meta = theirs.metadata();
        let ours = Sealer::new("sealed-under-this").metadata();
        theirs.bind(&ours).unwrap();
        let frame = theirs.seal(&encode_frame(&Frame::Chunk(b"x".to_vec())).unwrap()).unwrap().into_bytes();
        // Opened with another password: the receiver's wire says wrong password, the sender's keeps the AEAD text.
        let err = open_from_sender(&mut Unsealer::new(&meta, &ours, "another").unwrap(), &frame).unwrap_err();
        assert_eq!(err.to_string(), super::super::sync_tcp::wrong_password_error());
        let err = open_from_receiver(&mut Unsealer::new(&meta, &ours, "another").unwrap(), &frame).unwrap_err();
        assert!(err.to_string().starts_with("cannot decrypt transfer frame 0"), "{err}");
        // An authentic frame opens through both, and an order error keeps its own text through both.
        assert_eq!(open_from_sender(&mut Unsealer::new(&meta, &ours, "sealed-under-this").unwrap(), &frame).unwrap(), Frame::Chunk(b"x".to_vec()));
        let mut late = Unsealer::new(&meta, &ours, "sealed-under-this").unwrap();
        let second = theirs.seal(&encode_frame(&Frame::Chunk(b"y".to_vec())).unwrap()).unwrap().into_bytes();
        assert!(out_of_order_text(&open_from_sender(&mut late, &second).unwrap_err(), 0, 1));
        assert!(out_of_order_text(&open_from_receiver(&mut late, &second).unwrap_err(), 0, 1));
    }

    // ── core's word ends a live sync (task 185) ──

    fn words(codes: &[&str]) -> tokio::sync::mpsc::UnboundedReceiver<String> {
        let (tx, rx) = unbounded_channel();
        for c in codes {
            tx.send((*c).to_owned()).unwrap();
        }
        // (The sender is dropped: the channel is closed once its words are read.)
        rx
    }

    #[tokio::test]
    async fn the_watch_ends_on_each_code_that_says_the_session_is_gone_with_the_cli_s_own_message() {
        for (code, said) in [
            ("session_deleted", "signaling error during transfer: session_deleted".to_owned()),
            ("evicted", "signaling error during transfer: evicted".to_owned()),
            ("invalid_payload", "signaling error during transfer: invalid_payload".to_owned()),
            ("session_unavailable", crate::answers::SESSION_UNAVAILABLE.to_owned()),
        ] {
            let mut rx = words(&["transfer_stalled", "peer_timeout", code]);
            let mut watch = CoreWatch::new(&mut rx);
            assert_eq!(watch.fatal().await.to_string(), said, "{code} (awaited)");
            let mut rx = words(&["negotiation_timeout", code]);
            let mut watch = CoreWatch::new(&mut rx);
            assert_eq!(watch.check().unwrap_err().to_string(), said, "{code} (looked at)");
        }
    }

    #[tokio::test]
    async fn the_watch_lets_recoverable_codes_a_lock_a_rate_limit_and_a_closed_channel_pass() {
        let mut rx = words(&["transfer_stalled", "negotiation_timeout", "peer_timeout", "invalid_state", "unknown", "session_locked", "rate_limited"]);
        let mut watch = CoreWatch::new(&mut rx);
        watch.check().expect("a recoverable code ends nothing");
        // The channel is closed and empty: no word from core, so the wait never finishes.
        let pending = tokio::time::timeout(std::time::Duration::from_millis(200), watch.fatal()).await;
        assert!(pending.is_err(), "a closed channel is not core's word");
        watch.check().expect("nor is it when looked at");
        let mut rx = words(&["transfer_stalled"]);
        let mut watch = CoreWatch::new(&mut rx);
        let pending = tokio::time::timeout(std::time::Duration::from_millis(200), watch.fatal()).await;
        assert!(pending.is_err(), "a recoverable code is skipped by the wait");
    }

    /// A sender peer and a recipient peer with an open DataChannel, and the two ends' sealed streams.
    async fn open_pair() -> (crate::webrtc::SenderPeer, crate::webrtc::ReceiverPeer, Sealer, Sealer) {
        use crate::webrtc::{LoopEvent, ReceiverPeer, SenderPeer, SessionMode};
        let mut sender = SenderPeer::new(vec![], None, SessionMode::Local).await.unwrap();
        let mut receiver = ReceiverPeer::from_offer(sender.offer_sdp_json(), vec![], None, SessionMode::Local).await.unwrap();
        sender.handle_answer(receiver.answer_sdp_json()).await.unwrap();
        let limit = std::time::Duration::from_secs(60);
        let (s, r) = tokio::join!(tokio::time::timeout(limit, sender.next_event()), tokio::time::timeout(limit, receiver.next_event()));
        for open in [s.expect("the sender's channel opens"), r.expect("the receiver's channel opens")] {
            assert!(matches!(open, Some(LoopEvent::ChannelOpen)));
        }
        (sender, receiver, Sealer::new("a password of its own"), Sealer::new("a password of its own"))
    }

    fn hello() -> Frame {
        Frame::Control(hello_frame(TransferMode::Sync, None))
    }

    /// Both real wires: with a word from core that ends the session queued, `send` puts nothing on the
    /// channel and `recv` fails (as a lost channel does), whatever the channel holds; a recoverable word
    /// changes nothing.
    #[tokio::test]
    async fn the_real_wires_fail_on_a_word_that_ends_the_session_and_ignore_a_recoverable_one() {
        const PW: &str = "a password of its own";
        let (mut sender, mut receiver, mut s_seal, mut r_seal) = open_pair().await;
        let (s_meta, r_meta) = (s_seal.metadata(), r_seal.metadata());
        let (s_open, r_open) = (s_seal.unsealer_for(&r_meta, PW).unwrap(), r_seal.unsealer_for(&s_meta, PW).unwrap());
        let (tx_s, mut sender_words) = unbounded_channel::<String>();
        let (tx_r, mut recipient_words) = unbounded_channel::<String>();
        tx_s.send("transfer_stalled".into()).unwrap();
        tx_r.send("negotiation_timeout".into()).unwrap();
        let mut on_data = || {};
        {
            let mut s_wire = SenderWire { peer: &mut sender, sealer: s_seal, unsealer: s_open, core: CoreWatch::new(&mut sender_words) };
            let mut r_wire = ReceiverWire { peer: &mut receiver, sealer: r_seal, unsealer: r_open, on_data: &mut on_data, core: CoreWatch::new(&mut recipient_words) };
            // R3: a recoverable word changes nothing, in both directions.
            s_wire.send(&hello()).await.unwrap();
            assert!(matches!(r_wire.recv().await.unwrap(), Frame::Control(ControlFrame::Hello { .. })));
            r_wire.send(&hello()).await.unwrap();
            assert!(matches!(s_wire.recv().await.unwrap(), Frame::Control(ControlFrame::Hello { .. })));

            // R1: the session is over. A frame is waiting on each side, and neither wire reads it.
            s_wire.send(&hello()).await.unwrap();
            r_wire.send(&hello()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            tx_s.send("session_deleted".into()).unwrap();
            tx_r.send("evicted".into()).unwrap();
            assert_eq!(s_wire.recv().await.unwrap_err().to_string(), "signaling error during transfer: session_deleted");
            assert_eq!(r_wire.recv().await.unwrap_err().to_string(), "signaling error during transfer: evicted");
            // `send` fails before anything is sealed or queued.
            assert_eq!(s_wire.send(&hello()).await.unwrap_err().to_string(), "signaling error during transfer: session_deleted");
            assert_eq!(r_wire.send(&hello()).await.unwrap_err().to_string(), "signaling error during transfer: evicted");
        }
        // Of the frames sent after the word, none went out: the first queued pair is all that is there
        // (each side's second, unread frame), and no third one follows.
        let mut seen = [0usize, 0usize];
        while let Ok(Some(crate::webrtc::LoopEvent::BinaryData(_))) = tokio::time::timeout(std::time::Duration::from_millis(300), receiver.next_event()).await {
            seen[0] += 1;
        }
        while let Ok(Some(crate::webrtc::LoopEvent::BinaryData(_))) = tokio::time::timeout(std::time::Duration::from_millis(300), sender.next_event()).await {
            seen[1] += 1;
        }
        assert_eq!(seen, [1, 1], "only the frames sent before the word reached the other side");
    }

    /// The send-side check on its own (task 185, review F1): core's word is queued and the wire is
    /// asked to `send` BEFORE any `recv` on that side has read it. It fails, and nothing reaches the peer.
    #[tokio::test]
    async fn a_real_wire_refuses_to_send_once_core_has_ended_the_session_even_before_it_read() {
        const PW: &str = "a password of its own";
        let (mut sender, mut receiver, mut s_seal, mut r_seal) = open_pair().await;
        let (s_meta, r_meta) = (s_seal.metadata(), r_seal.metadata());
        let (s_open, r_open) = (s_seal.unsealer_for(&r_meta, PW).unwrap(), r_seal.unsealer_for(&s_meta, PW).unwrap());
        let (tx_s, mut sender_words) = unbounded_channel::<String>();
        let (tx_r, mut recipient_words) = unbounded_channel::<String>();
        // A lock first: it ends nothing, so the look goes on to the word behind it.
        tx_s.send("session_locked".into()).unwrap();
        tx_s.send("session_deleted".into()).unwrap();
        tx_r.send("evicted".into()).unwrap();
        let mut on_data = || {};
        {
            let mut s_wire = SenderWire { peer: &mut sender, sealer: s_seal, unsealer: s_open, core: CoreWatch::new(&mut sender_words) };
            let mut r_wire = ReceiverWire { peer: &mut receiver, sealer: r_seal, unsealer: r_open, on_data: &mut on_data, core: CoreWatch::new(&mut recipient_words) };
            assert_eq!(s_wire.send(&hello()).await.unwrap_err().to_string(), "signaling error during transfer: session_deleted");
            assert_eq!(r_wire.send(&hello()).await.unwrap_err().to_string(), "signaling error during transfer: evicted");
        }
        let nothing = |event: Option<crate::webrtc::LoopEvent>| !matches!(event, Some(crate::webrtc::LoopEvent::BinaryData(_)));
        assert!(nothing(tokio::time::timeout(std::time::Duration::from_millis(300), receiver.next_event()).await.unwrap_or(None)), "nothing reached the recipient");
        assert!(nothing(tokio::time::timeout(std::time::Duration::from_millis(300), sender.next_event()).await.unwrap_or(None)), "nothing reached the sender");
    }

    /// A source pin (the wires also run over real peers above): each opens what it
    /// reads only through the shared helpers (the ones `SealedLoop` and the tests above exercise), and
    /// neither calls `unseal` itself.
    #[test]
    fn the_real_wires_open_what_they_read_only_through_the_shared_helpers() {
        let text = include_str!("sync_flow.rs");
        let production = text.split("\n#[cfg(test)]\nmod tests {").next().unwrap();
        let wire = |name: &str| {
            let start = production.find(&format!("impl Wire for {name}")).unwrap();
            let rest = &production[start..];
            let end = rest[1..].find("\nimpl Wire for ").map_or(rest.len(), |e| e + 1);
            rest[..end].to_string()
        };
        let (sender, receiver) = (wire("SenderWire<'_>"), wire("ReceiverWire<'_>"));
        assert_eq!(sender.matches("open_from_receiver(&mut self.unsealer, &data)").count(), 1);
        assert_eq!(receiver.matches("open_from_sender(&mut self.unsealer, &data)").count(), 1);
        for (name, body) in [("SenderWire", &sender), ("ReceiverWire", &receiver)] {
            assert!(!body.contains(".unseal("), "{name} opens a frame by itself");
            assert!(!body.contains("unseal_failure"), "{name} maps the failure by itself");
        }
        // The helpers are where the mapping lives: the receiver's maps, the sender's does not.
        assert_eq!(production.matches(".unseal(data).map_err(unseal_failure)?").count(), 1);
        assert_eq!(production.matches("decode_message(&unsealer.unseal(data)?)").count(), 1);
    }

    // ── task 313: the prune list in several frames ────────────────────────

    /// 2,000 stale files with 200-character names under `out/proj`; the source holds one file, or
    /// nothing. Returns both summaries, the `Delete` frame sizes, what was printed and how many
    /// stale files are left.
    async fn prune_2000(replace_delete: bool, empty_source: bool) -> (SyncSummary, SyncSummary, Vec<usize>, Vec<String>, usize) {
        let _mode = crate::commands::log::hold_normal_mode();
        let tmp = tempfile::tempdir().unwrap();
        let (src, out) = (tmp.path().join("proj"), tmp.path().join("out"));
        fs::create_dir_all(&src).unwrap();
        if !empty_source {
            write(&src.join("a.txt"), b"alpha");
        }
        let root = out.join("proj");
        fs::create_dir_all(&root).unwrap();
        for i in 0..2000 {
            fs::write(root.join(format!("{i:05}{}", "s".repeat(195))), b"old").unwrap();
        }
        let (a, mut b) = loopback_pair();
        let mut a = DeleteTap { inner: a, deletes: Vec::new() };
        let (files, _) = scan_source(&src, &[]).unwrap();
        let _ = (crate::commands::log::take_captured(), crate::commands::display::take_captured());
        let opts = SyncOptions { replace_delete, confirm_all: false };
        // Bounded: a side that gives up leaves the other waiting on its wire.
        let both = async { tokio::join!(run_sender(&mut a, &src, files, 16 * 1024), run_receiver(&mut b, &out, opts)) };
        let (s, r) = tokio::time::timeout(std::time::Duration::from_secs(120), both).await.expect("the sync ends");
        // Steps are logged, warnings are displayed.
        let shown = [crate::commands::log::take_captured(), crate::commands::display::take_captured()].concat();
        let left = fs::read_dir(&root).unwrap().filter(|e| e.as_ref().unwrap().file_name() != "a.txt").count();
        (s.unwrap(), r.unwrap().1, a.deletes, shown, left)
    }

    fn lines_with(shown: &[String], text: &str) -> usize {
        shown.iter().filter(|l| l.contains(text)).count()
    }

    fn assert_several_frames_within_the_limit(deletes: &[usize]) {
        assert!(deletes.len() > 1, "one frame of {deletes:?}");
        assert!(deletes.iter().all(|n| *n <= crate::transfer::protocol::MAX_LIST_PAYLOAD), "{deletes:?}");
    }

    #[tokio::test]
    async fn a_long_prune_list_goes_in_several_frames_and_is_carried_out_in_full() {
        let (s, r, deletes, shown, left) = prune_2000(true, false).await;
        assert_several_frames_within_the_limit(&deletes);
        assert_eq!((left, s.deleted, r.deleted, s.kept, r.kept), (0, 2000, 2000, 0, 0));
        assert_eq!(lines_with(&shown, "Pruning 2000 stale file(s)"), 1, "said once, with the total");
        assert_eq!(lines_with(&shown, "Pruning "), 1);
    }

    #[tokio::test]
    async fn a_long_prune_list_without_replace_delete_keeps_every_file_and_says_so_once() {
        let (s, r, deletes, shown, left) = prune_2000(false, false).await;
        assert_several_frames_within_the_limit(&deletes);
        assert_eq!((left, s.deleted, r.deleted, s.kept, r.kept), (2000, 0, 0, 2000, 2000));
        assert_eq!(lines_with(&shown, "2000 stale file(s) kept"), 1);
        assert_eq!(lines_with(&shown, "stale file(s) kept"), 1);
    }

    #[tokio::test]
    async fn the_empty_source_guard_holds_over_every_frame_of_a_long_prune_list() {
        let (s, r, deletes, shown, left) = prune_2000(true, true).await;
        assert_several_frames_within_the_limit(&deletes);
        assert_eq!((left, s.deleted, r.deleted, r.kept), (2000, 0, 0, 2000));
        assert_eq!(lines_with(&shown, "Refusing to delete 2000 file(s)"), 1);
        assert_eq!(lines_with(&shown, "Refusing to delete"), 1);
    }

    /// A destination `out/proj` holding `k1.txt`, `k2.txt` and `k3.txt`, and the receiver for it.
    #[cfg(unix)]
    async fn hand_with_three(opts: SyncOptions) -> (tempfile::TempDir, PathBuf, Hand) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("out/proj");
        for name in ["k1.txt", "k2.txt", "k3.txt"] {
            write(&root.join(name), b"keep");
        }
        let hand = Hand::start(&tmp.path().join("out"), opts).await;
        (tmp, root, hand)
    }

    #[cfg(unix)]
    const PRUNE: SyncOptions = SyncOptions { replace_delete: true, confirm_all: true };

    #[cfg(unix)]
    #[tokio::test]
    async fn an_escaping_path_in_the_second_delete_frame_leaves_the_first_frame_unapplied() {
        let (_tmp, root, mut hand) = hand_with_three(PRUNE).await;
        hand.delete(&["k1.txt"]).await;
        hand.delete(&["k2.txt", "../escape"]).await;
        let err = hand.ended().await.unwrap_err();
        assert!(err.to_string().contains("unsafe path"), "{err}");
        assert_eq!(tree_of(&root).len(), 3, "nothing was pruned");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_connection_that_ends_after_a_delete_and_before_done_deletes_nothing() {
        let (_tmp, root, mut hand) = hand_with_three(PRUNE).await;
        hand.delete(&["k1.txt", "k2.txt"]).await;
        let Hand { a, recv, .. } = hand;
        drop(a);
        let err = tokio::time::timeout(std::time::Duration::from_secs(30), recv).await.unwrap().unwrap().unwrap_err();
        assert!(err.to_string().contains("loopback closed"), "{err}");
        assert_eq!(tree_of(&root).len(), 3, "nothing was pruned");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_abort_from_the_sender_after_a_delete_deletes_nothing() {
        let (_tmp, root, mut hand) = hand_with_three(PRUNE).await;
        hand.delete(&["k1.txt", "k2.txt"]).await;
        hand.a.send(&Frame::Control(ControlFrame::Abort { reason: "stopped".into() })).await.unwrap();
        let err = hand.ended().await.unwrap_err();
        assert!(err.to_string().contains("stopped"), "{err}");
        assert_eq!(tree_of(&root).len(), 3, "nothing was pruned");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_frames_add_up_each_listed_path_counts_once_and_others_are_never_deleted() {
        let _mode = crate::commands::log::hold_normal_mode();
        let (_tmp, root, mut hand) = hand_with_three(PRUNE).await;
        // A file written in this run is not one the receiver listed.
        assert!(is_ok_frame(&hand.file("new.txt", b"new").await));
        let _ = crate::commands::log::take_captured();
        hand.delete(&["k1.txt", "k2.txt"]).await;
        hand.delete(&["k2.txt", "new.txt", "ghost.txt"]).await;
        let (_, summary) = hand.finish().await.unwrap();
        assert_eq!((summary.deleted, summary.kept), (2, 0));
        assert!(root.join("new.txt").exists() && root.join("k3.txt").exists());
        assert!(!root.join("k1.txt").exists() && !root.join("k2.txt").exists());
        let shown = crate::commands::log::take_captured();
        assert_eq!(lines_with(&shown, "Pruning 2 stale file(s)"), 1, "{shown:?}");
        assert_eq!(lines_with(&shown, "Pruning "), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kept_counts_add_up_over_delete_frames_and_a_repeated_path_counts_once() {
        let _mode = crate::commands::log::hold_normal_mode();
        let (_tmp, root, mut hand) = hand_with_three(SyncOptions::default()).await;
        let _ = crate::commands::log::take_captured();
        hand.delete(&["k1.txt", "k2.txt"]).await;
        hand.delete(&["k2.txt", "k3.txt"]).await;
        hand.delete(&["k1.txt"]).await;
        let (_, summary) = hand.finish().await.unwrap();
        assert_eq!((summary.deleted, summary.kept), (0, 3));
        assert_eq!(tree_of(&root).len(), 3);
        let shown = crate::commands::log::take_captured();
        assert_eq!(lines_with(&shown, "3 stale file(s) kept"), 1, "{shown:?}");
        assert_eq!(lines_with(&shown, "stale file(s) kept"), 1);
    }

    /// `Delete [k1, k2]` and then the file `k1`, and the same the other way round: the file the
    /// sender just delivered stays, and only `k2` is pruned.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_written_in_this_run_is_never_pruned_whichever_frame_comes_first() {
        for delete_first in [true, false] {
            let (_tmp, root, mut hand) = hand_with_three(PRUNE).await;
            if delete_first {
                hand.delete(&["k1.txt", "k2.txt"]).await;
            }
            assert!(is_ok_frame(&hand.file("k1.txt", b"new").await));
            if !delete_first {
                hand.delete(&["k1.txt", "k2.txt"]).await;
            }
            let (_, summary) = hand.finish().await.unwrap();
            assert_eq!(fs::read(root.join("k1.txt")).ok().as_deref(), Some(&b"new"[..]), "delete first: {delete_first}");
            assert!(!root.join("k2.txt").exists());
            assert_eq!(summary.deleted, 1, "delete first: {delete_first}");
        }
    }

    // ── task 313: the real data channel ───────────────────────────────────

    /// 600 source files with 200-character names (300 already at the destination) and 700 stale
    /// ones: all three lists are far past one frame, the prune list past one message. Over a real `--sync --p2p` pair on this
    /// machine it completes, the trees match, every message fits a peer that names no limit, and
    /// no name, of any batch, is readable on the channel.
    #[tokio::test(flavor = "current_thread")]
    async fn a_p2p_sync_with_lists_past_one_message_completes_and_shows_no_name_on_the_channel() {
        use crate::fake_core::{joined, start, Script};
        use crate::webrtc::dc_tap;

        let tmp = tempfile::tempdir().unwrap();
        let (src, out) = (tmp.path().join("proj"), tmp.path().join("out"));
        let root = out.join("proj");
        let name = |tag: &str, i: usize| format!("{tag}-{i:04}-{}", "n".repeat(188));
        for i in 0..600 {
            let body = format!("body {i}");
            write(&src.join(name("CANARY", i)), body.as_bytes());
            if i < 300 {
                write(&root.join(name("CANARY", i)), body.as_bytes());
            }
        }
        // Over 131,043 bytes of stale names, so the prune list cannot go in one message.
        for i in 0..700 {
            write(&root.join(name("STALE", i)), b"old");
        }

        let core = start("k7m9xq", Script::new(|_| vec![joined()]).with_relay()).await;
        let (mut sender_log, mut recipient_log) = (|_: &str| {}, |_: &str| {});
        dc_tap::start();
        let sender = crate::commands::share::run(src.to_str().unwrap(), "secret", "p2p", "sync", Some(core.url.clone()), None, true, false, &mut sender_log);
        let recipient = async {
            while core.created.lock().unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let opts = crate::commands::get::ExtractOpts { no_extract: false, replace_delete: true, yes: false };
            let dest = Some(out.to_str().unwrap().to_owned());
            crate::commands::get::run("k7m-9xq", Some("secret".to_owned()), &mut String::new, dest, Some(core.url.clone()), false, opts, &mut recipient_log).await
        };
        let (sent, got) = tokio::time::timeout(std::time::Duration::from_secs(120), async { tokio::join!(sender, recipient) })
            .await
            .expect("the sync must finish: a hang is the failure");
        sent.expect("the sender finishes");
        got.expect("the recipient finishes");
        let frames = dc_tap::take();

        assert_eq!(scan_dest(&root).unwrap(), scan_dest(&src).unwrap(), "the trees match");
        assert!(frames.iter().filter(|(binary, _)| *binary).count() > 1000, "the tap saw the run");
        // The one message past 65,536 bytes is the full `Delete` frame; the rest of the prune list
        // and every other message fit a peer that names no limit.
        let long: Vec<usize> = frames.iter().map(|(_, bytes)| bytes.len()).filter(|n| *n > 65_536).collect();
        assert!(matches!(long[..], [n] if n > 130_000 && n <= 131_072), "{long:?}");
        for (_, bytes) in &frames {
            for needle in [&b"CANARY-"[..], &b"STALE-"[..], &b"nnnnnnnnnnnn"[..]] {
                assert!(!crate::crypto::contains_bytes(bytes, needle), "a name is readable on the channel");
            }
        }
    }

    // ── task 313, fix pass 1: a prune list that fits one message stays one frame ──

    /// Through the real `SenderWire` over a real channel: a list of exactly the channel's limit is
    /// one `Delete` frame and one message of 131,072 bytes; one byte more is two. Both finish.
    #[tokio::test(flavor = "current_thread")]
    async fn a_prune_list_that_fits_one_message_of_the_channel_is_one_frame_and_one_byte_more_is_two() {
        const PW: &str = "a password of its own";
        const LIMIT: usize = crate::transfer::protocol::MAX_DELETE_PAYLOAD_P2P;
        assert_eq!(LIMIT, 131_043);
        for (extra, frames) in [(0, 1), (1, 2)] {
            let (mut sender, mut receiver, mut s_seal, mut r_seal) = open_pair().await;
            let (s_meta, r_meta) = (s_seal.metadata(), r_seal.metadata());
            let (s_open, r_open) = (s_seal.unsealer_for(&r_meta, PW).unwrap(), r_seal.unsealer_for(&s_meta, PW).unwrap());
            let (_tx_s, mut sender_words) = unbounded_channel::<String>();
            let (_tx_r, mut recipient_words) = unbounded_channel::<String>();
            let mut on_data = || {};
            let s_wire = SenderWire { peer: &mut sender, sealer: s_seal, unsealer: s_open, core: CoreWatch::new(&mut sender_words) };
            let r_wire = ReceiverWire { peer: &mut receiver, sealer: r_seal, unsealer: r_open, on_data: &mut on_data, core: CoreWatch::new(&mut recipient_words) };
            crate::webrtc::dc_tap::start();
            let deletes = prune_over(s_wire, r_wire, LIMIT + extra).await;
            let largest = crate::webrtc::dc_tap::take().iter().map(|(_, bytes)| bytes.len()).max().unwrap();
            assert_eq!(deletes.len(), frames, "{deletes:?}");
            if extra == 0 {
                assert_eq!((deletes[0], largest), (LIMIT, 131_072));
            }
            assert!(largest <= 131_072, "{largest}");
        }
    }

    // ── task 315: `--replace-delete` never deletes the file it just wrote ──────────
    //
    // On a volume that ignores case (macOS, Windows) `readme.txt` and `Readme.txt` are one file.
    // On a volume that tells them apart a test makes the same situation with a hard link, after
    // the delivery; `ignores_case` asks the volume which of the two it is.

    const MIRROR: SyncOptions = SyncOptions { replace_delete: true, confirm_all: false };

    /// Whether the volume of `dir` takes two spellings of a name for one (asked, not assumed).
    fn ignores_case(dir: &Path) -> bool {
        fs::write(dir.join("CaseProbe"), b"x").unwrap();
        let same = dir.join("caseprobe").exists();
        fs::remove_file(dir.join("CaseProbe")).unwrap();
        same
    }

    /// After `delivered` arrived: `old`, the same name in another spelling, leads to the same file.
    #[cfg(unix)]
    fn one_file_under_both_spellings(root: &Path, delivered: &str, old: &str) {
        if !ignores_case(root) {
            fs::remove_file(root.join(old)).unwrap();
            fs::hard_link(root.join(delivered), root.join(old)).unwrap();
        }
    }

    /// The destination holds `old` (and each of `stale`); `new` is delivered, then `old` and
    /// `stale` are announced. Returns the root, the receiver's `Done` count and its summary.
    #[cfg(unix)]
    async fn renamed_in_case(old: &str, new: &str, stale: &[&str]) -> (tempfile::TempDir, PathBuf, u64, SyncSummary) {
        let (tmp, out, root, _outside) = receive_world();
        write(&root.join(old), b"old content");
        for name in stale {
            write(&root.join(name), b"stale");
        }
        let mut hand = Hand::start_listing(&out, MIRROR, &[new]).await;
        let reply = hand.file(new, b"new content").await;
        assert!(is_ok_frame(&reply), "{reply:?}");
        one_file_under_both_spellings(&root, new, old);
        hand.delete(&[&[old][..], stale].concat()).await;
        let (said, summary) = hand.finish_counting().await;
        (tmp, root, said, summary)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_renamed_only_in_case_is_not_deleted_as_its_old_spelling() {
        let (_tmp, root, said, summary) = renamed_in_case("readme.txt", "Readme.txt", &[]).await;
        assert_eq!((said, summary.deleted, summary.kept), (0, 0, 0));
        assert_eq!(fs::read(root.join("Readme.txt")).unwrap(), b"new content");
        assert_eq!(fs::read(root.join("readme.txt")).unwrap(), b"new content", "the kept name still leads to it");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_in_a_folder_renamed_only_in_case_is_not_deleted() {
        let (_tmp, root, said, summary) = renamed_in_case("docs/a.txt", "Docs/a.txt", &[]).await;
        assert_eq!((said, summary.deleted), (0, 0));
        assert_eq!(fs::read(root.join("Docs/a.txt")).unwrap(), b"new content");
        assert_eq!(fs::read(root.join("docs/a.txt")).unwrap(), b"new content");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_real_stale_file_after_the_kept_name_is_still_deleted_and_counted() {
        // `stale.txt` sorts after `readme.txt`: the prune goes on past the name it keeps.
        let (_tmp, root, said, summary) = renamed_in_case("readme.txt", "Readme.txt", &["stale.txt"]).await;
        assert_eq!((said, summary.deleted), (1, 1));
        assert!(!root.join("stale.txt").exists());
        assert_eq!(fs::read(root.join("Readme.txt")).unwrap(), b"new content");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_stale_hard_link_to_an_unchanged_file_is_still_deleted() {
        let (_tmp, out, root, _outside) = receive_world();
        write(&root.join("same.txt"), b"unchanged");
        fs::hard_link(root.join("same.txt"), root.join("stale-link.txt")).unwrap();
        let mut hand = Hand::start_listing(&out, MIRROR, &["same.txt", "other.txt"]).await;
        assert!(is_ok_frame(&hand.file("other.txt", b"new").await));
        hand.delete(&["stale-link.txt"]).await;
        let (said, summary) = hand.finish_counting().await;
        assert_eq!((said, summary.deleted), (1, 1), "only files delivered in this run are protected");
        assert!(!root.join("stale-link.txt").exists());
        assert_eq!(fs::read(root.join("same.txt")).unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_rejected_file_protects_nothing() {
        let (_tmp, out, root, _outside) = receive_world();
        write(&root.join("readme.txt"), b"old content");
        // One file under both spellings from the start, so the rejected name leads to the old one.
        if !ignores_case(&root) {
            fs::hard_link(root.join("readme.txt"), root.join("Readme.txt")).unwrap();
        }
        let mut hand = Hand::start_listing(&out, MIRROR, &["Readme.txt"]).await;
        let reply = hand.file_hashed("Readme.txt", b"new content", Some("not the hash")).await;
        assert!(matches!(reply, Frame::Control(ControlFrame::FileFail { .. })), "{reply:?}");
        hand.delete(&["readme.txt"]).await;
        let (said, summary) = hand.finish_counting().await;
        assert_eq!((said, summary.deleted), (1, 1), "today's rule: an announced, listed path is deleted");
        assert!(!root.join("readme.txt").exists());
    }

    #[tokio::test]
    async fn a_whole_sync_of_a_case_only_rename_ends_with_one_file_holding_the_source() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        let out = tmp.path().join("out");
        let root = sync_root_is(&out, &src);
        write(&src.join("Readme.txt"), b"new content");
        write(&root.join("readme.txt"), b"old content");
        let insensitive = ignores_case(tmp.path());

        let (s, r, _, _) = sync_once(&src, &out, MIRROR).await.unwrap();
        let deleted = u64::from(!insensitive);
        assert_eq!((r.deleted, s.deleted), (deleted, deleted), "only a distinct old file is deleted");
        // The sender counts what it announced and the receiver did not delete.
        assert_eq!((r.kept, s.kept), (0, 1 - deleted));
        let names: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert_eq!(fs::read(root.join(&names[0])).unwrap(), b"new content");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_kept_name_is_said_once_in_verbose_output_and_shown_escaped() {
        let _ = printed_events();
        let (_tmp, _root, said, _) = renamed_in_case("re\u{202e}adme.txt", "Re\u{202e}adme.txt", &["stale.txt"]).await;
        assert_eq!(said, 1);
        let text = printed_events();
        assert_eq!(text.matches("not deleting ").count(), 1, "{text}");
        assert!(text.contains("not deleting re\\u{202e}adme.txt: it is the file just received, under another spelling"), "{text}");
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(!text.contains("deleted re"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn the_zip_prune_checks_the_identity_again_at_the_deletion() {
        // The stale name is given to a written file between the scan and the deletion.
        let (_tmp, _out, root, _outside) = receive_world();
        write(&root.join("new.txt"), b"written");
        write(&root.join("stale.txt"), b"stale");
        let ids: BTreeSet<_> = [crate::archive::file_id(&fs::File::open(root.join("new.txt")).unwrap()).unwrap()].into();
        let kept: BTreeSet<String> = ["new.txt".to_string()].into();
        let (from, to) = (root.join("new.txt"), root.join("stale.txt"));
        let at = to.clone();
        let mut stats = 0;
        // The first `stat` of the name is the scan's, the second the deletion's.
        let _hook = crate::safe_dir::on_race(move |op, shown| {
            if op == "stat" && shown == at {
                stats += 1;
                if stats == 2 {
                    fs::remove_file(&to).unwrap();
                    fs::hard_link(&from, &to).unwrap();
                }
            }
            Ok(())
        });
        let dir = Dir::open_root(&root).unwrap();
        assert_eq!(prune_extras_in(&dir, &kept, &ids).unwrap(), 0);
        assert_eq!(fs::read(root.join("stale.txt")).unwrap(), b"written");
    }

    // ── task 315 fix pass 1: a volume without stable file ids (exFAT) ──────────
    //
    // There each spelling of a name may have its own identity, so the guard asks the folder too:
    // two files are two entries in the listing. Each test asks the volume whether two spellings
    // are one file, so it is right on any of them.

    /// Whether the volume takes `a` and `b` for one file (asked in a scratch folder under `dir`).
    fn one_file(dir: &Path, a: &str, b: &str) -> bool {
        let probe = dir.join("spelling-probe");
        fs::create_dir(&probe).unwrap();
        fs::write(probe.join(a), b"x").unwrap();
        let same = probe.join(b).exists();
        fs::remove_dir_all(&probe).unwrap();
        same
    }

    /// The `--zip` prune of `root` with `delivered` kept and no identity to go by: every other
    /// file is announced. Returns how many it deleted.
    #[cfg(unix)]
    fn prune_without_ids(root: &Path, delivered: &[&str]) -> usize {
        let kept = delivered.iter().map(|p| p.to_string()).collect();
        prune_extras_in(&Dir::open_root(root).unwrap(), &kept, &BTreeSet::new()).unwrap()
    }

    /// The folder holds `old` alone and `new` was delivered: `old` is kept and said. Then, where
    /// the volume tells them apart and holds both, only `old` goes.
    #[cfg(unix)]
    fn kept_alone_and_deleted_beside(old: &str, new: &str) {
        let (_tmp, _out, root, _outside) = receive_world();
        write(&root.join(old), b"old");
        let _ = printed_events();
        assert_eq!(prune_without_ids(&root, &[new]), 0, "{old}: one file under this name");
        let text = printed_events();
        assert!(text.contains(&format!("not deleting {old}: it is the file just received, under another spelling")), "{text}");
        assert_eq!(fs::read(root.join(old)).unwrap(), b"old");
        let top = |p: &str| p.split('/').next().unwrap().to_string();
        if !one_file(&root, &top(old), &top(new)) {
            write(&root.join(new), b"new");
            assert_eq!(prune_without_ids(&root, &[new]), 1, "{old}: two files");
            assert!(!root.join(old).exists(), "{old}");
            assert_eq!(fs::read(root.join(new)).unwrap(), b"new");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_name_the_folder_lists_once_is_kept_and_a_second_file_beside_it_is_deleted() {
        kept_alone_and_deleted_beside("readme.txt", "Readme.txt");
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_renamed_in_case_is_compared_where_the_names_differ() {
        kept_alone_and_deleted_beside("docs/a.txt", "Docs/a.txt");
    }

    #[cfg(unix)]
    #[test]
    fn letters_outside_ascii_are_compared_as_volumes_do_by_upper_case() {
        kept_alone_and_deleted_beside("đọc.txt", "Đọc.txt");
        // `ſ` (U+017F) and `s` share one upper case and have two lower cases.
        kept_alone_and_deleted_beside("\u{17f}et.txt", "set.txt");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_delivered_file_whose_old_spelling_has_another_identity_is_not_deleted() {
        let (_tmp, out, root, _outside) = receive_world();
        write(&root.join("readme.txt"), b"old content");
        let mut hand = Hand::start_listing(&out, MIRROR, &["Readme.txt"]).await;
        assert!(is_ok_frame(&hand.file("Readme.txt", b"new content").await));
        // As on exFAT: the folder holds the old spelling, and its identity is not the one that
        // was read at delivery.
        write(&root.join("spare"), b"new content");
        if !ignores_case(&root) {
            fs::remove_file(root.join("Readme.txt")).unwrap();
        }
        fs::remove_file(root.join("readme.txt")).unwrap();
        fs::rename(root.join("spare"), root.join("readme.txt")).unwrap();
        hand.delete(&["readme.txt"]).await;
        let (said, summary) = hand.finish_counting().await;
        assert_eq!((said, summary.deleted), (0, 0));
        assert_eq!(fs::read(root.join("readme.txt")).unwrap(), b"new content");
    }

    /// Counts the listings of each of `folders` while the value lives.
    #[cfg(unix)]
    fn count_lists(folders: &[PathBuf]) -> (crate::safe_dir::RaceGuard, std::rc::Rc<std::cell::RefCell<Vec<usize>>>) {
        let counts = std::rc::Rc::new(std::cell::RefCell::new(vec![0; folders.len()]));
        let (seen, folders) = (counts.clone(), folders.to_vec());
        let guard = crate::safe_dir::on_race(move |op, shown| {
            if let Some(at) = folders.iter().position(|f| op == "list" && shown == f) {
                seen.borrow_mut()[at] += 1;
            }
            Ok(())
        });
        (guard, counts)
    }

    #[cfg(unix)]
    #[test]
    fn many_names_renamed_in_one_folder_do_not_list_it_again_for_every_name() {
        let (_tmp, _out, root, _outside) = receive_world();
        let new: Vec<String> = (0..300).map(|i| format!("sub/p{i:03}.jpg")).collect();
        let telling = !one_file(&root, "a.JPG", "a.jpg");
        for name in &new {
            write(&root.join(name.replace(".jpg", ".JPG")), b"old");
            if telling {
                write(&root.join(name), b"new");
            }
        }
        let (_hook, lists) = count_lists(&[root.join("sub")]);
        let deleted = prune_without_ids(&root, &new.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(deleted, if telling { 300 } else { 0 });
        // One listing by the scan, one by the prune.
        assert!(lists.borrow()[0] <= 2, "{:?}", lists.borrow());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_and_its_names_both_renamed_are_each_listed_once() {
        // The names differ at two levels, so the two folders are asked about in turn.
        let (_tmp, _out, root, _outside) = receive_world();
        let new: Vec<String> = (0..20).map(|i| format!("Docs/p{i:02}.jpg")).collect();
        for i in 0..20 {
            write(&root.join(format!("docs/p{i:02}.JPG")), b"old");
        }
        let (_hook, lists) = count_lists(&[root.clone(), root.join("docs")]);
        assert_eq!(prune_without_ids(&root, &new.iter().map(String::as_str).collect::<Vec<_>>()), 0);
        assert!(lists.borrow().iter().all(|n| *n <= 2), "{:?}", lists.borrow());
    }

    #[cfg(unix)]
    #[test]
    fn a_listing_kept_for_one_folder_is_not_used_for_the_next() {
        let (_tmp, _out, root, _outside) = receive_world();
        if one_file(&root, "p.txt", "P.txt") {
            return; // Two spellings cannot lie side by side here.
        }
        // `a` holds both spellings; `b` holds only the old one.
        for f in ["a/p.txt", "a/P.txt", "b/p.txt"] {
            write(&root.join(f), b"x");
        }
        assert_eq!(prune_without_ids(&root, &["a/P.txt", "b/P.txt"]), 1);
        assert!(!root.join("a/p.txt").exists());
        assert!(root.join("b/p.txt").exists(), "the only file of its name in b");
    }

    #[cfg(unix)]
    #[test]
    fn a_listing_that_fails_deletes_nothing_and_says_so() {
        let (_tmp, _out, root, _outside) = receive_world();
        write(&root.join("readme.txt"), b"old");
        let at = root.clone();
        let mut lists = 0;
        // The first listing of the root is the scan's, the second the prune's.
        let _hook = crate::safe_dir::on_race(move |op, shown| {
            if op == "list" && shown == at {
                lists += 1;
                if lists == 2 {
                    return Err(std::io::Error::other("injected"));
                }
            }
            Ok(())
        });
        let _ = crate::commands::display::take_captured();
        assert_eq!(prune_without_ids(&root, &["Readme.txt"]), 0);
        let shown = crate::commands::display::take_captured().join("\n");
        assert!(shown.contains(&format!("Cannot delete \"{}\": injected", root.join("readme.txt").display())), "{shown}");
        assert!(root.join("readme.txt").exists());
    }
}

/// What the prune boundary tests of both wires share.
#[cfg(test)]
pub(crate) mod prune_fixture {
    use super::*;

    /// A wire that notes the encoded payload size of every `Delete` frame it sends.
    pub(crate) struct DeleteTap<W> {
        pub inner: W,
        pub deletes: Vec<usize>,
    }

    impl<W: Wire> Wire for DeleteTap<W> {
        async fn send(&mut self, frame: &Frame) -> Result<()> {
            if let Frame::Control(ControlFrame::Delete { .. }) = frame {
                self.deletes.push(encode_frame(frame)?.len() - crate::transfer::protocol::FRAME_HEADER_LEN);
            }
            self.inner.send(frame).await
        }
        async fn recv(&mut self) -> Result<Frame> {
            self.inner.recv().await
        }
        fn max_delete_payload(&self) -> usize {
            self.inner.max_delete_payload()
        }
    }

    /// File names (200 to 255 bytes, sorted) whose one `Delete` frame has a payload of `len` bytes.
    fn names_filling_a_delete(len: usize) -> Vec<String> {
        let envelope = serde_json::to_vec(&ControlFrame::Delete { paths: Vec::new() }).unwrap().len();
        // Each name costs itself, two quotes and a comma; the first has no comma.
        let room = len - envelope + 1;
        let (count, mut spare) = (room / 203, room % 203);
        (0..count)
            .map(|i| {
                let extra = spare.min(55);
                spare -= extra;
                format!("{i:05}{}", "s".repeat(195 + extra))
            })
            .collect()
    }

    /// Sync a one-file source over these two wires, with `--replace-delete`, onto a destination whose
    /// stale names make a prune list of `payload` bytes. Every stale file must be gone and both sides
    /// must count them all. Returns the `Delete` payload sizes.
    pub(crate) async fn prune_over(sender: impl Wire, mut receiver: impl Wire, payload: usize) -> Vec<usize> {
        let tmp = tempfile::tempdir().unwrap();
        let (src, out) = (tmp.path().join("proj"), tmp.path().join("out"));
        let root = out.join("proj");
        for dir in [&src, &root] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        let names = names_filling_a_delete(payload);
        for name in &names {
            fs::write(root.join(name), b"old").unwrap();
        }
        let mut sender = DeleteTap { inner: sender, deletes: Vec::new() };
        let (files, _) = scan_source(&src, &[]).unwrap();
        let opts = SyncOptions { replace_delete: true, confirm_all: false };
        let both = async { tokio::join!(run_sender(&mut sender, &src, files, 16 * 1024), run_receiver(&mut receiver, &out, opts)) };
        let (s, r) = tokio::time::timeout(std::time::Duration::from_secs(60), both).await.expect("the sync ends");
        assert_eq!((s.unwrap().deleted, r.unwrap().1.deleted), (names.len() as u64, names.len() as u64));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "only the synced file is left");
        sender.deletes
    }
}
