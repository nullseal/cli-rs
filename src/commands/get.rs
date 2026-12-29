use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::api::ApiClient;
use crate::crypto::sha256_bytes;
use crate::transfer::engine::{escape_name, escape_path, received_file_path, received_folder_root, NameRefusal};
use crate::transfer::protocol::TransferError;
use crate::webrtc::{ReceiverPeer, SessionMode};
use nullseal_p2p_control::control::{P2PControl, Role};
use nullseal_p2p_control::transport::SocketIoTransport;
use nullseal_socketio::transport::TungsteniteWs;

const MIN_PASSWORD_LEN: usize = 3;

fn server_url(server: Option<&str>) -> Result<String> {
    server
        .map(str::to_owned)
        .or_else(|| std::env::var("CLI_APPS_CORE_URL").ok())
        .or_else(|| option_env!("CLI_APPS_CORE_URL").map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("CLI_APPS_CORE_URL environment variable is not set"))
}

// ── URL parsing ───────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
pub enum ParsedUrl {
    Server { id: String },
    P2p { id: String },
    /// `/sync/<id>` — a folder sync (task 057 mints these; task 058 routes them).
    /// The prefix is only a routing hint: the sender's hello frame is
    /// authoritative and a mismatch is reported, never guessed (spec §3a).
    Sync { id: String },
    BareId { id: String },
}

pub fn parse_share_url(input: &str) -> ParsedUrl {
    // Only parse as URL if it starts with http
    if input.starts_with("http://") || input.starts_with("https://") {
        if let Ok(url) = url::Url::parse(input) {
            let parts: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
            match parts.as_slice() {
                ["p2p", id] => return ParsedUrl::P2p { id: id.to_string() },
                ["sync", id] => return ParsedUrl::Sync { id: id.to_string() },
                ["s", id] => return ParsedUrl::Server { id: id.to_string() },
                _ => {}
            }
        }
    }
    // Support "p2p/ID", "sync/ID" and "s/ID" prefix without full URL
    if let Some(id) = input.strip_prefix("p2p/") {
        if !id.is_empty() {
            return ParsedUrl::P2p { id: id.to_owned() };
        }
    }
    if let Some(id) = input.strip_prefix("sync/") {
        if !id.is_empty() {
            return ParsedUrl::Sync { id: id.to_owned() };
        }
    }
    if let Some(id) = input.strip_prefix("s/") {
        if !id.is_empty() {
            return ParsedUrl::Server { id: id.to_owned() };
        }
    }
    ParsedUrl::BareId { id: input.to_owned() }
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Options controlling how a received *folder* is handled (task 051 zip shares,
/// task 058 direct syncs). Plain files and plain user-sent `.zip`s only see
/// `no_extract`, and that only applies to marked folder shares.
#[derive(Clone, Copy, Default)]
pub struct ExtractOpts {
    /// Keep the received archive as `<folder>.zip`, skip auto-extraction.
    /// **Silently ignored** on a direct (`--sync`) transfer — there is no
    /// archive, and scripts may pass it across both share kinds (spec §3).
    pub no_extract: bool,
    /// `--replace-delete`: overwrite same-name files AND delete destination
    /// files the sender does not have. Applies to both folder modes; on a zip
    /// share it runs after extraction.
    pub replace_delete: bool,
    /// `--yes`: bypass the empty-source fat-finger guard for the prune.
    pub yes: bool,
}

impl ExtractOpts {
    fn sync_options(&self) -> super::sync_flow::SyncOptions {
        super::sync_flow::SyncOptions {
            replace_delete: self.replace_delete,
            confirm_all: self.yes,
        }
    }
}

/// Task 234: an opener counts UTF-8 bytes (what key derivation sees), never scalar values.
/// The password for this run: the one given with `-p`, or `ask`'s answer. Either
/// way it must be long enough. `ask` is only called when nothing was given, so a
/// flow that needs no password (a wait is running, the share is missing) never
/// prompts.
fn resolve_password(given: Option<&str>, ask: &mut dyn FnMut() -> String) -> Result<String> {
    let password = match given {
        Some(password) => password.to_owned(),
        None => ask(),
    };
    if password.len() < MIN_PASSWORD_LEN {
        bail!("Password must be at least {MIN_PASSWORD_LEN} characters.");
    }
    Ok(password)
}

/// What `get` does when it needs a password and none was given: in pipe mode
/// there is no prompt, so an empty string (which the length check refuses);
/// otherwise the prompt's answer. The prompt is not called in pipe mode.
pub fn ask_for_password(pipe_mode: bool, prompt: &mut dyn FnMut() -> String) -> String {
    if pipe_mode {
        String::new()
    } else {
        prompt()
    }
}

/// `get <url or id>`. `password` is what the user gave with `-p` (if anything) and
/// `ask` is how to ask for one: an upload share is looked up first (task 120), so
/// a missing share or a running wait is reported without ever asking.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    url_or_id: impl Into<String>,
    password: Option<String>,
    ask: &mut dyn FnMut() -> String,
    output_dir: Option<String>,
    server: Option<String>,
    relay_only: bool,
    extract_opts: ExtractOpts,
    log: &mut dyn FnMut(&str),
) -> Result<()> {
    let url_or_id = url_or_id.into();

    // A password given up front is checked before anything else happens.
    if let Some(given) = password.as_deref() {
        resolve_password(Some(given), ask)?;
    }

    // Where the argument goes (pure: `get_route::route`), then dispatch. A code
    // of a length no share or session has is refused here, with no request.
    let route = crate::get_route::route(parse_share_url(&url_or_id)).map_err(|e| anyhow::anyhow!(e))?;
    // Task 296: `-o` is made and checked before the first request (a one-time share is
    // used up by the request that delivers it), whatever the payload turns out to be.
    super::prepare_output_dir(output_dir.as_deref())?;
    match route {
        crate::get_route::Route::Server(id) => {
            run_server(&id, password, ask, output_dir.as_deref(), server.as_deref(), extract_opts, log).await
        }
        crate::get_route::Route::P2p { id, expect_sync } => {
            let password = resolve_password(password.as_deref(), ask)?;
            run_p2p(&id, &password, output_dir.as_deref(), server.as_deref(), relay_only, extract_opts, expect_sync, log).await
        }
    }
}

/// Task 144, 160: where a received name may land, decided before anything touches
/// the disk (no I/O). `Ok((target, extract_into))`: the file's path under `dir`,
/// and for a folder share that will be extracted the folder it extracts into. A
/// name that is not one plain, portable name is refused, never trimmed to something
/// that would pass; the refusal carries the reason the sender is told.
///
/// A share is a *folder share* only when the sender marked it with
/// `archive::FOLDER_MIME` in `FileMetadata.mimeType` — a plain user-sent `.zip`
/// (CLI sends `application/octet-stream`, web sends the browser MIME) is saved
/// as-is, never extracted.
fn vet_received_name(
    filename: &str,
    mime_type: &str,
    dir: &Path,
    opts: ExtractOpts,
) -> std::result::Result<(PathBuf, Option<PathBuf>), NameRefusal> {
    let is_folder_share =
        mime_type == crate::archive::FOLDER_MIME && filename.to_lowercase().ends_with(".zip");
    let refuse = |e: TransferError| NameRefusal::new(filename, &e);
    let target = received_file_path(dir, filename).map_err(refuse)?;
    let extract_into = if is_folder_share && !opts.no_extract {
        Some(received_folder_root(dir, filename).map_err(refuse)?)
    } else {
        None
    };
    Ok((target, extract_into))
}

/// The name check for a whole received payload, as soon as its details are known
/// (the first frame, before any chunk): only a `file` payload has a name. The
/// recipient of a P2P or `--local` transfer runs it first and, when it refuses,
/// tells the sender (task 160) instead of downloading what it will not save.
fn vet_payload(
    content_type: &str,
    file_metadata: Option<&serde_json::Value>,
    dir: &str,
    opts: ExtractOpts,
) -> std::result::Result<(), NameRefusal> {
    let (true, Some(fm)) = (content_type == "file", file_metadata) else {
        return Ok(());
    };
    let (filename, mime) = (fm["filename"].as_str().unwrap_or("received_file"), fm["mimeType"].as_str().unwrap_or(""));
    vet_received_name(filename, mime, Path::new(dir), opts).map(|_| ())
}

/// Save a received `file`-type payload to `dir`, auto-extracting folder shares.
///
/// On successful extraction the archive is deleted; on a refused/failed
/// extraction the archive is kept and named in the error.
fn save_received_file(
    decrypted: &[u8],
    filename: &str,
    mime_type: &str,
    dir: &str,
    opts: ExtractOpts,
) -> Result<()> {
    // Task 144: the name comes from the other side. Decide where it may land
    // before anything touches the disk.
    let (target, extract_into) = vet_received_name(filename, mime_type, Path::new(dir), opts)?;

    let filepath = super::deduplicate_path(target)?;
    super::confirm_unsafe_file(filename)?;
    write_new_file(&filepath, decrypted, filename)?;
    #[cfg(test)]
    let _ = crate::safe_dir::fire("saved", &filepath);

    let Some(dest) = extract_into else {
        super::log::step(&format!("Saved: {}", escape_path(&filepath)));
        return Ok(());
    };

    // Destination keeps the sender's folder name: `<folder>.zip` → `./<folder>/`.
    // A populated destination is merge-overwritten silently (task 058, spec §3).
    match crate::archive::extract_slice(decrypted, &filepath, &dest) {
        Ok(summary) => {
            for link in &summary.skipped_symlinks {
                super::display::warn(&format!("Skipping symlink in archive: {}", escape_path(link)));
            }
            std::fs::remove_file(&filepath)?;
            // `--replace-delete` also mirrors deletions on a zip share: after
            // extraction, remove destination files the archive did not contain.
            let deleted = if opts.replace_delete {
                super::sync_flow::prune_extras_in(&summary.root, &summary.written, &summary.written_ids)?
            } else {
                0
            };
            super::log::step(&format!(
                "Extracted into {} — {} file(s) written, {deleted} deleted",
                escape_path(&dest),
                summary.file_count,
            ));
            Ok(())
        }
        Err(e) => Err(anyhow::anyhow!(
            "{e}\nThe received archive was kept at \"{}\" (extract it manually, or re-run with --no-extract to keep the zip).",
            escape_path(&filepath)
        )),
    }
}

/// Write a received file to `path`, which must not exist yet.
///
/// `create_new` refuses any existing entry, a symlink included (a dangling one
/// too, which `exists()` reports as absent): a link already sitting in `-o`
/// is never followed to a place outside it. It also closes the gap between
/// `deduplicate_path`'s check and the write. This is the only place in this file
/// where a received file's bytes are written.
fn write_new_file(path: &Path, bytes: &[u8], name: &str) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!(
                "Refused to save the received file \"{}\": something is already at the place it would be saved (a link, or a file that appeared there). Nothing was written.",
                escape_name(name)
            )
        } else {
            anyhow::Error::from(e)
        }
    })?;
    file.write_all(bytes)?;
    Ok(())
}

/// The metadata frame the sender sends for a direct folder sync (task 058).
/// Detected by `contentType == "sync"`; the sync protocol's own hello frame
/// inside the channel is what finally decides the mode (spec §3a).
const SYNC_CONTENT_TYPE: &str = "sync";

/// How long a recipient that refused a name waits, after queuing the sealed
/// refusal, for its event loop to flush it and close (task 160).
const REFUSAL_FLUSH_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a recipient that confirmed the payload keeps its DataChannel open for the sender to close
/// it (task 166): the sender closes it on seeing the confirmation, which tells the recipient that
/// the frame arrived. Closing at once could lose the last frame.
const CONFIRMED_HOLD: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(test)]
thread_local! {
    /// Test seam (task 166): how long the current thread's online recipient's save takes (the save runs
    /// on a blocking thread, so it is read here and moved into it).
    static SAVE_PAUSE: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
}

/// The verbose line of a confirmation that could not be put on the channel (task 166 review).
fn say_if_the_confirmation_was_not_sent(sent: Result<()>) {
    if let Err(e) = sent {
        super::log::event(&format!("could not send the confirmation: {e}"));
    }
}

/// Test-only record of the recipient's hold (task 166): when the confirmation was sent and when the
/// recipient closed its channel, so a test can see that the channel stayed usable for the sender
/// in between (a recipient that closed at once would show no gap).
#[cfg(test)]
pub(crate) mod hold_seen {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    thread_local! {
        static SEEN: Cell<(Option<Instant>, Option<Instant>)> = const { Cell::new((None, None)) };
    }

    pub(crate) fn confirmed() {
        crate::clipboard::fake::note("confirmed");
        SEEN.with(|s| s.set((Some(Instant::now()), None)));
    }

    pub(crate) fn closing() {
        SEEN.with(|s| s.set((s.get().0, Some(Instant::now()))));
    }

    /// How long the channel was held between the confirmation and the close, and forget it.
    pub(crate) fn take() -> Option<Duration> {
        SEEN.with(|s| match s.replace((None, None)) {
            (Some(confirmed), Some(closed)) => Some(closed.duration_since(confirmed)),
            _ => None,
        })
    }
}

/// Dropped, it restores the production save time.
#[cfg(test)]
pub(crate) struct SavePauseGuard;

/// Test seam (task 166): make the current thread's online recipient's save take `pause` longer.
#[cfg(test)]
pub(crate) fn save_pause_for_test(pause: Option<std::time::Duration>) -> SavePauseGuard {
    SAVE_PAUSE.with(|p| p.set(pause));
    SavePauseGuard
}

#[cfg(test)]
impl Drop for SavePauseGuard {
    fn drop(&mut self) {
        SAVE_PAUSE.with(|p| p.set(None));
    }
}

/// The decrypted content does not hash to the `contentChecksum` in the sender's first
/// frame (task 163). Final, like the web recipient's (task 162): the sender counted the
/// transfer as done once it had sent everything, so a retry cannot succeed. Nothing is
/// written, there is no retry, and the command ends with this sentence.
#[derive(Debug, PartialEq, Eq)]
struct ChecksumMismatch;

impl std::fmt::Display for ChecksumMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "The received content did not match the sender's checksum, so nothing was saved. \
             Ask the sender to share again.",
        )
    }
}

impl std::error::Error for ChecksumMismatch {}

/// Check the fully assembled content against the checksum of the first frame. A frame
/// without one (an empty string) is not checked. The hash is of the whole buffer, so it
/// is resume-safe: chunks re-sent on a reconnect are never counted twice. (Bug 024-B)
fn verify_checksum(expected: &str, content: &[u8]) -> std::result::Result<(), ChecksumMismatch> {
    if expected.is_empty() || sha256_bytes(content) == expected {
        Ok(())
    } else {
        Err(ChecksumMismatch)
    }
}

/// Core ended the session while the single payload was arriving (task 185): a code
/// `answers::ends_a_live_transfer` accepts (`session_deleted`, `evicted`, `invalid_payload`,
/// `session_unavailable`). The session is
/// gone, so no retry or re-join can follow: the command ends with core's sentence.
#[derive(Debug, PartialEq, Eq)]
struct CoreEnded(String);

impl std::fmt::Display for CoreEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CoreEnded {}

/// Sentinel error used to hand a live DataChannel over from the single-payload
/// receive loop to the sync receiver: the metadata frame is only seen deep inside
/// that loop, so it returns this marker and the caller takes over.
const SYNC_HANDOVER: &str = "__nullseal_sync_handover__";

/// Receiver half of the in-channel sync handshake, then the whole sync run.
///
/// `sender_meta` is the sender's stream metadata (from its `metadata` frame); we
/// answer with our own so each direction has its own keyed stream.
async fn receive_sync(
    receiver: &mut crate::webrtc::ReceiverPeer,
    core_errors: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    password: &str,
    output_dir: Option<&str>,
    sender_meta: &crate::crypto::StreamEncryptionMetadata,
    opts: ExtractOpts,
    on_data: &mut dyn FnMut(),
) -> Result<()> {
    use super::sync_flow::{CoreWatch, ReceiverWire, Sealer};

    let mut sealer = Sealer::new(password);
    receiver
        .send_frame(
            super::sync_flow::sync_answer_frame(&sealer.metadata()),
        )
        .await?;

    // (`unsealer_for` also binds the sender's hello: this side's first sealed frame echoes it.)
    let unsealer = sealer.unsealer_for(sender_meta, password)?;
    let mut wire = ReceiverWire { peer: receiver, sealer, unsealer, on_data, core: CoreWatch::new(core_errors) };
    run_sync_receive(&mut wire, output_dir, opts).await
}

/// The transport-independent half of a sync receive: run the engine loop, then
/// print the run summary. Shared by the WebRTC receiver (`--p2p`) and the LAN
/// TCP receiver (`--local`, task 062) so both report identically.
async fn run_sync_receive<W: super::sync_flow::Wire>(
    wire: &mut W,
    output_dir: Option<&str>,
    opts: ExtractOpts,
) -> Result<()> {
    if opts.no_extract {
        // Meaningless rather than wrong: scripts may pass it unconditionally.
        super::log::event("--no-extract ignored: a direct sync has no archive");
    }
    // `-o` is only the *parent*: the sender names the folder it is sharing and the
    // whole run is scoped to `<output_dir>/<folder>` (task 064). Nothing outside
    // that root is read, written or deleted — which is what keeps a bare
    // `get <sync-link>` from scanning (or, with --replace-delete, pruning) the
    // entire current directory.
    let base = PathBuf::from(output_dir.unwrap_or("."));
    let (root, summary) = super::sync_flow::run_receiver(wire, &base, opts.sync_options()).await?;
    super::log::blank();
    super::display::status(&super::sync_flow::format_receiver_summary(&root, &summary));
    Ok(())
}

// ── Server mode ───────────────────────────────────────────────────────────────

/// An upload share: look it up (`access`), ask for the password only if there is
/// one to try, then `open` with the proof.
async fn run_server(
    share_id: &str,
    given_password: Option<String>,
    ask: &mut dyn FnMut() -> String,
    output_dir: Option<&str>,
    server: Option<&str>,
    extract_opts: ExtractOpts,
    log: &mut dyn FnMut(&str),
) -> Result<()> {
    let client = ApiClient::new(server_url(server)?);

    // Task 120: the share is looked up before any password is asked for.
    super::log::event(&format!("looking up share {share_id}"));
    let access = client.get_share_access(share_id).await.map_err(super::get_share::call_error)?;
    let opened = super::get_share::open(&client, share_id, &access.proof_metadata, access.retry_after_secs, &mut || {
        resolve_password(given_password.as_deref(), ask)
    })
    .await?;
    deliver(&opened.content, &opened.kind, share_id, output_dir, extract_opts, log)
}

/// What a decrypted share becomes: a saved file (a folder archive is extracted; a web clip is one
/// cleaned `.html` file), or text printed through `log`.
///
/// Task 165: `kind` is what the sender sealed, never what the server reported, so
/// the name rules, the folder decision, the extraction and `--replace-delete` run
/// on sealed values.
fn deliver(
    decrypted: &[u8],
    kind: &crate::envelope::Kind,
    share_id: &str,
    output_dir: Option<&str>,
    extract_opts: ExtractOpts,
    log: &mut dyn FnMut(&str),
) -> Result<()> {
    use crate::envelope::Kind;
    let (page, page_name);
    let (bytes, filename, mime_type) = match kind {
        Kind::File { filename, mime_type } => (decrypted, filename.as_str(), mime_type.as_str()),
        // Task 364: the name is made from the share ID, never from the clip.
        Kind::Html => {
            let clip = crate::clip::read(decrypted)?;
            // Sizes and a count only: nothing of the clip is ever printed.
            super::log::event(&format!(
                "web clip: {} of HTML, {} image(s) of {}",
                super::format_size(clip.fragment.len()),
                clip.images.len(),
                super::format_size(clip.images.iter().map(|image| image.len()).sum()),
            ));
            page = crate::clip::document(&clip)?;
            page_name = format!("nullseal-{share_id}.html");
            (page.as_bytes(), page_name.as_str(), "text/html")
        }
        Kind::Text | Kind::Password => {
            log(std::str::from_utf8(decrypted).unwrap_or("(binary data)"));
            return Ok(());
        }
    };
    save_received_file(bytes, filename, mime_type, output_dir.unwrap_or("."), extract_opts)
}

// ── P2P mode ──────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn run_p2p(
    session_id: &str,
    password: &str,
    output_dir: Option<&str>,
    server: Option<&str>,
    relay_only: bool,
    extract_opts: ExtractOpts,
    // What the link said: `Some(true)` for a `/sync/<id>` one, `Some(false)` for a
    // `/p2p/<id>` one, `None` for a bare typed code (no expectation). Only used
    // to report a link-vs-hello mismatch — the sender's declaration always wins.
    expect_sync: Option<bool>,
    log: &mut dyn FnMut(&str),
) -> Result<()> {
    let base = server_url(server)?;
    let client = ApiClient::new(&base);

    // 1. Check session status
    super::log::event(&format!("joining session {session_id} as recipient"));
    let session = client.get_p2p_session(session_id).await.map_err(crate::answers::lookup_error)?;
    if session.status == "expired" {
        bail!("Session is expired or unavailable.");
    }
    // A finished/completed/deleted session is terminal: the one-shot transfer is
    // over, so refuse to join (otherwise the receiver hangs at "Waiting for
    // sender…"). Belt-and-suspenders — the server also reports a finished session
    // as unavailable (404) from GET /p2p/sessions/:id. (Task 031)
    if matches!(session.status.as_str(), "finished" | "completed" | "deleted") {
        bail!("Session is no longer available.");
    }

    // 2. Verify password: the proof is derived from the session's own salt and
    //    iteration count (task 156). Its fence runs first, so parameters this
    //    build refuses end here as an error, never as a wrong-password answer and
    //    with no verify request.
    super::log::event("verifying password");
    let proof = crate::share_proof::derive_share_proof(password, &session.proof_metadata)?;
    client
        .verify_p2p_session(session_id, &proof)
        .await
        .map_err(|e| anyhow::anyhow!(crate::answers::verify_error_message(e)))?;

    // The first wait for the sender ends at the session's expiry (task 163).
    let expiry_at = super::p2p_stages::session_deadline(&session.expires_at, session.core_date.as_deref());

    // 3. Fetch ICE servers
    let ice_servers = client.get_ice_servers().await.unwrap_or_default();

    // 4. Connect socket as recipient
    let ws_url = TungsteniteWs::build_url(&base)?;
    super::log::event(&format!("connecting to {ws_url}"));
    let ws = TungsteniteWs::connect(&ws_url).await?;
    let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;
    super::log::event("connected (socket)");
    let mut control = P2PControl::new(transport, evts);
    control.join(session_id, "recipient", Some(&proof))?;

    // 5. Wait for joined ack (a terminal join error — locked, rate-limited —
    //    ends the wait instead of hanging)
    crate::answers::await_joined(&mut control.events)
        .await?
        .ok_or_else(|| anyhow::anyhow!("socket closed before joined"))?;
    super::log::event("joined (recipient)");
    super::log::step("Connected. Waiting for sender…");

    // 6. Reconnection driven by the shared `ConnectionMachine` (same pure model as
    //    the web client, task 001/013). The receiver's resume point comes from the
    //    sender's metadata (`resumeFromChunk`), so here the machine is purely the
    //    retry-budget / backoff / Stopped-vs-Expired authority.
    use crate::p2p::connection::{ConnEvent, ConnPhase, ConnectionMachine};
    let mut machine = ConnectionMachine::new(
        crate::retry::DEFAULT.max_retries,
        crate::retry::DEFAULT.backoff_ms.to_vec(),
        crate::retry::CHANNEL_TIMEOUT_SECS * 1000,
    );
    machine.handle(ConnEvent::Start);
    machine.handle(ConnEvent::SocketUp);
    machine.handle(ConnEvent::Joined { last_chunk_offset: 0, generation: 0 });

    // Preserved across reconnects so we resume instead of restarting. (Bug 024-B:
    // declared inside the per-iteration async block they would reset to empty on
    // every reconnect and restart the progress bar.)
    let mut plaintext_buf: Vec<u8> = Vec::new();
    let mut content_type = String::new();
    let mut file_meta: Option<serde_json::Value> = None;
    // Set when the sender's metadata frame declares a folder sync — the
    // single-payload loop then hands the live DataChannel to `receive_sync`.
    let mut sync_meta: Option<crate::crypto::StreamEncryptionMetadata> = None;
    // The recipient's side of the key of the stream that is delivering the payload (task 166): the
    // last metadata frame's, so the stream that delivers the End frame. The confirmation is sealed
    // under it: the only decryptor this recipient is sure to hold for that stream.
    let mut reply_sealer: Option<crate::crypto::ReplySealer> = None;

    // A lock or rate limit that the transfer loop read and let pass (a running transfer is not
    // stopped by one, task 185): the re-join must still stop on it, as it did when it was left in
    // the queue.
    let mut passed_terminal: Option<String> = None;

    // Helper: reconnect socket if dead, then emit join
    macro_rules! rejoin {
        () => {{
            if let Some(code) = passed_terminal.take() {
                bail!(crate::answers::failure_message(&code, "signaling error"));
            }
            // Stale signaling from the previous round (a recoverable code such as
            // core's `negotiation_timeout`) must not be read as the answer to this
            // re-join; a TERMINAL code in it (the session ended) stops the command.
            crate::answers::fail_on_terminal(&mut control.events.error)?;
            if !control.is_alive() {
                let ws = TungsteniteWs::connect(&ws_url).await?;
                let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;
                control = P2PControl::new(transport, evts);
                control.join(session_id, "recipient", Some(&proof))?;
                crate::answers::await_joined(&mut control.events).await?
                    .ok_or_else(|| anyhow::anyhow!("socket closed before joined on reconnect"))?;
            } else {
                control.join(session_id, "recipient", Some(&proof))?;
            }
            // Mark a fresh (re-)join so the machine's retry bookkeeping resets for the
            // next attempt (mirrors the sender; resets `retry_scheduled`).
            machine.handle(ConnEvent::Joined { last_chunk_offset: 0, generation: 0 });
        }};
    }

    // Whether a channel has ever opened, and the failed rounds before that (task 215): the machine
    // resets its own attempt at each re-join until then, so the number shown is kept here.
    let mut connected_once = false;
    let mut failed_rounds = 0u32;

    // Drive one failure through the machine: retry-with-backoff vs Stopped (manual
    // prompt) vs Expired. Caller `rejoin!`s and `continue`s afterward.
    macro_rules! machine_retry {
        ($reason:expr, $bail:expr) => {{
            let acts = machine.handle(ConnEvent::DcClosed);
            if machine.phase() == ConnPhase::Stopped {
                if !crate::retry::prompt_manual().await {
                    bail!($bail);
                }
                machine.handle(ConnEvent::ManualRetry);
            } else {
                if connected_once {
                    crate::retry::log_retry(
                        machine.attempts(), crate::retry::DEFAULT.max_retries, $reason,
                    );
                } else {
                    failed_rounds += 1;
                    crate::retry::log_unconnected_retry(failed_rounds, "sender", $reason);
                }
                let delay_ms = crate::commands::p2p_stages::retry_delay_ms(&acts);
                machine.handle(ConnEvent::RetryTimer);
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
        }};
    }

    // Drain stale buffered offer/ice on every RE-attempt, not just auto-retries.
    // A manual retry resets `attempts()` to 0, so gating the drain on
    // `attempts() > 0` let a stale offer (buffered from the sender's pre-stop
    // attempts) slip through → receiver built against a dead PC → "channel open
    // failed". Gate on `connected_once` instead: the initial connect waits for
    // the first offer (no drain), and every later attempt (auto OR manual)
    // clears stale signals first. (Task 027 Bug B)
    loop {
        // 6b. Wait for SDP offer from sender.
        if connected_once {
            while control.events.offer.try_recv().is_ok() {}
            while control.events.ice.try_recv().is_ok() {}
        }

        let offer_result = super::p2p_stages::await_offer(
            &mut control.events,
            machine.attempts() == 0,
            expiry_at.map(|at| super::p2p_stages::Expiry { at, met: connected_once }),
        )
        .await
        .map_err(|e| super::p2p_stages::after_failed_rounds(e, failed_rounds > 0 && !connected_once))?;

        let offer = match offer_result {
            Some(o) => o,
            None => {
                machine_retry!(
                    "no offer received…",
                    format!("Sender did not reconnect after {} retries.", crate::retry::DEFAULT.max_retries)
                );
                rejoin!();
                continue;
            }
        };

        // 7. Create WebRTC receiver peer from offer, send answer back
        let mut receiver = if relay_only {
            ReceiverPeer::from_offer_relay_only(offer, ice_servers.clone(), None, SessionMode::Online)
                .await?
        } else {
            ReceiverPeer::from_offer(offer, ice_servers.clone(), None, SessionMode::Online).await?
        };
        control.answer(&receiver.answer_sdp_json())?;

        // 8. Wait for DataChannel open
        let channel_open = super::p2p_stages::await_receiver_channel(&mut receiver, &mut control.events).await?;

        if !channel_open {
            // The round is given up: close this peer at once, or its loop keeps answering the
            // sender's ICE checks and the sender sees a channel open on a connection we left.
            receiver.abandon();
            machine_retry!(
                "channel open failed…",
                format!("WebRTC connection failed after {} retries.", crate::retry::DEFAULT.max_retries)
            );
            rejoin!();
            continue;
        }

        // DataChannel open → machine resets the retry budget (Transferring phase).
        machine.handle(ConnEvent::DcOpen);
        // We've truly connected at least once → every subsequent attempt must
        // drain stale buffered offer/ice before awaiting a fresh one. (Task 027 Bug B)
        connected_once = true;

        // Tell core data is flowing (task 153): once now, then at most one a
        // second while chunks arrive. Without it core's state machine never
        // leaves NEGOTIATING and sends `negotiation_timeout` 15 s in.
        let mut progress = super::p2p_stages::RecipientProgress::new();
        progress.opened(std::time::Instant::now(), &control);

        super::log::step("Transferring…");

        // 9. Receive v2 binary transfer: wait for metadata string frame, then
        //    route binary frames through ReceiverAdapter.
        use crate::crypto::{StreamDecryptor, StreamEncryptionMetadata};
        use crate::p2p::receiver_adapter::{AdapterOutput, ReceiverAdapter, ReceiverDecryptorT, ReceiverTransport};
        use crate::p2p::receiver_engine::ReceiverEngine;

        struct CtrlTransport<'a, T: nullseal_p2p_control::transport::ControlTransport> {
            control: &'a P2PControl<T>,
        }
        impl<'a, T: nullseal_p2p_control::transport::ControlTransport> ReceiverTransport for CtrlTransport<'a, T> {
            fn emit_ack(&mut self, through: u64) {
                let _ = self.control.ack(through);
            }
            fn emit_request(&mut self, from: u64) {
                let _ = self.control.request(from);
            }
        }

        struct RealDecryptor(StreamDecryptor);
        impl ReceiverDecryptorT for RealDecryptor {
            fn decrypt_chunk_at(&mut self, ciphertext: &[u8], index: u64) -> anyhow::Result<Vec<u8>> {
                self.0.decrypt_chunk_at(ciphertext, index)
                    .map_err(|e| anyhow::anyhow!("{e}"))
            }
        }

        // Surface a peer-disconnect during transfer (task 022). The adapter borrows
        // `&control` for the whole block, so we can't also `&mut control.events` here;
        // move the (otherwise-unconsumed) peer_disconnected receiver into a local to
        // poll it in the select, and restore it after the block.
        let (_pd_dummy_tx, pd_dummy_rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
        let mut peer_disconnected = std::mem::replace(&mut control.events.peer_disconnected, pd_dummy_rx);
        // The sender's candidates that arrive from here on are of no use (the channel is open):
        // dropped as they come (task 172), by a drain at the top of every pass and by an arm of the
        // select below that sits after the data arms. Moved out and restored like the above.
        let (_ice_dummy_tx, ice_dummy_rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
        let mut late_ice = std::mem::replace(&mut control.events.ice, ice_dummy_rx);
        let mut late_ice_open = true;
        // Core's own word that the session is over (task 185): read in the loop below, like the
        // above moved out of `control` and restored after the block. A recoverable code is dropped.
        let (_err_dummy_tx, err_dummy_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let mut core_errors = std::mem::replace(&mut control.events.error, err_dummy_rx);
        let mut core_errors_open = true;

        // Wait for metadata (first text frame from DC) + setup adapter. The
        // plaintext we've already committed (and content_type/file_meta) live in the
        // outer scope so they survive reconnects; on (re)connect we truncate to the
        // sender's resume point and decrypt forward from there. (Bug 024-B)
        let transfer_result: Result<()> = async {
            let mut content_checksum_expected = String::new();
            let mut adapter_opt: Option<ReceiverAdapter<CtrlTransport<'_, _>, RealDecryptor>> = None;
            let mut total_plaintext_size: usize = 0;
            // The engine's clock, in ms, and a ~1 s tick that feeds its stall detection: a
            // `p2p:request` that was lost is asked again (task 163). The monotonic clock,
            // so a test can pause it.
            let began = tokio::time::Instant::now();
            let now_ms = || began.elapsed().as_millis() as u64;
            let mut stall_tick = tokio::time::interval(std::time::Duration::from_secs(1));

            loop {
                super::p2p_stages::drop_late_candidates(&mut late_ice);
                tokio::select! {
                    biased;
                    _ = peer_disconnected.recv() => {
                        // Default-level so the user sees the cause (the retry line's
                        // technical reason is verbose-only since task 030). Mirrors the
                        // sender-side "Receiver disconnected" (task 032). (task 035)
                        super::log::step("Sender disconnected — reconnecting…");
                        return Err(anyhow::anyhow!("sender disconnected"));
                    }
                    // Core says the session is over (task 185): the transfer ends here, with no retry.
                    word = core_errors.recv(), if core_errors_open => match word {
                        Some(code) if crate::answers::ends_a_live_transfer(&code) => {
                            return Err(anyhow::Error::new(CoreEnded(crate::answers::failure_message(
                                &code,
                                "signaling error during transfer",
                            ))));
                        }
                        Some(code) => {
                            if crate::answers::classify_signal(&code) != crate::answers::Signal::Recoverable
                                && passed_terminal.is_none()
                            {
                                passed_terminal = Some(code);
                            }
                        }
                        None => core_errors_open = false,
                    },
                    event = receiver.next_event() => {
                        match event {
                            Some(crate::webrtc::LoopEvent::Message(text)) => {
                                // Metadata string frame
                                let v: serde_json::Value = match serde_json::from_str(&text) {
                                    Ok(v) => v,
                                    Err(_) => continue,
                                };
                                if v["type"].as_str() != Some("metadata") {
                                    continue;
                                }
                                content_type = v["contentType"].as_str().unwrap_or("text").to_owned();
                                file_meta = if v["fileMetadata"].is_null() { None } else { Some(v["fileMetadata"].clone()) };
                                content_checksum_expected = v["contentChecksum"].as_str().unwrap_or("").to_owned();

                                // A folder sync's hello names only the four key fields (task 187); a
                                // single payload's keeps the whole stream metadata.
                                let stream_meta: StreamEncryptionMetadata = if content_type == SYNC_CONTENT_TYPE {
                                    match super::sync_flow::read_sync_key_agreement(&v["streamEncryptionMetadata"]) {
                                        Ok(meta) => meta,
                                        Err(super::sync_flow::KeyFieldsRefusal::Older) => {
                                            return Err(anyhow::Error::new(super::sync_flow::OtherVersion(super::sync_flow::OLDER_PEER)));
                                        }
                                        Err(super::sync_flow::KeyFieldsRefusal::Invalid(e)) => {
                                            return Err(anyhow::anyhow!("invalid stream metadata: {e}"));
                                        }
                                    }
                                } else {
                                    serde_json::from_value(v["streamEncryptionMetadata"].clone())
                                        .map_err(|e| anyhow::anyhow!("invalid stream metadata: {e}"))?
                                };

                                // Folder sync (task 058): the sender's declaration is
                                // authoritative in every transport, so hand the live
                                // channel to the sync receiver whatever the link said.
                                if content_type == SYNC_CONTENT_TYPE {
                                    sync_meta = Some(stream_meta);
                                    return Err(anyhow::anyhow!(SYNC_HANDOVER));
                                }
                                if let Some(notice) = crate::get_route::plain_transfer_notice(expect_sync, &content_type) {
                                    super::display::warn(&notice);
                                }

                                total_plaintext_size = stream_meta.total_plaintext_size as usize;
                                let resume_from = v["resumeFromChunk"].as_u64().unwrap_or(0);
                                super::log::event(&format!(
                                    "metadata received ({}, {}, resume from chunk {resume_from})",
                                    escape_name(&content_type),
                                    super::format_size(total_plaintext_size),
                                ));

                                // The recipient's own buffer is the truth (task 163, the web's
                                // rule): behind the sender's resume point it is kept and the
                                // engine below asks the sender once for the chunks in between;
                                // equal, nothing is cut; ahead of it, it is cut back to the resume
                                // point so a re-sent chunk is not counted twice. The engine and
                                // the decryptor start where the buffer ends. (Bug 024-B)
                                // The chunk size is the stream's own (a peer cannot make it 0).
                                let start = crate::p2p::receiver_engine::hand_over(
                                    &mut plaintext_buf,
                                    resume_from,
                                    stream_meta.chunk_size.max(1),
                                );

                                // Each chunk is decrypted at the index its frame carries, so the
                                // decryptor needs no position of its own.
                                let decryptor = StreamDecryptor::from_metadata(&stream_meta, password)
                                    .map_err(|e| anyhow::anyhow!("failed to init decryptor: {e}"))?;
                                reply_sealer = Some(decryptor.reply_cipher());

                                // Task 160: the name is in the first frame. A name this recipient
                                // will not save is refused now, before a chunk is read, and the
                                // sender is told, sealed, so it does not end with "Transfer
                                // complete". Nothing is written. The reply is sealed with the key
                                // the decryptor above already derived (one derivation, with the
                                // iteration count the sender announced).
                                if let Err(refusal) =
                                    vet_payload(&content_type, file_meta.as_ref(), output_dir.unwrap_or("."), extract_opts)
                                {
                                    let sealed = crate::p2p::refusal::seal_for_sender(&mut decryptor.reply_cipher(), refusal.reason());
                                    let _ = receiver.send_binary(sealed).await;
                                    return Err(anyhow::Error::new(refusal));
                                }

                                let engine = ReceiverEngine::new(64, 250, 5000, start);
                                let transport = CtrlTransport { control: &control };
                                let mut adapter = ReceiverAdapter::new(engine, RealDecryptor(decryptor), transport);
                                adapter.started(now_ms());
                                adapter_opt = Some(adapter);
                            }
                            Some(crate::webrtc::LoopEvent::BinaryData(data)) => {
                                // Binary chunk/end frame → feed to adapter
                                if let Some(ref mut adapter) = adapter_opt {
                                    let now = now_ms();
                                    let outputs = adapter.on_frame(&data, now);
                                    for out in outputs {
                                        match out {
                                            AdapterOutput::Deliver { index, plaintext } => {
                                                plaintext_buf.extend_from_slice(&plaintext);
                                                progress.data(std::time::Instant::now(), &control);
                                                // Real progress after a (re)connect → reset the retry budget. (B1)
                                                if machine.attempts() > 0 { machine.handle(ConnEvent::TransferProgress); }
                                                super::log::event(&format!(
                                                    "received chunk {index} ({}) — {} / {}",
                                                    super::format_size(plaintext.len()),
                                                    super::format_size(plaintext_buf.len()),
                                                    super::format_size(total_plaintext_size),
                                                ));
                                                super::display::receive_progress(plaintext_buf.len(), total_plaintext_size);
                                            }
                                            AdapterOutput::DecryptFailed { .. } => {
                                                // The sender sealed under another password (core
                                                // accepted a wrong one): no retry can help.
                                                return Err(anyhow::anyhow!(super::local_tcp::wrong_password_error()));
                                            }
                                            AdapterOutput::Complete => {
                                                // The whole buffer is hashed, once, at the end.
                                                if let Err(mismatch) = verify_checksum(&content_checksum_expected, &plaintext_buf) {
                                                    super::log::event("checksum mismatch: the content does not hash to the first frame's checksum");
                                                    return Err(anyhow::Error::new(mismatch));
                                                }
                                                return Ok(());
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            Some(crate::webrtc::LoopEvent::Error(e)) => {
                                return Err(anyhow::anyhow!("WebRTC error: {e}"));
                            }
                            Some(crate::webrtc::LoopEvent::Done) | None => {
                                return Err(anyhow::anyhow!("DataChannel closed before transfer complete"));
                            }
                            _ => {}
                        }
                    }
                    _ = stall_tick.tick() => {
                        // The control plane is alive (this loop runs): the engine measures a
                        // stall from the last data, and acks a partial batch on its interval.
                        for adapter in adapter_opt.iter_mut() {
                            adapter.control_activity(now_ms());
                            let _ = adapter.tick(now_ms());
                        }
                    }
                    // A late candidate: dropped (see above). After every other arm, so it can
                    // never keep one waiting.
                    late = late_ice.recv(), if late_ice_open => {
                        super::p2p_stages::late_candidate_arrived(late, &mut late_ice_open);
                    }
                }
            }
        }.await;
        control.events.ice = late_ice;
        // What core said that this loop did not read stays queued for the re-join's own check.
        control.events.error = core_errors;

        // Restore the peer_disconnected receiver so it keeps routing across a reuse
        // (is_alive) rejoin on the same control. (task 022)
        control.events.peer_disconnected = peer_disconnected;

        // Folder sync (task 058): the metadata frame declared a direct multi-file
        // transfer, so the single-payload loop bailed out with SYNC_HANDOVER and
        // the sync receiver takes the live DataChannel from here.
        if let Some(meta) = sync_meta.take() {
            if let Some(notice) = crate::get_route::sync_transfer_notice(expect_sync) {
                super::display::warn(notice);
            }
            // (As above: core's error queue is the wire's to read while the sync runs.)
            // The sync reads only the channel and core's errors: stop queueing candidates.
            control.events.ignore_ice();
            let (_sync_err_dummy_tx, sync_err_dummy_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
            let mut sync_errors = std::mem::replace(&mut control.events.error, sync_err_dummy_rx);
            let mut on_data = || progress.data(std::time::Instant::now(), &control);
            let result =
                receive_sync(&mut receiver, &mut sync_errors, password, output_dir, &meta, extract_opts, &mut on_data).await;
            control.events.error = sync_errors;
            // close_and_flush (awaited) so our final Done frame reaches the sender.
            receiver.close_and_flush().await;
            let _ = control.complete(Role::Recipient);
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                control.events.deleted.recv(),
            )
            .await;
            return result;
        }

        match transfer_result {
            Ok(()) => {
                super::log::blank();
                super::display::status(&format!(
                    "Received & decrypted ({})",
                    super::format_size(plaintext_buf.len())
                ));

                // The checksum passed (the loop ends with `Ok` only after it): this digest is of
                // exactly the content that was verified, and it is what the confirmation carries.
                let digest = crate::crypto::sha256_raw(&plaintext_buf);

                // 10. Output
                if content_type == "file" {
                    if let Some(fm) = &file_meta {
                        let filename = fm["filename"]
                            .as_str()
                            .unwrap_or("received_file");
                        let mime = fm["mimeType"].as_str().unwrap_or("");
                        let dir = output_dir.unwrap_or(".");
                        // The save (and a folder's extraction, and its prune) can take long, and
                        // the confirmation below waits for it: core ends a transferring session
                        // after 60 s without a sign of life, so the recipient says `p2p:progress`
                        // at its usual cadence while it works (task 166).
                        let (content, filename, mime, dir) =
                            (std::mem::take(&mut plaintext_buf), filename.to_owned(), mime.to_owned(), dir.to_owned());
                        #[cfg(test)]
                        let pause = SAVE_PAUSE.with(|p| p.get());
                        super::p2p_stages::while_working(
                            super::p2p_stages::PROGRESS_EVERY,
                            move || {
                                #[cfg(test)]
                                if let Some(pause) = pause {
                                    std::thread::sleep(pause);
                                }
                                save_received_file(&content, &filename, &mime, &dir, extract_opts)
                            },
                            |due| progress.data(due, &control),
                        )
                        .await?;
                    } else {
                        log(std::str::from_utf8(&plaintext_buf).unwrap_or("(binary data)"));
                    }
                } else {
                    log(std::str::from_utf8(&plaintext_buf).unwrap_or("(binary data)"));
                }

                // 11. The content is safe: confirm it to the sender, sealed under the key of the
                //     stream that delivered the End frame (task 166), then tell core. No
                //     confirmation on any failure above: each of them returned before this line.
                // (A payload that was received had its stream announced: the sealer is there.)
                let sealer = reply_sealer.as_mut().expect("a received payload had its stream announced");
                // (If it cannot be sent the sender ends unconfirmed or retries; this side says why.)
                say_if_the_confirmation_was_not_sent(receiver.send_binary(crate::p2p::reply::seal_confirmation(sealer, &digest)).await);
                #[cfg(test)]
                hold_seen::confirmed();
                let _ = control.complete(Role::Recipient);

                // 12. Keep the channel open until the sender closes it (its sign that the frame
                //     arrived) or core says the session is deleted (the sender is done), for at most
                //     CONFIRMED_HOLD, then close; and, if it was the channel that ended the hold, wait
                //     the rest of that time for the deletion. The result above does not depend on it.
                let until = tokio::time::Instant::now() + CONFIRMED_HOLD;
                let deleted = super::p2p_stages::hold_until_the_sender_is_done(&mut receiver, &mut control.events.deleted, until).await;
                #[cfg(test)]
                hold_seen::closing();
                receiver.close();
                if !deleted {
                    let _ = tokio::time::timeout_at(until, control.events.deleted.recv()).await;
                }
                return Ok(());
            }
            Err(e) if e.downcast_ref::<NameRefusal>().is_some() => {
                // The recipient refused the name (task 160): the sealed refusal is
                // queued; flush it and give the sender, which ends on it and leaves,
                // a moment to take it. No `complete`: this is not a success.
                super::log::blank();
                receiver.close_and_flush().await;
                // Our event loop ends once it has flushed and closed. In production this wait
                // is what puts the sealed refusal on the wire: the process exits as soon as
                // this returns, and a refusal still queued in the event loop would die with it.
                // In-process (the tests) the loop outlives the call, so no test can see the
                // difference; it is kept for the real binary.
                let _ = tokio::time::timeout(REFUSAL_FLUSH_WAIT, async {
                    while receiver.next_event().await.is_some_and(|e| !matches!(e, crate::webrtc::LoopEvent::Done)) {}
                })
                .await;
                return Err(e);
            }
            Err(e) if e.downcast_ref::<CoreEnded>().is_some() => {
                // Core ended the session (task 185): there is nothing to retry or re-join. The
                // payload so far was only in memory; nothing was written and no `complete` is
                // sent. Leave and end with core's sentence.
                super::log::blank();
                receiver.close();
                return Err(e);
            }
            Err(e) if e.downcast_ref::<super::sync_flow::OtherVersion>().is_some() => {
                // The sender is another version of NullSeal (task 187): no retry can change that.
                super::log::blank();
                receiver.close();
                return Err(e);
            }
            Err(e) if e.downcast_ref::<ChecksumMismatch>().is_some() => {
                // Final (task 163): every sender already counts the transfer as done,
                // so a retry could never succeed. Nothing was written; no `complete`
                // (this is not a success); leave and end with the sentence.
                super::log::blank();
                receiver.close();
                return Err(e);
            }
            Err(e) if e.to_string() == super::local_tcp::wrong_password_error() => {
                // A chunk did not decrypt: the password is wrong, so retrying cannot
                // help. End at once, with the sentence `--local` gives.
                super::log::blank();
                receiver.close();
                return Err(e);
            }
            Err(e) => {
                super::log::blank();
                // Transfer interrupted — machine decides retry vs stop.
                machine_retry!(
                    &format!("transfer interrupted: {e}"),
                    format!("Transfer failed after {} retries: {e}", crate::retry::DEFAULT.max_retries)
                );
                rejoin!();
                continue;
            }
        }
    }
}

// ── Local mode (no server) ────────────────────────────────────────────────────

/// Fully local receive — discovers the sender via mDNS (or takes `-a`), joins
/// its embedded Socket.IO relay and, once the sender announces its data port,
/// receives over one plain TCP connection (task 128 for a single payload, task
/// 062 for a folder sync). No WebRTC, no ICE, no UDP; everything about the
/// content is sealed (see `local_tcp`).
pub async fn run_local(
    password: impl Into<String>,
    output_dir: Option<String>,
    ip: Option<String>,
    extract_opts: ExtractOpts,
    log: &mut dyn FnMut(&str),
) -> Result<()> {
    let password = password.into();
    if password.len() < MIN_PASSWORD_LEN {
        bail!("Password must be at least {MIN_PASSWORD_LEN} characters.");
    }

    // Task 296: `-o` is made and checked before any connection.
    super::prepare_output_dir(output_dir.as_deref())?;

    // 1. Resolve sender address (via mDNS or explicit)
    let addr = match ip {
        Some(a) => {
            super::log::step(&format!("Connecting to {a}…"));
            a
        }
        None => crate::local::discover_addr(std::time::Duration::from_secs(30))?,
    };

    // 2. Connect to sender's embedded Socket.IO server via crate B
    let ws_url = format!("ws://{addr}/socket.io/?EIO=4&transport=websocket");
    let ws = TungsteniteWs::connect(&ws_url).await?;
    let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;

    // 3. Join as recipient. The join carries the marker that names the TCP data
    //    transport and its version — the sender refuses a join without it
    //    (the accepted break of task 128).
    super::local_tcp::join_as_recipient(&transport)?;
    let mut control = P2PControl::new(transport, evts);
    control.events.joined.recv().await
        .ok_or_else(|| anyhow::anyhow!("socket closed before joined"))?;
    super::log::step("Connected. Waiting for sender…");

    // 4. What kind of transfer is this? Both kinds announce a TCP data port over
    //    signaling — a folder sync under `syncTcp`, a single payload under
    //    `localTcp`. An SDP offer means a sender that negotiates WebRTC for a
    //    single payload, which this build does not: stop with the update sentence.
    //    LAN mints no URL, so the sender's declaration is the only mode signal here
    //    (spec §3a).
    match super::p2p_stages::await_local_start(&mut control.events).await? {
        super::p2p_stages::LocalStart::SyncOverTcp(announcement) => {
            let data_addr = super::sync_tcp::data_addr(&addr, &announcement)?;
            super::log::step(&format!("Opening the sync data connection to {data_addr} (TCP)…"));
            let mut wire = super::sync_tcp::connect_data(&data_addr, &password).await?;
            super::log::event(&format!("sync data connection to {} established (TCP — no ICE, no UDP)", wire.peer_addr()));

            let result = run_sync_receive(&mut wire, output_dir.as_deref(), extract_opts).await;
            wire.shutdown().await;

            let _ = control.complete(Role::Recipient);
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                control.events.deleted.recv(),
            )
            .await;
            return result;
        }
        super::p2p_stages::LocalStart::Offer => bail!(super::local_tcp::OLD_SENDER),
        super::p2p_stages::LocalStart::SingleOverTcp(announcement) => {
            let data_addr = super::local_tcp::data_addr(&addr, &announcement)?;
            super::log::step(&format!("Opening the data connection to {data_addr} (TCP)…"));
            super::log::step("Transferring…");
            // Task 160: a name this recipient will not save is refused when the
            // details arrive (the sender is told, sealed), not after the download.
            let mut opts = super::local_tcp::ReceiveOptions::production();
            let dir = output_dir.clone().unwrap_or_else(|| ".".to_owned());
            opts.vet = Some(Box::new(move |meta: &super::local_tcp::Meta| {
                vet_payload(&meta.content_type, meta.file_metadata.as_ref(), &dir, extract_opts)
            }));
            // The sealed `Done` means "saved" (task 166): it is not sent by the receive, which hands the
            // connection back, but after the save below.
            let (mut received, mut confirm) =
                super::local_tcp::receive_unconfirmed(&data_addr, &password, &opts, &mut control.events.peer_disconnected).await?;

            // Output the assembled plaintext.
            super::log::blank();
            super::display::status(&format!(
                "Received & decrypted ({})",
                super::format_size(received.bytes.len())
            ));
            // A file is saved on a blocking thread while the sender, which waits for `Done` under its
            // idle limit, hears a sealed keepalive from time to time; text is printed. A failed save
            // returns here, before `Done`: the sender ends unconfirmed, never complete.
            let saved = match (received.content_type == "file", received.file_metadata.clone()) {
                (true, Some(fm)) => {
                    let name = fm["filename"].as_str().unwrap_or("received_file").to_owned();
                    let mime = fm["mimeType"].as_str().unwrap_or("").to_owned();
                    let dir = output_dir.as_deref().unwrap_or(".").to_owned();
                    let bytes = std::mem::take(&mut received.bytes);
                    confirm.while_working(move || save_received_file(&bytes, &name, &mime, &dir, extract_opts)).await
                }
                _ => output_received(&received, output_dir.as_deref(), extract_opts, log),
            };
            saved?;
            confirm.done().await;

            // Emit complete + wait for the sender to finish (deleted), then cleanup.
            // (011 clean-completion handshake — keeps the sender exiting 0.)
            let _ = control.complete(Role::Recipient);
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                control.events.deleted.recv(),
            )
            .await;
            Ok(())
        }
    }
}

/// Write or print what a local transfer delivered, as the other receive paths do.
fn output_received(
    received: &super::local_tcp::Received,
    output_dir: Option<&str>,
    extract_opts: ExtractOpts,
    log: &mut dyn FnMut(&str),
) -> Result<()> {
    let text = || std::str::from_utf8(&received.bytes).unwrap_or("(binary data)");
    if received.content_type == "file" {
        if let Some(fm) = &received.file_metadata {
            let filename = fm["filename"].as_str().unwrap_or("received_file");
            let mime = fm["mimeType"].as_str().unwrap_or("");
            let dir = output_dir.unwrap_or(".");
            // (The result as it is: the error arm of a `?` here would be one no test reaches, since
            // `--local` saves a file through `Confirm::while_working` and only text comes here.)
            return save_received_file(&received.bytes, filename, mime, dir, extract_opts);
        }
    }
    log(text());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use crate::crypto::encrypt_bytes;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn mock_server() -> (MockServer, String) {
        let server = MockServer::start().await;
        let url = server.uri();
        (server, url)
    }

    /// Most tests give the password with `-p`: this
    /// wrapper keeps their call shape. A prompt there would answer with an empty
    /// password, which the length check refuses.
    async fn run(
        url_or_id: impl Into<String>,
        password: &str,
        output_dir: Option<String>,
        server: Option<String>,
        relay_only: bool,
        extract_opts: ExtractOpts,
        log: &mut dyn FnMut(&str),
    ) -> Result<()> {
        super::run(
            url_or_id,
            Some(password.to_owned()),
            &mut String::new,
            output_dir,
            server,
            relay_only,
            extract_opts,
            log,
        )
        .await
    }

    // ── parse_share_url ──────────────────────────────────────────────────────

    #[test]
    fn parses_server_url() {
        assert_eq!(
            parse_share_url("https://nullseal.com/s/abc123"),
            ParsedUrl::Server { id: "abc123".into() }
        );
    }

    #[test]
    fn parses_p2p_url() {
        assert_eq!(
            parse_share_url("https://nullseal.com/p2p/sess123"),
            ParsedUrl::P2p { id: "sess123".into() }
        );
    }

    #[test]
    fn bare_id_is_bare_id() {
        assert_eq!(
            parse_share_url("abc123def456"),
            ParsedUrl::BareId { id: "abc123def456".into() }
        );
    }

    #[test]
    fn p2p_prefix_is_p2p_mode() {
        assert_eq!(
            parse_share_url("p2p/sess456"),
            ParsedUrl::P2p { id: "sess456".into() }
        );
    }

    #[test]
    fn s_prefix_is_server_mode() {
        assert_eq!(
            parse_share_url("s/abc789"),
            ParsedUrl::Server { id: "abc789".into() }
        );
    }

    // ── /sync prefix routing (task 058) ──────────────────────────────────

    #[test]
    fn parses_sync_url_and_prefix() {
        assert_eq!(
            parse_share_url("https://nullseal.com/sync/sess789"),
            ParsedUrl::Sync { id: "sess789".into() }
        );
        assert_eq!(
            parse_share_url("http://localhost:3000/sync/local9"),
            ParsedUrl::Sync { id: "local9".into() }
        );
        assert_eq!(parse_share_url("sync/bare9"), ParsedUrl::Sync { id: "bare9".into() });
    }

    #[test]
    fn empty_sync_prefix_is_bare_id() {
        assert_eq!(parse_share_url("sync/"), ParsedUrl::BareId { id: "sync/".into() });
    }

    #[test]
    fn a_bare_id_never_resolves_to_sync() {
        // Sync links are always full URLs online; BareId keeps its server→p2p
        // fallback only.
        assert_eq!(parse_share_url("syncabc"), ParsedUrl::BareId { id: "syncabc".into() });
        assert_eq!(
            parse_share_url("https://nullseal.com/other/sync"),
            ParsedUrl::BareId { id: "https://nullseal.com/other/sync".into() }
        );
    }

    #[test]
    fn extract_opts_map_onto_the_sync_options() {
        let opts = ExtractOpts { no_extract: true, replace_delete: true, yes: true };
        let sync = opts.sync_options();
        assert!(sync.replace_delete && sync.confirm_all);
        let off = ExtractOpts::default().sync_options();
        assert!(!off.replace_delete && !off.confirm_all);
    }

    // ── what a local transfer delivered (task 128) ───────────────────────────

    fn received(bytes: &[u8], content_type: &str, file_metadata: Option<serde_json::Value>) -> super::super::local_tcp::Received {
        super::super::local_tcp::Received {
            bytes: bytes.to_vec(),
            content_type: content_type.into(),
            file_metadata,
        }
    }

    #[test]
    fn a_local_text_result_is_printed_and_binary_text_says_so() {
        let mut printed = Vec::new();
        let mut log = |s: &str| printed.push(s.to_owned());
        output_received(&received(b"hello", "text", None), None, ExtractOpts::default(), &mut log).unwrap();
        output_received(&received(&[0xff, 0xfe], "text", None), None, ExtractOpts::default(), &mut log).unwrap();
        assert_eq!(printed, ["hello", "(binary data)"]);
    }

    #[test]
    fn a_local_file_is_saved_under_its_own_name_in_the_output_directory() {
        let dir = tempfile::tempdir().unwrap();
        let details = serde_json::json!({"filename": "note.txt", "mimeType": "text/plain"});
        let mut log = |_: &str| panic!("a saved file prints nothing as a result");
        output_received(&received(b"file body", "file", Some(details)), dir.path().to_str(), ExtractOpts::default(), &mut log).unwrap();
        assert_eq!(std::fs::read(dir.path().join("note.txt")).unwrap(), b"file body");
    }

    #[test]
    fn a_local_file_without_details_falls_back_to_printing_its_text() {
        let mut printed = Vec::new();
        let mut log = |s: &str| printed.push(s.to_owned());
        output_received(&received(b"just text", "file", None), None, ExtractOpts::default(), &mut log).unwrap();
        assert_eq!(printed, ["just text"]);
    }

    #[tokio::test]
    async fn a_local_receive_needs_a_password_of_the_minimum_length() {
        let err = run_local("ab", None, Some("127.0.0.1:1".into()), ExtractOpts::default(), &mut |_: &str| {})
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("Password must be at least"), "{err}");
    }

    // ── server get ───────────────────────────────────────────────────────────

    /// An upload share on a fake core: `access` with proof parameters made from
    /// `password`, and `open` answering the right proof with the content sealed
    /// under `password` and any other proof with a 401 `wrong_password`. `file`
    /// is the file name and MIME type of a file share.
    async fn mount_share(
        server: &MockServer,
        share_id: &str,
        content: &[u8],
        password: &str,
        file: Option<(&str, &str)>,
    ) {
        // An honest sender: it seals what it reports (task 165).
        let content_type = if file.is_some() { "file" } else { "text" };
        let plaintext = crate::envelope::build(&crate::envelope::Kind::of_upload(content_type, file), share_id, content).unwrap();
        mount_share_sealing(server, share_id, &plaintext, content.len(), password, content_type, file).await;
    }

    /// An upload share whose sealed plaintext is exactly `plaintext` and whose clear
    /// answer is `content_type` and `file` (the two may differ: a dishonest server).
    async fn mount_share_sealing(
        server: &MockServer,
        share_id: &str,
        plaintext: &[u8],
        clear_size: usize,
        password: &str,
        content_type: &str,
        file: Option<(&str, &str)>,
    ) {
        let proof = crate::share_proof::create_share_proof(password);
        let sealed = encrypt_bytes(plaintext, password);
        Mock::given(method("GET"))
            .and(path(format!("/shares/{share_id}/access")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "shareId": share_id,
                "proofMetadata": serde_json::to_value(&proof.proof_metadata).unwrap(),
                "expiresAt": null,
                "oneTimeRead": false
            })))
            .mount(server)
            .await;
        let mut opened = serde_json::json!({
            "contentType": content_type,
            "encryptedPayload": sealed.encrypted_payload,
            "encryptionMetadata": {
                "algorithm": sealed.encryption_metadata.algorithm,
                "kdf": sealed.encryption_metadata.kdf,
                "iterations": sealed.encryption_metadata.iterations,
                "salt": sealed.encryption_metadata.salt,
                "iv": sealed.encryption_metadata.iv
            },
            "oneTimeRead": false
        });
        if let Some((filename, mime)) = file {
            opened["fileMetadata"] =
                serde_json::json!({ "filename": filename, "mimeType": mime, "size": clear_size, "extension": ".zip" });
        }
        Mock::given(method("POST"))
            .and(path(format!("/shares/{share_id}/open")))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({ "proof": proof.password_proof })))
            .respond_with(ResponseTemplate::new(200).set_body_json(opened))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/shares/{share_id}/open")))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({ "code": "wrong_password" })))
            .mount(server)
            .await;
    }

    /// A text share.
    async fn mount_text_share(server: &MockServer, share_id: &str, plaintext: &[u8], password: &str) {
        mount_share(server, share_id, plaintext, password, None).await;
    }

    /// A file share of a plain file (a user-sent `.zip` included).
    async fn mount_file_share(server: &MockServer, share_id: &str, content: &[u8], password: &str, filename: &str) {
        mount_share(server, share_id, content, password, Some((filename, "application/octet-stream"))).await;
    }

    /// A file share carrying the folder-share marker MIME, so the recipient
    /// auto-extracts.
    async fn mount_folder_share(server: &MockServer, share_id: &str, content: &[u8], password: &str, filename: &str) {
        mount_share(server, share_id, content, password, Some((filename, crate::archive::FOLDER_MIME))).await;
    }

    #[tokio::test]
    async fn decrypts_and_logs_text() {
        let (server, url) = mock_server().await;
        mount_text_share(&server, "abc12345", b"top secret", "mypassword").await;

        let mut logged = String::new();
        run("https://example.com/s/abc12345", "mypassword", None, Some(url), false, ExtractOpts::default(), &mut |s| {
            logged = s.to_owned()
        })
        .await
        .unwrap();

        assert_eq!(logged, "top secret");
    }

    #[tokio::test]
    async fn wrong_password_errors() {
        let (server, url) = mock_server().await;
        // Sealed under "correctpass": the proof of "wrongpass" is answered 401
        mount_text_share(&server, "abc12345", b"secret", "correctpass").await;

        let err = run("https://example.com/s/abc12345", "wrongpass", None, Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.to_lowercase().contains("wrong password") || msg.to_lowercase().contains("corrupted"),
            "unexpected error: {msg:?}"
        );
    }

    #[tokio::test]
    async fn saves_file_to_output_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let password = "filepass";
        let content = b"\x00\x01\x02\x03";

        let (server, url) = mock_server().await;
        mount_file_share(&server, "f1d12345", content, password, "data.zip").await;

        let dir = tmp.path().to_str().unwrap().to_owned();
        run("https://example.com/s/f1d12345", password, Some(dir.clone()), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();

        let saved = std::fs::read(Path::new(&dir).join("data.zip")).unwrap();
        assert_eq!(saved, content);
    }

    #[tokio::test]
    async fn deduplicates_output_file_if_exists() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("data.zip"), b"existing").unwrap();

        let password = "filepass";
        let content = b"\x01";
        let (server, url) = mock_server().await;
        mount_file_share(&server, "d4p12345", content, password, "data.zip").await;

        let dir = tmp.path().to_str().unwrap().to_owned();
        run("https://example.com/s/d4p12345", password, Some(dir.clone()), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();

        // Original file untouched
        assert_eq!(std::fs::read(tmp.path().join("data.zip")).unwrap(), b"existing");
        // New file saved with deduplicated name
        let deduped = tmp.path().join("data (1).zip");
        assert!(deduped.exists(), "expected deduplicated file at {:?}", deduped);
        assert_eq!(std::fs::read(&deduped).unwrap(), content);
    }

    // ── folder shares (task 051) ─────────────────────────────────────────

    /// Pack a small fixture tree ("proj": readme.txt + src/main.txt) and return
    /// the zip bytes, exactly as the sender CLI would produce them.
    fn packed_folder_bytes(work: &Path) -> Vec<u8> {
        let folder = work.join("proj");
        std::fs::create_dir_all(folder.join("src")).unwrap();
        std::fs::write(folder.join("readme.txt"), b"read me").unwrap();
        std::fs::write(folder.join("src/main.txt"), b"fn main").unwrap();
        let zip_path = work.join("fixture.zip");
        crate::archive::pack(&folder, &zip_path).unwrap();
        let bytes = std::fs::read(&zip_path).unwrap();
        std::fs::remove_file(&zip_path).unwrap();
        bytes
    }

    #[tokio::test]
    async fn folder_share_auto_extracts_and_deletes_archive() {
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let out = tempfile::tempdir().unwrap();

        let (server, url) = mock_server().await;
        mount_folder_share(&server, "fs100000", &zip_bytes, "folderpass", "proj.zip").await;

        let dir = out.path().to_str().unwrap().to_owned();
        run("https://example.com/s/fs100000", "folderpass", Some(dir), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();

        assert_eq!(std::fs::read(out.path().join("proj/readme.txt")).unwrap(), b"read me");
        assert_eq!(std::fs::read(out.path().join("proj/src/main.txt")).unwrap(), b"fn main");
        assert!(!out.path().join("proj.zip").exists(), "archive must be deleted after extraction");
    }

    #[tokio::test]
    async fn plain_zip_share_is_not_auto_extracted() {
        // A user-sent .zip (mimeType application/octet-stream — no folder marker)
        // must be saved as-is, never extracted.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let out = tempfile::tempdir().unwrap();

        let (server, url) = mock_server().await;
        mount_file_share(&server, "pz100000", &zip_bytes, "zippass", "proj.zip").await;

        let dir = out.path().to_str().unwrap().to_owned();
        run("https://example.com/s/pz100000", "zippass", Some(dir), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();

        assert_eq!(std::fs::read(out.path().join("proj.zip")).unwrap(), zip_bytes);
        assert!(!out.path().join("proj").exists(), "plain zips must not be auto-extracted");
    }

    #[tokio::test]
    async fn folder_share_no_extract_keeps_the_zip() {
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let out = tempfile::tempdir().unwrap();

        let (server, url) = mock_server().await;
        mount_folder_share(&server, "fs200000", &zip_bytes, "folderpass", "proj.zip").await;

        let dir = out.path().to_str().unwrap().to_owned();
        let opts = ExtractOpts { no_extract: true, ..Default::default() };
        run("https://example.com/s/fs200000", "folderpass", Some(dir), Some(url), false, opts, &mut |_| {})
            .await
            .unwrap();

        assert_eq!(std::fs::read(out.path().join("proj.zip")).unwrap(), zip_bytes);
        assert!(!out.path().join("proj").exists(), "--no-extract must skip extraction");
    }

    #[tokio::test]
    async fn folder_share_merges_into_an_existing_destination_silently() {
        // Task 058 reversal: the old refusal (and `--force`) are gone — a
        // populated destination is merge-overwritten with no complaint.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out.path().join("proj")).unwrap();
        std::fs::write(out.path().join("proj/readme.txt"), b"old local").unwrap();
        std::fs::write(out.path().join("proj/mine.txt"), b"mine").unwrap();

        let (server, url) = mock_server().await;
        mount_folder_share(&server, "fs300000", &zip_bytes, "folderpass", "proj.zip").await;

        let dir = out.path().to_str().unwrap().to_owned();
        run("https://example.com/s/fs300000", "folderpass", Some(dir), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();

        // Colliding file overwritten, non-colliding kept, new files added, zip gone.
        assert_eq!(std::fs::read(out.path().join("proj/readme.txt")).unwrap(), b"read me");
        assert_eq!(std::fs::read(out.path().join("proj/mine.txt")).unwrap(), b"mine");
        assert_eq!(std::fs::read(out.path().join("proj/src/main.txt")).unwrap(), b"fn main");
        assert!(!out.path().join("proj.zip").exists());
    }

    #[tokio::test]
    async fn folder_share_replace_delete_prunes_files_absent_from_the_archive() {
        // `--replace-delete` also mirrors deletions on a ZIP share, after extraction.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out.path().join("proj/old")).unwrap();
        std::fs::write(out.path().join("proj/readme.txt"), b"old local").unwrap();
        std::fs::write(out.path().join("proj/stale.txt"), b"gone soon").unwrap();
        std::fs::write(out.path().join("proj/old/deep.txt"), b"gone too").unwrap();

        let (server, url) = mock_server().await;
        mount_folder_share(&server, "fs400000", &zip_bytes, "folderpass", "proj.zip").await;

        let dir = out.path().to_str().unwrap().to_owned();
        let opts = ExtractOpts { no_extract: false, replace_delete: true, yes: false };
        run("https://example.com/s/fs400000", "folderpass", Some(dir), Some(url), false, opts, &mut |_| {})
            .await
            .unwrap();

        // The archive's files are there…
        assert_eq!(std::fs::read(out.path().join("proj/readme.txt")).unwrap(), b"read me");
        assert_eq!(std::fs::read(out.path().join("proj/src/main.txt")).unwrap(), b"fn main");
        // …and everything the archive did NOT contain is gone.
        assert!(!out.path().join("proj/stale.txt").exists());
        assert!(!out.path().join("proj/old/deep.txt").exists());
    }

    // ── received names (task 144) ────────────────────────────────────────
    //
    // `arena/` holds `out/` (the `-o` folder, empty) beside a sentinel file and a
    // sentinel folder. A received name that escapes `-o` lands, extracts or
    // prunes among those, so each refused case asserts all of them are intact.

    struct Arena {
        root: tempfile::TempDir,
        out: PathBuf,
    }

    fn arena() -> Arena {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(root.path().join("sentinel.txt"), b"keep me").unwrap();
        std::fs::create_dir(root.path().join("sentinel_dir")).unwrap();
        std::fs::write(root.path().join("sentinel_dir/inner.txt"), b"keep me too").unwrap();
        Arena { root, out }
    }

    impl Arena {
        fn dir(&self) -> &str {
            self.out.to_str().unwrap()
        }

        /// Everything under the arena, as sorted relative paths with sizes.
        fn listing(&self) -> Vec<String> {
            fn walk(dir: &Path, base: &Path, into: &mut Vec<String>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    let rel = path.strip_prefix(base).unwrap().display().to_string();
                    if path.is_dir() {
                        into.push(format!("{rel}/"));
                        walk(&path, base, into);
                    } else {
                        into.push(format!("{rel} ({} bytes)", std::fs::metadata(&path).unwrap().len()));
                    }
                }
            }
            let mut all = Vec::new();
            walk(self.root.path(), self.root.path(), &mut all);
            all.sort();
            all
        }
    }

    /// What the arena holds before any save: `-o` empty, the sentinels beside it.
    fn pristine() -> Vec<String> {
        vec![
            "out/".to_owned(),
            "sentinel.txt (7 bytes)".to_owned(),
            "sentinel_dir/".to_owned(),
            "sentinel_dir/inner.txt (11 bytes)".to_owned(),
        ]
    }

    fn refused(name: &str, mime: &str, opts: ExtractOpts, body: &[u8]) -> (Arena, String) {
        let a = arena();
        let err = save_received_file(body, name, mime, a.dir(), opts).unwrap_err().to_string();
        (a, err)
    }

    #[test]
    fn a_name_that_climbs_out_of_the_output_dir_is_refused_and_nothing_is_written() {
        let (a, err) = refused("../escape.txt", "text/plain", ExtractOpts::default(), b"x");
        assert!(err.starts_with("Refused the received file name \"../escape.txt\""), "{err}");
        assert!(err.contains("\"..\" traversal") && err.ends_with("Nothing was written."), "{err}");
        assert_eq!(a.listing(), pristine(), "nothing may appear in or beside -o");
    }

    #[test]
    fn an_absolute_name_is_refused_and_the_target_is_never_created() {
        let outside = tempfile::tempdir().unwrap();
        let name = format!("{}/target.txt", outside.path().display());
        let (a, err) = refused(&name, "text/plain", ExtractOpts::default(), b"x");
        assert!(err.contains("absolute path"), "{err}");
        assert!(!outside.path().join("target.txt").exists(), "an absolute name must not be honoured");
        assert_eq!(a.listing(), pristine());
    }

    #[test]
    fn a_name_with_a_separator_is_refused_not_trimmed_to_its_last_component() {
        let (a, err) = refused("a/b.txt", "text/plain", ExtractOpts::default(), b"x");
        assert!(err.contains("path separator"), "{err}");
        assert_eq!(a.listing(), pristine(), "refused, never saved as out/b.txt");
    }

    #[test]
    fn a_backslash_name_is_refused() {
        let (a, err) = refused("a\\b.txt", "text/plain", ExtractOpts::default(), b"x");
        assert!(err.contains("backslash"), "{err}");
        assert_eq!(a.listing(), pristine());
    }

    #[test]
    fn a_name_of_each_non_portable_class_is_refused_and_nothing_is_written() {
        // Task 158: every receive path ends in `save_received_file` (pinned by
        // `every_receive_path_writes_only_through_save_received_file`), so a refusal
        // here is a refusal on upload, P2P and `--local`.
        for (name, reason) in [
            ("c:notes.txt", "windows drive prefix"),
            ("x::$DATA", "windows drive prefix"),
            ("notes.txt::$DATA", "colon"),
            ("a:b", "windows drive prefix"),
            ("notes.", "trailing dot or space"),
            ("notes ", "trailing dot or space"),
            ("CON", "reserved Windows device name"),
            ("nul.txt", "reserved Windows device name"),
            ("Lpt9.tar.gz", "reserved Windows device name"),
            ("CONOUT$", "reserved Windows device name"),
            ("COM\u{b2}.txt", "reserved Windows device name"),
            ("tab\there.txt", "control character"),
            ("esc\u{1b}[2J.txt", "control character"),
            ("del\u{7f}.txt", "control character"),
        ] {
            let (a, err) = refused(name, "text/plain", ExtractOpts::default(), b"x");
            assert!(err.contains(reason) && err.ends_with("Nothing was written."), "{name:?}: {err}");
            assert!(!err.contains(|c: char| c.is_control()), "{name:?} must be shown escaped: {err:?}");
            assert_eq!(a.listing(), pristine(), "{name:?}");
        }
    }

    #[test]
    fn look_alike_names_are_still_saved() {
        for name in ["console.txt", "com10", "lpt", "a.b.c", "CONTRACT.md", "ünï.txt", ".gitignore"] {
            let a = arena();
            save_received_file(b"x", name, "text/plain", a.dir(), ExtractOpts::default()).unwrap();
            assert!(a.out.join(name).is_file(), "{name:?}");
        }
    }

    #[test]
    fn a_folder_share_with_a_hidden_top_level_name_is_refused_and_nothing_is_pruned() {
        // `.ssh.zip` with `-o ~` and `--replace-delete` would prune `~/.ssh`.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        for name in [".ssh.zip", ".Config.ZIP", "..x.zip"] {
            let a = arena();
            let victim = a.out.join(name.trim_end_matches(".zip").trim_end_matches(".ZIP"));
            std::fs::create_dir(&victim).unwrap();
            std::fs::write(victim.join("id_rsa"), b"private").unwrap();
            let opts = ExtractOpts { no_extract: false, replace_delete: true, yes: false };
            let err = save_received_file(&zip_bytes, name, crate::archive::FOLDER_MIME, a.dir(), opts)
                .unwrap_err()
                .to_string();
            assert!(err.contains("starts with a dot") && err.ends_with("Nothing was written."), "{name:?}: {err}");
            assert_eq!(std::fs::read(victim.join("id_rsa")).unwrap(), b"private", "{name:?} must not be pruned");
            assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 1, "{name:?}: nothing extracted into it");
        }
    }

    #[test]
    fn a_hidden_zip_is_still_saved_as_a_file_and_dot_names_inside_a_folder_extract() {
        let a = arena();
        let opts = ExtractOpts { no_extract: true, replace_delete: false, yes: false };
        save_received_file(b"PK", ".ssh.zip", crate::archive::FOLDER_MIME, a.dir(), opts).unwrap();
        assert!(a.out.join(".ssh.zip").is_file(), "with --no-extract only the file rule applies");

        let work = tempfile::tempdir().unwrap();
        let folder = work.path().join("proj");
        std::fs::create_dir_all(folder.join(".hidden")).unwrap();
        std::fs::write(folder.join(".gitignore"), b"target").unwrap();
        std::fs::write(folder.join(".hidden/x.txt"), b"x").unwrap();
        let zip_path = work.path().join("p.zip");
        crate::archive::pack(&folder, &zip_path).unwrap();
        let bytes = std::fs::read(&zip_path).unwrap();
        let a = arena();
        save_received_file(&bytes, "proj.zip", crate::archive::FOLDER_MIME, a.dir(), ExtractOpts::default()).unwrap();
        assert_eq!(std::fs::read(a.out.join("proj/.gitignore")).unwrap(), b"target");
        assert!(a.out.join("proj/.hidden/x.txt").is_file());
    }

    #[test]
    fn dot_dot_and_dot_names_are_refused() {
        for (name, reason) in [("..", "\"..\" traversal"), (".", "\".\" component"), ("", "empty path")] {
            let (a, err) = refused(name, "text/plain", ExtractOpts::default(), b"x");
            assert!(err.contains(reason), "{name:?}: {err}");
            assert_eq!(a.listing(), pristine(), "{name:?}");
        }
    }

    #[test]
    fn a_folder_share_named_dot_dot_dot_zip_cannot_extract_into_the_parent_of_the_output_dir() {
        // `...zip` minus `.zip` is `..`: without the guard it extracts into the
        // parent of -o and `--replace-delete` deletes the sentinels there.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let opts = ExtractOpts { no_extract: false, replace_delete: true, yes: false };
        let (a, err) = refused("...zip", crate::archive::FOLDER_MIME, opts, &zip_bytes);
        assert!(err.contains("the folder it would extract into is \"..\"") && err.contains("\"...zip\""), "{err}");
        assert_eq!(a.listing(), pristine(), "the sentinels beside -o must survive");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_folder_in_the_output_dir_cannot_be_extracted_into_or_pruned() {
        // Task 159, the task-144 review's case: `-o/link` points at `../elsewhere`, a received
        // `link.zip` with `--replace-delete` must neither write nor delete there.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let a = arena();
        let elsewhere = a.root.path().join("sentinel_dir");
        std::os::unix::fs::symlink("../sentinel_dir", a.out.join("link")).unwrap();
        let opts = ExtractOpts { no_extract: false, replace_delete: true, yes: false };
        let err = save_received_file(&zip_bytes, "link.zip", crate::archive::FOLDER_MIME, a.dir(), opts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(elsewhere.join("inner.txt")).unwrap(), b"keep me too", "not pruned");
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 1, "nothing written there");
        assert_eq!(std::fs::read(a.root.path().join("sentinel.txt")).unwrap(), b"keep me");
    }

    #[test]
    fn a_folder_share_named_dot_zip_cannot_extract_into_the_output_dir_itself() {
        // `.zip` minus `.zip` is empty: without the guard it extracts into -o and
        // `--replace-delete` deletes the files already there.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let a = arena();
        std::fs::write(a.out.join("mine.txt"), b"one").unwrap();
        std::fs::write(a.out.join("yours.txt"), b"two!").unwrap();
        let opts = ExtractOpts { no_extract: false, replace_delete: true, yes: false };
        let err = save_received_file(&zip_bytes, ".zip", crate::archive::FOLDER_MIME, a.dir(), opts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("the folder it would extract into is empty") && err.contains("\".zip\""), "{err}");
        let mut expect = pristine();
        expect.push("out/mine.txt (3 bytes)".into());
        expect.push("out/yours.txt (4 bytes)".into());
        expect.sort();
        assert_eq!(a.listing(), expect, "both existing files must be intact and nothing extracted");
    }

    #[test]
    fn a_folder_share_named_dot_dot_zip_is_refused() {
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let (a, err) = refused("..zip", crate::archive::FOLDER_MIME, ExtractOpts::default(), &zip_bytes);
        assert!(err.contains("the folder it would extract into is \".\"") && err.contains("\"..zip\""), "{err}");
        assert_eq!(a.listing(), pristine());
    }

    #[test]
    fn a_refused_name_is_shown_escaped_never_raw() {
        let (a, err) = refused("\u{1b}[31mred/../x.txt", "text/plain", ExtractOpts::default(), b"x");
        assert!(!err.contains('\u{1b}'), "a raw ESC byte would reach the terminal: {err:?}");
        assert!(err.contains("\\u{1b}[31mred"), "{err}");
        assert_eq!(a.listing(), pristine());
    }

    #[test]
    fn a_plain_received_name_is_saved_inside_the_output_dir() {
        let a = arena();
        save_received_file(b"hello", "report.txt", "text/plain", a.dir(), ExtractOpts::default()).unwrap();
        assert_eq!(std::fs::read(a.out.join("report.txt")).unwrap(), b"hello");
        let mut expect = pristine();
        expect.push("out/report.txt (5 bytes)".into());
        expect.sort();
        assert_eq!(a.listing(), expect);
    }

    #[test]
    fn the_file_rule_still_applies_with_no_extract() {
        // --no-extract skips only the folder-root rule, never the file rule.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let opts = ExtractOpts { no_extract: true, replace_delete: false, yes: false };
        let (a, err) = refused("../escape.zip", crate::archive::FOLDER_MIME, opts, &zip_bytes);
        assert!(err.contains("\"..\" traversal"), "{err}");
        assert_eq!(a.listing(), pristine());
    }

    #[test]
    fn a_file_named_dot_dot_dot_zip_is_saved_inside_the_output_dir_with_no_extract() {
        // With --no-extract only the file rule applies, and `...zip` is a valid name.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let a = arena();
        let opts = ExtractOpts { no_extract: true, replace_delete: true, yes: false };
        save_received_file(&zip_bytes, "...zip", crate::archive::FOLDER_MIME, a.dir(), opts).unwrap();
        assert_eq!(std::fs::read(a.out.join("...zip")).unwrap(), zip_bytes);
        let mut expect = pristine();
        expect.push(format!("out/...zip ({} bytes)", zip_bytes.len()));
        expect.sort();
        assert_eq!(a.listing(), expect, "saved as a file in -o, nothing extracted, nothing pruned");
    }

    // ── fix pass 1 (task 144) ────────────────────────────────────────────

    /// The production half of this file: everything before the test module, with
    /// whole-line `//` comments blanked (a comment that names a needle must not
    /// hide or fake a hit). The module must be the last item, so nothing that
    /// runs in production can sit after it.
    fn production_half() -> String {
        let text = include_str!("get.rs");
        let marker = "\n#[cfg(test)]\nmod tests {";
        let cut = text.find(marker).expect("the test module");
        assert_eq!(text.matches(marker).count(), 1);
        for line in text[cut + marker.len()..].lines() {
            for item in ["fn ", "pub fn ", "async fn ", "pub async fn ", "impl ", "static ", "const ", "struct ", "enum "] {
                assert!(!line.starts_with(item), "production code after the test module: {line}");
            }
        }
        text[..cut]
            .lines()
            .map(|l| if l.trim_start().starts_with("//") { "" } else { l })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// SOURCE-SHAPE TEST (task 247): the recipient stops queueing candidates inside the sync
    /// handover, after the single-payload loop returns the candidate queue and before
    /// `receive_sync` runs.
    #[test]
    fn source_shape_the_recipient_ignores_ice_in_the_sync_handover_before_receive_sync() {
        let code = production_half();
        assert_eq!(code.matches("control.events.ignore_ice()").count(), 1, "exactly one call");
        let ice = code.find("control.events.ignore_ice()").unwrap();
        let restore = code.find("control.events.ice = late_ice;").expect("the queue is restored");
        let sync = code.find("receive_sync(&mut receiver").expect("the sync");
        assert!(restore < ice && ice < sync, "after the queue is restored, before the sync starts");
    }

    /// SOURCE-SHAPE TEST (the harness cannot hold a flood and a data event ready at the same
    /// instant): in the recipient's transfer loop the late-candidate arm comes after every other
    /// arm and is the last, so a flood can never keep a frame, the stall tick or a disconnect
    /// waiting. (Re-review R2.)
    #[test]
    fn source_shape_the_late_candidate_arm_of_the_recipient_comes_after_every_data_arm_and_last() {
        let code = production_half();
        let arm = "late = late_ice.recv(), if late_ice_open =>";
        assert_eq!(code.matches(arm).count(), 1);
        let at = code.find(arm).unwrap();
        let end = code.find("control.events.ice = late_ice;").expect("the restore after the loop");
        let loop_start = code[..at].rfind("biased;").expect("the select is biased");
        let before = &code[loop_start..at];
        for data in ["_ = peer_disconnected.recv() =>", "event = receiver.next_event() =>", "_ = stall_tick.tick() =>"] {
            assert!(before.contains(data), "the arm `{data}` comes before the late-candidate arm");
        }
        assert_eq!(code[at..end].matches("=>").count(), 1, "the late-candidate arm is the last of the select");
    }

    #[test]
    fn the_hold_record_gives_the_time_between_the_confirmation_and_the_close_and_nothing_before_both() {
        assert_eq!(hold_seen::take(), None, "nothing recorded");
        hold_seen::confirmed();
        assert_eq!(hold_seen::take(), None, "confirmed but not closed");
        hold_seen::confirmed();
        hold_seen::closing();
        assert!(hold_seen::take().is_some());
        assert_eq!(hold_seen::take(), None, "taking forgets it");
    }

    #[test]
    fn a_confirmation_that_could_not_be_sent_is_said_in_the_verbose_log_and_one_that_was_sent_says_nothing() {
        let _ = crate::commands::log::take_captured();
        say_if_the_confirmation_was_not_sent(Ok(()));
        assert_eq!(crate::commands::log::take_captured(), Vec::<String>::new());
        say_if_the_confirmation_was_not_sent(Err(anyhow::anyhow!("event loop closed")));
        assert_eq!(crate::commands::log::take_captured(), ["  · could not send the confirmation: event loop closed"]);
    }

    /// SOURCE-SHAPE TEST (task 166): in the online recipient's success arm the order is the contract's:
    /// the checksum's digest, then the save (off the async thread, with progress while it works), then
    /// the sealed confirmation, then `p2p:complete`, then the hold until the sender closes; the one
    /// `send_binary` of the confirmation is after the save and the one `control.complete` follows it.
    /// A recipient that confirmed before the save would confirm content it may fail to keep.
    #[test]
    fn source_shape_the_confirmation_follows_the_save_and_precedes_the_complete_and_the_hold() {
        let code = production_half();
        let arm = &code[code.find("            Ok(()) => {\n                super::log::blank();").expect("the success arm")..code.find("Err(e) if e.downcast_ref::<NameRefusal>().is_some() =>").expect("the refusal arm")];
        let at = |needle: &str| arm.find(needle).expect("every step of the contract's order is in the success arm");
        let order = [
            at("let digest = crate::crypto::sha256_raw(&plaintext_buf);"),
            at("super::p2p_stages::while_working("),
            at("save_received_file(&content, &filename, &mime, &dir, extract_opts)"),
            at("crate::p2p::reply::seal_confirmation(sealer, &digest)"),
            at("control.complete(Role::Recipient)"),
            at("CONFIRMED_HOLD"),
            at("hold_until_the_sender_is_done("),
            at("receiver.close();"),
        ];
        assert!(order.windows(2).all(|w| w[0] < w[1]), "digest, save, confirmation, complete, hold (with its time), close: {order:?}");
        assert_eq!(arm.matches("seal_confirmation(").count(), 1, "one confirmation per completed receive");
        assert_eq!(arm.matches("control.complete(").count(), 1);
        assert!(!arm.contains("receiver.close();\n                let _ = control.complete"), "the channel is not closed before the sender had the frame");
        // The save runs with core kept informed at the pacer's own cadence.
        assert!(arm.contains("super::p2p_stages::PROGRESS_EVERY") && arm.contains("|due| progress.data(due, &control)"));
        // No other `send_binary` of a confirmation anywhere in the file, and no failure path has one.
        assert_eq!(code.matches("seal_confirmation(").count(), 1);
    }

    /// SOURCE-SHAPE TEST (a control whose candidate queue alone is closed cannot be made: its
    /// queues close together and the disconnect arm, first, would answer): the arm hands what it
    /// read to `late_candidate_arrived` with the flag its own guard reads, so a closed queue turns
    /// it off; with `&mut true` it would be ready for ever (re-review R3). The function's own
    /// behaviour is tested in `p2p_stages`.
    #[test]
    fn source_shape_a_closed_candidate_queue_turns_the_recipients_late_arm_off() {
        let code = production_half();
        // (The needle is built from two pieces so a text-substituting mutation of the production
        // line cannot rewrite the test's own copy of it.)
        let call = concat!("super::p2p_stages::late_candidate_arrived(late, &mut ", "late_ice_open);");
        assert_eq!(code.matches(call).count(), 1);
        assert_eq!(code.matches("late_candidate_arrived(").count(), 1, "no other way of handling a late candidate");
        assert_eq!(code.matches("let mut late_ice_open = true;").count(), 1);
    }

    /// The function a byte offset of `code` sits in: the last item header at
    /// column 0 before it.
    fn enclosing_fn(code: &str, at: usize) -> String {
        let mut name = String::new();
        let mut offset = 0;
        for line in code.lines() {
            if offset > at {
                break;
            }
            for head in ["pub async fn ", "pub fn ", "async fn ", "fn "] {
                if let Some(rest) = line.strip_prefix(head) {
                    name = rest.split(['(', '<']).next().unwrap().to_owned();
                    break;
                }
            }
            offset += line.len() + 1;
        }
        name
    }

    /// Each receive path writes a received file only through
    /// `save_received_file` (so the name check always runs first). A raw
    /// `fs::write` in a path, or a second way to create a file, fails here.
    #[test]
    fn every_receive_path_writes_only_through_save_received_file() {
        let code = production_half();
        // The only ways to put bytes in a file, and where each may appear.
        let creators: [(&str, &[&str]); 8] = [
            ("fs::write(", &[]),
            ("File::create(", &[]),
            ("File::create_new(", &[]),
            ("File::options(", &[]),
            ("fs::copy(", &[]),
            ("fs::rename(", &[]),
            ("OpenOptions", &["write_new_file"]),
            (".write_all(", &["write_new_file"]),
        ];
        for (needle, allowed_in) in creators {
            let found: Vec<String> = code.match_indices(needle).map(|(at, _)| enclosing_fn(&code, at)).collect();
            assert_eq!(found, allowed_in, "`{needle}` found in {found:?}: a received file must be written only by write_new_file");
        }
        let calls: Vec<String> = code
            .match_indices("write_new_file(")
            .filter(|(at, _)| !code[..*at].ends_with("fn "))
            .map(|(at, _)| enclosing_fn(&code, at))
            .collect();
        assert_eq!(calls, ["save_received_file"], "write_new_file is called by save_received_file only");

        let mut callers: Vec<String> = code
            .match_indices("save_received_file(")
            .filter(|(at, _)| !code[..*at].ends_with("fn "))
            .map(|(at, _)| enclosing_fn(&code, at))
            .collect();
        callers.sort();
        assert_eq!(callers, ["deliver", "output_received", "run_local", "run_p2p"], "upload, --p2p and --local each save through it (`--local` saves a file on a blocking thread under keepalives, text through `output_received`)");
    }

    #[test]
    fn the_source_scan_sees_a_write_and_names_the_function_it_is_in() {
        let code = "fn a() {\n    std::fs::write(x, y);\n}\nasync fn b<T>() {\n    f();\n}\n";
        let at = code.find("fs::write(").unwrap();
        assert_eq!(enclosing_fn(code, at), "a");
        assert_eq!(enclosing_fn(code, code.find("f();").unwrap()), "b");
        assert_eq!(enclosing_fn(code, 0), "a");
        assert_eq!(enclosing_fn("", 0), "");
        // The module cut is real: this file's own production half has no test code.
        let production = production_half();
        assert!(production.contains("fn save_received_file(") && !production.contains("fn production_half("));
    }

    /// `save_received_file` checks the name (and the folder root) before the
    /// extension prompt, the de-duplication and the write. The pseudo-terminal
    /// test in `tests/received_names.rs` proves it by running; this proves it
    /// everywhere, from the source order. The check itself is `vet_received_name`
    /// (task 160: the P2P and `--local` recipients run it on the first frame too).
    #[test]
    fn save_received_file_checks_the_name_before_the_prompt_and_the_write() {
        let code = production_half();
        let start = code.find("fn save_received_file(").unwrap();
        let end = start + code[start..].find("\n}\n").unwrap();
        let body = &code[start..end];
        let at = |needle: &str| {
            assert!(body.contains(needle), "`{needle}` is missing from save_received_file");
            body.find(needle).unwrap()
        };
        let check = at("vet_received_name(");
        let prompt = at("confirm_unsafe_file(");
        let dedup = at("deduplicate_path(");
        let write = at("write_new_file(");
        assert!(check < prompt, "the name check must come before the extension prompt");
        assert!(prompt < write && dedup < write && check < dedup);
        assert_eq!(body.matches("confirm_unsafe_file(").count(), 1);

        // The check is the file rule and the folder-root rule, in that order.
        let vet_start = code.find("fn vet_received_name(").unwrap();
        let vet_end = vet_start + code[vet_start..].find("\n}\n").unwrap();
        let vet = &code[vet_start..vet_end];
        assert!(vet.find("received_file_path(").unwrap() < vet.find("received_folder_root(").unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_already_in_the_output_dir_is_never_followed_by_a_plain_name() {
        // The review's layout: a dangling `ghost.txt` in -o pointing at a file
        // beside -o. `exists()` says it is absent, a plain write would create the
        // target outside -o. Built only inside this test's own folder.
        let a = arena();
        let planted = a.root.path().join("sentinel_dir/planted.txt");
        let link = a.out.join("ghost.txt");
        std::os::unix::fs::symlink("../sentinel_dir/planted.txt", &link).unwrap();
        assert!(!planted.exists() && !link.exists(), "the link starts dangling");

        let err = save_received_file(b"payload", "ghost.txt", "text/plain", a.dir(), ExtractOpts::default())
            .unwrap_err()
            .to_string();

        assert!(err.contains("\"ghost.txt\"") && err.contains("already at the place"), "{err}");
        assert!(err.ends_with("Nothing was written."), "{err}");
        assert!(!planted.exists(), "the link must not be followed out of -o");
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("../sentinel_dir/planted.txt"), "the link is untouched");
        assert_eq!(std::fs::read(a.root.path().join("sentinel_dir/inner.txt")).unwrap(), b"keep me too");
        let mut names: Vec<_> = std::fs::read_dir(&a.out).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["ghost.txt"], "nothing else appears in -o");
    }

    #[test]
    fn an_existing_name_is_not_overwritten_when_the_write_itself_finds_it() {
        // write_new_file is what closes the gap after de-duplication: whatever
        // is at the path when it opens, a file included, stays as it was.
        let a = arena();
        let target = a.out.join("taken.txt");
        std::fs::write(&target, b"original").unwrap();
        let err = write_new_file(&target, b"new", "taken.txt").unwrap_err().to_string();
        assert!(err.contains("\"taken.txt\"") && err.ends_with("Nothing was written."), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn any_other_write_failure_is_reported_as_the_io_error() {
        let a = arena();
        let missing = a.root.path().join("no_such_dir");
        let err = save_received_file(b"x", "f.txt", "text/plain", missing.to_str().unwrap(), ExtractOpts::default())
            .unwrap_err()
            .to_string();
        assert!(!err.contains("Refused"), "{err}");
        assert!(!missing.exists(), "the missing folder is not created");
    }

    #[tokio::test]
    async fn a_received_name_that_says_not_found_is_refused_as_it_is_with_no_other_lookup() {
        // The refusal quotes the name; "not found" in it must stay a refusal.
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "../not found.txt").await;
        let a = arena();

        let err = run("k7m29xqp4tna", "mypassword", Some(a.dir().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err()
            .to_string();

        assert!(err.starts_with("Refused the received file name \"../not found.txt\""), "{err}");
        assert_eq!(seen_paths(&server).await, ["/shares/k7m29xqp4tna/access", "/shares/k7m29xqp4tna/open"]);
        assert_eq!(a.listing(), pristine());
    }

    #[tokio::test]
    async fn decrypts_file_and_saves() {
        let tmp = tempfile::tempdir().unwrap();
        let password = "pass123";
        let content = b"file content bytes";

        let (server, url) = mock_server().await;
        mount_file_share(&server, "f1ne1abc", content, password, "doc.zip").await;

        let dir = tmp.path().to_str().unwrap().to_owned();
        run("https://example.com/s/f1ne1abc", password, Some(dir.clone()), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();

        let saved = std::fs::read(Path::new(&dir).join("doc.zip")).unwrap();
        assert_eq!(saved, content);
    }

    #[tokio::test]
    async fn propagates_share_unavailable() {
        let (server, url) = mock_server().await;
        // The `access` call is made first (task 120), so the 404 under test
        // is the one core answers there.
        Mock::given(method("GET"))
            .and(path("/shares/gone1234/access"))
            .respond_with(core_not_found())
            .mount(&server)
            .await;

        let share_url = format!("{}/s/gone1234", url);
        let err = run(share_url, "password", None, Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("not found") || err.to_string().to_lowercase().contains("unavailable"));
    }

    #[tokio::test]
    async fn rejects_short_password() {
        let err = run("abc123", "ab", None, None, false, ExtractOpts::default(), &mut |_| {}).await.unwrap_err();
        assert!(err.to_string().contains("Password"));
    }

    // ── P2P verify pre-connect ────────────────────────────────────────────────

    /// The parameters core serves with a session (task 156): the design vector's.
    fn session_proof_metadata() -> serde_json::Value {
        serde_json::json!({"salt": "AAECAwQFBgcICQoLDA0ODw==", "iterations": 250000, "kdf": "PBKDF2"})
    }

    #[tokio::test]
    async fn p2p_expired_session_errors_before_verify() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/sess01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "sess01", "status": "expired", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;

        let err = run("https://nullseal.com/p2p/sess01", "password", None, Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("expired"));
    }

    #[tokio::test]
    async fn p2p_finished_session_errors_before_verify() {
        // Task 031: a finished session must be rejected up front (belt-and-suspenders
        // alongside the server's 404), not let the receiver reach "Waiting for sender".
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/sessfn"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "sessfn", "status": "finished", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;

        let err = run("https://nullseal.com/p2p/sessfn", "password", None, Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("no longer available"));
    }

    /// Core refuses the proof; the CLI says so. Task 156 rides on this flow, so
    /// the one `log` closure serves all of it: the `verify` body is the proof of
    /// the password for the session's own salt and count (computed here with the
    /// crates, and not the old SHA-256 of the password), and parameters the build
    /// refuses are an error of their own, never a wrong password, with no
    /// `verify` request.
    #[tokio::test]
    async fn p2p_wrong_password_from_verify() {
        let mut log = |_: &str| {};
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/sess02"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "sess02", "status": "waiting", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/sess02/verify"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "code": "wrong_password", "attemptsLeft": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = run("https://nullseal.com/p2p/sess02", "password", None, Some(url), false, ExtractOpts::default(), &mut log)
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("wrong password"));
        let posts: Vec<serde_json::Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        let expected = crate::share_proof::independent::proof("password", "AAECAwQFBgcICQoLDA0ODw==", 250_000);
        assert_eq!(posts, vec![serde_json::json!({"proof": expected})]);
        assert_ne!(posts[0]["proof"], crate::crypto::sha256_hex("password"));

        for (what, metadata) in [
            ("another kdf", serde_json::json!({"salt": "AAECAwQFBgcICQoLDA0ODw==", "iterations": 250000, "kdf": "argon2"})),
            ("too few iterations", serde_json::json!({"salt": "AAECAwQFBgcICQoLDA0ODw==", "iterations": 10, "kdf": "PBKDF2"})),
            ("a short salt", serde_json::json!({"salt": "AAEC", "iterations": 250000, "kdf": "PBKDF2"})),
        ] {
            let (server, url) = mock_server().await;
            Mock::given(method("GET"))
                .and(path("/p2p/sessions/sess04"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "sessionId": "sess04", "status": "waiting", "expiresAt": "", "proofMetadata": metadata
                })))
                .mount(&server)
                .await;

            let err = run("https://nullseal.com/p2p/sess04", "password", None, Some(url), false, ExtractOpts::default(), &mut log)
                .await
                .unwrap_err()
                .to_string();
            assert!(!err.to_lowercase().contains("wrong password"), "{what}: {err}");
            let posts = server.received_requests().await.unwrap().iter().filter(|r| r.method.as_str() == "POST").count();
            assert_eq!(posts, 0, "{what}: no verify request");
        }
    }

    // ── parse_share_url: additional edge cases ───────────────────────────

    #[test]
    fn parses_http_server_url() {
        assert_eq!(
            parse_share_url("http://localhost:3000/s/local123"),
            ParsedUrl::Server { id: "local123".into() }
        );
    }

    #[test]
    fn parses_http_p2p_url() {
        assert_eq!(
            parse_share_url("http://localhost:3000/p2p/sess999"),
            ParsedUrl::P2p { id: "sess999".into() }
        );
    }

    #[test]
    fn unknown_url_path_is_bare_id() {
        // URL with unrecognized path should fall through to BareId
        assert_eq!(
            parse_share_url("https://nullseal.com/other/abc"),
            ParsedUrl::BareId { id: "https://nullseal.com/other/abc".into() }
        );
    }

    #[test]
    fn empty_p2p_prefix_is_bare_id() {
        // "p2p/" with no ID should be BareId
        assert_eq!(
            parse_share_url("p2p/"),
            ParsedUrl::BareId { id: "p2p/".into() }
        );
    }

    #[test]
    fn empty_s_prefix_is_bare_id() {
        // "s/" with no ID should be BareId
        assert_eq!(
            parse_share_url("s/"),
            ParsedUrl::BareId { id: "s/".into() }
        );
    }

    #[test]
    fn short_id_is_bare_id() {
        assert_eq!(
            parse_share_url("x"),
            ParsedUrl::BareId { id: "x".into() }
        );
    }

    // ── server get: additional cases ─────────────────────────────────────

    #[tokio::test]
    async fn decrypts_file_and_saves_bare_id() {
        let tmp = tempfile::tempdir().unwrap();
        let password = "testpass";
        let content = b"file content here";

        let (server, url) = mock_server().await;
        mount_file_share(&server, "f1d2abcd", content, password, "test.pdf").await;

        let dir = tmp.path().to_str().unwrap().to_owned();
        run("s/f1d2abcd", password, Some(dir.clone()), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();

        let saved = std::fs::read(Path::new(&dir).join("test.pdf")).unwrap();
        assert_eq!(saved, content);
    }

    #[test]
    fn bare_id_parsed_as_bare_id_variant() {
        // Verify BareId is the parsed result for plain IDs
        let parsed = parse_share_url("bare123");
        assert_eq!(parsed, ParsedUrl::BareId { id: "bare123".into() });
    }

    /// The recipient tells its `Expiry` whether a channel ever opened (a manual retry after the
    /// session's time ran out says only that it expired), and ticks its engine from the moment the
    /// metadata frame set it up (task 163).
    #[test]
    fn the_p2p_recipient_wires_its_expiry_and_its_stall_clock() {
        let code = production_half();
        assert_eq!(code.matches("Expiry { at, met: connected_once }").count(), 1);
        assert_eq!(code.matches("adapter.started(now_ms());").count(), 1);
        assert_eq!(code.matches("adapter.control_activity(now_ms());").count(), 1);
        assert_eq!(code.matches("adapter.tick(now_ms())").count(), 1);
    }

    // ── The hand-over at a metadata frame (the receive buffer) ───────────

    /// Three chunks of four bytes the recipient holds, and a sender that starts over
    /// (resumeFromChunk 0): the buffer is emptied, or the file would have its start twice.
    #[test]
    fn a_sender_that_starts_over_empties_the_accumulated_chunks() {
        let mut buf: Vec<u8> = b"aaaabbbbcccc".to_vec();
        assert_eq!(crate::p2p::receiver_engine::hand_over(&mut buf, 0, 4), 0);
        assert!(buf.is_empty(), "accumulated chunks must be cleared when the sender starts from 0");
    }

    /// The sender resumes exactly where the recipient is: everything is kept.
    #[test]
    fn a_sender_that_resumes_where_the_recipient_is_keeps_the_accumulated_chunks() {
        let mut buf: Vec<u8> = b"aaaabbbb".to_vec();
        assert_eq!(crate::p2p::receiver_engine::hand_over(&mut buf, 2, 4), 2);
        assert_eq!(buf, b"aaaabbbb");
    }

    /// The sender resumes behind the recipient (it got the resume point late): the buffer is
    /// cut back to the sender's resume point, which the sender then re-sends from.
    #[test]
    fn a_sender_that_resumes_behind_the_recipient_cuts_the_buffer_to_its_resume_point() {
        let mut buf: Vec<u8> = b"aaaabbbbcccc".to_vec();
        assert_eq!(crate::p2p::receiver_engine::hand_over(&mut buf, 1, 4), 1);
        assert_eq!(buf, b"aaaa");
    }

    /// The sender resumes ahead of the recipient (a fresh recipient, a sender that remembers an
    /// earlier attempt): nothing is thrown away and the engine starts where the buffer ends, so it
    /// asks the sender for what lies between. An engine that started at the sender's
    /// point would leave a hole in the buffer.
    #[test]
    fn a_sender_that_resumes_ahead_of_the_recipient_leaves_the_buffer_and_starts_where_it_ends() {
        let mut buf: Vec<u8> = b"aaaa".to_vec();
        assert_eq!(crate::p2p::receiver_engine::hand_over(&mut buf, 3, 4), 1);
        assert_eq!(buf, b"aaaa");
    }

    /// The final check of the whole assembled content (task 163).
    #[test]
    fn the_content_check_passes_a_match_and_a_frame_without_a_checksum_and_fails_anything_else() {
        let sum = sha256_bytes(b"hello");
        assert_eq!(verify_checksum(&sum, b"hello"), Ok(()));
        assert_eq!(verify_checksum("", b"hello"), Ok(()), "a frame without a checksum is not checked");
        assert_eq!(verify_checksum(&sum, b"hellp"), Err(ChecksumMismatch));
        assert_eq!(verify_checksum(&"0".repeat(64), b"hello"), Err(ChecksumMismatch));
        assert_eq!(verify_checksum(&sum, b""), Err(ChecksumMismatch));
        let said = ChecksumMismatch.to_string();
        assert!(said.contains("nothing was saved") && said.contains("share again"), "{said}");
    }

    // ── Bare-code routing by length (task 095) ───────────────────────────

    /// What core answers when a share or session is not there.
    fn core_not_found() -> ResponseTemplate {
        ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "statusCode": 404, "message": "share_unavailable", "error": "Not Found"
        }))
    }

    thread_local! {
        static LOGGED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// The `log` callback these tests pass: it records what `get` prints as the
    /// result (the text of a share). `bare_twelve_character_code_decrypts_a_text_share`
    /// asserts it.
    fn collector() -> impl FnMut(&str) {
        |s: &str| LOGGED.with(|l| l.borrow_mut().push(s.to_owned()))
    }

    #[tokio::test]
    async fn bare_twelve_character_code_decrypts_a_text_share() {
        let (server, url) = mock_server().await;
        mount_text_share(&server, "k7m29xqp4tna", b"typed by code", "mypassword").await;
        LOGGED.with(|l| l.borrow_mut().clear());

        run("K7M2-9XQP-4TNA", "mypassword", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap();
        assert_eq!(LOGGED.with(|l| l.borrow().clone()), ["typed by code"]);
    }

    /// The request paths a mock server saw, in order.
    async fn seen_paths(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn bare_twelve_character_code_goes_straight_to_the_upload_flow() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/shares/k7m29xqp4tna/access"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        // Typed in the grouped, upper-case form.
        let err = run("K7M2-9XQP-4TNA", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("not found"));
        assert_eq!(
            seen_paths(&server).await,
            vec!["/shares/k7m29xqp4tna/access"],
            "no P2P lookup may follow a 12-character code",
        );
    }

    /// Core answers over HTTP and refuses the realtime connection: `get` ends there, with that error.
    #[tokio::test]
    async fn p2p_a_refused_socket_connection_ends_get_with_an_error() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/sess05"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "sess05", "status": "waiting", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/sess05/verify"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().to_str().unwrap().to_owned();

        // No route for the socket: the upgrade is answered 404.
        let mut log = collector();
        let ran = run("p2p/sess05", "password", Some(dir), Some(url), false, ExtractOpts::default(), &mut log);
        let err = tokio::time::timeout(std::time::Duration::from_secs(60), ran).await.expect("ends").unwrap_err();
        assert!(format!("{err:#}").contains("404"), "{err:#}");
        assert_eq!(seen_paths(&server).await.last().map(String::as_str), Some("/socket.io/"));
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn bare_six_character_code_goes_straight_to_the_p2p_flow() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "k7m9xq", "status": "expired", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;

        // Typed with a space instead of the dash.
        let err = run("k7m 9xq", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("expired"));
        assert_eq!(
            seen_paths(&server).await,
            vec!["/p2p/sessions/k7m9xq"],
            "no upload lookup may precede a 6-character code",
        );
    }

    #[tokio::test]
    async fn a_bare_code_of_a_length_no_share_or_session_has_is_refused_with_no_request() {
        // 5, 7, 11 and 15 characters (and one that is only dashes): refused
        // before any request, before any prompt.
        for id in ["abcde", "abcdefg", "abcdefghijk", "abcdefghijklmno", "-----"] {
            let (server, url) = mock_server().await;
            let events = std::sync::Mutex::new(Vec::new());
            let err = run_asking(id, None, "password", url, &events).await.unwrap_err();
            assert_eq!(err.to_string(), crate::get_route::NOT_A_CODE, "{id}");
            assert!(seen_paths(&server).await.is_empty(), "{id}: no request");
            assert!(events.lock().unwrap().is_empty(), "{id}: no prompt");
        }
    }

    #[tokio::test]
    async fn a_prefixed_or_url_form_with_a_code_of_another_length_is_refused_with_no_request() {
        for input in ["p2p/Sess-1", "sync/Sess-1", "s/Sess-1", "https://nullseal.com/s/abcdefghijklmno", "https://nullseal.com/p2p/abcde"] {
            let (server, url) = mock_server().await;
            let err = run(input, "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), crate::get_route::NOT_A_CODE, "{input}");
            assert!(seen_paths(&server).await.is_empty(), "{input}: no request");
        }
    }

    #[tokio::test]
    async fn each_valid_length_goes_to_its_own_flow_first_and_only() {
        for (id, first) in [
            ("k7m9xq", "/p2p/sessions/k7m9xq"),
            ("k7m9xq2p", "/shares/k7m9xq2p/access"),
            ("k7m9xq2pa", "/shares/k7m9xq2pa/access"),
            ("k7m9xq2pab", "/shares/k7m9xq2pab/access"),
            ("k7m29xqp4tna", "/shares/k7m29xqp4tna/access"),
        ] {
            let (server, url) = mock_server().await;
            Mock::given(method("GET")).respond_with(core_not_found()).mount(&server).await;
            let _ = run(id, "password", None, Some(url), false, ExtractOpts::default(), &mut collector()).await;
            assert_eq!(seen_paths(&server).await, [first], "{id}");
        }
    }

    #[tokio::test]
    async fn prefixed_and_url_forms_keep_their_routing_and_normalise_short_ids() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "k7m9xq", "status": "expired", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/shares/k7m29xqp4tna/access"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        for input in ["p2p/K7M-9XQ", "sync/k7m-9xq", "https://nullseal.com/p2p/k7m-9xq", "https://nullseal.com/sync/k7m-9xq"] {
            let err = run(input, "password", None, Some(url.clone()), false, ExtractOpts::default(), &mut collector())
                .await
                .unwrap_err();
            assert!(err.to_string().to_lowercase().contains("expired"), "{input}");
        }
        for input in ["s/K7M2-9XQP-4TNA", "https://nullseal.com/s/k7m2-9xqp-4tna"] {
            let err = run(input, "password", None, Some(url.clone()), false, ExtractOpts::default(), &mut collector())
                .await
                .unwrap_err();
            assert!(err.to_string().to_lowercase().contains("not found"), "{input}");
        }
        let paths = seen_paths(&server).await;
        assert_eq!(paths.iter().filter(|p| *p == "/p2p/sessions/k7m9xq").count(), 4);
        assert_eq!(paths.iter().filter(|p| *p == "/shares/k7m29xqp4tna/access").count(), 2);
        assert_eq!(paths.len(), 6, "a prefixed or URL form never triggers the other flow");
    }

    // ── The server's new answers, as the recipient sees them (task 095) ──

    #[tokio::test]
    async fn a_404_on_verify_says_the_session_was_closed() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "k7m9xq", "status": "waiting", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/k7m9xq/verify"))
            .respond_with(core_not_found())
            .mount(&server)
            .await;

        let err = run("k7m-9xq", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), crate::answers::SESSION_CLOSED);
    }

    #[tokio::test]
    async fn too_many_misses_on_a_session_lookup_names_the_wait() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "45")
                    .set_body_json(serde_json::json!({"code": "too_many_misses"})),
            )
            .mount(&server)
            .await;

        let err = run("k7m9xq", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "Too many codes tried from this network. Try again in 45 seconds.");
    }

    #[tokio::test]
    async fn too_many_misses_on_an_upload_lookup_is_the_end_of_it() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/shares/k7m29xqp4tna/access"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "too_many_misses"})))
            .mount(&server)
            .await;

        let err = run("k7m29xqp4tna", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "Too many codes tried from this network. Try again in a few minutes.");
        assert_eq!(seen_paths(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn ip_blocked_on_verify_keeps_its_message() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessionId": "k7m9xq", "status": "waiting", "expiresAt": "", "proofMetadata": session_proof_metadata()
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/p2p/sessions/k7m9xq/verify"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "ip_blocked"})))
            .mount(&server)
            .await;

        let err = run("k7m9xq", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "Too many failed attempts. Try again in 1 hour.");
    }

    // ── A miss reads as a miss, not as a connectivity problem (F1) ───────

    #[tokio::test]
    async fn an_unknown_six_character_code_says_no_session_with_this_code() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/zzzzzz"))
            .respond_with(core_not_found())
            .mount(&server)
            .await;

        let err = run("zzz-zzz", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), crate::answers::NO_SESSION);
        assert!(!err.to_string().contains("check server"));
    }

    #[tokio::test]
    async fn a_p2p_prefixed_miss_says_no_session_too() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(core_not_found())
            .mount(&server)
            .await;

        let err = run("p2p/k7m-9xq", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), crate::answers::NO_SESSION);
    }

    #[tokio::test]
    async fn a_twelve_character_miss_keeps_the_share_message() {
        let (server, url) = mock_server().await;
        // The 404 under test is the one `access` answers (task 120: it is the first call).
        Mock::given(method("GET"))
            .and(path("/shares/k7m29xqp4tna/access"))
            .respond_with(core_not_found())
            .mount(&server)
            .await;

        let err = run("k7m2-9xqp-4tna", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "Share not found or already destroyed");
    }

    #[tokio::test]
    async fn an_access_answer_that_is_not_the_one_shape_fails_with_no_further_request_and_writes_nothing() {
        // `{"gated": false}`, `null`, a body of the wrong type, an empty object:
        // nothing is read as another kind of share, so nothing else is asked.
        for body in [
            serde_json::json!({"shareId": "k7m29xqp4tna", "gated": false}),
            serde_json::json!(null),
            serde_json::json!("share"),
            serde_json::json!({}),
        ] {
            let (server, url) = mock_server().await;
            Mock::given(method("GET"))
                .and(path("/shares/k7m29xqp4tna/access"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
                .mount(&server)
                .await;
            let a = arena();

            let err = run("k7m29xqp4tna", "password", Some(a.dir().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), super::super::get_share::MALFORMED_ANSWER, "{body}");
            assert_eq!(seen_paths(&server).await, ["/shares/k7m29xqp4tna/access"], "{body}");
            assert_eq!(a.listing(), pristine(), "{body}: nothing written");
        }
    }

    #[tokio::test]
    async fn an_access_404_of_any_wording_is_a_missing_share_with_no_further_request() {
        // Nest's own unknown-route answer is not a way to another path.
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/shares/k7m29xqp4tna/access"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Cannot GET /shares/k7m29xqp4tna/access", "error": "Not Found", "statusCode": 404
            })))
            .mount(&server)
            .await;

        let err = run("k7m29xqp4tna", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "Share not found or already destroyed");
        assert_eq!(seen_paths(&server).await, ["/shares/k7m29xqp4tna/access"]);
    }

    #[tokio::test]
    async fn a_server_error_on_the_session_lookup_keeps_the_connectivity_hint() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let err = run("k7m9xq", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("nullseal check server"), "{err}");
    }

    // ── Which 404 is "no such session" (G8) and the network path (G7) ───

    #[tokio::test]
    async fn a_404_that_is_not_cores_keeps_the_connectivity_hint() {
        // A wrong server URL or a proxy: a 404 with some other body.
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/p2p/sessions/k7m9xq"))
            .respond_with(ResponseTemplate::new(404).set_body_string("<html>Not Found</html>"))
            .mount(&server)
            .await;

        let err = run("k7m9xq", "password", None, Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("server returned HTTP 404"), "{err}");
        assert!(err.to_string().contains("nullseal check server"), "{err}");
    }

    #[tokio::test]
    async fn a_network_failure_on_the_session_lookup_keeps_the_connectivity_hint() {
        // Nothing listens on port 1.
        let err = run("k7m9xq", "password", None, Some("http://127.0.0.1:1".into()), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("Network error"), "{err}");
        assert!(err.to_string().contains("nullseal check server"), "{err}");
        assert_ne!(err.to_string(), crate::answers::NO_SESSION);
    }

    // ── Task 120: the share is looked up first, then the password is asked ──

    /// `get::run` with a prompt that records when it is asked, in `events`.
    async fn run_asking(
        input: &str,
        given: Option<&str>,
        typed: &str,
        server_url: String,
        events: &std::sync::Mutex<Vec<String>>,
    ) -> Result<()> {
        super::run(
            input,
            given.map(str::to_owned),
            &mut || {
                events.lock().unwrap().push("prompt".into());
                typed.to_owned()
            },
            None,
            Some(server_url),
            false,
            ExtractOpts::default(),
            &mut collector(),
        )
        .await
    }

    #[tokio::test]
    async fn a_share_is_looked_up_then_the_password_is_asked_once_then_it_is_opened() {
        // The two ends of the share lengths: the order is the same for each.
        for id in ["k7m9xq2p", "k7m29xqp4tna"] {
            let (server, url) = mock_server().await;
            mount_text_share(&server, id, b"top secret", "mypassword").await;
            let events = std::sync::Mutex::new(Vec::new());
            run_asking(id, None, "mypassword", url, &events).await.unwrap();
            assert_eq!(
                seen_paths(&server).await,
                vec![format!("/shares/{id}/access"), format!("/shares/{id}/open")],
                "{id}"
            );
            assert_eq!(*events.lock().unwrap(), ["prompt"], "asked once, after access");
        }
    }

    #[tokio::test]
    async fn a_session_code_asks_for_the_password_before_any_request_and_makes_no_access_request() {
        let (server, url) = mock_server().await;
        let events = std::sync::Mutex::new(Vec::new());
        let _ = run_asking("k7m9xq", None, "password", url, &events).await;
        assert_eq!(*events.lock().unwrap(), ["prompt"]);
        assert!(!seen_paths(&server).await.iter().any(|p| p.ends_with("/access")));
    }

    #[tokio::test]
    async fn a_prompted_password_that_is_too_short_is_refused_on_both_routes() {
        // A session (6 characters) and an upload share: each refuses an answer of "ab".
        for (id, looked_up) in [("k7m9xq", false), ("k7m29xqp4tna", true)] {
            let (server, url) = mock_server().await;
            if looked_up {
                mount_text_share(&server, id, b"x", "mypassword").await;
            }
            let events = std::sync::Mutex::new(Vec::new());
            let err = run_asking(id, None, "ab", url, &events).await.unwrap_err();
            assert!(err.to_string().contains("at least 3 characters"), "{id}");
            assert_eq!(*events.lock().unwrap(), ["prompt"], "{id}");
            let want: Vec<String> = if looked_up { vec![format!("/shares/{id}/access")] } else { vec![] };
            assert_eq!(seen_paths(&server).await, want, "{id}: nothing but the lookup is requested");
        }
    }

    #[test]
    fn ask_for_password_answers_empty_in_pipe_mode_without_the_prompt_and_the_prompt_otherwise() {
        let mut calls = 0;
        let mut prompt = || {
            calls += 1;
            "typed".to_owned()
        };
        assert_eq!(ask_for_password(true, &mut prompt), "");
        assert_eq!(ask_for_password(false, &mut prompt), "typed");
        assert_eq!(calls, 1, "the prompt is called only outside pipe mode");
    }

    #[test]
    fn a_password_of_exactly_the_minimum_length_is_accepted_and_one_character_fewer_is_refused() {
        let asked = std::cell::Cell::new(0);
        let mut ask = || {
            asked.set(asked.get() + 1);
            if asked.get() == 1 { "xyz" } else { "xy" }.to_owned()
        };
        assert_eq!(resolve_password(Some("abc"), &mut ask).unwrap(), "abc");
        assert!(resolve_password(Some("ab"), &mut ask).unwrap_err().to_string().contains("at least 3"));
        assert_eq!(asked.get(), 0, "a password given is never asked for");
        assert_eq!(resolve_password(None, &mut ask).unwrap(), "xyz");
        assert!(resolve_password(None, &mut ask).is_err(), "two characters from the prompt");
    }

    #[test]
    fn resolve_password_uses_the_given_one_asks_only_without_and_checks_the_length() {
        let mut asked = 0;
        let mut ask = || {
            asked += 1;
            "from the prompt".to_owned()
        };
        assert_eq!(resolve_password(Some("given"), &mut ask).unwrap(), "given");
        assert_eq!(resolve_password(None, &mut ask).unwrap(), "from the prompt");
        assert!(resolve_password(Some("ab"), &mut ask).is_err());
        assert_eq!(asked, 1);
        let mut empty = String::new;
        assert!(resolve_password(None, &mut empty).unwrap_err().to_string().contains("at least 3"));
    }

    // Task 234: an opener counts UTF-8 bytes (what the key derivation sees), at least 3, never scalars.
    // Vectors of the task 231 note, section 7 ("New open" column).
    const OPEN_PASSWORDS: [(&str, bool); 11] = [
        ("ab", false),
        ("abc", true),
        ("\u{e9}", false),
        ("\u{e9}a", true),
        ("e\u{301}a", true),
        ("\u{1F600}", true),
        ("\u{1F600}a", true),
        ("\u{65e5}\u{672c}", true),
        ("\u{65e5}\u{672c}\u{8a9e}", true),
        ("\u{1F44D}\u{1F3FD}", true),
        ("\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}", true),
    ];

    #[test]
    fn an_opener_counts_utf8_bytes_for_the_password() {
        for (password, accepted) in OPEN_PASSWORDS {
            let mut never = || unreachable!("a password was given");
            let got = resolve_password(Some(password), &mut never);
            assert_eq!(got.is_ok(), accepted, "resolve_password {password:?}");
            if !accepted {
                assert_eq!(got.unwrap_err().to_string(), "Password must be at least 3 characters.");
            }
            let mut ask = || password.to_owned();
            assert_eq!(resolve_password(None, &mut ask).is_ok(), accepted, "prompted {password:?}");
        }
    }

    #[tokio::test]
    async fn the_local_opener_counts_utf8_bytes_for_the_password() {
        for (password, accepted) in OPEN_PASSWORDS {
            // An accepted password goes on to find the sender: port 1 on 127.0.0.1 refuses the connection.
            let err = run_local(password, None, Some("127.0.0.1:1".into()), ExtractOpts::default(), &mut |_: &str| {})
                .await
                .unwrap_err()
                .to_string();
            assert_eq!(err == "Password must be at least 3 characters.", !accepted, "{password:?}: {err}");
        }
    }

    // ── the name check on the first frame, and names shown to the user (task 160) ──

    #[test]
    fn the_first_frame_check_accepts_text_a_file_without_details_and_a_plain_name() {
        let ok = |content_type: &str, details: Option<serde_json::Value>| {
            vet_payload(content_type, details.as_ref(), "out", ExtractOpts::default()).is_ok()
        };
        assert!(ok("text", None));
        assert!(ok("text", Some(serde_json::json!({"filename": "nul.txt"}))), "only a file has a name");
        assert!(ok("file", None), "a file without details is printed, not saved");
        assert!(ok("file", Some(serde_json::json!({"filename": "report.pdf", "mimeType": "application/pdf"}))));
        assert!(ok("file", Some(serde_json::json!({"mimeType": "x"}))), "a missing name is saved as received_file");
        assert!(ok("file", Some(serde_json::json!({"filename": ".hidden-file"}))), "a hidden FILE is fine");
    }

    #[test]
    fn the_first_frame_check_refuses_what_the_save_refuses_with_the_same_reason() {
        let cases = [
            ("../x.txt", "text/plain", "\"..\" traversal"),
            ("nul.txt", "text/plain", "reserved Windows device name"),
            ("a\u{1b}b.txt", "text/plain", "control character"),
            ("a:b.txt", "text/plain", "windows drive prefix"),
            (".hidden.zip", crate::archive::FOLDER_MIME, "a folder whose name starts with a dot is refused"),
            ("...zip", crate::archive::FOLDER_MIME, "the folder it would extract into is \"..\""),
        ];
        for (name, mime, reason) in cases {
            let details = serde_json::json!({"filename": name, "mimeType": mime});
            let refusal = vet_payload("file", Some(&details), "out", ExtractOpts::default()).unwrap_err();
            assert_eq!(refusal.reason(), reason, "{name:?}");
            let saved = save_received_file(b"x", name, mime, "no-such-out-dir", ExtractOpts::default()).unwrap_err();
            assert_eq!(saved.to_string(), refusal.to_string(), "{name:?}: the save says what the first-frame check says");
            assert!(saved.downcast_ref::<NameRefusal>().is_some());
        }
        // `--no-extract` skips only the folder rule, as in the save.
        let details = serde_json::json!({"filename": ".hidden.zip", "mimeType": crate::archive::FOLDER_MIME});
        let no_extract = ExtractOpts { no_extract: true, replace_delete: false, yes: false };
        assert!(vet_payload("file", Some(&details), "out", no_extract).is_ok());
    }

    /// An output folder whose own name holds an ESC and a right-to-left override.
    fn hostile_out() -> (tempfile::TempDir, String) {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("o\u{1b}[31mu\u{202e}t");
        std::fs::create_dir(&out).unwrap();
        let dir = out.to_str().unwrap().to_owned();
        (root, dir)
    }

    const HOSTILE_SHOWN: &str = "o\\u{1b}[31mu\\u{202e}t";

    /// Everything the logger and the display printed on this thread since the last call.
    fn printed() -> String {
        let mut lines = crate::commands::log::take_captured();
        lines.extend(crate::commands::display::take_captured());
        lines.join("\n")
    }

    fn assert_shown_escaped(text: &str) {
        assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'), "a raw control character reached the output: {text:?}");
        assert!(text.contains(HOSTILE_SHOWN), "the name is shown escaped: {text}");
    }

    #[test]
    fn the_saved_line_shows_the_path_escaped() {
        let (_root, dir) = hostile_out();
        let _ = printed();
        save_received_file(b"x", "a.txt", "text/plain", &dir, ExtractOpts::default()).unwrap();
        let text = printed();
        assert!(text.contains("Saved: "), "{text}");
        assert_shown_escaped(&text);
    }

    #[test]
    fn the_saved_line_shows_a_received_name_with_a_bidirectional_override_escaped() {
        // The portable rule refuses control characters but lets a right-to-left override through
        // (it is not a control character): it must not reach the terminal either.
        let a = arena();
        let _ = printed();
        save_received_file(b"x", "evil\u{202e}txt.exe", "text/plain", a.dir(), ExtractOpts::default()).unwrap();
        let text = printed();
        assert!(!text.contains('\u{202e}') && text.contains("evil\\u{202e}txt.exe"), "{text}");
    }

    fn zip_with_a_link_named(link: &str) -> Vec<u8> {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut buf);
        let options = zip::write::SimpleFileOptions::default();
        writer.start_file("a.txt", options).unwrap();
        writer.write_all(b"x").unwrap();
        writer.add_symlink(link, "a.txt", options).unwrap();
        writer.finish().unwrap();
        buf.into_inner()
    }

    #[test]
    fn the_extracted_line_and_the_symlink_warning_show_names_escaped() {
        let (_root, dir) = hostile_out();
        let _ = printed();
        let zip_bytes = zip_with_a_link_named("ln\u{202e}k");
        save_received_file(&zip_bytes, "proj.zip", crate::archive::FOLDER_MIME, &dir, ExtractOpts::default()).unwrap();
        let text = printed();
        assert!(text.contains("Skipping symlink in archive: ln\\u{202e}k"), "{text}");
        assert!(text.contains("Extracted into "), "{text}");
        assert_shown_escaped(&text);
    }

    #[test]
    fn the_archive_kept_message_shows_the_path_escaped() {
        let (_root, dir) = hostile_out();
        let err = save_received_file(b"not a zip", "proj.zip", crate::archive::FOLDER_MIME, &dir, ExtractOpts::default())
            .unwrap_err()
            .to_string();
        // The first line is the archive error, which shows the user's own `-o` path as the
        // file system gives it; the path of the kept archive (received name included) is escaped.
        let kept = err.split("The received archive was kept at").nth(1).expect("the archive is named");
        assert_shown_escaped(kept);
    }

    #[test]
    fn the_write_refusal_shows_the_name_escaped() {
        let a = arena();
        let target = a.out.join("taken.txt");
        std::fs::write(&target, b"original").unwrap();
        let err = write_new_file(&target, b"new", "t\u{1b}x\u{202e}.txt").unwrap_err().to_string();
        assert!(!err.contains('\u{1b}') && !err.contains('\u{202e}') && err.contains("t\\u{1b}x\\u{202e}.txt"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }

    /// The behaviour is tested above (each message, with a hostile name); this keeps a new
    /// message from slipping in unescaped: no production line of this file prints a path with
    /// `.display()` or a name with `{:?}` or `{name}`, and the five messages use the helper.
    #[test]
    fn no_message_in_this_file_shows_a_path_or_a_name_without_the_helper() {
        let code = production_half();
        for raw in [".display()", "{name:?}", "{name}", "{filename}", "{filepath", "{path:?}"] {
            assert_eq!(code.matches(raw).count(), 0, "`{raw}` in a production message: use escape_name / escape_path");
        }
        assert_eq!(code.matches("escape_path(").count(), 4, "Saved, the symlink warning, Extracted into and archive kept");
        assert_eq!(code.matches("escape_name(").count(), 2, "the write refusal and the verbose metadata line");
        assert_eq!(code.matches("NameRefusal::new(").count(), 1, "the refusal text is built by the one helper-using constructor");
    }

    #[test]
    fn a_save_that_cannot_find_a_free_name_writes_nothing() {
        let a = arena();
        std::fs::write(a.out.join("a.txt"), b"original").unwrap();
        for i in 1..=999 {
            std::fs::write(a.out.join(format!("a ({i}).txt")), b"copy").unwrap();
        }
        let before = a.listing();
        let err = save_received_file(b"new", "a.txt", "text/plain", a.dir(), ExtractOpts::default()).unwrap_err().to_string();
        assert!(err.starts_with("Cannot save") && err.ends_with("Nothing was written."), "{err}");
        assert_eq!(a.listing(), before, "nothing was created, nothing was overwritten");
        assert_eq!(std::fs::read(a.out.join("a.txt")).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn a_saved_zip_swapped_for_a_link_to_another_zip_while_it_is_extracted_is_not_the_archive_extracted() {
        // Task 170: the archive is extracted from the bytes received, not reopened from the file
        // just saved, so a program that can write in `-o` cannot substitute another zip for it.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let other = work.path().join("other.zip");
        let src = work.path().join("evil");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("evil.txt"), b"theirs").unwrap();
        crate::archive::pack(&src, &other).unwrap();
        let a = arena();
        let (zip, target) = (a.out.join("proj.zip"), other.clone());
        let mut done = false;
        let _hook = crate::safe_dir::on_race(move |op, _| {
            if !done && op == "make_dir" {
                done = true;
                std::fs::remove_file(&zip).unwrap();
                std::os::unix::fs::symlink(&target, &zip).unwrap();
            }
            Ok(())
        });
        save_received_file(&zip_bytes, "proj.zip", crate::archive::FOLDER_MIME, a.dir(), ExtractOpts::default()).unwrap();
        assert!(a.out.join("proj/readme.txt").is_file() && !a.out.join("proj/evil.txt").exists());
        assert!(other.is_file(), "the other zip is not removed: only the link was");
        assert!(!a.out.join("proj.zip").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_saved_zip_swapped_for_a_link_right_after_it_is_saved_is_not_the_archive_extracted() {
        // Task 170: the swap happens before anything could open the saved file by path again.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let other = work.path().join("other.zip");
        let src = work.path().join("evil");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("evil.txt"), b"theirs").unwrap();
        crate::archive::pack(&src, &other).unwrap();
        let a = arena();
        let (zip, target) = (a.out.join("proj.zip"), other.clone());
        let mut done = false;
        let _hook = crate::safe_dir::on_race(move |op, _| {
            if !done && op == "saved" {
                done = true;
                std::fs::remove_file(&zip).unwrap();
                std::os::unix::fs::symlink(&target, &zip).unwrap();
            }
            Ok(())
        });
        save_received_file(&zip_bytes, "proj.zip", crate::archive::FOLDER_MIME, a.dir(), ExtractOpts::default()).unwrap();
        assert!(a.out.join("proj/readme.txt").is_file() && !a.out.join("proj/evil.txt").exists());
        assert!(other.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn a_destination_name_given_to_a_sibling_after_the_extraction_is_not_pruned_instead() {
        // `--replace-delete` prunes through the destination that was extracted into, not through
        // its name: the swap happens at the last rename of the extraction, before the prune.
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let a = arena();
        std::fs::create_dir_all(a.out.join("proj")).unwrap();
        std::fs::write(a.out.join("proj/stale.txt"), b"stale").unwrap();
        std::fs::create_dir_all(a.out.join("sibling")).unwrap();
        std::fs::write(a.out.join("sibling/mine.txt"), b"mine").unwrap();
        let (out, mut done) = (a.out.clone(), false);
        let _hook = crate::safe_dir::on_race(move |op, shown| {
            if !done && op == "rename" && shown.starts_with(out.join("proj")) {
                done = true;
                std::fs::rename(out.join("proj"), out.join("proj.moved")).unwrap();
                std::fs::rename(out.join("sibling"), out.join("proj")).unwrap();
            }
            Ok(())
        });
        let opts = ExtractOpts { replace_delete: true, ..ExtractOpts::default() };
        save_received_file(&zip_bytes, "proj.zip", crate::archive::FOLDER_MIME, a.dir(), opts).unwrap();
        assert_eq!(std::fs::read(a.out.join("proj/mine.txt")).unwrap(), b"mine", "the sibling's file is not pruned");
        assert!(!a.out.join("proj.moved/stale.txt").exists(), "the extracted folder was the one pruned");
        assert!(a.out.join("proj.moved/readme.txt").is_file());
    }

    // ── task 296: -o is prepared before the first request ────────────────────

    /// True when permission bits do not bind this user (root), as `safe_dir` tests detect it.
    #[cfg(unix)]
    fn permissions_do_not_bind_here() -> bool {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let free = std::fs::write(t.path().join("probe"), b"x").is_ok();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        free
    }

    #[tokio::test]
    async fn a_missing_output_folder_two_levels_deep_is_created_and_the_file_saved_in_it() {
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "note.txt").await;
        let a = arena();
        let target = a.root.path().join("new/deeper");
        run("k7m29xqp4tna", "mypassword", Some(target.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap();
        assert_eq!(std::fs::read(target.join("note.txt")).unwrap(), b"payload");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 1, "the file and nothing else");
    }

    #[tokio::test]
    async fn a_missing_output_folder_receives_an_extracted_folder_share() {
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        let (server, url) = mock_server().await;
        mount_folder_share(&server, "fs296001", &zip_bytes, "folderpass", "proj.zip").await;
        let a = arena();
        let target = a.root.path().join("new");
        run("fs296001", "folderpass", Some(target.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut |_| {})
            .await
            .unwrap();
        assert_eq!(std::fs::read(target.join("proj/readme.txt")).unwrap(), b"read me");
        assert!(!target.join("proj.zip").exists());
    }

    #[tokio::test]
    async fn an_output_path_that_is_a_file_makes_no_request() {
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "note.txt").await;
        let a = arena();
        let target = a.root.path().join("sentinel.txt");
        let err = run("k7m29xqp4tna", "mypassword", Some(target.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("is a file, not a folder. Choose another -o. Nothing was received."), "{err}");
        assert!(seen_paths(&server).await.is_empty(), "no request was made");
        assert_eq!(std::fs::read(&target).unwrap(), b"keep me");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_output_folder_that_cannot_be_created_makes_no_request() {
        use std::os::unix::fs::PermissionsExt;
        let root = permissions_do_not_bind_here();
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "note.txt").await;
        let a = arena();
        let parent = a.root.path().join("locked");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        let target = parent.join("new");
        let result = run("k7m29xqp4tna", "mypassword", Some(target.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector()).await;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        if root {
            // Permission bits do not bind root: the folder is made and the file saved.
            result.unwrap();
            assert_eq!(std::fs::read(target.join("note.txt")).unwrap(), b"payload");
            return;
        }
        let err = result.unwrap_err().to_string();
        assert!(err.starts_with("Cannot create the output folder \"") && err.ends_with("Nothing was received."), "{err}");
        assert!(seen_paths(&server).await.is_empty());
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_existing_output_folder_that_cannot_be_written_makes_no_request() {
        use std::os::unix::fs::PermissionsExt;
        let root = permissions_do_not_bind_here();
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "note.txt").await;
        let a = arena();
        std::fs::set_permissions(&a.out, std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = run("k7m29xqp4tna", "mypassword", Some(a.dir().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector()).await;
        std::fs::set_permissions(&a.out, std::fs::Permissions::from_mode(0o755)).unwrap();
        if root {
            // Permission bits do not bind root: the file is saved.
            result.unwrap();
            assert_eq!(std::fs::read(a.out.join("note.txt")).unwrap(), b"payload");
            return;
        }
        let err = result.unwrap_err().to_string();
        assert!(err.starts_with("Cannot save files in the output folder \"") && err.ends_with("Nothing was received."), "{err}");
        assert!(seen_paths(&server).await.is_empty());
        assert_eq!(a.listing(), pristine());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_dangling_link_as_the_output_folder_makes_no_request_and_creates_nothing_at_its_target() {
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "note.txt").await;
        let a = arena();
        let gone = a.root.path().join("gone");
        let link = a.root.path().join("link");
        std::os::unix::fs::symlink(&gone, &link).unwrap();
        let err = run("k7m29xqp4tna", "mypassword", Some(link.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("Cannot create the output folder \""), "{err}");
        assert!(seen_paths(&server).await.is_empty());
        assert!(!gone.exists(), "nothing was made at the link's target");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_to_a_folder_as_the_output_folder_still_receives_into_it() {
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "note.txt").await;
        let a = arena();
        let link = a.root.path().join("link");
        std::os::unix::fs::symlink(&a.out, &link).unwrap();
        run("k7m29xqp4tna", "mypassword", Some(link.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap();
        assert_eq!(std::fs::read(a.out.join("note.txt")).unwrap(), b"payload");
    }

    #[tokio::test]
    async fn the_write_check_leaves_nothing_and_never_touches_an_entry_of_its_name() {
        let (server, url) = mock_server().await;
        mount_file_share(&server, "k7m29xqp4tna", b"payload", "mypassword", "note.txt").await;
        let a = arena();
        let first = a.out.join(format!(".nullseal-probe-{}-0", std::process::id()));
        std::fs::write(&first, b"not yours").unwrap();
        run("k7m29xqp4tna", "mypassword", Some(a.dir().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&first).unwrap(), b"not yours");
        let mut names: Vec<String> = std::fs::read_dir(&a.out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, [first.file_name().unwrap().to_string_lossy().into_owned(), "note.txt".to_owned()]);
    }

    #[tokio::test]
    async fn a_hostile_name_into_a_missing_output_folder_is_still_refused() {
        let work = tempfile::tempdir().unwrap();
        let zip_bytes = packed_folder_bytes(work.path());
        for (id, folder) in [("k7m29xqp4tna", false), ("fs296002", true)] {
            let (server, url) = mock_server().await;
            if folder {
                mount_folder_share(&server, id, &zip_bytes, "mypassword", "../x.zip").await;
            } else {
                mount_file_share(&server, id, b"payload", "mypassword", "../x.txt").await;
            }
            let a = arena();
            let target = a.root.path().join("new");
            let err = run(id, "mypassword", Some(target.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
                .await
                .unwrap_err()
                .to_string();
            assert!(err.starts_with("Refused the received file name"), "{err}");
            let mut expected = pristine();
            expected.push("new/".to_owned());
            expected.sort();
            assert_eq!(a.listing(), expected, "nothing beside or above -o, nothing in it");
        }
    }

    #[tokio::test]
    async fn a_text_share_with_a_missing_output_folder_prints_and_creates_the_folder() {
        // Owner decision 2026-12-15: the rule holds for every payload.
        let (server, url) = mock_server().await;
        mount_text_share(&server, "k7m29xqp4tna", b"just text", "mypassword").await;
        LOGGED.with(|l| l.borrow_mut().clear());
        let a = arena();
        let target = a.root.path().join("new");
        run("k7m29xqp4tna", "mypassword", Some(target.to_str().unwrap().to_owned()), Some(url), false, ExtractOpts::default(), &mut collector())
            .await
            .unwrap();
        assert_eq!(LOGGED.with(|l| l.borrow().clone()), ["just text"]);
        assert!(target.is_dir());
    }

    #[tokio::test]
    async fn a_p2p_code_with_an_unusable_output_makes_no_request_and_never_prompts() {
        let (server, url) = mock_server().await;
        let a = arena();
        let target = a.root.path().join("sentinel.txt");
        let mut asked = false;
        let err = super::run(
            "k7m9xq",
            None,
            &mut || {
                asked = true;
                String::new()
            },
            Some(target.to_str().unwrap().to_owned()),
            Some(url),
            false,
            ExtractOpts::default(),
            &mut collector(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("is a file, not a folder"), "{err}");
        assert!(!asked, "the password prompt was not reached");
        assert!(seen_paths(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_local_receive_with_an_unusable_output_never_connects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let a = arena();
        let target = a.root.path().join("sentinel.txt");
        let err = run_local("mypassword", Some(target.to_str().unwrap().to_owned()), Some(addr), ExtractOpts::default(), &mut |_: &str| {})
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("is a file, not a folder"), "{err}");
        let accepted = tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "nothing connected");
    }

    #[test]
    fn source_shape_the_output_folder_is_prepared_before_any_request() {
        let code = production_half();
        let run_at = code.find("pub async fn run(").expect("run");
        let run_body = &code[run_at..];
        let route = run_body.find("get_route::route(").expect("route");
        let prep = run_body.find("prepare_output_dir(").expect("run prepares -o");
        let server = run_body.find("run_server(").expect("run_server");
        let p2p = run_body.find("run_p2p(").expect("run_p2p");
        assert!(route < prep && prep < server && prep < p2p, "in run: after the route, before either path");
        let local_at = code.find("pub async fn run_local(").expect("run_local");
        let local_body = &code[local_at..];
        let short = local_body.find("password.len() < MIN_PASSWORD_LEN").expect("the length check");
        let prep = local_body.find("prepare_output_dir(").expect("run_local prepares -o");
        let discover = local_body.find("discover_addr").expect("discovery");
        assert!(short < prep && prep < discover, "in run_local: after the length check, before discovery");
    }

    // ── get --clipboard (task 320) ────────────────────────────────────────────

    use crate::clipboard::{fake, get_and_copy, CopyRefused, WriteError};

    /// What a run of `get --clipboard` left behind.
    struct Copying {
        code: i32,
        printed: Vec<String>,
        /// Every line of the log and of the status lines, at any verbosity, of this thread.
        shown: String,
        events: Vec<&'static str>,
    }

    /// `get --clipboard` as `main` runs it, over a clipboard in memory.
    async fn copying(clipboard: &mut fake::Fake, get: impl AsyncFnOnce(&mut dyn FnMut(&str)) -> Result<()>) -> Copying {
        let _mode = crate::commands::log::hold_normal_mode();
        copying_in_this_mode(clipboard, get).await
    }

    async fn copying_in_this_mode(clipboard: &mut fake::Fake, get: impl AsyncFnOnce(&mut dyn FnMut(&str)) -> Result<()>) -> Copying {
        let _ = (crate::commands::log::take_captured(), crate::commands::display::take_captured(), fake::take_events(), hold_seen::take());
        let mut printed = Vec::new();
        let mut print = |s: &str| {
            fake::note("print");
            printed.push(s.to_owned());
        };
        let code = get_and_copy(clipboard, &mut print, get).await;
        let shown = [crate::commands::log::take_captured(), crate::commands::display::take_captured()].concat().join("\n");
        Copying { code, printed, shown, events: fake::take_events() }
    }

    #[tokio::test]
    async fn a_clipboard_that_cannot_take_a_text_ends_get_before_the_question_and_before_any_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let core = format!("http://{address}");
        for refused in [CopyRefused::NotOnLinux, CopyRefused::OverSsh, CopyRefused::CannotOpen] {
            for link in [Some("s/k7m29xqp4tna"), Some("p2p/k7m9xq"), None] {
                let mut clipboard = fake::Fake::new();
                clipboard.refused = Some(refused);
                let ran = copying(&mut clipboard, async |out: &mut dyn FnMut(&str)| {
                    let mut ask = || {
                        fake::note("ask");
                        "mypassword".to_owned()
                    };
                    match link {
                        Some(link) => super::run(link, None, &mut ask, None, Some(core.clone()), false, ExtractOpts::default(), out).await,
                        None => run_local(ask(), None, Some(address.clone()), ExtractOpts::default(), out).await,
                    }
                });
                let ran = tokio::time::timeout(std::time::Duration::from_secs(60), ran).await.expect("refused, not waiting");
                assert_eq!((ran.code, ran.events), (1, vec!["check"]), "{link:?}: nothing asked");
                assert!(ran.shown.ends_with(&refused.to_string()), "{}", ran.shown);
                assert!(ran.printed.is_empty());
                let connected = tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
                assert!(connected.is_err(), "{link:?}: something connected");
            }
        }
    }

    /// Task 364: a web clip is a saved file, so `--clipboard` saves it and copies nothing, and nothing of
    /// it reaches `out`, the log or the clipboard.
    #[tokio::test]
    async fn get_clipboard_on_a_web_clip_saves_the_file_and_copies_nothing() {
        let body = crate::clip::tests::container(b"<a title=\"CLIP-CANARY\">CLIP-CANARY</a><img alt=\"CLIP-CANARY\">", &[]);
        let server = crate::clip::tests::html_core("k7m29xqp4tna", "mypassword", &body).await;
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().to_str().unwrap().to_owned();
        let core = server.uri();
        let mut clipboard = fake::Fake::new();
        let ran = copying(&mut clipboard, async |print: &mut dyn FnMut(&str)| {
            super::run("s/k7m29xqp4tna", Some("mypassword".to_owned()), &mut String::new, Some(dir), Some(core), false, ExtractOpts::default(), print).await
        })
        .await;
        assert_untouched(&ran, &clipboard);
        assert!(ran.shown.ends_with(NOTHING_COPIED), "{}", ran.shown);
        assert!(ran.printed.is_empty(), "{:?}", ran.printed);
        assert!(!ran.shown.contains("CANARY"), "{}", ran.shown);
        assert!(std::fs::read_to_string(out.path().join("nullseal-k7m29xqp4tna.html")).unwrap().contains("CLIP-CANARY"));
    }

    /// `open` judges a web clip before `deliver` has it; `deliver` still saves nothing of one that is
    /// not a clip, and says the share is damaged.
    #[test]
    fn deliver_refuses_a_damaged_web_clip_and_saves_no_file() {
        for body in [b"NSC1".to_vec(), crate::clip::tests::container(b"<script>x</script>", &[])] {
            let out = tempfile::tempdir().unwrap();
            let dir = out.path().to_str().unwrap();
            let err = super::deliver(&body, &crate::envelope::Kind::Html, "k7m29xqp4tna", Some(dir), ExtractOpts::default(), &mut collector())
                .unwrap_err();
            assert_eq!(err.to_string(), crate::envelope::EnvelopeError::Damaged.to_string());
            assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
        }
    }

    /// Every kind of character a copy could change, and a canary no line may hold.
    const RECEIVED: &str = "  COPY-CANARY\r\n🔑 é\r\n\n";
    const COUNTS: &str = "Copied to the clipboard: 21 characters, 3 lines";
    const SHOWN_INSTEAD: &str = "The text could not be copied to the clipboard, so it is shown instead.";
    const NOTHING_COPIED: &str = "Nothing was copied: --clipboard is for texts.";

    /// The text was copied, byte for byte, and only its counts were shown.
    fn assert_copied(ran: &Copying, clipboard: &fake::Fake, text: &str) {
        assert_eq!(ran.code, 0, "{}", ran.shown);
        assert_eq!(clipboard.holds, text);
        assert!(ran.printed.is_empty(), "{:?}", ran.printed);
        assert_eq!(ran.shown.matches("Copied to the clipboard").count(), 1);
        assert!(!ran.shown.contains("CANARY"), "{}", ran.shown);
    }

    /// The copy failed: the text was printed once, with one warning, and the exit code is 1.
    fn assert_shown_instead(ran: &Copying, text: &str) {
        assert_eq!(ran.code, 1, "{}", ran.shown);
        assert_eq!(ran.printed, [text]);
        assert_eq!(ran.shown.matches(SHOWN_INSTEAD).count(), 1, "{}", ran.shown);
        assert!(!ran.shown.contains("CANARY") && !ran.shown.contains("Copied"), "{}", ran.shown);
    }

    /// Nothing was copied, said once, and the user's own clipboard was left alone.
    fn assert_untouched(ran: &Copying, clipboard: &fake::Fake) {
        assert_eq!(ran.code, 0, "{}", ran.shown);
        assert_eq!(clipboard.holds, fake::BEFORE);
        assert!(!ran.events.contains(&"write") && !ran.events.contains(&"clear"), "{:?}", ran.events);
        assert_eq!(ran.shown.matches("Nothing was copied").count(), 1, "{}", ran.shown);
        assert!(ran.shown.ends_with(NOTHING_COPIED), "{}", ran.shown);
        assert!(!ran.shown.contains("CANARY"), "{}", ran.shown);
    }

    /// `get <upload share> --clipboard`; also how often the share was opened.
    async fn copying_an_upload(clipboard: &mut fake::Fake, content: &[u8], file: Option<(&str, &str)>, output: Option<String>) -> (Copying, usize) {
        let (server, url) = mock_server().await;
        mount_share(&server, "k7m29xqp4tna", content, "mypassword", file).await;
        let ran = copying(clipboard, async |out: &mut dyn FnMut(&str)| {
            run("k7m29xqp4tna", "mypassword", output, Some(url), false, ExtractOpts::default(), out).await
        })
        .await;
        let opened = seen_paths(&server).await.iter().filter(|p| p.ends_with("/open")).count();
        (ran, opened)
    }

    #[tokio::test]
    async fn a_received_upload_is_copied_byte_for_byte_and_not_shown() {
        let mut clipboard = fake::Fake::new();
        let (ran, opened) = copying_an_upload(&mut clipboard, RECEIVED.as_bytes(), None, None).await;
        assert_copied(&ran, &clipboard, RECEIVED);
        assert!(ran.shown.contains(COUNTS), "{}", ran.shown);
        assert_eq!((ran.events, opened), (vec!["check", "write"], 1));
    }

    /// A password-type secret is sealed as such, and copied like a text.
    #[tokio::test]
    async fn a_received_password_secret_is_copied() {
        let (server, url) = mock_server().await;
        let id = "k7m29xqp4tna";
        let sealed = crate::envelope::build(&crate::envelope::Kind::of_upload("password", None), id, RECEIVED.as_bytes()).unwrap();
        mount_share_sealing(&server, id, &sealed, RECEIVED.len(), "mypassword", "password", None).await;
        let mut clipboard = fake::Fake::new();
        let ran = copying(&mut clipboard, async |out: &mut dyn FnMut(&str)| {
            run(id, "mypassword", None, Some(url), false, ExtractOpts::default(), out).await
        })
        .await;
        assert_copied(&ran, &clipboard, RECEIVED);
    }

    #[tokio::test]
    async fn an_upload_that_cannot_be_copied_is_printed_once_and_the_clipboard_cleared() {
        let mut clipboard = fake::Fake::failing(WriteError::Unfinished);
        let (ran, opened) = copying_an_upload(&mut clipboard, RECEIVED.as_bytes(), None, None).await;
        assert_shown_instead(&ran, RECEIVED);
        assert!(!ran.shown.contains("Part of the text"), "{}", ran.shown);
        assert_eq!(clipboard.holds, "", "no unmarked text stays there");
        assert_eq!((ran.events, opened), (vec!["check", "write", "print", "clear"], 1));

        let mut clipboard = fake::Fake::failing(WriteError::Unfinished);
        clipboard.clear_fails = true;
        let (ran, _) = copying_an_upload(&mut clipboard, RECEIVED.as_bytes(), None, None).await;
        assert_shown_instead(&ran, RECEIVED);
        assert!(ran.shown.ends_with("Part of the text may be on the clipboard."), "{}", ran.shown);
    }

    #[tokio::test]
    async fn a_busy_clipboard_and_a_text_with_a_nul_leave_the_users_own_text_there() {
        let mut busy = fake::Fake::failing(WriteError::NothingWritten);
        let (ran, opened) = copying_an_upload(&mut busy, RECEIVED.as_bytes(), None, None).await;
        assert_shown_instead(&ran, RECEIVED);
        assert_eq!((ran.events, opened), (vec!["check", "write", "print"], 1));
        assert_eq!(busy.holds, fake::BEFORE);

        let mut clipboard = fake::Fake::new();
        let (ran, _) = copying_an_upload(&mut clipboard, b"COPY-CANARY\0after", None, None).await;
        assert_shown_instead(&ran, "COPY-CANARY\0after");
        assert_eq!(ran.events, ["check", "print"], "never written");
        assert_eq!(clipboard.holds, fake::BEFORE);
    }

    #[tokio::test]
    async fn a_file_a_folder_and_binary_data_leave_the_clipboard_alone() {
        let dir = tempfile::tempdir().unwrap();
        let output = || Some(dir.path().to_str().unwrap().to_owned());
        let mut clipboard = fake::Fake::new();
        let (ran, _) = copying_an_upload(&mut clipboard, b"file body", Some(("note.txt", "application/octet-stream")), output()).await;
        assert_untouched(&ran, &clipboard);
        assert!(ran.printed.is_empty());
        assert_eq!(std::fs::read(dir.path().join("note.txt")).unwrap(), b"file body");

        let work = tempfile::tempdir().unwrap();
        let zip = packed_folder_bytes(work.path());
        let (ran, _) = copying_an_upload(&mut clipboard, &zip, Some(("proj.zip", crate::archive::FOLDER_MIME)), output()).await;
        assert_untouched(&ran, &clipboard);
        assert!(ran.printed.is_empty());
        assert_eq!(std::fs::read(dir.path().join("proj/readme.txt")).unwrap(), b"read me");

        let (ran, _) = copying_an_upload(&mut clipboard, b"\xffCOPY-CANARY", None, None).await;
        assert_untouched(&ran, &clipboard);
        assert_eq!(ran.printed, ["(binary data)"]);
    }

    #[tokio::test]
    async fn an_error_before_the_text_arrived_is_the_error_of_get() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET")).respond_with(core_not_found()).mount(&server).await;
        let mut clipboard = fake::Fake::new();
        let ran = copying(&mut clipboard, async |out: &mut dyn FnMut(&str)| {
            run("k7m29xqp4tna", "mypassword", None, Some(url), false, ExtractOpts::default(), out).await
        })
        .await;
        assert_eq!((ran.code, ran.events), (1, vec!["check"]));
        assert!(ran.shown.ends_with("✗ Share not found or already destroyed"), "{}", ran.shown);
        assert_eq!(clipboard.holds, fake::BEFORE);
    }

    /// An error of `get` after the copy stands: its sentence, exit 1, and the text is copied.
    #[tokio::test]
    async fn an_error_after_the_copy_is_the_error_of_get() {
        let mut clipboard = fake::Fake::new();
        let ran = copying(&mut clipboard, async |out: &mut dyn FnMut(&str)| {
            out("made-up");
            bail!("made-up error")
        })
        .await;
        assert_eq!((ran.code, clipboard.holds.as_str()), (1, "made-up"));
        assert!(ran.shown.ends_with("Copied to the clipboard: 7 characters, 1 line\n  ✗ made-up error"), "{}", ran.shown);
    }

    /// Restores the verbosity when dropped.
    struct PipeMode<'a>(#[allow(dead_code)] std::sync::RwLockWriteGuard<'a, ()>);

    impl PipeMode<'_> {
        fn on() -> Self {
            let guard = crate::commands::log::exclusive_mode();
            crate::commands::log::init(crate::commands::log::Verbosity::Pipe);
            Self(guard)
        }
    }

    impl Drop for PipeMode<'_> {
        fn drop(&mut self) {
            crate::commands::log::init(crate::commands::log::Verbosity::Normal);
        }
    }

    /// `printed` is stdout. What the log prints in this mode is held by the tests of `log`; the
    /// warnings go through `display`, which captures only what it prints. No real transfer here:
    /// the mode belongs to the process, so it is changed for a moment only.
    #[tokio::test]
    async fn with_pipe_stdout_holds_a_text_only_when_it_could_not_be_copied() {
        let pipe = PipeMode::on();
        let mut rows = Vec::new();
        for (received, fails, code, stdout, holds) in [
            (Some(RECEIVED), None, 0, vec![], RECEIVED),
            (Some(RECEIVED), Some(WriteError::Unfinished), 1, vec![RECEIVED], ""),
            (Some("(binary data)"), None, 0, vec!["(binary data)"], fake::BEFORE),
            // A file, a folder or a sync hands over no text.
            (None, None, 0, vec![], fake::BEFORE),
        ] {
            let mut clipboard = fake::Fake::new();
            clipboard.fails = fails;
            let ran = copying_in_this_mode(&mut clipboard, async |out: &mut dyn FnMut(&str)| {
                received.into_iter().for_each(out);
                Ok(())
            })
            .await;
            rows.push((ran, clipboard.holds, code, stdout, holds));
        }
        // Before any assertion: a panic with the lock held would fail the tests that wait for it.
        drop(pipe);
        for (ran, held, code, stdout, holds) in rows {
            assert_eq!((ran.code, held.as_str()), (code, holds));
            assert_eq!(ran.printed, stdout);
            assert!(!ran.shown.contains(SHOWN_INSTEAD) && !ran.shown.contains(NOTHING_COPIED), "no warning: {}", ran.shown);
        }
    }

    /// A real share over the fake core's relay, received with `get --clipboard`. The sender ended confirmed.
    async fn copying_over_p2p(clipboard: &mut fake::Fake, content: &str, kind: &str, output: Option<String>) -> Copying {
        use crate::fake_core::{joined, start, Script};
        let core = start("k7m9xq", Script::new(|_| vec![joined()]).with_relay()).await;
        let mut quiet = |_: &str| {};
        let sender = super::super::share::run(content, "mypassword", "p2p", kind, Some(core.url.clone()), None, true, false, &mut quiet);
        let recipient = copying(clipboard, async |out: &mut dyn FnMut(&str)| {
            while core.created.lock().unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            run("k7m9xq", "mypassword", output, Some(core.url.clone()), false, ExtractOpts::default(), out).await
        });
        let (ran, sent) = tokio::time::timeout(std::time::Duration::from_secs(120), async { tokio::join!(recipient, sender) })
            .await
            .expect("the transfer finishes");
        sent.expect("the sender ends confirmed");
        ran
    }

    #[tokio::test(flavor = "current_thread")]
    async fn over_p2p_the_text_is_copied_or_printed_before_it_is_confirmed() {
        let mut clipboard = fake::Fake::new();
        let ran = copying_over_p2p(&mut clipboard, RECEIVED, "txt", None).await;
        assert_copied(&ran, &clipboard, RECEIVED);
        assert!(ran.shown.contains(COUNTS), "{}", ran.shown);
        assert_eq!(ran.events, ["check", "write", "confirmed"]);

        let mut clipboard = fake::Fake::failing(WriteError::Unfinished);
        let ran = copying_over_p2p(&mut clipboard, RECEIVED, "pwd", None).await;
        assert_shown_instead(&ran, RECEIVED);
        assert_eq!(ran.events, ["check", "write", "print", "clear", "confirmed"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sync_leaves_the_clipboard_alone() {
        let source = tempfile::Builder::new().prefix("made-up-").tempdir().unwrap();
        std::fs::write(source.path().join("a.txt"), b"synced").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut clipboard = fake::Fake::new();
        let ran = copying_over_p2p(&mut clipboard, source.path().to_str().unwrap(), "sync", Some(dir.path().to_str().unwrap().to_owned())).await;
        assert_untouched(&ran, &clipboard);
        assert!(ran.printed.is_empty());
        assert_eq!(std::fs::read(dir.path().join(source.path().file_name().unwrap()).join("a.txt")).unwrap(), b"synced");
    }

    /// `get --local --clipboard` against the real data sender on 127.0.0.1. The fake core stands in for
    /// the sender's relay: it answers the join and announces the data port.
    async fn copying_locally(clipboard: &mut fake::Fake, content_type: &str, file_metadata: Option<serde_json::Value>, output: Option<String>) -> Copying {
        use super::super::local_tcp::{announce, send, SendJob, SendOptions, SenderSignals};
        use crate::fake_core::{joined, start, Script};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let relay = start("local", Script::new(move |_| vec![joined(), ("p2p:metadata", announce("127.0.0.1", port))])).await;
        let address = relay.url.trim_start_matches("http://").to_owned();

        let job = SendJob { bytes: RECEIVED.as_bytes(), content_type, file_metadata };
        let (_complete, mut complete) = tokio::sync::mpsc::unbounded_channel();
        let (_gone, mut peer_gone) = tokio::sync::mpsc::unbounded_channel();
        let options = SendOptions::production();
        let sender = async {
            let mut signals = SenderSignals { complete: &mut complete, peer_gone: &mut peer_gone };
            send(&listener, "mypassword", &job, &options, &mut signals).await.expect("the sender ends confirmed");
            fake::note("sender confirmed");
        };
        let recipient = copying(clipboard, async |out: &mut dyn FnMut(&str)| {
            run_local("mypassword", output, Some(address), ExtractOpts::default(), out).await
        });
        let (ran, ()) = tokio::time::timeout(std::time::Duration::from_secs(120), async { tokio::join!(recipient, sender) })
            .await
            .expect("the transfer finishes");
        ran
    }

    #[tokio::test(flavor = "current_thread")]
    async fn over_the_local_network_the_text_is_copied_before_it_is_confirmed() {
        let mut clipboard = fake::Fake::new();
        let ran = copying_locally(&mut clipboard, "text", None, None).await;
        assert_copied(&ran, &clipboard, RECEIVED);
        assert!(ran.shown.contains(COUNTS), "{}", ran.shown);
        assert_eq!(ran.events, ["check", "write", "sender confirmed"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn over_the_local_network_a_text_that_cannot_be_copied_is_printed_before_it_is_confirmed() {
        for (error, events) in [
            (WriteError::NothingWritten, &["check", "write", "print", "sender confirmed"][..]),
            (WriteError::Unfinished, &["check", "write", "print", "clear", "sender confirmed"]),
        ] {
            let mut clipboard = fake::Fake::failing(error);
            let ran = copying_locally(&mut clipboard, "password", None, None).await;
            assert_shown_instead(&ran, RECEIVED);
            assert_eq!(ran.events, events);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_file_over_the_local_network_leaves_the_clipboard_alone() {
        let dir = tempfile::tempdir().unwrap();
        let details = serde_json::json!({"filename": "note.txt", "mimeType": "text/plain", "size": RECEIVED.len(), "extension": ".txt"});
        let mut clipboard = fake::Fake::new();
        let ran = copying_locally(&mut clipboard, "file", Some(details), Some(dir.path().to_str().unwrap().to_owned())).await;
        assert_untouched(&ran, &clipboard);
        assert!(ran.printed.is_empty());
        assert_eq!(std::fs::read(dir.path().join("note.txt")).unwrap(), RECEIVED.as_bytes());
    }
}
