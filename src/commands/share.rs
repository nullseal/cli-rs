use std::path::Path;

use anyhow::{bail, Result};

use crate::api::{ApiClient, FileMetadata};
use crate::transfer::engine::{received_file_path, received_folder_root};
use crate::webrtc::{SenderPeer, SessionMode};
use nullseal_p2p_control::control::{P2PControl, Role};
use nullseal_p2p_control::transport::SocketIoTransport;
use nullseal_socketio::transport::TungsteniteWs;

const MIN_PASSWORD_LEN: usize = 3;
/// Fallback upload limit when `GET /shares/config` is unavailable (task 056:
/// the backend is authoritative — see `fetch_server_limit`). 10 MB matches the
/// server default (base64 in one Mongo doc; do not raise further).
const SERVER_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub(crate) const MAX_TEXT_LENGTH: usize = 100_000;
/// Fallback TTL cap when the server does not advertise `maxTtlDays` via
/// `GET /shares/config` (task 080: the backend value is authoritative).
const MAX_TTL_SECS: u64 = 7 * 24 * 3600; // 7 days
const DEFAULT_TTL_SECS: u64 = 24 * 3600; // 24 hours
/// Task 080 friendly refusal — used both by the pre-flight `allowNoExpiry`
/// gate (before any encryption/upload work) and by the create-400 backstop
/// (a core that does not answer the gate, or one whose `/shares/config` lied about it).
const NO_EXPIRY_REFUSED: &str = crate::answers::NO_EXPIRY_REFUSED;

/// Parsed `-T/--ttl` value (task 080). "never" is a real variant — not a magic
/// seconds sentinel — so no numeric comparison can mistake it for a date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ttl {
    /// Dated share: expires this many seconds after creation.
    Seconds(u64),
    /// `-T never`: the share never expires. Upload mode only; requires the
    /// server's `allowNoExpiry` opt-in (task 078).
    Never,
}

use super::{file_extension, SUPPORTED_EXTENSIONS};

fn server_url(server: Option<&str>) -> Result<String> {
    server
        .map(str::to_owned)
        .or_else(|| std::env::var("CLI_APPS_CORE_URL").ok())
        .or_else(|| option_env!("CLI_APPS_CORE_URL").map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("CLI_APPS_CORE_URL environment variable is not set"))
}

fn user_url() -> Option<String> {
    crate::site::user_url()
}

/// Task 234: the password minimum and the text maximum count Unicode scalar values (`chars()`), not bytes.
fn validate(content: &str, password: &str, mode: &str, content_type: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        bail!("Password must be at least {MIN_PASSWORD_LEN} characters.");
    }
    if content_type == "zip" {
        // Folder share (task 051, amended: explicit `--zip`): the directory is
        // packed into a `.zip`, so the extension allow-list doesn't apply to the
        // directory's own name. Task 058 lifted 056's upload-only gate — `--zip`
        // is legal in every mode; upload keeps the backend size limit (enforced
        // in run_server), p2p/local stream through the DataChannel with no limit.
        if !Path::new(content).is_dir() {
            bail!("--zip requires a directory, but \"{content}\" is not one.");
        }
        return Ok(());
    }
    if content_type == "sync" {
        // Direct folder sync (task 058): no archive, so there is nothing a server
        // share could store — p2p/local only. Backstops the main.rs flag gate for
        // the library entry points.
        if mode != "p2p" {
            bail!("{SYNC_UPLOAD_ERROR}");
        }
        if !Path::new(content).is_dir() {
            bail!("--sync requires a directory, but \"{content}\" is not one.");
        }
        return Ok(());
    }
    if content_type == "file" {
        // A directory is never read as a plain file — folder shares are the
        // explicit `--zip` path (task 051 amendment).
        if Path::new(content).is_dir() {
            bail!(
                "\"{content}\" is a directory. Use `nullseal share {content} --zip` to pack and share it as a zip."
            );
        }
        let name = Path::new(content)
            .file_name()
            .unwrap_or_default()
            .to_str()
            .unwrap_or("");
        let ext = file_extension(name);
        if mode != "p2p" {
            // Empty extension = an extensionless file (Dockerfile, Makefile,
            // .gitignore, …) — allowed. Otherwise it must be on the allow-list.
            // The upload size limit is enforced in run_server against the
            // backend-driven limit (task 056), not here.
            if !ext.is_empty() && !SUPPORTED_EXTENSIONS.contains(&ext.as_str()) {
                bail!("Unsupported file extension: {ext}");
            }
        }
    } else if content.trim().is_empty() {
        bail!("Content cannot be empty.");
    } else if content.chars().count() > MAX_TEXT_LENGTH {
        bail!("Text must be {MAX_TEXT_LENGTH} characters or fewer.");
    }
    Ok(())
}

/// The server's effective share config after fallbacks (tasks 056 + 080):
/// every field is ready to use — the compiled-in constants have already been
/// substituted where the endpoint (or an individual field) was unavailable. The fallbacks fail closed: unknown TTL cap ⇒ the
/// compiled 7 days, unknown no-expiry gate ⇒ disallowed.
pub(crate) struct ServerShareConfig {
    pub max_bytes: u64,
    pub max_ttl_secs: u64,
    pub allow_no_expiry: bool,
}

/// Backend-driven share config: ask the server via `GET /shares/config`; fall
/// back to the compiled-in constants when the endpoint is unavailable
/// or returns nonsense. The source used is logged at verbose level.
pub(crate) async fn fetch_server_config(client: &ApiClient) -> ServerShareConfig {
    match client.get_shares_config().await {
        Ok(cfg) if cfg.max_bytes > 0 => {
            super::log::event(&format!(
                "server limit {} (from /shares/config)",
                super::format_limit(cfg.max_bytes),
            ));
            // Task 080: a config without maxTtlDays — keep the compiled
            // 7-day cap. allowNoExpiry already deserialized missing → false.
            let max_ttl_secs = match cfg.max_ttl_days {
                Some(days) if days > 0 => days * 24 * 3600,
                _ => MAX_TTL_SECS,
            };
            super::log::event(&format!(
                "server TTL cap {}d, no-expiry {} (from /shares/config)",
                max_ttl_secs / 86400,
                if cfg.allow_no_expiry { "allowed" } else { "not allowed" },
            ));
            ServerShareConfig {
                max_bytes: cfg.max_bytes,
                max_ttl_secs,
                allow_no_expiry: cfg.allow_no_expiry,
            }
        }
        _ => {
            super::log::event(&format!(
                "server limit {} (built-in fallback; /shares/config unavailable)",
                super::format_limit(SERVER_MAX_BYTES),
            ));
            ServerShareConfig {
                max_bytes: SERVER_MAX_BYTES,
                max_ttl_secs: MAX_TTL_SECS,
                allow_no_expiry: false,
            }
        }
    }
}

/// Backend-driven upload size limit (task 056) — the `max_bytes` slice of
/// [`fetch_server_config`]. Shared with `manage` (replace path).
pub(crate) async fn fetch_server_limit(client: &ApiClient) -> u64 {
    fetch_server_config(client).await.max_bytes
}

/// Task 080: `-T never` is a property of stored server shares. `--p2p`/`--local`
/// sessions have no server-side share TTL, so `never` there is a usage error.
/// The numeric forms keep their historical behavior on those paths (ignored).
pub fn validate_ttl_mode(ttl: Option<&str>, p2p: bool, local: bool) -> Result<()> {
    if (p2p || local) && ttl.is_some_and(|t| t.trim().eq_ignore_ascii_case("never")) {
        bail!("--ttl never applies to upload shares only");
    }
    Ok(())
}

fn resolve_content_type(flag: &str) -> &'static str {
    match flag {
        "pwd" => "password",
        // `zip` (explicit folder share, task 051 amendment) travels the wire as
        // an ordinary file share — the folder marker lives in FileMetadata.
        "file" | "zip" => "file",
        // `sync` (task 058) is NOT a stored payload: it never reaches
        // `read_input` / `create_share`, so it keeps its own value rather than
        // collapsing to "file" and accidentally taking a server-share path.
        "sync" => "sync",
        _ => "text",
    }
}

struct ReadInput {
    bytes: Vec<u8>,
    file_metadata: Option<FileMetadata>,
}

/// The gating error for `--sync` in upload mode (task 058): a server share
/// stores exactly one payload, so a multi-file transfer has nowhere to land.
pub const SYNC_UPLOAD_ERROR: &str = "--sync needs a direct connection (--p2p or --local): a server share stores exactly one payload. Use --zip to upload the folder as a single archive.";

/// Flag validation for the two folder modes, `--zip` (task 051) and `--sync`
/// (task 058). Rules:
/// - `--zip` and `--sync` are mutually exclusive strategies.
/// - Either flag conflicts with `--text` / `--pwd` and with a *different*
///   `-t/--type` value: a folder share is never a text/password/plain-file
///   share. The check is **value-aware** because `-t zip` / `-t sync` are the
///   flags' own aliases (merged into the booleans in `main.rs` before this runs),
///   so `--zip -t file` must still fail while `-t zip` must not.
/// - Either flag requires the content argument to be an existing directory.
/// - `--sync` requires `--p2p` / `--local` / `-a` — upload mode is an error
///   naming `--zip`. `--zip` itself is legal in **every** mode (task 058 lifted
///   056's upload-only gate).
/// - A directory argument WITHOUT either flag (bare, `--file`, or `-t file`) is
///   an error naming **both** options — never a silent fall-back to sharing the
///   path string as text. Explicit `--text` / `--pwd` / `-t txt` / `-t pwd` keep
///   their literal-string behavior.
#[allow(clippy::too_many_arguments)]
pub fn validate_folder_flags(
    zip: bool,
    sync: bool,
    text: bool,
    pwd: bool,
    type_alias: Option<&str>,
    p2p: bool,
    local: bool,
    address: bool,
    content: &str,
) -> Result<()> {
    let is_dir = Path::new(content).is_dir();
    if zip && sync {
        bail!("--zip and --sync are mutually exclusive: --zip packs the folder into one archive, --sync transfers the files directly.");
    }
    if sync {
        // `-t sync` is the alias, so only a DIFFERENT -t value conflicts.
        if text || pwd || matches!(type_alias, Some(t) if t != "sync") {
            bail!("--sync cannot be combined with --text, --pwd or -t/--type (a folder sync is not a text, password or single-file share).");
        }
        if !p2p && !local && !address {
            bail!("{SYNC_UPLOAD_ERROR}");
        }
        if !is_dir {
            bail!("--sync requires a directory, but \"{content}\" is not one.");
        }
        return Ok(());
    }
    if zip {
        if text || pwd || matches!(type_alias, Some(t) if t != "zip") {
            bail!("--zip cannot be combined with --text, --pwd or -t/--type (a folder share is always a file share).");
        }
        if !is_dir {
            bail!("--zip requires a directory, but \"{content}\" is not one.");
        }
        return Ok(());
    }
    if is_dir && !text && !pwd && !matches!(type_alias, Some("txt") | Some("pwd")) {
        bail!(
            "\"{content}\" is a directory. Use `nullseal share {content} --zip` to send it as one archive, or `--sync` to transfer the files directly (--sync needs --p2p/--local)."
        );
    }
    Ok(())
}

/// `--exclude` filters the shared folder tree (task 052), so it is only
/// meaningful together with `--zip` or `--sync` (task 058). Reject it otherwise
/// instead of silently ignoring it.
pub fn validate_exclude_flag(zip: bool, sync: bool, excludes: &[String]) -> Result<()> {
    if !excludes.is_empty() && !zip && !sync {
        bail!("--exclude requires --zip or --sync (exclude patterns filter the shared folder).");
    }
    Ok(())
}

/// `--exclude-from <FILE>` has the same gate as `--exclude` (task 058).
pub fn validate_exclude_from_flag(zip: bool, sync: bool, files: &[String]) -> Result<()> {
    if !files.is_empty() && !zip && !sync {
        bail!("--exclude-from requires --zip or --sync (exclude patterns filter the shared folder).");
    }
    Ok(())
}

/// Resolve `--exclude-from <FILE>` (repeatable) plus `--exclude <PATTERN>`
/// (repeatable) into the single ordered pattern list `walker::walk` consumes.
///
/// **Precedence, lowest → highest:** `.nullsealignore` (applied by the walker
/// itself) → each `--exclude-from` file in argument order → `--exclude` patterns.
/// Order matters because gitignore negations are order-dependent; this preserves
/// task 052's rule that a CLI `--exclude` can override a `!negation` in the file.
///
/// A missing or unreadable file is a **hard error naming the path**: a typo must
/// never silently ship the files the user meant to exclude. (A malformed
/// *pattern* stays tolerated — that is gitignore's own lenient semantic, see
/// `walker`.) Paths resolve relative to the current working directory, like any
/// other CLI path argument — not relative to the shared folder.
///
/// Deliberately lives in the command layer: `walker::walk` stays a pure
/// filesystem-read module with no notion of pattern files, and
/// `archive::pack_with_excludes` shares it unchanged.
pub fn resolve_exclude_patterns(
    exclude_from: &[String],
    excludes: &[String],
) -> Result<Vec<String>> {
    let mut patterns = Vec::new();
    for file in exclude_from {
        let text = std::fs::read_to_string(file).map_err(|e| {
            anyhow::anyhow!("cannot read --exclude-from file \"{}\": {e}", crate::transfer::engine::escape_name(file))
        })?;
        // Comments and blank lines are handled by the `ignore` crate exactly as
        // in `.nullsealignore`, so lines pass through verbatim.
        patterns.extend(text.lines().map(str::to_owned));
    }
    patterns.extend(excludes.iter().cloned());
    Ok(patterns)
}

/// A folder's name as the share carries it (before `.zip`): the canonical path's last component.
fn folder_name_of(canon: &Path) -> String {
    canon.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "folder".to_string())
}

/// Pack a directory into a zip in the OS temp dir and present it to the rest of
/// the pipeline as an ordinary in-memory file named `<folder>.zip`. The temp
/// archive is removed as soon as its bytes are read (and on every error path,
/// via `NamedTempFile`'s drop). `FileMetadata.mimeType` carries the folder
/// marker (`archive::FOLDER_MIME`) so the recipient can auto-extract — a plain
/// user-sent `.zip` never carries it. Packing honors `.nullsealignore` at the
/// folder root plus the additive `--exclude` patterns (task 052).
fn read_folder(dir: &Path, excludes: &[String]) -> Result<ReadInput> {
    let canon = dir
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("cannot access folder \"{}\": {e}", crate::transfer::engine::escape_path(&dir)))?;
    let folder_name = folder_name_of(&canon);

    let tmp = tempfile::Builder::new()
        .prefix("nullseal-pack-")
        .suffix(".zip")
        .tempfile()?;
    let summary = crate::archive::pack_with_excludes(&canon, tmp.path(), excludes)?;
    for link in &summary.skipped_symlinks {
        super::display::warn(&format!("Skipping symlink: {}", crate::transfer::engine::escape_path(&link)));
    }
    super::log::step(&format!(
        "Packing {folder_name} ({} files, {})…",
        summary.file_count,
        super::format_size(summary.total_bytes as usize),
    ));
    let bytes = std::fs::read(tmp.path())?;
    drop(tmp); // temp archive removed here (NamedTempFile)

    Ok(ReadInput {
        file_metadata: Some(FileMetadata {
            size: bytes.len() as u64,
            mime_type: crate::archive::FOLDER_MIME.into(),
            extension: ".zip".into(),
            filename: format!("{folder_name}.zip"),
        }),
        bytes,
    })
}

fn read_input(content: &str, content_type: &str, excludes: &[String]) -> Result<ReadInput> {
    if content_type == "file" {
        let p = Path::new(content);
        // Only the explicit `--zip` flag routes a directory here (validate
        // rejects a directory for plain `--file` shares — task 051 amendment).
        if p.is_dir() {
            return read_folder(p, excludes);
        }
        let bytes = std::fs::read(p)?;
        let filename = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let extension = file_extension(&filename);
        Ok(ReadInput {
            file_metadata: Some(FileMetadata {
                size: bytes.len() as u64,
                mime_type: "application/octet-stream".into(),
                extension,
                filename,
            }),
            bytes,
        })
    } else {
        Ok(ReadInput { bytes: content.as_bytes().to_vec(), file_metadata: None })
    }
}

/// Task 158: refuse a name the recipient's CLI would refuse, **before** anything
/// is created, consumed or sent. A one-time upload share would otherwise be used
/// up, and `--local` would report "Transfer complete", for a file the recipient
/// never writes. Runs the receive rule itself ([`received_file_path`] for a file,
/// [`received_folder_root`] for a `--zip` folder, whose name travels as
/// `<folder>.zip`, and [`validate_rel_path`] for every entry the archive would
/// hold, walked with the same excludes), so the two sides cannot drift. `--sync`
/// checks every path in [`scan_shared_folder`]. Text and passwords have no name.
fn check_send_name(content: &str, content_flag: &str, excludes: &[String]) -> Result<()> {
    if resolve_content_type(content_flag) != "file" {
        return Ok(());
    }
    let p = Path::new(content);
    let (shown, verdict) = if p.is_dir() {
        // Mirror `read_folder`: the name is the canonical folder's, plus ".zip".
        let canon = p.canonicalize().unwrap_or(p.to_path_buf());
        let name = canon.file_name().unwrap_or(std::ffi::OsStr::new("folder")).to_string_lossy().into_owned();
        let verdict = received_folder_root(Path::new(""), &format!("{name}.zip"));
        if verdict.is_ok() {
            let walk = crate::walker::walk(&canon, excludes)?;
            refuse_unsafe_paths("send", walk.entries.iter().map(|e| e.rel_path.as_str()))?;
        }
        (name, verdict)
    } else {
        let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let verdict = received_file_path(Path::new(""), &name);
        (name, verdict)
    };
    if let Err(e) = verdict {
        bail!(
            "Cannot send {shown:?}: a recipient would refuse it ({}). Rename it and try again. Nothing was sent.",
            crate::transfer::engine::refusal_reason(&e)
        );
    }
    Ok(())
}

/// Task 165, 191: refuse an upload whose sealed header (type, ID, name, MIME type) would be
/// over the envelope's limit, before the server config or any request. The name is
/// the one `read_input` will send: the file's, or a folder's with `.zip`. The ID counts, so the
/// check uses one of the length the share will have (`id_len`): the header's length depends only
/// on that length, so an ID of it fits exactly when the real one does.
fn check_header_fits(content: &str, content_flag: &str, id_len: usize) -> Result<()> {
    if resolve_content_type(content_flag) != "file" {
        return Ok(());
    }
    let p = Path::new(content);
    let (name, mime) = if p.is_dir() {
        let canon = p.canonicalize().unwrap_or(p.to_path_buf());
        let folder = folder_name_of(&canon);
        ([folder.as_str(), ".zip"].concat(), crate::archive::FOLDER_MIME)
    } else {
        (p.file_name().unwrap_or_default().to_string_lossy().into_owned(), "application/octet-stream")
    };
    Ok(crate::envelope::check_fits(&crate::envelope::Kind::of_upload("file", Some((&name, mime))), &"0".repeat(id_len))?)
}

/// Refuse a send when any path in it breaks the receive rule: the first ten are
/// named (escaped, with the reason), "… and N more" only when there are more, and
/// the way out is a rename or `--exclude`. Nothing has been sent.
fn refuse_unsafe_paths<'a>(verb: &str, paths: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut bad: Vec<String> = Vec::new();
    for path in paths {
        if let Err(e) = crate::transfer::engine::validate_rel_path(path) {
            bad.push(format!("  \"{}\": {}", crate::transfer::engine::escape_name(path), crate::transfer::engine::refusal_reason(&e)));
        }
    }
    if bad.is_empty() {
        return Ok(());
    }
    let more = if bad.len() > 10 { format!("\n  … and {} more", bad.len() - 10) } else { String::new() };
    bail!(
        "Cannot {verb}: {} path(s) a recipient would refuse. Rename them, or leave them out with --exclude (for example --exclude 'Icon?'). Nothing was sent.\n{}{more}",
        bad.len(),
        bad.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
    )
}

/// Outer entry point called from tests (and any caller without `--exclude`
/// patterns). Accepts `impl Into<String>` so tests can pass `&str` without
/// `.to_string()`.
#[allow(dead_code)] // test entry point — main.rs dispatches via run_with_excludes
#[allow(clippy::too_many_arguments)]
pub async fn run(
    content: impl Into<String>,
    password: impl Into<String>,
    mode: impl Into<String>,
    content_type_flag: impl Into<String>,
    server: Option<String>,
    ttl: Option<String>,
    one_time: bool,
    relay_only: bool,
    output: &mut dyn FnMut(&str),
) -> Result<()> {
    run_with_excludes(content, password, mode, content_type_flag, server, ttl, one_time, relay_only, &[], output).await
}

/// `run` + `--exclude` patterns (task 052) — the entry point main.rs uses.
/// `excludes` only affects folder (`--zip`) shares, where it filters the packed
/// tree additively to `.nullsealignore`.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_excludes(
    content: impl Into<String>,
    password: impl Into<String>,
    mode: impl Into<String>,
    content_type_flag: impl Into<String>,
    server: Option<String>,
    ttl: Option<String>,
    one_time: bool,
    relay_only: bool,
    excludes: &[String],
    output: &mut dyn FnMut(&str),
) -> Result<()> {
    run_inner(content, password, mode, content_type_flag, server, false, ttl, one_time, relay_only, excludes, output).await
}

/// Fully local transfer — no server needed (see `run_local_with_excludes`).
#[allow(dead_code)] // no-excludes convenience mirror of `run` — main.rs dispatches via run_local_with_excludes
pub async fn run_local(
    content: impl Into<String>,
    password: impl Into<String>,
    content_type_flag: impl Into<String>,
    bind_addr: Option<String>,
    output: &mut dyn FnMut(&str),
) -> Result<()> {
    run_local_with_excludes(content, password, content_type_flag, bind_addr, &[], output).await
}

/// Announce the relay on the local network (mDNS) with `broadcast`. Discovery is
/// the only thing that may fail on a network that blocks UDP multicast — the
/// recipient can still connect with `get --local -a <host:port>` — so a failure
/// is a warning and the sender carries on without a guard.
fn announce_on_lan<G>(
    ip: &str,
    port: u16,
    broadcast: impl FnOnce(&str, u16) -> Result<G>,
) -> Option<G> {
    match broadcast(ip, port) {
        Ok(guard) => Some(guard),
        Err(e) => {
            super::display::warn(&mdns_warning(&e.to_string(), ip, port));
            None
        }
    }
}

/// The warning shown when the mDNS announcement failed.
fn mdns_warning(cause: &str, ip: &str, port: u16) -> String {
    format!(
        "Could not announce on the local network (mDNS): {cause}. \
         The recipient can still connect with: nullseal get --local -a {ip}:{port}"
    )
}

/// Fully local transfer — no server needed.
///
/// The sender starts an embedded Socket.IO relay, advertises it via mDNS, joins
/// it as the sender and — once a recipient that speaks the TCP data transport
/// has joined — binds a data listener next to the relay, announces its port and
/// serves the payload over that one plain TCP connection (task 128). No WebRTC,
/// no ICE, no UDP; everything about the content is sealed (see `local_tcp`).
/// `excludes` (task 052) filters the packed tree of a `--zip` folder share.
pub async fn run_local_with_excludes(
    content: impl Into<String>,
    password: impl Into<String>,
    content_type_flag: impl Into<String>,
    bind_addr: Option<String>,
    excludes: &[String],
    _output: &mut dyn FnMut(&str),
) -> Result<()> {
    let content = content.into();
    let password = password.into();
    let content_type_flag = content_type_flag.into();

    // Validate (use p2p mode rules — no server size limit)
    validate(&content, &password, "p2p", &content_type_flag)?;
    check_send_name(&content, &content_type_flag, excludes)?;

    if content_type_flag == "sync" {
        // Direct folder sync over the LAN (task 058) — the documented cron path.
        return run_sync_local(&content, &password, bind_addr, excludes).await;
    }

    let content_type = resolve_content_type(&content_type_flag);
    let ReadInput { bytes, file_metadata } = read_input(&content, content_type, excludes)?;

    // 1. Parse bind address
    let local_ip = match &bind_addr {
        Some(a) if a.contains(':') => a.rsplitn(2, ':').last().unwrap().to_string(),
        Some(ip) => ip.clone(),
        None => crate::webrtc::discover_local_ip().to_string(),
    };

    // 2. Start embedded Socket.IO server
    let (addr, _server_handle) = crate::local_server::start(&local_ip).await?;
    let port = addr.port();

    // 3. Display + broadcast via mDNS
    super::display::print_local_share_result(&format!("{local_ip}:{port}"));
    let _broadcast_guard = announce_on_lan(&local_ip, port, crate::local::broadcast_addr);

    // 4. Connect to own server as sender via crate B
    let ws_url = format!("ws://{local_ip}:{port}/socket.io/?EIO=4&transport=websocket");
    let ws = nullseal_socketio::transport::TungsteniteWs::connect(&ws_url).await?;
    let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;
    let mut control = P2PControl::new(transport, evts);

    // 5. Join as sender, then wait for the recipient.
    control.join("local", "sender", None)?;
    control
        .events
        .joined
        .recv()
        .await
        .ok_or_else(|| anyhow::anyhow!("socket closed before joined"))?;
    // No "waiting" step here: the share box printed above already ends with
    // "› Waiting for recipient…" — repeating it verbatim two lines later was
    // noise. (task 065; the glyph became `›` in task 066)

    // 6. Serve it. The data listener is bound inside, once the recipient has
    //    joined and passed the version check, on the same IP as the relay (so
    //    `-a <ip>` decides both).
    let job = super::local_tcp::SendJob {
        bytes: &bytes,
        content_type,
        file_metadata: file_metadata.as_ref().map(|fm| serde_json::to_value(fm).unwrap()),
    };
    serve_local_payload(&mut control, &local_ip, &password, &job, |bound_port| async move { bound_port }).await
}

/// Everything a `--local` single-payload sender does once its relay is up and it
/// has joined it: wait for the recipient, refuse one that does not speak the TCP
/// transport, bind the data listener and announce its port over the relay, serve
/// the payload and tell the recipient it is done. Split from
/// [`run_local_with_excludes`] so the encryption-invariant test can drive it
/// against a recording relay and a tapped data connection.
///
/// The listener is bound only after the version check passes, so connections
/// cannot queue up on a port nobody is going to serve while the sender waits for
/// a recipient. `announced_port` maps the bound port to the one announced: the
/// identity in production, the port of a recording proxy in front of the listener
/// in the test.
pub(crate) async fn serve_local_payload<F, Fut>(
    control: &mut P2PControl<SocketIoTransport>,
    local_ip: &str,
    password: &str,
    job: &super::local_tcp::SendJob<'_>,
    announced_port: F,
) -> Result<()>
where
    F: FnOnce(u16) -> Fut,
    Fut: std::future::Future<Output = u16>,
{
    let ready = super::local_tcp::await_both_ready(&mut control.events).await?;
    // A recipient whose join carries no transport marker would wait for a WebRTC offer
    // that never comes (the accepted break of task 128): refuse it here.
    super::local_tcp::check_recipient(&ready)?;
    super::display::status("Recipient connected. Starting transfer…");

    let listener = super::sync_tcp::bind_data_listener(local_ip).await?;
    let announced_port = announced_port(listener.local_addr()?.port()).await;

    // Announce the data port over the relay.
    control.metadata(&super::local_tcp::announce(local_ip, announced_port))?;
    super::log::event(&format!("data listener on {local_ip}:{announced_port} (plain TCP)"));
    super::log::event("data port announced to the recipient over signaling");

    // 7. Serve the recipient over TCP (sealed metadata + chunks, resume on a drop).
    super::local_tcp::send(
        &listener,
        password,
        job,
        &super::local_tcp::SendOptions::production(),
        &mut super::local_tcp::SenderSignals {
            complete: &mut control.events.complete,
            peer_gone: &mut control.events.peer_disconnected,
        },
    )
    .await?;

    // 8. Cleanup — tell the recipient we are done (011 handshake) → exit 0.
    super::display::status("Transfer complete.");
    control.complete(Role::Sender)?;
    Ok(())
}

// ── direct folder sync (`share --sync`, task 058) ─────────────────────────────

/// Walk + hash the shared folder, warning about skipped symlinks (as 051).
fn scan_shared_folder(dir: &Path, excludes: &[String]) -> Result<(Vec<crate::transfer::protocol::FileEntry>, u64)> {
    // The receiver mirrors into `<its -o>/<this name>`, so a folder that cannot
    // name a sync root fails here — before a session exists or a link is printed.
    let folder = super::sync_flow::source_folder_name(dir)?;
    super::log::event(&format!("the recipient will sync into its output dir + \"/{}\"", crate::transfer::engine::escape_name(&folder)));
    // Task 158: the rule is applied to the walked paths before any file is hashed.
    let walk = crate::walker::walk(dir, excludes)?;
    refuse_unsafe_paths("sync", walk.entries.iter().filter(|e| !e.is_dir).map(|e| e.rel_path.as_str()))?;
    let spinner = super::display::Spinner::start("Scanning the folder…");
    let (files, symlinks) = super::sync_flow::scan_source(dir, excludes)?;
    drop(spinner);
    for link in &symlinks {
        super::display::warn(&format!("Skipping symlink: {link}"));
    }
    let bytes: u64 = files.iter().map(|f| f.size).sum();
    super::log::step(&format!(
        "{} file(s), {} to compare",
        files.len(),
        super::format_size(bytes as usize)
    ));
    Ok((files, bytes))
}

/// Sender half of the in-channel sync handshake: a `metadata` frame
/// declaring the sync mode and this direction's cipher (no password proof goes
/// on the channel, task 153), then the receiver's own
/// `syncMeta` answer (each direction has its own keyed stream, so nonces never
/// repeat). Returns the driven summary.
async fn sync_send_over_channel(
    sender: &mut SenderPeer,
    core_errors: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    password: &str,
    source_dir: &Path,
    files: Vec<crate::transfer::protocol::FileEntry>,
) -> Result<super::sync_flow::SyncSummary> {
    use crate::crypto::StreamEncryptionMetadata;
    use super::sync_flow::{CoreWatch, Sealer, SenderWire};

    let mut sealer = Sealer::new(password);
    sender
        .send_frame(
            super::sync_flow::sync_handshake_frame(&sealer.metadata()),
        )
        .await?;

    // The receiver answers with its own stream metadata before any sealed frame
    // (the DataChannel is ordered, so this text frame always arrives first).
    let peer_meta: StreamEncryptionMetadata = loop {
        match sender.next_event().await {
            Some(crate::webrtc::LoopEvent::Message(text)) => {
                let v: serde_json::Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if v["type"].as_str() != Some("syncMeta") {
                    continue;
                }
                break match super::sync_flow::read_sync_key_agreement(&v["streamEncryptionMetadata"]) {
                    Ok(meta) => meta,
                    Err(super::sync_flow::KeyFieldsRefusal::Older) => bail!(super::sync_flow::OLDER_PEER),
                    Err(super::sync_flow::KeyFieldsRefusal::Invalid(e)) => bail!("invalid sync metadata from the receiver: {e}"),
                };
            }
            Some(crate::webrtc::LoopEvent::Error(e)) => {
                bail!("WebRTC error during handshake: {e} {}", super::sync_flow::HANDSHAKE_UNANSWERED)
            }
            Some(crate::webrtc::LoopEvent::Done) | None => {
                bail!("The receiver disconnected before the sync handshake finished. {}", super::sync_flow::HANDSHAKE_UNANSWERED)
            }
            _ => continue,
        }
    };

    // The very same `sealer` whose metadata was just published — a fresh one
    // would carry a different salt/base_iv and the receiver could not decrypt.
    // (`unsealer_for` also binds the receiver's hello: this side's first sealed frame echoes it.)
    let unsealer = sealer.unsealer_for(&peer_meta, password)?;
    let mut wire = SenderWire { peer: sender, sealer, unsealer, core: CoreWatch::new(core_errors) };
    super::sync_flow::run_sender(&mut wire, source_dir, files, crate::crypto::STREAM_CHUNK_SIZE)
        .await
}

/// `share <dir> --sync --p2p` — direct folder sync over server-signaled P2P.
///
/// Single attempt by design (spec §7.3): there is no byte-level resume in the
/// multi-file path, a non-zero exit is what keeps cron sane, and the hash diff
/// makes the re-run near-free.
async fn run_sync_online(
    content: &str,
    password: &str,
    server: Option<String>,
    relay_only: bool,
    excludes: &[String],
) -> Result<()> {
    let source = Path::new(content)
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("cannot access folder \"{content}\": {e}"))?;
    let (files, _) = scan_shared_folder(&source, excludes)?;

    let base = server_url(server.as_deref())?;
    let client = ApiClient::new(&base);
    let share_proof = crate::share_proof::create_share_proof(password);
    let proof = share_proof.password_proof.clone();

    // Task 057: `mode: "sync"` makes core mint /sync/<id>, which is how the
    // recipient's `get` routes to the sync receiver.
    super::log::event("creating sync session");
    let session = client
        .create_p2p_session(&share_proof, "sync")
        .await
        .map_err(super::with_conn_hint)?;
    let sync_url = crate::ids::share_link(
        crate::ids::LinkKind::Sync,
        user_url().as_deref(),
        &session.session_id,
        &session.share_url,
    );
    super::display::print_p2p_share_result(&session.session_id, &sync_url);

    let ice_servers = client.get_ice_servers().await.unwrap_or_default();
    let ws_url = TungsteniteWs::build_url(&base)?;
    let ws = TungsteniteWs::connect(&ws_url).await?;
    let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;
    let mut control = P2PControl::new(transport, evts);
    control.events.ignore_progress(); // the sender never reads the recipient's progress
    control.join(&session.session_id, "sender", Some(&proof))?;
    tokio::select! {
        biased;
        j = control.events.joined.recv() => {
            j.ok_or_else(|| anyhow::anyhow!("socket closed before joined"))?;
        }
        err = control.events.error.recv() => {
            bail!(crate::answers::failure_message(
                &err.unwrap_or_else(|| "unknown".into()),
                "signaling error before joined",
            ));
        }
    }

    let expiry = super::p2p_stages::session_deadline(&session.expires_at, session.core_date.as_deref())
        .map(|at| super::p2p_stages::Expiry { at, met: false });
    if !super::p2p_stages::await_ready(&mut control.events, true, expiry).await? {
        bail!("The recipient did not join.");
    }
    super::display::status("Recipient connected. Starting sync…");

    let mut sender = if relay_only {
        SenderPeer::new_relay_only(ice_servers.clone(), None, SessionMode::Online).await?
    } else {
        SenderPeer::new(ice_servers.clone(), None, SessionMode::Online).await?
    };
    control.offer(&sender.offer_sdp_json())?;
    super::p2p_stages::await_answer(&sender, &mut control.events).await?;
    if !super::p2p_stages::await_sender_channel(&mut sender, &mut control.events).await? {
        // A lock that arrived while the channel was opening is the reason.
        crate::answers::fail_on_terminal(&mut control.events.error)?;
        bail!("DataChannel open failed.");
    }

    // The sync reads only the channel and core's errors: candidates core relays from here on
    // would queue unread for the whole sync.
    control.events.ignore_ice();
    let summary = sync_send_over_channel(&mut sender, &mut control.events.error, password, &source, files).await;
    sender.close_and_flush().await;
    sender.wait_closed().await;
    let summary = summary?;

    super::log::blank();
    super::display::status(&super::sync_flow::format_sender_summary(&source, &summary));
    // Only the role is sent: it tells the recipient the sender is done.
    let _ = control.complete(Role::Sender);
    let _ = control.delete();
    Ok(())
}

/// `share <dir> --sync --local [-a host:port]` — direct folder sync over the LAN.
/// This is the documented unattended/cron path (`guides/setup.md`).
///
/// The frames travel over a **plain TCP** socket, not a WebRTC DataChannel
/// (task 062): ICE/DTLS buy nothing between two hosts on one subnet, and a
/// UDP-blocking endpoint agent kills the DataChannel outright. Signaling is
/// unchanged — the relay below still pairs the two peers and now also carries the
/// data-port announcement. Every frame is already sealed by `sync_flow::Sealer`,
/// so dropping DTLS costs nothing in confidentiality.
async fn run_sync_local(
    content: &str,
    password: &str,
    bind_addr: Option<String>,
    excludes: &[String],
) -> Result<()> {
    let source = Path::new(content)
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("cannot access folder \"{content}\": {e}"))?;
    let (files, _) = scan_shared_folder(&source, excludes)?;

    // On the TCP path the seal itself is the gate — a peer without the password
    // cannot produce a frame that unseals (see `sync_tcp`); nothing derived from the
    // password is sent for it.
    let local_ip = match &bind_addr {
        Some(a) if a.contains(':') => a.rsplitn(2, ':').last().unwrap().to_string(),
        Some(ip) => ip.clone(),
        None => crate::webrtc::discover_local_ip().to_string(),
    };
    let (addr, _server_handle) = crate::local_server::start(&local_ip).await?;
    let port = addr.port();
    super::display::print_local_share_result(&format!("{local_ip}:{port}"));
    let _broadcast_guard = announce_on_lan(&local_ip, port, crate::local::broadcast_addr);

    let ws_url = format!("ws://{local_ip}:{port}/socket.io/?EIO=4&transport=websocket");
    let ws = TungsteniteWs::connect(&ws_url).await?;
    let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;
    let mut control = P2PControl::new(transport, evts);
    control.join("local", "sender", None)?;
    control
        .events
        .joined
        .recv()
        .await
        .ok_or_else(|| anyhow::anyhow!("socket closed before joined"))?;
    // See run_local_with_excludes: the share box above already ends with
    // "› Waiting for recipient…"; no duplicate step line here. (task 065)

    // `--local` has no core and so no session clock: this first wait is unbounded
    // (Ctrl-C ends it).
    if !super::p2p_stages::await_ready(&mut control.events, true, None).await? {
        bail!("The recipient did not join.");
    }
    super::display::status("Recipient connected. Starting sync…");

    // Bind the data listener on the same IP the relay uses, so `-a <ip>` and mDNS
    // discovery keep pointing at a reachable address, then announce the port over
    // the signaling channel the two peers already share.
    let listener = super::sync_tcp::bind_data_listener(&local_ip).await?;
    let data_port = listener.local_addr()?.port();
    control.metadata(&super::sync_tcp::announce(&local_ip, data_port))?;
    super::log::event(&format!(
        "sync data listener on {local_ip}:{data_port} (TCP — no ICE, no UDP)"
    ));
    super::log::event("data port announced to the recipient over signaling");
    super::log::step("Opening the data connection…");

    let mut wire = super::sync_tcp::accept_data(listener, password).await?;
    super::log::step(&format!("Connected to {} — starting the file comparison.", wire.peer_addr()));
    super::log::event(&format!("sync data connection from {} (TCP)", wire.peer_addr()));

    let summary = super::sync_flow::run_sender(
        &mut wire,
        &source,
        files,
        crate::crypto::STREAM_CHUNK_SIZE,
    )
    .await;
    wire.shutdown().await;
    let summary = summary?;

    super::log::blank();
    super::display::status(&super::sync_flow::format_sender_summary(&source, &summary));
    let _ = control.complete(Role::Sender);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_inner(
    content: impl Into<String>,
    password: impl Into<String>,
    mode: impl Into<String>,
    content_type_flag: impl Into<String>,
    server: Option<String>,
    local: bool,
    ttl: Option<String>,
    one_time: bool,
    relay_only: bool,
    excludes: &[String],
    output: &mut dyn FnMut(&str),
) -> Result<()> {
    let content = content.into();
    let password = password.into();
    let mode: String = mode.into();
    let content_type_flag = content_type_flag.into();

    if local && mode != "p2p" {
        anyhow::bail!("--local requires --p2p");
    }

    // Task 080: `-T never` is upload-only — refuse before any P2P/sync work.
    // (main.rs also gates this for the `--local` dispatch, which skips run_inner.)
    validate_ttl_mode(ttl.as_deref(), mode == "p2p", local)?;

    validate(&content, &password, &mode, &content_type_flag)?;
    // Before the server config, a session or a connection: nothing is sent.
    check_send_name(&content, &content_type_flag, excludes)?;

    if content_type_flag == "sync" {
        // Direct folder sync (task 058) — its own flow: no single payload, no
        // windowed-ACK resume (a re-run is the resume story, spec §7.3).
        return run_sync_online(&content, &password, server, relay_only, excludes).await;
    }
    if mode == "p2p" {
        return run_p2p(content, password, content_type_flag, server, local, relay_only, excludes, output).await;
    }
    let ttl = parse_ttl(ttl.as_deref())?;
    // Task 165, 191: an upload seals its ID and name in a header of at most 900 bytes; refused
    // here, before the server config or any request.
    check_header_fits(&content, &content_type_flag, id_len_for(ttl))?;
    run_server(content, password, content_type_flag, server, ttl, one_time, excludes, output).await
}

#[allow(clippy::too_many_arguments)]
async fn run_server(
    content: String,
    password: String,
    content_type_flag: String,
    server: Option<String>,
    ttl: Ttl,
    one_time: bool,
    excludes: &[String],
    output: &mut dyn FnMut(&str),
) -> Result<()> {
    let base_url = server_url(server.as_deref())?;
    let client = ApiClient::new(&base_url);
    // Backend-driven config (tasks 056 + 080): the server's effective maxBytes
    // governs every upload size check, and its maxTtlDays/allowNoExpiry govern
    // the TTL rules; the compiled-in constants are only fallbacks.
    let cfg = fetch_server_config(&client).await;
    // The TTL gate runs FIRST — before any file read, encryption or upload
    // work (task 080): a disallowed TTL must not cost the user a wasted upload.
    let (expires_at_field, no_expiry_field) = match ttl {
        Ttl::Never => {
            if !cfg.allow_no_expiry {
                super::log::event(&format!(
                    "no-expiry refused: {base_url} does not advertise allowNoExpiry"
                ));
                bail!(NO_EXPIRY_REFUSED);
            }
            // 078 wire contract: noExpiry: true with expiresAt OMITTED entirely.
            (None, Some(true))
        }
        Ttl::Seconds(secs) => {
            if secs > cfg.max_ttl_secs {
                bail!(
                    "TTL cannot exceed {} days ({}h).",
                    cfg.max_ttl_secs / 86400,
                    cfg.max_ttl_secs / 3600
                );
            }
            (Some(expires_at(secs)), None)
        }
    };
    let server_limit = cfg.max_bytes;
    let content_type = resolve_content_type(&content_type_flag);
    let ReadInput { bytes, file_metadata } = read_input(&content, content_type, excludes)?;
    // The limit applies to the bytes actually uploaded: for folder shares that
    // is the PACKED archive (never the folder's raw total), for plain files the
    // file contents.
    if let Some(fm) = file_metadata.as_ref() {
        if bytes.len() as u64 > server_limit {
            let limit = super::format_limit(server_limit);
            if fm.mime_type == crate::archive::FOLDER_MIME {
                bail!("Folder archive exceeds the server upload limit ({limit}). Trim it with --exclude/.nullsealignore, or share a zip file you create yourself over --p2p/--local.");
            }
            bail!("File exceeds the server upload limit ({limit}).");
        }
    }
    // Task 165, 191: the share's ID, type and, for a file, its name and MIME type are sealed
    // inside the content (`envelope`); the clear request carries the same type and name as a label
    // the recipient checks. The CLI draws the ID and seals it afresh for each attempt
    // (`share_create`); `--p2p` and `--local` do none of this.
    super::log::event(&format!("encrypting {} ({content_type})", super::format_size(bytes.len())));
    let _ = output; // status now routed through the leveled logger
    let created = super::share_create::create(
        &client,
        super::share_create::Upload {
            content_type,
            body: &bytes,
            file_metadata,
            one_time_read: one_time,
            expires_at: expires_at_field,
            no_expiry: no_expiry_field,
            id_len: id_len_for(ttl),
        },
        &password,
    )
    .await?;

    let manage_url = match user_url() {
        Some(base) => format!("{}/manage", base.trim_end_matches('/')),
        None => String::new(),
    };
    super::display::print_server_share_result(
        &created.share_id,
        created.link.as_deref(),
        &crate::ids::plain_owner_code(&created.owner_code),
        &manage_url,
    );
    Ok(())
}

/// The length of the ID a create for this lifetime proposes (contract §1: core's rule for the
/// lifetime plus an hour; never expiring is 12).
fn id_len_for(ttl: Ttl) -> usize {
    match ttl {
        Ttl::Never => crate::ids::proposed_share_id_length(None),
        Ttl::Seconds(secs) => crate::ids::proposed_share_id_length(Some(secs.saturating_mul(1000))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_p2p(
    content: String,
    password: String,
    content_type_flag: String,
    server: Option<String>,
    _local: bool,
    relay_only: bool,
    excludes: &[String],
    _output: &mut dyn FnMut(&str),
) -> Result<()> {
    let base = server_url(server.as_deref())?;
    let client = ApiClient::new(&base);
    let content_type = resolve_content_type(&content_type_flag);
    let ReadInput { bytes, file_metadata } = read_input(&content, content_type, excludes)?;

    // 1. Derive password proof + checksum (streaming: no upfront encryption)
    let content_checksum = crate::crypto::sha256_bytes(&bytes);
    #[cfg(test)]
    let content_checksum = TEST_CHECKSUM.with(|c| c.borrow().clone()).unwrap_or(content_checksum);
    let share_proof = crate::share_proof::create_share_proof(&password);
    let proof = share_proof.password_proof.clone();

    // 2. Create P2P session on the server
    super::log::event("creating session");
    let session = client.create_p2p_session(&share_proof, "p2p").await.map_err(super::with_conn_hint)?;
    super::log::event(&format!("session created {}", crate::ids::plain_id(&session.session_id)));
    let p2p_url = crate::ids::share_link(
        crate::ids::LinkKind::P2p,
        user_url().as_deref(),
        &session.session_id,
        &session.share_url,
    );
    super::display::print_p2p_share_result(&session.session_id, &p2p_url);

    // 3. Fetch ICE servers
    // The first wait for the recipient ends at the session's expiry (task 163).
    let expiry_at = super::p2p_stages::session_deadline(&session.expires_at, session.core_date.as_deref());
    // Set once a channel has opened: a manual retry after that is not a wait for a first peer.
    let mut ever_connected = false;
    // Failed rounds before any channel opened (task 215): the machine resets its own attempt at
    // each re-join then, so the number shown is kept here.
    let mut failed_rounds = 0u32;
    let ice_servers = client.get_ice_servers().await.unwrap_or_default();

    // 4. Connect socket as sender
    let ws_url = TungsteniteWs::build_url(&base)?;
    super::log::event(&format!("connecting to {ws_url}"));
    let ws = TungsteniteWs::connect(&ws_url).await?;
    let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;
    super::log::event("connected (socket)");
    let mut control = P2PControl::new(transport, evts);
    control.events.ignore_progress(); // the sender never reads the recipient's progress

    // 4b. Emit join
    control.join(&session.session_id, "sender", Some(&proof))?;

    // 5. Wait for joined ack — capture the server's cumulative-ACK checkpoint so we
    //    resume (not restart) after a drop. (BUG-10)
    let mut last_chunk_offset: u64 = tokio::select! {
        biased;
        j = control.events.joined.recv() => {
            let j = j.ok_or_else(|| anyhow::anyhow!("socket closed before joined"))?;
            j.get("lastChunkOffset").and_then(|v| v.as_u64()).unwrap_or(0)
        }
        err = control.events.error.recv() => {
            bail!(crate::answers::failure_message(
                &err.unwrap_or_else(|| "unknown".into()),
                "signaling error before joined",
            ));
        }
    };

    // 6. Reconnection driven by the shared `ConnectionMachine` (same pure model as
    //    the web client, task 001/013). The machine owns the retry budget, backoff,
    //    fatal-vs-transient classification, and the resume checkpoint; this loop
    //    feeds it lifecycle events and executes its decisions.
    use crate::p2p::connection::{ConnEvent, ConnPhase, ConnectionMachine};
    let mut machine = ConnectionMachine::new(
        crate::retry::DEFAULT.max_retries,
        crate::retry::DEFAULT.backoff_ms.to_vec(),
        crate::retry::CHANNEL_TIMEOUT_SECS * 1000,
    );
    machine.handle(ConnEvent::Start);
    machine.handle(ConnEvent::SocketUp);
    machine.handle(ConnEvent::Joined { last_chunk_offset, generation: 0 });

    // A lock or rate limit that the transfer loop read and let pass (a running transfer is not
    // stopped by one, decision F4, task 186): the re-join must still stop on it, as it did when it
    // was left in the queue.
    let mut passed_terminal: Option<String> = None;

    // Helper: reconnect socket if dead, then emit join
    macro_rules! rejoin {
        () => {{
            if let Some(code) = passed_terminal.take() {
                bail!(crate::answers::failure_message(&code, "signaling error"));
            }
            // Discard stale signaling from the previous round BEFORE re-joining so
            // the next `await_ready` blocks on the FRESH `both_ready` that THIS
            // re-join triggers. A leftover `both_ready` would otherwise make us
            // send an offer against a stale state → server `invalid_state`.
            super::p2p_stages::drain_previous_round(&mut control.events);
            // Clear stale errors (e.g. a `peer_timeout` from the previous round)
            // so the next `await_ready` doesn't immediately act on them — but a
            // TERMINAL code in that queue (the session ended) stops the command.
            crate::answers::fail_on_terminal(&mut control.events.error)?;
            if !control.is_alive() {
                let ws = TungsteniteWs::connect(&ws_url).await?;
                let (transport, evts) = SocketIoTransport::connect(ws, "p2p").await?;
                control = P2PControl::new(transport, evts);
                control.events.ignore_progress();
                control.join(&session.session_id, "sender", Some(&proof))?;
                // Wait for joined ack on new socket; refresh the resume checkpoint.
                let j = crate::answers::await_joined(&mut control.events).await?
                    .ok_or_else(|| anyhow::anyhow!("socket closed before joined on reconnect"))?;
                last_chunk_offset = j.get("lastChunkOffset").and_then(|v| v.as_u64()).unwrap_or(last_chunk_offset);
                machine.handle(ConnEvent::SocketUp);
                machine.handle(ConnEvent::Joined { last_chunk_offset, generation: 0 });
            } else {
                control.join(&session.session_id, "sender", Some(&proof))?;
                // Re-join on the live socket also emits a fresh `joined` — read it to
                // pick up the latest checkpoint before resuming.
                if let Some(j) = crate::answers::await_joined(&mut control.events).await? {
                    last_chunk_offset = j.get("lastChunkOffset").and_then(|v| v.as_u64()).unwrap_or(last_chunk_offset);
                }
                machine.handle(ConnEvent::Joined { last_chunk_offset, generation: 0 });
            }
        }};
    }

    // Drive one failure through the machine: it decides retry-with-backoff vs
    // Stopped (manual prompt) vs Expired. Returns nothing; the caller `rejoin!`s
    // and `continue`s. `$reason` labels the retry; `$bail` is the give-up message.
    macro_rules! machine_retry {
        ($reason:expr, $bail:expr) => {{
            let acts = machine.handle(ConnEvent::DcClosed);
            if machine.phase() == ConnPhase::Stopped {
                if !crate::retry::prompt_manual().await {
                    bail!($bail);
                }
                machine.handle(ConnEvent::ManualRetry);
            } else {
                if ever_connected {
                    crate::retry::log_retry(
                        machine.attempts(), crate::retry::DEFAULT.max_retries, $reason,
                    );
                } else {
                    failed_rounds += 1;
                    crate::retry::log_unconnected_retry(failed_rounds, "recipient", $reason);
                }
                let delay_ms = crate::commands::p2p_stages::retry_delay_ms(&acts);
                machine.handle(ConnEvent::RetryTimer);
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
        }};
    }

    // Tasks 160 and 166: reads the recipient's sealed replies (its confirmation of this content, or
    // its refusal of the name), under the key of any round of this share: each round makes a new
    // stream cipher, and a reply may be sealed under an earlier one.
    let mut replies = crate::p2p::reply::ReplyOpener::new(&password, crate::crypto::sha256_raw(&bytes));
    // Everything (every chunk and the end frame) was handed to a channel at some point and not asked
    // for again since. Not evidence that the recipient has it: it only picks the sentence of an end
    // without the confirmation.
    let mut handed_all = false;

    loop {
        // 6a. Wait for ready (recipient has joined). First attempt (machine budget
        //     not yet spent) waits indefinitely; retries use the peer timeout.
        let got_ready = super::p2p_stages::await_ready(
            &mut control.events,
            machine.attempts() == 0,
            expiry_at.map(|at| super::p2p_stages::Expiry { at, met: ever_connected }),
        )
        .await
        .map_err(|e| super::p2p_stages::after_failed_rounds(e, failed_rounds > 0 && !ever_connected))?;

        if !got_ready {
            machine_retry!(
                "recipient not ready…",
                format!("Recipient did not rejoin after {} retries.", crate::retry::DEFAULT.max_retries)
            );
            rejoin!();
            continue;
        }
        super::display::status("Recipient connected. Starting transfer…");

        // 7. Create WebRTC sender peer + offer
        // Drain stale signaling events from previous rounds
        while control.events.answer.try_recv().is_ok() {}
        while control.events.ice.try_recv().is_ok() {}

        let mut sender = if relay_only {
            SenderPeer::new_relay_only(ice_servers.clone(), None, SessionMode::Online).await?
        } else {
            SenderPeer::new(ice_servers.clone(), None, SessionMode::Online).await?
        };
        control.offer(&sender.offer_sdp_json())?;

        // 8. Wait for answer + relay ICE candidates. A loop that is gone (logged) is a failed
        //    round like a channel that does not open, not the end of the transfer.
        let answered = super::p2p_stages::await_answer_or_gone(&sender, &mut control.events).await?;

        // 9. Wait for DataChannel open
        let channel_open = answered && super::p2p_stages::await_sender_channel(&mut sender, &mut control.events).await?;

        if !channel_open {
            // The round is given up: close this peer at once, or its loop keeps answering the
            // recipient's ICE checks and the page sees a channel open on a connection we left.
            sender.abandon();
            machine_retry!(
                "channel open failed…",
                format!("WebRTC connection failed after {} retries.", crate::retry::DEFAULT.max_retries)
            );
            rejoin!();
            continue;
        }

        // DataChannel open → machine resets the retry budget (Transferring phase).
        machine.handle(ConnEvent::DcOpen);
        ever_connected = true;

        // 10. Resume point = p2p:joined lastChunkOffset (server's cumulative-ACK
        //     checkpoint, refreshed by `rejoin!`). Equals the receiver's `resume_from`
        //     so the cipher nonce stays aligned. (BUG-10) The machine tracks the same
        //     value for its own budget logic, but `last_chunk_offset` is the I/O truth.
        let start_chunk = last_chunk_offset;
        if start_chunk > 0 {
            super::log::step_glyph("↻", &format!("Resuming from chunk {start_chunk}"));
        }

        // 11. Stream via SenderAdapter (v2 binary protocol). No password proof
        //     goes on the DataChannel (task 153): core checked it at the join.

        let cipher = crate::crypto::StreamCipher::new(&password, bytes.len() as u64);
        let stream_meta = cipher.metadata();
        let chunk_size = crate::crypto::STREAM_CHUNK_SIZE;
        let total_chunks = stream_meta.total_chunks as u64;

        // Build metadata extra fields (camelCase, matching web)
        let meta_extra = crate::p2p::sender_adapter::single_payload_extra(
            content_type,
            file_metadata.as_ref(),
            &content_checksum,
        );

        // Create the adapter with a collecting transport; we drive it
        // in a loop feeding ack/request from the socket.
        use crate::p2p::sender_adapter::{SenderAdapter, SenderCipherT, SenderTransport};
        use crate::p2p::sender_engine::SenderEngine;

        struct RealCipher(crate::crypto::StreamCipher);
        impl SenderCipherT for RealCipher {
            fn metadata(&self) -> serde_json::Value {
                serde_json::to_value(self.0.metadata()).unwrap()
            }
            fn chunk_index(&self) -> u64 { self.0.chunk_index() }
            fn skip_to(&mut self, index: u64) { self.0.skip_to(index); }
            fn encrypt_chunk(&mut self, plaintext: &[u8]) -> anyhow::Result<crate::crypto::Ciphertext> {
                self.0.encrypt_chunk(plaintext).map_err(|e| anyhow::anyhow!("{e}"))
            }
        }

        // Buffered transport: collects frames to be sent asynchronously
        struct BufTransport {
            text_queue: Vec<String>,
            binary_queue: Vec<crate::crypto::Sealed>,
        }
        impl SenderTransport for BufTransport {
            fn send_text(&mut self, s: String) { self.text_queue.push(s); }
            fn send_binary(&mut self, b: crate::crypto::Sealed) { self.binary_queue.push(b); }
        }

        let engine = SenderEngine::new(total_chunks, sender_window());
        let transport = BufTransport { text_queue: Vec::new(), binary_queue: Vec::new() };
        let real_cipher = RealCipher(cipher);
        // Tasks 160 and 166: this round's stream is one the recipient may seal a reply under (the
        // stream that delivered its End frame may be an earlier round's), so it is added to the
        // opener of the share, which tries every round when a reply frame arrives.
        replies.add_round(stream_meta.clone());
        let mut adapter = SenderAdapter::new(
            engine, real_cipher, transport, &bytes, chunk_size, total_chunks, meta_extra,
        );

        adapter.start(start_chunk);

        // Drive the adapter: flush queued frames to WebRTC, consume ack/request
        let total_bytes = bytes.len();

        // Set once core says the recipient is done (`p2p:complete` / `p2p:both-completed`). What
        // core relays is never proof that the recipient has the payload (task 166): the transfer is
        // complete only on the recipient's own sealed confirmation frame. This starts the
        // `REPLY_WAIT` timer (`core_wait`): the frame may still be in flight on the channel, and when
        // it does not come the end is "unconfirmed". An ACK, even through the last chunk, ends
        // nothing and starts no timer: the recipient may still be checking or saving.
        let mut core_done = false;
        // When the 3 s that core's word started end: what a look after the word may still use of them.
        let mut core_deadline: Option<tokio::time::Instant> = None;
        let core_wait = tokio::time::sleep(std::time::Duration::from_secs(86_400));
        tokio::pin!(core_wait);

        // The recipient's candidates that arrive from here on are of no use (the channel is open):
        // they are dropped as they come (task 172), by a drain at the top of every pass and by an
        // arm of the wait below that sits after every data arm. Moved out of `control.events`
        // for the duration, as the receiver does with its own, and restored after the loop.
        let (_ice_dummy_tx, ice_dummy_rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
        let mut late_ice = std::mem::replace(&mut control.events.ice, ice_dummy_rx);
        let mut late_ice_open = true;

        let ended: Result<RoundEnd> = async {
            loop {
                super::p2p_stages::drop_late_candidates(&mut late_ice);
                // One frame of the flush, raced against core's "your peer disconnected" so a
                // real drop aborts a stuck send promptly instead of waiting for the ICE
                // timeout. Both the text and the binary flush use it. A recipient that leaves
                // inside a flush has not got the payload (the frames of THIS flush are not yet on
                // the channel): an interruption, and the retry runs at once.
                macro_rules! flush_frame {
                    ($send:expr) => {{
                    // The send is pinned and polled across turns of the inner loop: a late
                    // candidate (below) must not cancel it, and a cancelled send loses its frame.
                    let sending = $send;
                    tokio::pin!(sending);
                    loop {
                        tokio::select! {
                            biased;
                            r = &mut sending => {
                                // An error is the event loop closed. Its own last event (a close,
                                // or an error such as the ICE timeout) is queued: the settling
                                // after this loop looks for a reply and decides. It is an
                                // interruption: retry now, never a success.
                                if let Err(e) = r {
                                    return Err(e);
                                }
                                break;
                            }
                            _ = control.events.peer_disconnected.recv() => {
                                super::log::step("Receiver disconnected — reconnecting…");
                                return Err(anyhow::anyhow!("receiver disconnected"));
                            }
                            // A late candidate during the flush (the channel is open, and a
                            // full channel can hold the loop here, away from the wait below
                            // where the other arm is): dropped, and the send goes on, so a
                            // flood cannot pile up behind a slow channel. After the send and
                            // the disconnect, so it never delays either.
                            late = late_ice.recv(), if late_ice_open => {
                                super::p2p_stages::late_candidate_arrived(late, &mut late_ice_open);
                            }
                        }
                    }
                    }};
                }

                // Flush text frames
                let texts: Vec<String> = adapter.transport_mut().text_queue.drain(..).collect();
                for t in texts {
                    flush_frame!(sender.send_frame(t));
                }
                // Flush binary frames
                let bins: Vec<crate::crypto::Sealed> = adapter.transport_mut().binary_queue.drain(..).collect();
                let bin_count = bins.len();
                for b in bins {
                    flush_frame!(sender.send_binary(b));
                }
                // "Everything was handed over" (task 037's latch, as the web's `handedAll`): every
                // chunk, and the end frame, has been handed to the channel by a flush that ran to
                // its end. Not when the last chunk was merely queued: a flush cut short by a drop
                // has put only part of the payload on the channel. It is NOT evidence that the
                // recipient has the payload (task 166): it only says which sentence an end without
                // the confirmation uses. A rewinding `request` clears it; the flush that re-sends
                // the end sets it again.
                handed_all = handed_all_after_a_flush(handed_all, adapter.engine_sent_through(), total_chunks);
                let sent_bytes = total_bytes.min(
                    (adapter.engine_sent_through().unwrap_or(0) as usize + 1) * chunk_size
                );
                if bin_count > 0 {
                    super::log::event(&format!(
                        "sent {bin_count} chunk(s) — {} / {}",
                        super::format_size(sent_bytes),
                        super::format_size(total_bytes),
                    ));
                    super::display::transfer_progress(sent_bytes, total_bytes);
                }

                // Core's word that the recipient is done: not success; the confirmation frame
                // still has `REPLY_WAIT` to arrive.
                macro_rules! core_says_done {
                    () => {{
                        if !core_done {
                            core_done = true;
                            let deadline = tokio::time::Instant::now() + REPLY_WAIT;
                            core_deadline = Some(deadline);
                            core_wait.as_mut().reset(deadline);
                        }
                    }};
                }

                // Wait for socket events (ack/request/complete), the recipient's reply on the
                // channel or DC errors. A closed control socket is an interruption, never an end.
                tokio::select! {
                    biased;
                    val = control.events.ack.recv() => {
                        let Some(v) = val else {
                            return Err(anyhow::anyhow!("signalling connection closed"));
                        };
                        let through = v["through"].as_u64().unwrap_or(0);
                        adapter.on_ack(through);
                        // Real progress after a (re)connect → reset the retry budget. (B1)
                        if machine.attempts() > 0 { machine.handle(ConnEvent::TransferProgress); }
                    }
                    val = control.events.request.recv() => {
                        let Some(v) = val else {
                            return Err(anyhow::anyhow!("signalling connection closed"));
                        };
                        let from = v["from"].as_u64().unwrap_or(0);
                        adapter.on_request(from);
                        // A recipient that asks for a chunk below the total does not have everything:
                        // until the flush that hands over the end again, it has not been handed over.
                        handed_all = handed_all_after_a_request(handed_all, from, total_chunks);
                    }
                    val = control.events.complete.recv() => {
                        if val.is_none() {
                            return Err(anyhow::anyhow!("signalling connection closed"));
                        }
                        core_says_done!();
                    }
                    val = control.events.both_completed.recv() => {
                        if val.is_none() {
                            return Err(anyhow::anyhow!("signalling connection closed"));
                        }
                        core_says_done!();
                    }
                    _ = control.events.peer_disconnected.recv() => {
                        // An ordinary interruption (task 166): the recipient may have the payload
                        // and its confirmation may still be on the channel; the settling after this
                        // loop looks for it, then retries, or, after core said done, ends unconfirmed.
                        if !core_done {
                            super::log::step("Receiver disconnected — reconnecting…");
                        }
                        return Err(anyhow::anyhow!("receiver disconnected"));
                    }
                    event = sender.next_event() => {
                        match event {
                            Some(crate::webrtc::LoopEvent::Error(e)) => {
                                return Err(anyhow::anyhow!("WebRTC error during transfer: {e}"));
                            }
                            Some(crate::webrtc::LoopEvent::BinaryData(data)) => {
                                // The only frames the recipient sends on this channel: its
                                // sealed confirmation (task 166) or its sealed refusal of the name
                                // (task 160). Anything that is not one of them, under a key of this
                                // share, for this content, is ignored: no state change, no retry cost.
                                match replies.read(&data) {
                                    Some(crate::p2p::reply::Reply::Confirmed) => return Ok(RoundEnd::Confirmed),
                                    Some(crate::p2p::reply::Reply::Refused(reason)) => {
                                        return Err(crate::transfer::engine::PeerRefused::new(&reason).into());
                                    }
                                    None => {}
                                }
                            }
                            Some(crate::webrtc::LoopEvent::Done) | None => {
                                // The channel closed: every frame before it was read, in order. After
                                // core said done the session is over: unconfirmed; before, an
                                // ordinary interruption.
                                return Err(anyhow::anyhow!("DataChannel closed during transfer"));
                            }
                            _ => {}
                        }
                    }
                    // Core said the recipient is done and the frame did not come in `REPLY_WAIT`.
                    _ = &mut core_wait, if core_done => {
                        return Ok(RoundEnd::NoConfirmation);
                    }
                    // Core's own word on the session (task 166, review): its stall timer
                    // (`transfer_stalled`) or the session's end are only `p2p:error` events, and with
                    // the channel open and both sockets alive nothing else ends this wait. An
                    // interruption carrying the code; the settling looks for a reply, and the re-join
                    // (or, for an ended session, the end below) decides. Other recoverable codes are
                    // stale news of an earlier round and are ignored.
                    code = control.events.error.recv() => {
                        let Some(code) = code else {
                            return Err(anyhow::anyhow!("signalling connection closed"));
                        };
                        if core_error_ends_the_wait(&code) {
                            return Err(anyhow::Error::new(CoreError(code)));
                        }
                        // A lock or rate limit is let pass, and kept for the re-join.
                        if crate::answers::classify_signal(&code) != crate::answers::Signal::Recoverable
                            && passed_terminal.is_none()
                        {
                            passed_terminal = Some(code.clone());
                        }
                        super::log::event(&format!("ignoring core's {code} during the transfer"));
                    }
                    // A late candidate (the channel is open): dropped. This arm comes after every
                    // data arm, so it can never keep one of them waiting, and the drain at the top
                    // of the pass takes the rest in bounded batches.
                    late = late_ice.recv(), if late_ice_open => {
                        super::p2p_stages::late_candidate_arrived(late, &mut late_ice_open);
                    }
                }
            }
        }.await;
        control.events.ice = late_ice;

        // A loop that ended on an interruption settles after a look at the channel: a reply may
        // still be on its way (the recipient sends it, then goes). Core's completion events still
        // queued say the same as the ones the loop read.
        let completed = control.events.complete.try_recv().is_ok();
        let both_completed = control.events.both_completed.try_recv().is_ok();
        core_done |= completed || both_completed;
        // A session core says is over is as final as its `complete`.
        core_done |= ended.as_ref().err().and_then(|e| e.downcast_ref::<CoreError>()).is_some_and(CoreError::ends_the_session);
        // The code core ended the session with, if it was one of its `p2p:error`s that ended this round.
        let core_code = ended.as_ref().err().and_then(|e| e.downcast_ref::<CoreError>()).map(|e| e.0.clone());
        let look = look_wait(core_deadline, tokio::time::Instant::now());
        match settle(&mut sender, &mut replies, ended, core_done, look).await {
            Settled::Complete => {}
            Settled::Refused(e) => {
                // The recipient refused the name (task 160): no retry can help, and the
                // payload was never saved. End with the sentence.
                sender.close();
                sender.wait_closed().await;
                return Err(e);
            }
            Settled::Unconfirmed => {
                // Final: no retry, no manual retry. The session is over.
                sender.close();
                sender.wait_closed().await;
                bail!(end_without_confirmation(core_code.as_deref(), handed_all));
            }
            Settled::Retry(e) => {
                sender.close();
                sender.wait_closed().await;
                machine_retry!(
                    &format!("transfer interrupted: {e}"),
                    format!("Transfer failed after {} retries: {e}", crate::retry::DEFAULT.max_retries)
                );
                let rejoined: Result<()> = async {
                    rejoin!();
                    Ok(())
                }
                .await;
                // A session core ended (the recipient finished and left) refuses the join: after
                // everything was handed over that is "unconfirmed", not a plain failure.
                rejoined.map_err(|err| session_gone_after_everything_was_sent(err, handed_all))?;
                continue;
            }
        }

        // 12. The recipient confirmed. Close the channel (its signal that the frame arrived), then
        //     signal done + cleanup.
        sender.close_and_flush().await;
        sender.wait_closed().await;

        super::display::status("Transfer complete.");

        control.complete(Role::Sender)?;
        control.delete()?;
        return Ok(());
    }
}

/// How the sender's loop for one connection round ended, when it ended without an error.
enum RoundEnd {
    /// The recipient's sealed confirmation of this content arrived: complete.
    Confirmed,
    /// Core said the recipient is done and [`REPLY_WAIT`] passed with no confirmation: unconfirmed.
    NoConfirmation,
}

/// What a round comes to once the loop has ended and the channel has been looked at.
enum Settled {
    /// The recipient confirmed: "Transfer complete."
    Complete,
    /// The recipient refused the name (the error is the refusal): final.
    Refused(anyhow::Error),
    /// Core said the recipient was done, or the wait for the frame ran out: final, exit 1.
    Unconfirmed,
    /// An interruption with nothing from the recipient and no word from core that it is done: the
    /// retry flow (the error says why).
    Retry(anyhow::Error),
}

/// Decide a round's end. A confirmation is the only success. An interruption (a closed channel, a
/// disconnect, an error, a closed control socket) first gets a look at the channel for a reply still
/// on its way, for at most `wait`: the recipient's confirmation or refusal that was received always
/// wins over the event behind it. With none, it is final when core already said the recipient is
/// done (the session is over) and a retry otherwise. A refusal that ended the loop is not looked
/// for again, and a confirmed or timed-out loop waits for nothing.
async fn settle<E: Events>(
    events: &mut E,
    opener: &mut crate::p2p::reply::ReplyOpener,
    ended: Result<RoundEnd>,
    core_done: bool,
    wait: std::time::Duration,
) -> Settled {
    use crate::p2p::reply::Reply;
    match ended {
        Ok(RoundEnd::Confirmed) => Settled::Complete,
        Ok(RoundEnd::NoConfirmation) => Settled::Unconfirmed,
        Err(e) if e.downcast_ref::<crate::transfer::engine::PeerRefused>().is_some() => Settled::Refused(e),
        Err(e) => match wait_for_reply(events, opener, wait).await {
            Some(Reply::Confirmed) => Settled::Complete,
            Some(Reply::Refused(reason)) => Settled::Refused(crate::transfer::engine::PeerRefused::new(&reason).into()),
            None if core_done => Settled::Unconfirmed,
            None => Settled::Retry(e),
        },
    }
}

/// The sentence a sender ends with when everything was sent and the recipient did not confirm it
/// (task 166; the web's `p2p.unconfirmed`). Final: no retry. Exit 1.
pub(crate) const UNCONFIRMED: &str = "Everything was sent, but the recipient left before confirming that it arrived. \
     They may not have it: check with them, and share again if needed.";

/// Core said the recipient is done before everything was handed over: nothing was confirmed.
pub(crate) const ENDED_EARLY: &str = "The session ended before everything was sent, and the recipient did not confirm \
     the transfer. Share again if needed.";

/// A re-join after an interruption that is refused because core ended the session: when everything
/// had been handed over, the recipient most likely finished and left, so the end is "unconfirmed"
/// (task 166); any other refusal keeps its own sentence.
fn session_gone_after_everything_was_sent(err: anyhow::Error, handed_all: bool) -> anyhow::Error {
    // Core answers a join to an ended session `session_unavailable`, or `session_deleted` when its
    // in-memory check is reached first.
    let text = err.to_string();
    if handed_all && (text == crate::answers::SESSION_UNAVAILABLE || text.ends_with(": session_deleted")) {
        anyhow::anyhow!(UNCONFIRMED)
    } else {
        err
    }
}

/// The sentence of an end without the confirmation. "The recipient left before confirming"
/// (`UNCONFIRMED`) and its early twin say what core's `session_deleted` / `session_unavailable` and the
/// recipient's own departure mean; any other code that ended the session (`evicted`, `invalid_payload`)
/// ends with the message the CLI already gives for that code. A lock and a rate limit no longer reach
/// here since task 186 (a running transfer ignores and keeps them), but would keep their own messages.
fn end_without_confirmation(core_code: Option<&str>, handed_all: bool) -> String {
    match core_code {
        Some(code) if !matches!(code, "session_deleted" | "session_unavailable") && crate::answers::classify_signal(code) != crate::answers::Signal::Recoverable => {
            crate::answers::failure_message(code, "signaling error")
        }
        _ => (if handed_all { UNCONFIRMED } else { ENDED_EARLY }).to_owned(),
    }
}

/// A `p2p:error` of core's that ended the wait: its code.
#[derive(Debug)]
struct CoreError(String);

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "core reported {}", self.0)
    }
}

impl std::error::Error for CoreError {}

impl CoreError {
    /// A code that says the session is over (`answers::ends_a_live_transfer`: ended, deleted, evicted,
    /// invalid payload), not a timer, and not a lock or rate limit, which a running transfer outlives.
    fn ends_the_session(&self) -> bool {
        crate::answers::ends_a_live_transfer(&self.0)
    }
}

/// Whether a `p2p:error` of core's, read while the sender waits after the payload, interrupts the
/// wait: its stall timer, or a code `answers::ends_a_live_transfer` accepts. A lock or a rate limit
/// (decision F4) and other recoverable codes (a negotiation timeout of an earlier round) do not.
fn core_error_ends_the_wait(code: &str) -> bool {
    code == "transfer_stalled" || crate::answers::ends_a_live_transfer(code)
}

/// Whether everything has been handed over after a flush that left the engine having sent through
/// `sent_through` of `total_chunks` (and the end frame with the last chunk). Sticky until a request.
fn handed_all_after_a_flush(handed_all: bool, sent_through: Option<u64>, total_chunks: u64) -> bool {
    handed_all || sent_through.is_some_and(|t| t + 1 >= total_chunks)
}

/// A `p2p:request` for a chunk below the total means the recipient does not have everything: nothing
/// is handed over until a flush hands the end over again. A request at or past the total clears nothing.
fn handed_all_after_a_request(handed_all: bool, from: u64, total_chunks: u64) -> bool {
    handed_all && from >= total_chunks
}

/// How long the look at the channel after an interruption may take: the 3 seconds core's word
/// started are not started again (at most 3 s in all); with no word from core, [`REPLY_WAIT`].
fn look_wait(core_deadline: Option<tokio::time::Instant>, now: tokio::time::Instant) -> std::time::Duration {
    core_deadline.map_or(REPLY_WAIT, |deadline| deadline.saturating_duration_since(now))
}

/// The chunks the P2P sender may have in flight ahead of the last acknowledgement.
const SENDER_WINDOW: u64 = 256;

/// How long a sender waits for the recipient's confirmation (or refusal) frame that may still be in
/// flight on the channel (task 166): after core says the recipient is done, and, with a channel that
/// closed or a disconnect, as the look for a reply before the end is decided. It ends at once when the
/// channel is closed and its queue is read.
const REPLY_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(test)]
thread_local! {
    static TEST_WINDOW: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Test seam: a smaller window for the current thread's sender, so a test can
/// drop the connection while chunks are certainly still unsent (a sender can never
/// be more than a window ahead of the last acknowledgement). Dropped, it restores
/// the production window.
#[cfg(test)]
pub(crate) struct WindowGuard;

#[cfg(test)]
pub(crate) fn test_window(chunks: u64) -> WindowGuard {
    TEST_WINDOW.with(|w| w.set(Some(chunks)));
    WindowGuard
}

#[cfg(test)]
impl Drop for WindowGuard {
    fn drop(&mut self) {
        TEST_WINDOW.with(|w| w.set(None));
    }
}

#[cfg(test)]
thread_local! {
    static TEST_CHECKSUM: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Test seam (task 163): the content checksum the current thread's online sender puts in
/// its first frame, instead of the content's own, so a recipient's final checksum
/// mismatch can be tested end to end. Dropped, it restores the real checksum.
#[cfg(test)]
pub(crate) struct ChecksumGuard;

#[cfg(test)]
pub(crate) fn test_checksum(checksum: &str) -> ChecksumGuard {
    TEST_CHECKSUM.with(|c| *c.borrow_mut() = Some(checksum.to_owned()));
    ChecksumGuard
}

#[cfg(test)]
impl Drop for ChecksumGuard {
    fn drop(&mut self) {
        TEST_CHECKSUM.with(|c| *c.borrow_mut() = None);
    }
}

fn sender_window() -> u64 {
    #[cfg(test)]
    if let Some(chunks) = TEST_WINDOW.with(|w| w.get()) {
        return chunks;
    }
    SENDER_WINDOW
}

/// Where the sender reads the DataChannel's events from: its peer, or a script in a test.
trait Events {
    async fn next_event(&mut self) -> Option<crate::webrtc::LoopEvent>;
}

impl Events for SenderPeer {
    fn next_event(&mut self) -> impl std::future::Future<Output = Option<crate::webrtc::LoopEvent>> {
        SenderPeer::next_event(self)
    }
}

/// Wait up to `wait` for the recipient's sealed reply on the sender's DataChannel: its confirmation
/// (task 166) or its refusal of the name (task 160). The events already queued are read first; a
/// closed channel ends the wait with `None`. Frames that are not a reply of this share's, for this
/// content, are skipped.
async fn wait_for_reply<E: Events>(
    events: &mut E,
    opener: &mut crate::p2p::reply::ReplyOpener,
    wait: std::time::Duration,
) -> Option<crate::p2p::reply::Reply> {
    let read = async {
        loop {
            match events.next_event().await {
                Some(crate::webrtc::LoopEvent::BinaryData(data)) => {
                    if let Some(reply) = opener.read(&data) {
                        return Some(reply);
                    }
                }
                Some(crate::webrtc::LoopEvent::Done) | None => return None,
                Some(_) => {}
            }
        }
    };
    tokio::time::timeout(wait, read).await.ok().flatten()
}

/// Test seam (task 160): the online P2P sender without the send-side name check,
/// which a hostile sender does not run, so the recipient's refusal and
/// what the sender then shows can be tested end to end.
#[cfg(test)]
pub(crate) async fn run_p2p_unchecked(
    content: &str,
    password: &str,
    content_type_flag: &str,
    server: String,
    output: &mut dyn FnMut(&str),
) -> Result<()> {
    run_p2p(content.to_owned(), password.to_owned(), content_type_flag.to_owned(), Some(server), false, false, &[], output).await
}

/// Parse `-T/--ttl` into a [`Ttl`] (task 080). Shape-only validation: the max
/// cap is enforced on the upload path against the server-advertised
/// `maxTtlDays` (see `run_server`), not here.
fn parse_ttl(ttl: Option<&str>) -> Result<Ttl> {
    let s = match ttl {
        Some(v) => v.trim(),
        None => return Ok(Ttl::Seconds(DEFAULT_TTL_SECS)),
    };
    if s.eq_ignore_ascii_case("never") {
        return Ok(Ttl::Never);
    }
    let (num_str, multiplier) = if let Some(n) = s.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86400u64)
    } else {
        bail!("Invalid TTL format: \"{s}\". Use e.g. 1h, 24h, 3d, 7d, or never.");
    };
    let num: u64 = num_str.parse().map_err(|_| anyhow::anyhow!("Invalid TTL number: \"{num_str}\"."))?;
    if num == 0 {
        bail!("TTL must be at least 1h.");
    }
    let secs = num
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow::anyhow!("Invalid TTL number: \"{num_str}\"."))?;
    Ok(Ttl::Seconds(secs))
}

/// The form of an upload's `-T`, before anything is read or asked for.
pub fn check_ttl_form(ttl: Option<&str>) -> Result<()> {
    parse_ttl(ttl).map(drop)
}

fn expires_at(ttl_secs: u64) -> String {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
        + ttl_secs;
    unix_to_iso(secs)
}

fn unix_to_iso(s: u64) -> String {
    let sec = (s % 60) as u8;
    let min = ((s / 60) % 60) as u8;
    let hour = ((s / 3600) % 24) as u8;
    let (y, mo, d) = days_to_ymd(s / 86400);
    format!("{y:04}-{mo:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn days_to_ymd(mut days: u64) -> (u64, u8, u8) {
    let mut year = 1970u64;
    loop {
        let dy = if is_leap(year) { 366 } else { 365 };
        if days < dy { break; }
        days -= dy;
        year += 1;
    }
    let months = [31u8, if is_leap(year) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 1u8;
    for dm in months {
        if days < dm as u64 { break; }
        days -= dm as u64;
        month += 1;
    }
    (year, month, days as u8 + 1)
}

fn is_leap(y: u64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

#[cfg(test)]
mod tests {
    // ── the P2P sender's source shape (task 163, fix pass 2) ─────────────

    fn production_text() -> &'static str {
        let text = include_str!("share.rs");
        &text[..text.find("\n#[cfg(test)]\nmod tests {").expect("the test module")]
    }

    /// Every frame the sender puts on the channel goes through the one `flush_frame!`, which races
    /// the send against core's "your peer disconnected": the text flush as well as the binary one,
    /// and no other call site sends a frame by itself in this file's production half.
    #[test]
    fn every_frame_of_the_p2p_flush_goes_through_the_one_interruptible_macro() {
        let code = production_text();
        assert_eq!(code.matches("flush_frame!(sender.send_frame(t));").count(), 1, "the text flush");
        assert_eq!(code.matches("flush_frame!(sender.send_binary(b));").count(), 1, "the binary flush");
        assert_eq!(code.matches("sender.send_frame(").count(), 1, "no other text send in the transfer loop");
        assert_eq!(code.matches("sender.send_binary(").count(), 1, "no other binary send in the transfer loop");
    }

    /// The sender's production code with whole-line `//` comments blanked (a comment that names a
    /// needle must not hide or fake a hit).
    fn production_without_comments() -> String {
        production_text().lines().map(|l| if l.trim_start().starts_with("//") { "" } else { l }).collect::<Vec<_>>().join("\n")
    }

    /// SOURCE-SHAPE TEST (the harness cannot hold a flood and a data event ready at the same
    /// instant): in both selects of the sender's transfer loop the late-candidate arm comes after
    /// every data arm and is the last arm, so a flood can never keep a frame, an ACK, a request or
    /// a disconnect waiting. (Re-review R2: with the arm first in the `biased` wait, none of the
    /// behavioural tests fails; this one does.)
    #[test]
    fn source_shape_the_late_candidate_arms_of_the_sender_come_after_every_data_arm_and_last() {
        let code = production_without_comments();
        let arm = "late = late_ice.recv(), if late_ice_open =>";
        let at: Vec<usize> = code.match_indices(arm).map(|(i, _)| i).collect();
        assert_eq!(at.len(), 2, "one arm in the flush's select, one in the wait's");
        let end = code.find("control.events.ice = late_ice;").expect("the restore after the loop");
        // The flush: after the send and core's disconnect notice, and the last arm of its select.
        let flush_start = code.find("macro_rules! flush_frame {").expect("the flush macro");
        let flush = &code[flush_start..at[0]];
        for data in ["r = &mut sending =>", "_ = control.events.peer_disconnected.recv() =>"] {
            assert!(flush.contains(data), "the flush's arm `{data}` comes before the late-candidate arm");
        }
        let after_flush_arm = &code[at[0]..code.find("let texts: Vec<String>").expect("the end of the macro")];
        assert_eq!(after_flush_arm.matches("=>").count(), 1, "nothing follows the arm in the flush's select");
        // The wait: after every data arm, and last.
        let wait = &code[..at[1]];
        let wait_start = wait.rfind("biased;").expect("the wait's select is biased");
        let wait = &wait[wait_start..];
        for data in [
            "val = control.events.ack.recv() =>",
            "val = control.events.request.recv() =>",
            "val = control.events.complete.recv() =>",
            "val = control.events.both_completed.recv() =>",
            "_ = control.events.peer_disconnected.recv() =>",
            "event = sender.next_event() =>",
            "_ = &mut core_wait, if core_done =>",
            "code = control.events.error.recv() =>",
        ] {
            assert!(wait.contains(data), "the data arm `{data}` comes before the late-candidate arm in the wait");
        }
        assert_eq!(code[at[1]..end].matches("=>").count(), 1, "the late-candidate arm is the last of the wait's select");
    }

    /// SOURCE-SHAPE TEST (task 247): the online sync sender stops queueing candidates once the
    /// channel is open and before the sync runs; the call is not made before the channel opens
    /// (the candidates are needed until then).
    #[test]
    fn source_shape_the_online_sync_sender_ignores_ice_after_the_channel_opens_and_before_the_sync() {
        let code = production_without_comments();
        let start = code.find("async fn run_sync_online(").expect("run_sync_online");
        let body = &code[start..];
        let body = &body[..body.find("\nasync fn ").unwrap_or(body.len())];
        assert_eq!(body.matches("control.events.ignore_ice()").count(), 1, "exactly one call");
        let ice = body.find("control.events.ignore_ice()").unwrap();
        let open = body.find("await_sender_channel(").expect("the channel wait");
        let sync = body.find("sync_send_over_channel(").expect("the sync");
        assert!(open < ice && ice < sync, "after the channel opens, before the sync starts");
    }

    /// SOURCE-SHAPE TEST (the closed-queue case needs a control whose candidate queue alone is
    /// closed, which a real control never is: its queues close together, and the disconnect arm,
    /// first in the select, would answer): every late-candidate arm hands what it read to
    /// `late_candidate_arrived` with the flag its own guard reads, so a closed queue turns the arm
    /// off; with `&mut true` or a copy the arm would be ready for ever (re-review R3). The
    /// function's own behaviour is tested in `p2p_stages`.
    #[test]
    fn source_shape_a_closed_candidate_queue_turns_the_senders_late_arms_off() {
        let code = production_without_comments();
        assert_eq!(code.matches("late = late_ice.recv(), if late_ice_open =>").count(), 2);
        // (The needle is built from two pieces so a text-substituting mutation of the production
        // line cannot rewrite the test's own copy of it.)
        let call = concat!("super::p2p_stages::late_candidate_arrived(late, &mut ", "late_ice_open);");
        assert_eq!(code.matches(call).count(), 2, "both arms turn themselves off");
        assert_eq!(code.matches("late_candidate_arrived(").count(), 2, "no other way of handling a late candidate");
        assert_eq!(code.matches("let mut late_ice_open = true;").count(), 1, "one flag, shared by both arms");
    }

    /// SOURCE-SHAPE TEST (task 166): a send that fails inside the flush is an interruption, always. Before
    /// the confirmation frame it could end the loop with success ("the recipient's `complete` is in
    /// hand"); now core's word is never proof, so the flush's two exits are the error and the break
    /// of a send that went through, and there is no way out of it to success.
    #[test]
    fn a_failed_send_in_the_flush_is_always_an_interruption_never_a_success() {
        let code = production_without_comments();
        let flush = &code[code.find("macro_rules! flush_frame {").expect("the flush macro")..code.find("let texts: Vec<String>").expect("the end of the macro")];
        assert!(flush.contains("if let Err(e) = r {\n                                    return Err(e);\n                                }"), "the send-error arm returns the error");
        assert_eq!(flush.matches("return Err(").count(), 2, "the failed send and the disconnect are the flush's two ways out");
        assert!(!flush.contains("break 'send") && !flush.contains("Ok("), "no way out of the flush to a success");
    }

    /// SOURCE-SHAPE TEST (task 166): the one place the P2P sender says "Transfer complete." is after the
    /// settling decided `Complete`, i.e. after the recipient's sealed confirmation; the latches and
    /// events that used to end a transfer (`payload_fully_sent`, `recipient_done`, `is_done!`, the
    /// adapter finishing on a last ACK, core's `complete`) are gone from the production code.
    #[test]
    fn source_shape_only_the_settled_confirmation_reaches_transfer_complete() {
        let code = production_without_comments();
        let run = &code[code.find("async fn run_p2p(").expect("the P2P sender")..code.find("enum RoundEnd {").expect("the end of run_p2p")];
        for gone in ["payload_fully_sent", "recipient_done", "is_done!", "adapter.complete()", "adapter.is_finished()", "REFUSAL_GRACE"] {
            assert!(!run.contains(gone), "`{gone}` is no part of the P2P sender any more");
        }
        assert_eq!(run.matches("\"Transfer complete.\"").count(), 1);
        let settle_at = run.find("match settle(").expect("the settling");
        let complete_at = run.find("\"Transfer complete.\"").unwrap();
        assert!(settle_at < complete_at, "after the settling");
        let settling = &run[settle_at..complete_at];
        assert!(settling.contains("Settled::Complete => {}"), "Complete falls through to the one success");
        for other in ["Settled::Refused(e) =>", "Settled::Unconfirmed =>", "Settled::Retry(e) =>"] {
            assert!(settling.contains(other), "{other}");
        }
        for ends in ["return Err(e);", "bail!(end_without_confirmation(core_code.as_deref(), handed_all));", "continue;"] {
            assert_eq!(settling.matches(ends).count(), 1, "refused, unconfirmed and retry each end with their own statement: {ends}");
        }
        // The two ends that are not an error: the loop's `Ok` values are only these two.
        assert_eq!(run.matches("return Ok(RoundEnd::").count(), 2);
        assert!(run.contains("return Ok(RoundEnd::Confirmed)") && run.contains("return Ok(RoundEnd::NoConfirmation)"));
        // A closed control socket (the ack, request, complete and both-completed streams closing) is an
        // interruption, not an end (the review's R8 of task 172).
        assert_eq!(run.matches("signalling connection closed").count(), 5, "ack, request, complete, both-completed and the error queue");
        assert!(!run.contains("break; // socket closed"));
    }

    /// SOURCE-SHAPE TEST (task 166, item 7): the opener is made once per share and each round adds its
    /// stream to it, before it can read a frame: a reply sealed under an earlier round's key is read.
    #[test]
    fn source_shape_the_reply_opener_is_one_per_share_and_every_round_adds_its_stream() {
        let code = production_without_comments();
        assert_eq!(code.matches("crate::p2p::reply::ReplyOpener::new(").count(), 1);
        let opener_at = code.find("crate::p2p::reply::ReplyOpener::new(").unwrap();
        let loop_at = code[opener_at..].find("    loop {").expect("the retry loop") + opener_at;
        assert!(code[opener_at..loop_at].len() < 1200, "created right before the retry loop, outside it");
        assert_eq!(code.matches("replies.add_round(stream_meta.clone());").count(), 1);
        assert!(code.find("replies.add_round(").unwrap() < code.find("replies.read(&data)").unwrap());
    }

    /// The sender's re-join discards the previous round's signals, `ack` and `request` included,
    /// before it re-joins (a WebRTC-only failure keeps the same `P2PControl`): the one call in
    /// `rejoin!`, ahead of the join itself.
    #[test]
    fn the_p2p_senders_rejoin_drains_the_previous_round_before_it_joins() {
        let code = production_text();
        let call = "super::p2p_stages::drain_previous_round(&mut control.events);";
        assert_eq!(code.matches(call).count(), 1);
        let rejoin = &code[code.find("macro_rules! rejoin {").expect("the macro")..];
        let drain_at = rejoin.find(call).expect("in the macro");
        let join_at = rejoin.find("control.join(").expect("the join");
        assert!(drain_at < join_at, "drained before the re-join");
    }

    /// A wait after a transfer had started (a manual retry) names the session, not the recipient
    /// who never came: the sender's `Expiry` carries whether a channel ever opened.
    #[test]
    fn the_p2p_sender_tells_its_expiry_whether_a_channel_ever_opened() {
        let code = production_text();
        assert_eq!(code.matches("Expiry { at, met: ever_connected }").count(), 1);
        assert_eq!(code.matches("ever_connected = true;").count(), 1);
        assert_eq!(code.matches("Expiry { at, met: false }").count(), 1, "the sync sender's first wait has met nobody");
    }

    use super::*;
    use super::super::share_create::test_support::{honest_answer, proposed_id, step, taken, CreateScript, HonestCreate};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // ── a failed mDNS announcement is a warning, not the end of the share ─────

    #[test]
    fn a_failed_mdns_announcement_is_a_warning_that_names_the_address_to_connect_to() {
        assert_eq!(
            mdns_warning("multicast is blocked", "192.168.1.20", 5000),
            "Could not announce on the local network (mDNS): multicast is blocked. \
             The recipient can still connect with: nullseal get --local -a 192.168.1.20:5000"
        );
        let mut asked = Vec::new();
        let guard: Option<()> = announce_on_lan("192.168.1.20", 5000, |ip, port| {
            asked.push((ip.to_owned(), port));
            Err(anyhow::anyhow!("multicast is blocked"))
        });
        assert!(guard.is_none(), "the share carries on without a guard");
        assert_eq!(asked, [("192.168.1.20".to_owned(), 5000)]);
    }

    #[test]
    fn a_working_mdns_announcement_keeps_its_guard() {
        let guard = announce_on_lan("127.0.0.1", 1, |_, _| Ok::<_, anyhow::Error>(7u8));
        assert_eq!(guard, Some(7));
    }

    async fn mock_server() -> (MockServer, String) {
        let server = MockServer::start().await;
        let url = server.uri();
        (server, url)
    }

    #[tokio::test]
    async fn server_upload_logs_url_and_owner_code() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        // Rich display now goes to stderr; just verify the command succeeds
        run("hello", "password", "u", "txt", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sends_password_content_type_for_pwd() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run("hunter2", "password", "u", "pwd", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap();

        // The GET /shares/config probe precedes the POST → inspect the last request.
        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert_eq!(body["contentType"], "password");
    }

    #[tokio::test]
    async fn rejects_short_password() {
        let err = run("hi", "ab", "u", "txt", None, None, true, false, &mut |_| {}).await.unwrap_err();
        assert!(err.to_string().contains("Password"));
    }

    #[tokio::test]
    async fn rejects_empty_content() {
        let err = run("   ", "password", "u", "txt", None, None, true, false, &mut |_| {}).await.unwrap_err();
        assert!(err.to_string().contains("empty"));
    }

    #[tokio::test]
    async fn rejects_unsupported_extension() {
        let err = run("script.exe", "password", "u", "file", None, None, true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("unsupported"));
    }

    // ── a name the recipient would refuse is refused before sending (task 158) ──

    /// A file called `name` in a fresh folder, and its path.
    fn file_named(name: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::Builder::new().prefix("send-").tempdir().unwrap();
        let file = dir.path().join(name);
        std::fs::write(&file, b"content").unwrap();
        let shown = file.to_str().unwrap().to_owned();
        (dir, shown)
    }

    /// An output callback that keeps what it is given (never an empty closure).
    fn recorder(lines: &mut Vec<String>) -> impl FnMut(&str) + '_ {
        |line| lines.push(line.to_owned())
    }

    /// Names each new class would make a recipient refuse (the extension is a
    /// supported one, so `validate` lets them through to the name check).
    const NON_PORTABLE_FILES: [(&str, &str); 8] = [
        ("c:notes.txt", "windows drive"),
        ("x::$DATA.txt", "windows drive"),
        ("notes.txt::$DATA.txt", "colon"),
        ("bell\u{7}.txt", "control character"),
        ("what?.txt", "character Windows does not allow"),
        ("nul.txt", "reserved Windows device name"),
        ("COM\u{b9}.txt", "reserved Windows device name"),
        ("a\\b.txt", "backslash"),
    ];

    #[tokio::test]
    async fn an_upload_of_a_file_the_recipient_would_refuse_sends_no_request_at_all() {
        for (name, reason) in NON_PORTABLE_FILES {
            let (dir, path_str) = file_named(name);
            let (server, url) = mock_server().await;
            let err = run(&path_str, "password", "u", "file", Some(url), None, true, false, &mut recorder(&mut Vec::new()))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("a recipient would refuse it") && err.contains(reason), "{name:?}: {err}");
            assert!(err.contains("Rename it") && err.contains("Nothing was sent"), "{name:?}: {err}");
            assert!(err.contains(&format!("{name:?}")), "{name:?} must be named, escaped: {err}");
            assert_eq!(server.received_requests().await.unwrap().len(), 0, "{name:?}: not even the config probe");
            drop(dir);
        }
    }

    #[tokio::test]
    async fn a_p2p_share_of_a_file_the_recipient_would_refuse_creates_no_session() {
        for (name, reason) in NON_PORTABLE_FILES {
            let (dir, path_str) = file_named(name);
            let (server, url) = mock_server().await;
            let err = run(&path_str, "password", "p2p", "file", Some(url), None, true, false, &mut recorder(&mut Vec::new()))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("a recipient would refuse it") && err.contains(reason), "{name:?}: {err}");
            assert_eq!(server.received_requests().await.unwrap().len(), 0, "{name:?}: no session, no request");
            drop(dir);
        }
    }

    #[tokio::test]
    async fn a_local_share_of_a_file_the_recipient_would_refuse_returns_before_binding_anything() {
        // Unrefused, `run_local` would start its relay and wait for a recipient
        // for as long as it took; refused, it returns at once.
        for (name, reason) in NON_PORTABLE_FILES {
            let (dir, path_str) = file_named(name);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                run_local(&path_str, "password", "file", Some("127.0.0.1".into()), &mut recorder(&mut Vec::new())),
            )
            .await
            .expect("a refused name must end the command, not wait for a recipient");
            let err = result.unwrap_err().to_string();
            assert!(err.contains("a recipient would refuse it") && err.contains(reason), "{name:?}: {err}");
            drop(dir);
        }
    }

    #[tokio::test]
    async fn a_zip_share_of_a_folder_the_recipient_would_refuse_sends_no_request() {
        // A hidden folder, a reserved name and a trailing-dot name: each travels as
        // `<name>.zip`, which a recipient refuses.
        let parent = tempfile::Builder::new().prefix("zip-").tempdir().unwrap();
        for (folder, reason) in [
            (".hidden", "starts with a dot"),
            ("nul", "reserved Windows device name"),
            ("trail.", "trailing dot or space"),
        ] {
            let dir = parent.path().join(folder);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("a.txt"), b"a").unwrap();
            for mode in ["u", "p2p"] {
                let (server, url) = mock_server().await;
                let err = run(dir.to_str().unwrap(), "password", mode, "zip", Some(url), None, true, false, &mut recorder(&mut Vec::new()))
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("a recipient would refuse it") && err.contains(reason), "{folder:?} {mode}: {err}");
                assert_eq!(server.received_requests().await.unwrap().len(), 0, "{folder:?} {mode}");
            }
            let err = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                run_local(dir.to_str().unwrap(), "password", "zip", Some("127.0.0.1".into()), &mut recorder(&mut Vec::new())),
            )
            .await
            .expect("a refused folder must end the command, not wait for a recipient")
            .unwrap_err()
            .to_string();
            assert!(err.contains("a recipient would refuse it"), "{folder:?} --local: {err}");
        }
    }

    #[tokio::test]
    async fn a_zip_share_of_a_folder_holding_a_name_the_recipient_would_refuse_sends_nothing() {
        // Fix pass 1 (review M2): the archive's entries are checked too, with the
        // same excludes the archive uses.
        let parent = tempfile::Builder::new().prefix("zipentries-").tempdir().unwrap();
        let dir = parent.path().join("proj");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("ok.txt"), b"ok").unwrap();
        std::fs::write(dir.join("sub/nul.txt"), b"x").unwrap();
        for mode in ["u", "p2p"] {
            let (server, url) = mock_server().await;
            let err = run(dir.to_str().unwrap(), "password", mode, "zip", Some(url), None, true, false, &mut recorder(&mut Vec::new()))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("1 path(s) a recipient would refuse") && err.contains("\"sub/nul.txt\": reserved Windows device name"), "{mode}: {err}");
            assert!(err.contains("--exclude") && err.contains("Nothing was sent"), "{mode}: {err}");
            assert_eq!(server.received_requests().await.unwrap().len(), 0, "{mode}");
        }
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            run_local(dir.to_str().unwrap(), "password", "zip", Some("127.0.0.1".into()), &mut recorder(&mut Vec::new())),
        )
        .await
        .expect("a refused folder must end the command")
        .unwrap_err()
        .to_string();
        assert!(err.contains("sub/nul.txt"), "{err}");
        // Left out with --exclude, the same folder passes the check.
        assert!(check_send_name(dir.to_str().unwrap(), "zip", &["nul.txt".to_string()]).is_ok());
        assert!(check_send_name(dir.to_str().unwrap(), "zip", &[]).is_err());
    }

    #[test]
    fn a_folder_named_by_its_canonical_path_is_checked_not_the_path_as_typed() {
        // Review S4: `share . --zip` (or `x/..`) has no usable file name as typed; the
        // canonical folder's is what the recipient sees.
        let parent = tempfile::Builder::new().prefix("canon-").tempdir().unwrap();
        let hidden = parent.path().join(".config");
        std::fs::create_dir_all(hidden.join("sub")).unwrap();
        std::fs::write(hidden.join("a.txt"), b"a").unwrap();
        let typed = hidden.join("sub").join("..");
        let err = check_send_name(typed.to_str().unwrap(), "zip", &[]).unwrap_err().to_string();
        assert!(err.contains("\".config\"") && err.contains("starts with a dot"), "{err}");
        // A plain name reached the same way passes.
        let plain = parent.path().join("plain");
        std::fs::create_dir_all(plain.join("sub")).unwrap();
        assert!(check_send_name(plain.join("sub").join("..").to_str().unwrap(), "zip", &[]).is_ok());
    }

    #[test]
    fn the_refusal_names_ten_paths_and_counts_the_rest_only_when_there_are_more() {
        // Review S7: exactly ten offenders have nothing "more" to say.
        for (count, more) in [(1usize, None), (10, None), (11, Some("… and 1 more")), (13, Some("… and 3 more"))] {
            let names: Vec<String> = (0..count).map(|i| format!("bad{i}:s")).collect();
            let err = refuse_unsafe_paths("sync", names.iter().map(String::as_str)).unwrap_err().to_string();
            assert!(err.contains(&format!("{count} path(s)")), "{err}");
            assert_eq!(err.matches("\n  \"").count(), count.min(10), "{err}");
            match more {
                Some(text) => assert!(err.contains(text), "{count}: {err}"),
                None => assert!(!err.contains("more"), "{count}: {err}"),
            }
            assert!(err.contains("--exclude 'Icon?'"), "{err}");
        }
        assert!(refuse_unsafe_paths("sync", ["a.txt", ".gitignore"].into_iter()).is_ok());
    }

    #[test]
    fn a_portable_file_and_a_plain_folder_still_pass_the_send_check() {
        let (dir, path_str) = file_named("report.txt");
        assert!(check_send_name(&path_str, "file", &[]).is_ok());
        assert!(check_send_name(dir.path().to_str().unwrap(), "zip", &[]).is_ok(), "a plain folder name");
        for text in ["nul", "a:b", "anything"] {
            assert!(check_send_name(text, "txt", &[]).is_ok(), "text has no name");
        }
        assert!(check_send_name("/no/such/folder", "zip", &[]).is_ok(), "a missing path is read_input's error");
    }

    #[tokio::test]
    async fn a_sync_of_a_folder_with_a_path_the_recipient_would_refuse_creates_no_session_and_names_ten() {
        let src = tempfile::Builder::new().prefix("sync-").tempdir().unwrap();
        std::fs::write(src.path().join("ok.txt"), b"ok").unwrap();
        std::fs::create_dir(src.path().join("sub")).unwrap();
        for i in 0..12 {
            std::fs::write(src.path().join(format!("bad{i}:s")), b"x").unwrap();
        }
        std::fs::write(src.path().join("sub/nul.txt"), b"x").unwrap();
        let (server, url) = mock_server().await;
        let err = run(src.path().to_str().unwrap(), "password", "p2p", "sync", Some(url), None, true, false, &mut recorder(&mut Vec::new()))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("13 path(s) a recipient would refuse") && err.contains("Nothing was sent") && err.contains("--exclude"), "{err}");
        assert_eq!(err.matches("\n  \"").count(), 10, "the first ten are named: {err}");
        assert!(err.contains("… and 3 more"), "{err}");
        assert_eq!(server.received_requests().await.unwrap().len(), 0, "no sync session may be created");

        // Local: the same refusal, and it returns instead of binding a relay.
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            run_local(src.path().to_str().unwrap(), "password", "sync", Some("127.0.0.1".into()), &mut recorder(&mut Vec::new())),
        )
        .await
        .expect("a refused sync must end the command");
        assert!(result.unwrap_err().to_string().contains("a recipient would refuse"));
    }

    #[tokio::test]
    async fn a_sync_of_a_hidden_folder_is_refused_before_any_request() {
        let parent = tempfile::Builder::new().prefix("sync-").tempdir().unwrap();
        let hidden = parent.path().join(".ssh");
        std::fs::create_dir(&hidden).unwrap();
        std::fs::write(hidden.join("a.txt"), b"a").unwrap();
        let (server, url) = mock_server().await;
        let err = run(hidden.to_str().unwrap(), "password", "p2p", "sync", Some(url), None, true, false, &mut recorder(&mut Vec::new()))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("a recipient would refuse the folder name") && err.contains("starts with a dot"), "{err}");
        assert!(err.starts_with("Cannot send \".ssh\"") && err.ends_with("Nothing was sent."), "{err}");
        assert_eq!(err.matches(".ssh").count(), 1, "the name is printed once: {err}");
        assert_eq!(server.received_requests().await.unwrap().len(), 0);
    }

    #[test]
    fn scanning_accepts_portable_paths_and_dot_names_inside_the_folder() {
        let src = tempfile::Builder::new().prefix("scan-").tempdir().unwrap();
        for name in ["a.txt", ".gitignore", "com10"] {
            std::fs::write(src.path().join(name), b"x").unwrap();
        }
        std::fs::create_dir(src.path().join(".git")).unwrap();
        std::fs::write(src.path().join(".git/config"), b"x").unwrap();
        let (files, _) = scan_shared_folder(src.path(), &[]).unwrap();
        assert_eq!(files.len(), 4);
    }

    #[test]
    fn the_output_recorder_keeps_what_it_is_given() {
        let mut lines = Vec::new();
        recorder(&mut lines)("one");
        assert_eq!(lines, ["one"]);
    }

    #[tokio::test]
    async fn uploads_file_with_metadata() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::with_suffix(".pdf").unwrap();
        tmp.write_all(b"fake pdf").unwrap();
        let tmp_path = tmp.path().to_str().unwrap().to_owned();

        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run(tmp_path, "password", "u", "file", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert_eq!(body["contentType"], "file");
        assert!(body["fileMetadata"]["filename"].as_str().unwrap().ends_with(".pdf"));
    }

    #[tokio::test]
    async fn propagates_api_error() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let err = run("hello", "password", "u", "txt", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("500"), "expected status in error, got: {msg}");
        assert!(msg.contains("/shares"), "expected url path in error, got: {msg}");
    }

    // ── Task 165: the upload seals the envelope ──────────────────────────

    /// The plaintext an upload request carries: decrypted with the password.
    fn sealed_plaintext(body: &serde_json::Value, password: &str) -> Vec<u8> {
        let metadata: crate::crypto::EncryptionMetadata = serde_json::from_value(body["encryptionMetadata"].clone()).unwrap();
        crate::crypto::decrypt_bytes(body["encryptedPayload"].as_str().unwrap(), &metadata, password).unwrap()
    }

    /// Run an upload of `content` as `flag` and return the one create request's body.
    async fn upload_body(content: &str, flag: &str) -> serde_json::Value {
        let (server, url) = mock_server().await;
        Mock::given(method("POST")).and(path("/shares")).respond_with(HonestCreate).mount(&server).await;
        run(content, "password", "u", flag, Some(url), None, true, false, &mut crate::commands::log::result).await.unwrap();
        let reqs = server.received_requests().await.unwrap();
        let creates: Vec<_> = reqs.iter().filter(|r| r.method.as_str() == "POST").collect();
        assert_eq!(creates.len(), 1);
        serde_json::from_slice(&creates[0].body).unwrap()
    }

    #[tokio::test]
    async fn an_upload_of_text_and_of_a_password_seals_the_type_and_the_content_after_it() {
        for (flag, content_type, kind) in [("txt", "text", r#""contentType":"text""#), ("pwd", "password", r#""contentType":"password""#)] {
            let body = upload_body("hello é", flag).await;
            let header = format!(r#"{{{kind},"shareId":"{}"}}"#, body["shareId"].as_str().unwrap());
            assert_eq!(body["contentType"], content_type);
            assert!(body.get("fileMetadata").is_none());
            let mut want = b"NSH1".to_vec();
            want.extend_from_slice(&(header.len() as u16).to_be_bytes());
            want.extend_from_slice(header.as_bytes());
            want.extend_from_slice("hello é".as_bytes());
            assert_eq!(sealed_plaintext(&body, "password"), want, "{flag}");
        }
    }

    #[tokio::test]
    async fn an_upload_of_a_file_seals_the_name_and_type_it_also_sends_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("báo cáo.txt");
        std::fs::write(&file, b"cross compat").unwrap();
        let body = upload_body(file.to_str().unwrap(), "file").await;
        let sealed = sealed_plaintext(&body, "password");
        let header = format!(r#"{{"contentType":"file","shareId":"{}","filename":"báo cáo.txt","mimeType":"application/octet-stream"}}"#, body["shareId"].as_str().unwrap());
        let mut want = b"NSH1".to_vec();
        want.extend_from_slice(&(header.len() as u16).to_be_bytes());
        want.extend_from_slice(header.as_bytes());
        want.extend_from_slice(b"cross compat");
        assert_eq!(sealed, want);
        // The clear label is what was sealed; its size and extension are core's own business.
        assert_eq!(body["fileMetadata"]["filename"], "báo cáo.txt");
        assert_eq!(body["fileMetadata"]["mimeType"], "application/octet-stream");
        assert_eq!(body["contentType"], "file");
    }

    #[tokio::test]
    async fn an_upload_of_a_folder_seals_the_folder_marker_and_the_archive_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("photos");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("a.txt"), b"alpha").unwrap();
        let body = upload_body(folder.to_str().unwrap(), "zip").await;
        let opened = crate::envelope::open(&sealed_plaintext(&body, "password"), body["shareId"].as_str().unwrap()).unwrap();
        assert_eq!(opened.kind, crate::envelope::Kind::File { filename: "photos.zip".into(), mime_type: crate::archive::FOLDER_MIME.into() });
        assert_eq!(&opened.body[..2], b"PK", "the archive itself, raw");
        assert_eq!(body["fileMetadata"]["mimeType"], crate::archive::FOLDER_MIME);
    }

    #[tokio::test]
    async fn an_upload_with_a_header_over_900_bytes_is_refused_before_any_request() {
        // A name this long cannot exist on disk, but the check never touches the disk:
        // it is the header's size, decided from the name before the server config is asked.
        let long = format!("{}/{}.txt", tempfile::tempdir().unwrap().path().display(), "a".repeat(860));
        let (server, url) = mock_server().await;
        let err = run(&long, "password", "u", "file", Some(url), None, true, false, &mut crate::commands::log::result)
            .await
            .unwrap_err();
        let shown = err.to_string();
        assert!(shown.contains("file name is too long") && shown.contains("900") && shown.contains("Nothing was sent"), "{shown}");
        assert_eq!(server.received_requests().await.unwrap().len(), 0, "not even the config probe");
    }

    #[tokio::test]
    async fn the_build_step_refuses_too_when_the_precheck_was_skipped_and_the_create_is_never_sent() {
        // `run_server` is also the backstop: reached without the precheck, a header over the
        // limit stops at `build`, after the config probe and before the create.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("note.txt");
        std::fs::write(&file, b"hello").unwrap();
        let (server, url) = mock_server().await;
        let _limit = crate::envelope::lower_sender_limit_for_test(60);
        let err = run_server(
            file.to_str().unwrap().to_owned(), "password".into(), "file".into(), Some(url),
            Ttl::Seconds(3600), true, &[], &mut crate::commands::log::result,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("file name is too long"), "{err}");
        let posts = server.received_requests().await.unwrap().iter().filter(|r| r.method.as_str() == "POST").count();
        assert_eq!(posts, 0, "no create");
    }

    #[test]
    fn the_header_check_accepts_the_longest_name_that_fits_and_refuses_the_next_byte() {
        // `file` + an 8-character ID + `application/octet-stream`: the bytes around the name.
        let fixed = crate::envelope::build(&crate::envelope::Kind::of_upload("file", Some(("a", "application/octet-stream"))), "00000000", b"").unwrap().len() - 6 - 1;
        let fits = format!("/no/such/dir/{}.txt", "a".repeat(900 - fixed - 4));
        check_header_fits(&fits, "file", 8).unwrap();
        let too_long = format!("/no/such/dir/{}.txt", "a".repeat(900 - fixed - 4 + 1));
        assert!(check_header_fits(&too_long, "file", 8).is_err());
        // Text and passwords have no name: any length is the text rules' business.
        check_header_fits(&too_long, "txt", 8).unwrap();
        check_header_fits(&too_long, "pwd", 8).unwrap();
    }

    #[test]
    fn the_header_check_counts_the_id_the_share_will_have_so_a_longer_id_takes_four_bytes_off_the_name() {
        let fixed = crate::envelope::build(&crate::envelope::Kind::of_upload("file", Some(("a", "application/octet-stream"))), "00000000", b"").unwrap().len() - 6 - 1;
        let fits_with_8 = format!("/no/such/dir/{}.txt", "a".repeat(900 - fixed - 4));
        check_header_fits(&fits_with_8, "file", 8).unwrap();
        assert!(check_header_fits(&fits_with_8, "file", 12).is_err(), "a never-expiring share's 12-character ID is four bytes longer");
        let fits_with_12 = format!("/no/such/dir/{}.txt", "a".repeat(900 - fixed - 4 - 4));
        check_header_fits(&fits_with_12, "file", 12).unwrap();
    }

    #[test]
    fn the_id_length_is_proposed_for_the_lifetime_plus_an_hour_and_never_is_twelve() {
        assert_eq!(id_len_for(Ttl::Never), 12);
        assert_eq!(id_len_for(Ttl::Seconds(24 * 3600)), 8);
        assert_eq!(id_len_for(Ttl::Seconds(511 * 3600)), 8, "511 h + the 1 h margin is exactly 512 h: the boundary takes the shorter length");
        assert_eq!(id_len_for(Ttl::Seconds(512 * 3600)), 9, "512 h + 1 h is past it");
        assert_eq!(id_len_for(Ttl::Seconds(u64::MAX)), 10);
    }

    #[test]
    fn a_folder_is_named_by_its_last_component_and_the_root_is_called_folder() {
        assert_eq!(folder_name_of(Path::new("/tmp/photos")), "photos");
        assert_eq!(folder_name_of(Path::new("/")), "folder");
    }

    #[test]
    fn a_folder_with_a_long_but_allowed_name_still_fits_with_its_dot_zip_counted() {
        let dir = tempfile::tempdir().unwrap();
        // 200 bytes: the file system allows it; the header then is far under 900, so it fits.
        let folder = dir.path().join("f".repeat(200));
        std::fs::create_dir(&folder).unwrap();
        check_header_fits(folder.to_str().unwrap(), "zip", 8).unwrap();
    }

    #[tokio::test]
    async fn p2p_and_local_still_send_the_raw_content_with_no_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("raw.txt");
        std::fs::write(&file, b"raw content").unwrap();
        for (content, flag) in [(file.to_str().unwrap(), "file"), ("some text", "txt")] {
            let ReadInput { bytes, .. } = read_input(content, resolve_content_type(flag), &[]).unwrap();
            assert!(!bytes.starts_with(b"NSH1"), "read_input is shared with --p2p and --local: it returns the raw content");
            assert_eq!(bytes, if flag == "file" { b"raw content".to_vec() } else { b"some text".to_vec() });
        }
        // The send paths that must not wrap are proved by behaviour, not by reading this
        // file: `--local` by `tests/local_tcp.rs` (the saved bytes are the content), `--p2p` by
        // `encryption_invariant.rs` (the decrypted chunks are the content).
    }

    #[test]
    fn a_folder_header_counts_its_dot_zip_and_the_folder_type_at_the_boundary() {
        // A folder's header is `<name>.zip` with the folder MIME type, longer than the plain
        // file's by four bytes and the type's extra length. The limit is set to exactly the
        // header of the folder "abc": that fits, one byte more of name does not.
        let kind = |name: &str| crate::envelope::Kind::File { filename: format!("{name}.zip"), mime_type: crate::archive::FOLDER_MIME.into() };
        let exact = crate::envelope::build(&kind("abc"), "00000000", b"").unwrap().len() - 6;
        let dir = tempfile::tempdir().unwrap();
        for name in ["abc", "abcd"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        let _limit = crate::envelope::lower_sender_limit_for_test(exact);
        check_header_fits(dir.path().join("abc").to_str().unwrap(), "zip", 8).unwrap();
        let err = check_header_fits(dir.path().join("abcd").to_str().unwrap(), "zip", 8).unwrap_err().to_string();
        assert!(err.contains("file name is too long") && err.contains(&(exact + 1).to_string()), "{err}");
    }

    // ── a text from the clipboard (task 319) ─────────────────────────────

    /// Texts a clipboard may hand over, each of which must be sealed byte for byte.
    const COPIED: [&str; 5] = ["a\r\nb\r\n", "trailing break\n", "nul\0inside", "  spaces around  ", "emoji 🔑 é"];
    /// All of them in one, with a canary no log may hold.
    const COPIED_CANARY: &str = "  CLIPBOARD-CANARY\r\nnul\0 🔑 é\r\n\n ";

    /// What `share --clipboard` hands to `share` for a clipboard holding `text`.
    fn copied(text: &'static str) -> String {
        struct Copied(&'static str);
        impl crate::clipboard::Clipboard for Copied {
            fn read(&mut self) -> Result<String, crate::clipboard::ClipboardError> {
                Ok(self.0.to_owned())
            }
        }
        let say = &mut crate::commands::log::step;
        crate::clipboard::content_and_password(&mut Copied(text), Some("password".into()), false, say, &mut String::new).unwrap().0
    }

    /// The captured log of this thread, which holds every line at any verbosity.
    fn assert_no_canary_in_the_log() {
        let lines = crate::commands::log::take_captured();
        assert!(!lines.is_empty(), "the capture saw nothing");
        assert!(lines.iter().all(|l| !l.contains("CLIPBOARD-CANARY")), "{lines:?}");
    }

    #[tokio::test]
    async fn a_copied_text_is_sealed_byte_for_byte_by_an_upload() {
        let _ = crate::commands::log::take_captured();
        for (text, flag) in COPIED.into_iter().map(|t| (t, "txt")).chain([(COPIED_CANARY, "txt"), (COPIED_CANARY, "pwd")]) {
            let body = upload_body(&copied(text), flag).await;
            let opened = crate::envelope::open(&sealed_plaintext(&body, "password"), body["shareId"].as_str().unwrap()).unwrap();
            assert_eq!(opened.body, text.as_bytes(), "{flag} {text:?}");
        }
        assert_no_canary_in_the_log();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_copied_text_arrives_byte_for_byte_over_p2p() {
        use crate::fake_core::{joined, start, Script};
        let _ = crate::commands::log::take_captured();
        let core = start("k7m9xq", Script::new(|_| vec![joined()]).with_relay()).await;
        let mut got = Vec::new();
        let mut quiet = |_: &str| {};
        let mut keep = |s: &str| got.push(s.to_owned());
        let sender = run(copied(COPIED_CANARY), "password", "p2p", "txt", Some(core.url.clone()), None, true, false, &mut quiet);
        let recipient = async {
            while core.created.lock().unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            crate::commands::get::run("k7m-9xq", Some("password".into()), &mut String::new, None, Some(core.url.clone()), false, Default::default(), &mut keep).await
        };
        let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(120), async { tokio::join!(sender, recipient) })
            .await
            .expect("the flow finishes");
        sent.unwrap();
        received.unwrap();
        assert_eq!(got, [COPIED_CANARY]);
        assert_no_canary_in_the_log();
    }

    /// The `--local` data transport on 127.0.0.1, without its relay: the sealed send and receive.
    #[tokio::test(flavor = "current_thread")]
    async fn a_copied_text_arrives_byte_for_byte_over_the_local_network() {
        use crate::commands::local_tcp::{receive, send, ReceiveOptions, SendJob, SendOptions, SenderSignals};
        let _ = crate::commands::log::take_captured();
        let text = copied(COPIED_CANARY);
        let job = SendJob { bytes: text.as_bytes(), content_type: "text", file_metadata: None };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (_complete_tx, mut complete) = tokio::sync::mpsc::unbounded_channel();
        let (_gone_tx, mut peer_gone) = tokio::sync::mpsc::unbounded_channel();
        let (_left_tx, mut sender_left) = tokio::sync::mpsc::unbounded_channel();
        let mut signals = SenderSignals { complete: &mut complete, peer_gone: &mut peer_gone };
        let (send_options, receive_options) = (SendOptions::production(), ReceiveOptions::production());
        let sender = send(&listener, "password", &job, &send_options, &mut signals);
        let recipient = receive(&address, "password", &receive_options, &mut sender_left);
        let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(120), async { tokio::join!(sender, recipient) })
            .await
            .expect("the transfer finishes");
        sent.unwrap();
        let received = received.unwrap();
        assert_eq!(received.bytes, COPIED_CANARY.as_bytes());
        assert_eq!(received.content_type, "text");
        assert_no_canary_in_the_log();
    }

    // ── folder shares (task 051) ─────────────────────────────────────────

    #[tokio::test]
    async fn folder_share_uploads_zip_with_folder_marker() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("myfolder");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("a.txt"), b"alpha").unwrap();
        std::fs::write(folder.join("sub/b.txt"), b"beta").unwrap();

        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run(folder.to_str().unwrap(), "password", "u", "zip", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        // reqs[0] is the GET /shares/config probe (404 → fallback); the create
        // POST is the last request.
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert_eq!(body["contentType"], "file");
        // The shared artifact IS the zip (task 056): the displayed name is
        // <folder>.zip and the declared size is the ARCHIVE's byte count —
        // proven by the encrypted payload decoding to exactly size + the
        // 16-byte AES-GCM tag.
        assert_eq!(body["fileMetadata"]["filename"], "myfolder.zip");
        assert_eq!(body["fileMetadata"]["extension"], ".zip");
        assert_eq!(body["fileMetadata"]["mimeType"], crate::archive::FOLDER_MIME);
        let size = body["fileMetadata"]["size"].as_u64().unwrap() as usize;
        assert!(size > 0);
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let payload = B64.decode(body["encryptedPayload"].as_str().unwrap()).unwrap();
        // Task 165: the plaintext is the envelope (6 bytes + the header) around the archive.
        let header = format!(r#"{{"contentType":"file","shareId":"{}","filename":"myfolder.zip","mimeType":"application/x-nullseal-folder"}}"#, body["shareId"].as_str().unwrap());
        assert_eq!(payload.len(), 6 + header.len() + size + 16, "metadata size must be the packed archive's byte count");
    }

    #[test]
    fn validate_zip_allows_directory_even_with_unlisted_extension_in_name() {
        // "backup.old" would fail the file allow-list, but as a `--zip` directory
        // it is packed to .zip — validation must not reject it.
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("backup.old");
        std::fs::create_dir_all(&folder).unwrap();
        validate(folder.to_str().unwrap(), "password", "u", "zip").unwrap();
    }

    #[tokio::test]
    async fn folder_archive_over_upload_limit_is_rejected() {
        use rand::Rng;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("bigfolder");
        std::fs::create_dir_all(&folder).unwrap();
        // Incompressible payload so the packed archive stays > 10 MB.
        let mut data = vec![0u8; (SERVER_MAX_BYTES + 512 * 1024) as usize];
        rand::rng().fill_bytes(&mut data);
        std::fs::write(folder.join("blob.bin"), &data).unwrap();

        // No /shares/config mock → 404 → the CLI falls back to the built-in
        // 10 MB constant, and the error names the effective limit dynamically.
        let (_server, url) = mock_server().await;
        let err = run(folder.to_str().unwrap(), "password", "u", "zip", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("limit"), "unexpected error: {err}");
        assert!(err.to_string().contains("10 MB"), "expected fallback limit in error: {err}");
    }

    // ── backend-driven limit (task 056) ──────────────────────────────────

    #[tokio::test]
    async fn config_limit_overrides_fallback_and_is_named_in_error() {
        use rand::Rng;
        // Server advertises a 1 MB limit via /shares/config → a ~2 MB
        // incompressible archive is rejected, naming "1 MB" (not 10 MB).
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("midfolder");
        std::fs::create_dir_all(&folder).unwrap();
        let mut data = vec![0u8; 2 * 1024 * 1024];
        rand::rng().fill_bytes(&mut data);
        std::fs::write(folder.join("blob.bin"), &data).unwrap();

        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "maxBytes": 1024 * 1024,
                "maxTtlDays": 7
            })))
            .mount(&server)
            .await;

        let err = run(folder.to_str().unwrap(), "password", "u", "zip", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("1 MB"), "expected fetched limit in error: {err}");
    }

    #[tokio::test]
    async fn folder_limit_applies_to_packed_archive_not_raw_total() {
        // 1 MB of zeros deflates to ~1 KB: with a 64 KB server limit the RAW
        // total (1 MB) is over but the PACKED archive is under → the upload
        // must succeed, proving the check runs on the archive bytes.
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("zeros");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("zeros.bin"), vec![0u8; 1024 * 1024]).unwrap();

        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "maxBytes": 64 * 1024,
                "maxTtlDays": 7
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run(folder.to_str().unwrap(), "password", "u", "zip", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        let size = body["fileMetadata"]["size"].as_u64().unwrap();
        assert!(size > 0 && size <= 64 * 1024, "declared size must be the packed archive's: {size}");
    }

    #[tokio::test]
    async fn plain_file_over_config_limit_is_rejected() {
        use std::io::Write;
        // The fetched limit also governs plain --file uploads.
        let mut tmp = tempfile::NamedTempFile::with_suffix(".pdf").unwrap();
        tmp.write_all(&vec![b'x'; 2048]).unwrap();
        let tmp_path = tmp.path().to_str().unwrap().to_owned();

        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "maxBytes": 1024,
                "maxTtlDays": 7
            })))
            .mount(&server)
            .await;

        let err = run(tmp_path, "password", "u", "file", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("1 KB"), "expected fetched limit in error: {err}");
    }

    // ── ignore rules / --exclude (task 052) ──────────────────────────────

    #[test]
    fn exclude_flag_requires_a_folder_mode() {
        let pat = ["*.log".to_string()];
        let err = validate_exclude_flag(false, false, &pat).unwrap_err();
        assert!(err.to_string().contains("--zip or --sync"), "{err}");
        // With either folder mode (or with no patterns at all) it passes.
        validate_exclude_flag(true, false, &pat).unwrap();
        validate_exclude_flag(false, true, &pat).unwrap();
        validate_exclude_flag(false, false, &[]).unwrap();
    }

    // ── --exclude-from (task 058) ────────────────────────────────────────

    #[test]
    fn exclude_from_flag_requires_a_folder_mode() {
        let files = ["ignores.txt".to_string()];
        let err = validate_exclude_from_flag(false, false, &files).unwrap_err();
        assert!(err.to_string().contains("--zip or --sync"), "{err}");
        validate_exclude_from_flag(true, false, &files).unwrap();
        validate_exclude_from_flag(false, true, &files).unwrap();
        validate_exclude_from_flag(false, false, &[]).unwrap();
    }

    #[test]
    fn exclude_from_files_compose_in_order_before_cli_patterns() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.ignore");
        let b = dir.path().join("b.ignore");
        std::fs::write(&a, "# comment\n\n*.log\n").unwrap();
        std::fs::write(&b, "!keep.log\nbuild/\n").unwrap();

        let patterns = resolve_exclude_patterns(
            &[a.to_string_lossy().into_owned(), b.to_string_lossy().into_owned()],
            &["*.tmp".to_string()],
        )
        .unwrap();
        // Order is lowest → highest precedence: file 1, file 2, then --exclude.
        // Comments/blank lines pass through verbatim (the `ignore` crate skips them).
        assert_eq!(
            patterns,
            vec![
                "# comment".to_string(),
                "".to_string(),
                "*.log".to_string(),
                "!keep.log".to_string(),
                "build/".to_string(),
                "*.tmp".to_string(),
            ]
        );
    }

    #[test]
    fn exclude_from_patterns_take_effect_and_cli_exclude_still_wins() {
        // End-to-end through the shared walker: the file's patterns filter the
        // tree, and a later --exclude overrides a negation from the file
        // (the precedence 052's extra_exclude_overrides_a_file_negation relies on).
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("app.log"), b"l").unwrap();
        std::fs::write(ws.join("keep.log"), b"k").unwrap();
        std::fs::write(ws.join("main.rs"), b"m").unwrap();
        let ignores = dir.path().join("shared.ignore");
        std::fs::write(&ignores, "*.log\n!keep.log\n").unwrap();
        let from = vec![ignores.to_string_lossy().into_owned()];

        let patterns = resolve_exclude_patterns(&from, &[]).unwrap();
        let walk = crate::walker::walk(&ws, &patterns).unwrap();
        let files: Vec<&str> =
            walk.entries.iter().filter(|e| !e.is_dir).map(|e| e.rel_path.as_str()).collect();
        assert_eq!(files, vec!["keep.log", "main.rs"], "file patterns must apply");

        let patterns = resolve_exclude_patterns(&from, &["keep.log".to_string()]).unwrap();
        let walk = crate::walker::walk(&ws, &patterns).unwrap();
        let files: Vec<&str> =
            walk.entries.iter().filter(|e| !e.is_dir).map(|e| e.rel_path.as_str()).collect();
        assert_eq!(files, vec!["main.rs"], "--exclude must override the file's negation");
    }

    #[test]
    fn exclude_from_missing_file_is_a_hard_error_naming_the_path() {
        // A typo must never silently ship the files the user meant to exclude.
        let err = resolve_exclude_patterns(&["no/such/ignores.txt".to_string()], &[]).unwrap_err();
        assert!(err.to_string().contains("no/such/ignores.txt"), "{err}");
        assert!(err.to_string().contains("--exclude-from"), "{err}");
    }

    #[test]
    fn exclude_from_empty_file_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.ignore");
        std::fs::write(&empty, "").unwrap();
        assert!(resolve_exclude_patterns(&[empty.to_string_lossy().into_owned()], &[])
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn folder_share_excludes_reach_the_packed_zip() {
        use rand::Rng;
        // A >10MB incompressible blob would trip the upload limit (see the test
        // above) — excluding it must let the share through, proving --exclude
        // patterns reach walker::walk inside pack on the --zip path.
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("ws");
        std::fs::create_dir_all(&folder).unwrap();
        let mut data = vec![0u8; (SERVER_MAX_BYTES + 512 * 1024) as usize];
        rand::rng().fill_bytes(&mut data);
        std::fs::write(folder.join("blob.bin"), &data).unwrap();
        std::fs::write(folder.join("a.txt"), b"alpha").unwrap();

        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run_with_excludes(
            folder.to_str().unwrap(), "password", "u", "zip", Some(url), None, true, false,
            &["blob.bin".to_string()], &mut |_| {},
        )
        .await
        .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert_eq!(body["fileMetadata"]["filename"], "ws.zip");
        // The packed archive must be tiny — the blob never entered it.
        assert!(
            body["fileMetadata"]["size"].as_u64().unwrap() < 10 * 1024,
            "excluded blob leaked into the archive"
        );
    }

    // ── folder-mode flag validation (task 051 --zip, task 058 --sync) ────

    #[test]
    fn folder_flags_accept_a_directory_in_both_spellings() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_str().unwrap();
        // --zip works in every mode now (task 058 lifted 056's upload-only gate).
        validate_folder_flags(true, false, false, false, None, false, false, false, p).unwrap();
        validate_folder_flags(true, false, false, false, Some("zip"), false, false, false, p).unwrap();
        // --sync needs a direct mode; both spellings behave identically.
        validate_folder_flags(false, true, false, false, None, true, false, false, p).unwrap();
        validate_folder_flags(false, true, false, false, Some("sync"), false, true, false, p).unwrap();
        validate_folder_flags(false, true, false, false, Some("sync"), false, false, true, p).unwrap();
    }

    #[test]
    fn folder_flags_reject_a_non_directory_in_both_spellings() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::with_suffix(".txt").unwrap();
        tmp.write_all(b"x").unwrap();
        let file = tmp.path().to_str().unwrap();
        for (zip, sync, alias, flag) in [
            (true, false, None, "--zip"),
            (true, false, Some("zip"), "--zip"),
            (false, true, None, "--sync"),
            (false, true, Some("sync"), "--sync"),
        ] {
            for content in [file, "no/such/path"] {
                let err =
                    validate_folder_flags(zip, sync, false, false, alias, true, false, false, content)
                        .unwrap_err();
                assert!(err.to_string().contains("directory"), "{err}");
                assert!(err.to_string().contains(flag), "{err}");
            }
        }
    }

    #[test]
    fn zip_and_sync_together_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_str().unwrap();
        let err =
            validate_folder_flags(true, true, false, false, None, true, false, false, p).unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn folder_flags_conflict_with_the_other_type_flags_but_not_their_own_alias() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_str().unwrap();
        for (text, pwd, alias) in [
            (true, false, None),          // --text
            (false, true, None),          // --pwd
            (false, false, Some("txt")),  // -t txt
            (false, false, Some("file")), // -t file   (must still fail — 051 rule)
            (false, false, Some("pwd")),  // -t pwd
            (false, false, Some("sync")), // -t sync alongside --zip
        ] {
            let err = validate_folder_flags(true, false, text, pwd, alias, false, false, false, p)
                .unwrap_err();
            assert!(err.to_string().contains("--zip"), "{err}");
        }
        for (text, pwd, alias) in [
            (true, false, None),
            (false, true, None),
            (false, false, Some("txt")),
            (false, false, Some("file")),
            (false, false, Some("pwd")),
            (false, false, Some("zip")), // -t zip alongside --sync
        ] {
            let err = validate_folder_flags(false, true, text, pwd, alias, true, false, false, p)
                .unwrap_err();
            assert!(err.to_string().contains("--sync") || err.to_string().contains("--zip"), "{err}");
        }
        // The flag's OWN alias is redundant but harmless.
        validate_folder_flags(true, false, false, false, Some("zip"), false, false, false, p).unwrap();
        validate_folder_flags(false, true, false, false, Some("sync"), true, false, false, p).unwrap();
    }

    // ── --zip is legal in every mode (task 058 reversal of 056) ───────────

    #[test]
    fn zip_is_accepted_in_p2p_local_and_address_modes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_str().unwrap();
        for (p2p, local, address) in [
            (true, false, false),  // --zip --p2p
            (false, true, false),  // --zip --local
            (false, false, true),  // --zip -a <addr>
            (true, true, true),    // all combined
            (false, false, false), // --zip alone (upload)
        ] {
            validate_folder_flags(true, false, false, false, None, p2p, local, address, p)
                .unwrap_or_else(|e| panic!("--zip must be legal in every mode: {e}"));
        }
    }

    #[test]
    fn zip_over_p2p_passes_library_validation() {
        // Task 058: the p2p entry point no longer refuses folder shares — bytes
        // stream through the DataChannel and never reach the server's limit.
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("f");
        std::fs::create_dir_all(&folder).unwrap();
        validate(folder.to_str().unwrap(), "password", "p2p", "zip").unwrap();
    }

    // ── --sync mode gating (task 058) ────────────────────────────────────

    #[test]
    fn sync_in_upload_mode_is_rejected_naming_zip_in_both_spellings() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_str().unwrap();
        for alias in [None, Some("sync")] {
            let err = validate_folder_flags(false, true, false, false, alias, false, false, false, p)
                .unwrap_err();
            assert!(err.to_string().contains("--zip"), "the error must name the fix: {err}");
            assert!(err.to_string().contains("--p2p"), "{err}");
        }
    }

    #[tokio::test]
    async fn sync_over_upload_is_rejected_by_run() {
        // Library-level backstop for the main.rs flag gate.
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("f");
        std::fs::create_dir_all(&folder).unwrap();
        let err = run(folder.to_str().unwrap(), "password", "u", "sync", None, None, true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--sync needs a direct connection"), "{err}");
    }

    #[test]
    fn validate_sync_requires_a_directory() {
        let err = validate("not-a-dir.txt", "password", "p2p", "sync").unwrap_err();
        assert!(err.to_string().contains("--sync requires a directory"), "{err}");
        let dir = tempfile::tempdir().unwrap();
        validate(dir.path().to_str().unwrap(), "password", "p2p", "sync").unwrap();
    }

    #[test]
    fn directory_without_a_folder_flag_names_both_options() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_str().unwrap();
        // Bare argument (which never promotes to a folder share) and file-typed shares.
        for alias in [None, Some("file")] {
            let err =
                validate_folder_flags(false, false, false, false, alias, false, false, false, p)
                    .unwrap_err();
            assert!(err.to_string().contains("--zip"), "expected --zip hint, got: {err}");
            assert!(err.to_string().contains("--sync"), "expected --sync hint, got: {err}");
        }
        // Explicit text/pwd keep their literal-string behavior.
        validate_folder_flags(false, false, true, false, None, false, false, false, p).unwrap();
        validate_folder_flags(false, false, false, true, None, false, false, false, p).unwrap();
        validate_folder_flags(false, false, false, false, Some("txt"), false, false, false, p).unwrap();
        validate_folder_flags(false, false, false, false, Some("pwd"), false, false, false, p).unwrap();
        // Non-directory content never triggers the hint.
        validate_folder_flags(false, false, false, false, None, false, false, false, "plain text secret")
            .unwrap();
    }

    #[test]
    fn validate_file_type_rejects_directory_with_zip_hint() {
        let dir = tempfile::tempdir().unwrap();
        let err = validate(dir.path().to_str().unwrap(), "password", "u", "file").unwrap_err();
        assert!(err.to_string().contains("--zip"), "{err}");
    }

    #[test]
    fn validate_zip_type_rejects_non_directory() {
        let err = validate("not-a-dir.txt", "password", "u", "zip").unwrap_err();
        assert!(err.to_string().contains("directory"), "{err}");
    }

    // ── validate ─────────────────────────────────────────────────────────

    #[test]
    fn validate_ok_text() {
        validate("hello", "password", "u", "txt").unwrap();
    }

    #[test]
    fn validate_rejects_too_long_text() {
        let long = "x".repeat(MAX_TEXT_LENGTH + 1);
        let err = validate(&long, "password", "u", "txt").unwrap_err();
        assert!(err.to_string().contains("characters"));
    }

    // Task 234: at creation the lengths count Unicode scalar values (`chars()`), not UTF-8 bytes.
    // Vectors of the task 231 note, section 7; the same numbers and the same sentences as before.
    const NFD_E_ACUTE_A: &str = "e\u{301}a";
    const FAMILY: &str = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
    const CREATE_PASSWORDS: [(&str, bool); 11] = [
        ("ab", false),
        ("abc", true),
        ("\u{e9}", false),
        ("\u{e9}a", false),
        (NFD_E_ACUTE_A, true),
        ("\u{1F600}", false),
        ("\u{1F600}a", false),
        ("\u{65e5}\u{672c}", false),
        ("\u{65e5}\u{672c}\u{8a9e}", true),
        ("\u{1F44D}\u{1F3FD}", false),
        (FAMILY, true),
    ];

    #[test]
    fn creation_counts_the_password_in_scalar_values_not_bytes() {
        for (password, accepted) in CREATE_PASSWORDS {
            let got = validate("hello", password, "u", "txt");
            assert_eq!(got.is_ok(), accepted, "{password:?}");
            if !accepted {
                assert_eq!(got.unwrap_err().to_string(), "Password must be at least 3 characters.", "{password:?}");
            }
        }
    }

    #[test]
    fn creation_counts_the_text_in_scalar_values_not_bytes() {
        let cases: [(String, bool); 7] = [
            ("a".repeat(100_000), true),
            ("a".repeat(100_001), false),
            ("\u{1F600}".repeat(50_001), true),
            ("\u{1F600}".repeat(100_000), true),
            ("\u{1F600}".repeat(100_001), false),
            ("\u{1EC7}".repeat(100_000), true),
            ("e\u{301}".repeat(50_001), false),
        ];
        for (text, accepted) in cases {
            for kind in ["txt", "pwd"] {
                let got = validate(&text, "password", "u", kind);
                assert_eq!(got.is_ok(), accepted, "{} scalars, {} bytes", text.chars().count(), text.len());
                if !accepted {
                    assert_eq!(got.unwrap_err().to_string(), "Text must be 100000 characters or fewer.");
                }
            }
        }
        // The largest accepted text stays under core's cap (task 231 note, section 3, K1): 400,000 bytes.
        assert!("\u{1F600}".repeat(100_000).len() + 1024 + 16 < 534_699);
    }

    #[test]
    fn validate_p2p_allows_any_file_extension() {
        // In p2p mode, unsupported extensions should be allowed
        validate("script.exe", "password", "p2p", "file").unwrap();
    }

    #[tokio::test]
    async fn server_upload_rejects_too_large_file() {
        use std::io::Write;
        // Task 056: the size check moved from validate() into run_server, where
        // the backend-driven limit is known. No /shares/config mock → fallback
        // 10 MB constant; a 10MB+1 file is rejected before any upload.
        let mut tmp = tempfile::NamedTempFile::with_suffix(".pdf").unwrap();
        let size = SERVER_MAX_BYTES + 1;
        tmp.as_file().set_len(size).unwrap();
        tmp.write_all(b"x").unwrap(); // force file creation
        let path = tmp.path().to_str().unwrap().to_owned();

        let (server, url) = mock_server().await;
        let err = run(path, "password", "u", "file", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("limit"), "{err}");
        assert!(err.to_string().contains("10 MB"), "expected fallback limit in error: {err}");
        // Nothing was POSTed to /shares.
        let reqs = server.received_requests().await.unwrap();
        assert!(reqs.iter().all(|r| r.url.path() != "/shares"), "oversized file must not be uploaded");
    }

    // ── resolve_content_type ─────────────────────────────────────────────

    #[test]
    fn resolve_content_type_file() {
        assert_eq!(resolve_content_type("file"), "file");
    }

    #[test]
    fn resolve_content_type_zip_is_a_file_share() {
        assert_eq!(resolve_content_type("zip"), "file");
    }

    #[test]
    fn resolve_content_type_sync_is_not_a_stored_share() {
        // Must NOT collapse to "file": a synced folder has no single payload, so
        // it may never take a server-share path.
        assert_eq!(resolve_content_type("sync"), "sync");
    }

    #[test]
    fn resolve_content_type_pwd() {
        assert_eq!(resolve_content_type("pwd"), "password");
    }

    #[test]
    fn resolve_content_type_txt() {
        assert_eq!(resolve_content_type("txt"), "text");
    }

    #[test]
    fn resolve_content_type_unknown_defaults_to_text() {
        assert_eq!(resolve_content_type("xyz"), "text");
    }

    // ── file_extension ───────────────────────────────────────────────────

    #[test]
    fn file_extension_pdf() {
        assert_eq!(file_extension("doc.PDF"), ".pdf");
    }

    #[test]
    fn file_extension_none() {
        assert_eq!(file_extension("Makefile"), "");
    }

    #[test]
    fn file_extension_hidden_file() {
        assert_eq!(file_extension(".gitignore"), "");
    }

    #[test]
    fn file_extension_env_dotfiles_normalise_to_env() {
        assert_eq!(file_extension(".env"), ".env");
        assert_eq!(file_extension(".env.local"), ".env");
        assert_eq!(file_extension(".env.production"), ".env");
        assert_eq!(file_extension("/path/to/.env.staging"), ".env");
        assert_eq!(file_extension(".ENV"), ".env");
    }

    #[test]
    fn supported_extensions_includes_env() {
        assert!(crate::commands::SUPPORTED_EXTENSIONS.contains(&".env"));
    }

    #[test]
    fn validate_upload_allows_env_file() {
        use std::io::Write;
        // A literal `.env.local` file must pass the upload-mode allow-list.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env.local");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"SECRET=1").unwrap();
        validate(path.to_str().unwrap(), "password", "u", "file").unwrap();
    }

    #[test]
    fn supported_extensions_includes_developer_and_cert_types() {
        for ext in [".js", ".ts", ".py", ".rs", ".sql", ".pem", ".crt", ".csr", ".pub", ".ipynb"] {
            assert!(
                crate::commands::SUPPORTED_EXTENSIONS.contains(&ext),
                "missing {ext}"
            );
        }
    }

    #[test]
    fn validate_upload_allows_source_and_extensionless_files() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        for name in ["main.rs", "Dockerfile", "Makefile", ".gitignore"] {
            let path = dir.path().join(name);
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(b"x").unwrap();
            validate(path.to_str().unwrap(), "password", "u", "file")
                .unwrap_or_else(|e| panic!("{name} should be allowed: {e}"));
        }
    }

    #[test]
    fn validate_upload_still_rejects_unknown_extension() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("malware.exe");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"x").unwrap();
        let err = validate(path.to_str().unwrap(), "password", "u", "file").unwrap_err();
        assert!(err.to_string().to_lowercase().contains("unsupported"));
    }

    // ── run_inner: mode validation ───────────────────────────────────────

    #[tokio::test]
    async fn run_inner_local_requires_p2p() {
        let err = run_inner("hello", "password", "u", "txt", None, true, None, true, false, &[], &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--local requires --p2p"));
    }

    // ── server upload: content types ─────────────────────────────────────

    #[tokio::test]
    async fn server_upload_file_sends_file_content_type() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::with_suffix(".txt").unwrap();
        tmp.write_all(b"content").unwrap();
        let tmp_path = tmp.path().to_str().unwrap().to_owned();

        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run(tmp_path, "password", "u", "file", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert_eq!(body["contentType"], "file");
    }

    #[tokio::test]
    async fn server_upload_text_sends_text_content_type() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run("hello world", "password", "u", "txt", Some(url), None, true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert_eq!(body["contentType"], "text");
    }

    // ── parse_ttl ────────────────────────────────────────────────────────

    #[test]
    fn parse_ttl_default_is_24h() {
        assert_eq!(parse_ttl(None).unwrap(), Ttl::Seconds(24 * 3600));
    }

    #[test]
    fn parse_ttl_hours() {
        assert_eq!(parse_ttl(Some("1h")).unwrap(), Ttl::Seconds(3600));
        assert_eq!(parse_ttl(Some("48h")).unwrap(), Ttl::Seconds(48 * 3600));
        assert_eq!(parse_ttl(Some("168h")).unwrap(), Ttl::Seconds(168 * 3600));
    }

    #[test]
    fn parse_ttl_days() {
        assert_eq!(parse_ttl(Some("1d")).unwrap(), Ttl::Seconds(86400));
        assert_eq!(parse_ttl(Some("7d")).unwrap(), Ttl::Seconds(7 * 86400));
    }

    #[test]
    fn parse_ttl_never_is_case_insensitive() {
        assert_eq!(parse_ttl(Some("never")).unwrap(), Ttl::Never);
        assert_eq!(parse_ttl(Some("NEVER")).unwrap(), Ttl::Never);
        assert_eq!(parse_ttl(Some("Never")).unwrap(), Ttl::Never);
        assert_eq!(parse_ttl(Some(" never ")).unwrap(), Ttl::Never);
    }

    #[test]
    fn parse_ttl_no_longer_caps_the_max() {
        // Task 080: the cap moved to the upload path, where it is validated
        // against the server-advertised maxTtlDays (see the run_server tests).
        assert_eq!(parse_ttl(Some("8d")).unwrap(), Ttl::Seconds(8 * 86400));
        assert_eq!(parse_ttl(Some("169h")).unwrap(), Ttl::Seconds(169 * 3600));
    }

    #[test]
    fn parse_ttl_rejects_zero() {
        let err = parse_ttl(Some("0h")).unwrap_err();
        assert!(err.to_string().contains("at least"));
    }

    #[test]
    fn parse_ttl_rejects_invalid_format() {
        let err = parse_ttl(Some("24")).unwrap_err();
        assert!(err.to_string().contains("Invalid TTL format"));
        let err = parse_ttl(Some("abc")).unwrap_err();
        assert!(err.to_string().contains("Invalid TTL format"));
        // "never" typos are NOT a TTL variant.
        let err = parse_ttl(Some("nevr")).unwrap_err();
        assert!(err.to_string().contains("Invalid TTL format"));
        // Fits in u64 but overflows the seconds multiplication → checked_mul.
        let err = parse_ttl(Some("300000000000000000h")).unwrap_err();
        assert!(err.to_string().contains("Invalid TTL number"));
    }

    #[test]
    fn validate_ttl_mode_gates_never_on_p2p_and_local_only() {
        let err = validate_ttl_mode(Some("never"), true, false).unwrap_err();
        assert!(err.to_string().contains("--ttl never applies to upload shares only"));
        validate_ttl_mode(Some("NEVER"), false, true).unwrap_err();
        // Upload mode accepts it; numeric forms stay legal (ignored) on P2P/local.
        validate_ttl_mode(Some("never"), false, false).unwrap();
        validate_ttl_mode(Some("3d"), true, false).unwrap();
        validate_ttl_mode(None, true, true).unwrap();
    }

    // ── one_time flag ────────────────────────────────────────────────────

    #[tokio::test]
    async fn server_upload_respects_one_time_false() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run("hello", "password", "u", "txt", Some(url), None, false, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert_eq!(body["oneTimeRead"], false);
    }

    #[tokio::test]
    async fn server_upload_respects_custom_ttl() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run("hello", "password", "u", "txt", Some(url), Some("1h".into()), true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        // expiresAt should be roughly 1h from now, not 7d
        let expires = body["expiresAt"].as_str().unwrap();
        assert!(!expires.is_empty());
        // A dated share never carries the 078 noExpiry flag.
        assert!(body.get("noExpiry").is_none());
    }

    // ── -T never + backend-driven TTL cap (task 080) ─────────────────────

    /// `/shares/config` body builder: maxBytes always present, the TTL fields
    /// only when given — a config may advertise either, both or neither.
    fn config_body(max_ttl_days: Option<u64>, allow_no_expiry: Option<bool>) -> serde_json::Value {
        let mut body = serde_json::json!({ "maxBytes": 10 * 1024 * 1024 });
        if let Some(d) = max_ttl_days {
            body["maxTtlDays"] = d.into();
        }
        if let Some(a) = allow_no_expiry {
            body["allowNoExpiry"] = a.into();
        }
        body
    }

    async fn mount_config(server: &MockServer, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    /// True when nothing was ever POSTed to /shares — i.e. the refusal happened
    /// before any upload work (the config GET is /shares/config, not /shares).
    async fn nothing_uploaded(server: &MockServer) -> bool {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.url.path() != "/shares")
    }

    #[tokio::test]
    async fn ttl_never_creates_a_no_expiry_share_when_allowed() {
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(Some(7), Some(true))).await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        // Also proves CreateShareResponse deserializes `expiresAt: null`.
        run("hello", "password", "u", "txt", Some(url), Some("never".into()), true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        // 078 wire contract: noExpiry: true and expiresAt OMITTED entirely.
        assert_eq!(body["noExpiry"], true);
        assert!(body.get("expiresAt").is_none(), "expiresAt must be omitted: {body}");
    }

    #[tokio::test]
    async fn ttl_never_refused_when_server_disallows() {
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(Some(7), Some(false))).await;

        let err = run("hello", "password", "u", "txt", Some(url), Some("never".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), NO_EXPIRY_REFUSED);
        assert!(nothing_uploaded(&server).await, "refusal must precede any upload");
    }

    #[tokio::test]
    async fn ttl_never_refused_when_gate_field_is_missing() {
        // A server that predates 078 serves config without allowNoExpiry —
        // fail closed exactly like an explicit false.
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(Some(7), None)).await;

        let err = run("hello", "password", "u", "txt", Some(url), Some("never".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), NO_EXPIRY_REFUSED);
        assert!(nothing_uploaded(&server).await, "refusal must precede any upload");
    }

    #[tokio::test]
    async fn ttl_never_refused_when_config_endpoint_is_missing() {
        // No /shares/config at all → 404 → full fallback,
        // which disallows no-expiry.
        let (server, url) = mock_server().await;

        let err = run("hello", "password", "u", "txt", Some(url), Some("never".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), NO_EXPIRY_REFUSED);
        assert!(nothing_uploaded(&server).await, "refusal must precede any upload");
    }

    #[tokio::test]
    async fn ttl_never_maps_a_core_400_naming_the_no_expiry_setting_to_the_friendly_error() {
        // The config claims the gate is open, but the create 400s, naming the setting — a core
        // rejecting the omitted expiresAt. (A 400 that names anything else is a plain failure, task 191.)
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(Some(7), Some(true))).await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "statusCode": 400,
                "message": "no-expiry shares are disabled on this server (SERVER_SHARE_ALLOW_NO_EXPIRY).",
                "error": "Bad Request"
            })))
            .mount(&server)
            .await;

        let err = run("hello", "password", "u", "txt", Some(url), Some("never".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), NO_EXPIRY_REFUSED);
    }

    #[tokio::test]
    async fn ttl_never_on_p2p_is_a_usage_error() {
        // Fails in run_inner before any server/session work — no mock needed.
        let err = run("hello", "password", "p2p", "txt", None, Some("never".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("--ttl never applies to upload shares only"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn server_advertised_ttl_cap_overrides_the_compiled_max() {
        // maxTtlDays: 3 → -T 7d (fine for the compiled 7d cap) is now over.
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(Some(3), None)).await;

        let err = run("hello", "password", "u", "txt", Some(url), Some("7d".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("3 days (72h)"), "{err}");
        assert!(nothing_uploaded(&server).await, "rejection must precede any upload");
    }

    #[tokio::test]
    async fn server_advertised_ttl_cap_admits_more_than_the_compiled_max() {
        // maxTtlDays: 30 → -T 8d (over the compiled 7d) is now valid.
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(Some(30), None)).await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(HonestCreate)
            .mount(&server)
            .await;

        run("hello", "password", "u", "txt", Some(url), Some("8d".into()), true, false, &mut |_| {})
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs.last().unwrap().body).unwrap();
        assert!(body["expiresAt"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[tokio::test]
    async fn missing_max_ttl_days_falls_back_to_the_compiled_7d() {
        // Config without maxTtlDays → the compiled cap governs.
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(None, None)).await;

        let err = run("hello", "password", "u", "txt", Some(url), Some("8d".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("7 days (168h)"), "{err}");
    }

    #[tokio::test]
    async fn missing_config_endpoint_falls_back_to_the_compiled_7d_cap() {
        // No /shares/config at all → the compiled cap still rejects 8d.
        let (server, url) = mock_server().await;

        let err = run("hello", "password", "u", "txt", Some(url), Some("8d".into()), true, false, &mut |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("7 days (168h)"), "{err}");
        assert!(nothing_uploaded(&server).await, "rejection must precede any upload");
    }

    // ── the link and hint a user sees for an upload share (tasks 095, 119) ──

    /// What the user was shown on this thread, colour codes removed.
    fn shown_lines() -> String {
        let raw = super::super::display::take_captured().join("\n");
        let mut out = String::new();
        let mut in_escape = false;
        for c in raw.chars() {
            match (in_escape, c) {
                (_, '\x1b') => in_escape = true,
                (true, 'm') => in_escape = false,
                (true, _) => {}
                (false, c) => out.push(c),
            }
        }
        out
    }

    /// The `POST /shares` bodies a server received.
    async fn creates(server: &MockServer) -> Vec<serde_json::Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/shares")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }

    /// The sealed plaintext of a create body, opened for `id` (it must be sealed for that ID).
    fn opened_for(body: &serde_json::Value, id: &str) -> crate::envelope::Opened {
        crate::envelope::open(&sealed_plaintext(body, "password"), id).unwrap()
    }

    /// Run `share` of "hello" as a text against `url`, as the tests below do.
    async fn share_hello(url: String, ttl: Option<&str>) -> anyhow::Result<()> {
        run("hello", "password", "u", "txt", Some(url), ttl.map(str::to_owned), true, false, &mut crate::commands::log::result).await
    }

    #[tokio::test]
    async fn an_upload_share_prints_the_id_it_drew_the_site_link_built_from_it_and_the_hint_without_dashes() {
        crate::site::set_for_this_thread(Some("https://site.test/"));
        let _ = shown_lines();
        let (server, url) = mock_server().await;
        Mock::given(method("POST")).and(path("/shares")).respond_with(HonestCreate).mount(&server).await;

        run("hello", "password", "u", "txt", Some(url), None, true, false, &mut crate::commands::display::warn).await.unwrap();
        let shown = shown_lines();
        let id = creates(&server).await[0]["shareId"].as_str().unwrap().to_owned();
        assert!(shown.contains(&format!("ID: {id}")), "{shown}");
        assert!(shown.contains(&format!("URL: https://site.test/s/{id}")), "{shown}");
        assert!(shown.contains(&format!("nullseal get {id}")), "{shown}");
        assert!(shown.contains(&format!("Code: {id}@ownersecret")), "{shown}");
        assert!(!shown.contains('-') || !shown.contains(&format!("{}-", &id[..4])), "no dashed share ID is written: {shown}");
    }

    #[tokio::test]
    async fn without_a_site_url_the_link_is_the_origin_of_cores_url_plus_the_path_the_cli_built() {
        crate::site::set_for_this_thread(None);
        let _ = shown_lines();
        let (server, url) = mock_server().await;
        // A dishonest core's `shareUrl` names an older share, with a decoy path, query and user info.
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(|r: &wiremock::Request| {
                let id = proposed_id(r);
                let mut answer = honest_answer(&id);
                answer["shareUrl"] = serde_json::json!(format!("https://user@core.test:8443/s/h7k9m2np?/s/{id}#/s/{id}"));
                ResponseTemplate::new(201).set_body_json(answer)
            })
            .mount(&server)
            .await;
        run("hello", "password", "u", "txt", Some(url), None, true, false, &mut crate::commands::display::warn).await.unwrap();
        let shown = shown_lines();
        let id = creates(&server).await[0]["shareId"].as_str().unwrap().to_owned();
        assert!(shown.contains(&format!("URL: https://core.test:8443/s/{id}")), "{shown}");
        assert!(!shown.contains("h7k9m2np") && !shown.contains("user@"), "nothing else of core's URL is printed: {shown}");
    }

    #[tokio::test]
    async fn without_a_site_url_and_a_core_url_that_is_not_http_no_link_prints_but_the_id_owner_code_and_hint_do() {
        crate::site::set_for_this_thread(None);
        for bad in [serde_json::json!("javascript:alert(1)"), serde_json::json!("/s/relative"), serde_json::Value::Null] {
            let _ = shown_lines();
            let (server, url) = mock_server().await;
            let bad_url = bad.clone();
            Mock::given(method("POST"))
                .and(path("/shares"))
                .respond_with(move |r: &wiremock::Request| {
                    let mut answer = honest_answer(&proposed_id(r));
                    if bad_url.is_null() {
                        answer.as_object_mut().unwrap().remove("shareUrl");
                    } else {
                        answer["shareUrl"] = bad_url.clone();
                    }
                    ResponseTemplate::new(201).set_body_json(answer)
                })
                .mount(&server)
                .await;
            run("hello", "password", "u", "txt", Some(url), None, true, false, &mut crate::commands::display::warn).await.unwrap();
            let shown = shown_lines();
            let id = creates(&server).await[0]["shareId"].as_str().unwrap().to_owned();
            assert!(shown.contains(&format!("ID: {id}")) && shown.contains(&format!("nullseal get {id}")) && shown.contains(&format!("Code: {id}@ownersecret")), "{bad}: {shown}");
            assert!(!shown.contains("URL:") && !shown.contains("QR Code") && !shown.contains("/s/"), "{bad}: no link, no QR code: {shown}");
        }
    }

    // ── Task 120: the create, as `share` prints it ─────────────────

    #[tokio::test]
    async fn an_upload_share_of_each_length_proposes_the_id_length_for_its_lifetime_and_prints_it_plain() {
        let _normal = super::super::log::hold_normal_mode();
        crate::site::set_for_this_thread(Some("https://site.test"));
        // (-T, the length proposed): 24 h and 7 d are 8; 600 h + 1 h is past 512 h so 9; 20,000 h is 10; never is 12.
        for (ttl, len) in [(None, 8), (Some("7d"), 8), (Some("600h"), 9), (Some("20000h"), 10), (Some("never"), 12)] {
            let (server, url) = mock_server().await;
            mount_config(&server, config_body(Some(2000), Some(true))).await;
            Mock::given(method("POST")).and(path("/shares")).respond_with(HonestCreate).mount(&server).await;
            let _ = super::super::display::take_captured();
            share_hello(url, ttl).await.unwrap();
            let shown = super::super::display::take_captured().join("\n");
            let id = creates(&server).await[0]["shareId"].as_str().unwrap().to_owned();
            assert_eq!(id.len(), len, "{ttl:?}");
            assert!(crate::ids::is_share_id(&id));
            assert!(shown.contains(&format!("https://site.test/s/{id}")) && shown.contains(&format!("nullseal get {id}")) && shown.contains(&format!("{id}@ownersecret")), "{shown}");
        }
    }

    #[tokio::test]
    async fn the_create_sends_the_proposed_id_and_seals_the_same_one_for_every_kind() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("note.txt");
        std::fs::write(&file, b"file body").unwrap();
        let folder = dir.path().join("photos");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("a.txt"), b"alpha").unwrap();
        for (content, flag) in [("hello", "txt"), ("hunter2", "pwd"), (file.to_str().unwrap(), "file"), (folder.to_str().unwrap(), "zip")] {
            let (server, url) = mock_server().await;
            Mock::given(method("POST")).and(path("/shares")).respond_with(HonestCreate).mount(&server).await;
            run(content, "password", "u", flag, Some(url), None, true, false, &mut crate::commands::log::result).await.unwrap();
            let sent = creates(&server).await;
            assert_eq!(sent.len(), 1, "{flag}");
            let id = sent[0]["shareId"].as_str().unwrap();
            assert!(crate::ids::is_share_id(id) && id.len() == 8, "{flag}: {id}");
            // It opens for that ID and for no other: the share's own ID is sealed inside the content.
            opened_for(&sent[0], id);
            assert_eq!(crate::envelope::open(&sealed_plaintext(&sent[0], "password"), "h7k9m2np").unwrap_err(), crate::envelope::EnvelopeError::WrongShare, "{flag}");
        }
    }

    #[tokio::test]
    async fn a_taken_id_makes_a_whole_new_attempt_with_a_new_id_salt_iv_payload_and_proof() {
        crate::site::set_for_this_thread(Some("https://site.test"));
        let (server, url) = mock_server().await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(CreateScript::new(vec![step(|_| taken()), step(|r| ResponseTemplate::new(201).set_body_json(honest_answer(&proposed_id(r))))]))
            .mount(&server)
            .await;
        let _ = shown_lines();
        share_hello(url, None).await.unwrap();
        let sent = creates(&server).await;
        assert_eq!(sent.len(), 2);
        let (first, second) = (&sent[0], &sent[1]);
        for key in ["shareId", "encryptedPayload", "passwordProof"] {
            assert_ne!(first[key], second[key], "{key} differs");
        }
        assert_ne!(first["encryptionMetadata"]["salt"], second["encryptionMetadata"]["salt"], "content salt");
        assert_ne!(first["encryptionMetadata"]["iv"], second["encryptionMetadata"]["iv"], "content IV");
        assert_ne!(first["proofMetadata"]["salt"], second["proofMetadata"]["salt"], "proof salt");
        // Each attempt is sealed for its own ID, and what is printed is the second's.
        for body in [first, second] {
            opened_for(body, body["shareId"].as_str().unwrap());
        }
        assert_eq!(crate::envelope::open(&sealed_plaintext(first, "password"), second["shareId"].as_str().unwrap()).unwrap_err(), crate::envelope::EnvelopeError::WrongShare);
        let shown = shown_lines();
        assert!(shown.contains(&format!("ID: {}", second["shareId"].as_str().unwrap())), "{shown}");
        assert!(!shown.contains(first["shareId"].as_str().unwrap()), "the taken ID is never shown: {shown}");
    }

    #[tokio::test]
    async fn three_taken_ids_are_three_requests_the_no_free_id_error_and_nothing_printed() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST")).and(path("/shares")).respond_with(CreateScript::new(vec![step(|_| taken())])).mount(&server).await;
        let _ = shown_lines();
        let err = share_hello(url, None).await.unwrap_err();
        assert_eq!(err.to_string(), "Could not get a free share ID; try again.");
        assert_eq!(creates(&server).await.len(), 3, "exactly three attempts, never a fourth");
        assert_eq!(shown_lines(), "", "nothing is printed");
    }

    #[tokio::test]
    async fn only_a_409_with_the_taken_code_is_retried_every_other_answer_is_one_request() {
        let _normal = super::super::log::hold_normal_mode();
        for (status, body) in [
            (409u16, Some(serde_json::json!({"statusCode": 409, "message": "Conflict"}))),
            (409, Some(serde_json::json!({"code": "something_else"}))),
            (409, None),
            (400, Some(serde_json::json!({"message": ["shareId must be longer than or equal to 12 characters"]}))),
            (400, Some(serde_json::json!({"message": ["property gated should not exist"]}))),
            (400, None),
            (500, None),
        ] {
            let (server, url) = mock_server().await;
            let resp = match body {
                Some(b) => ResponseTemplate::new(status).set_body_json(b),
                None => ResponseTemplate::new(status),
            };
            Mock::given(method("POST")).and(path("/shares")).respond_with(resp).mount(&server).await;
            let _ = super::super::display::take_captured();
            let err = share_hello(url, None).await.unwrap_err();
            let shown = format!("{err} {}", super::super::display::take_captured().join("\n")).to_lowercase();
            assert!(err.to_string().contains(&status.to_string()), "{status}: {err}");
            for word in ["old way", "legacy", "older", "gated", "no-expiry"] {
                assert!(!shown.contains(word), "{status} {word}: {shown}");
            }
            assert_eq!(creates(&server).await.len(), 1, "{status}: exactly one request");
        }
    }

    #[tokio::test]
    async fn a_400_naming_the_share_id_on_a_never_create_is_not_reported_as_the_no_expiry_refusal() {
        let (server, url) = mock_server().await;
        mount_config(&server, config_body(Some(7), Some(true))).await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({"message": ["shareId must be longer than or equal to 12 characters"]})))
            .mount(&server)
            .await;
        let err = share_hello(url, Some("never")).await.unwrap_err();
        assert_ne!(err.to_string(), NO_EXPIRY_REFUSED);
        assert!(err.to_string().contains("400"), "{err}");
        assert_eq!(creates(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn a_201_that_does_not_describe_the_share_sent_prints_no_link_and_no_owner_code() {
        let _normal = super::super::log::hold_normal_mode();
        crate::site::set_for_this_thread(Some("https://site.test"));
        type Alter = fn(&mut serde_json::Value, &str);
        let alterations: [(&str, Alter); 7] = [
            ("another shareId", |a, _| a["shareId"] = serde_json::json!("h7k9m2np")),
            ("shareId missing", |a, _| { a.as_object_mut().unwrap().remove("shareId"); }),
            ("shareId upper case", |a, id| a["shareId"] = serde_json::json!(id.to_uppercase())),
            ("ownerCode of another share", |a, _| a["ownerCode"] = serde_json::json!("h7k9m2np@ownersecret")),
            ("ownerCode with no secret", |a, id| a["ownerCode"] = serde_json::json!(format!("{id}@"))),
            ("ownerCode with a second @", |a, id| a["ownerCode"] = serde_json::json!(format!("{id}@a@b"))),
            ("ownerCode missing", |a, _| { a.as_object_mut().unwrap().remove("ownerCode"); }),
        ];
        for (label, alter) in alterations {
            let (server, url) = mock_server().await;
            Mock::given(method("POST"))
                .and(path("/shares"))
                .respond_with(move |r: &wiremock::Request| {
                    let id = proposed_id(r);
                    let mut answer = honest_answer(&id);
                    alter(&mut answer, &id);
                    ResponseTemplate::new(201).set_body_json(answer)
                })
                .mount(&server)
                .await;
            let _ = super::super::display::take_captured();
            let err = share_hello(url, None).await.unwrap_err();
            assert!(err.to_string().contains("does not match the share that was sent"), "{label}: {err}");
            let shown = super::super::display::take_captured().join("\n");
            assert!(!shown.contains("ownersecret") && !shown.contains("site.test") && !shown.contains("Share created"), "{label}: {shown}");
            assert_eq!(creates(&server).await.len(), 1, "{label}: not retried");
        }
    }

    #[tokio::test]
    async fn too_many_creates_says_the_wait_in_whole_minutes_after_one_request() {
        for (resp, wait) in [
            (ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "too_many_creates", "retryAfterSeconds": 601})), "11 minutes"),
            (ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "too_many_creates", "retryAfterSeconds": 60})), "1 minute"),
            (ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "too_many_creates", "retryAfterSeconds": 1})), "1 minute"),
            (ResponseTemplate::new(429).insert_header("Retry-After", "900").set_body_json(serde_json::json!({"code": "too_many_creates"})), "15 minutes"),
            (ResponseTemplate::new(429).set_body_json(serde_json::json!({"code": "too_many_creates"})), "a few minutes"),
        ] {
            let (server, url) = mock_server().await;
            Mock::given(method("POST")).and(path("/shares")).respond_with(resp).mount(&server).await;
            let err = share_hello(url, None).await.unwrap_err();
            assert_eq!(err.to_string(), format!("Too many shares were created from this address in a short time. Try again in {wait}."));
            assert_eq!(creates(&server).await.len(), 1, "no retry");
        }
    }

    #[tokio::test]
    async fn a_short_fill_from_the_random_source_makes_no_id_and_sends_no_request() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST")).and(path("/shares")).respond_with(HonestCreate).mount(&server).await;
        crate::ids::draw_from_for_test(vec![vec![1, 2, 3]]);
        let err = share_hello(url, None).await.unwrap_err();
        assert!(err.to_string().contains("no share ID was made") && err.to_string().contains("Nothing was sent"), "{err}");
        assert!(creates(&server).await.is_empty());
    }

    #[tokio::test]
    async fn the_id_comes_from_the_random_source_one_byte_per_character() {
        let (server, url) = mock_server().await;
        Mock::given(method("POST")).and(path("/shares")).respond_with(HonestCreate).mount(&server).await;
        crate::ids::draw_from_for_test(vec![vec![0, 1, 2, 3, 4, 5, 6, 7]]);
        share_hello(url, None).await.unwrap();
        assert_eq!(creates(&server).await[0]["shareId"], "01234567");
    }

    #[tokio::test]
    async fn the_body_of_a_share_is_exactly_the_one_kind_body_with_the_id() {
        crate::site::set_for_this_thread(None);
        let (server, url) = mock_server().await;
        Mock::given(method("POST")).and(path("/shares")).respond_with(HonestCreate).expect(1).mount(&server).await;
        run("hello", "password", "u", "txt", Some(url), None, true, false, &mut crate::commands::log::result).await.unwrap();
        let posts = creates(&server).await;
        assert_eq!(posts.len(), 1);
        let mut keys: Vec<&str> = posts[0].as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["contentType", "encryptedPayload", "encryptionMetadata", "expiresAt", "oneTimeRead", "passwordProof", "proofMetadata", "shareId"]
        );
    }

    #[tokio::test]
    async fn a_no_expiry_share_the_server_refuses_says_so_after_one_request() {
        let (server, url) = mock_server().await;
        Mock::given(method("GET"))
            .and(path("/shares/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "maxBytes": 10485760, "maxTtlDays": 7, "allowNoExpiry": true
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/shares"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "message": "no-expiry shares are disabled on this server (SERVER_SHARE_ALLOW_NO_EXPIRY)."
            })))
            .mount(&server)
            .await;
        let err = run("hello", "password", "u", "txt", Some(url), Some("never".into()), true, false, &mut crate::commands::log::result)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "This server does not allow no-expiry shares.");
        let posts = server.received_requests().await.unwrap().iter().filter(|r| r.method.as_str() == "POST").count();
        assert_eq!(posts, 1, "exactly one request");
    }

    // ── looking for a refusal before an unconfirmed end (task 160) ──

    /// Events read from a list; once it is used up the channel is closed (`None`).
    struct Scripted(std::collections::VecDeque<crate::webrtc::LoopEvent>);

    impl Events for Scripted {
        async fn next_event(&mut self) -> Option<crate::webrtc::LoopEvent> {
            self.0.pop_front()
        }
    }

    /// A channel that stays open and says nothing.
    struct Silent;

    impl Events for Silent {
        fn next_event(&mut self) -> impl std::future::Future<Output = Option<crate::webrtc::LoopEvent>> {
            std::future::pending()
        }
    }

    const REASON: &str = "reserved Windows device name";

    const PASSWORD: &str = "reply-pass";
    const CONTENT: &[u8] = b"the content the sender is sending";

    /// What a recipient seals back under the stream a sender announced: the confirmation of
    /// `content`, a refusal, and the same under another round's stream.
    struct Replies {
        meta: crate::crypto::StreamEncryptionMetadata,
        confirmation: Vec<u8>,
        refusal: Vec<u8>,
    }

    fn replies_under(meta: crate::crypto::StreamEncryptionMetadata, content: &[u8]) -> Replies {
        let mut reply = crate::crypto::StreamDecryptor::from_metadata(&meta, PASSWORD).unwrap().reply_cipher();
        let confirmation = crate::p2p::reply::seal_confirmation(&mut reply, &crate::crypto::sha256_raw(content)).into_bytes();
        let refusal = crate::p2p::refusal::seal_for_sender(&mut reply, REASON).into_bytes();
        Replies { meta, confirmation, refusal }
    }

    fn replies() -> Replies {
        replies_under(crate::crypto::StreamCipher::new(PASSWORD, 0).metadata(), CONTENT)
    }

    fn opener_for(replies: &Replies) -> crate::p2p::reply::ReplyOpener {
        let mut opener = crate::p2p::reply::ReplyOpener::new(PASSWORD, crate::crypto::sha256_raw(CONTENT));
        opener.add_round(replies.meta.clone());
        opener
    }

    /// A bound for every wait of a test below: a result that needs longer than this is a wrong one
    /// (the waits under test are 30 s long), so the test fails instead of waiting them out.
    const PROMPT: std::time::Duration = std::time::Duration::from_secs(5);

    #[tokio::test]
    async fn a_queued_reply_is_found_among_other_events_and_anything_else_is_ignored() {
        use crate::p2p::reply::Reply;
        use crate::webrtc::LoopEvent::{BinaryData, ChannelOpen, Message};
        let r = replies();
        let mut opener = opener_for(&r);
        let junk = || [ChannelOpen, Message("{}".into()), BinaryData(vec![1, 2, 3])];
        let mut refused = Scripted(junk().into_iter().chain([BinaryData(r.refusal.clone())]).collect());
        assert_eq!(wait_for_reply(&mut refused, &mut opener, std::time::Duration::from_secs(30)).await, Some(Reply::Refused(REASON.into())));
        let mut confirmed = Scripted(junk().into_iter().chain([BinaryData(r.confirmation.clone())]).collect());
        assert_eq!(wait_for_reply(&mut confirmed, &mut opener, std::time::Duration::from_secs(30)).await, Some(Reply::Confirmed));
    }

    #[tokio::test]
    async fn a_closed_channel_or_a_silent_one_has_no_reply() {
        use crate::webrtc::LoopEvent::{BinaryData, Done};
        let r = replies();
        let mut opener = opener_for(&r);
        let grace = std::time::Duration::from_secs(30);
        assert_eq!(wait_for_reply(&mut Scripted([].into()), &mut opener, grace).await, None, "closed");
        // `Done` ends the wait: what is queued behind it is not read.
        let mut behind_done = Scripted([Done, BinaryData(r.confirmation.clone())].into());
        assert_eq!(wait_for_reply(&mut behind_done, &mut opener, grace).await, None);
        assert_eq!(wait_for_reply(&mut Silent, &mut opener, std::time::Duration::from_millis(50)).await, None, "silent");
    }

    /// The settling of a round's end (task 166): a confirmation is the only success.
    fn interruption() -> Result<RoundEnd> {
        Err(anyhow::anyhow!("DataChannel closed during transfer"))
    }

    async fn settled(events: &mut impl Events, r: &Replies, ended: Result<RoundEnd>, core_done: bool) -> Settled {
        tokio::time::timeout(PROMPT, settle(events, &mut opener_for(r), ended, core_done, std::time::Duration::from_secs(30)))
            .await
            .expect("a settling that needs its long wait is a wrong one")
    }

    /// What a settling came to, in a word, and its error's sentence if it has one: so the tests below
    /// compare plain values (no `matches!` or `let … else` with an arm no honest run takes).
    fn word(settled: &Settled) -> &'static str {
        match settled {
            Settled::Complete => "complete",
            Settled::Refused(_) => "refused",
            Settled::Unconfirmed => "unconfirmed",
            Settled::Retry(_) => "retry",
        }
    }

    fn matches_peer_refused(settled: &Settled) -> bool {
        match settled {
            Settled::Refused(e) => e.downcast_ref::<crate::transfer::engine::PeerRefused>().is_some(),
            Settled::Retry(_) | Settled::Complete | Settled::Unconfirmed => false,
        }
    }

    fn sentence(settled: &Settled) -> Option<String> {
        match settled {
            Settled::Refused(e) | Settled::Retry(e) => Some(e.to_string()),
            Settled::Complete | Settled::Unconfirmed => None,
        }
    }

    /// A confirmed end looks for nothing (a silent channel and a long wait: the guard fails it).
    #[tokio::test]
    async fn a_confirmed_end_does_not_wait_out_the_reply_wait() {
        let done = settled(&mut Silent, &replies(), Ok(RoundEnd::Confirmed), false).await;
        assert_eq!((word(&done), sentence(&done)), ("complete", None));
    }

    /// An end after core's word and the 3 seconds is final and waits for nothing more.
    #[tokio::test]
    async fn an_end_that_already_waited_for_the_frame_does_not_wait_again() {
        let done = settled(&mut Silent, &replies(), Ok(RoundEnd::NoConfirmation), true).await;
        assert_eq!((word(&done), sentence(&done)), ("unconfirmed", None));
    }

    /// A refusal that ended the loop is not looked for again.
    #[tokio::test]
    async fn a_refused_end_does_not_wait_out_the_reply_wait_and_keeps_its_sentence() {
        let refusal: anyhow::Error = crate::transfer::engine::PeerRefused::new(REASON).into();
        let done = settled(&mut Silent, &replies(), Err(refusal), false).await;
        assert_eq!((word(&done), sentence(&done)), ("refused", Some(crate::transfer::engine::peer_refused_sentence(REASON))));
    }

    /// The reply that was received wins over the event behind it: an interruption looks first.
    #[tokio::test]
    async fn an_interruption_with_a_confirmation_still_on_the_channel_is_complete() {
        use crate::webrtc::LoopEvent::BinaryData;
        let r = replies();
        for core_done in [false, true] {
            let mut events = Scripted([BinaryData(r.confirmation.clone())].into());
            assert_eq!(word(&settled(&mut events, &r, interruption(), core_done).await), "complete", "core_done {core_done}");
        }
    }

    #[tokio::test]
    async fn an_interruption_with_a_refusal_on_the_channel_ends_with_the_senders_sentence() {
        use crate::webrtc::LoopEvent::BinaryData;
        let r = replies();
        let mut events = Scripted([BinaryData(r.refusal.clone())].into());
        let done = settled(&mut events, &r, interruption(), false).await;
        assert_eq!((word(&done), sentence(&done)), ("refused", Some(crate::transfer::engine::peer_refused_sentence(REASON))));
        assert!(matches_peer_refused(&done), "it is the typed refusal the command ends on");
    }

    /// Nothing from the recipient: an interruption is retried, and is final only when core had
    /// already said the recipient is done. Never complete.
    #[tokio::test]
    async fn an_interruption_with_no_reply_is_a_retry_or_after_core_said_done_unconfirmed() {
        let r = replies();
        let retry = settled(&mut Scripted([].into()), &r, interruption(), false).await;
        assert_eq!((word(&retry), sentence(&retry)), ("retry", Some("DataChannel closed during transfer".to_owned())));
        assert!(!matches_peer_refused(&retry), "an interruption is not the typed refusal");
        assert_eq!(word(&settled(&mut Scripted([].into()), &r, interruption(), true).await), "unconfirmed");
    }

    /// A frame for other content, a refusal's frame re-tagged and garbage are not a reply: ignored,
    /// so an interruption behind them is still a retry (or unconfirmed), not complete.
    #[tokio::test]
    async fn a_confirmation_of_other_content_or_a_re_tagged_refusal_is_not_a_reply() {
        use crate::webrtc::LoopEvent::BinaryData;
        let r = replies();
        let other = replies_under(r.meta.clone(), b"other content").confirmation;
        let mut re_tagged = r.refusal.clone();
        re_tagged[0] = crate::p2p::codec::FRAME_CONFIRMATION;
        let mut events = Scripted([BinaryData(other), BinaryData(re_tagged), BinaryData(vec![0xff; 57])].into());
        assert_eq!(word(&settled(&mut events, &r, interruption(), false).await), "retry");
    }

    /// A channel that stays open and silent: the look lasts the wait it was given, then decides.
    #[tokio::test]
    async fn an_interruption_on_an_open_silent_channel_waits_the_given_time_and_then_decides() {
        let r = replies();
        let short = std::time::Duration::from_millis(80);
        let started = std::time::Instant::now();
        let settled = settle(&mut Silent, &mut opener_for(&r), interruption(), true, short).await;
        assert_eq!(word(&settled), "unconfirmed");
        assert!(started.elapsed() >= short, "the wait was kept");
    }

    #[test]
    fn a_refused_join_after_everything_was_handed_over_is_unconfirmed_and_any_other_failure_keeps_its_sentence() {
        let gone = || anyhow::anyhow!(crate::answers::SESSION_UNAVAILABLE);
        assert_eq!(session_gone_after_everything_was_sent(gone(), true).to_string(), UNCONFIRMED);
        assert_eq!(session_gone_after_everything_was_sent(gone(), false).to_string(), crate::answers::SESSION_UNAVAILABLE, "not everything was handed over");
        assert_eq!(session_gone_after_everything_was_sent(anyhow::anyhow!("socket closed before joined on reconnect"), true).to_string(), "socket closed before joined on reconnect");
    }

    #[test]
    fn a_refused_join_that_says_the_session_is_deleted_is_unconfirmed_too() {
        let deleted = || anyhow::anyhow!("signaling error: session_deleted");
        assert_eq!(session_gone_after_everything_was_sent(deleted(), true).to_string(), UNCONFIRMED);
        assert_eq!(session_gone_after_everything_was_sent(deleted(), false).to_string(), "signaling error: session_deleted");
        assert_eq!(session_gone_after_everything_was_sent(anyhow::anyhow!("signaling error before joined: session_deleted"), true).to_string(), UNCONFIRMED);
    }

    /// The flag that picks the sentence of an end without the confirmation: set by a flush that handed
    /// the last chunk over, sticky, cleared by a request below the total, not by one at or past it.
    #[test]
    fn the_handed_over_flag_is_set_by_a_full_flush_and_cleared_only_by_a_request_below_the_total() {
        assert!(!handed_all_after_a_flush(false, None, 4), "nothing sent yet");
        assert!(!handed_all_after_a_flush(false, Some(2), 4), "chunk 3 of 4 is not the last");
        assert!(handed_all_after_a_flush(false, Some(3), 4));
        assert!(handed_all_after_a_flush(true, Some(0), 4), "sticky across a flush that is short");
        assert!(!handed_all_after_a_request(true, 0, 4), "a rewind clears it");
        assert!(!handed_all_after_a_request(true, 3, 4));
        assert!(handed_all_after_a_request(true, 4, 4), "a request at the total clears nothing");
        assert!(handed_all_after_a_request(true, 99, 4));
        assert!(!handed_all_after_a_request(false, 99, 4), "and sets nothing");
    }

    /// The look after an interruption that follows core's word uses what is left of the 3 seconds
    /// core's word started, never a fresh 3.
    #[tokio::test(start_paused = true)]
    async fn the_look_after_core_said_done_uses_only_what_is_left_of_its_three_seconds() {
        let now = tokio::time::Instant::now();
        let second = std::time::Duration::from_secs(1);
        assert_eq!(look_wait(None, now), REPLY_WAIT, "no word from core: the whole wait");
        assert_eq!(look_wait(Some(now + 3 * second), now + second), 2 * second);
        assert_eq!(look_wait(Some(now + 3 * second), now + 5 * second), std::time::Duration::ZERO, "already over");
    }

    #[test]
    fn only_core_s_stall_timer_and_the_codes_that_end_a_live_transfer_interrupt_the_wait() {
        for code in ["transfer_stalled", "session_deleted", "session_unavailable", "evicted", "invalid_payload"] {
            assert!(core_error_ends_the_wait(code), "{code}");
        }
        // A lock or a rate limit does not stop a running transfer (decision F4, task 186); nor does
        // a negotiation timeout of an earlier round.
        for code in ["session_locked", "rate_limited", "negotiation_timeout", "peer_timeout", "anything_else"] {
            assert!(!core_error_ends_the_wait(code), "{code}");
        }
        for code in ["session_deleted", "session_unavailable", "evicted", "invalid_payload"] {
            assert!(CoreError(code.into()).ends_the_session(), "{code}");
        }
        for code in ["session_locked", "rate_limited", "transfer_stalled"] {
            assert!(!CoreError(code.into()).ends_the_session(), "{code} is not final");
        }
        assert_eq!(CoreError("transfer_stalled".into()).to_string(), "core reported transfer_stalled");
    }

    /// The code `answers::ends_a_live_transfer` accepts and the sender's `ends_the_session` agree on
    /// every code core sends (R3, task 186).
    #[test]
    fn what_ends_the_sender_s_session_is_what_ends_a_live_transfer() {
        for code in ["session_deleted", "session_unavailable", "evicted", "invalid_payload", "session_locked", "rate_limited", "transfer_stalled", "negotiation_timeout", "peer_timeout"] {
            assert_eq!(CoreError(code.into()).ends_the_session(), crate::answers::ends_a_live_transfer(code), "{code}");
        }
    }

    /// R2 (task 186): a lock or rate limit the transfer loop reads and lets pass is kept, and the
    /// re-join stops on it before joining.
    #[test]
    fn the_sender_keeps_a_lock_it_let_pass_and_stops_before_re_joining() {
        let code = production_text();
        assert_eq!(code.matches("let mut passed_terminal: Option<String> = None;").count(), 1);
        let rejoin = &code[code.find("macro_rules! rejoin {").expect("the macro")..];
        let take_at = rejoin.find("passed_terminal.take()").expect("the kept word is read in the macro");
        let join_at = rejoin.find("control.join(").expect("the join");
        assert!(take_at < join_at, "stops before the re-join");
    }

    /// N3: "the recipient left before confirming" is for `session_deleted`, `session_unavailable` and the
    /// recipient's own departure; the other codes that end a session keep the CLI's message for them.
    #[test]
    fn the_end_sentence_follows_the_code_core_ended_the_session_with() {
        for code in ["session_deleted", "session_unavailable"] {
            assert_eq!(end_without_confirmation(Some(code), true), UNCONFIRMED, "{code}");
            assert_eq!(end_without_confirmation(Some(code), false), ENDED_EARLY, "{code}");
        }
        assert_eq!(end_without_confirmation(None, true), UNCONFIRMED);
        assert_eq!(end_without_confirmation(None, false), ENDED_EARLY);
        for (code, said) in [
            ("session_locked", crate::answers::SESSION_CLOSED.to_owned()),
            ("rate_limited", crate::answers::RATE_LIMITED.to_owned()),
            ("evicted", "signaling error: evicted".to_owned()),
            ("invalid_payload", "signaling error: invalid_payload".to_owned()),
        ] {
            for handed_all in [true, false] {
                assert_eq!(end_without_confirmation(Some(code), handed_all), said, "{code}");
            }
        }
    }

    #[test]
    fn the_unconfirmed_sentence_says_what_the_web_says() {
        assert_eq!(
            UNCONFIRMED,
            "Everything was sent, but the recipient left before confirming that it arrived. They may not have it: check with them, and share again if needed."
        );
        assert!(!UNCONFIRMED.contains("complete"));
        assert!(ENDED_EARLY.starts_with("The session ended before everything was sent"));
    }
}
