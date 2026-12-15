pub mod check;
pub mod display;
pub mod get;
pub mod get_share;
pub mod local_tcp;
pub mod log;
pub mod manage;
pub mod p2p_stages;
pub mod share;
pub mod share_create;
pub mod sync_flow;
pub mod sync_tcp;

/// Map an `ApiError` from a first server call to an anyhow error, appending an
/// actionable connectivity hint ONLY for connection-class failures (couldn't
/// reach the server, or it returned a non-2xx). Genuine "share not found /
/// destroyed" (`ShareUnavailable`) passes through without the hint, so we don't
/// wrongly suggest a server misconfiguration. (task 026)
pub(crate) fn with_conn_hint(e: crate::api::ApiError) -> anyhow::Error {
    use crate::api::ApiError;
    match &e {
        ApiError::RequestFailed { .. } | ApiError::Network(_) | ApiError::BadAnswer { .. } => anyhow::anyhow!(
            "{e}\nHint: run `nullseal check server` to diagnose connectivity."
        ),
        _ => anyhow::anyhow!("{e}"),
    }
}

pub const SUPPORTED_EXTENSIONS: &[&str] = &[
    // config / dotfiles — env files (.env, .env.local, .env.production …) are
    // normalised to ".env" by file_extension(), so this one entry covers them all.
    // Files with NO extension (Dockerfile, Makefile, .gitignore, …) are also
    // accepted — the upload check skips the list when the extension is empty.
    ".env",
    // source code (.ts is already listed under video / MPEG-TS below)
    ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".py", ".rb", ".go", ".rs",
    ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".php", ".swift",
    ".scala", ".lua", ".pl", ".r", ".dart", ".sql", ".graphql", ".proto",
    ".css", ".scss", ".sass", ".less", ".vue", ".svelte", ".astro", ".html", ".htm",
    // dev config / build
    ".lock", ".gradle", ".properties", ".cmake", ".ipynb", ".patch", ".diff",
    // certificates / keys (text-encoded)
    ".pem", ".crt", ".cer", ".csr", ".pub",
    // text & data
    ".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".log", ".rtf", ".tex", ".srt",
    ".vtt", ".ics", ".vcf",
    // documents
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".odt", ".ods", ".odp", ".pages", ".numbers", ".key",
    // ebooks
    ".epub", ".mobi", ".azw", ".azw3", ".fb2", ".djvu",
    // images
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".bmp", ".ico",
    ".tiff", ".tif", ".heic", ".heif", ".avif", ".raw", ".cr2", ".nef",
    ".psd", ".ai", ".eps",
    // audio
    ".mp3", ".wav", ".ogg", ".m4a", ".flac", ".aac", ".wma", ".opus",
    ".aiff", ".mid", ".midi",
    // video
    ".mp4", ".mov", ".webm", ".mkv", ".avi", ".wmv", ".flv", ".m4v",
    ".3gp", ".mpg", ".mpeg", ".ts",
    // archives
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".zst",
    ".tgz", ".tbz2",
    // fonts
    ".ttf", ".otf", ".woff", ".woff2",
    // email
    ".eml", ".msg", ".mbox",
];

/// The extension rule shared by `share`, `manage` and the receive check.
/// Env files (.env, .env.local, .env.production …) have unbounded suffixes;
/// they all normalise to ".env" so a single allow-list entry covers the family
/// (mirrors the web client and core). No extension gives "".
pub(crate) fn file_extension(filename: &str) -> String {
    let base = std::path::Path::new(filename)
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if base == ".env" || base.starts_with(".env.") {
        return ".env".to_string();
    }
    std::path::Path::new(filename)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
        .unwrap_or_default()
}

/// The sender's rule, word for word: an empty extension or a listed one is safe.
pub fn is_safe_extension(filename: &str) -> bool {
    let ext = file_extension(filename);
    ext.is_empty() || SUPPORTED_EXTENSIONS.contains(&ext.as_str())
}

/// The question asked before saving a file with an uncommon extension. The name
/// came from the other side, so it is shown escaped (task 160).
fn uncommon_extension_prompt(filename: &str) -> String {
    format!(
        "Warning: \"{}\" has an uncommon extension. Save anyway? [y/N] ",
        crate::transfer::engine::escape_name(filename)
    )
}

pub fn confirm_unsafe_file(filename: &str) -> anyhow::Result<()> {
    if is_safe_extension(filename) {
        return Ok(());
    }
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Ok(());
    }
    eprint!("{}{}", log::MARGIN, uncommon_extension_prompt(filename));
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    if !input.trim().eq_ignore_ascii_case("y") {
        anyhow::bail!("Aborted.");
    }
    Ok(())
}

/// The highest `(n)` [`deduplicate_path`] tries.
const MAX_COPIES: u32 = 999;

/// If `path` already exists, append (1), (2), … before the extension until unique.
///
/// Task 160: after the last try it is an error and nothing is written; it never
/// hands back `path` itself, which a caller would then save over (or, with a
/// link there, through).
pub fn deduplicate_path(path: std::path::PathBuf) -> anyhow::Result<std::path::PathBuf> {
    deduplicate_within(path, MAX_COPIES)
}

fn deduplicate_within(path: std::path::PathBuf, max_copies: u32) -> anyhow::Result<std::path::PathBuf> {
    if !path.exists() {
        return Ok(path);
    }
    let stem = path.file_stem().unwrap_or_default().to_string_lossy().to_string();
    let ext = path.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    let parent = path.parent().unwrap_or(std::path::Path::new("."));
    for i in 1..=max_copies {
        let candidate = parent.join(format!("{stem} ({i}){ext}"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    anyhow::bail!(
        "Cannot save \"{}\": it and all of its \"(1)\" to \"({max_copies})\" copies already exist. Nothing was written.",
        crate::transfer::engine::escape_path(&path)
    )
}

/// How many probe names [`prepare_output_dir`] tries before giving up.
const PROBE_TRIES: u32 = 1000;

/// Task 296: make `-o` usable before the first request of a `get`, so a missing,
/// unwritable or non-folder `-o` is found while the share is still intact and not
/// after the one-time read. With no `-o` nothing is checked.
///
/// Creates the folder with every missing parent (`create_dir_all`, as `--sync`
/// does, so a `-o` that is a link to a folder keeps working), then creates and
/// removes a hidden empty file to prove it can be written. A probe name that is
/// already taken is skipped and never removed.
pub fn prepare_output_dir(dir: Option<&str>) -> anyhow::Result<()> {
    match dir {
        Some(d) => prepare_output_dir_with(std::path::Path::new(d), PROBE_TRIES),
        None => Ok(()),
    }
}

fn prepare_output_dir_with(dir: &std::path::Path, probe_tries: u32) -> anyhow::Result<()> {
    let shown = crate::transfer::engine::escape_path(dir);
    if std::fs::metadata(dir).is_ok_and(|m| !m.is_dir()) {
        anyhow::bail!("\"{shown}\" is a file, not a folder. Choose another -o. Nothing was received.");
    }
    std::fs::create_dir_all(dir).map_err(|e| {
        anyhow::anyhow!("Cannot create the output folder \"{shown}\": {e}. Nothing was received.")
    })?;
    let cannot_save = |e: &dyn std::fmt::Display| {
        anyhow::anyhow!("Cannot save files in the output folder \"{shown}\": {e}. Nothing was received.")
    };
    for n in 0..probe_tries {
        let probe = dir.join(format!(".nullseal-probe-{}-{n}", std::process::id()));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
            Ok(file) => {
                drop(file);
                // The folder took a new file, which is all the check is for; a
                // probe that cannot be removed again is left, not an error.
                let _ = std::fs::remove_file(&probe);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(cannot_save(&e)),
        }
    }
    Err(cannot_save(&"no free name for the write check"))
}

/// Human display for a server size limit (task 056): exact MiB/KiB multiples
/// render as whole numbers ("10 MB", "512 KB") so the common case reads like
/// the product copy; anything else falls back to `format_size`.
pub fn format_limit(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    if bytes >= MB && bytes % MB == 0 {
        format!("{} MB", bytes / MB)
    } else if bytes >= KB && bytes % KB == 0 {
        format!("{} KB", bytes / KB)
    } else {
        format_size(bytes as usize)
    }
}

pub fn format_size(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ApiError;

    #[test]
    fn the_extension_prompt_shows_a_name_with_control_characters_escaped() {
        assert_eq!(
            uncommon_extension_prompt("a.xyz"),
            "Warning: \"a.xyz\" has an uncommon extension. Save anyway? [y/N] "
        );
        let hostile = uncommon_extension_prompt("x\u{1b}[2J\u{202e}y.exe");
        assert!(!hostile.contains('\u{1b}') && !hostile.contains('\u{202e}'), "{hostile:?}");
        assert!(hostile.contains("x\\u{1b}[2J\\u{202e}y.exe"), "{hostile}");
    }

    #[test]
    fn a_free_name_is_kept_and_a_taken_one_gets_the_next_free_number() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a.txt");
        assert_eq!(deduplicate_path(target.clone()).unwrap(), target, "nothing there: the path itself");
        std::fs::write(&target, b"1").unwrap();
        assert_eq!(deduplicate_path(target.clone()).unwrap(), dir.path().join("a (1).txt"));
        std::fs::write(dir.path().join("a (1).txt"), b"2").unwrap();
        assert_eq!(deduplicate_path(target).unwrap(), dir.path().join("a (2).txt"));
        let bare = dir.path().join("noext");
        std::fs::write(&bare, b"x").unwrap();
        assert_eq!(deduplicate_path(bare).unwrap(), dir.path().join("noext (1)"));
    }

    fn listing(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// Task 160: after the last try there is an error, never the original path.
    #[test]
    fn when_every_copy_is_taken_the_result_is_an_error_not_the_original_path() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a.txt");
        std::fs::write(&target, b"original").unwrap();
        for i in 1..=3 {
            std::fs::write(dir.path().join(format!("a ({i}).txt")), b"copy").unwrap();
        }
        let before = listing(dir.path());
        let err = deduplicate_within(target.clone(), 3).unwrap_err().to_string();
        assert_eq!(
            err,
            format!("Cannot save \"{}\": it and all of its \"(1)\" to \"(3)\" copies already exist. Nothing was written.", target.display())
        );
        assert_eq!(listing(dir.path()), before, "nothing was created");
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        // One more free slot and the same call succeeds: the limit is exact.
        std::fs::remove_file(dir.path().join("a (3).txt")).unwrap();
        assert_eq!(deduplicate_within(target, 3).unwrap(), dir.path().join("a (3).txt"));
    }

    #[test]
    fn the_production_limit_is_999_copies() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("f.txt");
        std::fs::write(&target, b"o").unwrap();
        for i in 1..=999 {
            std::fs::write(dir.path().join(format!("f ({i}).txt")), b"c").unwrap();
        }
        let err = deduplicate_path(target.clone()).unwrap_err().to_string();
        assert!(err.contains("\"(999)\"") && err.ends_with("Nothing was written."), "{err}");
        assert_eq!(listing(dir.path()).len(), 1000, "nothing was created");
        std::fs::remove_file(dir.path().join("f (999).txt")).unwrap();
        assert_eq!(deduplicate_path(target).unwrap(), dir.path().join("f (999).txt"));
    }

    #[test]
    fn the_exhausted_error_shows_the_path_escaped() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a\u{1b}b.txt");
        std::fs::write(&target, b"o").unwrap();
        std::fs::write(dir.path().join("a\u{1b}b (1).txt"), b"c").unwrap();
        let err = deduplicate_within(target, 1).unwrap_err().to_string();
        assert!(!err.contains('\u{1b}') && err.contains("a\\u{1b}b.txt"), "{err}");
    }

    /// The hint names `check server` and nothing about `-s <url>`: the product
    /// describes the owner's own server (task 153).
    #[test]
    fn the_connectivity_hint_is_the_check_server_sentence_alone() {
        let e = with_conn_hint(ApiError::RequestFailed { status: 500, url: "http://core/x".into() });
        let shown = e.to_string();
        assert!(
            shown.ends_with("\nHint: run `nullseal check server` to diagnose connectivity."),
            "{shown}"
        );
        assert!(!shown.contains("-s <url>") && !shown.contains("custom server"), "{shown}");
    }

    #[test]
    fn an_extension_is_safe_when_listed_in_any_case() {
        for (name, safe) in [("a.txt", true), ("A.TXT", true), ("dir/a.Md", true), ("a.exe", false), ("Dockerfile", true), (".gitignore", true), (".env", true), (".env.local", true), (".ENV.Production", true), ("evil.", false), ("dir/Makefile", true)] {
            assert_eq!(is_safe_extension(name), safe, "{name}");
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_size_is_shown_in_the_largest_unit_it_reaches_with_two_decimals() {
        for (bytes, want) in [
            (0usize, "0 B"),
            (1023, "1023 B"),
            (1024, "1.00 KB"),
            (1536, "1.50 KB"),
            (1024 * 1024, "1.00 MB"),
            (1024 * 1024 * 1024, "1.00 GB"),
            (3 * 1024 * 1024 * 1024 / 2, "1.50 GB"),
            (1024 * 1024 * 1024 * 1024, "1.00 TB"),
            (5 * 1024 * 1024 * 1024 * 1024, "5.00 TB"),
        ] {
            assert_eq!(format_size(bytes), want, "{bytes}");
        }
    }

    #[test]
    fn a_limit_is_a_whole_number_only_when_it_is_an_exact_multiple() {
        for (bytes, want) in [
            (10 * 1024 * 1024u64, "10 MB"),
            (512 * 1024, "512 KB"),
            (1024, "1 KB"),
            (1024 * 1024, "1 MB"),
            (1536, "1.50 KB"),
            (1024 * 1024 + 1, "1.00 MB"),
            (100, "100 B"),
            (0, "0 B"),
        ] {
            assert_eq!(format_limit(bytes), want, "{bytes}");
        }
    }

    // ── prepare_output_dir (task 296) ────────────────────────────────────────

    #[test]
    fn with_no_output_folder_nothing_is_checked() {
        prepare_output_dir(None).unwrap();
    }

    #[test]
    fn a_missing_output_folder_is_made_with_its_parents_and_left_empty() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("a/b");
        prepare_output_dir(dir.to_str()).unwrap();
        assert!(dir.is_dir());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the write check leaves nothing");
        prepare_output_dir(dir.to_str()).unwrap();
    }

    #[test]
    fn an_output_path_that_is_a_file_is_refused_and_left_alone() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("f");
        std::fs::write(&file, b"keep").unwrap();
        let err = prepare_output_dir(file.to_str()).unwrap_err().to_string();
        assert!(err.ends_with("is a file, not a folder. Choose another -o. Nothing was received."), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    }

    #[test]
    fn a_file_on_the_path_stops_the_creation() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("f");
        std::fs::write(&file, b"keep").unwrap();
        let err = prepare_output_dir(file.join("x").to_str()).unwrap_err().to_string();
        assert!(err.starts_with("Cannot create the output folder \"") && err.ends_with("Nothing was received."), "{err}");
    }

    #[test]
    fn a_path_in_the_message_is_shown_escaped() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("a\u{1b}b");
        std::fs::write(&file, b"keep").unwrap();
        let err = prepare_output_dir(file.to_str()).unwrap_err().to_string();
        assert!(!err.contains('\u{1b}') && err.contains("\\u{1b}"), "{err}");
    }

    #[test]
    fn a_taken_probe_name_is_skipped_never_removed_and_running_out_of_names_is_an_error() {
        let t = tempfile::tempdir().unwrap();
        let taken = t.path().join(format!(".nullseal-probe-{}-0", std::process::id()));
        std::fs::write(&taken, b"not yours").unwrap();
        prepare_output_dir_with(t.path(), 2).unwrap();
        assert_eq!(std::fs::read(&taken).unwrap(), b"not yours");
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
        let err = prepare_output_dir_with(t.path(), 1).unwrap_err().to_string();
        assert!(err.starts_with("Cannot save files in the output folder \"") && err.ends_with("Nothing was received."), "{err}");
        assert_eq!(std::fs::read(&taken).unwrap(), b"not yours");
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_or_made_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let locked = t.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
        let root = std::fs::write(locked.join("p"), b"x").is_ok();
        let existing = prepare_output_dir(locked.to_str());
        let made = prepare_output_dir(locked.join("new").to_str());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if root {
            // Permission bits do not bind root: both calls succeed (as `safe_dir.rs` asserts).
            existing.unwrap();
            made.unwrap();
            assert!(locked.join("new").is_dir());
        } else {
            assert!(existing.unwrap_err().to_string().starts_with("Cannot save files in the output folder"));
            assert!(made.unwrap_err().to_string().starts_with("Cannot create the output folder"));
            assert!(!locked.join("new").exists());
        }
    }
}
