//! Folder-share archiving (task 051): pure `pack`/`extract` helpers with no
//! transport knowledge. Pure-Rust `zip` (deflate via miniz_oxide) — no system
//! tools, nothing for the user to install. Packing sources its file list from
//! `walker::walk` (task 052), so `.nullsealignore` + `--exclude` patterns are
//! honored and excluded files never enter the archive.
//!
//! Security rules (spec §5):
//! - Zip-slip guarded: every entry name is validated (via `enclosed_name`)
//!   BEFORE anything is written, so a malicious archive produces no output.
//! - Symlinks are never followed and never packed (skipped, reported in the
//!   summary so the caller can warn on stderr); symlink entries inside an
//!   archive are never materialised on extract.
//! - An unreadable file while packing fails fast, naming the file.
//! - Unix modes are preserved via zip external attributes (ignored on Windows).

use std::fs::{self, File};
#[cfg(test)]
use std::io::BufReader;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use crate::safe_dir::{self, Dir, Root};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// Sentinel MIME type marking a NullSeal folder share inside the existing
/// `FileMetadata.mimeType` field. The CLI sends `application/octet-stream` for
/// every plain file (and browsers send `application/zip` for user zips), so this
/// value is only ever produced by folder packing — a plain user-sent `.zip` is
/// therefore never auto-extracted. Carried in an existing free-string field, so
/// core (`@IsString()` DTO) and web need no changes.
pub const FOLDER_MIME: &str = "application/x-nullseal-folder";

/// Result of packing a directory into a zip archive.
#[derive(Debug)]
pub struct PackSummary {
    /// Number of regular files written into the archive.
    pub file_count: usize,
    /// Sum of the (uncompressed) file sizes, in bytes.
    pub total_bytes: u64,
    /// Symlinks encountered and skipped (relative to the packed dir).
    pub skipped_symlinks: Vec<PathBuf>,
}

/// Result of extracting an archive.
#[derive(Debug)]
pub struct ExtractSummary {
    /// Number of regular files written.
    pub file_count: usize,
    /// Symlink entries found in the archive and skipped (never materialised).
    pub skipped_symlinks: Vec<PathBuf>,
    /// Relative, forward-slash paths of the files written — the source set
    /// `get --replace-delete` diffs the destination against (task 058).
    pub written: std::collections::BTreeSet<String>,
    /// `(device, inode)` of every file written (Unix; empty elsewhere). The prune
    /// skips these, so a name that differs from the delivered one only in case on a
    /// case-insensitive file system can never delete what the archive just delivered
    /// (task 159, fix pass 1).
    pub written_ids: std::collections::BTreeSet<FileId>,
    /// The destination folder, still held open (task 170): `--replace-delete` prunes through
    /// this handle, so the destination is opened once and its name is never looked up again.
    pub root: Dir,
}

/// What `extract_from` collects while it writes; `ExtractSummary` is this plus the held root.
struct Tally {
    file_count: usize,
    skipped_symlinks: Vec<PathBuf>,
    written: std::collections::BTreeSet<String>,
    written_ids: std::collections::BTreeSet<FileId>,
}

/// What names an open file (`safe_dir::FileId`: device and inode on Unix, volume and file id on Windows).
pub type FileId = safe_dir::FileId;

/// The id of an open file: `(device, inode)` on Unix, `(volume serial number, file index)` on
/// Windows, by handle (`safe_dir::file_id`); `None` on a platform that has none.
pub fn file_id(file: &File) -> Option<FileId> {
    safe_dir::file_id(file)
}

/// Pack `dir` into a zip archive at `dest` (deterministic, name-sorted walk;
/// honors `.nullsealignore` at `dir` — task 052). Entries are stored relative
/// to `dir` (no wrapper directory). Empty directories are preserved. Symlinks
/// are skipped (see `PackSummary`).
///
/// Test-only convenience wrapper: production callers (`share --zip`) always go
/// through `pack_with_excludes` so `--exclude` patterns are threaded through.
#[cfg(test)]
pub fn pack(dir: &Path, dest: &Path) -> Result<PackSummary> {
    pack_with_excludes(dir, dest, &[])
}

/// `pack` with additional gitignore-style exclude patterns (`share --exclude`),
/// additive to `.nullsealignore`. The file source is `walker::walk` (task 052),
/// so excluded files never enter the archive.
pub fn pack_with_excludes(
    dir: &Path,
    dest: &Path,
    extra_excludes: &[String],
) -> Result<PackSummary> {
    let walk = crate::walker::walk(dir, extra_excludes)?;
    let out = File::create(dest)
        .with_context(|| format!("cannot create archive at \"{}\"", crate::transfer::engine::escape_path(&dest)))?;
    let mut zip = ZipWriter::new(BufWriter::new(out));
    let mut summary = PackSummary {
        file_count: 0,
        total_bytes: 0,
        skipped_symlinks: walk.skipped_symlinks.iter().map(PathBuf::from).collect(),
    };

    for entry in &walk.entries {
        // Walker rel paths are forward-slash relative components (no `..`, no
        // absolutes), exactly what zip entry names must be.
        let path = dir.join(&entry.rel_path);
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(entry.mode)
            .large_file(entry.size >= 0xFFFF_FFFF);

        if entry.is_dir {
            zip.add_directory(format!("{}/", entry.rel_path), options)
                .with_context(|| {
                    format!("failed to add directory \"{}\" to the archive", entry.rel_path)
                })?;
        } else {
            // Fail fast on an unreadable file, naming it (spec §5.3).
            let mut f = File::open(&path)
                .with_context(|| format!("cannot read file \"{}\" — packing aborted", crate::transfer::engine::escape_path(&path)))?;
            zip.start_file(entry.rel_path.as_str(), options)
                .with_context(|| format!("failed to add \"{}\" to the archive", entry.rel_path))?;
            std::io::copy(&mut f, &mut zip)
                .with_context(|| format!("cannot read file \"{}\" — packing aborted", crate::transfer::engine::escape_path(&path)))?;
            summary.file_count += 1;
            summary.total_bytes += entry.size;
        }
    }
    zip.finish().context("failed to finalise the archive")?;
    Ok(summary)
}

/// The entry's name as text. Task 238 (zip 9): `name()` can fail; a name that cannot be read is
/// shown lossily and is then refused like any other unsafe one (`enclosed_name` finds no way in).
fn entry_name<R: std::io::Read>(entry: &zip::read::ZipFile<'_, R>) -> String {
    match entry.name() {
        Ok(name) => name.into_owned(),
        Err(_) => String::from_utf8_lossy(entry.name_raw()).into_owned(),
    }
}

/// Task 238: the rule of zip 2's `ZipFile::enclosed_name`, kept here because zip 9 changed it
/// (an absolute name lost its root and was accepted, `a/../b` was folded into `b`). `None` when
/// the name has a NUL, is absolute or has a drive prefix on this platform, or climbs above its
/// start; otherwise the name as it is, `..` and `.` parts left in, for the per-component check
/// that follows to refuse.
fn enclosed_name(name: &str) -> Option<PathBuf> {
    use std::path::Component;
    if name.contains('\0') {
        return None;
    }
    let path = PathBuf::from(name);
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => return None,
            Component::ParentDir => depth = depth.checked_sub(1)?,
            Component::Normal(_) => depth += 1,
            Component::CurDir => (),
        }
    }
    Some(path)
}

/// What pass 1 may find at one path of an entry.
#[derive(Clone, Copy, PartialEq)]
enum Want {
    /// A folder the entry passes through, or a folder entry itself.
    Folder,
    /// A file entry itself: only a regular file may already be there.
    RegularFile,
}

/// Task 159: look at what already exists at `path`. Refuses a symlink (a dangling
/// one included) and anything of the wrong type (a file where a folder is needed,
/// a folder or a FIFO or another special file where a regular file is needed).
/// Returns `Ok(true)` when something right is there, `Ok(false)` when nothing is.
fn inspect_existing(path: &Path, want: Want) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        // Nothing there; or a file where a folder is needed *above* the destination,
        // which the destination's own create step then names.
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => {
            return Ok(false)
        }
        Err(e) => return Err(e).with_context(|| format!("cannot inspect \"{}\"", crate::transfer::engine::escape_path(&path))),
    };
    if meta.file_type().is_symlink() {
        bail!(
            "\"{}\" is a symlink — extraction aborted, nothing was written. \
             Remove the link or choose another output folder.",
            crate::transfer::engine::escape_path(&path)
        );
    }
    let right = if want == Want::Folder { meta.is_dir() } else { meta.is_file() };
    if right && want == Want::RegularFile && is_read_only(&meta) {
        bail!(
            "cannot write \"{}\": the existing file is read-only — extraction aborted, nothing was written.",
            crate::transfer::engine::escape_path(&path)
        );
    }
    if !right {
        let needed = if want == Want::Folder { "a folder" } else { "a regular file" };
        bail!(
            "\"{}\" is not {needed} — extraction aborted, nothing was written.",
            crate::transfer::engine::escape_path(&path)
        );
    }
    Ok(true)
}

/// The longest path the platform takes, plus one (`PATH_MAX`, which counts the final NUL):
/// 4096 on Linux, 1024 on macOS and the BSDs. An entry whose destination path has this many
/// bytes or more is refused in the first pass (task 170). Unix only: the non-Unix fallback of
/// `safe_dir` has no limit of ours (it keeps the behaviour from before the task).
#[cfg(target_os = "linux")]
const PATH_LIMIT: usize = 4096;
#[cfg(all(unix, not(target_os = "linux")))]
const PATH_LIMIT: usize = 1024;

/// The temp files' name prefix, lower case.
const TEMP_PREFIX: &str = ".nullseal-extract-";

/// A file the owner may not write (no owner write bit on Unix): it is not replaced.
fn is_read_only(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o200 == 0
    }
    #[cfg(not(unix))]
    {
        meta.permissions().readonly()
    }
}

/// Create a new temp file in the held folder `parent` (`O_EXCL | O_NOFOLLOW`: it never
/// opens, follows or truncates anything that exists, so a link or hard link at the name is
/// never written through). `private` creates it `0o600` on Unix; it gets its final mode after
/// the copy. Returns the file and its name in `parent`.
fn create_temp(parent: &Dir, private: bool) -> std::io::Result<(File, std::ffi::OsString)> {
    let mut n = 0u32;
    loop {
        let name = std::ffi::OsString::from(format!("{TEMP_PREFIX}{}-{n}.tmp", std::process::id()));
        match parent.create_file(&name, private) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            other => return other.map(|f| (f, name)),
        }
    }
}

/// A file written to a temp name, waiting to be renamed onto its target.
struct Staged {
    /// The entry's path below the destination (plain names only).
    rel: PathBuf,
    /// The temp file's name, in the entry's folder.
    temp: std::ffi::OsString,
    existed: bool,
    id: Option<FileId>,
}

impl Staged {
    /// The folder the entry lives in, as names below the destination.
    fn folder(&self) -> Vec<&std::ffi::OsStr> {
        safe_dir::parts(self.rel.parent().unwrap_or(Path::new("")))
    }
}

/// Extract the archive at `zip_path` into the directory `dest`.
///
/// - An existing `dest` is **merge-overwritten silently** (task 058, spec §3):
///   colliding files are replaced, non-colliding existing files are left in
///   place. The old refusal-on-existing-folder and its `--force` escape hatch
///   are both gone — `get --replace-delete` is what prunes extras.
/// - Every entry name is validated up front; any absolute or `..`-traversing
///   name aborts the whole extraction with nothing written (zip-slip guard).
/// - Every entry name is one plain name per component (`a/../ok.txt` is refused).
/// - A symlink already in the destination (the root, a folder on an entry's path,
///   or the file itself), the wrong type of thing at an entry's path (a file where a
///   folder is needed, a folder or special file where a file is), or an archive where
///   one file entry's path is a prefix of another's, refuses the whole archive,
///   nothing written (task 159).
/// - Every file is written to a new temp file beside its target, and only when every
///   entry has been written are the temp files renamed into place: a failed archive
///   leaves every original file intact, and a hard link or link at a target is
///   replaced, never written through.
/// - Symlink entries are skipped (reported in the summary), never created.
/// - On a mid-extract error the temp files are removed, and the whole `dest` if we
///   created it.
///
/// Task 170: `bytes` is the archive as received, in memory. It is never reopened from the file
/// the receive saved (a program that can write in `-o` could swap that name for a link to another
/// zip meanwhile); `zip_path` is only the name shown in messages.
pub fn extract_slice(bytes: &[u8], zip_path: &Path, dest: &Path) -> Result<ExtractSummary> {
    extract_from(std::io::Cursor::new(bytes), zip_path, dest, &|_, _| Ok(()))
}

/// Extract the archive file at `zip_path` (tests: the receive itself extracts from memory).
#[cfg(test)]
pub fn extract(zip_path: &Path, dest: &Path) -> Result<ExtractSummary> {
    extract_with(zip_path, dest, &|_, _| Ok(()))
}

/// `extract_from` on a file opened by path (tests).
#[cfg(test)]
fn extract_with(
    zip_path: &Path,
    dest: &Path,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<ExtractSummary> {
    let file = File::open(zip_path)
        .with_context(|| format!("cannot open archive \"{}\"", crate::transfer::engine::escape_path(&zip_path)))?;
    extract_from(BufReader::new(file), zip_path, dest, rename)
}

/// `extract` with a probe called, with the shown paths of a finished temp file and its
/// target, just before each rename that moves it into place; an `Err` it returns fails
/// that rename. The one step no file system state can make fail can thus be tested.
/// The rename itself is relative to the held folder (task 170), never by path.
fn extract_from<R: std::io::Read + std::io::Seek>(
    reader: R,
    zip_path: &Path,
    dest: &Path,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<ExtractSummary> {
    let mut archive = ZipArchive::new(reader)
        .with_context(|| format!("\"{}\" is not a valid zip archive", crate::transfer::engine::escape_path(&zip_path)))?;

    // Pass 1 — validate every entry name and look at what already exists under
    // the destination BEFORE writing anything, so a malicious archive (or a
    // symlink planted in the destination) fails with zero output (spec §5.1).
    inspect_existing(dest, Want::Folder)?;
    // The path the system resolves, links included (`-o` under `/var` on macOS is really under
    // `/private/var`): that is the length a later receive, or any tool, meets. Measured once, on
    // the existing part of the destination (above the root, which is the user's choice); a swap of
    // those links meanwhile could only change the length of a tree, never where it is written.
    #[cfg(unix)]
    let real_dest = safe_dir::resolved_path(dest);
    // (name without a trailing slash, is a folder entry)
    let mut names: Vec<(String, bool)> = Vec::new();
    for i in 0..archive.len() {
        // Task 238 (zip 9): the entry's local header is read here, not when the archive is
        // opened, so a damaged header is reported with the same "not a valid zip archive" text.
        let entry = archive.by_index_raw(i).with_context(|| {
            format!("\"{}\" is not a valid zip archive", crate::transfer::engine::escape_path(zip_path))
        })?;
        let full_name = entry_name(&entry);
        let unsafe_name = || {
            anyhow::anyhow!(
                "Unsafe path \"{}\" in archive — extraction aborted, nothing was written.",
                crate::transfer::engine::escape_name(&full_name)
            )
        };
        let Some(rel) = enclosed_name(&full_name) else {
            return Err(unsafe_name());
        };
        // Task 159: every component is one plain name (task 144's rule, shared with
        // `--sync`), so `a/../ok.txt` is refused instead of landing as `ok.txt`.
        let name = full_name.strip_suffix('/').unwrap_or(&full_name);
        if name.split('/').any(|c| crate::transfer::engine::validate_path_component(c).is_err()) {
            return Err(unsafe_name());
        }
        // The temp files are named `.nullseal-extract-…`: an entry may not use that
        // prefix (case-folded, for a case-insensitive volume).
        if name.split('/').any(|c| c.to_lowercase().starts_with(TEMP_PREFIX)) {
            return Err(unsafe_name());
        }
        // A symlink entry is skipped on extract, never written: nothing to guard.
        let is_symlink_entry = entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000);
        if is_symlink_entry {
            continue;
        }
        // Task 170: a path longer than the platform allows could be written one name at a time
        // (no call sees the whole path) but no other tool, and no later receive, could handle
        // it. Refused before anything is written, as `create_dir_all` always refused it.
        #[cfg(unix)]
        if real_dest.join(&rel).as_os_str().len() >= PATH_LIMIT {
            bail!(
                "Path \"{}\" in archive is too long for this system (a path may be at most {} bytes) — extraction aborted, nothing was written.",
                crate::transfer::engine::escape_name(&full_name),
                PATH_LIMIT - 1
            );
        }
        names.push((name.to_string(), entry.is_dir()));
        let last = rel.components().count() - 1;
        let mut path = dest.to_path_buf();
        for (n, component) in rel.components().enumerate() {
            path.push(component);
            let want = if n < last || entry.is_dir() { Want::Folder } else { Want::RegularFile };
            if !inspect_existing(&path, want)? {
                break; // nothing below a missing component exists
            }
        }
    }
    // One file entry's path may not be a prefix of another entry's path, nor equal a
    // folder entry's (it would be a file and a folder at once). Names are compared
    // case-folded: on a case-insensitive volume `A` and `a/b.txt` collide too.
    let files: std::collections::HashMap<String, &str> = names
        .iter()
        .filter(|(_, dir)| !dir)
        .map(|(n, _)| (n.to_lowercase(), n.as_str()))
        .collect();
    // Task 238: zip 9 keeps entries apart by their raw bytes, so two entries can decode to one name
    // (`caf\xc3\xa9.txt` and `caf\x82.txt`); they would be written to one path. Refused.
    let mut seen = std::collections::HashSet::new();
    if let Some((name, _)) = names.iter().find(|(n, _)| !seen.insert(n.as_str())) {
        bail!(
            "Conflicting entries \"{}\" and \"{}\" in archive — extraction aborted, nothing was written.",
            crate::transfer::engine::escape_name(name),
            crate::transfer::engine::escape_name(name)
        );
    }
    for (name, is_dir) in &names {
        let folded = name.to_lowercase();
        let clash = folded
            .match_indices('/')
            .map(|(at, _)| &folded[..at])
            .find_map(|ancestor| files.get(ancestor))
            .or_else(|| if *is_dir { files.get(&folded) } else { None });
        if let Some(file) = clash {
            bail!(
                "Conflicting entries \"{}\" and \"{}\" in archive — extraction aborted, nothing was written.",
                crate::transfer::engine::escape_name(&file),
                crate::transfer::engine::escape_name(&name)
            );
        }
    }

    // Task 170: from here on the destination is a held folder; every step below it is
    // relative to that handle, so a folder swapped for a link meanwhile cannot lead outside.
    let root = Root::create(dest)
        .with_context(|| format!("cannot create destination \"{}\"", crate::transfer::engine::escape_path(&dest)))?;

    // Pass 2 — write every file to a temp name, then rename them all into place.
    let mut staged: Vec<Staged> = Vec::new();
    // The folders this run made, below the destination, outermost first.
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut summary = Tally {
        file_count: 0,
        skipped_symlinks: Vec::new(),
        written: std::collections::BTreeSet::new(),
        written_ids: std::collections::BTreeSet::new(),
    };
    let result: Result<()> = (|| {
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let rel = enclosed_name(&entry_name(&entry))
                .ok_or_else(|| anyhow::anyhow!("unsafe path in archive"))?;
            let out_path = dest.join(&rel);

            // Never materialise symlink entries (spec §5.2).
            if let Some(mode) = entry.unix_mode() {
                if mode & 0o170000 == 0o120000 {
                    summary.skipped_symlinks.push(rel.clone());
                    continue;
                }
            }

            if entry.is_dir() {
                root.dir
                    .ensure_path(&safe_dir::parts(&rel), &mut created_dirs)
                    .with_context(|| format!("cannot create \"{}\"", crate::transfer::engine::escape_path(&out_path)))?;
                continue;
            }

            // Names are validated non-empty in pass 1, so there is always a parent.
            let parent_path = out_path.parent().unwrap_or(dest);
            let folders = safe_dir::parts(rel.parent().unwrap_or(Path::new("")));
            let parent = root
                .dir
                .ensure_path(&folders, &mut created_dirs)
                .with_context(|| format!("cannot create \"{}\"", crate::transfer::engine::escape_path(&parent_path)))?;
            let old_mode = rel.file_name().and_then(|name| parent.stat(name).ok());
            let existed = old_mode.is_some();
            // The mode the file ends with: the entry's own, else the file it replaces,
            // else the creation default (then the temp is not made private).
            let final_mode = entry.unix_mode().map(|m| m & 0o777).or_else(|| old_mode.and_then(|m| m.mode));
            let (mut f, temp) = create_temp(&parent, final_mode.is_some())
                .with_context(|| format!("cannot write \"{}\"", crate::transfer::engine::escape_path(&out_path)))?;
            let id = file_id(&f);
            staged.push(Staged { rel: rel.clone(), temp, existed, id });
            std::io::copy(&mut entry, &mut f)
                .with_context(|| format!("cannot write \"{}\"", crate::transfer::engine::escape_path(&out_path)))?;
            #[cfg(unix)]
            if let Some(mode) = final_mode {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(fs::Permissions::from_mode(mode));
            }
            summary.written.insert(
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/"),
            );
            summary.file_count += 1;
        }
        Ok(())
    })();

    // Commit: every file was written, so move them into place.
    let mut renamed = 0usize;
    let result = result.and_then(|()| {
        for (n, st) in staged.iter().enumerate() {
            let target = dest.join(&st.rel);
            let name = st.rel.file_name().unwrap_or_default();
            let moved = (|| {
                let parent = root.dir.open_path(&st.folder())?;
                rename(&parent.shown().join(&st.temp), &target)?;
                parent.rename(&st.temp, &parent, name)
            })();
            moved.with_context(|| format!("cannot write \"{}\"", crate::transfer::engine::escape_path(&target)))?;
            renamed = n + 1;
            summary.written_ids.extend(st.id);
        }
        Ok(())
    });

    match result {
        Ok(()) => Ok(ExtractSummary {
            file_count: summary.file_count,
            skipped_symlinks: summary.skipped_symlinks,
            written: summary.written,
            written_ids: summary.written_ids,
            root: root.dir,
        }),
        Err(e) => {
            // Remove what this run made: the temp files not yet renamed, the files a
            // failed commit had already put in place where there was nothing before,
            // and the whole destination if this run created it. No original is touched.
            // Every folder is opened again from the held destination, one name at a
            // time, never following a link: one swapped for a link meanwhile is skipped.
            // A file is removed only if it is still the file this run made (device and inode
            // recorded when it was created): a folder swapped for another real folder must not
            // redirect the delete onto a file of the user's.
            let mut left: Vec<String> = Vec::new();
            for (n, st) in staged.iter().enumerate() {
                let Ok(parent) = root.dir.open_path(&st.folder()) else { continue };
                let name = if n < renamed { st.rel.file_name().unwrap_or_default() } else { st.temp.as_os_str() };
                if n < renamed && st.existed {
                    continue;
                }
                if parent.stat(name).is_ok_and(|m| m.id != st.id) {
                    left.push(crate::transfer::engine::escape_path(&parent.shown().join(name)));
                } else {
                    let _ = parent.remove_file(name);
                }
            }
            if !left.is_empty() {
                // The destination is not removed (nor the folders made): a file of the user's is in
                // it, and "left in place" has to be true.
                // One line as `get` prints it (only the top message of the error is shown): what
                // failed, then what was left and why. The cause stays below it for `{:#}`.
                let note = format!(
                    "{e} — left in place, because it is no longer the file this run made: {}",
                    left.join(", ")
                );
                // The note replaces the error's own top message and the causes stay below it, so
                // each text appears once in `{}` and once in `{:#}`.
                let mut messages = vec![note];
                messages.extend(e.chain().skip(1).map(|c| c.to_string()));
                let mut innermost_first = messages.into_iter().rev();
                let innermost = anyhow::anyhow!(innermost_first.next().unwrap_or_default());
                Err(innermost_first.fold(innermost, |inner, message| inner.context(message)))
            } else if root.created {
                let _ = root.remove_all();
                Err(e)
            } else {
                // The folders this run created, deepest first, if still empty folders.
                for dir in created_dirs.iter().rev() {
                    let folders = safe_dir::parts(dir.parent().unwrap_or(Path::new("")));
                    if let (Ok(parent), Some(name)) = (root.dir.open_path(&folders), dir.file_name()) {
                        if parent.stat(name).is_ok_and(|m| m.kind == safe_dir::Kind::Folder) {
                            let _ = parent.remove_dir(name);
                        }
                    }
                }
                Err(e)
            }
        }
    }
}

/// List entry names in an archive (test helper).
#[cfg(test)]
fn read_entry_names(zip_path: &Path) -> Result<Vec<String>> {
    let mut archive = ZipArchive::new(BufReader::new(File::open(zip_path).unwrap())).unwrap();
    let mut names = Vec::new();
    for i in 0..archive.len() {
        names.push(archive.by_index_raw(i).unwrap().name().unwrap().into_owned());
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Build a small tree:
    ///   root/
    ///     a.txt            ("alpha")
    ///     sub/b.txt        ("beta")
    ///     sub/deep/c.txt   ("gamma")
    ///     empty/           (empty dir)
    ///     tệp-ünïcode.txt  ("unicode")
    fn build_tree(root: &Path) {
        fs::create_dir_all(root.join("sub/deep")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        fs::write(root.join("sub/b.txt"), b"beta").unwrap();
        fs::write(root.join("sub/deep/c.txt"), b"gamma").unwrap();
        fs::write(root.join("t\u{1EC7}p-\u{FC}n\u{EF}code.txt"), b"unicode").unwrap();
    }

    #[test]
    fn pack_extract_round_trip_preserves_tree_and_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("myfolder");
        build_tree(&src);

        let zip_path = tmp.path().join("myfolder.zip");
        let summary = pack(&src, &zip_path).unwrap();
        assert_eq!(summary.file_count, 4);
        assert_eq!(summary.total_bytes, (5 + 4 + 5 + 7) as u64);
        assert!(summary.skipped_symlinks.is_empty());

        let dest = tmp.path().join("out");
        let ex = extract(&zip_path, &dest).unwrap();
        assert_eq!(ex.file_count, 4);
        assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(dest.join("sub/b.txt")).unwrap(), b"beta");
        assert_eq!(fs::read(dest.join("sub/deep/c.txt")).unwrap(), b"gamma");
        assert_eq!(
            fs::read(dest.join("t\u{1EC7}p-\u{FC}n\u{EF}code.txt")).unwrap(),
            b"unicode"
        );
        // Empty directory preserved.
        assert!(dest.join("empty").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn pack_extract_preserves_unix_modes() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("modes");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("script.sh"), b"#!/bin/sh\n").unwrap();
        fs::write(src.join("plain.txt"), b"x").unwrap();
        fs::set_permissions(src.join("script.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(src.join("plain.txt"), fs::Permissions::from_mode(0o600)).unwrap();

        let zip_path = tmp.path().join("modes.zip");
        pack(&src, &zip_path).unwrap();
        let dest = tmp.path().join("out");
        extract(&zip_path, &dest).unwrap();

        let m1 = fs::metadata(dest.join("script.sh")).unwrap().permissions().mode() & 0o777;
        let m2 = fs::metadata(dest.join("plain.txt")).unwrap().permissions().mode() & 0o777;
        assert_eq!(m1, 0o755, "executable bit must survive the round trip");
        assert_eq!(m2, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn pack_skips_symlinks_and_reports_them() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("links");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("real.txt"), b"real").unwrap();
        // A link to a file inside the tree AND a link escaping the tree — both skipped.
        std::os::unix::fs::symlink(src.join("real.txt"), src.join("inner-link")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", src.join("escape-link")).unwrap();

        let zip_path = tmp.path().join("links.zip");
        let summary = pack(&src, &zip_path).unwrap();
        assert_eq!(summary.file_count, 1, "only the real file is packed");
        let mut skipped: Vec<String> = summary
            .skipped_symlinks
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        skipped.sort();
        assert_eq!(skipped, vec!["escape-link".to_string(), "inner-link".to_string()]);

        // The archive itself must not contain the link names.
        let names = read_entry_names(&zip_path).unwrap();
        assert!(names.iter().all(|n| !n.contains("link")), "links must not be packed: {names:?}");
    }

    #[cfg(unix)]
    #[test]
    fn pack_fails_fast_on_unreadable_file_naming_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("locked");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("ok.txt"), b"fine").unwrap();
        fs::write(src.join("secret.txt"), b"locked").unwrap();
        fs::set_permissions(src.join("secret.txt"), fs::Permissions::from_mode(0o000)).unwrap();

        // Running as root ignores permission bits: then the pack succeeds, which is the
        // other half of the assertion (the unprivileged half is the one that matters).
        let privileged = File::open(src.join("secret.txt")).is_ok();
        let zip_path = tmp.path().join("locked.zip");
        let outcome = pack(&src, &zip_path);
        fs::set_permissions(src.join("secret.txt"), fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(outcome.is_ok(), privileged);
        let text = failure_text(outcome);
        assert_eq!(text.contains("secret.txt"), !privileged, "error must name the unreadable file, got: {text}");
    }

    // ── ignore rules (task 052): pack sources files from walker::walk ────

    #[test]
    fn pack_honors_nullsealignore_excluded_files_never_enter_the_archive() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("ws");
        fs::create_dir_all(src.join("node_modules/dep")).unwrap();
        fs::create_dir_all(src.join("src")).unwrap();
        fs::write(src.join("app.log"), b"log").unwrap();
        fs::write(src.join("keep.log"), b"keep").unwrap();
        fs::write(src.join("node_modules/dep/index.js"), b"js").unwrap();
        fs::write(src.join("src/main.rs"), b"fn main() {}").unwrap();
        fs::write(src.join(".nullsealignore"), b"node_modules/\n*.log\n!keep.log\n").unwrap();

        let zip_path = tmp.path().join("ws.zip");
        let summary = pack(&src, &zip_path).unwrap();
        // .nullsealignore + keep.log + src/main.rs
        assert_eq!(summary.file_count, 3);

        let names = read_entry_names(&zip_path).unwrap();
        assert!(!names.iter().any(|n| n.starts_with("node_modules")), "{names:?}");
        assert!(!names.contains(&"app.log".to_string()), "{names:?}");
        assert!(names.contains(&"keep.log".to_string()), "{names:?}");
        assert!(names.contains(&"src/main.rs".to_string()), "{names:?}");
        // The ignore file itself is packed like any file.
        assert!(names.contains(&".nullsealignore".to_string()), "{names:?}");
    }

    #[test]
    fn pack_with_excludes_is_additive_to_the_ignore_file() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("ws");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        fs::write(src.join("b.tmp"), b"b").unwrap();
        fs::write(src.join("c.log"), b"c").unwrap();
        fs::write(src.join(".nullsealignore"), b"*.log\n").unwrap();

        let zip_path = tmp.path().join("ws.zip");
        let summary = pack_with_excludes(&src, &zip_path, &["*.tmp".to_string()]).unwrap();
        assert_eq!(summary.file_count, 2); // a.txt + .nullsealignore

        let names = read_entry_names(&zip_path).unwrap();
        assert!(names.contains(&"a.txt".to_string()), "{names:?}");
        assert!(!names.contains(&"b.tmp".to_string()), "excluded by --exclude: {names:?}");
        assert!(!names.contains(&"c.log".to_string()), "excluded by the file: {names:?}");
    }

    #[test]
    fn pack_without_ignore_file_or_excludes_packs_everything() {
        // Guards the 051 baseline: absent any ignore input, pack is unchanged.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("plain");
        build_tree(&src);

        let zip_path = tmp.path().join("plain.zip");
        let summary = pack(&src, &zip_path).unwrap();
        assert_eq!(summary.file_count, 4);
        let names = read_entry_names(&zip_path).unwrap();
        assert!(names.contains(&"a.txt".to_string()));
        assert!(names.contains(&"sub/deep/c.txt".to_string()));
        assert!(names.contains(&"empty/".to_string()), "empty dir entry kept: {names:?}");
    }

    /// Hand-crafted zip containing a single STORED entry with the given name —
    /// independent of any writer-side name sanitising.
    fn crafted_zip(name: &str) -> Vec<u8> {
        let data = b"x";
        let name_b = name.as_bytes();
        let mut v: Vec<u8> = Vec::new();
        // Local file header
        v.extend_from_slice(&0x04034b50u32.to_le_bytes());
        v.extend_from_slice(&20u16.to_le_bytes()); // version needed
        v.extend_from_slice(&0u16.to_le_bytes()); // flags
        v.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        v.extend_from_slice(&0u16.to_le_bytes()); // mod time
        v.extend_from_slice(&0u16.to_le_bytes()); // mod date
        v.extend_from_slice(&0u32.to_le_bytes()); // crc (never read: name check aborts first)
        v.extend_from_slice(&(data.len() as u32).to_le_bytes()); // csize
        v.extend_from_slice(&(data.len() as u32).to_le_bytes()); // usize
        v.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // extra len
        v.extend_from_slice(name_b);
        v.extend_from_slice(data);
        let cd_offset = v.len() as u32;
        // Central directory
        v.extend_from_slice(&0x02014b50u32.to_le_bytes());
        v.extend_from_slice(&20u16.to_le_bytes()); // version made by
        v.extend_from_slice(&20u16.to_le_bytes()); // version needed
        v.extend_from_slice(&0u16.to_le_bytes()); // flags
        v.extend_from_slice(&0u16.to_le_bytes()); // method
        v.extend_from_slice(&0u16.to_le_bytes()); // time
        v.extend_from_slice(&0u16.to_le_bytes()); // date
        v.extend_from_slice(&0u32.to_le_bytes()); // crc
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // extra
        v.extend_from_slice(&0u16.to_le_bytes()); // comment
        v.extend_from_slice(&0u16.to_le_bytes()); // disk start
        v.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        v.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        v.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        v.extend_from_slice(name_b);
        let cd_size = v.len() as u32 - cd_offset;
        // End of central directory
        v.extend_from_slice(&0x06054b50u32.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // disk
        v.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        v.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        v.extend_from_slice(&1u16.to_le_bytes()); // total entries
        v.extend_from_slice(&cd_size.to_le_bytes());
        v.extend_from_slice(&cd_offset.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // comment len
        v
    }

    #[test]
    fn extract_rejects_zip_slip_traversal_with_no_partial_output() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("evil.zip");
        let mut f = File::create(&zip_path).unwrap();
        f.write_all(&crafted_zip("../evil.txt")).unwrap();
        drop(f);

        let dest = tmp.path().join("out");
        let err = extract(&zip_path, &dest).unwrap_err();
        assert!(
            format!("{err:#}").to_lowercase().contains("unsafe path"),
            "unexpected error: {err:#}"
        );
        assert!(!dest.exists(), "no partial output may remain after a rejected extract");
        assert!(!tmp.path().join("evil.txt").exists(), "traversal target must not be created");
    }

    #[test]
    fn extract_rejects_absolute_path_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("abs.zip");
        fs::write(&zip_path, crafted_zip("/abs-evil.txt")).unwrap();

        let dest = tmp.path().join("out");
        let err = extract(&zip_path, &dest).unwrap_err();
        assert!(format!("{err:#}").to_lowercase().contains("unsafe path"));
        assert!(!dest.exists());
    }

    #[test]
    fn extract_skips_symlink_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("withlink.zip");
        {
            let mut zip = ZipWriter::new(BufWriter::new(File::create(&zip_path).unwrap()));
            let opts = SimpleFileOptions::default();
            zip.start_file("ok.txt", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"fine").unwrap();
            zip.add_symlink("evil-link", "/etc/passwd", opts).unwrap();
            zip.finish().unwrap();
        }

        let dest = tmp.path().join("out");
        let summary = extract(&zip_path, &dest).unwrap();
        assert_eq!(summary.file_count, 1);
        assert_eq!(summary.skipped_symlinks, vec![PathBuf::from("evil-link")]);
        assert!(dest.join("ok.txt").exists());
        assert!(
            fs::symlink_metadata(dest.join("evil-link")).is_err(),
            "symlink entry must not be materialised"
        );
    }

    #[test]
    fn extract_into_an_existing_destination_merges_silently() {
        // Task 058 reversal: the old refusal (and the `--force` flag that waived
        // it) are gone — a populated destination is merge-overwritten without
        // complaint, and `get --replace-delete` is what prunes extras.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"new").unwrap();
        let zip_path = tmp.path().join("a.zip");
        pack(&src, &zip_path).unwrap();

        let dest = tmp.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("keep.txt"), b"keep").unwrap();

        let summary = extract(&zip_path, &dest).unwrap();
        assert_eq!(summary.file_count, 1);
        assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"new");
        assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"keep", "extras are kept");
    }

    #[test]
    fn extract_reports_the_relative_paths_it_wrote() {
        // The `written` set is the source list `--replace-delete` diffs against.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub/deep")).unwrap();
        fs::create_dir_all(src.join("empty")).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        fs::write(src.join("sub/deep/c.txt"), b"c").unwrap();
        let zip_path = tmp.path().join("w.zip");
        pack(&src, &zip_path).unwrap();

        let dest = tmp.path().join("dest");
        let summary = extract(&zip_path, &dest).unwrap();
        assert_eq!(
            summary.written.iter().cloned().collect::<Vec<_>>(),
            vec!["a.txt".to_string(), "sub/deep/c.txt".to_string()],
            "forward-slash relative file paths only (no directory entries)"
        );
    }

    #[test]
    fn extract_merges_overwriting_collisions_keeping_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("collide.txt"), b"from-archive").unwrap();
        fs::write(src.join("sub/new.txt"), b"brand-new").unwrap();
        let zip_path = tmp.path().join("m.zip");
        pack(&src, &zip_path).unwrap();

        let dest = tmp.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("collide.txt"), b"old-local").unwrap();
        fs::write(dest.join("unrelated.txt"), b"mine").unwrap();

        extract(&zip_path, &dest).unwrap();
        // Colliding file overwritten…
        assert_eq!(fs::read(dest.join("collide.txt")).unwrap(), b"from-archive");
        // …new files added…
        assert_eq!(fs::read(dest.join("sub/new.txt")).unwrap(), b"brand-new");
        // …non-colliding existing files kept (merge, not wipe).
        assert_eq!(fs::read(dest.join("unrelated.txt")).unwrap(), b"mine");
    }

    // ── Task 140: the zip-slip guard, error paths, limits and exact bytes ────

    fn failure_text(result: Result<PackSummary>) -> String {
        match result {
            Ok(_) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    }

    fn extract_failure(zip_path: &Path, dest: &Path) -> String {
        format!("{:#}", extract(zip_path, dest).unwrap_err())
    }

    /// CRC-32 (IEEE, reflected, bitwise) — computed here, not by the zip crate.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
            }
        }
        !crc
    }

    /// One STORED entry of a hand-built archive.
    struct CraftedEntry {
        name: String,
        data: Vec<u8>,
        crc: u32,
        flags: u16,
        made_by: u16,
        ext_attr: u32,
    }

    impl CraftedEntry {
        /// A DOS-made entry (no unix mode) with the right CRC.
        fn file(name: &str, data: &[u8]) -> Self {
            CraftedEntry {
                name: name.to_string(),
                data: data.to_vec(),
                crc: crc32(data),
                flags: 0,
                made_by: 20,
                ext_attr: 0,
            }
        }
        /// Made on a unix host, with this `st_mode` (type bits included).
        fn unix(mut self, mode: u32) -> Self {
            self.made_by = (3 << 8) | 20;
            self.ext_attr = mode << 16;
            self
        }
        /// Flag the name as UTF-8 (general purpose bit 11), so non-ASCII names read back as written.
        fn utf8(mut self) -> Self {
            self.flags |= 0x800;
            self
        }
        fn encrypted(mut self) -> Self {
            self.flags |= 1;
            self
        }
        fn with_crc(mut self, crc: u32) -> Self {
            self.crc = crc;
            self
        }
    }

    fn crafted_archive(entries: &[CraftedEntry]) -> Vec<u8> {
        let mut v: Vec<u8> = Vec::new();
        let mut offsets = Vec::new();
        for e in entries {
            offsets.push(v.len() as u32);
            v.extend_from_slice(&0x04034b50u32.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&e.flags.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes()); // stored
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&e.crc.to_le_bytes());
            v.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(e.name.as_bytes());
            v.extend_from_slice(&e.data);
        }
        let cd_offset = v.len() as u32;
        for (e, offset) in entries.iter().zip(&offsets) {
            v.extend_from_slice(&0x02014b50u32.to_le_bytes());
            v.extend_from_slice(&e.made_by.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&e.flags.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&e.crc.to_le_bytes());
            v.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&e.ext_attr.to_le_bytes());
            v.extend_from_slice(&offset.to_le_bytes());
            v.extend_from_slice(e.name.as_bytes());
        }
        let cd_size = v.len() as u32 - cd_offset;
        v.extend_from_slice(&0x06054b50u32.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        v.extend_from_slice(&cd_size.to_le_bytes());
        v.extend_from_slice(&cd_offset.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    fn write_crafted(dir: &Path, entries: &[CraftedEntry]) -> PathBuf {
        let path = dir.join("crafted.zip");
        fs::write(&path, crafted_archive(entries)).unwrap();
        path
    }

    /// Everything in an archive, read with the zip crate directly (not `extract`):
    /// `(name, bytes, is_dir, method)` in archive order.
    fn read_back(zip_path: &Path) -> Vec<(String, Vec<u8>, bool, CompressionMethod)> {
        use std::io::Read;
        let mut archive = ZipArchive::new(BufReader::new(File::open(zip_path).unwrap())).unwrap();
        let mut out = Vec::new();
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).unwrap();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            out.push((entry.name().unwrap().to_string(), bytes, entry.is_dir(), entry.compression()));
        }
        out
    }

    /// Deterministic, essentially incompressible bytes (xorshift64).
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn dir_listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_folder_marker_is_the_exact_sentinel_no_plain_zip_or_file_ever_carries() {
        assert_eq!(FOLDER_MIME, "application/x-nullseal-folder");
        assert_ne!(FOLDER_MIME, "application/zip");
        assert_ne!(FOLDER_MIME, "application/octet-stream");
    }

    #[test]
    fn crc32_agrees_with_the_published_check_value() {
        // The standard CRC-32 check: "123456789" -> 0xCBF43926.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn a_packed_archive_holds_exactly_the_walked_entries_with_exact_bytes_deflated() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(src.join("empty")).unwrap();
        fs::create_dir_all(src.join("sub")).unwrap();
        let big = noise(300_000, 0x9E37_79B9_7F4A_7C15);
        fs::write(src.join("big.bin"), &big).unwrap();
        fs::write(src.join("zero.bin"), b"").unwrap();
        fs::write(src.join("sub/zeros.bin"), vec![0u8; 1 << 20]).unwrap();

        let zip_path = tmp.path().join("tree.zip");
        let summary = pack(&src, &zip_path).unwrap();
        assert_eq!(summary.file_count, 3);
        assert_eq!(summary.total_bytes, 300_000 + 0 + (1 << 20));

        let entries = read_back(&zip_path);
        let names: Vec<&str> = entries.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, vec!["big.bin", "empty/", "sub/", "sub/zeros.bin", "zero.bin"]);
        assert_eq!(entries[0].1, big);
        assert_eq!(entries[1], ("empty/".to_string(), Vec::new(), true, CompressionMethod::Stored));
        assert_eq!(entries[3].1, vec![0u8; 1 << 20]);
        assert_eq!(entries[4].1, Vec::<u8>::new());
        assert_eq!(entries[0].3, CompressionMethod::Deflated);
        assert_eq!(entries[3].3, CompressionMethod::Deflated);

        let dest = tmp.path().join("out");
        let ex = extract(&zip_path, &dest).unwrap();
        assert_eq!(ex.file_count, 3);
        assert_eq!(fs::read(dest.join("big.bin")).unwrap(), big);
        assert_eq!(fs::read(dest.join("sub/zeros.bin")).unwrap().len(), 1 << 20);
        assert_eq!(fs::read(dest.join("zero.bin")).unwrap(), b"");
        assert!(dest.join("empty").is_dir());
    }

    #[test]
    fn packing_the_same_tree_twice_gives_the_same_archive_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        fs::write(src.join("sub/b.txt"), b"beta").unwrap();
        pack(&src, &tmp.path().join("one.zip")).unwrap();
        pack(&src, &tmp.path().join("two.zip")).unwrap();
        assert_eq!(fs::read(tmp.path().join("one.zip")).unwrap(), fs::read(tmp.path().join("two.zip")).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn the_archive_records_each_entrys_permission_bits() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("modes");
        fs::create_dir_all(src.join("d")).unwrap();
        fs::write(src.join("run.sh"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(src.join("run.sh"), fs::Permissions::from_mode(0o4755)).unwrap();
        fs::set_permissions(src.join("d"), fs::Permissions::from_mode(0o750)).unwrap();
        let zip_path = tmp.path().join("modes.zip");
        pack(&src, &zip_path).unwrap();

        let mut archive = ZipArchive::new(BufReader::new(File::open(&zip_path).unwrap())).unwrap();
        let dir_mode = archive.by_name("d/").unwrap().unix_mode().unwrap();
        let file_mode = archive.by_name("run.sh").unwrap().unix_mode().unwrap();
        assert_eq!(dir_mode & 0o7777, 0o750);
        assert_eq!(file_mode & 0o7777, 0o755, "the walker strips the setuid bit before it reaches the archive");
    }

    #[test]
    fn packing_into_a_destination_that_cannot_be_created_names_it() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        let dest = tmp.path().join("no-such-dir").join("out.zip");
        let text = failure_text(pack(&src, &dest));
        assert!(text.starts_with(&format!("cannot create archive at \"{}\"", dest.display())), "{text}");
    }

    #[test]
    fn a_walk_failure_stops_the_pack_before_the_archive_file_is_created() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out.zip");
        let missing = tmp.path().join("missing");
        let text = failure_text(pack(&missing, &dest));
        assert!(text.starts_with(&format!("cannot read directory \"{}\"", missing.display())), "{text}");
        assert!(!dest.exists(), "nothing is created when the source cannot be walked");

        let src = tmp.path().join("tree");
        fs::create_dir_all(&src).unwrap();
        let text = failure_text(pack_with_excludes(&src, &dest, &["[z-a]".to_string()]));
        assert!(text.starts_with("invalid --exclude pattern \"[z-a]\""), "{text}");
        assert!(!dest.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_special_file_that_cannot_be_opened_aborts_the_pack_naming_it_whatever_the_privileges() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(src.join("service.sock")).unwrap();
        let text = failure_text(pack(&src, &tmp.path().join("out.zip")));
        assert!(
            text.starts_with(&format!("cannot read file \"{}\" \u{2014} packing aborted", src.join("service.sock").display())),
            "{text}"
        );
    }

    #[test]
    fn an_empty_selection_makes_an_empty_archive_that_extracts_to_an_empty_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        let zip_path = tmp.path().join("none.zip");
        let summary = pack_with_excludes(&src, &zip_path, &["*".to_string()]).unwrap();
        assert_eq!((summary.file_count, summary.total_bytes), (0, 0));
        assert!(read_entry_names(&zip_path).unwrap().is_empty());
        let dest = tmp.path().join("out");
        let ex = extract(&zip_path, &dest).unwrap();
        assert_eq!(ex.file_count, 0);
        assert!(dest.is_dir());
        assert!(dir_listing(&dest).is_empty());
    }

    // ── extract: refusals ────────────────────────────────────────────────────

    #[test]
    fn extracting_a_missing_file_or_a_non_zip_names_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing.zip");
        let text = extract_failure(&missing, &tmp.path().join("out"));
        assert!(text.starts_with(&format!("cannot open archive \"{}\"", missing.display())), "{text}");

        let junk = tmp.path().join("junk.zip");
        fs::write(&junk, b"this is not a zip archive at all").unwrap();
        let text = extract_failure(&junk, &tmp.path().join("out"));
        assert!(text.starts_with(&format!("\"{}\" is not a valid zip archive", junk.display())), "{text}");
        assert!(!tmp.path().join("out").exists());
    }

    #[test]
    fn every_unsafe_entry_name_aborts_before_anything_is_written() {
        // A control character in the name is shown escaped, never raw (task 160).
        for (name, shown) in [
            ("../evil.txt", "../evil.txt"),
            ("/abs.txt", "/abs.txt"),
            ("a/../../evil.txt", "a/../../evil.txt"),
            ("../d/", "../d/"),
            ("a\0b", "a\\u{0}b"),
            ("a\u{1b}[2Jb.txt", "a\\u{1b}[2Jb.txt"),
            ("x/../../y", "x/../../y"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file(name, b"x")]);
            let dest = tmp.path().join("out");
            let text = extract_failure(&zip_path, &dest);
            assert_eq!(text, format!("Unsafe path \"{shown}\" in archive \u{2014} extraction aborted, nothing was written."));
            assert!(!dest.exists(), "{name:?}: no destination may be created");
            assert_eq!(dir_listing(tmp.path()), vec!["crafted.zip".to_string()], "{name:?}: nothing outside either");
        }
    }

    #[test]
    fn one_unsafe_entry_after_good_ones_still_writes_nothing_at_all() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("ok.txt", b"fine"), CraftedEntry::file("sub/", b""), CraftedEntry::file("../evil.txt", b"x")],
        );
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("mine.txt"), b"mine").unwrap();
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with("Unsafe path \"../evil.txt\""), "{text}");
        assert_eq!(dir_listing(&dest), vec!["mine.txt".to_string()], "the existing destination is untouched");
    }

    #[test]
    fn a_dotdot_that_stays_inside_the_root_is_refused_with_nothing_written() {
        // Task 159 (closes task 140's pin): `a/../ok.txt` would land as `ok.txt` while `written`
        // held the un-normalised string, so `--replace-delete` would prune the file just delivered.
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("ok.txt", b"fine"), CraftedEntry::file("a/../ok2.txt", b"x")]);
        let dest = tmp.path().join("out");
        let text = extract_failure(&zip_path, &dest);
        assert_eq!(text, "Unsafe path \"a/../ok2.txt\" in archive \u{2014} extraction aborted, nothing was written.");
        assert!(!dest.exists());
        assert_eq!(dir_listing(tmp.path()), vec!["crafted.zip".to_string()]);
    }

    #[test]
    fn a_corrupt_local_header_is_refused_when_the_archive_is_opened_with_nothing_written() {
        let tmp = tempfile::tempdir().unwrap();
        let mut bytes = crafted_archive(&[CraftedEntry::file("ok.txt", b"fine")]);
        bytes[0..4].copy_from_slice(&[0, 0, 0, 0]);
        let zip_path = tmp.path().join("corrupt.zip");
        fs::write(&zip_path, bytes).unwrap();
        let dest = tmp.path().join("out");
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with(&format!("\"{}\" is not a valid zip archive", zip_path.display())), "{text}");
        assert!(!dest.exists());
    }

    #[test]
    fn a_successful_pack_has_no_failure_text() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("tree");
        fs::create_dir_all(&src).unwrap();
        assert_eq!(failure_text(pack(&src, &tmp.path().join("ok.zip"))), "");
    }

    #[test]
    fn an_entry_with_an_empty_name_is_refused_in_the_first_pass_even_into_an_empty_destination_path() {
        // Task 159: names are validated per component before anything is written, so the one
        // input that could reach the file create (dest "" joined with "") is refused first.
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("", b"x")]);
        let text = extract_failure(&zip_path, Path::new(""));
        assert!(text.starts_with("Unsafe path \"\" in archive"), "{text}");
    }

    #[test]
    fn extracting_into_a_destination_that_cannot_be_created_names_it() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("ok.txt", b"fine")]);
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, b"a file, not a directory").unwrap();
        let dest = blocker.join("out");
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with(&format!("cannot create destination \"{}\"", dest.display())), "{text}");
        assert_eq!(fs::read(&blocker).unwrap(), b"a file, not a directory");
    }

    // ── extract: what is written, and with which permissions ─────────────────

    #[test]
    fn archive_symlinks_are_reported_in_archive_order_and_never_created() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[
                CraftedEntry::file("link", b"/etc/passwd").unix(0o120777),
                CraftedEntry::file("ok.txt", b"fine").unix(0o100644),
                CraftedEntry::file("deep/er/link2", b"../../..").unix(0o120777),
            ],
        );
        let dest = tmp.path().join("out");
        let ex = extract(&zip_path, &dest).unwrap();
        assert_eq!(ex.file_count, 1);
        assert_eq!(ex.skipped_symlinks, vec![PathBuf::from("link"), PathBuf::from("deep/er/link2")]);
        assert_eq!(dir_listing(&dest), vec!["ok.txt".to_string()], "no link, and no directory for the skipped nested one");
        assert_eq!(ex.written.iter().cloned().collect::<Vec<_>>(), vec!["ok.txt".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn extracted_files_get_only_the_plain_permission_bits_and_dos_entries_keep_the_default() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[
                CraftedEntry::file("suid.sh", b"x").unix(0o104755),
                CraftedEntry::file("sgid.sh", b"x").unix(0o102755),
                CraftedEntry::file("sticky.bin", b"x").unix(0o101777),
                CraftedEntry::file("private.txt", b"x").unix(0o100600),
                CraftedEntry::file("dos.txt", b"dos").with_crc(crc32(b"dos")),
            ],
        );
        let dest = tmp.path().join("out");
        extract(&zip_path, &dest).unwrap();
        let mode = |name: &str| fs::metadata(dest.join(name)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("suid.sh"), 0o755, "setuid must not survive");
        assert_eq!(mode("sgid.sh"), 0o755, "setgid must not survive");
        assert_eq!(mode("sticky.bin"), 0o777, "sticky must not survive");
        assert_eq!(mode("private.txt"), 0o600);
        assert_eq!(fs::read(dest.join("dos.txt")).unwrap(), b"dos");
    }

    #[test]
    fn directory_entries_are_created_including_empty_ones_and_are_not_counted_as_files() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[
                CraftedEntry::file("d/", b""),
                CraftedEntry::file("d/e/", b""),
                CraftedEntry::file("d/e/f.txt", b"deep"),
                CraftedEntry::file("empty/", b""),
            ],
        );
        let dest = tmp.path().join("out");
        let ex = extract(&zip_path, &dest).unwrap();
        assert_eq!(ex.file_count, 1);
        assert_eq!(fs::read(dest.join("d/e/f.txt")).unwrap(), b"deep");
        assert!(dest.join("empty").is_dir());
        assert_eq!(ex.written.iter().cloned().collect::<Vec<_>>(), vec!["d/e/f.txt".to_string()]);
    }

    #[test]
    fn pins_todays_behaviour_extract_applies_no_size_or_entry_limit() {
        // A 32 MiB entry that deflates to a few KiB is extracted in full: the module
        // enforces no cap on bytes written or entries created (a decompression-bomb gap).
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("bomb");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("zeros.bin"), vec![0u8; 32 << 20]).unwrap();
        let zip_path = tmp.path().join("bomb.zip");
        pack(&src, &zip_path).unwrap();
        assert!(fs::metadata(&zip_path).unwrap().len() < 200_000, "the archive is tiny");
        let dest = tmp.path().join("out");
        extract(&zip_path, &dest).unwrap();
        assert_eq!(fs::metadata(dest.join("zeros.bin")).unwrap().len(), 32 << 20);
    }

    // ── extract: failures after the first write, and the clean-up ────────────

    #[test]
    fn a_failure_in_a_destination_this_run_created_removes_the_whole_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("first.txt", b"one"), CraftedEntry::file("secret.txt", b"two").encrypted()],
        );
        let dest = tmp.path().join("out");
        let text = extract_failure(&zip_path, &dest);
        assert!(text.to_lowercase().contains("password"), "{text}");
        assert!(!dest.exists(), "the destination did not exist before, so it does not exist after");
    }

    #[test]
    fn a_failure_in_an_existing_destination_removes_what_this_run_wrote_and_keeps_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("new.txt", b"one"), CraftedEntry::file("secret.txt", b"two").encrypted()],
        );
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("mine.txt"), b"mine").unwrap();
        extract_failure(&zip_path, &dest);
        assert_eq!(dir_listing(&dest), vec!["mine.txt".to_string()]);
        assert_eq!(fs::read(dest.join("mine.txt")).unwrap(), b"mine");
    }

    #[test]
    fn a_failed_merge_leaves_the_file_it_would_have_overwritten_intact() {
        // Task 159 fix pass 1 (flips task 140's pin): every file is written to a temp name
        // and renamed only once all are written, so the user's original survives a failure.
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("shared.txt", b"from archive"), CraftedEntry::file("secret.txt", b"x").encrypted()],
        );
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("shared.txt"), b"the user's own copy").unwrap();
        extract_failure(&zip_path, &dest);
        assert_eq!(fs::read(dest.join("shared.txt")).unwrap(), b"the user's own copy");
        assert_eq!(dir_listing(&dest), vec!["shared.txt".to_string()], "no temp file is left");
    }

    #[test]
    fn a_checksum_failure_mid_file_names_the_file_and_cleans_up_a_fresh_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("good.txt", b"good"), CraftedEntry::file("bad.txt", b"bad").with_crc(1)],
        );
        let dest = tmp.path().join("out");
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with(&format!("cannot write \"{}\"", dest.join("bad.txt").display())), "{text}");
        assert!(!dest.exists());
    }

    #[test]
    fn a_file_that_fails_mid_copy_leaves_nothing_behind_in_an_existing_destination() {
        // Task 159 fix pass 1 (flips task 140's pin): the half-written temp file is removed.
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("good.txt", b"good"), CraftedEntry::file("bad.txt", b"bad").with_crc(1)],
        );
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        extract_failure(&zip_path, &dest);
        assert!(dir_listing(&dest).is_empty(), "neither good.txt nor bad.txt nor a temp file");
    }

    // Task 159 (flips task 140's pins): a symlink already under the destination is never
    // followed. The archive is refused whole, nothing is written, and the "outside" directory
    // (a sibling of the destination, inside the test's own temporary directory) is untouched.
    #[cfg(unix)]
    fn symlink_refused(zip_entries: &[CraftedEntry], plant: impl Fn(&Path, &Path, &Path)) -> (tempfile::TempDir, PathBuf, String) {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("target.txt"), b"precious").unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        plant(&dest, &outside, tmp.path());
        let zip_path = write_crafted(tmp.path(), zip_entries);
        let text = extract_failure(&zip_path, &dest);
        (tmp, outside, text)
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_symlink_in_the_destination_refuses_the_archive_and_nothing_is_written_through_it() {
        let (tmp, outside, text) = symlink_refused(
            &[CraftedEntry::file("fresh.txt", b"x"), CraftedEntry::file("link/pwn.txt", b"escaped")],
            |dest, outside, _| std::os::unix::fs::symlink(outside, dest.join("link")).unwrap(),
        );
        assert!(text.contains("is a symlink") && text.contains("nothing was written"), "{text}");
        assert_eq!(dir_listing(&outside), vec!["target.txt".to_string()], "nothing landed beside the destination");
        assert_eq!(dir_listing(&tmp.path().join("out")), vec!["link".to_string()], "not even the entry before it");
    }

    #[cfg(unix)]
    #[test]
    fn a_file_symlink_in_the_destination_refuses_the_archive_and_its_target_is_not_overwritten() {
        let (tmp, outside, text) = symlink_refused(
            &[CraftedEntry::file("file.txt", b"clobbered")],
            |dest, outside, _| std::os::unix::fs::symlink(outside.join("target.txt"), dest.join("file.txt")).unwrap(),
        );
        assert!(text.contains("is a symlink"), "{text}");
        assert_eq!(fs::read(outside.join("target.txt")).unwrap(), b"precious");
        assert!(fs::symlink_metadata(tmp.path().join("out/file.txt")).unwrap().file_type().is_symlink(), "the link is left as it was");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_and_a_symlink_on_a_directory_entry_are_refused_too() {
        let (_tmp, outside, text) = symlink_refused(
            &[CraftedEntry::file("gone.txt", b"x")],
            |dest, outside, _| std::os::unix::fs::symlink(outside.join("missing.txt"), dest.join("gone.txt")).unwrap(),
        );
        assert!(text.contains("is a symlink"), "{text}");
        assert!(!outside.join("missing.txt").exists(), "a dangling link is not created through");
        let (_tmp, outside, text) = symlink_refused(
            &[CraftedEntry::file("d/", b"")],
            |dest, outside, _| std::os::unix::fs::symlink(outside, dest.join("d")).unwrap(),
        );
        assert!(text.contains("is a symlink"), "{text}");
        assert_eq!(dir_listing(&outside), vec!["target.txt".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn a_destination_root_that_is_a_symlink_is_refused_and_nothing_is_written_beyond_it() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.path().join("out");
        std::os::unix::fs::symlink(&outside, &dest).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("a.txt", b"x")]);
        let text = extract_failure(&zip_path, &dest);
        assert!(text.contains("is a symlink") && text.contains("nothing was written"), "{text}");
        assert!(dir_listing(&outside).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_the_archive_does_not_write_through_does_not_block_it() {
        // A link beside the archive's entries is not on any entry's path, and a symlink
        // entry the archive itself carries (skipped, reported) is not path-checked even
        // when its name matches a link already there; a normal archive still extracts.
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(dest.join("real")).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("unrelated")).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("carried")).unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("real/new.txt", b"fine"), CraftedEntry::file("carried", b"/etc").unix(0o120777)],
        );
        let ex = extract(&zip_path, &dest).unwrap();
        assert_eq!(fs::read(dest.join("real/new.txt")).unwrap(), b"fine");
        assert_eq!(ex.file_count, 1);
        assert_eq!(ex.skipped_symlinks, vec![PathBuf::from("carried")]);
        assert!(dir_listing(&outside).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_inspected_on_an_entrys_path_refuses_the_archive_naming_the_entry_path() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(dest.join("locked")).unwrap();
        fs::set_permissions(dest.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("locked/x.txt", b"x")]);
        // Running as root ignores permission bits: then the extraction succeeds, the other
        // half of the assertion (the unprivileged half is the one that matters).
        let privileged = fs::symlink_metadata(dest.join("locked/x.txt")).is_ok() || fs::read_dir(dest.join("locked")).is_ok();
        let outcome = extract(&zip_path, &dest);
        fs::set_permissions(dest.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(outcome.is_ok(), privileged);
        let text = outcome.err().map(|e| format!("{e:#}")).unwrap_or_default();
        let prefix = format!("cannot inspect \"{}\"", dest.join("locked/x.txt").display());
        assert_eq!(text.starts_with(&prefix), !privileged, "{text}");
        assert_eq!(dir_listing(&dest.join("locked")).is_empty(), !privileged, "nothing is written when refused");
    }

    #[test]
    fn a_failed_copy_does_not_truncate_an_existing_file() {
        // Task 159 fix pass 1 (flips task 140's pin): the original is not opened for writing.
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("mine.txt", b"bad").with_crc(1)]);
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("mine.txt"), b"the user's own, longer, original content").unwrap();
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with(&format!("cannot write \"{}\"", dest.join("mine.txt").display())), "{text}");
        assert_eq!(fs::read(dest.join("mine.txt")).unwrap(), b"the user's own, longer, original content");
    }

    #[test]
    fn a_directory_entry_blocked_by_an_existing_file_is_refused_in_the_first_pass_writing_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("first.txt", b"one"), CraftedEntry::file("d/", b""), CraftedEntry::file("z.txt", b"z")],
        );
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("d"), b"the user's file").unwrap();
        let text = extract_failure(&zip_path, &dest);
        assert_eq!(
            text,
            format!("\"{}\" is not a folder \u{2014} extraction aborted, nothing was written.", dest.join("d").display())
        );
        assert_eq!(dir_listing(&dest), vec!["d".to_string()], "not even first.txt was written");
        assert_eq!(fs::read(dest.join("d")).unwrap(), b"the user's file");
    }

    #[test]
    fn a_parent_blocked_by_an_existing_file_is_refused_in_the_first_pass_before_an_earlier_entry_is_written() {
        // Review 3: without the first pass the user's `keep.txt` would be overwritten, then deleted by the clean-up.
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("keep.txt", b"new"), CraftedEntry::file("p/q.txt", b"q")]);
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("p"), b"a file").unwrap();
        fs::write(dest.join("keep.txt"), b"the user's original").unwrap();
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with(&format!("\"{}\" is not a folder", dest.join("p").display())), "{text}");
        assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"the user's original");
    }

    #[test]
    fn a_file_entry_blocked_by_an_existing_directory_is_refused_in_the_first_pass() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("x.txt", b"x")]);
        let dest = tmp.path().join("out");
        fs::create_dir_all(dest.join("x.txt")).unwrap();
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with(&format!("\"{}\" is not a regular file", dest.join("x.txt").display())), "{text}");
        assert!(dest.join("x.txt").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_at_an_entrys_path_is_refused_not_opened() {
        // A FIFO opened for writing would block forever; pass 1 refuses it by type.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(dest.join("pipe")).status().unwrap().success());
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("pipe", b"x")]);
        let text = extract_failure(&zip_path, &dest);
        assert!(text.contains("is not a regular file"), "{text}");
        assert_eq!(dir_listing(&dest), vec!["pipe".to_string()]);
    }

    #[test]
    fn an_archive_where_a_file_entry_is_the_prefix_of_another_path_is_refused_writing_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        for entries in [
            vec![CraftedEntry::file("a", b"file"), CraftedEntry::file("a/b.txt", b"b")],
            vec![CraftedEntry::file("a/b.txt", b"b"), CraftedEntry::file("a", b"file")],
            vec![CraftedEntry::file("x/y", b"file"), CraftedEntry::file("x/y/", b"")],
        ] {
            let dir = tempfile::tempdir_in(tmp.path()).unwrap();
            let zip_path = write_crafted(dir.path(), &entries);
            let dest = dir.path().join("out");
            fs::create_dir_all(&dest).unwrap();
            fs::write(dest.join("keep.txt"), b"mine").unwrap();
            let text = extract_failure(&zip_path, &dest);
            assert!(text.starts_with("Conflicting entries \"") && text.ends_with("nothing was written."), "{text}");
            assert_eq!(dir_listing(&dest), vec!["keep.txt".to_string()]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_link_at_a_target_is_replaced_never_written_through() {
        // Review 1: `File::create`/open wrote through a hard link into a file outside.
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim.txt"), b"precious").unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::hard_link(outside.join("victim.txt"), dest.join("victim.txt")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("victim.txt", b"PWNED")]);
        let ex = extract(&zip_path, &dest).unwrap();
        assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"precious");
        assert_eq!(fs::read(dest.join("victim.txt")).unwrap(), b"PWNED");
        assert_eq!(ex.written_ids.len(), 1, "the id of the new file is recorded");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_below_a_real_folder_is_refused() {
        // Review 5: `real/link -> outside`, entry `real/link/pwn.txt`.
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(dest.join("real")).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("real/link")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("real/link/pwn.txt", b"PWNED")]);
        let text = extract_failure(&zip_path, &dest);
        assert!(text.contains(&format!("\"{}\" is a symlink", dest.join("real/link").display())), "{text}");
        assert!(dir_listing(&outside).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_destination_fails_each_create_step_naming_it_and_writes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        // (entries, the path the failure names, relative to the destination)
        let cases: [(Vec<CraftedEntry>, &str); 3] = [
            (vec![CraftedEntry::file("sub/", b"")], "sub"),
            (vec![CraftedEntry::file("sub2/x.txt", b"x")], "sub2"),
            (vec![CraftedEntry::file("top.txt", b"x")], "top.txt"),
        ];
        for (entries, named) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let zip_path = write_crafted(tmp.path(), &entries);
            let dest = tmp.path().join("out");
            fs::create_dir_all(&dest).unwrap();
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o555)).unwrap();
            // Running as root ignores permission bits: then the extraction succeeds.
            let probe = dest.join(".probe");
            let privileged = fs::File::create(&probe).is_ok();
            let _ = fs::remove_file(&probe);
            let outcome = extract(&zip_path, &dest);
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(outcome.is_ok(), privileged, "{named}");
            let text = outcome.err().map(|e| format!("{e:#}")).unwrap_or_default();
            let names_it = text.starts_with("cannot ") && text.contains(&dest.join(named).display().to_string());
            assert_eq!(names_it, !privileged, "{named}: {text}");
            assert_eq!(fs::read_dir(&dest).unwrap().count() == 0, !privileged, "{named}: nothing, not even a temp file");
        }
    }

    #[test]
    fn a_rename_that_fails_part_way_removes_the_temp_files_and_the_new_files_and_keeps_the_originals() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("new.txt", b"n"), CraftedEntry::file("mine.txt", b"theirs"), CraftedEntry::file("third.txt", b"t")],
        );
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("mine.txt"), b"the user's").unwrap();
        let calls = std::cell::Cell::new(0);
        let failing = |_: &Path, _: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 3 { Err(std::io::Error::other("injected")) } else { Ok(()) }
        };
        let text = format!("{:#}", extract_with(&zip_path, &dest, &failing).unwrap_err());
        assert!(text.starts_with(&format!("cannot write \"{}\"", dest.join("third.txt").display())) && text.ends_with("injected"), "{text}");
        assert!(!dest.join("new.txt").exists(), "the file this run created is removed");
        assert!(!dest.join("third.txt").exists());
        assert_eq!(dir_listing(&dest), vec!["mine.txt".to_string()], "no temp file is left");
        // `mine.txt` was already renamed when the third rename failed: only the files that did
        // not exist before are removed, so it keeps the delivered content (the one window in
        // which a failure after the commit began cannot restore an original).
        assert_eq!(fs::read(dest.join("mine.txt")).unwrap(), b"theirs");
    }

    #[test]
    fn a_temp_name_that_already_exists_is_skipped_and_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let taken = tmp.path().join(format!(".nullseal-extract-{}-0.tmp", std::process::id()));
        fs::write(&taken, b"somebody else's").unwrap();
        let dir = Dir::open_root(tmp.path()).unwrap();
        let (mut f, name) = create_temp(&dir, false).unwrap();
        f.write_all(b"mine").unwrap();
        assert_ne!(tmp.path().join(name), taken);
        assert_eq!(fs::read(&taken).unwrap(), b"somebody else's");
    }

    #[test]
    fn a_case_only_rename_keeps_the_delivered_content_and_the_prune_keeps_it() {
        // On a case-insensitive volume (APFS, the macOS default) `readme.txt` on disk and
        // `README.txt` delivered are one file: the rename replaces its content and the old
        // spelling stays. Without the (device, inode) skip the prune would delete it (it sees
        // `readme.txt` as an extra, not in the written set); with it, it is kept. On a case-sensitive
        // volume the two names are different files and the old one is a real extra; the
        // id skip itself is proven in `sync_flow`.
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("CaseProbe"), b"x").unwrap();
        let insensitive = tmp.path().join("caseprobe").exists();
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("readme.txt"), b"old").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("README.txt", b"delivered")]);
        let ex = extract(&zip_path, &dest).unwrap();
        let pruned = crate::commands::sync_flow::prune_extras(&dest, &ex.written, &ex.written_ids).unwrap();
        let listing = dir_listing(&dest);
        assert_eq!(pruned, usize::from(!insensitive), "only a distinct old file is pruned");
        assert_eq!(listing.len(), 1, "{listing:?}");
        assert_eq!(fs::read(dest.join(&listing[0])).unwrap(), b"delivered", "the delivered content survives");
    }

    #[test]
    fn names_that_differ_only_in_case_conflict_as_file_and_folder_everywhere() {
        let tmp = tempfile::tempdir().unwrap();
        for entries in [
            vec![CraftedEntry::file("A", b"file"), CraftedEntry::file("a/b.txt", b"b")],
            vec![CraftedEntry::file("a/b.txt", b"b"), CraftedEntry::file("A", b"file")],
            vec![CraftedEntry::file("README", b"file"), CraftedEntry::file("readme/", b"")],
            vec![CraftedEntry::file("a", b"file"), CraftedEntry::file("A/b.txt", b"b")],
            vec![CraftedEntry::file("readme", b"file"), CraftedEntry::file("README/", b"")],
        ] {
            let dir = tempfile::tempdir_in(tmp.path()).unwrap();
            let zip_path = write_crafted(dir.path(), &entries);
            let dest = dir.path().join("out");
            fs::create_dir_all(&dest).unwrap();
            fs::write(dest.join("keep.txt"), b"mine").unwrap();
            let text = extract_failure(&zip_path, &dest);
            assert!(text.starts_with("Conflicting entries \"") && text.ends_with("nothing was written."), "{text}");
            assert_eq!(dir_listing(&dest), vec!["keep.txt".to_string()]);
        }
    }

    #[test]
    fn an_entry_with_a_component_named_like_a_temp_file_is_refused_in_the_first_pass() {
        let tmp = tempfile::tempdir().unwrap();
        for name in [".nullseal-extract-1-0.tmp", "d/.nullseal-extract-x", ".NullSeal-Extract-1-0.tmp/", ".nullseal-extract-dir/f.txt"] {
            let dir = tempfile::tempdir_in(tmp.path()).unwrap();
            let zip_path = write_crafted(dir.path(), &[CraftedEntry::file("ok.txt", b"ok"), CraftedEntry::file(name, b"x")]);
            let dest = dir.path().join("out");
            let text = extract_failure(&zip_path, &dest);
            assert_eq!(text, format!("Unsafe path \"{name}\" in archive \u{2014} extraction aborted, nothing was written."));
            assert!(!dest.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn modes_a_temp_is_private_until_its_final_mode_and_an_entry_without_a_mode_keeps_the_old_bits() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let tmp = tempfile::tempdir().unwrap();
        // The temp is created 0o600, whatever the umask.
        let (_f, temp) = create_temp(&Dir::open_root(tmp.path()).unwrap(), true).unwrap();
        assert_eq!(mode(&tmp.path().join(temp)), 0o600);
        // A DOS entry (no Unix mode) replacing a private and an executable file keeps their bits.
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("secret.txt"), b"old").unwrap();
        fs::set_permissions(dest.join("secret.txt"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(dest.join("run.sh"), b"old").unwrap();
        fs::set_permissions(dest.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("secret.txt", b"new"), CraftedEntry::file("run.sh", b"new"), CraftedEntry::file("fresh.txt", b"new")],
        );
        extract(&zip_path, &dest).unwrap();
        assert_eq!(mode(&dest.join("secret.txt")), 0o600);
        assert_eq!(mode(&dest.join("run.sh")), 0o755);
        assert_eq!(fs::read(dest.join("secret.txt")).unwrap(), b"new");
        assert_ne!(mode(&dest.join("fresh.txt")) & 0o600, 0, "a new DOS file keeps the creation default");
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_existing_file_is_not_replaced_and_the_archive_is_refused_in_the_first_pass() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("ro.txt"), b"old").unwrap();
        fs::set_permissions(dest.join("ro.txt"), fs::Permissions::from_mode(0o444)).unwrap();
        fs::write(dest.join("keep.txt"), b"mine").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("keep.txt", b"new"), CraftedEntry::file("ro.txt", b"new")]);
        let text = extract_failure(&zip_path, &dest);
        assert_eq!(
            text,
            format!("cannot write \"{}\": the existing file is read-only \u{2014} extraction aborted, nothing was written.", dest.join("ro.txt").display())
        );
        assert_eq!(fs::read(dest.join("ro.txt")).unwrap(), b"old");
        assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"mine", "nothing was written");
    }

    #[test]
    fn a_failed_run_in_an_existing_destination_removes_the_folders_it_created() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(dest.join("old")).unwrap();
        fs::write(dest.join("old/mine.txt"), b"mine").unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[
                CraftedEntry::file("newdir/deep/x.txt", b"x"),
                CraftedEntry::file("emptydir/", b""),
                CraftedEntry::file("old/added.txt", b"a"),
                CraftedEntry::file("bad.txt", b"bad").with_crc(1),
            ],
        );
        extract_failure(&zip_path, &dest);
        assert_eq!(dir_listing(&dest), vec!["old".to_string()], "the created folders are gone, the user's folder stays");
        assert_eq!(dir_listing(&dest.join("old")), vec!["mine.txt".to_string()]);
    }

    // ── pack: a writer that fails (a FIFO nobody is reading, which also cannot seek) ──

    /// Packs `src` into a FIFO nobody reads. Both ends of the rendezvous run on threads and
    /// the answer is awaited for at most thirty seconds, so a packer that never opens the pipe
    /// (or a reader that never starts) fails the test instead of hanging it.
    #[cfg(unix)]
    fn pack_into_a_fifo(src: &Path, dir: &Path) -> Result<PackSummary> {
        let path = dir.join("pipe.zip");
        let status = std::process::Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(status.success());
        // Unblocks the packer's open() for writing, then hangs up straight away.
        let reader = path.clone();
        std::thread::spawn(move || {
            drop(File::open(reader));
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let src = src.to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(pack(&src, &path));
        });
        rx.recv_timeout(std::time::Duration::from_secs(30)).expect("the pack into the FIFO answered within thirty seconds")
    }

    #[cfg(unix)]
    #[test]
    fn a_writer_that_cannot_seek_aborts_the_pack_at_the_first_entry_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("files");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        let text = failure_text(pack_into_a_fifo(&src, tmp.path()));
        assert!(text.starts_with("failed to add \"a.txt\" to the archive: "), "{text}");

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("dirs");
        fs::create_dir_all(src.join("d")).unwrap();
        let text = failure_text(pack_into_a_fifo(&src, tmp.path()));
        assert!(text.starts_with("failed to add directory \"d\" to the archive: "), "{text}");
    }

    // ── pack: a disk that fills up (a seekable file whose writes fail) ──────────

    /// `setrlimit`/`signal` declared by hand so the test needs no new dependency.
    /// `RLIMIT_FSIZE` is resource 1 and `SIGXFSZ` is signal 25 on Linux and macOS.
    #[cfg(all(unix, target_pointer_width = "64"))]
    mod fsize {
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct Rlimit {
            pub cur: u64,
            pub max: u64,
        }
        extern "C" {
            fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
            fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
            fn signal(sig: i32, handler: usize) -> usize;
        }
        const RLIMIT_FSIZE: i32 = 1;
        const SIGXFSZ: i32 = 25;
        const SIG_IGN: usize = 1;

        /// Make every write to a regular file fail with EFBIG; returns the old limit.
        pub fn forbid_file_growth(limit: u64) -> Rlimit {
            let mut old = Rlimit { cur: 0, max: 0 };
            unsafe {
                assert_eq!(getrlimit(RLIMIT_FSIZE, &mut old), 0);
                signal(SIGXFSZ, SIG_IGN); // report EFBIG instead of dying of the signal
                let new = Rlimit { cur: limit, max: old.max };
                assert_eq!(setrlimit(RLIMIT_FSIZE, &new), 0);
            }
            old
        }
        pub fn allow_file_growth(old: Rlimit) {
            unsafe {
                assert_eq!(setrlimit(RLIMIT_FSIZE, &old), 0);
            }
        }
    }

    /// The limit is per process, so the scenario runs in a child process of its own
    /// (this same test, re-run alone): parallel tests are never affected.
    #[cfg(all(unix, target_pointer_width = "64"))]
    #[test]
    fn pins_todays_behaviour_a_disk_that_fills_up_aborts_the_pack_and_a_failed_write_is_reported_as_a_read() {
        const VAR: &str = "NULLSEAL_TEST_FULL_DISK_SCENARIO";
        if let Ok(scenario) = std::env::var(VAR) {
            // Child: "<largest file size allowed, bytes>,<size of the file to pack>".
            let (limit, size) = scenario.split_once(',').unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("tree");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("a.txt"), noise(size.parse().unwrap(), 3)).unwrap();
            let dest = tmp.path().join("out.zip");
            let old = fsize::forbid_file_growth(limit.parse().unwrap());
            let outcome = pack(&src, &dest);
            fsize::allow_file_growth(old);
            println!("RESULT:{}", failure_text(outcome).replace('\n', " "));
            return;
        }
        // 60 bytes admit the first local header but not the central directory; 20 000 admit
        // the start of a 300 kB incompressible file but not its end.
        for (scenario, expected) in [
            ("60,10", "failed to finalise the archive: "),
            ("20000,300000", "cannot read file \""),
        ] {
            // The wait is bounded: the child is waited for on a thread and the test gives up after
            // two minutes (a child that hangs is left behind, but the test fails instead of hanging).
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "archive::tests::pins_todays_behaviour_a_disk_that_fills_up_aborts_the_pack_and_a_failed_write_is_reported_as_a_read",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(VAR, scenario)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let (done, finished) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = done.send(child.wait_with_output());
            });
            let output = finished.recv_timeout(std::time::Duration::from_secs(120)).expect("the child finished within two minutes").unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            let result = stdout.lines().find_map(|l| l.split_once("RESULT:")).unwrap().1;
            assert!(result.starts_with(expected), "{scenario}: {result:?}");
            assert!(result.ends_with("File too large (os error 27)"), "{scenario}: {result:?}");
        }
    }


    /// Task 160 fix pass: the conflicting entry names are the archive's own text; shown escaped.
    #[test]
    fn conflicting_entry_names_are_shown_escaped() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("a\u{202e}b", b"file").utf8(), CraftedEntry::file("A\u{202e}B/c.txt", b"c").utf8()],
        );
        let text = extract_failure(&zip_path, &tmp.path().join("out"));
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(text.starts_with("Conflicting entries \"a\\u{202e}b\" and \"A\\u{202e}B/c.txt\""), "{text}");
    }

    // ── task 170: a folder swapped for a link while a receive runs ──────────────────
    //
    // Each test lets the receive run up to one named system call (the `on_race` hook runs just
    // before it, after every check), then swaps a folder of the destination for a symlink to
    // an "outside" folder (the real folder is moved aside first, as an attacker would), and
    // asserts nothing outside was created, overwritten, renamed or deleted. Everything is
    // inside the test's own temporary directory.

    /// `tmp/outside` holds `keep.txt`; the destination is `tmp/out` (not created).
    #[cfg(any(unix, windows))]
    fn race_world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"precious").unwrap();
        let dest = tmp.path().join("out");
        (tmp, dest, outside)
    }

    /// Move `folder` aside (`<name>.moved`) and put a symlink to `target` in its place.
    #[cfg(any(unix, windows))]
    fn swap_for_link(folder: &Path, target: &Path) -> PathBuf {
        let moved = folder.with_file_name(format!("{}.moved", folder.file_name().unwrap().to_string_lossy()));
        fs::rename(folder, &moved).unwrap();
        crate::safe_dir::test_link_dir(target, folder);
        moved
    }

    /// A hook that runs `act` the first time the operation `op` is about to run on a path
    /// that satisfies `on`.
    #[cfg(any(unix, windows))]
    fn once(
        op: &'static str,
        on: impl Fn(&Path) -> bool + 'static,
        mut act: impl FnMut() + 'static,
    ) -> crate::safe_dir::RaceGuard {
        let mut done = false;
        crate::safe_dir::on_race(move |o, shown| {
            if !done && o == op && on(shown) {
                done = true;
                act();
            }
            Ok(())
        })
    }

    #[cfg(any(unix, windows))]
    fn temp_name() -> String {
        format!("{TEMP_PREFIX}{}-0.tmp", std::process::id())
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_the_destination_swapped_for_a_link_as_it_is_made_is_refused_and_nothing_goes_outside() {
        let (tmp, dest, outside) = race_world();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("a.txt", b"delivered")]);
        let (d, o) = (dest.clone(), outside.clone());
        let _hook = once("make_dir", {
            let dest = dest.clone();
            move |shown| shown == dest
        }, move || crate::safe_dir::test_link_dir(&o, &d));
        let text = extract_failure(&zip_path, &dest);
        assert!(text.contains("is a symlink"), "{text}");
        assert!(text.contains(&dest.display().to_string()), "{text}");
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string()], "nothing was made outside");
        assert!(fs::symlink_metadata(&dest).unwrap().file_type().is_symlink(), "the link is left as it is");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_a_folder_on_an_entrys_path_swapped_for_a_link_before_it_is_opened_is_refused() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/new/x.txt", b"delivered")]);
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = once("open_dir", {
            let sub = sub.clone();
            move |shown| shown == sub
        }, move || {
            swap_for_link(&sub, &o);
        });
        let text = extract_failure(&zip_path, &dest);
        assert!(text.contains(&format!("{}\" is a symlink", dest.join("sub").display())), "{text}");
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string()], "no folder, temp or file outside");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_a_folder_swapped_for_a_link_as_the_temp_file_is_created_leaves_the_outside_alone() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered")]);
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = once("create_file", {
            let sub = sub.clone();
            move |shown| shown.parent() == Some(sub.as_path())
        }, move || {
            swap_for_link(&sub, &o);
        });
        // The temp file lands in the folder that was held (now moved aside), never outside;
        // the commit then finds a link on the path and refuses.
        let text = extract_failure(&zip_path, &dest);
        assert!(text.contains(&format!("{}\" is a symlink", dest.join("sub").display())), "{text}");
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string()], "no temp file, no entry outside");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_a_folder_swapped_for_a_link_before_the_rename_overwrites_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        // What an attacker plants outside so a by-path rename would move it over a victim.
        fs::write(outside.join(temp_name()), b"planted").unwrap();
        fs::write(outside.join("x.txt"), b"victim").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered")]);
        let (sub, o) = (dest.join("sub"), outside.clone());
        let moved = std::rc::Rc::new(std::cell::RefCell::new(PathBuf::new()));
        let seen = moved.clone();
        let _hook = once("rename", {
            let sub = sub.clone();
            move |shown| shown.parent() == Some(sub.as_path())
        }, move || {
            *seen.borrow_mut() = swap_for_link(&sub, &o);
        });
        extract(&zip_path, &dest).unwrap();
        assert_eq!(fs::read(outside.join("x.txt")).unwrap(), b"victim", "the victim outside is not replaced");
        assert_eq!(fs::read(outside.join(temp_name())).unwrap(), b"planted", "the planted file is not moved");
        assert_eq!(fs::read(moved.borrow().join("x.txt")).unwrap(), b"delivered", "the rename happened in the held folder");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_the_cleanup_of_a_failed_commit_deletes_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(outside.join("x.txt"), b"victim").unwrap();
        let zip_path = write_crafted(
            tmp.path(),
            &[CraftedEntry::file("sub/x.txt", b"delivered"), CraftedEntry::file("z.txt", b"z")],
        );
        let calls = std::cell::Cell::new(0);
        let (sub, o) = (dest.join("sub"), outside.clone());
        // The second rename fails; just before it the folder the first file went into is swapped
        // for a link to the folder that holds a file of the same name.
        let probe = |_: &Path, _: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                swap_for_link(&sub, &o);
                return Err(std::io::Error::other("injected"));
            }
            Ok(())
        };
        let text = format!("{:#}", extract_with(&zip_path, &dest, &probe).unwrap_err());
        assert!(text.ends_with("injected"), "{text}");
        assert_eq!(fs::read(outside.join("x.txt")).unwrap(), b"victim", "the file outside was not deleted");
        assert!(!dest.join("z.txt").exists());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn race_the_cleanup_removes_no_folder_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("mine.txt"), b"mine").unwrap();
        fs::create_dir_all(outside.join("deep")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("newdir/deep/x.txt", b"x")]);
        let (newdir, o) = (dest.join("newdir"), outside.clone());
        let probe = |_: &Path, _: &Path| {
            swap_for_link(&newdir, &o);
            Err(std::io::Error::other("injected"))
        };
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert!(outside.join("deep").is_dir(), "the empty folder outside was not removed");
        assert_eq!(fs::read(dest.join("mine.txt")).unwrap(), b"mine");
    }

    // Windows: this swap renames a folder while this run holds handles below it; Windows may
    // refuse that rename (the test then needs another way to swap, not a change to the code).
    #[cfg(any(unix, windows))]
    #[test]
    fn race_removing_a_destination_this_run_made_never_goes_through_a_swapped_name() {
        let (tmp, dest, outside) = race_world();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("a.txt", b"a"), CraftedEntry::file("sub/b.txt", b"b")]);
        let (d, o) = (dest.clone(), outside.clone());
        let moved = std::cell::RefCell::new(PathBuf::new());
        let probe = |_: &Path, _: &Path| {
            *moved.borrow_mut() = swap_for_link(&d, &o);
            Err(std::io::Error::other("injected"))
        };
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string()]);
        assert!(dir_listing(&moved.borrow()).is_empty(), "what this run made, in the held folder, is gone");
        assert!(fs::symlink_metadata(&dest).unwrap().file_type().is_symlink(), "the swapped name is left as it is");
    }

    // Windows: this swap renames a folder while this run holds handles below it; Windows may
    // refuse that rename (the test then needs another way to swap, not a change to the code).
    #[cfg(any(unix, windows))]
    #[test]
    fn race_swapping_the_folder_above_the_destination_after_it_is_open_changes_nothing() {
        let (tmp, _dest, outside) = race_world();
        let base = tmp.path().join("base");
        fs::create_dir_all(&base).unwrap();
        let dest = base.join("proj");
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("a.txt", b"a"), CraftedEntry::file("sub/b.txt", b"b")]);
        let (b, o) = (base.clone(), outside.clone());
        let moved = std::rc::Rc::new(std::cell::RefCell::new(PathBuf::new()));
        let seen = moved.clone();
        let _hook = once("create_file", |_| true, move || {
            *seen.borrow_mut() = swap_for_link(&b, &o);
        });
        let summary = extract(&zip_path, &dest).unwrap();
        assert_eq!(summary.file_count, 2);
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string()], "nothing went through the link above");
        assert_eq!(fs::read(moved.borrow().join("proj/a.txt")).unwrap(), b"a");
        assert_eq!(fs::read(moved.borrow().join("proj/sub/b.txt")).unwrap(), b"b");
    }

    #[cfg(unix)]
    #[test]
    fn race_a_folder_swapped_for_a_link_while_the_previous_mode_is_read_is_not_followed() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(dest.join("sub/x.txt"), b"old").unwrap();
        fs::write(outside.join("x.txt"), b"victim").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered")]);
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = once("stat", {
            let sub = sub.clone();
            move |shown| shown == sub.join("x.txt")
        }, move || {
            swap_for_link(&sub, &o);
        });
        let text = extract_failure(&zip_path, &dest);
        assert!(text.contains("is a symlink"), "{text}");
        assert_eq!(fs::read(outside.join("x.txt")).unwrap(), b"victim");
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string(), "x.txt".to_string()]);
    }

    // ── task 170, fix pass 1 ─────────────────────────────────────────────────────────

    /// The length of the real path of `p` (links resolved), which is what the limit measures.
    #[cfg(unix)]
    fn real_len(p: &Path) -> usize {
        safe_dir::resolved_path(p).as_os_str().len()
    }

    /// A relative path of exactly `n` bytes: plain names of at most 100 bytes joined by `/`.
    #[cfg(unix)]
    fn rel_of_len(n: usize) -> String {
        let mut s = String::new();
        while n - s.len() > 101 {
            s.push_str(&"a".repeat(100));
            s.push('/');
        }
        s.push_str(&"a".repeat(n - s.len()));
        s
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_reaches_the_platform_limit_is_refused_in_the_first_pass_naming_the_entry() {
        let (tmp, dest, outside) = race_world();
        let rel = rel_of_len(PATH_LIMIT - real_len(&dest) - 1);
        assert_eq!(safe_dir::resolved_path(&dest).join(&rel).as_os_str().len(), PATH_LIMIT);
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("ok.txt", b"ok"), CraftedEntry::file(&rel, b"deep")]);
        let text = extract_failure(&zip_path, &dest);
        assert!(text.starts_with(&format!("Path \"{rel}\" in archive is too long for this system")), "{text}");
        assert!(text.ends_with("extraction aborted, nothing was written."), "{text}");
        assert!(!dest.exists(), "nothing was created, not even the destination");
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string()]);
        // The same archive with a folder entry that long is refused alike.
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file(&format!("{rel}/"), b"")]);
        assert!(extract_failure(&zip_path, &dest).contains("is too long"));
    }

    #[cfg(unix)]
    #[test]
    fn a_path_one_byte_under_the_limit_is_extracted_and_can_be_read_back_by_path() {
        let (tmp, dest, _o) = race_world();
        let rel = rel_of_len(PATH_LIMIT - real_len(&dest) - 2);
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file(&rel, b"deep")]);
        assert_eq!(extract(&zip_path, &dest).unwrap().file_count, 1);
        // (By handles: the destination's real path, with `/var` resolved, may be longer.)
        let folders = crate::safe_dir::parts(Path::new(&rel).parent().unwrap());
        let held = Dir::open_root(&dest).unwrap().open_path(&folders).unwrap();
        assert!(held.stat(Path::new(&rel).file_name().unwrap()).is_ok());
        // A symlink entry is never written, so its length is not a reason to refuse the archive.
        let long_link = CraftedEntry::file(&rel_of_len(PATH_LIMIT), b"target").unix(0o120777);
        let zip_path = write_crafted(tmp.path(), &[long_link, CraftedEntry::file("fine.txt", b"x")]);
        assert_eq!(extract(&zip_path, &dest).unwrap().skipped_symlinks.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn the_deepest_tree_the_limit_allows_is_extracted_cleaned_up_and_pruned_holding_few_handles() {
        let (tmp, dest, _o) = race_world();
        // The deepest the limit allows (about 470 levels on macOS), at most 480: the walk costs
        // the depth for every folder, so on Linux (limit 4096, about 2,040 levels) the test is not
        // shown at the deepest; it stops at 480 there too.
        let k = ((PATH_LIMIT - 1 - real_len(&dest) - 1 - "x.txt".len()) / 2).min(480);
        let deep = "a/".repeat(k) + "x.txt";
        assert!(safe_dir::resolved_path(&dest).join(&deep).as_os_str().len() < PATH_LIMIT);
        let mut bad = CraftedEntry::file("z.txt", b"zzzz");
        bad.crc ^= 1;
        let failing = write_crafted(tmp.path(), &[CraftedEntry::file(&deep, b"deep"), bad]);
        // The module counts this thread's open folder handles (nothing else's), so the bound is
        // exact: a handle per level would need `k` of them at once.
        crate::safe_dir::count_open_dirs();
        // A failed run removes the whole destination, however deep.
        extract_failure(&failing, &dest);
        assert!(!dest.exists());
        // A good run, then the prune scans and removes through the same handle.
        let good = write_crafted(tmp.path(), &[CraftedEntry::file(&deep, b"deep")]);
        let summary = extract(&good, &dest).unwrap();
        let pruned = crate::commands::sync_flow::prune_extras_in(&summary.root, &std::collections::BTreeSet::new(), &std::collections::BTreeSet::new()).unwrap();
        assert_eq!(pruned, 1);
        assert!(k >= 400, "the test means a deep tree: {k}");
        assert!(crate::safe_dir::most_open_dirs() <= 8);
    }

    #[cfg(unix)]
    #[test]
    fn race_the_delete_of_a_renamed_file_swapped_at_the_delete_itself_removes_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(outside.join("x.txt"), b"victim").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered"), CraftedEntry::file("z.txt", b"z")]);
        let calls = std::cell::Cell::new(0);
        let probe = |_: &Path, _: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 { Err(std::io::Error::other("injected")) } else { Ok(()) }
        };
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = once("remove_file", { let f = sub.join("x.txt"); move |shown| shown == f }, move || {
            swap_for_link(&sub, &o);
        });
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert_eq!(fs::read(outside.join("x.txt")).unwrap(), b"victim");
    }

    #[cfg(unix)]
    #[test]
    fn race_the_delete_of_a_temp_file_swapped_at_the_delete_itself_removes_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(outside.join(temp_name()), b"planted").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered")]);
        let probe = |_: &Path, _: &Path| Err(std::io::Error::other("injected"));
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = once("remove_file", { let s = sub.clone(); move |shown| shown.parent() == Some(s.as_path()) }, move || {
            swap_for_link(&sub, &o);
        });
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert_eq!(fs::read(outside.join(temp_name())).unwrap(), b"planted");
    }

    #[cfg(unix)]
    #[test]
    fn race_the_removal_of_a_created_folder_swapped_at_the_removal_itself_removes_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(outside.join("deep")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("newdir/deep/x.txt", b"x")]);
        let probe = |_: &Path, _: &Path| Err(std::io::Error::other("injected"));
        let (newdir, o) = (dest.join("newdir"), outside.clone());
        let _hook = once("remove_dir", { let d = dest.join("newdir/deep"); move |shown| shown == d }, move || {
            swap_for_link(&newdir, &o);
        });
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert!(outside.join("deep").is_dir(), "the empty folder outside was not removed");
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_another_real_folder_before_the_cleanup_leaves_the_users_files_and_says_so() {
        let (tmp, dest, _o) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::create_dir_all(dest.join("other")).unwrap();
        fs::write(dest.join("other/x.txt"), b"the user's original").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered"), CraftedEntry::file("z.txt", b"z")]);
        let calls = std::cell::Cell::new(0);
        let probe = |_: &Path, _: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                fs::rename(dest.join("sub"), dest.join("sub.moved")).unwrap();
                fs::rename(dest.join("other"), dest.join("sub")).unwrap();
                return Err(std::io::Error::other("injected"));
            }
            Ok(())
        };
        let text = format!("{:#}", extract_with(&zip_path, &dest, &probe).unwrap_err());
        assert_eq!(fs::read(dest.join("sub/x.txt")).unwrap(), b"the user's original");
        assert!(text.contains("injected") && text.contains("left in place, because it is no longer the file this run made"), "{text}");
        assert!(text.contains(&dest.join("sub/x.txt").display().to_string()), "{text}");
        assert!(!dest.join("z.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_temp_name_taken_by_another_file_in_a_swapped_folder_is_left_and_named() {
        let (tmp, dest, _o) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::create_dir_all(dest.join("other")).unwrap();
        fs::write(dest.join("other").join(temp_name()), b"somebody else's").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered")]);
        let probe = |_: &Path, _: &Path| {
            fs::rename(dest.join("sub"), dest.join("sub.moved")).unwrap();
            fs::rename(dest.join("other"), dest.join("sub")).unwrap();
            Err(std::io::Error::other("injected"))
        };
        let text = format!("{:#}", extract_with(&zip_path, &dest, &probe).unwrap_err());
        assert_eq!(fs::read(dest.join("sub").join(temp_name())).unwrap(), b"somebody else's");
        assert!(text.contains("left in place") && text.contains(&temp_name()), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn after_a_swap_at_the_temps_creation_only_that_temp_stays_and_only_in_the_folder_moved_aside() {
        // Documented (task 170 fix pass 1, item 2): the temp is created in the folder that was held;
        // the cleanup opens the folders again from the root, finds a link and skips it, so the temp
        // stays in the moved-aside folder. Nothing outside is touched.
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered")]);
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = once("create_file", { let s = sub.clone(); move |shown| shown.parent() == Some(s.as_path()) }, move || {
            swap_for_link(&sub, &o);
        });
        extract(&zip_path, &dest).unwrap_err();
        assert_eq!(dir_listing(&dest.join("sub.moved")), vec![temp_name()]);
        assert_eq!(dir_listing(&outside), vec!["keep.txt".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn the_extraction_hands_back_the_held_destination_and_a_swapped_name_does_not_redirect_the_prune() {
        let tmp = tempfile::tempdir().unwrap();
        let o = tmp.path().join("o");
        fs::create_dir_all(o.join("other/deep")).unwrap();
        fs::write(o.join("other/a.txt"), b"a").unwrap();
        fs::write(o.join("other/deep/b.txt"), b"b").unwrap();
        fs::create_dir_all(o.join("proj")).unwrap();
        fs::write(o.join("proj/stale.txt"), b"s").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("delivered.txt", b"d")]);
        let summary = extract(&zip_path, &o.join("proj")).unwrap();
        // After extract returned: a program that can write in `-o` gives the name to a sibling.
        fs::rename(o.join("proj"), o.join("proj.x")).unwrap();
        fs::rename(o.join("other"), o.join("proj")).unwrap();
        let pruned = crate::commands::sync_flow::prune_extras_in(&summary.root, &summary.written, &summary.written_ids).unwrap();
        assert_eq!(pruned, 1, "only what was in the destination that was extracted into");
        assert!(o.join("proj/a.txt").exists() && o.join("proj/deep/b.txt").exists(), "the sibling is untouched");
        assert!(!o.join("proj.x/stale.txt").exists() && o.join("proj.x/delivered.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn extract_slice_reads_the_bytes_it_is_given_never_the_file_at_the_path_it_names() {
        let tmp = tempfile::tempdir().unwrap();
        let real = write_crafted(tmp.path(), &[CraftedEntry::file("from_bytes.txt", b"mine")]);
        let other = tmp.path().join("other");
        fs::create_dir_all(&other).unwrap();
        let other_zip = write_crafted(&other, &[CraftedEntry::file("evil.txt", b"theirs")]);
        let bytes = fs::read(&real).unwrap();
        // The name the receive saved the archive under is swapped for a link to another zip first.
        fs::remove_file(&real).unwrap();
        std::os::unix::fs::symlink(&other_zip, &real).unwrap();
        let dest = tmp.path().join("out");
        let summary = extract_slice(&bytes, &real, &dest).unwrap();
        assert_eq!(dir_listing(&dest), vec!["from_bytes.txt".to_string()]);
        assert_eq!(summary.file_count, 1);
        assert!(other_zip.exists());
        // A damaged archive is named by the path it was given.
        let text = format!("{:#}", extract_slice(b"not a zip", &real, &tmp.path().join("o2")).unwrap_err());
        assert!(text.contains("is not a valid zip archive") && text.contains("crafted.zip"), "{text}");
    }

    /// Make a FIFO at `path`. rustix has `mkfifoat` only off Apple, so the `mkfifo` command is used.
    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_in_the_destination_is_neither_opened_blocking_nor_hashed_nor_pruned() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        make_fifo(&dest.join("pipe"));
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("a.txt", b"a")]);
        let summary = extract(&zip_path, &dest).unwrap();
        // Would hang without O_NONBLOCK: nobody ever opens the other end of the pipe.
        let pruned = crate::commands::sync_flow::prune_extras_in(&summary.root, &summary.written, &summary.written_ids).unwrap();
        assert_eq!(pruned, 0, "not a regular file: it is not listed, so it is not an extra");
        assert!(fs::symlink_metadata(dest.join("pipe")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_with_a_writer_attached_does_not_fail_the_prune() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();
        make_fifo(&dest.join("pipe"));
        // Held open for reading and writing, so a read of it would fail with EAGAIN.
        let _held = fs::OpenOptions::new().read(true).write(true).open(dest.join("pipe")).unwrap();
        fs::write(dest.join("stale.txt"), b"s").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("a.txt", b"a")]);
        let summary = extract(&zip_path, &dest).unwrap();
        let pruned = crate::commands::sync_flow::prune_extras_in(&summary.root, &summary.written, &summary.written_ids).unwrap();
        assert_eq!(pruned, 1, "the stale file goes; the pipe is left alone");
        assert!(dest.join("pipe").exists() && !dest.join("stale.txt").exists());
    }

    /// A hook that runs `act` on the `nth` `stat` of `path`. For a target the first is the
    /// previous-mode read of pass 2 and the second is the cleanup's check that the file is the one
    /// this run made, just before it is removed; for a temp the first is that check.
    #[cfg(unix)]
    fn at_the_cleanups_check(path: PathBuf, nth: u32, mut act: impl FnMut() + 'static) -> crate::safe_dir::RaceGuard {
        let mut seen = 0;
        crate::safe_dir::on_race(move |op, shown| {
            if op == "stat" && shown == path {
                seen += 1;
                if seen == nth {
                    act();
                }
            }
            Ok(())
        })
    }

    #[cfg(unix)]
    #[test]
    fn race_the_delete_of_a_renamed_file_swapped_at_the_cleanups_identity_check_removes_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(outside.join("x.txt"), b"victim").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered"), CraftedEntry::file("z.txt", b"z")]);
        let calls = std::cell::Cell::new(0);
        let probe = |_: &Path, _: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 { Err(std::io::Error::other("injected")) } else { Ok(()) }
        };
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = at_the_cleanups_check(sub.join("x.txt"), 2, move || {
            swap_for_link(&sub, &o);
        });
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert_eq!(fs::read(outside.join("x.txt")).unwrap(), b"victim");
    }

    #[cfg(unix)]
    #[test]
    fn race_the_delete_of_a_temp_swapped_at_the_cleanups_identity_check_removes_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(outside.join(temp_name()), b"planted").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered")]);
        let probe = |_: &Path, _: &Path| Err(std::io::Error::other("injected"));
        let (sub, o) = (dest.join("sub"), outside.clone());
        let _hook = at_the_cleanups_check(sub.join(temp_name()), 1, move || {
            swap_for_link(&sub, &o);
        });
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert_eq!(fs::read(outside.join(temp_name())).unwrap(), b"planted");
    }

    #[cfg(unix)]
    #[test]
    fn a_path_is_measured_where_the_system_resolves_it_so_what_extracts_can_be_inspected_and_received_again() {
        // `-o` behind a short link to a long folder: the given path is short, the real one is not.
        let (tmp, _dest, _o) = race_world();
        let long_real = tmp.path().join("r".repeat(200));
        fs::create_dir_all(&long_real).unwrap();
        let short = tmp.path().join("s");
        std::os::unix::fs::symlink(&long_real, &short).unwrap();
        let dest = short.join("out");
        assert!(dest.as_os_str().len() + 600 < PATH_LIMIT);
        // Too long once resolved, though its given length is well under the limit.
        let too_long = rel_of_len(PATH_LIMIT - real_len(&dest) - 1);
        assert!(dest.join(&too_long).as_os_str().len() < PATH_LIMIT);
        let zip = write_crafted(tmp.path(), &[CraftedEntry::file(&too_long, b"deep")]);
        let text = extract_failure(&zip, &dest);
        assert!(text.contains("is too long for this system") && text.contains("nothing was written"), "{text}");
        assert!(!long_real.join("out").exists());
        // One byte under: extracted, inspectable by path, and a second receive works.
        let fits = rel_of_len(PATH_LIMIT - real_len(&dest) - 2);
        let zip = write_crafted(tmp.path(), &[CraftedEntry::file(&fits, b"deep")]);
        assert_eq!(extract(&zip, &dest).unwrap().file_count, 1);
        assert!(fs::symlink_metadata(dest.join(&fits)).is_ok(), "inspectable by path");
        assert_eq!(extract(&zip, &dest).unwrap().file_count, 1, "received again into the same folder");
    }

    #[cfg(unix)]
    #[test]
    fn clear_lists_each_folder_once_and_its_work_follows_the_number_of_entries() {
        let (_t, root, _o) = world_for_clear();
        let n = 300;
        for i in 0..n {
            fs::create_dir_all(root.join(format!("d{i:04}/inner"))).unwrap();
            fs::write(root.join(format!("d{i:04}/f.txt")), b"x").unwrap();
        }
        let dir = Dir::open_root(&root).unwrap();
        let lists = std::rc::Rc::new(std::cell::RefCell::new(std::collections::HashMap::<PathBuf, usize>::new()));
        let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let (seen, counted) = (lists.clone(), calls.clone());
        let _guard = crate::safe_dir::on_race(move |op, shown| {
            counted.set(counted.get() + 1);
            if op == "list" {
                *seen.borrow_mut().entry(shown.to_path_buf()).or_default() += 1;
            }
            Ok(())
        });
        dir.clear().unwrap();
        assert!(dir.list().unwrap().is_empty());
        assert_eq!(lists.borrow().len(), 2 * n + 1, "every folder was listed: the root, each d*, each d*/inner");
        assert!(lists.borrow().values().all(|&c| c == 1 || c == 2), "no folder is listed again and again");
        assert_eq!(lists.borrow().values().filter(|&&c| c == 2).count(), 1, "only the root, by the check above");
        assert!(calls.get() < 20 * n);
    }

    #[cfg(unix)]
    fn world_for_clear() -> (tempfile::TempDir, PathBuf, PathBuf) {
        race_world()
    }

    #[cfg(unix)]
    #[test]
    fn a_destination_the_run_made_is_not_removed_when_a_file_of_the_users_was_left_in_it() {
        let (tmp, dest, _o) = race_world();
        let other = tmp.path().join("other");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("x.txt"), b"the user's original").unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("sub/x.txt", b"delivered"), CraftedEntry::file("z.txt", b"z")]);
        let calls = std::cell::Cell::new(0);
        let probe = |_: &Path, _: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                fs::rename(dest.join("sub"), dest.join("sub.moved")).unwrap();
                fs::rename(&other, dest.join("sub")).unwrap();
                return Err(std::io::Error::other("injected"));
            }
            Ok(())
        };
        let err = extract_with(&zip_path, &dest, &probe).unwrap_err();
        // What `get` prints is the error's top message plus its own sentence about the kept archive:
        // one line that says what failed, then what was left and why; the cause stays below it.
        let shown = format!("{err}\nThe received archive was kept at \"x.zip\"");
        let first = shown.lines().next().unwrap();
        assert!(first.starts_with(&format!("cannot write \"{}\"", dest.join("z.txt").display())), "{first}");
        assert!(first.contains(" — left in place, because it is no longer the file this run made: "), "{first}");
        assert!(first.ends_with(&dest.join("sub/x.txt").display().to_string()), "{first}");
        let all = format!("{err:#}");
        assert!(all.ends_with(": injected"), "{all}");
        assert_eq!(all.matches("cannot write").count(), 1, "the failure is said once: {all}");
        assert_eq!(all.matches("injected").count(), 1, "the cause is said once: {all}");
        assert_eq!(fs::read(dest.join("sub/x.txt")).unwrap(), b"the user's original", "the destination and the user's file are still there");
    }

    #[cfg(unix)]
    #[test]
    fn race_the_removal_of_a_created_folder_swapped_after_the_check_that_it_is_a_folder_removes_nothing_outside() {
        let (tmp, dest, outside) = race_world();
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(outside.join("deep")).unwrap();
        let zip_path = write_crafted(tmp.path(), &[CraftedEntry::file("newdir/deep/x.txt", b"x")]);
        let probe = |_: &Path, _: &Path| Err(std::io::Error::other("injected"));
        let (newdir, o) = (dest.join("newdir"), outside.clone());
        // The `stat` that checks `deep` is a folder, just before it is removed from the held `newdir`.
        let _hook = once("stat", { let d = dest.join("newdir/deep"); move |shown| shown == d }, move || {
            swap_for_link(&newdir, &o);
        });
        extract_with(&zip_path, &dest, &probe).unwrap_err();
        assert!(outside.join("deep").is_dir(), "the empty folder outside was not removed");
    }

    // ---- Task 238 (zip 2 -> 9): what a received archive may hold, pinned at the library boundary ----

    /// Extract `bytes` as a received archive into `<tmp>/out`; the outcome and what the temp folder holds.
    fn extract_crafted_bytes(bytes: Vec<u8>) -> (Result<ExtractSummary>, tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        let result = extract_slice(&bytes, Path::new("received.zip"), &dest);
        (result, tmp, dest)
    }

    /// The offset of the first central directory record's signature.
    fn central_start(bytes: &[u8]) -> usize {
        bytes.windows(4).position(|w| w == 0x02014b50u32.to_le_bytes()).unwrap()
    }

    #[test]
    fn names_that_zip_9_folds_or_accepts_are_still_refused_with_nothing_written() {
        // zip 9's own `enclosed_name` drops a leading `/` and folds `a/../b`; this crate's rule does not.
        for name in [
            "/abs.txt", "/", "\\abs.txt", "a\\b.txt", "a/b\\", "C:/x.txt", "C:x.txt", "./a.txt", "a/./b.txt", "a//b.txt", "a/../b.txt",
            "../b.txt", "..", ".", "a/..", "NUL", "con.txt", "sub/AUX.txt", "COM1", "lpt9.log", "CONIN$", "nul/", "a\0b.txt", "tab\there.txt",
            "a:b.txt", "a<b", "q?", "dot.", "space ",
        ] {
            let (result, tmp, dest) = extract_crafted_bytes(crafted_archive(&[CraftedEntry::file("ok.txt", b"fine"), CraftedEntry::file(name, b"x")]));
            let text = format!("{:#}", result.err().unwrap_or_else(|| panic!("{name:?} was accepted")));
            assert!(text.starts_with("Unsafe path "), "{name:?}: {text}");
            assert!(text.ends_with("extraction aborted, nothing was written."), "{name:?}: {text}");
            assert!(!dest.exists(), "{name:?}: no destination may be created");
            assert!(dir_listing(tmp.path()).is_empty(), "{name:?}: nothing outside either");
        }
    }

    #[test]
    fn enclosed_name_is_zip_2s_rule_not_zip_9s() {
        assert_eq!(enclosed_name("a/b.txt"), Some(PathBuf::from("a/b.txt")));
        assert_eq!(enclosed_name("a/"), Some(PathBuf::from("a/")));
        assert_eq!(enclosed_name("./a"), Some(PathBuf::from("./a")), "a `.` stays; the per-component check refuses it");
        assert_eq!(enclosed_name("a/../b"), Some(PathBuf::from("a/../b")), "not folded into `b`");
        assert_eq!(enclosed_name("/abs"), None, "zip 9 would answer `abs`");
        assert_eq!(enclosed_name("../b"), None);
        assert_eq!(enclosed_name("a/../../b"), None);
        assert_eq!(enclosed_name("a\0b"), None);
        assert_eq!(enclosed_name(""), Some(PathBuf::new()));
    }

    #[test]
    fn a_damaged_local_header_anywhere_refuses_the_archive_as_not_valid_writing_nothing() {
        let mut bytes = crafted_archive(&[CraftedEntry::file("ok.txt", b"fine"), CraftedEntry::file("two.txt", b"second")]);
        let second = bytes.windows(4).enumerate().filter(|(_, w)| *w == 0x04034b50u32.to_le_bytes()).nth(1).unwrap().0;
        bytes[second..second + 4].copy_from_slice(&[0, 0, 0, 0]);
        let (result, tmp, dest) = extract_crafted_bytes(bytes);
        let text = format!("{:#}", result.err().unwrap_or_else(|| panic!("accepted")));
        assert!(text.starts_with("\"received.zip\" is not a valid zip archive"), "{text}");
        assert!(!dest.exists());
        assert!(dir_listing(tmp.path()).is_empty());
    }

    #[test]
    fn a_truncated_archive_and_garbage_are_refused_as_not_valid() {
        let whole = crafted_archive(&[CraftedEntry::file("a.txt", b"fine"), CraftedEntry::file("b.txt", b"also")]);
        for cut in [0, 3, 30, whole.len() / 2, whole.len() - 22, whole.len() - 1] {
            let (result, tmp, dest) = extract_crafted_bytes(whole[..cut].to_vec());
            let text = format!("{:#}", result.err().unwrap_or_else(|| panic!("cut at {cut} was accepted")));
            assert!(text.starts_with("\"received.zip\" is not a valid zip archive"), "cut at {cut}: {text}");
            assert!(!dest.exists() && dir_listing(tmp.path()).is_empty(), "cut at {cut}");
        }
        let (result, _tmp, dest) = extract_crafted_bytes(b"this is not a zip archive at all, only text".to_vec());
        assert!(format!("{:#}", result.err().unwrap()).starts_with("\"received.zip\" is not a valid zip archive"));
        assert!(!dest.exists());
    }

    #[test]
    fn data_after_the_end_of_the_archive_is_pinned() {
        let mut bytes = crafted_archive(&[CraftedEntry::file("a.txt", b"fine")]);
        bytes.extend_from_slice(b"trailing bytes after the end record");
        let (result, _tmp, dest) = extract_crafted_bytes(bytes);
        // Pinned from zip 2: trailing bytes after the end record are tolerated (a comment-length mismatch).
        let summary = result.expect("trailing data is tolerated, as it was with zip 2");
        assert_eq!(summary.file_count, 1);
        assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"fine");
    }

    #[test]
    fn an_entry_with_a_method_this_build_cannot_read_stops_the_run_and_leaves_nothing() {
        for method in [12u16 /* bzip2 */, 14 /* lzma */, 93 /* zstd */, 99 /* aes */, 1234] {
            let mut bytes = crafted_archive(&[CraftedEntry::file("first.txt", b"one"), CraftedEntry::file("second.txt", b"two")]);
            let cd = central_start(&bytes);
            // The first record is left as is; the second entry's local and central method fields change.
            let second_local = bytes.windows(4).enumerate().filter(|(_, w)| *w == 0x04034b50u32.to_le_bytes()).nth(1).unwrap().0;
            let second_central = cd + bytes[cd..].windows(4).enumerate().filter(|(_, w)| *w == 0x02014b50u32.to_le_bytes()).nth(1).unwrap().0;
            bytes[second_local + 8..second_local + 10].copy_from_slice(&method.to_le_bytes());
            bytes[second_central + 10..second_central + 12].copy_from_slice(&method.to_le_bytes());
            let (result, tmp, dest) = extract_crafted_bytes(bytes);
            let text = format!("{:#}", result.err().unwrap_or_else(|| panic!("method {method} was accepted")));
            assert!(!text.is_empty());
            assert!(!dest.exists(), "method {method}: the destination this run made is removed: {text}");
            assert!(dir_listing(tmp.path()).is_empty(), "method {method}");
        }
    }

    #[test]
    fn a_declared_size_that_lies_is_refused_or_ignored_as_it_was_and_never_leaves_files() {
        // (central record field offset, declared value, is the entry refused). Field 20 is the compressed
        // size, 24 the uncompressed size. A stored entry's data is read by its compressed size and checked
        // against the CRC, so any lie there is refused. A larger uncompressed size than the data is not a
        // limit anyone can exceed. Task 238 (zip 9): an uncompressed size SMALLER than the data is now
        // refused too (zip 2 wrote the whole entry); stricter, so no archive that extracted before is
        // refused for anything but understating its own size.
        for (field, size, refused) in [
            (20usize, 4u32, true),
            (24, 4, true),
            (20, 0x7fff_0000, true),
            (24, 0x7fff_0000, false),
            (20, 0xffff_ffff, true),
            (24, 0xffff_ffff, false),
        ] {
            let mut bytes = crafted_archive(&[CraftedEntry::file("a.txt", b"fine and more content here")]);
            let cd = central_start(&bytes);
            bytes[cd + field..cd + field + 4].copy_from_slice(&size.to_le_bytes());
            let (result, tmp, dest) = extract_crafted_bytes(bytes);
            if refused {
                assert!(result.is_err(), "field {field} = {size:#x} was accepted");
                assert!(!dest.exists(), "field {field} = {size:#x}");
                assert!(dir_listing(tmp.path()).is_empty(), "field {field} = {size:#x}");
            } else {
                result.unwrap_or_else(|e| panic!("field {field} = {size:#x}: {e:#}"));
                assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"fine and more content here");
            }
        }
    }

    #[test]
    fn a_zip64_entry_and_a_deflated_entry_extract_with_their_bytes_and_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("z64.zip");
        {
            let mut zip = ZipWriter::new(BufWriter::new(File::create(&zip_path).unwrap()));
            let big = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated).unix_permissions(0o640).large_file(true);
            zip.start_file("big.bin", big).unwrap();
            zip.write_all(&noise(5000, 7)).unwrap();
            zip.add_directory("d/", SimpleFileOptions::default().unix_permissions(0o755).large_file(true)).unwrap();
            zip.start_file("d/small.txt", SimpleFileOptions::default().compression_method(CompressionMethod::Stored)).unwrap();
            zip.write_all(b"small").unwrap();
            zip.finish().unwrap();
        }
        let dest = tmp.path().join("out");
        let summary = extract(&zip_path, &dest).unwrap();
        assert_eq!(summary.file_count, 2);
        assert_eq!(fs::read(dest.join("big.bin")).unwrap(), noise(5000, 7));
        assert_eq!(fs::read(dest.join("d/small.txt")).unwrap(), b"small");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(dest.join("big.bin")).unwrap().permissions().mode() & 0o777, 0o640);
        }
    }

    #[test]
    fn two_entries_whose_bytes_differ_but_decode_to_one_name_are_refused_writing_nothing() {
        // Task 238: zip 9 keys entries by raw bytes, so `caf\xc3\xa9.txt` (UTF-8) and `caf\x82.txt`
        // (code page 437) are two entries that both decode to `café.txt`; they must not share a path.
        let raws: [&[u8]; 2] = [b"caf\xc3\xa9.txt", b"caf\x82.txt"];
        let mut bytes = crafted_archive(&[CraftedEntry::file(&"p".repeat(raws[0].len()), b"first"), CraftedEntry::file(&"q".repeat(raws[1].len()), b"second")]);
        let locals: Vec<usize> = bytes.windows(4).enumerate().filter(|(_, w)| *w == 0x04034b50u32.to_le_bytes()).map(|(i, _)| i).collect();
        let cd = central_start(&bytes);
        let centrals: Vec<usize> = bytes[cd..].windows(4).enumerate().filter(|(_, w)| *w == 0x02014b50u32.to_le_bytes()).map(|(i, _)| cd + i).collect();
        for k in 0..2 {
            bytes[locals[k] + 30..locals[k] + 30 + raws[k].len()].copy_from_slice(raws[k]);
            bytes[centrals[k] + 46..centrals[k] + 46 + raws[k].len()].copy_from_slice(raws[k]);
        }
        let (result, tmp, dest) = extract_crafted_bytes(bytes);
        let text = format!("{:#}", result.err().unwrap_or_else(|| panic!("accepted")));
        assert!(text.starts_with("Conflicting entries "), "{text}");
        assert!(text.ends_with("extraction aborted, nothing was written."), "{text}");
        assert!(!dest.exists());
        assert!(dir_listing(tmp.path()).is_empty());
    }

    #[test]
    fn two_entries_with_the_same_name_write_one_file_the_last_one_wins() {
        // Pinned from zip 2, unchanged by zip 9: the archive's name index keeps the later entry.
        let (result, _tmp, dest) =
            extract_crafted_bytes(crafted_archive(&[CraftedEntry::file("same.txt", b"first"), CraftedEntry::file("same.txt", b"second")]));
        let summary = result.unwrap();
        assert_eq!(summary.file_count, 1);
        assert_eq!(fs::read(dest.join("same.txt")).unwrap(), b"second");
    }

    /// An archive of one entry whose name is exactly `name_bytes`, with general purpose bit 11 set or not.
    fn crafted_with_raw_name(name_bytes: &[u8], flagged: bool) -> Vec<u8> {
        let placeholder = "p".repeat(name_bytes.len());
        let mut raw = crafted_archive(&[CraftedEntry::file(&placeholder, b"x")]);
        let local = 30;
        raw[local..local + name_bytes.len()].copy_from_slice(name_bytes);
        let cd = central_start(&raw);
        raw[cd + 46..cd + 46 + name_bytes.len()].copy_from_slice(name_bytes);
        if flagged {
            raw[6 + 1] |= 0x08;
            raw[cd + 8 + 1] |= 0x08;
        }
        raw
    }

    #[test]
    fn a_names_text_comes_from_utf8_when_the_bytes_are_utf8_else_from_code_page_437() {
        // Task 238, a change from zip 2 that zip 9 does not allow to be kept: zip 2 read a name as UTF-8
        // only when general purpose bit 11 was set (otherwise code page 437, so `café` written by a tool
        // that leaves the bit off arrived as `caf├⌐`), and an invalid byte under the bit became U+FFFD.
        // Zip 9 reads valid UTF-8 as UTF-8 whatever the bit says, and anything else as code page 437.
        // Every decoded name goes through the same per-component check, so what is refused is unchanged.
        let cases: [(&[u8], bool, &str); 6] = [
            (b"caf\xc3\xa9.txt", false, "caf\u{e9}.txt"),
            (b"caf\xc3\xa9.txt", true, "caf\u{e9}.txt"),
            (b"bad\xff.txt", true, "bad\u{a0}.txt"),
            (b"bad\xff.txt", false, "bad\u{a0}.txt"),
            (b"x\xe2\x80\xaey.txt", false, "x\u{202e}y.txt"),
            (b"x\xe2\x80\xaey.txt", true, "x\u{202e}y.txt"),
        ];
        for (name_bytes, flagged, expected) in cases {
            let (result, _tmp, dest) = extract_crafted_bytes(crafted_with_raw_name(name_bytes, flagged));
            let summary = result.unwrap_or_else(|e| panic!("{name_bytes:?}: {e:#}"));
            assert_eq!(summary.written.iter().cloned().collect::<Vec<_>>(), vec![expected.to_string()], "{name_bytes:?} flagged {flagged}");
            assert!(dest.join(expected).is_file());
        }
    }
}
