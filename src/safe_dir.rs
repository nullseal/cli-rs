//! Task 170: folders held by handle, never by path.
//!
//! Tasks 159 and 164 check every path with `symlink_metadata` and then act on it
//! **by path**, so each call resolves every folder of the path again. A program
//! that can write inside the output folder can swap a checked folder for a
//! symlink between the check and the call, and the receive then creates,
//! overwrites, deletes or reads outside the output folder. This module is the
//! fix: a [`Dir`] is an open folder, and every operation takes **one name**
//! relative to that open folder (`openat`, `mkdirat`, `renameat`, `unlinkat`,
//! `fstatat`), never following a link. Walking `a/b/c` is opening `a` from the
//! root's handle, `b` from `a`'s, and so on; a symlink at any step is a
//! [`Refusal`] naming the path. Nothing below a root is ever resolved from the
//! root again.
//!
//! - **Unix:** a thin layer over `rustix::fs`; no `unsafe`.
//! - **Windows** (`safe_dir/windows.rs`, task 170 part C): folder handles and `NtCreateFile` relative
//!   to them; a reparse point (symlink, junction, mount point) at any step is the same [`Refusal`].
//!   All of the crate's production `unsafe` is there, one small function per system call. Compiled and
//!   reviewed on a Mac, **never run**.
//! - **Anything else:** the same interface over plain path-based `std::fs` (the behaviour of tasks
//!   159/164: checks, no handle, no race protection). No such target ships.
//!   Nothing in a public signature is a platform type.
//!
//! What is *not* held: the folders **above** a root. `-o` may itself be reached
//! through links (the user's choice); only what is below the root is held, and the
//! root's own last name is opened without following a link.
//!
//! Tests can install a closure that runs just before a system call
//! ([`on_race`]) to swap a folder at exactly that moment, with no threads or sleeps.

use std::ffi::{OsStr, OsString};
#[cfg(not(windows))]
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};

/// What a name is, looked at without following a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
    Link,
    /// A FIFO, socket, device. (Windows has no such entry in a folder: never made there.)
    #[cfg_attr(windows, allow(dead_code))]
    Other,
}

/// `fstatat` without following a link, reduced to what the callers need.
#[derive(Clone, Copy, Debug)]
pub struct Meta {
    pub kind: Kind,
    /// The plain permission bits (`0o777` mask); `None` where there are none.
    pub mode: Option<u32>,
    /// The identity of the entry; `None` where there is none.
    pub id: Option<FileId>,
}

/// What names a file for as long as it exists: `(form, volume, id)`. Unix: form 0, `(device,
/// inode)`. Windows: form 1 is `(volume serial, 64-bit file index)`, form 2 is `(volume serial,
/// 128-bit file id)` where the file system gives one. Identities of different forms are never equal.
pub type FileId = (u8, u64, u128);

/// Whether an entry with these attributes and this reparse tag (`None`: the tag could not be read)
/// is a link: a reparse point whose tag is a *name surrogate* (bit `0x2000_0000`: symlinks,
/// junctions, mount points, WSL links), which stands for another path. Any other reparse point (a
/// cloud placeholder, deduplication, compression, an app execution alias) is the entry itself.
/// An unreadable tag counts as a link, which is the safe side. Used by the Windows half; pure, so
/// the rule is tested on every platform.
#[cfg(any(windows, test))]
pub fn is_name_link(attributes: u32, tag: Option<u32>) -> bool {
    const REPARSE_POINT: u32 = 0x400;
    const NAME_SURROGATE: u32 = 0x2000_0000;
    attributes & REPARSE_POINT != 0 && tag.is_none_or(|t| t & NAME_SURROGATE != 0)
}

/// The length to pass for a rename request: the name starts at `at_name` and is `name_bytes` long;
/// a terminating NUL is counted, and the system refuses a request shorter than the whole
/// structure (`structure`), which a one-character name would otherwise be. Used by the Windows
/// half; pure, so the sums are tested on every platform.
#[cfg(any(windows, test))]
pub fn rename_len(at_name: usize, name_bytes: usize, structure: usize) -> usize {
    (at_name + name_bytes + 2).max(structure)
}

/// Whether `name` (UTF-16) can be handed to the Windows NT calls as one name: not empty, at most
/// 255 units, and without `\`, `/`, `:` (an alternate data stream) or NUL. The NT layer takes a
/// name exactly as it is, so nothing is trimmed or reinterpreted. Used by the Windows half; pure.
#[cfg(any(windows, test))]
pub fn plain_name(name: &[u16]) -> bool {
    let forbidden = |c: &u16| [0u16, u16::from(b'\\'), u16::from(b'/'), u16::from(b':')].contains(c);
    !name.is_empty() && name.len() <= 255 && !name.iter().any(forbidden)
}

/// A step found a symlink (or, where a folder is needed, something that is not
/// one). Carried inside an [`io::Error`]; read it back with [`refusal`].
#[derive(Debug)]
pub struct Refusal {
    /// The path as shown to the user (the root as given, then the names below it).
    pub path: PathBuf,
    /// A symlink; otherwise something that is not a folder where a folder is needed.
    pub link: bool,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = if self.link { "a symlink" } else { "not a folder" };
        write!(f, "\"{}\" is {what}", crate::transfer::engine::escape_path(&self.path))
    }
}

impl std::error::Error for Refusal {}

/// The [`Refusal`] inside an error of this module, if it is one.
pub fn refusal(e: &io::Error) -> Option<&Refusal> {
    e.get_ref()?.downcast_ref::<Refusal>()
}

fn refuse(path: PathBuf, link: bool) -> io::Error {
    io::Error::other(Refusal { path, link })
}

/// The components of a relative path as names (the path is already validated:
/// plain names only).
pub fn parts(rel: &Path) -> Vec<&OsStr> {
    rel.components().map(Component::as_os_str).collect()
}

/// The real path of `path` (every link resolved), for measuring it against the platform's
/// path limit: the longest existing part is resolved, the names below it that do not exist yet
/// are added as they are. Where nothing can be resolved the path is returned as given.
#[cfg(unix)]
pub fn resolved_path(path: &Path) -> PathBuf {
    let found = path.ancestors().find_map(|above| {
        let probe = if above.as_os_str().is_empty() { Path::new(".") } else { above };
        std::fs::canonicalize(probe).ok().map(|real| real.join(path.strip_prefix(above).unwrap_or(path)))
    });
    found.unwrap_or(path.to_path_buf())
}

/// The longest path the platform takes, plus one (`PATH_MAX`, which counts the final NUL):
/// 4096 on Linux, 1024 on macOS and the BSDs. Unix only: the non-Unix fallback has no limit of ours.
#[cfg(target_os = "linux")]
pub const PATH_LIMIT: usize = 4096;
#[cfg(all(unix, not(target_os = "linux")))]
pub const PATH_LIMIT: usize = 1024;

/// `name` must be exactly one plain name: no separator, no `.`/`..`, not empty.
fn single(name: &OsStr) -> io::Result<()> {
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(n)), None) if n == name => Ok(()),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "not a single plain name")),
    }
}

/// `path` as the folder that holds it and its own name.
fn split_parent(path: &Path) -> io::Result<(PathBuf, OsString)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no folder name"))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    Ok((parent.to_path_buf(), name.to_os_string()))
}

// ── test seam ─────────────────────────────────────────────────────────────────

#[cfg(test)]
type RaceHook = Box<dyn FnMut(&str, &Path) -> io::Result<()>>;

#[cfg(test)]
thread_local! {
    static RACE: std::cell::RefCell<Option<RaceHook>> = const { std::cell::RefCell::new(None) };
}

/// Removes the hook when dropped.
#[cfg(test)]
pub struct RaceGuard;

#[cfg(test)]
impl Drop for RaceGuard {
    fn drop(&mut self) {
        RACE.with(|r| *r.borrow_mut() = None);
    }
}

/// Test seam: run `hook(operation, path)` just before each system call of this
/// thread (`open_dir`, `make_dir`, `create_file`, `open_file`, `rename`,
/// `remove_file`, `remove_dir`, `stat`, `list`), with the path as shown to the user. The hook
/// may swap a folder for a symlink at that moment; an `Err` it returns is the
/// operation's error. It must not call into this module itself.
#[cfg(test)]
pub fn on_race(hook: impl FnMut(&str, &Path) -> io::Result<()> + 'static) -> RaceGuard {
    RACE.with(|r| *r.borrow_mut() = Some(Box::new(hook)));
    RaceGuard
}

/// Test seam for callers outside this module: run the hook of this thread, as if `operation`
/// were about to happen on `path` (a point between two calls that has no call of its own).
#[cfg(test)]
pub fn fire(operation: &str, path: &Path) -> io::Result<()> {
    race(operation, path)
}

/// Test helper: a link at `link` to the folder `target` (a test makes one to swap a folder for
/// it): a symlink on Unix, a junction on Windows (which, unlike a symlink, needs no privilege).
#[cfg(test)]
pub fn test_link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let out = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(
            out.status.success(),
            "mklink /J failed: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Runs the hook of this thread, if a test installed one; in a release build it does nothing.
fn race(operation: &str, path: &Path) -> io::Result<()> {
    hook(operation, path)
}

/// Nothing to do: what [`race`] is in a release build, and in a test with no hook installed.
fn no_hook(_operation: &str, _path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(not(test))]
use no_hook as hook;
#[cfg(test)]
use run_hook as hook;

#[cfg(test)]
fn run_hook(operation: &str, path: &Path) -> io::Result<()> {
    let taken = RACE.with(|r| r.borrow_mut().take());
    let Some(mut installed) = taken else { return no_hook(operation, path) };
    let outcome = installed(operation, path);
    // Put it back unless the hook was replaced or cleared while it ran.
    RACE.with(|r| {
        let mut slot = r.borrow_mut();
        if slot.is_none() {
            *slot = Some(installed);
        }
    });
    outcome
}

// ── Unix: handles ─────────────────────────────────────────────────────────────

#[cfg(unix)]
mod sys {
    use super::*;
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, CWD};
    use rustix::io::Errno;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStringExt;

    const DIR_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

    fn os(e: Errno) -> io::Error {
        io::Error::from(e)
    }

    fn is_link(st: &Stat) -> bool {
        FileType::from_raw_mode(st.st_mode as _) == FileType::Symlink
    }

    /// An open folder. Operations take one name relative to it.
    #[derive(Debug)]
    pub struct Dir {
        fd: OwnedFd,
        shown: PathBuf,
    }

    // (open now, most open at once) of this thread's folder handles; tests only.
    #[cfg(test)]
    thread_local! {
        static LIVE: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    }

    #[cfg(test)]
    impl Drop for Dir {
        fn drop(&mut self) {
            LIVE.with(|l| l.set((l.get().0 - 1, l.get().1)));
        }
    }

    /// Start counting: the most folder handles of this thread open at once from now on.
    #[cfg(test)]
    pub fn count_open_dirs() {
        LIVE.with(|l| l.set((l.get().0, l.get().0)));
    }

    /// The most folder handles of this thread that were open at once since [`count_open_dirs`].
    #[cfg(test)]
    pub fn most_open_dirs() -> usize {
        LIVE.with(|l| l.get().1)
    }

    /// `(device, inode)` of an open file, by `fstat` on the descriptor: what [`Dir::stat`] says of
    /// its name while the name still leads to it.
    pub fn file_id(file: &File) -> Option<FileId> {
        rustix::fs::fstat(file).ok().map(|st| (0, st.st_dev as u64, st.st_ino as u128))
    }

    /// A root folder, with what is needed to remove it again if this run made it.
    pub struct Root {
        /// The root, held open.
        pub dir: Dir,
        /// Whether this call made the folder (it did not exist).
        pub created: bool,
        parent: Dir,
        name: OsString,
    }

    fn open_following(path: &Path) -> io::Result<Dir> {
        rustix::fs::openat(CWD, path, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
            .map(|fd| Dir::new(fd, path.to_path_buf()))
            .map_err(os)
    }

    impl Root {
        /// Open `path` as a root, making it (and the missing folders above it) if it
        /// does not exist. The missing folders above are made the ordinary way; the
        /// last name is made with `mkdirat` and opened without following a link, so
        /// a link swapped in at that name is a [`Refusal`], never a way out.
        pub fn create(path: &Path) -> io::Result<Root> {
            let (parent_path, name) = split_parent(path)?;
            // Above the root: the user's own choice of where `-o` is.
            std::fs::create_dir_all(&parent_path)?;
            let parent = open_following(&parent_path)?;
            let created = match parent.make_dir(&name) {
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                Err(e) => return Err(e),
            };
            let mut dir = parent.open_dir(&name)?;
            dir.shown = path.to_path_buf();
            Ok(Root { dir, created, parent, name })
        }

        /// Empty the root through its handle (nothing is followed), then remove its
        /// name from the folder that held it. If that name no longer leads to this
        /// folder (it was swapped for a link, say) nothing outside is touched.
        pub fn remove_all(&self) -> io::Result<()> {
            self.dir.clear()?;
            self.parent.remove_dir(&self.name)
        }
    }

    impl Dir {
        fn new(fd: OwnedFd, shown: PathBuf) -> Dir {
            #[cfg(test)]
            LIVE.with(|l| {
                let now = l.get().0 + 1;
                l.set((now, l.get().1.max(now)));
            });
            Dir { fd, shown }
        }

        /// Open `path`, which must exist, as a root. The folders above it are reached
        /// the ordinary way (the user's choice); the last name is **not** followed:
        /// a symlink there is a [`Refusal`].
        #[cfg(test)]
        pub fn open_root(path: &Path) -> io::Result<Dir> {
            let (parent, name) = split_parent(path)?;
            let mut dir = open_following(&parent)?.open_dir(&name)?;
            dir.shown = path.to_path_buf();
            Ok(dir)
        }

        /// The path as shown to the user.
        pub fn shown(&self) -> &Path {
            &self.shown
        }

        /// The same folder, shown under `shown` in messages (the handle is not touched: nothing
        /// is looked up by this path).
        pub fn with_shown(mut self, shown: PathBuf) -> Dir {
            self.shown = shown;
            self
        }

        /// Another handle to the same folder.
        pub fn try_clone(&self) -> io::Result<Dir> {
            self.fd.try_clone().map(|fd| Dir::new(fd, self.shown.clone()))
        }

        /// The device and inode of this folder, by `fstat` on the handle.
        pub fn id(&self) -> io::Result<FileId> {
            race("id", &self.shown)?;
            rustix::fs::fstat(&self.fd).map(|st| (0, st.st_dev as u64, st.st_ino as u128)).map_err(os)
        }

        /// Open the folder above this one, from this handle (`..`, which is never a link), and
        /// accept it only if it is the folder the walk came down from: `came_from` is its device
        /// and inode, taken with [`Dir::id`] on the way down. Anything else (this folder was
        /// moved elsewhere meanwhile) is an error that stops the walk. This is the only place
        /// `..` is used; every other operation takes one plain name.
        pub fn open_parent(&self, came_from: FileId) -> io::Result<Dir> {
            let above = self.shown.parent().map(Path::to_path_buf).unwrap_or_default();
            race("open_parent", &above)?;
            rustix::fs::openat(&self.fd, "..", DIR_FLAGS, Mode::empty())
                .map(|fd| Dir::new(fd, above))
                .map_err(os)
                .and_then(|parent| {
                    parent.id().and_then(|id| {
                        if id == came_from {
                            Ok(parent)
                        } else {
                            Err(io::Error::other(format!(
                                "\"{}\" is no longer inside the folder it was entered from",
                                crate::transfer::engine::escape_path(&self.shown)
                            )))
                        }
                    })
                })
        }

        /// Open the child folder `name`, never following a link.
        pub fn open_dir(&self, name: &OsStr) -> io::Result<Dir> {
            single(name)?;
            let shown = self.shown.join(name);
            race("open_dir", &shown)?;
            match rustix::fs::openat(&self.fd, name, DIR_FLAGS, Mode::empty()) {
                Ok(fd) => Ok(Dir::new(fd, shown)),
                // ELOOP is a link; ENOTDIR may be a link too (some systems), or a file.
                Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => {
                    let link = e == Errno::LOOP
                        || rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| is_link(&st));
                    Err(refuse(shown, link))
                }
                Err(e) => Err(os(e)),
            }
        }

        /// Make the child folder `name` (`AlreadyExists` if something is there).
        pub fn make_dir(&self, name: &OsStr) -> io::Result<()> {
            single(name)?;
            race("make_dir", &self.shown.join(name))?;
            rustix::fs::mkdirat(&self.fd, name, Mode::from_raw_mode(0o777)).map_err(os)
        }

        /// Create the file `name` exclusively, never following a link and never
        /// touching anything that exists (`AlreadyExists`). `private` makes it `0o600`.
        pub fn create_file(&self, name: &OsStr, private: bool) -> io::Result<File> {
            single(name)?;
            race("create_file", &self.shown.join(name))?;
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mode = Mode::from_raw_mode(if private { 0o600 } else { 0o666 });
            rustix::fs::openat(&self.fd, name, flags, mode).map(File::from).map_err(os)
        }

        /// Open the file `name` for reading, never following a link.
        pub fn open_file(&self, name: &OsStr) -> io::Result<File> {
            single(name)?;
            let shown = self.shown.join(name);
            race("open_file", &shown)?;
            match rustix::fs::openat(&self.fd, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => Ok(File::from(fd)),
                Err(e) if e == Errno::LOOP => Err(refuse(shown, true)),
                Err(e) => Err(os(e)),
            }
        }

        /// Rename `from` (in this folder) to `to` (in `to_dir`), replacing what is at `to`.
        pub fn rename(&self, from: &OsStr, to_dir: &Dir, to: &OsStr) -> io::Result<()> {
            single(from)?;
            single(to)?;
            race("rename", &self.shown.join(from))?;
            rustix::fs::renameat(&self.fd, from, &to_dir.fd, to).map_err(os)
        }

        /// Remove the file or link `name` (a link itself, never its target).
        pub fn remove_file(&self, name: &OsStr) -> io::Result<()> {
            single(name)?;
            race("remove_file", &self.shown.join(name))?;
            rustix::fs::unlinkat(&self.fd, name, AtFlags::empty()).map_err(os)
        }

        /// Remove the empty folder `name`.
        pub fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
            single(name)?;
            race("remove_dir", &self.shown.join(name))?;
            rustix::fs::unlinkat(&self.fd, name, AtFlags::REMOVEDIR).map_err(os)
        }

        /// What `name` is, without following a link.
        pub fn stat(&self, name: &OsStr) -> io::Result<Meta> {
            single(name)?;
            race("stat", &self.shown.join(name))?;
            rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
                .map(|st| {
                    let kind = match FileType::from_raw_mode(st.st_mode as _) {
                        FileType::RegularFile => Kind::File,
                        FileType::Directory => Kind::Folder,
                        FileType::Symlink => Kind::Link,
                        _ => Kind::Other,
                    };
                    Meta { kind, mode: Some(st.st_mode as u32 & 0o777), id: Some((0, st.st_dev as u64, st.st_ino as u128)) }
                })
                .map_err(os)
        }

        /// The names in this folder (not `.` or `..`), in no particular order.
        pub fn list(&self) -> io::Result<Vec<OsString>> {
            race("list", &self.shown)?;
            rustix::fs::Dir::read_from(&self.fd)
                .map_err(os)
                .and_then(|dir| {
                    dir.map(|entry| entry.map(|e| e.file_name().to_bytes().to_vec()).map_err(os)).collect::<io::Result<Vec<_>>>()
                })
                .map(|names| {
                    names.into_iter().filter(|n| n != b"." && n != b"..").map(OsString::from_vec).collect()
                })
        }
    }
}

// ── Windows: folder handles (src/safe_dir/windows.rs, task 170 part C) ────────

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

// ── anything else: today's path-based behaviour (no such target ships) ────────

#[cfg(not(any(unix, windows)))]
mod sys {
    use super::*;
    use std::fs;

    fn kind_of(meta: &fs::Metadata) -> Kind {
        let t = meta.file_type();
        if t.is_symlink() {
            Kind::Link
        } else if t.is_dir() {
            Kind::Folder
        } else if t.is_file() {
            Kind::File
        } else {
            Kind::Other
        }
    }

    /// No identity here.
    pub fn file_id(_file: &File) -> Option<FileId> {
        None
    }

    /// A folder, by path (no handle).
    #[derive(Debug)]
    pub struct Dir {
        shown: PathBuf,
    }

    /// A root folder.
    pub struct Root {
        pub dir: Dir,
        pub created: bool,
    }

    impl Root {
        pub fn create(path: &Path) -> io::Result<Root> {
            let (parent_path, _) = split_parent(path)?;
            fs::create_dir_all(&parent_path)?;
            let created = match fs::create_dir(path) {
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                Err(e) => return Err(e),
            };
            let dir = Dir::open_root(path)?;
            Ok(Root { dir, created })
        }

        pub fn remove_all(&self) -> io::Result<()> {
            fs::remove_dir_all(&self.dir.shown)
        }
    }

    impl Dir {
        pub fn open_root(path: &Path) -> io::Result<Dir> {
            let meta = fs::symlink_metadata(path)?;
            match kind_of(&meta) {
                Kind::Folder => Ok(Dir { shown: path.to_path_buf() }),
                Kind::Link => Err(refuse(path.to_path_buf(), true)),
                _ => Err(refuse(path.to_path_buf(), false)),
            }
        }

        pub fn shown(&self) -> &Path {
            &self.shown
        }

        pub fn with_shown(mut self, shown: PathBuf) -> Dir {
            self.shown = shown;
            self
        }

        pub fn try_clone(&self) -> io::Result<Dir> {
            Ok(Dir { shown: self.shown.clone() })
        }

        /// No identity by handle here: every folder is the same one.
        pub fn id(&self) -> io::Result<FileId> {
            race("id", &self.shown)?;
            Ok((0, 0))
        }

        /// The folder above, by path (this fallback holds no handle).
        pub fn open_parent(&self, _came_from: FileId) -> io::Result<Dir> {
            let above = self.shown.parent().map(Path::to_path_buf).unwrap_or_default();
            race("open_parent", &above)?;
            Ok(Dir { shown: above })
        }

        pub fn open_dir(&self, name: &OsStr) -> io::Result<Dir> {
            single(name)?;
            let shown = self.shown.join(name);
            race("open_dir", &shown)?;
            match kind_of(&fs::symlink_metadata(&shown)?) {
                Kind::Folder => Ok(Dir { shown }),
                Kind::Link => Err(refuse(shown, true)),
                _ => Err(refuse(shown, false)),
            }
        }

        pub fn make_dir(&self, name: &OsStr) -> io::Result<()> {
            single(name)?;
            let shown = self.shown.join(name);
            race("make_dir", &shown)?;
            fs::create_dir(shown)
        }

        pub fn create_file(&self, name: &OsStr, private: bool) -> io::Result<File> {
            single(name)?;
            let shown = self.shown.join(name);
            race("create_file", &shown)?;
            let _ = private;
            fs::OpenOptions::new().write(true).create_new(true).open(shown)
        }

        pub fn open_file(&self, name: &OsStr) -> io::Result<File> {
            single(name)?;
            let shown = self.shown.join(name);
            race("open_file", &shown)?;
            File::open(shown)
        }

        pub fn rename(&self, from: &OsStr, to_dir: &Dir, to: &OsStr) -> io::Result<()> {
            single(from)?;
            single(to)?;
            race("rename", &self.shown.join(from))?;
            fs::rename(self.shown.join(from), to_dir.shown.join(to))
        }

        pub fn remove_file(&self, name: &OsStr) -> io::Result<()> {
            single(name)?;
            let shown = self.shown.join(name);
            race("remove_file", &shown)?;
            fs::remove_file(shown)
        }

        pub fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
            single(name)?;
            let shown = self.shown.join(name);
            race("remove_dir", &shown)?;
            fs::remove_dir(shown)
        }

        pub fn stat(&self, name: &OsStr) -> io::Result<Meta> {
            single(name)?;
            let shown = self.shown.join(name);
            race("stat", &shown)?;
            let meta = fs::symlink_metadata(shown)?;
            Ok(Meta { kind: kind_of(&meta), mode: None, id: None })
        }

        pub fn list(&self) -> io::Result<Vec<OsString>> {
            race("list", &self.shown)?;
            fs::read_dir(&self.shown)?.map(|e| e.map(|e| e.file_name())).collect()
        }
    }
}

pub use sys::{file_id, Dir, Root};
#[cfg(all(test, unix))]
pub use sys::{count_open_dirs, most_open_dirs};

// Walking relative paths, the same on every platform.
impl Dir {
    /// Remove everything in this folder, folders included, through handles:
    /// a link is removed itself, never followed.
    #[cfg(any(unix, windows))]
    pub fn clear(&self) -> io::Result<()> {
        // Not recursive, one folder handle at a time, and no walk from the root: the folder
        // being emptied is held (`cur`) and its names are listed once and kept on a stack.
        // Going into a subfolder opens it from `cur` and notes the identity of `cur`; coming
        // back is one step up (`..` on Unix, the held folder above on Windows), accepted only
        // if it is the folder that was noted (`open_parent`). The work is linear in the number
        // of entries and in the depth.
        self.try_clone().and_then(|cur| self.clear_from(cur))
    }

    /// [`Dir::clear`], starting from `cur`, another handle to this folder.
    #[cfg(any(unix, windows))]
    fn clear_from(&self, mut cur: Dir) -> io::Result<()> {
        // Per level: the names still to deal with, and (below the root) the folder's name
        // and the identity of the folder it was entered from.
        let mut todo: Vec<(Vec<OsString>, Option<(OsString, FileId)>)> = vec![(cur.list()?, None)];
        while let Some((level, entered)) = todo.last_mut() {
            match level.pop() {
                Some(name) if cur.stat(&name)?.kind == Kind::Folder => {
                    let came_from = cur.id()?;
                    let child = cur.open_dir(&name)?;
                    todo.push((child.list()?, Some((name, came_from))));
                    cur = child;
                }
                Some(name) => cur.remove_file(&name)?,
                None => {
                    let entered = entered.take();
                    todo.pop();
                    if let Some((name, came_from)) = entered {
                        cur = cur.open_parent(came_from)?;
                        cur.remove_dir(&name)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Open the folder at the relative path `names` below this one, one name at a
    /// time, never following a link. No names: another handle to this folder.
    pub fn open_path<S: AsRef<OsStr>>(&self, names: &[S]) -> io::Result<Dir> {
        names.iter().fold(self.try_clone(), |dir, name| dir.and_then(|d| d.open_dir(name.as_ref())))
    }

    /// Like [`Dir::open_path`], making the folders that are missing (`mkdirat`, then
    /// opened without following a link). The relative path of every folder this
    /// call made is pushed on `created`, outermost first.
    pub fn ensure_path<S: AsRef<OsStr>>(&self, names: &[S], created: &mut Vec<PathBuf>) -> io::Result<Dir> {
        let mut rel = PathBuf::new();
        names.iter().fold(self.try_clone(), |dir, name| {
            rel.push(name.as_ref());
            dir.and_then(|d| d.ensure_dir(name.as_ref(), &rel, created))
        })
    }

    /// Open the child folder `name`, making it if it is missing (`rel` is its path below
    /// the folder the walk started from, recorded on `created` when this call made it).
    fn ensure_dir(&self, name: &OsStr, rel: &Path, created: &mut Vec<PathBuf>) -> io::Result<Dir> {
        match self.open_dir(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match self.make_dir(name) {
                    Ok(()) => created.push(rel.to_path_buf()),
                    // Someone made it meanwhile: open what is there (still without following).
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
                self.open_dir(name)
            }
            other => other,
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::rc::Rc;

    fn n(s: &str) -> &OsStr {
        OsStr::new(s)
    }

    fn sorted(mut v: Vec<OsString>) -> Vec<String> {
        v.sort();
        v.into_iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    /// A root folder `base/root` and a sibling `base/outside` holding `secret.txt`.
    fn world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"precious").unwrap();
        (tmp, root, outside)
    }

    fn is_link_refusal(e: &io::Error) -> bool {
        refusal(e).is_some_and(|r| r.link)
    }

    #[test]
    fn a_name_must_be_one_plain_name() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        for bad in ["", ".", "..", "a/b", "/abs", "a/", "./a"] {
            let e = dir.open_dir(n(bad)).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
            assert!(dir.make_dir(n(bad)).is_err() && dir.stat(n(bad)).is_err());
            assert!(dir.create_file(n(bad), false).is_err() && dir.open_file(n(bad)).is_err());
            assert!(dir.remove_file(n(bad)).is_err() && dir.remove_dir(n(bad)).is_err());
            assert!(dir.rename(n(bad), &dir, n("x")).is_err() && dir.rename(n("x"), &dir, n(bad)).is_err());
        }
        assert!(dir.open_dir(n("a\0b")).is_err(), "a NUL byte is an error, not a panic");
    }

    #[test]
    fn a_root_is_opened_without_following_its_last_name_but_through_the_folders_above() {
        let (tmp, root, outside) = world();
        let shown = Dir::open_root(&root).unwrap();
        assert_eq!(shown.shown(), root);
        assert_eq!(Dir::open_root(&tmp.path().join("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
        assert_eq!(Dir::open_root(&tmp.path().join("missing/below")).err().unwrap().kind(), io::ErrorKind::NotFound);
        // The last name is a link: refused.
        symlink(&outside, tmp.path().join("link")).unwrap();
        let e = Dir::open_root(&tmp.path().join("link")).err().unwrap();
        assert!(is_link_refusal(&e), "{e}");
        // A file is not a folder.
        fs::write(tmp.path().join("file"), b"x").unwrap();
        let e = Dir::open_root(&tmp.path().join("file")).err().unwrap();
        assert!(refusal(&e).is_some_and(|r| !r.link), "{e}");
        assert!(e.to_string().ends_with("is not a folder"), "{e}");
        // A folder above the root may be a link (the user's choice): it is followed.
        symlink(tmp.path(), tmp.path().join("via")).unwrap();
        assert!(Dir::open_root(&tmp.path().join("via/root")).is_ok());
        // A path with no folder name, and a bare relative name.
        assert_eq!(Dir::open_root(Path::new("/")).err().unwrap().kind(), io::ErrorKind::InvalidInput);
        assert!(Dir::open_root(Path::new("definitely-not-here-170")).is_err());
    }

    #[test]
    fn create_makes_the_root_and_the_folders_above_it_and_says_whether_it_did() {
        let (tmp, root, outside) = world();
        let deep = tmp.path().join("a/b/c");
        let made = Root::create(&deep).unwrap();
        assert!(made.created && deep.is_dir());
        assert_eq!(made.dir.shown(), deep);
        let again = Root::create(&deep).unwrap();
        assert!(!again.created, "it existed");
        assert!(!Root::create(&root).unwrap().created);
        // A link at the last name is refused, never made a way out.
        symlink(&outside, tmp.path().join("link")).unwrap();
        assert!(is_link_refusal(&Root::create(&tmp.path().join("link")).err().unwrap()));
        // A file where the folder goes; a file above it; no folder name.
        fs::write(tmp.path().join("file"), b"x").unwrap();
        assert!(Root::create(&tmp.path().join("file")).is_err());
        assert!(Root::create(&tmp.path().join("file/inside")).is_err());
        assert_eq!(Root::create(Path::new("/")).err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn remove_all_empties_the_root_through_its_handle_and_never_follows_a_link() {
        let (tmp, _root, outside) = world();
        let path = tmp.path().join("made");
        let made = Root::create(&path).unwrap();
        fs::create_dir_all(path.join("sub/deep")).unwrap();
        fs::write(path.join("sub/deep/f.txt"), b"f").unwrap();
        fs::write(path.join("top.txt"), b"t").unwrap();
        symlink(&outside, path.join("sub/link")).unwrap();
        made.remove_all().unwrap();
        assert!(!path.exists());
        assert!(outside.join("secret.txt").exists(), "a link inside is removed, never followed");
    }

    #[test]
    fn remove_all_after_the_root_was_swapped_for_a_link_touches_nothing_outside() {
        let (tmp, _root, outside) = world();
        let path = tmp.path().join("made");
        let made = Root::create(&path).unwrap();
        fs::write(path.join("mine.txt"), b"m").unwrap();
        // The attacker moves the folder away and puts a link to the outside folder in its place.
        fs::rename(&path, tmp.path().join("moved")).unwrap();
        symlink(&outside, &path).unwrap();
        assert!(made.remove_all().is_err(), "the name is a link now: rmdir refuses it");
        assert!(outside.join("secret.txt").exists());
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
        assert!(!tmp.path().join("moved/mine.txt").exists(), "the held folder was emptied, not the outside one");
    }

    #[test]
    fn open_dir_never_follows_a_link_and_tells_a_link_from_a_file() {
        let (tmp, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::create_dir(root.join("real")).unwrap();
        symlink(&outside, root.join("live")).unwrap();
        symlink(tmp.path().join("nowhere"), root.join("dangling")).unwrap();
        fs::write(root.join("file"), b"x").unwrap();
        assert_eq!(dir.open_dir(n("real")).unwrap().shown(), root.join("real"));
        for link in ["live", "dangling"] {
            let e = dir.open_dir(n(link)).err().unwrap();
            let r = refusal(&e).unwrap();
            assert!(r.link && r.path == root.join(link), "{link}: {e}");
            assert!(e.to_string().contains(&format!("{link}\" is a symlink")), "{e}");
        }
        let e = dir.open_dir(n("file")).err().unwrap();
        assert!(refusal(&e).is_some_and(|r| !r.link), "{e}");
        assert_eq!(dir.open_dir(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
        assert!(refusal(&io::Error::from(io::ErrorKind::NotFound)).is_none());
    }

    #[test]
    fn a_file_is_created_exclusively_and_never_through_a_link() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        let mut f = dir.create_file(n("new.txt"), false).unwrap();
        f.write_all(b"one").unwrap();
        assert_eq!(fs::read(root.join("new.txt")).unwrap(), b"one");
        assert_eq!(dir.create_file(n("new.txt"), false).err().unwrap().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(root.join("new.txt")).unwrap(), b"one", "untouched");
        symlink(outside.join("secret.txt"), root.join("live")).unwrap();
        symlink(outside.join("fresh.txt"), root.join("dangling")).unwrap();
        for link in ["live", "dangling"] {
            assert!(dir.create_file(n(link), false).is_err(), "{link}");
        }
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"precious");
        assert!(!outside.join("fresh.txt").exists());
        let private = dir.create_file(n("private.txt"), true).unwrap();
        assert_eq!(private.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let plain = dir.create_file(n("plain.txt"), false).unwrap();
        assert_ne!(plain.metadata().unwrap().permissions().mode() & 0o044, 0, "the umask decides: group/other may read");
    }

    #[test]
    fn a_file_is_opened_for_reading_without_following_a_link() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        let mut text = String::new();
        dir.open_file(n("a.txt")).unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "alpha");
        symlink(outside.join("secret.txt"), root.join("link")).unwrap();
        let e = dir.open_file(n("link")).err().unwrap();
        assert!(is_link_refusal(&e), "{e}");
        assert_eq!(dir.open_file(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn rename_moves_within_and_between_held_folders_and_replaces() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("a.tmp"), b"new").unwrap();
        fs::write(root.join("a.txt"), b"old").unwrap();
        dir.rename(n("a.tmp"), &dir, n("a.txt")).unwrap();
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"new");
        assert!(!root.join("a.tmp").exists());
        let sub = dir.open_dir(n("sub")).unwrap();
        dir.rename(n("a.txt"), &sub, n("b.txt")).unwrap();
        assert_eq!(fs::read(root.join("sub/b.txt")).unwrap(), b"new");
        assert_eq!(dir.rename(n("missing"), &dir, n("x")).err().unwrap().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn remove_takes_a_link_itself_and_a_folder_only_when_empty() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        dir.remove_file(n("f")).unwrap();
        symlink(outside.join("secret.txt"), root.join("link")).unwrap();
        dir.remove_file(n("link")).unwrap();
        assert!(outside.join("secret.txt").exists(), "the link went, not its target");
        fs::create_dir_all(root.join("full/inner")).unwrap();
        assert!(dir.remove_dir(n("full")).is_err());
        assert!(dir.remove_file(n("full")).is_err(), "a folder is not a file");
        dir.remove_dir(n("full")).unwrap_err();
        dir.open_dir(n("full")).unwrap().remove_dir(n("inner")).unwrap();
        dir.remove_dir(n("full")).unwrap();
        assert_eq!(dir.remove_file(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn stat_says_what_a_name_is_without_following() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        fs::set_permissions(root.join("f"), fs::Permissions::from_mode(0o640)).unwrap();
        fs::create_dir(root.join("d")).unwrap();
        symlink(&outside, root.join("l")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(root.join("p")).unwrap();
        let f = dir.stat(n("f")).unwrap();
        assert_eq!((f.kind, f.mode), (Kind::File, Some(0o640)));
        assert_eq!(dir.stat(n("d")).unwrap().kind, Kind::Folder);
        assert_eq!(dir.stat(n("l")).unwrap().kind, Kind::Link);
        assert_eq!(dir.stat(n("p")).unwrap().kind, Kind::Other);
        assert_eq!(dir.stat(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn list_gives_every_name_but_dot_and_dotdot_and_can_be_repeated() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        assert!(dir.list().unwrap().is_empty());
        fs::write(root.join("b"), b"x").unwrap();
        fs::create_dir(root.join("a")).unwrap();
        fs::write(root.join(".hidden"), b"x").unwrap();
        assert_eq!(sorted(dir.list().unwrap()), vec![".hidden", "a", "b"]);
        assert_eq!(sorted(dir.list().unwrap()), vec![".hidden", "a", "b"], "a second listing starts over");
    }

    #[test]
    fn open_path_and_ensure_path_walk_one_name_at_a_time() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        let none: [&str; 0] = [];
        assert_eq!(dir.open_path(&none).unwrap().shown(), root);
        let mut created = Vec::new();
        let deep = dir.ensure_path(&["a", "b", "c"], &mut created).unwrap();
        assert_eq!(deep.shown(), root.join("a/b/c"));
        assert_eq!(created, vec![PathBuf::from("a"), PathBuf::from("a/b"), PathBuf::from("a/b/c")]);
        assert!(root.join("a/b/c").is_dir());
        // What exists is not made again and not recorded.
        created.clear();
        dir.ensure_path(&["a", "b", "d"], &mut created).unwrap();
        assert_eq!(created, vec![PathBuf::from("a/b/d")]);
        assert_eq!(dir.open_path(&["a", "b"]).unwrap().shown(), root.join("a/b"));
        assert_eq!(dir.open_path(&["a", "zzz"]).err().unwrap().kind(), io::ErrorKind::NotFound);
        assert_eq!(dir.ensure_path(&none, &mut created).unwrap().shown(), root);
        // A link in the middle is refused by both, nothing is made through it.
        symlink(&outside, root.join("a/link")).unwrap();
        assert!(is_link_refusal(&dir.open_path(&["a", "link", "x"]).err().unwrap()));
        assert!(is_link_refusal(&dir.ensure_path(&["a", "link", "x"], &mut created).err().unwrap()));
        assert!(!outside.join("x").exists());
        // A file in the way, and a folder that cannot be made.
        fs::write(root.join("file"), b"x").unwrap();
        assert!(dir.ensure_path(&["file", "x"], &mut created).is_err());
        fs::set_permissions(root.join("a/b"), fs::Permissions::from_mode(0o555)).unwrap();
        // Running as root ignores permission bits: then the folder is made.
        let privileged = fs::create_dir(root.join("a/b/probe")).is_ok();
        let denied = dir.ensure_path(&["a", "b", "new"], &mut created);
        fs::set_permissions(root.join("a/b"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(denied.is_ok(), privileged);
    }

    #[test]
    fn ensure_path_opens_what_somebody_made_meanwhile() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        let path = root.join("late");
        let seen = Rc::new(RefCell::new(0));
        let counter = seen.clone();
        let _guard = on_race(move |op, shown| {
            if op == "make_dir" && shown.ends_with("late") {
                *counter.borrow_mut() += 1;
                fs::create_dir(&path).unwrap();
            }
            Ok(())
        });
        let mut created = Vec::new();
        let made = dir.ensure_path(&["late"], &mut created).unwrap();
        assert_eq!(*seen.borrow(), 1);
        assert_eq!(made.shown(), root.join("late"));
        assert!(created.is_empty(), "somebody else made it");
    }

    #[test]
    fn clear_removes_files_folders_and_links_without_following() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("a/b/f"), b"x").unwrap();
        fs::write(root.join("top"), b"x").unwrap();
        symlink(&outside, root.join("a/link")).unwrap();
        dir.clear().unwrap();
        assert!(dir.list().unwrap().is_empty());
        assert!(outside.join("secret.txt").exists());
        // A folder that cannot be emptied stops it with the error.
        fs::create_dir_all(root.join("locked/inner")).unwrap();
        fs::write(root.join("locked/inner/f"), b"x").unwrap();
        fs::set_permissions(root.join("locked/inner"), fs::Permissions::from_mode(0o555)).unwrap();
        let privileged = fs::write(root.join("locked/inner/probe"), b"").is_ok();
        let outcome = dir.clear();
        fs::set_permissions(root.join("locked/inner"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(outcome.is_ok(), privileged);
    }

    #[test]
    fn the_race_hook_runs_before_each_call_can_fail_it_and_clears_on_drop() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        let log = Rc::new(RefCell::new(Vec::<String>::new()));
        let sink = log.clone();
        {
            let _guard = on_race(move |op, path| {
                sink.borrow_mut().push(format!("{op} {}", path.file_name().unwrap().to_string_lossy()));
                if op == "remove_file" { Err(io::Error::other("injected")) } else { Ok(()) }
            });
            dir.stat(n("f")).unwrap();
            dir.open_file(n("f")).unwrap();
            assert_eq!(dir.remove_file(n("f")).err().unwrap().to_string(), "injected");
            assert!(root.join("f").exists(), "the failed call never reached the system");
            dir.list().unwrap();
            assert_eq!(log.borrow().as_slice(), ["stat f", "open_file f", "remove_file f", "list root"]);
        }
        dir.remove_file(n("f")).unwrap();
        assert_eq!(log.borrow().len(), 4, "the hook is gone with its guard");
    }

    #[test]
    fn a_hook_may_replace_itself_while_it_runs() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        let hits = Rc::new(RefCell::new(Vec::<&str>::new()));
        let (first, second) = (hits.clone(), hits.clone());
        let keep = Rc::new(RefCell::new(None));
        let holder = keep.clone();
        let _guard = on_race(move |_, _| {
            first.borrow_mut().push("first");
            let second = second.clone();
            // Installed from inside the hook: it replaces the running one for good.
            *holder.borrow_mut() = Some(on_race(move |_, _| {
                second.borrow_mut().push("second");
                Ok(())
            }));
            Ok(())
        });
        dir.stat(n("nothing")).ok();
        dir.stat(n("nothing")).ok();
        assert_eq!(hits.borrow().as_slice(), ["first", "second"], "the replacement is not put back over");
    }

    #[test]
    fn a_dir_can_be_cloned() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        let copy = dir.try_clone().unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        assert_eq!(sorted(copy.list().unwrap()), vec!["f"]);
    }

    #[test]
    fn a_root_cannot_be_made_in_a_folder_that_cannot_be_opened_or_written() {
        let (tmp, _root, _o) = world();
        // Running as root ignores permission bits: then both succeed.
        let unreadable = tmp.path().join("unreadable");
        fs::create_dir(&unreadable).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o311)).unwrap();
        let root_user = fs::read_dir(&unreadable).is_ok();
        assert_eq!(Root::create(&unreadable.join("x")).is_ok(), root_user, "no read permission: it cannot be opened");
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755)).unwrap();
        let readonly = tmp.path().join("readonly");
        fs::create_dir(&readonly).unwrap();
        fs::set_permissions(&readonly, fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(Root::create(&readonly.join("x")).is_ok(), root_user, "no write permission: the folder cannot be made");
        fs::set_permissions(&readonly, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn remove_all_fails_when_something_below_cannot_be_removed() {
        let (tmp, _root, _o) = world();
        let path = tmp.path().join("made");
        let made = Root::create(&path).unwrap();
        fs::create_dir_all(path.join("locked/inner")).unwrap();
        fs::set_permissions(path.join("locked"), fs::Permissions::from_mode(0o555)).unwrap();
        let root_user = fs::create_dir(path.join("locked/probe")).is_ok();
        let outcome = made.remove_all();
        fs::set_permissions(path.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(outcome.is_ok(), root_user);
    }

    #[test]
    fn every_operation_fails_with_what_the_hook_returns_before_it_reaches_the_system() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::create_dir(root.join("d")).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        let injected = |op: &'static str| {
            on_race(move |o, _| if o == op { Err(io::Error::other(format!("injected {op}"))) } else { Ok(()) })
        };
        let said = |r: io::Result<()>| r.err().map(|e| e.to_string());
        let calls: Vec<(&'static str, Box<dyn Fn() -> io::Result<()>>)> = vec![
            ("open_dir", Box::new(|| dir.open_dir(n("d")).map(|_| ()))),
            ("make_dir", Box::new(|| dir.make_dir(n("new")))),
            ("create_file", Box::new(|| dir.create_file(n("new"), false).map(|_| ()))),
            ("open_file", Box::new(|| dir.open_file(n("f")).map(|_| ()))),
            ("rename", Box::new(|| dir.rename(n("f"), &dir, n("g")))),
            ("remove_file", Box::new(|| dir.remove_file(n("f")))),
            ("remove_dir", Box::new(|| dir.remove_dir(n("d")))),
            ("stat", Box::new(|| dir.stat(n("f")).map(|_| ()))),
            ("list", Box::new(|| dir.list().map(|_| ()))),
            ("id", Box::new(|| dir.id().map(|_| ()))),
        ];
        for (op, call) in &calls {
            let _hook = injected(op);
            assert_eq!(said(call()), Some(format!("injected {op}")), "{op}");
        }
        assert!(root.join("f").exists() && root.join("d").exists() && !root.join("new").exists() && !root.join("g").exists());
        // Each step of `clear` is the hook's too.
        for op in ["list", "stat", "id", "open_dir", "remove_dir"] {
            let (_t, root, _o) = world();
            fs::create_dir_all(root.join("d/inner")).unwrap();
            let dir = Dir::open_root(&root).unwrap();
            let _hook = injected(op);
            assert_eq!(said(dir.clear()), Some(format!("injected {op}")), "{op}");
        }
    }

    #[test]
    fn clear_reports_a_subfolder_it_cannot_list() {
        let (_t, root, _o) = world();
        fs::create_dir_all(root.join("d/inner")).unwrap();
        let dir = Dir::open_root(&root).unwrap();
        let mut lists = 0;
        let _hook = on_race(move |op, _| {
            lists += usize::from(op == "list");
            if lists == 2 { Err(io::Error::other("injected second list")) } else { Ok(()) }
        });
        assert_eq!(dir.clear().err().unwrap().to_string(), "injected second list");
    }

    #[test]
    fn clear_reports_the_parent_it_cannot_open_again_after_emptying_what_is_inside() {
        let (_t, root, _o) = world();
        fs::create_dir_all(root.join("d/inner")).unwrap();
        let dir = Dir::open_root(&root).unwrap();
        let _hook = on_race(|op, _| if op == "open_parent" { Err(io::Error::other("injected step up")) } else { Ok(()) });
        assert_eq!(dir.clear().err().unwrap().to_string(), "injected step up");
        assert!(root.join("d/inner").is_dir());
    }

    #[test]
    fn the_identity_of_a_folder_and_the_step_up_that_only_the_folder_it_came_from_passes() {
        let (_t, root, _o) = world();
        fs::create_dir_all(root.join("a/b")).unwrap();
        let top = Dir::open_root(&root).unwrap();
        let a = top.open_dir(n("a")).unwrap();
        let b = a.open_dir(n("b")).unwrap();
        let meta = fs::metadata(&root).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(top.id().unwrap(), (0, meta.dev(), u128::from(meta.ino())));
        assert_ne!(top.id().unwrap(), a.id().unwrap());
        // From `b`, the parent is `a`: accepted with `a`'s identity, refused with any other.
        let up = b.open_parent(a.id().unwrap()).unwrap();
        assert_eq!(up.shown(), root.join("a"));
        assert_eq!(up.id().unwrap(), a.id().unwrap());
        let e = b.open_parent(top.id().unwrap()).err().unwrap();
        assert!(e.to_string().ends_with("is no longer inside the folder it was entered from"), "{e}");
        // The step up is a hook point of its own.
        let _hook = on_race(|op, _| if op == "open_parent" { Err(io::Error::other("injected")) } else { Ok(()) });
        assert_eq!(b.open_parent(a.id().unwrap()).err().unwrap().to_string(), "injected");
    }

    /// `root/a/b/c/f.txt`, `root/keep/k.txt`, `outside/secret.txt`; returns the three folders.
    fn step_up_world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (tmp, root, outside) = world();
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        fs::write(root.join("a/b/c/f.txt"), b"f").unwrap();
        fs::create_dir_all(root.join("keep")).unwrap();
        fs::write(root.join("keep/k.txt"), b"k").unwrap();
        (tmp, root, outside)
    }

    /// Run `act`, once, when the step up into `above` is about to happen. The walk takes the
    /// folders of a level in the order the filesystem lists them (unsorted, on purpose), so a
    /// test names the step by the folder it comes back into, never by "the first" or a count.
    /// Also returns whether it did: a test asserts that, so a path that never matches fails it.
    fn at_the_step_up_into(above: PathBuf, act: impl FnOnce() + 'static) -> (RaceGuard, Rc<Cell<bool>>) {
        let mut act = Some(act);
        let fired = Rc::new(Cell::new(false));
        let flag = fired.clone();
        let hook = on_race(move |op, path| {
            if op == "open_parent" && path == above {
                (act.take().unwrap())();
                flag.set(true);
            }
            Ok(())
        });
        (hook, fired)
    }

    /// The names in `dir` right now, sorted; none when it is gone.
    fn names_in(dir: &Path) -> Vec<String> {
        sorted(fs::read_dir(dir).into_iter().flatten().map(|e| e.unwrap().file_name()).collect())
    }

    /// The helper itself, in either order the filesystem lists a folder: it names what is there, sorted,
    /// and none for a folder that is gone (the walks above reach its names only when the folder is still full).
    #[test]
    fn names_in_lists_a_folders_names_sorted_and_none_for_a_missing_folder() {
        let (_t, root, _o) = step_up_world();
        fs::write(root.join("keep/a.txt"), b"a").unwrap();
        assert_eq!(names_in(&root.join("keep")), ["a.txt", "k.txt"]);
        assert_eq!(names_in(&root.join("gone")), Vec::<String>::new());
    }

    #[test]
    fn clear_stops_when_the_folder_it_leaves_was_moved_elsewhere_inside_the_root() {
        let (_t, root, _o) = step_up_world();
        let dir = Dir::open_root(&root).unwrap();
        // The folder it lands in is made at that moment: which of the root's two folders the walk
        // does first is up to the filesystem, so one that is there from the start may be gone.
        let (from, landing) = (root.join("a/b/c"), root.join("landing"));
        let (_hook, moved) = at_the_step_up_into(root.join("a/b"), {
            let landing = landing.clone();
            move || {
                fs::create_dir(&landing).unwrap();
                fs::write(landing.join("k.txt"), b"k").unwrap();
                fs::rename(&from, landing.join("c")).unwrap();
            }
        });
        let e = dir.clear().err().unwrap();
        assert!(moved.get(), "the planted move happened at the step up into a/b");
        assert!(e.to_string().ends_with("is no longer inside the folder it was entered from"), "{e}");
        assert_eq!(fs::read(landing.join("k.txt")).unwrap(), b"k", "nothing was deleted in the folder it landed in");
        assert!(root.join("a/b").is_dir() && landing.join("c").is_dir());
    }

    #[test]
    fn clear_stops_when_the_folder_it_leaves_was_moved_outside_the_root() {
        let (_t, root, outside) = step_up_world();
        let dir = Dir::open_root(&root).unwrap();
        let (from, to) = (root.join("a/b/c"), outside.join("c"));
        let (_hook, moved) = at_the_step_up_into(root.join("a/b"), move || fs::rename(&from, &to).unwrap());
        assert!(dir.clear().is_err());
        assert!(moved.get(), "the planted move happened at the step up into a/b");
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"precious");
        assert_eq!(sorted(fs::read_dir(&outside).unwrap().map(|e| e.unwrap().file_name()).collect()), vec!["c", "secret.txt"]);
    }

    #[test]
    fn clear_goes_on_through_the_folder_it_came_down_when_only_its_name_was_given_to_another_real_folder() {
        let (_t, root, _o) = step_up_world();
        let dir = Dir::open_root(&root).unwrap();
        let (b, keep) = (root.join("a/b"), root.join("keep"));
        // What the root's other folder holds when the planted move happens: it may or may not have
        // been done already, but nothing may happen to it after the stop.
        let then = Rc::new(RefCell::new(Vec::new()));
        let at_the_move = then.clone();
        let (_hook, moved) = at_the_step_up_into(root.join("a/b"), {
            let keep = keep.clone();
            move || {
                *at_the_move.borrow_mut() = names_in(&keep);
                fs::rename(&b, b.with_file_name("b.moved")).unwrap();
                fs::create_dir(&b).unwrap();
                fs::write(b.join("keep.txt"), b"mine").unwrap();
            }
        });
        // `c` is removed from the folder it was entered through; the new `b` is not empty, so
        // the name `b` cannot be removed: the walk stops there, and the user's file is intact.
        assert!(dir.clear().is_err());
        assert!(moved.get(), "the planted move happened at the step up into a/b");
        assert_eq!(fs::read(root.join("a/b/keep.txt")).unwrap(), b"mine");
        assert!(!root.join("a/b.moved/c").exists());
        assert_eq!(names_in(&keep), *then.borrow(), "the root's other folder was not touched after the stop");
    }

    #[test]
    fn clear_goes_on_through_the_folder_it_came_down_when_its_name_was_given_to_a_link() {
        let (_t, root, outside) = step_up_world();
        let dir = Dir::open_root(&root).unwrap();
        let (b, o) = (root.join("a/b"), outside.clone());
        let (_hook, moved) = at_the_step_up_into(root.join("a/b"), move || {
            fs::rename(&b, b.with_file_name("b.moved")).unwrap();
            symlink(&o, &b).unwrap();
        });
        assert!(dir.clear().is_err(), "the name `b` is a link now and cannot be removed as a folder");
        assert!(moved.get(), "the planted move happened at the step up into a/b");
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"precious");
        assert!(fs::symlink_metadata(root.join("a/b")).unwrap().file_type().is_symlink());
        assert!(!root.join("a/b.moved/c").exists());
    }

    /// `root/a/b/c` with a file in each, `root/keep/k.txt`, `outside/other/o.txt`; the walk of
    /// `a` below moves `a/b` (above the folder `c` it is in) out of the root at the step up from `c` into `b`.
    fn ancestor_world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (tmp, root, outside) = world();
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        for f in ["a/f.txt", "a/b/g.txt", "a/b/c/h.txt"] {
            fs::write(root.join(f), b"x").unwrap();
        }
        fs::create_dir_all(root.join("keep")).unwrap();
        fs::write(root.join("keep/k.txt"), b"k").unwrap();
        fs::create_dir_all(outside.join("other")).unwrap();
        fs::write(outside.join("other/o.txt"), b"o").unwrap();
        (tmp, root, outside)
    }

    /// Moves `root/a/b` out to `outside/b` at the step up from `c` into `b`, and back at the step
    /// up from `b` into `a` if `back`. Also returns what `root/keep` held at the first of those
    /// moments (the walk may or may not have done that folder by then).
    /// Also returns whether each move happened (out, back): a test asserts that, so a path that
    /// never matches fails it.
    fn move_the_ancestor(root: &Path, outside: &Path, back: bool) -> (RaceGuard, Rc<RefCell<Vec<String>>>, Rc<Cell<bool>>, Rc<Cell<bool>>) {
        let (home, away, keep) = (root.join("a/b"), outside.join("b"), root.join("keep"));
        let (into_b, into_a) = (root.join("a/b"), root.join("a"));
        let then = Rc::new(RefCell::new(Vec::new()));
        let at_the_move = then.clone();
        let (went, came) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let (went_flag, came_flag) = (went.clone(), came.clone());
        let hook = on_race(move |op, path| {
            if op == "open_parent" {
                if path == into_b {
                    *at_the_move.borrow_mut() = names_in(&keep);
                    fs::rename(&home, &away).unwrap();
                    went_flag.set(true);
                } else if back && path == into_a {
                    fs::rename(&away, &home).unwrap();
                    came_flag.set(true);
                }
            }
            Ok(())
        });
        (hook, then, went, came)
    }

    #[test]
    fn clear_finishes_inside_a_folder_it_came_down_through_that_was_moved_out_then_stops_at_the_step_up_to_the_root() {
        let (_t, root, outside) = ancestor_world();
        let dir = Dir::open_root(&root).unwrap();
        let (_hook, then, went, _came) = move_the_ancestor(&root, &outside, false);
        let e = dir.clear().err().unwrap();
        assert!(went.get(), "the folder was moved out at the step up into a/b");
        assert!(e.to_string().ends_with("is no longer inside the folder it was entered from"), "{e}");
        // Only what the walk came down through was emptied (in the moved folder); the sibling
        // beside it outside the root, and the root's other folder, are untouched.
        assert!(outside.join("b").is_dir() && !outside.join("b/c").exists() && !outside.join("b/g.txt").exists());
        assert_eq!(fs::read(outside.join("other/o.txt")).unwrap(), b"o");
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"precious");
        assert_eq!(names_in(&root.join("keep")), *then.borrow(), "the root's other folder was not touched after the stop");
    }

    #[test]
    fn clear_ends_ok_when_the_moved_folder_is_back_before_the_last_step_up() {
        let (_t, root, outside) = ancestor_world();
        let dir = Dir::open_root(&root).unwrap();
        let (_hook, _then, went, came) = move_the_ancestor(&root, &outside, true);
        dir.clear().unwrap();
        assert!(went.get() && came.get(), "the folder was moved out at the step up into a/b and back at the step up into a");
        assert!(dir.list().unwrap().is_empty(), "everything below the root went, nothing else");
        assert!(!outside.join("b").exists());
        assert_eq!(fs::read(outside.join("other/o.txt")).unwrap(), b"o");
    }

    /// `depth` folders `a/a/a/…` below `root`, each holding one file.
    fn chain(root: &Path, depth: usize) {
        let mut cur = Dir::open_root(root).unwrap();
        for i in 0..depth {
            cur = cur.ensure_path(&["a"], &mut Vec::new()).unwrap();
            drop(cur.create_file(n(&format!("f{i}")), false).unwrap());
        }
    }

    #[test]
    fn clear_takes_a_number_of_calls_that_follows_the_depth_not_its_square() {
        let calls_for = |depth: usize| {
            let (_t, root, _o) = world();
            chain(&root, depth);
            let dir = Dir::open_root(&root).unwrap();
            let counted = Rc::new(RefCell::new(0usize));
            let seen = counted.clone();
            let _hook = on_race(move |_, _| {
                *seen.borrow_mut() += 1;
                Ok(())
            });
            count_open_dirs();
            dir.clear().unwrap();
            assert!(dir.list().unwrap().is_empty());
            assert!(most_open_dirs() <= 4);
            let calls = *counted.borrow();
            calls
        };
        let (small, large) = (calls_for(220), calls_for(440));
        eprintln!("clear: {small} calls at depth 220, {large} at depth 440");
        assert!(small <= 12 * 220 && large <= 12 * 440, "{small} {large}");
        assert!(large * 10 <= small * 23, "doubling the depth must not much more than double the calls: {small} -> {large}");
    }

    #[test]
    fn ensure_path_reports_a_folder_that_cannot_be_opened_after_it_was_made() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        let mut opens = 0;
        let _hook = on_race(move |op, _| {
            opens += usize::from(op == "open_dir");
            if opens == 2 { Err(io::Error::other("injected second open")) } else { Ok(()) }
        });
        let mut created = Vec::new();
        let e = dir.ensure_path(&["fresh"], &mut created).err().unwrap();
        assert_eq!(e.to_string(), "injected second open");
        assert_eq!(created, vec![PathBuf::from("fresh")], "it was made before the open failed");
    }

    #[test]
    fn parts_gives_the_names_of_a_relative_path() {
        assert_eq!(parts(Path::new("a/b/c.txt")), vec![n("a"), n("b"), n("c.txt")]);
        assert!(parts(Path::new("")).is_empty());
    }

    #[test]
    fn a_path_is_resolved_through_links_and_the_names_that_do_not_exist_yet_are_kept() {
        let (tmp, root, _o) = world();
        let real = fs::canonicalize(&root).unwrap();
        symlink(&root, tmp.path().join("link")).unwrap();
        assert_eq!(resolved_path(&tmp.path().join("link")), real);
        assert_eq!(resolved_path(&tmp.path().join("link/not/yet")), real.join("not/yet"));
        assert_eq!(resolved_path(&root.join("a/b")), real.join("a/b"));
        // A relative path is resolved from the current folder; one that is `.`-only too.
        let here = fs::canonicalize(".").unwrap();
        assert_eq!(resolved_path(Path::new("not-here-170/x")), here.join("not-here-170/x"));
        assert_eq!(resolved_path(Path::new("")), here);
    }

    #[test]
    fn a_folder_can_be_shown_under_another_name_without_the_handle_changing() {
        let (_t, root, _o) = world();
        fs::write(root.join("f.txt"), b"x").unwrap();
        let dir = Dir::open_root(&root).unwrap().with_shown(PathBuf::from("/shown/as"));
        assert_eq!(dir.shown(), Path::new("/shown/as"));
        // Messages and hooks use the shown name; the system is still reached through the handle.
        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = seen.clone();
        let _hook = on_race(move |op, shown| {
            log.borrow_mut().push((op.to_string(), shown.to_path_buf()));
            Ok(())
        });
        assert!(dir.open_file(n("f.txt")).is_ok());
        assert_eq!(seen.borrow().as_slice(), [("open_file".to_string(), PathBuf::from("/shown/as/f.txt"))]);
    }

    #[test]
    fn the_identity_of_an_open_file_is_the_one_its_name_has() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        fs::write(root.join("g"), b"y").unwrap();
        let (f, g) = (dir.open_file(n("f")).unwrap(), dir.open_file(n("g")).unwrap());
        assert_eq!(file_id(&f), dir.stat(n("f")).unwrap().id);
        assert!(file_id(&f).is_some() && file_id(&f) != file_id(&g));
    }

    #[test]
    fn only_a_reparse_point_with_a_name_surrogate_tag_is_a_link() {
        const REPARSE: u32 = 0x400;
        const SYMLINK: u32 = 0xA000_000C;
        const JUNCTION: u32 = 0xA000_0003;
        const WSL_LINK: u32 = 0xA000_001D;
        const CLOUD: u32 = 0x9000_001A;
        const DEDUP: u32 = 0x8000_0013;
        for tag in [SYMLINK, JUNCTION, WSL_LINK] {
            assert!(is_name_link(REPARSE, Some(tag)), "{tag:#x}");
            assert!(is_name_link(REPARSE | 0x10, Some(tag)), "a folder link too");
        }
        for tag in [CLOUD, DEDUP, 0] {
            assert!(!is_name_link(REPARSE, Some(tag)), "{tag:#x} is the entry itself");
        }
        assert!(is_name_link(REPARSE, None), "an unreadable tag is a link");
        assert!(!is_name_link(0x20, Some(SYMLINK)), "no reparse attribute: not a link, whatever the tag");
        assert!(!is_name_link(0, None));
    }

    #[test]
    fn a_rename_request_is_never_shorter_than_its_structure() {
        // x64: the name starts at 20, the structure is 24 bytes.
        assert_eq!(rename_len(20, 2, 24), 24, "one character");
        assert_eq!(rename_len(20, 4, 24), 26);
        assert_eq!(rename_len(20, 510, 24), 532);
    }

    #[test]
    fn a_plain_name_is_one_nt_name_with_nothing_the_system_would_read_into_it() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        for good in ["a", "a.txt", ".hidden", "trailing.", "trailing ", "Ünï", "con", "a b"] {
            assert!(plain_name(&w(good)), "{good:?}");
        }
        for bad in ["", "a\\b", "a/b", "a:b", "x:stream", "nul\0"] {
            assert!(!plain_name(&w(bad)), "{bad:?}");
        }
        assert!(plain_name(&vec![u16::from(b'x'); 255]) && !plain_name(&vec![u16::from(b'x'); 256]));
    }

    #[test]
    fn the_longest_path_is_the_platforms_path_max() {
        assert_eq!(PATH_LIMIT, [4096usize, 1024][usize::from(!cfg!(target_os = "linux"))]);
    }

    #[test]
    fn the_handles_of_this_thread_are_counted_while_they_are_open() {
        let (_t, root, _o) = world();
        fs::create_dir_all(root.join("a/b")).unwrap();
        let dir = Dir::open_root(&root).unwrap();
        count_open_dirs();
        {
            let _a = dir.open_dir(n("a")).unwrap();
            let _b = dir.open_path(&["a", "b"]).unwrap();
            assert_eq!(most_open_dirs(), 4, "root, a, and a walk that holds a copy of the root and one step");
        }
        let _c = dir.try_clone().unwrap();
        assert_eq!(most_open_dirs(), 4, "the most so far, not the current");
        count_open_dirs();
        assert_eq!(most_open_dirs(), 2, "restarted from what is open now (root and the clone)");
    }
}
