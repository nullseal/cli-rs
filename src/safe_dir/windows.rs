//! The Windows half of `safe_dir` (task 170 part C): the same interface and the same guarantees as
//! the Unix half, over folder handles. **Written, compiled and reviewed on a Mac; never run.**
//!
//! A [`Dir`] is an open folder handle. Every operation takes **one name** and acts relative to that
//! handle (`NtCreateFile` with `RootDirectory` = the folder's handle, so the system never walks the
//! path from the root again); a *reparse point* (a symlink, a junction, a mount point: anything
//! with `FILE_ATTRIBUTE_REPARSE_POINT`) at any step is a [`Refusal`]. Children are opened with
//! `FILE_OPEN_REPARSE_POINT`, so a link is opened itself, never followed, and is refused by looking
//! at the attributes of the handle that was opened, not of a path looked up before.
//!
//! - **Create** is `FILE_CREATE` (exclusive: an existing name, a link included, is
//!   `AlreadyExists`, and a link at the name is not followed to create the target).
//! - **Rename** is `SetFileInformationByHandle(FileRenameInfo)` on a handle to the entry, with
//!   `RootDirectory` = the target folder's handle and a single relative name.
//! - **Remove** is `FileDispositionInfoEx` (`FileDispositionInfo` on a system without it) on a
//!   handle opened with `DELETE` to the entry itself (a link is removed, never its target).
//! - **List and stat** are by handle (`GetFileInformationByHandleEx`, `GetFileInformationByHandle`).
//! - **Identity** is the volume serial number and the file index of the handle
//!   (`GetFileInformationByHandle`): [`Dir::id`], [`Meta::id`], [`file_id`].
//!
//! **The step up.** Windows has no `..` relative to a handle, and reopening a folder from the root
//! by names costs folders x depth. So every folder opened from another keeps that other folder's
//! handle (`up`): a walk of depth D holds D handles (the chain from the root to where it is), at
//! most one per level, and the step up is the stored handle, checked against the identity noted on
//! the way down. The chain is dropped without recursion.
//!
//! All `unsafe` is in [`raw`]: one small function per system call, each with its `SAFETY` comment.
//! Nothing else in this file, and no other production code of the crate, is `unsafe`.

use super::{is_name_link, plain_name, race, refuse, single, split_parent, FileId, Kind, Meta};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{ERROR_DIRECTORY, ERROR_DIRECTORY_NOT_SUPPORTED, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_ID_INFO, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE,
};

/// Read, write and delete may be shared: a handle of ours never stops another program from
/// moving or deleting what it holds (as on Unix), and never stops our own second handle to the
/// same entry (the one that removes or renames it while the first is still open).
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// What a folder handle needs: list it, traverse it, read attributes, wait on it. No write
/// access: making or removing a child is authorised by the folder's access rules when the child
/// is opened relative to it (to be confirmed on Windows: a standard user receiving into a folder
/// where they may create files, and a read-only folder being scanned).
const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// Synchronous handles (what `std::fs::File` expects).
const SYNC: u32 = FILE_SYNCHRONOUS_IO_NONALERT;

// ── the system calls ──────────────────────────────────────────────────────────

/// Every `unsafe` of the crate's Windows code: one function per system call. Each function takes
/// and returns safe types and checks the call's result, so the invariant of the `unsafe` block is
/// stated once, where the call is.
mod raw {
    use super::*;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
    use windows_sys::Wdk::Storage::FileSystem::NtSetInformationFile;
    use windows_sys::Win32::Foundation::{
        RtlNtStatusToDosError, ERROR_DELETE_PENDING, ERROR_DIRECTORY_NOT_SUPPORTED, FILETIME, INVALID_HANDLE_VALUE,
        OBJ_CASE_INSENSITIVE, STATUS_DELETE_PENDING, STATUS_FILE_IS_A_DIRECTORY, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFileInformationByHandleEx, SetFileInformationByHandle,
        FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    };
    use windows_sys::Win32::Storage::FileSystem::{FileAttributeTagInfo, FileIdInfo};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    /// A buffer the system may fill with directory entries or read a rename request from: both
    /// need the 8-byte alignment of the structures in them.
    #[repr(C, align(8))]
    pub struct Aligned(pub [u8; 16 * 1024]);

    impl Aligned {
        pub fn new() -> Aligned {
            Aligned([0; 16 * 1024])
        }
    }

    /// The `io::Error` of an `NTSTATUS` (`RtlNtStatusToDosError`, then the usual mapping), except
    /// two the table maps to "access denied": a folder opened as a file is `IsADirectory` and a
    /// delete that is pending is `ERROR_DELETE_PENDING` (as `std` does).
    pub fn status_error(status: i32) -> io::Error {
        if status == STATUS_FILE_IS_A_DIRECTORY {
            return io::Error::from_raw_os_error(ERROR_DIRECTORY_NOT_SUPPORTED as i32);
        }
        if status == STATUS_DELETE_PENDING {
            return io::Error::from_raw_os_error(ERROR_DELETE_PENDING as i32);
        }
        // SAFETY: `RtlNtStatusToDosError` takes a plain integer and has no memory argument: it
        // is a table lookup that cannot fail or fault.
        let code = unsafe { RtlNtStatusToDosError(status) };
        io::Error::from_raw_os_error(code as i32)
    }

    /// Own a handle a system call just gave us.
    fn own(handle: HANDLE) -> OwnedHandle {
        // SAFETY: the caller passes a handle that a successful system call returned, that nothing
        // else owns and that is not `INVALID_HANDLE_VALUE`; `OwnedHandle` now closes it exactly once.
        unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) }
    }

    /// `NtCreateFile` for the single UTF-16 name `name` (no separator in it), relative to the
    /// folder `root`. The name is matched without regard to case, as Win32 does.
    pub fn nt_create(
        root: HANDLE,
        name: &[u16],
        access: u32,
        disposition: u32,
        options: u32,
    ) -> io::Result<OwnedHandle> {
        let bytes = u16::try_from(name.len() * 2).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let text = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr().cast_mut() };
        let attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: root,
            ObjectName: &text,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut handle: HANDLE = std::ptr::null_mut();
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: every pointer is to a local that outlives the call (`handle`, `status_block`,
        // `attributes`, `text`, and the `name` slice that `text.Buffer` points into, which the call
        // only reads); `root` is an open folder handle owned by a live `Dir`; the allocation size,
        // extended attributes and their length are null/zero as the call allows.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                access,
                &attributes,
                &mut status_block,
                std::ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                SHARE_ALL,
                disposition,
                options,
                std::ptr::null(),
                0,
            )
        };
        if status < 0 {
            Err(status_error(status))
        } else {
            Ok(own(handle))
        }
    }

    /// `CreateFileW` on a NUL-terminated UTF-16 path, opening an existing folder (or file) whose
    /// every part is followed, links included: only used for the folders **above** a root, which
    /// are the user's own choice.
    pub fn open_path(path: &[u16], access: u32) -> io::Result<OwnedHandle> {
        debug_assert_eq!(path.last(), Some(&0));
        // SAFETY: `path` is NUL-terminated (asserted, and built that way by the caller) and lives
        // across the call; the security attributes and template handle are null as allowed.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                access,
                SHARE_ALL,
                std::ptr::null(),
                OPEN_EXISTING,
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(own(handle))
        }
    }

    /// `GetFileInformationByHandle`: attributes, volume serial number and file index of an open handle.
    pub fn file_info(handle: HANDLE) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut info = BY_HANDLE_FILE_INFORMATION {
            dwFileAttributes: 0,
            ftCreationTime: zero,
            ftLastAccessTime: zero,
            ftLastWriteTime: zero,
            dwVolumeSerialNumber: 0,
            nFileSizeHigh: 0,
            nFileSizeLow: 0,
            nNumberOfLinks: 0,
            nFileIndexHigh: 0,
            nFileIndexLow: 0,
        };
        // SAFETY: `handle` is open (the caller borrows it from a live owner, or from a `File`);
        // `info` is a local of the exact type the call fills.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(info)
        }
    }

    /// `SetFileInformationByHandle` with the first `len` bytes of `buffer` (a rename request or a
    /// disposition) for the information class `class`.
    pub fn set_info(handle: HANDLE, class: i32, buffer: &Aligned, len: usize) -> io::Result<()> {
        debug_assert!(len <= buffer.0.len());
        // SAFETY: `handle` is open; `buffer` is 8-byte aligned and its first `len` bytes (checked
        // against its size above, and the caller wrote a complete structure of `class` there) are
        // all the call reads.
        let ok = unsafe { SetFileInformationByHandle(handle, class, buffer.0.as_ptr().cast(), len as u32) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// `GetFileInformationByHandleEx`: fill `out` with the information of `class`; `false` when a
    /// listing has no more entries.
    ///
    /// # Safety
    /// `handle` must be open with the access `class` needs; `T` must be plain data (every bit
    /// pattern valid) that `class` fills, no larger than `size_of::<T>()` bytes. Only the three
    /// functions below call it.
    unsafe fn query_ex<T>(handle: HANDLE, class: i32, out: &mut T) -> io::Result<bool> {
        // SAFETY: the caller's contract; `out` is an exclusive, aligned `T` and the size passed is
        // exactly `size_of::<T>()`, which is all the call writes.
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, class, (out as *mut T).cast(), std::mem::size_of::<T>() as u32)
        };
        if ok != 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES as i32) {
            Ok(false)
        } else {
            Err(e)
        }
    }

    /// The next batch of directory entries (`class` is a `FileFullDirectory…` class) into `buffer`;
    /// `false` when there are no more.
    pub fn list_batch(handle: HANDLE, class: i32, buffer: &mut Aligned) -> io::Result<bool> {
        // SAFETY: `handle` is a folder handle of a live `Dir` (list access); `Aligned` is plain
        // bytes, and a directory-listing class writes at most its length.
        unsafe { query_ex(handle, class, buffer) }
    }

    /// The reparse tag of an open handle (`FileAttributeTagInfo`).
    pub fn tag_info(handle: HANDLE) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
        let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `handle` is open (the caller has it from a live owner, with read-attributes
        // access); `FILE_ATTRIBUTE_TAG_INFO` is two `u32`s, exactly what the class fills.
        unsafe { query_ex(handle, FileAttributeTagInfo, &mut tag) }.map(|_| tag)
    }

    /// The 128-bit file id of an open handle (`FileIdInfo`), `None` where the file system has none.
    pub fn id_info(handle: HANDLE) -> Option<FILE_ID_INFO> {
        let mut id = FILE_ID_INFO::default();
        // SAFETY: `handle` is open with read-attributes access; `FILE_ID_INFO` is a `u64` and 16
        // bytes, exactly what the class fills.
        matches!(unsafe { query_ex(handle, FileIdInfo, &mut id) }, Ok(true)).then_some(id)
    }

    /// `NtSetInformationFile` with the first `len` bytes of `buffer` for the class `class`: the
    /// rename, which has to name its target folder by handle. The `NTSTATUS` is returned as it is,
    /// so the caller can tell "this class is not supported" from a real failure.
    pub fn nt_set_info(handle: HANDLE, class: i32, buffer: &Aligned, len: usize) -> Result<(), i32> {
        assert!(len <= buffer.0.len());
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: `handle` is open and was opened with `DELETE`; `status_block` is a local that
        // outlives the call; `buffer` is 8-byte aligned and its first `len` bytes (checked against its
        // size above; the caller wrote a complete rename structure there, whose `RootDirectory` is an
        // open folder handle that outlives the call) are all the call reads.
        let status = unsafe { NtSetInformationFile(handle, &mut status_block, buffer.0.as_ptr().cast(), len as u32, class) };
        if status < 0 {
            Err(status)
        } else {
            Ok(())
        }
    }
}

// ── names and attributes ──────────────────────────────────────────────────────

/// `name` as UTF-16 for `NtCreateFile`, which takes it exactly as it is (nothing is trimmed or
/// read into it): see [`plain_name`] for what is refused (`\`, `/`, `:`, NUL, empty, over 255 units).
fn wide(name: &OsStr) -> io::Result<Vec<u16>> {
    let w: Vec<u16> = name.encode_wide().collect();
    if plain_name(&w) {
        Ok(w)
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain file name on Windows"))
    }
}

/// An absolute `\\?\` path (NUL-terminated) for a path the user gave: no `MAX_PATH` limit, `.` and
/// `..` resolved, nothing else changed (links above the root are followed by the open).
fn verbatim(path: &Path) -> io::Result<Vec<u16>> {
    let mut w: Vec<u16> = std::path::absolute(path)?.as_os_str().encode_wide().collect();
    let slash = u16::from(b'\\');
    let question = u16::from(b'?');
    let dot = u16::from(b'.');
    if w.starts_with(&[slash, slash, question, slash]) || w.starts_with(&[slash, slash, dot, slash]) {
        // Already verbatim or a device path.
    } else if w.starts_with(&[slash, slash]) {
        // `\\server\share\…` is `\\?\UNC\server\share\…`.
        w.splice(0..2, r"\\?\UNC\".encode_utf16());
    } else {
        w.splice(0..0, r"\\?\".encode_utf16());
    }
    if w.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the path has a NUL"));
    }
    w.push(0);
    Ok(w)
}

/// What an open handle says of its entry.
struct Seen {
    info: BY_HANDLE_FILE_INFORMATION,
    /// A reparse point that stands for another path (see [`is_name_link`]).
    link: bool,
    id: FileId,
}

impl Seen {
    fn is_folder(&self) -> bool {
        self.info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }

    fn meta(&self) -> Meta {
        let kind = if self.link {
            Kind::Link
        } else if self.is_folder() {
            Kind::Folder
        } else {
            Kind::File
        };
        Meta { kind, mode: None, id: Some(self.id) }
    }
}

/// Look at an open handle: attributes, the reparse tag (read, from the same handle, only when the
/// reparse attribute is set) and the identity (the 128-bit `FileIdInfo` where the file system
/// gives it, else the volume serial number and 64-bit file index: the forms never compare equal).
fn inspect(handle: HANDLE) -> io::Result<Seen> {
    let info = raw::file_info(handle)?;
    let link = if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let tag = raw::tag_info(handle)?;
        is_name_link(info.dwFileAttributes, Some(tag.ReparseTag))
    } else {
        false
    };
    let id = match raw::id_info(handle) {
        Some(wide_id) => (2, wide_id.VolumeSerialNumber, u128::from_le_bytes(wide_id.FileId.Identifier)),
        None => (
            1,
            u64::from(info.dwVolumeSerialNumber),
            u128::from((u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow)),
        ),
    };
    Ok(Seen { info, link, id })
}

/// The identity of an open file: what [`Dir::stat`] says of its name while the name still leads to
/// it (on FAT and exFAT the index can change when a file is renamed).
pub fn file_id(file: &File) -> Option<FileId> {
    inspect(file.as_raw_handle()).ok().map(|seen| seen.id)
}

// ── handles ───────────────────────────────────────────────────────────────────

/// An open folder, and the folder it was opened from (kept so the step up needs no walk).
struct Held {
    handle: OwnedHandle,
    up: Option<Dir>,
}

impl Drop for Held {
    /// A chain of D folders is dropped in a loop, not by D nested drops (a stack of that depth
    /// could overflow): each link is taken off its owner only if this was its last holder.
    fn drop(&mut self) {
        let mut next = self.up.take();
        while let Some(dir) = next {
            next = Arc::try_unwrap(dir.held).ok().and_then(|mut held| held.up.take());
        }
    }
}

/// An open folder. Operations take one name relative to it.
pub struct Dir {
    held: Arc<Held>,
    shown: PathBuf,
}

/// Prints the path it is shown under only: the chain of folders above it is not walked.
impl std::fmt::Debug for Dir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dir").field("shown", &self.shown).finish()
    }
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

/// Open `path`, which must exist and be a folder, following every link in it: only for the folders
/// above a root, which are the user's own choice.
fn open_following(path: &Path) -> io::Result<Dir> {
    let handle = raw::open_path(&verbatim(path)?, DIR_ACCESS)?;
    let info = raw::file_info(handle.as_raw_handle())?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::from_raw_os_error(ERROR_DIRECTORY as i32));
    }
    Ok(Dir::new(handle, path.to_path_buf(), None))
}

impl Root {
    /// Open `path` as a root, making it (and the missing folders above it) if it does not exist.
    /// The missing folders above are made the ordinary way; the last name is made relative to the
    /// folder above and opened without following a link, so a link swapped in at that name is a
    /// [`Refusal`](super::Refusal), never a way out.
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
        let dir = parent.open_named(&name, false)?.with_shown(path.to_path_buf());
        Ok(Root { dir, created, parent, name })
    }

    /// Empty the root through its handle (nothing is followed), then remove its name from the
    /// folder that held it. If that name no longer leads to a folder (it was swapped for a link,
    /// say) nothing is removed and nothing outside is touched.
    pub fn remove_all(&self) -> io::Result<()> {
        self.dir.clear()?;
        self.parent.remove_dir(&self.name)
    }
}

impl Dir {
    fn new(handle: OwnedHandle, shown: PathBuf, up: Option<Dir>) -> Dir {
        Dir { held: Arc::new(Held { handle, up }), shown }
    }

    fn raw(&self) -> HANDLE {
        self.held.handle.as_raw_handle()
    }

    /// Open `path`, which must exist, as a root. The folders above it are reached the ordinary way
    /// (the user's choice); the last name is **not** followed: a link there is a [`Refusal`](super::Refusal).
    #[cfg(test)]
    pub fn open_root(path: &Path) -> io::Result<Dir> {
        let (parent, name) = split_parent(path)?;
        let dir = open_following(&parent)?.open_named(&name, false)?;
        Ok(dir.with_shown(path.to_path_buf()))
    }

    /// The path as shown to the user.
    pub fn shown(&self) -> &Path {
        &self.shown
    }

    /// The same folder, shown under `shown` in messages (the handle is not touched: nothing is
    /// looked up by this path).
    pub fn with_shown(mut self, shown: PathBuf) -> Dir {
        self.shown = shown;
        self
    }

    /// Another holder of the same folder handle (no system call).
    pub fn try_clone(&self) -> io::Result<Dir> {
        Ok(Dir { held: self.held.clone(), shown: self.shown.clone() })
    }

    /// The volume serial number and file index of this folder, by handle.
    pub fn id(&self) -> io::Result<FileId> {
        race("id", &self.shown)?;
        inspect(self.raw()).map(|seen| seen.id)
    }

    /// The folder this one was opened from, which is held (a handle chain: see the module
    /// comment), accepted only if it is the folder the walk came down from: `came_from` is its
    /// identity taken with [`Dir::id`] on the way down. Anything else is an error that stops the
    /// walk. A folder that was never opened from another (a root) has no folder above it held.
    pub fn open_parent(&self, came_from: FileId) -> io::Result<Dir> {
        let above = self.shown.parent().map(Path::to_path_buf).unwrap_or_default();
        race("open_parent", &above)?;
        let shown = crate::transfer::engine::escape_path(&self.shown);
        let up = self
            .held
            .up
            .as_ref()
            .ok_or_else(|| io::Error::other(format!("\"{shown}\" was not entered from a folder that is held")))?;
        let parent = Dir { held: up.held.clone(), shown: above };
        if parent.id()? == came_from {
            Ok(parent)
        } else {
            Err(io::Error::other(format!("\"{shown}\" is no longer inside the folder it was entered from")))
        }
    }

    /// The attributes and identity of the entry `name`, itself and not what it points to.
    fn attributes(&self, name: &[u16]) -> io::Result<Seen> {
        let handle =
            raw::nt_create(self.raw(), name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN, FILE_OPEN_REPARSE_POINT | SYNC)?;
        inspect(handle.as_raw_handle())
    }

    /// Open the child folder `name`, never following a link; `keep_up` keeps this folder as the
    /// one above it (what the step up uses).
    fn open_child(&self, name: &OsStr, keep_up: bool) -> io::Result<Dir> {
        let w = wide(name)?;
        let shown = self.shown.join(name);
        let opened =
            raw::nt_create(self.raw(), &w, DIR_ACCESS, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | SYNC);
        match opened {
            Ok(handle) => {
                // Judged on the folder that is open, not on anything looked up before.
                if inspect(handle.as_raw_handle())?.link {
                    return Err(refuse(shown, true));
                }
                let up = if keep_up { Some(Dir { held: self.held.clone(), shown: self.shown.clone() }) } else { None };
                Ok(Dir::new(handle, shown, up))
            }
            // A file where a folder is needed; a file symlink says the same, so look at what it is.
            Err(e) if e.raw_os_error() == Some(ERROR_DIRECTORY as i32) => {
                let link = self.attributes(&w).is_ok_and(|seen| seen.link);
                Err(refuse(shown, link))
            }
            Err(e) => Err(e),
        }
    }

    /// The hook point and the name check of every open of a child folder; `keep_up` as for
    /// [`Dir::open_child`] (a root is opened without it: nothing above a root is held on).
    fn open_named(&self, name: &OsStr, keep_up: bool) -> io::Result<Dir> {
        single(name)?;
        race("open_dir", &self.shown.join(name))?;
        self.open_child(name, keep_up)
    }

    /// Open the child folder `name`, never following a link.
    pub fn open_dir(&self, name: &OsStr) -> io::Result<Dir> {
        self.open_named(name, true)
    }

    /// Make the child folder `name` (`AlreadyExists` if something is there, a link included).
    pub fn make_dir(&self, name: &OsStr) -> io::Result<()> {
        single(name)?;
        let w = wide(name)?;
        race("make_dir", &self.shown.join(name))?;
        raw::nt_create(
            self.raw(),
            &w,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | SYNC,
        )
        .map(drop)
    }

    /// Create the file `name` exclusively, never following a link and never touching anything that
    /// exists (`AlreadyExists`). `private` has no meaning here (no permission bits): the folder's
    /// inherited access rules decide, as they do for every file made the ordinary way.
    pub fn create_file(&self, name: &OsStr, private: bool) -> io::Result<File> {
        single(name)?;
        let w = wide(name)?;
        let _ = private;
        race("create_file", &self.shown.join(name))?;
        raw::nt_create(
            self.raw(),
            &w,
            FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | SYNC,
        )
        .map(File::from)
    }

    /// Open the file `name` for reading, never following a link.
    pub fn open_file(&self, name: &OsStr) -> io::Result<File> {
        single(name)?;
        let w = wide(name)?;
        let shown = self.shown.join(name);
        race("open_file", &shown)?;
        let open = |options: u32| {
            raw::nt_create(self.raw(), &w, FILE_GENERIC_READ, FILE_OPEN, options | FILE_OPEN_REPARSE_POINT | SYNC)
        };
        let handle = match open(FILE_NON_DIRECTORY_FILE) {
            Ok(handle) => handle,
            // A folder, or a link to one, where a file is opened: open it as it is (as Unix does),
            // judged below; a caller that wants a regular file looks at its kind.
            Err(e) if e.raw_os_error() == Some(ERROR_DIRECTORY_NOT_SUPPORTED as i32) => open(0)?,
            Err(e) => return Err(e),
        };
        if inspect(handle.as_raw_handle())?.link {
            return Err(refuse(shown, true));
        }
        Ok(File::from(handle))
    }

    /// Rename `from` (in this folder) to `to` (in `to_dir`), replacing what is at `to`.
    pub fn rename(&self, from: &OsStr, to_dir: &Dir, to: &OsStr) -> io::Result<()> {
        single(from)?;
        single(to)?;
        let (from_w, to_w) = (wide(from)?, wide(to)?);
        race("rename", &self.shown.join(from))?;
        // The entry itself (a link is renamed, never followed), opened for deletion: the access a
        // rename needs.
        let entry = raw::nt_create(
            self.raw(),
            &from_w,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | SYNC,
        )?;
        // FILE_RENAME_INFORMATION, through NT directly (the Win32 wrapper may turn a relative name
        // into a full path): Flags or ReplaceIfExists (first bytes), RootDirectory = the target
        // folder's handle, FileNameLength in bytes, then the one relative name, which the system
        // resolves against RootDirectory.
        use windows_sys::Wdk::Storage::FileSystem::{
            FileRenameInformation, FileRenameInformationEx, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
            FILE_RENAME_REPLACE_IF_EXISTS,
        };
        use windows_sys::Win32::Foundation::{STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED};
        let at_name = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let at_root = std::mem::offset_of!(FILE_RENAME_INFORMATION, RootDirectory);
        let at_length = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileNameLength);
        let bytes = to_w.len() * 2;
        let request = |first: u32| {
            let mut buffer = raw::Aligned::new();
            buffer.0[0..4].copy_from_slice(&first.to_ne_bytes());
            buffer.0[at_root..at_root + std::mem::size_of::<usize>()].copy_from_slice(&(to_dir.raw() as usize).to_ne_bytes());
            buffer.0[at_length..at_length + 4].copy_from_slice(&(bytes as u32).to_ne_bytes());
            for (i, unit) in to_w.iter().enumerate() {
                buffer.0[at_name + 2 * i..at_name + 2 * i + 2].copy_from_slice(&unit.to_ne_bytes());
            }
            buffer
        };
        let len = super::rename_len(at_name, bytes, std::mem::size_of::<FILE_RENAME_INFORMATION>());
        // Replace what is there and, where the file system can, even while another program has it
        // open; on a system or file system without that class (FAT, an old share) the plain one.
        let flags = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
        match raw::nt_set_info(entry.as_raw_handle(), FileRenameInformationEx, &request(flags), len) {
            Err(status) if [STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_INVALID_INFO_CLASS].contains(&status) => {
                raw::nt_set_info(entry.as_raw_handle(), FileRenameInformation, &request(1), len)
            }
            other => other,
        }
        .map_err(raw::status_error)
    }

    /// Delete the entry `name` itself through a handle opened with `DELETE` and, for `want`,
    /// checked to be what the caller means (a folder is never removed as a file, nor a file or a
    /// link as a folder).
    fn remove(&self, name: &OsStr, want: Kind) -> io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, FileDispositionInfoEx, FILE_DISPOSITION_FLAG_DELETE,
            FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
        };
        let w = wide(name)?;
        let entry =
            raw::nt_create(self.raw(), &w, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN, FILE_OPEN_REPARSE_POINT | SYNC)?;
        let seen = inspect(entry.as_raw_handle())?;
        match (want, seen.meta().kind) {
            // A link of either sort is removed as a file, itself; a real folder only as a folder.
            (Kind::File, Kind::Folder) => return Err(io::Error::new(io::ErrorKind::IsADirectory, "is a folder")),
            (Kind::Folder, Kind::File | Kind::Link) => return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a folder")),
            _ => {}
        }
        // Gone at once, even while another handle is open (POSIX semantics), and a read-only
        // file too, as `std::fs::remove_file` does; a system without those flags takes the plain form.
        let mut request = raw::Aligned::new();
        let flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
        let at_flags = std::mem::offset_of!(FILE_DISPOSITION_INFO_EX, Flags);
        request.0[at_flags..at_flags + 4].copy_from_slice(&flags.to_ne_bytes());
        let len = std::mem::size_of::<FILE_DISPOSITION_INFO_EX>();
        match raw::set_info(entry.as_raw_handle(), FileDispositionInfoEx, &request, len) {
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87)) => {
                // ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER.
                let mut plain = raw::Aligned::new();
                plain.0[std::mem::offset_of!(FILE_DISPOSITION_INFO, DeleteFile)] = 1;
                raw::set_info(entry.as_raw_handle(), FileDispositionInfo, &plain, std::mem::size_of::<FILE_DISPOSITION_INFO>())
            }
            other => other,
        }
    }

    /// Remove the file or link `name` (a link itself, never its target).
    pub fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        single(name)?;
        race("remove_file", &self.shown.join(name))?;
        self.remove(name, Kind::File)
    }

    /// Remove the empty folder `name`.
    pub fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
        single(name)?;
        race("remove_dir", &self.shown.join(name))?;
        self.remove(name, Kind::Folder)
    }

    /// What `name` is, without following a link.
    pub fn stat(&self, name: &OsStr) -> io::Result<Meta> {
        single(name)?;
        let w = wide(name)?;
        race("stat", &self.shown.join(name))?;
        self.attributes(&w).map(|seen| seen.meta())
    }

    /// The names in this folder (not `.` or `..`), in no particular order.
    pub fn list(&self) -> io::Result<Vec<OsString>> {
        use windows_sys::Win32::Storage::FileSystem::{
            FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FILE_FULL_DIR_INFO,
        };
        race("list", &self.shown)?;
        let at_next = std::mem::offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset);
        let at_length = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileNameLength);
        let at_name = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
        let word = |buf: &[u8], at: usize| u32::from_ne_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]) as usize;
        let mut names = Vec::new();
        let mut buffer = raw::Aligned::new();
        let mut class = FileFullDirectoryRestartInfo;
        while raw::list_batch(self.raw(), class, &mut buffer)? {
            class = FileFullDirectoryInfo;
            let mut at = 0;
            loop {
                let (length, next) = (word(&buffer.0, at + at_length), word(&buffer.0, at + at_next));
                let units: Vec<u16> = buffer.0[at + at_name..at + at_name + length]
                    .chunks_exact(2)
                    .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
                    .collect();
                let name = OsString::from_wide(&units);
                if name != "." && name != ".." {
                    names.push(name);
                }
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
        Ok(names)
    }
}

// ── tests: compiled on a Mac, never run (there is no Windows machine here) ────

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::safe_dir::{on_race, refusal, Root};
    use std::cell::RefCell;
    use std::fs;
    use std::io::{Read, Write};
    use std::rc::Rc;

    fn n(s: &str) -> &OsStr {
        OsStr::new(s)
    }

    /// A junction `link` to the folder `target`: no privilege is needed, unlike a symlink.
    fn junction(target: &Path, link: &Path) {
        crate::safe_dir::test_link_dir(target, link);
    }

    fn sorted(mut v: Vec<OsString>) -> Vec<String> {
        v.sort();
        v.into_iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    /// A root folder `base\root` and a sibling `base\outside` holding `secret.txt`.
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

    /// Runs `act` once, when the hook is called for `op` on a path ending in `last`.
    fn once_at(op: &'static str, last: &'static str, act: impl FnMut() + 'static) -> crate::safe_dir::RaceGuard {
        let mut act = Some(act);
        on_race(move |o, shown| {
            if o == op && shown.ends_with(last) {
                if let Some(mut f) = act.take() {
                    f();
                }
            }
            Ok(())
        })
    }

    #[test]
    fn a_name_is_one_plain_name_that_windows_would_not_change() {
        for bad in ["", ".", "..", "a\\b", "a/b", "a:b", "stream:x", "nul\0"] {
            assert!(wide(n(bad)).is_err(), "{bad:?}");
        }
        // Not trimmed or refused any more: such names are refused upstream on every platform, and
        // NT takes them as they are, so one already on disk can still be scanned and removed.
        assert!(wide(n("trailing.")).is_ok() && wide(n("trailing ")).is_ok());
        assert!(wide(&OsString::from("x".repeat(256))).is_err());
        assert_eq!(wide(n("Ünï.txt")).unwrap().len(), 7);
        assert!(wide(n(".nullseal-part")).is_ok(), "a leading dot is fine");
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        for bad in ["", ".", "..", "a\\b", "a/b", "a:b"] {
            assert!(dir.open_dir(n(bad)).is_err() && dir.stat(n(bad)).is_err(), "{bad:?}");
            assert!(dir.create_file(n(bad), false).is_err() && dir.remove_file(n(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_root_is_opened_without_following_its_last_name_but_through_the_folders_above() {
        let (tmp, root, outside) = world();
        assert_eq!(Dir::open_root(&root).unwrap().shown(), root);
        assert_eq!(Dir::open_root(&tmp.path().join("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
        junction(&outside, &tmp.path().join("link"));
        assert!(is_link_refusal(&Dir::open_root(&tmp.path().join("link")).err().unwrap()));
        fs::write(tmp.path().join("file"), b"x").unwrap();
        let e = Dir::open_root(&tmp.path().join("file")).err().unwrap();
        assert!(refusal(&e).is_some_and(|r| !r.link), "{e}");
        // A junction above the root is the user's choice: it is followed.
        junction(tmp.path(), &tmp.path().join("via"));
        assert!(Dir::open_root(&tmp.path().join("via").join("root")).is_ok());
    }

    #[test]
    fn create_makes_the_root_and_says_whether_it_did_and_never_makes_it_through_a_link() {
        let (tmp, root, outside) = world();
        let deep = tmp.path().join("a").join("b").join("c");
        let made = Root::create(&deep).unwrap();
        assert!(made.created && deep.is_dir());
        assert!(!Root::create(&deep).unwrap().created);
        assert!(!Root::create(&root).unwrap().created);
        junction(&outside, &tmp.path().join("link"));
        assert!(is_link_refusal(&Root::create(&tmp.path().join("link")).err().unwrap()));
        fs::write(tmp.path().join("file"), b"x").unwrap();
        assert!(Root::create(&tmp.path().join("file")).is_err());
    }

    #[test]
    fn open_dir_never_follows_a_junction_and_tells_a_link_from_a_file() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::create_dir(root.join("real")).unwrap();
        junction(&outside, &root.join("live"));
        fs::write(root.join("file"), b"x").unwrap();
        assert_eq!(dir.open_dir(n("real")).unwrap().shown(), root.join("real"));
        let e = dir.open_dir(n("live")).err().unwrap();
        let r = refusal(&e).unwrap();
        assert!(r.link && r.path == root.join("live"), "{e}");
        assert!(e.to_string().contains("live\" is a symlink"), "{e}");
        let e = dir.open_dir(n("file")).err().unwrap();
        assert!(refusal(&e).is_some_and(|r| !r.link), "{e}");
        assert_eq!(dir.open_dir(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
        // The name matches without regard to case, as every Windows program expects.
        assert!(dir.open_dir(n("REAL")).is_ok());
    }

    #[test]
    fn a_folder_swapped_for_a_junction_between_the_check_and_the_open_is_refused() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        let (from, to, o) = (root.join("sub"), root.join("sub.moved"), outside.clone());
        let _hook = once_at("open_dir", "sub", move || {
            fs::rename(&from, &to).unwrap();
            junction(&o, &from);
        });
        let e = dir.open_dir(n("sub")).err().unwrap();
        assert!(is_link_refusal(&e), "{e}");
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"precious");
    }

    #[test]
    fn a_file_is_created_exclusively_and_never_through_a_junction_swapped_in_at_that_moment() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        let mut f = dir.create_file(n("new.txt"), false).unwrap();
        f.write_all(b"one").unwrap();
        drop(f);
        assert_eq!(fs::read(root.join("new.txt")).unwrap(), b"one");
        assert_eq!(dir.create_file(n("new.txt"), false).err().unwrap().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(root.join("new.txt")).unwrap(), b"one", "untouched");
        // A junction at the name (to a folder, so it cannot be made a file) is never followed.
        junction(&outside, &root.join("live"));
        assert!(dir.create_file(n("live"), true).is_err());
        // A junction that appears between the hook and the call, in the folder the file goes to.
        fs::create_dir(root.join("sub")).unwrap();
        let sub = dir.open_dir(n("sub")).unwrap();
        let (from, to, o) = (root.join("sub"), root.join("sub.moved"), outside.clone());
        let _hook = once_at("create_file", "fresh.txt", move || {
            fs::rename(&from, &to).unwrap();
            junction(&o, &from);
        });
        // The folder is held: the file is made in the folder that was opened, not through the name.
        sub.create_file(n("fresh.txt"), false).unwrap();
        assert!(!outside.join("fresh.txt").exists());
        assert!(root.join("sub.moved").join("fresh.txt").exists());
    }

    #[test]
    fn a_file_is_opened_for_reading_without_following_a_link() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        let mut text = String::new();
        dir.open_file(n("a.txt")).unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "alpha");
        junction(&outside, &root.join("link"));
        assert!(is_link_refusal(&dir.open_file(n("link")).err().unwrap()), "a junction is a link, not access denied");
        // A real folder is opened as it is (as on Unix) and is not a regular file.
        fs::create_dir(root.join("folder")).unwrap();
        assert!(!dir.open_file(n("folder")).unwrap().metadata().unwrap().is_file());
        assert_eq!(dir.open_file(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn rename_moves_within_and_between_held_folders_replaces_and_renames_a_link_itself() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        let cwd_names = || sorted(fs::read_dir(std::env::current_dir().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect());
        let cwd_before = cwd_names();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("a.tmp"), b"new").unwrap();
        fs::write(root.join("a.txt"), b"old").unwrap();
        dir.rename(n("a.tmp"), &dir, n("a.txt")).unwrap();
        // A one-character target name: the request must still be as long as the structure.
        fs::write(root.join("one.tmp"), b"1").unwrap();
        dir.rename(n("one.tmp"), &dir, n("a")).unwrap();
        assert_eq!(fs::read(root.join("a")).unwrap(), b"1");
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"new");
        assert!(!root.join("a.tmp").exists());
        let sub = dir.open_dir(n("sub")).unwrap();
        dir.rename(n("a.txt"), &sub, n("b.txt")).unwrap();
        assert_eq!(fs::read(root.join("sub").join("b.txt")).unwrap(), b"new");
        assert_eq!(dir.rename(n("missing"), &dir, n("x")).err().unwrap().kind(), io::ErrorKind::NotFound);
        // A junction is renamed itself: its target stays where it is.
        junction(&outside, &root.join("live"));
        dir.rename(n("live"), &dir, n("moved-link")).unwrap();
        assert!(outside.join("secret.txt").exists());
        assert!(!root.join("live").exists() && root.join("moved-link").join("secret.txt").exists());
        // Nothing landed in the process's current folder (a name taken as relative to it).
        assert_eq!(cwd_names(), cwd_before);
    }

    #[test]
    fn remove_takes_a_link_itself_and_a_folder_only_when_empty_and_never_the_wrong_kind() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        dir.remove_file(n("f")).unwrap();
        junction(&outside, &root.join("link"));
        dir.remove_file(n("link")).unwrap();
        assert!(outside.join("secret.txt").exists(), "the link went, not its target");
        fs::create_dir_all(root.join("full").join("inner")).unwrap();
        assert!(dir.remove_dir(n("full")).is_err(), "not empty");
        assert_eq!(dir.remove_file(n("full")).err().unwrap().kind(), io::ErrorKind::IsADirectory);
        dir.open_dir(n("full")).unwrap().remove_dir(n("inner")).unwrap();
        dir.remove_dir(n("full")).unwrap();
        assert!(!root.join("full").exists());
        junction(&outside, &root.join("link2"));
        assert!(dir.remove_dir(n("link2")).is_err(), "a link is not a folder to remove");
        fs::write(root.join("g"), b"x").unwrap();
        assert!(dir.remove_dir(n("g")).is_err());
        assert_eq!(dir.remove_file(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
        // A read-only file goes too, as the ordinary delete does.
        fs::write(root.join("ro"), b"x").unwrap();
        let mut perms = fs::metadata(root.join("ro")).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(root.join("ro"), perms).unwrap();
        dir.remove_file(n("ro")).unwrap();
    }

    #[test]
    fn stat_says_what_a_name_is_without_following_and_agrees_with_the_open_file() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        fs::create_dir(root.join("d")).unwrap();
        junction(&outside, &root.join("l"));
        let f = dir.stat(n("f")).unwrap();
        assert_eq!((f.kind, f.mode), (Kind::File, None));
        assert_eq!(dir.stat(n("d")).unwrap().kind, Kind::Folder);
        assert_eq!(dir.stat(n("l")).unwrap().kind, Kind::Link);
        assert_eq!(dir.stat(n("missing")).err().unwrap().kind(), io::ErrorKind::NotFound);
        let open = dir.open_file(n("f")).unwrap();
        assert_eq!(file_id(&open), f.id, "the identity of an open file is the identity its name has");
        assert!(f.id.is_some());
        assert_ne!(dir.stat(n("d")).unwrap().id, f.id);
        assert_eq!(dir.open_dir(n("d")).unwrap().id().unwrap(), dir.stat(n("d")).unwrap().id.unwrap());
    }

    #[test]
    fn list_gives_every_name_across_batches_but_dot_and_dotdot() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        assert!(dir.list().unwrap().is_empty());
        fs::create_dir(root.join("a")).unwrap();
        fs::write(root.join(".hidden"), b"x").unwrap();
        assert_eq!(sorted(dir.list().unwrap()), vec![".hidden", "a"]);
        // More names than one buffer holds (16 KiB of entries of about 100 bytes each).
        for i in 0..600 {
            fs::write(root.join(format!("file-with-a-longer-name-{i:04}.txt")), b"x").unwrap();
        }
        assert_eq!(dir.list().unwrap().len(), 602);
        assert_eq!(dir.list().unwrap().len(), 602, "a second listing starts over");
    }

    #[test]
    fn clear_removes_files_folders_and_links_without_following() {
        let (_t, root, outside) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::create_dir_all(root.join("a").join("b")).unwrap();
        fs::write(root.join("a").join("b").join("f"), b"x").unwrap();
        fs::write(root.join("top"), b"x").unwrap();
        junction(&outside, &root.join("a").join("link"));
        dir.clear().unwrap();
        assert!(dir.list().unwrap().is_empty());
        assert!(outside.join("secret.txt").exists());
    }

    #[test]
    fn the_step_up_is_the_held_folder_and_only_the_folder_the_walk_came_from_passes() {
        let (_t, root, _o) = world();
        fs::create_dir_all(root.join("a").join("b")).unwrap();
        let top = Dir::open_root(&root).unwrap();
        let a = top.open_dir(n("a")).unwrap();
        let b = a.open_dir(n("b")).unwrap();
        let up = b.open_parent(a.id().unwrap()).unwrap();
        assert_eq!(up.shown(), root.join("a"));
        assert_eq!(up.id().unwrap(), a.id().unwrap());
        let e = b.open_parent(top.id().unwrap()).err().unwrap();
        assert!(e.to_string().ends_with("is no longer inside the folder it was entered from"), "{e}");
        // A root was not entered from a held folder: nothing above it is held.
        assert!(top.open_parent(a.id().unwrap()).is_err());
        // The step up is a hook point of its own.
        let _hook = on_race(|op, _| if op == "open_parent" { Err(io::Error::other("injected")) } else { Ok(()) });
        assert_eq!(b.open_parent(a.id().unwrap()).err().unwrap().to_string(), "injected");
    }

    #[test]
    fn a_folder_moved_away_while_held_is_still_the_folder_the_walk_works_in() {
        let (_t, root, outside) = world();
        fs::create_dir_all(root.join("a").join("b")).unwrap();
        fs::write(root.join("a").join("b").join("f"), b"x").unwrap();
        let top = Dir::open_root(&root).unwrap();
        let a = top.open_dir(n("a")).unwrap();
        let b = a.open_dir(n("b")).unwrap();
        fs::rename(root.join("a").join("b"), outside.join("b")).unwrap();
        // Operations go to the held folder wherever it is now (the same rule as on Unix).
        assert_eq!(sorted(b.list().unwrap()), vec!["f"]);
        b.remove_file(n("f")).unwrap();
        assert!(!outside.join("b").join("f").exists());
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"precious");
    }

    #[test]
    fn remove_all_empties_the_root_and_removes_its_name_and_after_a_swap_touches_nothing_outside() {
        let (tmp, _root, outside) = world();
        let path = tmp.path().join("made");
        let made = Root::create(&path).unwrap();
        fs::create_dir_all(path.join("sub").join("deep")).unwrap();
        fs::write(path.join("sub").join("deep").join("f.txt"), b"f").unwrap();
        junction(&outside, &path.join("sub").join("link"));
        made.remove_all().unwrap();
        assert!(!path.exists());
        assert!(outside.join("secret.txt").exists());
        // The name swapped for a junction while the root is held.
        let made = Root::create(&path).unwrap();
        fs::write(path.join("mine.txt"), b"m").unwrap();
        fs::rename(&path, tmp.path().join("moved")).unwrap();
        junction(&outside, &path);
        assert!(made.remove_all().is_err(), "the name is a link now: it is not removed as a folder");
        assert!(outside.join("secret.txt").exists());
        assert!(!tmp.path().join("moved").join("mine.txt").exists(), "the held folder was emptied, not the outside one");
    }

    #[test]
    fn a_very_deep_chain_is_dropped_without_a_deep_recursion() {
        let (_t, root, _o) = world();
        // On a thread with a 64 KiB stack: a drop that recursed once per level would overflow it.
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                let mut cur = Dir::open_root(&root).unwrap();
                for _ in 0..1500 {
                    cur = cur.ensure_path(&["d"], &mut Vec::new()).unwrap();
                }
                drop(cur);
                drop(_t);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn the_race_hook_runs_before_each_call_and_can_fail_it() {
        let (_t, root, _o) = world();
        let dir = Dir::open_root(&root).unwrap();
        fs::write(root.join("f"), b"x").unwrap();
        let log = Rc::new(RefCell::new(Vec::<String>::new()));
        let sink = log.clone();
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

    #[test]
    fn a_folder_can_be_shown_under_another_name_and_cloned_without_the_handle_changing() {
        let (_t, root, _o) = world();
        fs::write(root.join("f.txt"), b"x").unwrap();
        let dir = Dir::open_root(&root).unwrap().with_shown(PathBuf::from("C:\\shown\\as"));
        assert_eq!(dir.shown(), Path::new("C:\\shown\\as"));
        assert!(dir.try_clone().unwrap().open_file(n("f.txt")).is_ok());
    }

    #[test]
    fn a_long_output_path_is_opened_through_the_verbatim_form() {
        let (tmp, _root, _o) = world();
        let mut deep = tmp.path().to_path_buf();
        for _ in 0..30 {
            deep.push("a-folder-with-a-fairly-long-name");
        }
        assert!(deep.as_os_str().len() > 260);
        let made = Root::create(&deep).unwrap();
        assert!(made.created);
        assert!(Dir::open_root(&deep).is_ok());
        // A relative path and a drive-less one work as well (`absolute` resolves them).
        assert!(verbatim(Path::new("somewhere\\..\\here")).unwrap().ends_with(&[0]));
    }
}
