//! File-system operations relative to a source's folder, through directory descriptors.
//!
//! Every name inside a source is opened with `openat` relative to its parent's descriptor and
//! with `O_NOFOLLOW`, one name at a time, so no symbolic link (and no name swapped for one while
//! we look) leads outside the source. Files are opened `O_NONBLOCK` (a FIFO put in place of a file
//! cannot block a read) and checked to be regular files after opening. Reads stop one byte past
//! the size limit. Writes go to a temporary file in the same folder, are synced, then renamed over
//! the target, and the folder is synced: a crash leaves the old file or the new one, never a mix.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, Stat, fchmod, fstat, fsync, linkat,
    mkdirat, openat, renameat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;

use crate::names::{ItemPath, temp_name};

/// How a file is opened for reading or listing.
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);
/// How a folder inside a source is opened.
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
/// The mode new files are created with; the umask takes away what the user does not share.
const FILE_MODE: u32 = 0o666;
/// The mode new folders are created with, before the umask.
const DIR_MODE: u32 = 0o777;
/// The deepest a removal goes (a source's own nesting limit is lower).
const MAX_REMOVE_DEPTH: usize = 64;
/// How many names of a folder being removed are listed at once.
const REMOVE_BATCH: usize = 1024;
/// The most entries one removal takes away, counted over the whole tree: a tree that keeps
/// growing while it is removed (someone writing into it) does not keep the removal going
/// forever.
const MAX_REMOVE_ENTRIES: usize = 1_000_000;

/// What identifies one version of a file without reading it: where it is (device, inode), its
/// size and its modification and change times. A file rewritten by an atomic rename has a new
/// inode; one changed in place has a new modification time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Signature {
    dev: u64,
    ino: u64,
    size: i64,
    // Seconds and nanoseconds, in the types `struct stat` has on Linux.
    mtime: (i64, u64),
    ctime: (i64, u64),
}

impl Signature {
    pub(crate) fn of(stat: &Stat) -> Self {
        Self {
            dev: stat.st_dev,
            ino: stat.st_ino,
            size: stat.st_size,
            mtime: (stat.st_mtime, stat.st_mtime_nsec),
            ctime: (stat.st_ctime, stat.st_ctime_nsec),
        }
    }

    /// The modification time.
    pub(crate) fn modified(&self) -> Option<SystemTime> {
        let seconds = u64::try_from(self.mtime.0).ok()?;
        let nanos = u32::try_from(self.mtime.1).ok()?;
        UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
    }
}

/// The type of a stat'ed entry.
pub(crate) fn file_type(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

/// Opens a source's own folder. The path itself may go through symbolic links (the user chose
/// it); nothing inside it will.
pub(crate) fn open_root(root: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(openat(CWD, root, flags, Mode::empty())?)
}

/// Opens a folder directly inside `parent`, never through a symbolic link.
pub(crate) fn open_dir(parent: BorrowedFd<'_>, name: &str) -> io::Result<OwnedFd> {
    Ok(openat(parent, name, DIR_FLAGS, Mode::empty())?)
}

/// Opens the folder at `path` inside the source, one name at a time.
pub(crate) fn open_path(root: BorrowedFd<'_>, path: &ItemPath) -> io::Result<OwnedFd> {
    let mut dir = open_dir(root, ".")?;
    for name in path.components() {
        dir = open_dir(dir.as_fd(), name)?;
    }
    Ok(dir)
}

/// The entry `name` in `dir`, without following a symbolic link; `None` when there is none.
pub(crate) fn stat_entry(dir: BorrowedFd<'_>, name: &str) -> io::Result<Option<Stat>> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(errno.into()),
    }
}

/// Calls `each` with every name in a folder (without `.` and `..`), as raw bytes, in the order
/// the folder gives them, at most `max` times. Returns whether more names were there. Nothing is
/// kept, so a folder of any size costs no memory.
pub(crate) fn each_name(
    dir: BorrowedFd<'_>,
    max: usize,
    mut each: impl FnMut(&[u8]),
) -> io::Result<bool> {
    let mut count = 0;
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if count == max {
            return Ok(true);
        }
        count += 1;
        each(name);
    }
    Ok(false)
}

/// The names in a folder (without `.` and `..`), as raw bytes, sorted. At most `max` are
/// returned; the flag says whether more were there.
pub(crate) fn list(dir: BorrowedFd<'_>, max: usize) -> io::Result<(Vec<Vec<u8>>, bool)> {
    let mut names = Vec::new();
    let mut more = false;
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() == max {
            more = true;
            break;
        }
        names.push(name.to_vec());
    }
    names.sort();
    Ok((names, more))
}

/// Why a bounded read failed.
#[derive(Debug)]
pub(crate) enum ReadError {
    /// There is no such file.
    NotFound,
    /// It is not a regular file (a link, a folder, a FIFO…).
    NotRegular,
    /// It is larger than the limit.
    TooLarge,
    /// The system failed.
    Io(io::Error),
}

impl From<Errno> for ReadError {
    fn from(errno: Errno) -> Self {
        match errno {
            Errno::NOENT => Self::NotFound,
            // `O_NOFOLLOW` on a symbolic link.
            Errno::LOOP => Self::NotRegular,
            other => Self::Io(other.into()),
        }
    }
}

/// Reads the regular file `name` in `dir`, at most `max` bytes, with its signature.
pub(crate) fn read_bounded(
    dir: BorrowedFd<'_>,
    name: &str,
    max: u64,
) -> Result<(Vec<u8>, Signature), ReadError> {
    let file = openat(dir, name, READ_FLAGS, Mode::empty())?;
    let stat = fstat(&file)?;
    if file_type(&stat) != FileType::RegularFile {
        return Err(ReadError::NotRegular);
    }
    if u64::try_from(stat.st_size).map_or(true, |size| size > max) {
        return Err(ReadError::TooLarge);
    }
    // One byte more than the limit, to notice a file that grew since `fstat`.
    let mut bytes = Vec::new();
    std::fs::File::from(file)
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > max) {
        return Err(ReadError::TooLarge);
    }
    Ok((bytes, Signature::of(&stat)))
}

/// Whether to replace an existing file or only make a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Replace {
    /// Replace `name`, keeping the permission bits of the file it replaces.
    Existing,
    /// Make `name`; fail with `AlreadyExists` if it is there.
    New,
}

/// A write that happened.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Written {
    /// Whether the folder was synced after the rename. `false`: the new file is in place and
    /// every reader sees it, but a crash of the computer in the next seconds could lose it.
    pub(crate) synced: bool,
}

/// Writes `contents` to `name` in `dir` atomically: a temporary file in the same folder, synced,
/// renamed into place, and the folder synced. An error means nothing changed; once the rename
/// happened the write is reported as done, synced or not.
pub(crate) fn write_atomic(
    dir: BorrowedFd<'_>,
    name: &str,
    contents: &[u8],
    replace: Replace,
) -> io::Result<Written> {
    let temp = temp_name(name);
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file_handle = std::fs::File::from(openat(
        dir,
        temp.as_str(),
        flags,
        Mode::from_raw_mode(FILE_MODE),
    )?);
    let result = (|| {
        if replace == Replace::Existing
            && let Some(old) = stat_entry(dir, name)?
            && file_type(&old) == FileType::RegularFile
        {
            fchmod(&file_handle, Mode::from_raw_mode(old.st_mode & 0o777))?;
        }
        (&file_handle).write_all(contents)?;
        fsync(&file_handle)?;
        match replace {
            Replace::Existing => renameat(dir, temp.as_str(), dir, name)?,
            Replace::New => rename_noreplace(dir, &temp, dir, name)?,
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(Written {
            synced: sync_dir(dir).is_ok(),
        }),
        Err(error) => {
            // The temporary file is ours and was never renamed; a failure to remove it leaves a
            // hidden leftover that `Source::sweep_leftovers` removes later.
            let _ = unlinkat(dir, temp.as_str(), AtFlags::empty());
            Err(error)
        }
    }
}

/// Syncs a folder, so a rename in it is on disk.
pub(crate) fn sync_dir(dir: BorrowedFd<'_>) -> io::Result<()> {
    match fsync(dir) {
        // Some file systems (some FUSE ones, older CIFS) cannot sync a folder; the rename itself
        // is still atomic there.
        Ok(()) | Err(Errno::INVAL | Errno::NOTSUP | Errno::ROFS) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// Renames without replacing: fails with `AlreadyExists` when the target is there.
///
/// `renameat2(RENAME_NOREPLACE)` where the file system has it (ext4, XFS, Btrfs, tmpfs…); a hard
/// link and an unlink of the old name for files where it does not (NFS); for folders, and for
/// files where hard links are refused too (some SMB servers), a check and a rename, which a
/// writer on another computer could race (documented in `docs/source-format.md`).
///
/// If the old name of a linked file cannot be removed, the link is taken back, so the file never
/// stays under two names (two files with one id).
pub(crate) fn rename_noreplace(
    old_dir: BorrowedFd<'_>,
    old: &str,
    new_dir: BorrowedFd<'_>,
    new: &str,
) -> io::Result<()> {
    match renameat_with(old_dir, old, new_dir, new, RenameFlags::NOREPLACE) {
        Ok(()) => return Ok(()),
        Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => {}
        Err(errno) => return Err(errno.into()),
    }
    let is_dir = stat_entry(old_dir, old)?.is_some_and(|s| file_type(&s) == FileType::Directory);
    if !is_dir {
        match linkat(old_dir, old, new_dir, new, AtFlags::empty()) {
            Ok(()) => return unlink_after_link(old_dir, old, new_dir, new),
            Err(Errno::PERM | Errno::NOTSUP | Errno::MLINK | Errno::XDEV) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    if stat_entry(new_dir, new)?.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    Ok(renameat(old_dir, old, new_dir, new)?)
}

/// The second half of a rename by hard link: removes the old name, trying twice, and takes the
/// new link back if it cannot.
fn unlink_after_link(
    old_dir: BorrowedFd<'_>,
    old: &str,
    new_dir: BorrowedFd<'_>,
    new: &str,
) -> io::Result<()> {
    let error = match unlinkat(old_dir, old, AtFlags::empty()) {
        Ok(()) => return Ok(()),
        Err(errno) => errno,
    };
    if unlinkat(old_dir, old, AtFlags::empty()).is_ok() {
        return Ok(());
    }
    match unlinkat(new_dir, new, AtFlags::empty()) {
        Ok(()) => Err(error.into()),
        Err(_) => Err(io::Error::other(format!(
            "the file could not be renamed ({error}), and it is now under its old and its new \
             name; remove one of them"
        ))),
    }
}

/// Renames, replacing nothing, and syncs both folders. Returns whether they were synced: once
/// the rename happened it is reported as done, synced or not.
pub(crate) fn rename(
    old_dir: BorrowedFd<'_>,
    old: &str,
    new_dir: BorrowedFd<'_>,
    new: &str,
) -> io::Result<bool> {
    rename_noreplace(old_dir, old, new_dir, new)?;
    let new_synced = sync_dir(new_dir).is_ok();
    Ok(sync_dir(old_dir).is_ok() && new_synced)
}

/// Makes a folder `name` in `dir`.
pub(crate) fn make_dir(dir: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    Ok(mkdirat(dir, name, Mode::from_raw_mode(DIR_MODE))?)
}

/// Removes `name` in `dir`: a file, or a folder with everything in it, never following a
/// symbolic link (a link is removed, not what it points to).
pub(crate) fn remove(dir: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let mut removed = 0;
    remove_at(dir, OsStr::new(name), 0, &mut removed)
}

/// [`remove`] for a name as the folder holds it, which may not be UTF-8.
/// `removed` counts the entries taken away so far in the whole tree.
fn remove_at(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    depth: usize,
    removed: &mut usize,
) -> io::Result<()> {
    if *removed >= MAX_REMOVE_ENTRIES {
        return Err(io::Error::other(
            "the folder holds too many entries to remove",
        ));
    }
    *removed += 1;
    let stat = match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT) => return Ok(()),
        Err(errno) => return Err(errno.into()),
    };
    if file_type(&stat) != FileType::Directory {
        return Ok(unlinkat(dir, name, AtFlags::empty())?);
    }
    if depth >= MAX_REMOVE_DEPTH {
        return Err(io::Error::other("the folder nests too deep to remove"));
    }
    let inner = openat(dir, name, DIR_FLAGS, Mode::empty())?;
    loop {
        let (names, more) = list(inner.as_fd(), REMOVE_BATCH)?;
        for child in &names {
            remove_at(inner.as_fd(), OsStr::from_bytes(child), depth + 1, removed)?;
        }
        if !more {
            break;
        }
    }
    match unlinkat(dir, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether an I/O error means the source as a whole cannot be reached (a network file system
/// that went away, a disk error), rather than one entry being wrong.
pub(crate) fn is_unreachable(error: &io::Error) -> bool {
    let Some(code) = error.raw_os_error() else {
        return false;
    };
    let errno = Errno::from_raw_os_error(code);
    [
        Errno::IO,
        Errno::STALE,
        Errno::NOTCONN,
        Errno::HOSTDOWN,
        Errno::HOSTUNREACH,
        Errno::TIMEDOUT,
        Errno::NETDOWN,
        Errno::NETUNREACH,
        Errno::CONNRESET,
        Errno::CONNABORTED,
        Errno::NODEV,
        Errno::NXIO,
        Errno::SHUTDOWN,
        Errno::REMOTEIO,
    ]
    .contains(&errno)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_replace_atomically_and_keep_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let fd = open_root(dir.path()).unwrap();
        write_atomic(fd.as_fd(), "a.toml", b"one", Replace::New).unwrap();
        let error = write_atomic(fd.as_fd(), "a.toml", b"two", Replace::New).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        std::fs::set_permissions(
            dir.path().join("a.toml"),
            std::os::unix::fs::PermissionsExt::from_mode(0o640),
        )
        .unwrap();
        write_atomic(fd.as_fd(), "a.toml", b"three", Replace::Existing).unwrap();
        assert_eq!(std::fs::read(dir.path().join("a.toml")).unwrap(), b"three");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(dir.path().join("a.toml"))
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o640);
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn reads_are_bounded_and_refuse_links_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let fd = open_root(dir.path()).unwrap();
        std::fs::write(dir.path().join("small"), b"12345").unwrap();
        let (bytes, _) = read_bounded(fd.as_fd(), "small", 5).unwrap();
        assert_eq!(bytes, b"12345");
        assert!(matches!(
            read_bounded(fd.as_fd(), "small", 4),
            Err(ReadError::TooLarge)
        ));
        std::os::unix::fs::symlink("/etc/hostname", dir.path().join("link")).unwrap();
        assert!(matches!(
            read_bounded(fd.as_fd(), "link", 100),
            Err(ReadError::NotRegular)
        ));
        rustix::fs::mknodat(&fd, "fifo", FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        assert!(matches!(
            read_bounded(fd.as_fd(), "fifo", 100),
            Err(ReadError::NotRegular)
        ));
        assert!(matches!(
            read_bounded(fd.as_fd(), "none", 100),
            Err(ReadError::NotFound)
        ));
    }

    #[test]
    fn folders_are_never_entered_through_links() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        let fd = open_root(dir.path()).unwrap();
        assert!(open_dir(fd.as_fd(), "escape").is_err());
        assert!(open_path(fd.as_fd(), &ItemPath::parse("escape").unwrap()).is_err());
    }

    #[test]
    fn removal_takes_links_not_their_targets() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"x").unwrap();
        std::fs::create_dir_all(dir.path().join("gone/inner")).unwrap();
        std::fs::write(dir.path().join("gone/inner/f"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("gone/link")).unwrap();
        // A name that is not UTF-8 is removed as it is.
        let raw = std::ffi::OsStr::from_bytes(b"gone/inner/\xff\xfe");
        std::fs::write(dir.path().join(raw), b"x").unwrap();
        let fd = open_root(dir.path()).unwrap();
        remove(fd.as_fd(), "gone").unwrap();
        assert!(!dir.path().join("gone").exists());
        assert!(outside.path().join("keep").exists());
    }

    #[test]
    fn large_folders_are_listed_and_removed_in_batches() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big");
        std::fs::create_dir(&big).unwrap();
        for n in 0..REMOVE_BATCH * 2 + 7 {
            std::fs::write(big.join(format!("f{n}")), b"").unwrap();
        }
        let fd = open_root(dir.path()).unwrap();
        let inner = open_dir(fd.as_fd(), "big").unwrap();
        let mut count = 0;
        assert!(!each_name(inner.as_fd(), usize::MAX, |_| count += 1).unwrap());
        assert_eq!(count, REMOVE_BATCH * 2 + 7);
        let mut count = 0;
        assert!(each_name(inner.as_fd(), 10, |_| count += 1).unwrap());
        assert_eq!(count, 10);
        remove(fd.as_fd(), "big").unwrap();
        assert!(!big.exists());
    }

    #[test]
    fn rename_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let fd = open_root(dir.path()).unwrap();
        std::fs::write(dir.path().join("a"), b"a").unwrap();
        std::fs::write(dir.path().join("b"), b"b").unwrap();
        let error = rename(fd.as_fd(), "a", fd.as_fd(), "b").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        rename(fd.as_fd(), "a", fd.as_fd(), "c").unwrap();
        assert_eq!(std::fs::read(dir.path().join("c")).unwrap(), b"a");
    }
}
