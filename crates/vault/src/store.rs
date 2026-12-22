//! The vault on disk: its folder, its sibling files, the lock, bounded reads and the atomic save
//! (docs/VAULT-FORMAT.md, "Saving").
//!
//! The folder is opened once, checked through that descriptor, and every later operation is made
//! relative to it (`openat`, `renameat2`, `unlinkat`, `fsync` of the descriptor), so a folder
//! renamed or replaced by a link after the check is never followed.
//!
//! Every step that changes the disk goes through a hook. The product's hook does nothing; the
//! tests' hooks fail a step (a full disk, a failing device) or copy the folder before it (a crash
//! at that point), so every intermediate state of a save is opened and checked.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;

use crate::error::{IoStep, VaultError};
use crate::format::MAX_FILE_BYTES;

/// Called before every step that changes the disk; an error stops the save at that step.
pub(crate) type Hook<'a> = &'a mut dyn FnMut(IoStep) -> io::Result<()>;

/// Whether a missing folder is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Folder {
    /// Opening a vault: a missing folder is *not found*.
    Existing,
    /// Creating a vault: a missing folder is created, mode 0700.
    Create,
}

/// The vault's folder, open, and the names of the vault file and its siblings in it.
#[derive(Debug)]
pub(crate) struct Paths {
    dir: OwnedFd,
    /// The folder's path, resolved, for messages and for listing damaged copies.
    dir_path: PathBuf,
    /// The vault file's path (for messages only; nothing is opened by it).
    pub(crate) main: PathBuf,
    main_name: OsString,
    backup_name: OsString,
    temp_name: OsString,
    backup_temp_name: OsString,
    lock_name: OsString,
}

/// One of the vault's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    Vault,
    Backup,
}

impl Which {
    const fn step(self) -> IoStep {
        match self {
            Self::Vault => IoStep::ReadVault,
            Self::Backup => IoStep::ReadBackup,
        }
    }
}

fn sibling(name: &OsStr, suffix: &str) -> OsString {
    let mut out = name.to_owned();
    out.push(suffix);
    out
}

impl Paths {
    /// Resolves `path`, checks its folder (and, with [`Folder::Create`], creates it first) and
    /// opens it.
    ///
    /// A symbolic link at `path` itself is followed once, here, so the vault is saved next to the
    /// file it points to and the link stays a link. The folder's path is resolved
    /// (`realpath`), its ancestors are checked like OpenSSH's `StrictModes` ([`check_ancestors`]),
    /// and it is opened with `O_DIRECTORY | O_NOFOLLOW`; its owner and mode are checked on that
    /// descriptor ([`check_folder`]).
    pub(crate) fn open(path: &Path, folder: Folder) -> Result<Self, VaultError> {
        let not_a_file = || {
            VaultError::io(IoStep::ResolvePath)(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the vault path does not name a file",
            ))
        };
        let is_link = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        let target = match is_link {
            true => match fs::canonicalize(path) {
                Ok(resolved) => resolved,
                // A link to nothing: kept as it is; opening refuses it, creating does not
                // replace it.
                Err(error) if error.kind() == io::ErrorKind::NotFound => path.to_path_buf(),
                Err(error) => return Err(VaultError::io(IoStep::ResolvePath)(error)),
            },
            false => path.to_path_buf(),
        };
        let name = target.file_name().ok_or_else(not_a_file)?.to_owned();
        let parent = match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        if folder == Folder::Create {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&parent)
                .map_err(VaultError::io(IoStep::CreateFolder))?;
        }
        let dir_path = match fs::canonicalize(&parent) {
            Ok(resolved) => resolved,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(VaultError::NotFound);
            }
            Err(error) => return Err(VaultError::io(IoStep::CheckFolder)(error)),
        };
        check_ancestors(&dir_path, home().as_deref())?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir =
            rustix::fs::open(&dir_path, flags, Mode::empty()).map_err(|errno| match errno {
                Errno::NOENT => VaultError::NotFound,
                errno => VaultError::io(IoStep::CheckFolder)(errno.into()),
            })?;
        let stat =
            rustix::fs::fstat(&dir).map_err(|e| VaultError::io(IoStep::CheckFolder)(e.into()))?;
        check_folder(&stat)?;
        Ok(Self {
            dir,
            main: dir_path.join(&name),
            dir_path,
            backup_name: sibling(&name, ".bak"),
            temp_name: sibling(&name, ".tmp"),
            backup_temp_name: sibling(&name, ".bak.tmp"),
            lock_name: sibling(&name, ".lock"),
            main_name: name,
        })
    }

    const fn name(&self, which: Which) -> &OsString {
        match which {
            Which::Vault => &self.main_name,
            Which::Backup => &self.backup_name,
        }
    }

    /// The prefix of the names damaged vault files are moved aside to.
    fn damaged_prefix(&self) -> OsString {
        sibling(&self.main_name, ".damaged-")
    }

    /// The `attempt`-th name for a damaged vault file moved aside at `seconds`:
    /// `<vault>.damaged-<seconds>`, then `<vault>.damaged-<seconds>-<attempt>`.
    fn damaged(&self, seconds: u64, attempt: u32) -> OsString {
        let mut name = self.damaged_prefix();
        if attempt == 0 {
            name.push(seconds.to_string());
        } else {
            name.push(format!("{seconds}-{attempt}"));
        }
        name
    }
}

/// The user's home folder, resolved, if `$HOME` names one.
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .and_then(|home| fs::canonicalize(home).ok())
}

fn owned_by_me_or_root(stat: &Stat) -> bool {
    let me = rustix::process::geteuid().as_raw();
    stat.st_uid == me || stat.st_uid == 0
}

/// Checks the vault's folder itself, on its open descriptor: it belongs to the user (or to root)
/// and neither its group nor others can write to it. Otherwise another user could remove,
/// replace or pre-create the vault's files.
fn check_folder(stat: &Stat) -> Result<(), VaultError> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(VaultError::io(IoStep::CheckFolder)(io::Error::new(
            io::ErrorKind::NotADirectory,
            "the vault's folder is not a folder",
        )));
    }
    if !owned_by_me_or_root(stat) {
        return Err(VaultError::UnsafeFolder("belongs to another user"));
    }
    if stat.st_mode & 0o022 != 0 {
        return Err(VaultError::UnsafeFolder(
            "can be written by other users or by its group",
        ));
    }
    Ok(())
}

/// Checks every folder above the vault's, up to the home folder when the vault is inside it
/// (else up to `/`), as OpenSSH's `StrictModes` does: each belongs to the user or to root, and
/// no other user can rename the folder below it. A folder others can write to is accepted only
/// with the sticky bit (like `/tmp`): then only the owner of an entry can rename or remove it.
fn check_ancestors(dir: &Path, home: Option<&Path>) -> Result<(), VaultError> {
    let home = home.filter(|home| dir.starts_with(home));
    let mut current = dir.parent();
    while let Some(folder) = current {
        if home.is_some_and(|home| !folder.starts_with(home)) {
            break;
        }
        let stat =
            rustix::fs::stat(folder).map_err(|e| VaultError::io(IoStep::CheckFolder)(e.into()))?;
        if !owned_by_me_or_root(&stat) {
            return Err(VaultError::UnsafeFolder(
                "is inside a folder that belongs to another user",
            ));
        }
        let sticky = stat.st_mode & 0o1000 != 0;
        if stat.st_mode & 0o022 != 0 && !sticky {
            return Err(VaultError::UnsafeFolder(
                "is inside a folder that other users or its group can write to",
            ));
        }
        current = folder.parent();
    }
    Ok(())
}

/// The vault's lock: an exclusive `flock` on `<vault>.lock`, held while the vault is open, so a
/// second my-cm cannot open (and later overwrite) the same vault. Released when dropped.
#[derive(Debug)]
pub(crate) struct Lock {
    _file: File,
}

/// Opens `name` in the vault's folder: never through a symbolic link, never blocking on a FIFO
/// or a device put in its place, and only a regular file (else [`VaultError::NotAFile`]).
fn open_at(
    paths: &Paths,
    name: &OsStr,
    flags: OFlags,
    mode: Mode,
    step: IoStep,
) -> Result<File, VaultError> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(&paths.dir, name, flags, mode).map_err(|errno| match errno {
        // O_NOFOLLOW on a link.
        Errno::LOOP => VaultError::NotAFile(step),
        errno => VaultError::io(step)(errno.into()),
    })?;
    let file = File::from(fd);
    let regular = file.metadata().map_err(VaultError::io(step))?.is_file();
    if regular {
        Ok(file)
    } else {
        Err(VaultError::NotAFile(step))
    }
}

pub(crate) fn lock(paths: &Paths) -> Result<Lock, VaultError> {
    let file = open_at(
        paths,
        &paths.lock_name,
        OFlags::RDWR | OFlags::CREATE,
        Mode::from_raw_mode(0o600),
        IoStep::Lock,
    )?;
    match file.try_lock() {
        Ok(()) => Ok(Lock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(VaultError::InUse),
        Err(TryLockError::Error(error)) => Err(VaultError::io(IoStep::Lock)(error)),
    }
}

/// What reading a vault file found.
pub(crate) enum Found {
    Bytes(Vec<u8>),
    Missing,
    /// Larger than [`MAX_FILE_BYTES`]; only the first bytes past the limit were read.
    TooLarge,
}

/// Reads a whole file of the vault, never more than one byte past [`MAX_FILE_BYTES`].
pub(crate) fn read(paths: &Paths, which: Which) -> Result<Found, VaultError> {
    let step = which.step();
    let file = match open_at(
        paths,
        paths.name(which),
        OFlags::RDONLY,
        Mode::empty(),
        step,
    ) {
        Ok(file) => file,
        Err(VaultError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(Found::Missing);
        }
        Err(error) => return Err(error),
    };
    let limit = MAX_FILE_BYTES as u64 + 1;
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(VaultError::io(step))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Ok(Found::TooLarge);
    }
    Ok(Found::Bytes(bytes))
}

/// Whether anything (a file, a link, anything else) has the name `name` in the folder.
fn exists_io(paths: &Paths, name: &OsStr) -> io::Result<bool> {
    match rustix::fs::statat(&paths.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(errno) => Err(errno.into()),
    }
}

fn exists(paths: &Paths, name: &OsStr) -> Result<bool, VaultError> {
    exists_io(paths, name).map_err(VaultError::io(IoStep::ReadVault))
}

/// Whether a backup file exists.
pub(crate) fn backup_exists(paths: &Paths) -> Result<bool, VaultError> {
    exists(paths, &paths.backup_name)
}

/// Whether a vault file or a backup exists.
pub(crate) fn vault_exists(paths: &Paths) -> Result<bool, VaultError> {
    Ok(exists(paths, &paths.main_name)? || exists(paths, &paths.backup_name)?)
}

fn unlink(paths: &Paths, name: &OsStr) -> io::Result<()> {
    match rustix::fs::unlinkat(&paths.dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// Removes the temporary files an interrupted save left behind. Called with the lock held, after
/// the vault opened: no save is running.
pub(crate) fn remove_stale(paths: &Paths) -> Result<(), VaultError> {
    for name in [&paths.temp_name, &paths.backup_temp_name] {
        unlink(paths, name).map_err(VaultError::io(IoStep::RemoveStale))?;
    }
    Ok(())
}

/// The names of the copies of damaged vault files moved aside by earlier saves
/// (`<vault>.damaged-*`, regular files only), sorted.
fn damaged_names(paths: &Paths) -> Result<Vec<OsString>, VaultError> {
    let prefix = paths.damaged_prefix();
    let prefix = prefix.as_bytes();
    let list = |e: Errno| VaultError::io(IoStep::ListFolder)(e.into());
    let mut names = Vec::new();
    for item in rustix::fs::Dir::read_from(&paths.dir).map_err(list)? {
        let item = item.map_err(list)?;
        let name = OsStr::from_bytes(item.file_name().to_bytes());
        let named = name
            .as_bytes()
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty());
        if !named {
            continue;
        }
        let stat = rustix::fs::statat(&paths.dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(list)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// The copies of damaged vault files, as paths, sorted.
pub(crate) fn damaged_copies(paths: &Paths) -> Result<Vec<PathBuf>, VaultError> {
    Ok(damaged_names(paths)?
        .into_iter()
        .map(|name| paths.dir_path.join(name))
        .collect())
}

/// Removes one of [`damaged_copies`]. Returns whether `path` was one (nothing else is removed).
pub(crate) fn remove_damaged(paths: &Paths, path: &Path) -> Result<bool, VaultError> {
    let Some(name) = path.file_name() else {
        return Ok(false);
    };
    if path.parent() != Some(paths.dir_path.as_path())
        || !damaged_names(paths)?.iter().any(|copy| copy == name)
    {
        return Ok(false);
    }
    unlink(paths, name).map_err(VaultError::io(IoStep::RemoveDamaged))?;
    rustix::fs::fsync(&paths.dir).map_err(|e| VaultError::io(IoStep::SyncFolder)(e.into()))?;
    Ok(true)
}

/// Moves the damaged vault file aside, to a name no file has: `renameat2(RENAME_NOREPLACE)`
/// never replaces one (an earlier damaged copy from the same second, say). On a file system
/// without it (EINVAL), the name is checked first; the lock keeps other my-cm processes out.
fn move_damaged(paths: &Paths) -> io::Result<()> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let dir = &paths.dir;
    for attempt in 0..1000 {
        let target = paths.damaged(seconds, attempt);
        match rustix::fs::renameat_with(dir, &paths.main_name, dir, &target, RenameFlags::NOREPLACE)
        {
            Ok(()) => return Ok(()),
            Err(Errno::EXIST) => {}
            Err(Errno::INVAL | Errno::NOSYS) => {
                if !exists_io(paths, &target)? {
                    return Ok(rustix::fs::renameat(dir, &paths.main_name, dir, &target)?);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many damaged copies of the vault",
    ))
}

fn step<T>(
    hook: Hook<'_>,
    step: IoStep,
    f: impl FnOnce() -> io::Result<T>,
) -> Result<T, VaultError> {
    hook(step).and_then(|()| f()).map_err(VaultError::io(step))
}

fn sync_folder(paths: &Paths, hook: Hook<'_>) -> Result<(), VaultError> {
    step(hook, IoStep::SyncFolder, || {
        Ok(rustix::fs::fsync(&paths.dir)?)
    })
}

fn rename(paths: &Paths, from: &OsStr, to: &OsStr) -> io::Result<()> {
    Ok(rustix::fs::renameat(&paths.dir, from, &paths.dir, to)?)
}

/// Writes `bytes` to a new file `name` (mode 0600) and flushes it to disk. A file left at
/// `name` by an interrupted save is removed first: the lock says no one else is saving.
fn write_new(paths: &Paths, name: &OsStr, bytes: &[u8], hook: Hook<'_>) -> Result<(), VaultError> {
    step(hook, IoStep::RemoveStale, || unlink(paths, name))?;
    let mut file = step(hook, IoStep::CreateTemp, || {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
        let fd = rustix::fs::openat(
            &paths.dir,
            name,
            flags | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        Ok(File::from(fd))
    })?;
    step(hook, IoStep::WriteTemp, || file.write_all(bytes))?;
    step(hook, IoStep::SyncTemp, || file.sync_all())
}

/// Renames the temporary backup over the backup. A folder in the backup's place is
/// [`VaultError::NotAFile`]: the user has to move it away (a link or any other file is replaced
/// itself, never followed).
fn rename_backup(paths: &Paths, hook: Hook<'_>) -> Result<(), VaultError> {
    step(hook, IoStep::RenameBackup, || {
        rename(paths, &paths.backup_temp_name, &paths.backup_name)
    })
    .map_err(|error| match error {
        VaultError::Io { step, source }
            if matches!(
                source.kind(),
                io::ErrorKind::IsADirectory | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            VaultError::NotAFile(step)
        }
        error => error,
    })
}

/// Writes the first version of a new vault. Refuses when a vault or a backup is already there.
pub(crate) fn create(paths: &Paths, bytes: &[u8], hook: Hook<'_>) -> Result<(), VaultError> {
    if vault_exists(paths)? {
        return Err(VaultError::AlreadyExists);
    }
    let result = write_new(paths, &paths.temp_name, bytes, hook)
        .and_then(|()| {
            step(hook, IoStep::RenameVault, || {
                rename(paths, &paths.temp_name, &paths.main_name)
            })
        })
        .and_then(|()| sync_folder(paths, hook));
    if result.is_err() {
        let _ = unlink(paths, &paths.temp_name);
    }
    result
}

/// What happens to the backup in a save.
pub(crate) enum Backup<'a> {
    /// The backup already holds the previous version (the vault was recovered from it).
    Keep,
    /// The backup becomes these bytes, the version being replaced, before the vault file changes.
    Previous(&'a [u8]),
    /// The backup becomes the new version too, after the vault file changed: a way to open the
    /// vault was removed or replaced, and the previous version (which still has it) must not
    /// stay on disk.
    New,
}

/// One save.
pub(crate) struct Save<'a> {
    pub(crate) new: &'a [u8],
    /// The bytes the vault file must still hold, or `None` when the vault was recovered from its
    /// backup (the vault file is damaged or missing and is moved aside, never overwritten).
    pub(crate) expected: Option<&'a [u8]>,
    pub(crate) backup: Backup<'a>,
}

/// A save that failed.
#[derive(Debug)]
pub(crate) struct Failed {
    pub(crate) error: VaultError,
    /// The vault file had already been replaced by the new version when the failure came (in
    /// the folder flush after it, or while the backup was retired): the new version is the one
    /// on disk, though perhaps not yet durable.
    pub(crate) replaced: bool,
}

/// Saves atomically. At every point (crash or failure) the vault file is either the previous
/// version or the new one, complete, and a crash leaves at most temporary files behind.
pub(crate) fn save(paths: &Paths, plan: &Save<'_>, hook: Hook<'_>) -> Result<(), Failed> {
    let mut replaced = false;
    let result = save_steps(paths, plan, hook, &mut replaced);
    result.map_err(|error| {
        // Best effort: the next open or save removes them anyway.
        let _ = unlink(paths, &paths.temp_name);
        let _ = unlink(paths, &paths.backup_temp_name);
        Failed { error, replaced }
    })
}

fn save_steps(
    paths: &Paths,
    plan: &Save<'_>,
    hook: Hook<'_>,
    replaced: &mut bool,
) -> Result<(), VaultError> {
    match plan.expected {
        Some(expected) => match read(paths, Which::Vault)? {
            Found::Bytes(bytes) if bytes == expected => {}
            _ => return Err(VaultError::ChangedOnDisk),
        },
        None => {
            if exists(paths, &paths.main_name)? {
                step(hook, IoStep::MoveDamaged, || move_damaged(paths))?;
                sync_folder(paths, hook)?;
            }
        }
    }

    write_new(paths, &paths.temp_name, plan.new, hook)?;
    if let Backup::Previous(previous) = plan.backup {
        write_new(paths, &paths.backup_temp_name, previous, hook)?;
        rename_backup(paths, hook)?;
        sync_folder(paths, hook)?;
    }
    step(hook, IoStep::RenameVault, || {
        rename(paths, &paths.temp_name, &paths.main_name)
    })?;
    *replaced = true;
    sync_folder(paths, hook)?;
    if let Backup::New = plan.backup {
        write_new(paths, &paths.backup_temp_name, plan.new, hook)?;
        rename_backup(paths, hook)?;
        sync_folder(paths, hook)?;
    }
    Ok(())
}

#[cfg(test)]
impl Paths {
    pub(crate) fn backup(&self) -> PathBuf {
        self.dir_path.join(&self.backup_name)
    }
    pub(crate) fn temp(&self) -> PathBuf {
        self.dir_path.join(&self.temp_name)
    }
    pub(crate) fn backup_temp(&self) -> PathBuf {
        self.dir_path.join(&self.backup_temp_name)
    }
    pub(crate) fn lock_path(&self) -> PathBuf {
        self.dir_path.join(&self.lock_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn none() -> impl FnMut(IoStep) -> io::Result<()> {
        |_| Ok(())
    }

    fn open_paths(path: &Path) -> Result<Paths, VaultError> {
        Paths::open(path, Folder::Create)
    }

    fn io_kind(result: Result<Paths, VaultError>) -> io::ErrorKind {
        match result {
            Err(VaultError::Io { source, .. }) => source.kind(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn siblings_sit_next_to_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().canonicalize().unwrap();
        let paths = open_paths(&dir.path().join("vault.mycm")).unwrap();
        assert_eq!(paths.main, folder.join("vault.mycm"));
        assert_eq!(paths.backup(), folder.join("vault.mycm.bak"));
        assert_eq!(paths.temp(), folder.join("vault.mycm.tmp"));
        assert_eq!(paths.backup_temp(), folder.join("vault.mycm.bak.tmp"));
        assert_eq!(paths.lock_path(), folder.join("vault.mycm.lock"));
        // `..` and `.` in the folder's path are resolved before anything is opened.
        fs::create_dir(dir.path().join("sub")).unwrap();
        let roundabout = dir
            .path()
            .join("sub")
            .join("..")
            .join(".")
            .join("vault.mycm");
        assert_eq!(
            open_paths(&roundabout).unwrap().main,
            folder.join("vault.mycm")
        );
        assert_eq!(
            io_kind(Paths::open(Path::new("/"), Folder::Existing)),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            io_kind(Paths::open(&dir.path().join(".."), Folder::Existing)),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn symlinked_vault_is_saved_next_to_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("real");
        fs::create_dir(&target_dir).unwrap();
        fs::write(target_dir.join("vault.mycm"), b"x").unwrap();
        let link = dir.path().join("link.mycm");
        std::os::unix::fs::symlink(target_dir.join("vault.mycm"), &link).unwrap();
        let paths = open_paths(&link).unwrap();
        assert_eq!(
            paths.main,
            target_dir.canonicalize().unwrap().join("vault.mycm")
        );
        assert_eq!(paths.backup().parent(), paths.main.parent());
    }

    #[test]
    fn lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        let first = lock(&paths).unwrap();
        assert!(matches!(lock(&paths), Err(VaultError::InUse)));
        drop(first);
        lock(&paths).unwrap();
    }

    #[test]
    fn created_files_are_private_and_create_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        create(&paths, b"one", &mut none()).unwrap();
        let mode = fs::metadata(&paths.main).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(matches!(
            create(&paths, b"two", &mut none()),
            Err(VaultError::AlreadyExists)
        ));
        assert_eq!(fs::read(&paths.main).unwrap(), b"one");
        // A backup alone also counts as a vault.
        fs::rename(&paths.main, paths.backup()).unwrap();
        assert!(matches!(
            create(&paths, b"two", &mut none()),
            Err(VaultError::AlreadyExists)
        ));
    }

    #[test]
    fn save_keeps_the_previous_version_and_notices_changes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        create(&paths, b"one", &mut none()).unwrap();
        let plan = Save {
            new: b"two",
            expected: Some(b"one"),
            backup: Backup::Previous(b"one"),
        };
        save(&paths, &plan, &mut none()).unwrap();
        assert_eq!(fs::read(&paths.main).unwrap(), b"two");
        assert_eq!(fs::read(paths.backup()).unwrap(), b"one");
        let mode = fs::metadata(paths.backup()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Something else wrote the file: nothing is written.
        fs::write(&paths.main, b"other").unwrap();
        let plan = Save {
            new: b"three",
            expected: Some(b"two"),
            backup: Backup::Previous(b"two"),
        };
        assert!(matches!(
            save(&paths, &plan, &mut none()),
            Err(Failed {
                error: VaultError::ChangedOnDisk,
                replaced: false
            })
        ));
        assert_eq!(fs::read(&paths.main).unwrap(), b"other");
        assert_eq!(fs::read(paths.backup()).unwrap(), b"one");
        // Removed: also a change.
        fs::remove_file(&paths.main).unwrap();
        assert!(matches!(
            save(&paths, &plan, &mut none()),
            Err(Failed {
                error: VaultError::ChangedOnDisk,
                replaced: false
            })
        ));
    }

    #[test]
    fn save_after_recovery_moves_the_damaged_file_aside() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        fs::write(&paths.main, b"damaged").unwrap();
        fs::write(paths.backup(), b"good").unwrap();
        let plan = Save {
            new: b"repaired",
            expected: None,
            backup: Backup::Keep,
        };
        save(&paths, &plan, &mut none()).unwrap();
        assert_eq!(fs::read(&paths.main).unwrap(), b"repaired");
        assert_eq!(fs::read(paths.backup()).unwrap(), b"good");
        let aside: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("v.damaged-"))
            .collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(fs::read(dir.path().join(&aside[0])).unwrap(), b"damaged");
    }

    #[test]
    fn save_with_a_new_backup_leaves_no_previous_version() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        create(&paths, b"old", &mut none()).unwrap();
        let plan = Save {
            new: b"new",
            expected: Some(b"old"),
            backup: Backup::New,
        };
        save(&paths, &plan, &mut none()).unwrap();
        assert_eq!(fs::read(&paths.main).unwrap(), b"new");
        assert_eq!(fs::read(paths.backup()).unwrap(), b"new");
    }

    #[test]
    fn leftover_temporary_files_do_not_block_a_save() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        create(&paths, b"one", &mut none()).unwrap();
        fs::write(paths.temp(), b"stale").unwrap();
        fs::write(paths.backup_temp(), b"stale").unwrap();
        let plan = Save {
            new: b"two",
            expected: Some(b"one"),
            backup: Backup::Previous(b"one"),
        };
        save(&paths, &plan, &mut none()).unwrap();
        assert_eq!(fs::read(&paths.main).unwrap(), b"two");
        assert!(!paths.temp().exists());
        assert!(!paths.backup_temp().exists());
    }

    #[test]
    fn damaged_files_never_replace_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        // Three damaged versions moved aside within the same second keep three names.
        for content in [b"one", b"two", b"six"] {
            fs::write(&paths.main, content).unwrap();
            move_damaged(&paths).unwrap();
        }
        let copies = damaged_copies(&paths).unwrap();
        assert_eq!(copies.len(), 3, "{copies:?}");
        let mut contents: Vec<Vec<u8>> = copies.iter().map(|c| fs::read(c).unwrap()).collect();
        contents.sort();
        assert_eq!(
            contents,
            [b"one".to_vec(), b"six".to_vec(), b"two".to_vec()]
        );
        // Only files named after this vault count, and only they are removed.
        fs::write(dir.path().join("v.damaged-"), b"x").unwrap();
        fs::write(dir.path().join("w.damaged-1"), b"x").unwrap();
        fs::create_dir(dir.path().join("v.damaged-dir")).unwrap();
        assert_eq!(damaged_copies(&paths).unwrap(), copies);
        assert!(!remove_damaged(&paths, &dir.path().join("w.damaged-1")).unwrap());
        assert!(dir.path().join("w.damaged-1").exists());
        assert!(remove_damaged(&paths, &copies[0]).unwrap());
        assert_eq!(damaged_copies(&paths).unwrap().len(), 2);
    }

    #[test]
    fn only_regular_files_are_read_and_links_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        let refused = |which: Which| match read(&paths, which) {
            Err(VaultError::NotAFile(step)) => assert_eq!(step, which.step()),
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("read {which:?}"),
        };
        // A FIFO in the vault's place: refused at once, never waited on.
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &paths.main,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        refused(Which::Vault);
        fs::remove_file(&paths.main).unwrap();
        // A folder.
        fs::create_dir(&paths.main).unwrap();
        refused(Which::Vault);
        fs::remove_dir(&paths.main).unwrap();
        // A link put in place of the backup or the lock file after the folder was opened.
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, b"someone else's file").unwrap();
        std::os::unix::fs::symlink(&elsewhere, paths.backup()).unwrap();
        refused(Which::Backup);
        std::os::unix::fs::symlink(&elsewhere, paths.lock_path()).unwrap();
        assert!(matches!(
            lock(&paths),
            Err(VaultError::NotAFile(IoStep::Lock))
        ));
        assert_eq!(fs::read(&elsewhere).unwrap(), b"someone else's file");
        // A backup that cannot be read says so, with the system's reason.
        fs::remove_file(paths.backup()).unwrap();
        fs::write(paths.backup(), b"x").unwrap();
        fs::set_permissions(paths.backup(), fs::Permissions::from_mode(0o000)).unwrap();
        if rustix::process::geteuid().as_raw() != 0 {
            match read(&paths, Which::Backup) {
                Err(VaultError::Io { step, source }) => {
                    assert_eq!(step, IoStep::ReadBackup);
                    assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
                }
                Err(other) => panic!("{other:?}"),
                Ok(_) => panic!("read an unreadable backup"),
            }
        }
    }

    #[test]
    fn every_operation_stays_in_the_folder_that_was_checked() {
        // The folder is swapped for a link to another folder after it was opened: everything
        // still happens in the folder that was checked, nothing in the other one.
        let dir = tempfile::tempdir().unwrap();
        let checked = dir.path().join("checked");
        let paths = open_paths(&checked.join("v")).unwrap();
        let moved = dir.path().join("moved");
        fs::rename(&checked, &moved).unwrap();
        let other = dir.path().join("other");
        fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&other, &checked).unwrap();

        let _lock = lock(&paths).unwrap();
        create(&paths, b"one", &mut none()).unwrap();
        let plan = Save {
            new: b"two",
            expected: Some(b"one"),
            backup: Backup::Previous(b"one"),
        };
        save(&paths, &plan, &mut none()).unwrap();
        assert!(matches!(read(&paths, Which::Vault), Ok(Found::Bytes(b)) if b == b"two"));
        assert_eq!(fs::read(moved.join("v")).unwrap(), b"two");
        assert_eq!(fs::read(moved.join("v.bak")).unwrap(), b"one");
        assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
    }

    #[test]
    fn the_folder_must_be_private() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("f");
        // Opening never creates the folder: a missing one means no vault.
        assert!(matches!(
            Paths::open(&folder.join("v"), Folder::Existing),
            Err(VaultError::NotFound)
        ));
        assert!(!folder.exists());
        open_paths(&folder.join("v")).unwrap();
        let mode = fs::metadata(&folder).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
        for (shared, ok) in [
            (0o1777, false),
            (0o730, false),
            (0o702, false),
            (0o755, true),
        ] {
            fs::set_permissions(&folder, fs::Permissions::from_mode(shared)).unwrap();
            let opened = Paths::open(&folder.join("v"), Folder::Existing);
            assert_eq!(opened.is_ok(), ok, "{shared:o}");
            if !ok {
                assert!(matches!(opened, Err(VaultError::UnsafeFolder(_))));
            }
        }
        // A file where the folder should be.
        fs::write(dir.path().join("plain"), b"x").unwrap();
        assert_eq!(
            io_kind(Paths::open(
                &dir.path().join("plain").join("v"),
                Folder::Existing
            )),
            io::ErrorKind::NotADirectory
        );
        // A link as the folder is resolved and its target checked (here: private, so allowed).
        std::os::unix::fs::symlink(&folder, dir.path().join("link")).unwrap();
        let through = Paths::open(&dir.path().join("link").join("v"), Folder::Existing).unwrap();
        assert_eq!(through.main, folder.canonicalize().unwrap().join("v"));
    }

    #[test]
    fn the_folders_above_must_be_safe_too() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().canonicalize().unwrap();
        let middle = top.join("middle");
        let folder = middle.join("vault");
        fs::create_dir_all(&folder).unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        // Checked up to `home` when the vault is inside it; the folders above `home` are not
        // looked at then (a test cannot make `/` or the temporary folder unsafe).
        let home = Some(top.as_path());
        check_ancestors(&folder, home).unwrap();
        for (mode, ok) in [
            (0o775, false),
            (0o757, false),
            (0o1777, true),
            (0o755, true),
        ] {
            fs::set_permissions(&middle, fs::Permissions::from_mode(mode)).unwrap();
            let checked = check_ancestors(&folder, home);
            assert_eq!(checked.is_ok(), ok, "{mode:o}");
            if !ok {
                assert!(matches!(checked, Err(VaultError::UnsafeFolder(_))));
            }
        }
        // `home` itself is checked.
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&top, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            check_ancestors(&folder, home),
            Err(VaultError::UnsafeFolder(_))
        ));
        fs::set_permissions(&top, fs::Permissions::from_mode(0o700)).unwrap();
        // Outside `home`, every folder up to `/` is checked; this machine's are all safe.
        check_ancestors(&folder, Some(Path::new("/nonexistent-home"))).unwrap();
        check_ancestors(&folder, None).unwrap();
    }

    #[test]
    fn read_stops_past_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("big")).unwrap();
        assert!(matches!(read(&paths, Which::Vault), Ok(Found::Missing)));
        let file = File::create(&paths.main).unwrap();
        file.set_len(MAX_FILE_BYTES as u64 + 10).unwrap();
        assert!(matches!(read(&paths, Which::Vault), Ok(Found::TooLarge)));
    }
}
