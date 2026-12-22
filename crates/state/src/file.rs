//! The store's folder and files on disk: where they are, the checks made before SQLite opens
//! anything, and moving a damaged database aside.
//!
//! The folder is made mode 0700, resolved once (`realpath`), checked like OpenSSH's
//! `StrictModes` (it and every folder above it belong to the user or to root and no one else can
//! write to them), and opened; the checks of its files are made through that descriptor
//! (`fstatat`, `openat` with `O_NOFOLLOW`). SQLite then opens the database by the resolved path
//! with `SQLITE_OPEN_NOFOLLOW`, which refuses a symbolic link anywhere in it, and opens every
//! file of its own with `O_NOFOLLOW`; since no other user can write to the folder or any folder
//! above it, nothing can be swapped in between the check and the open.
//!
//! The database file is made by us, mode 0600, before SQLite opens it, so SQLite never creates
//! it with its default 0644; SQLite gives its `-wal`, `-shm` and `-journal` files the mode and
//! owner of the database file.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;

use crate::error::{Damage, IoStep, StateError};

/// my-cm's folder in the state directory.
const APP_DIR: &str = "my-cm";
/// The database's name in it.
const FILE_NAME: &str = "state.sqlite";
/// SQLite's own files beside a database: the write-ahead log, its shared-memory index, and the
/// rollback journal (used on network file systems instead of the log).
pub(crate) const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];
/// What a damaged database is renamed to: `<name>.damaged-<seconds>[-<n>]`, its SQLite files
/// beside it with their suffixes.
const DAMAGED_INFIX: &str = ".damaged-";
/// The lock file beside the database: `<name>.lock`.
const LOCK_SUFFIX: &str = ".lock";
/// How many damaged copies are kept, newest first; older ones are removed when a newer one is
/// made. Local state is not precious (losing it asks approvals again, never grants them), and a
/// disk that damages it again and again must not fill the folder.
pub const MAX_DAMAGED_COPIES: usize = 3;

/// The local state's file for this user, from the environment: `$XDG_STATE_HOME/my-cm/
/// state.sqlite`, else `$HOME/.local/state/my-cm/state.sqlite` (ARCHITECTURE section 3). `None`
/// when neither names a full path.
pub fn default_path() -> Option<PathBuf> {
    default_path_from(std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME"))
}

/// [`default_path`] from given values. Per the XDG Base Directory specification, an
/// `XDG_STATE_HOME` that is empty or not absolute is ignored and `$HOME/.local/state` is used.
pub fn default_path_from(
    xdg_state_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    let absolute =
        |value: Option<OsString>| value.map(PathBuf::from).filter(|path| path.is_absolute());
    let state = absolute(xdg_state_home)
        .or_else(|| absolute(home).map(|home| home.join(".local/state")))?;
    Some(state.join(APP_DIR).join(FILE_NAME))
}

/// The store's folder, open and checked, and its database's name in it.
#[derive(Debug)]
pub(crate) struct Place {
    dir: OwnedFd,
    /// The folder, resolved.
    dir_path: PathBuf,
    /// The database's name.
    name: OsString,
}

impl Place {
    /// Makes the folder of `path` if it is missing (mode 0700), resolves it, checks it and the
    /// folders above it, takes group and other permissions off it, and opens it.
    pub(crate) fn prepare(path: &Path) -> Result<Self, StateError> {
        let invalid = |what: &str| {
            StateError::io(IoStep::CheckFolder)(io::Error::new(io::ErrorKind::InvalidInput, what))
        };
        if !path.is_absolute() {
            return Err(invalid("the local state path is not a full path"));
        }
        let name = path
            .file_name()
            .ok_or_else(|| invalid("the local state path does not name a file"))?
            .to_owned();
        let parent = path
            .parent()
            .ok_or_else(|| invalid("the local state path has no folder"))?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(StateError::io(IoStep::CreateFolder))?;
        let dir_path = fs::canonicalize(parent).map_err(StateError::io(IoStep::CheckFolder))?;
        check_ancestors(&dir_path, home().as_deref())?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = rustix::fs::open(&dir_path, flags, Mode::empty())
            .map_err(|e| StateError::io(IoStep::CheckFolder)(e.into()))?;
        let stat =
            rustix::fs::fstat(&dir).map_err(|e| StateError::io(IoStep::CheckFolder)(e.into()))?;
        check_folder(&stat)?;
        let mode = stat.st_mode & 0o7777;
        if stat.st_uid == my_uid() && mode & 0o077 != 0 {
            rustix::fs::fchmod(&dir, Mode::from_raw_mode(mode & 0o700))
                .map_err(|e| StateError::io(IoStep::CheckFolder)(e.into()))?;
        }
        Ok(Self {
            dir,
            dir_path,
            name,
        })
    }

    /// The database's path, resolved, which SQLite opens.
    pub(crate) fn file(&self) -> PathBuf {
        self.dir_path.join(&self.name)
    }

    fn sibling(&self, base: &OsStr, suffix: &str) -> OsString {
        let mut out = base.to_owned();
        out.push(suffix);
        out
    }

    /// Checks the database file and SQLite's files beside it before SQLite opens them, and makes
    /// the database file (mode 0600) when it is missing. Returns the damage found, if any:
    /// something other than a regular file at one of the names, a file of another user, or one
    /// with other names (hard links). A file of ours with another mode is set to 0600; one the
    /// user still cannot read and write is [`StateError::Unreadable`].
    ///
    /// **No existing file is opened here.** Closing any descriptor of a file drops every POSIX
    /// lock the process holds on it, SQLite's included (SQLite's "How To Corrupt An SQLite
    /// Database File", 2.2). Existing files are checked by name in the checked folder
    /// (`statat`, `accessat`, `chmodat`, none following a link); the only descriptor opened
    /// and closed is that of a file made here. Closing it cannot drop another connection's
    /// lock: called only with this place's [`Lock`] held, and the process holds at most one
    /// lock, so one handle, per store ([`Place::lock`]); no other SQLite connection of this
    /// process has the file open. Another process's locks are its own and are not touched.
    pub(crate) fn check_files(&self) -> Result<Option<Damage>, StateError> {
        for suffix in SIDECARS {
            let name = self.sibling(&self.name, suffix);
            if let Inspected::Damaged(damage) = self.inspect(&name)? {
                return Ok(Some(damage));
            }
        }
        match self.inspect(&self.name)? {
            Inspected::Damaged(damage) => return Ok(Some(damage)),
            Inspected::Mine => return Ok(None),
            Inspected::Missing => {}
        }
        let flags = OFlags::RDWR
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&self.dir, &self.name, flags, Mode::from_raw_mode(0o600))
        {
            Ok(fd) => fd,
            // Made meanwhile by another my-cm: checked as any existing file.
            Err(Errno::EXIST) => {
                return match self.inspect(&self.name)? {
                    Inspected::Damaged(damage) => Ok(Some(damage)),
                    _ => Ok(None),
                };
            }
            Err(errno) => return Err(StateError::io(IoStep::OpenFile)(errno.into())),
        };
        // The umask may have taken more than group and other away.
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600))
            .map_err(|e| StateError::io(IoStep::OpenFile)(e.into()))?;
        File::from(fd)
            .sync_all()
            .map_err(StateError::io(IoStep::OpenFile))?;
        self.sync()?;
        Ok(None)
    }

    /// What is at `name`, not following a link: missing, a regular file of the user's with no
    /// other name that the user can read and write (its mode set to 0600 if it was anything
    /// else), or damaged. A file of the user's that the user still cannot read or write (an
    /// immutable file, a security module's refusal) is [`StateError::Unreadable`], not damage:
    /// moving it aside would not make the next one readable, and every start would push a real
    /// copy out.
    fn inspect(&self, name: &OsStr) -> Result<Inspected, StateError> {
        let failed = |errno: Errno| StateError::io(IoStep::OpenFile)(errno.into());
        let stat = match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(Inspected::Missing),
            Err(errno) => return Err(failed(errno)),
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Ok(Inspected::Damaged(Damage::NotARegularFile));
        }
        if stat.st_uid != my_uid() {
            return Ok(Inspected::Damaged(Damage::OtherOwner));
        }
        if stat.st_nlink != 1 {
            return Ok(Inspected::Damaged(Damage::HardLinked));
        }
        if stat.st_mode & 0o7777 != 0o600 {
            // A regular file, just checked without following a link, in a folder only the user
            // can write to: `chmodat` (which would follow a link) changes this file.
            rustix::fs::chmodat(
                &self.dir,
                name,
                Mode::from_raw_mode(0o600),
                AtFlags::empty(),
            )
            .map_err(failed)?;
        }
        let access = rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK;
        access_verdict(rustix::fs::accessat(
            &self.dir,
            name,
            access,
            AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW,
        ))
    }

    /// Opens the store's lock file, `<name>.lock` (made 0600 if missing), and takes a shared
    /// `flock` on it, waiting at most [`crate::BUSY_TIMEOUT`] for a handle that holds it
    /// exclusively. Every handle holds it for its whole life, so a handle that finds the
    /// database damaged can tell whether anyone else has it open ([`Lock::try_exclusive`]).
    ///
    /// `flock`, not POSIX locks: a POSIX lock belongs to the process and would be dropped when
    /// any descriptor of the file is closed; a `flock` belongs to its own open file.
    ///
    /// **One handle per store in a process**: a second lock on the same lock file (by its device
    /// and inode, so another spelling of the path counts too) is refused with
    /// [`StateError::AlreadyOpen`], before a second descriptor of the lock file is opened. On
    /// NFS (and SMB) Linux carries a `flock` as a POSIX lock on the whole file (`flock(2)`, "NFS
    /// details"), which belongs to the process: there, a second handle's lock would be the same
    /// lock as the first's, and closing its descriptor would drop the first's too. Keeping one
    /// descriptor per process keeps the lock's meaning, "this process has the store open", on
    /// every file system.
    pub(crate) fn lock(&self) -> Result<Lock, StateError> {
        let mut open = OPEN_STORES.lock().unwrap_or_else(PoisonError::into_inner);
        let name = self.sibling(&self.name, LOCK_SUFFIX);
        match rustix::fs::statat(&self.dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if open.contains(&file_key(&stat)) => return Err(StateError::AlreadyOpen),
            Ok(_) | Err(Errno::NOENT) => {}
            Err(errno) => return Err(StateError::io(IoStep::Lock)(errno.into())),
        }
        let flags = OFlags::RDWR
            | OFlags::CREATE
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        let failed = |errno: Errno| StateError::io(IoStep::Lock)(errno.into());
        let fd = rustix::fs::openat(&self.dir, &name, flags, Mode::from_raw_mode(0o600)).map_err(
            |errno| match errno {
                Errno::LOOP => StateError::io(IoStep::Lock)(not_ours("the lock file is a link")),
                errno => failed(errno),
            },
        )?;
        let stat = rustix::fs::fstat(&fd).map_err(failed)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_uid != my_uid()
            || stat.st_nlink != 1
        {
            return Err(StateError::io(IoStep::Lock)(not_ours(
                "the lock file is not a regular file of the user's alone",
            )));
        }
        // Made meanwhile by someone else is impossible within this process (the registry is
        // held); another process's file at the name is checked like any.
        let key = file_key(&stat);
        if open.contains(&key) {
            return Err(StateError::AlreadyOpen);
        }
        if stat.st_mode & 0o7777 != 0o600 {
            rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600)).map_err(failed)?;
        }
        let file = File::from(fd);
        take_shared(&file)?;
        open.insert(key);
        let lock = Lock {
            file: Some(file),
            key,
        };
        Ok(lock)
    }

    /// Whether the folder is on a network or FUSE file system, where SQLite's write-ahead log
    /// cannot work: its index is shared memory, which other computers sharing the folder do not
    /// see (SQLite's documentation, "WAL mode does not work over a network filesystem").
    pub(crate) fn is_network(&self) -> Result<bool, StateError> {
        let stat = rustix::fs::fstatfs(&self.dir)
            .map_err(|e| StateError::io(IoStep::CheckFolder)(e.into()))?;
        // `f_type` is a signed word on some architectures; every magic number fits 32 bits.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let magic = stat.f_type as u32;
        Ok(is_network_magic(magic))
    }

    /// Moves the database and SQLite's files beside it aside, to `<name>.damaged-<seconds>`
    /// (then `-<n>` within one second, `n` above every copy of that second still there) with
    /// their suffixes, never replacing a file; then removes the oldest damaged copies beyond
    /// [`MAX_DAMAGED_COPIES`]. Returns the copy's path.
    ///
    /// A set that never held data ([`Place::holds_no_data`]) is removed instead of kept, so a
    /// file that was only ever empty can never push a real copy out.
    ///
    /// Called with no connection of this handle open on the database and with the lock held
    /// exclusively, so no other process has it open either (and this process has one handle).
    pub(crate) fn move_aside(&self) -> Result<Option<PathBuf>, StateError> {
        if self.holds_no_data()? {
            let mut names = vec![self.name.clone()];
            names.extend(
                SIDECARS
                    .iter()
                    .map(|suffix| self.sibling(&self.name, suffix)),
            );
            for name in names {
                match rustix::fs::unlinkat(&self.dir, &name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(errno) => return Err(StateError::io(IoStep::MoveAside)(errno.into())),
                }
            }
            self.sync()?;
            return Ok(None);
        }
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        self.keep_copy(seconds).map(Some)
    }

    /// Moves the set aside as a copy named for `seconds` (the clock's time, given here so tests
    /// can name several copies within one second) and prunes the old copies.
    ///
    /// Within one second the copy takes an attempt number above every copy of that second still
    /// there, never the lowest free one: pruning frees low numbers, and a new copy named with
    /// one would sort as the oldest of its second, so the next pruning would remove the newest
    /// real copy. A finer clock (nanoseconds) would only make the collision rarer, as copies
    /// can still share a tick of a coarse clock; the rule makes the order of one second the
    /// order of making, whatever the clock's resolution.
    fn keep_copy(&self, seconds: u64) -> Result<PathBuf, StateError> {
        let first = match self
            .damaged_bases()?
            .iter()
            .filter(|((second, _), _)| *second == seconds)
            .map(|((_, attempt), _)| *attempt)
            .max()
        {
            Some(highest) => highest.checked_add(1),
            None => Some(0),
        };
        let mut chosen = None;
        for attempt in first
            .into_iter()
            .flat_map(|first| first..first.saturating_add(1000))
        {
            let base = self.damaged_name(seconds, attempt);
            let mut free = !self.exists(&base)?;
            for suffix in SIDECARS {
                free = free && !self.exists(&self.sibling(&base, suffix))?;
            }
            if free {
                chosen = Some(base);
                break;
            }
        }
        let base = chosen.ok_or_else(|| {
            StateError::io(IoStep::MoveAside)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "no free name for the damaged copy",
            ))
        })?;
        self.rename_aside(&self.name, &base)?;
        for suffix in SIDECARS {
            self.rename_aside(
                &self.sibling(&self.name, suffix),
                &self.sibling(&base, suffix),
            )?;
        }
        self.sync()?;
        self.prune(&base)?;
        Ok(self.dir_path.join(base))
    }

    /// Whether the database and its SQLite files certainly hold nothing: the database missing,
    /// an empty regular file, or a regular file of one page with no application id (an SQLite
    /// file with no table, since every table needs a page of its own); the log and the journal
    /// missing or empty regular files; the shared-memory index missing or a regular file (it is
    /// rebuilt from the log). A link, a folder or anything else is kept, whatever it holds.
    fn holds_no_data(&self) -> Result<bool, StateError> {
        let size = |name: &OsStr| -> Result<Option<(FileType, u64)>, StateError> {
            match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => Ok(Some((
                    FileType::from_raw_mode(stat.st_mode),
                    u64::try_from(stat.st_size).unwrap_or(u64::MAX),
                ))),
                Err(Errno::NOENT) => Ok(None),
                Err(errno) => Err(StateError::io(IoStep::MoveAside)(errno.into())),
            }
        };
        let regular = FileType::RegularFile;
        for suffix in ["-wal", "-journal"] {
            match size(&self.sibling(&self.name, suffix))? {
                None => {}
                Some((kind, 0)) if kind == regular => {}
                Some(_) => return Ok(false),
            }
        }
        match size(&self.sibling(&self.name, "-shm"))? {
            None => {}
            Some((kind, _)) if kind == regular => {}
            Some(_) => return Ok(false),
        }
        match size(&self.name)? {
            None => Ok(true),
            Some((kind, 0)) if kind == regular => Ok(true),
            Some((kind, bytes)) if kind == regular && bytes <= 65_536 => self.one_empty_page(bytes),
            Some(_) => Ok(false),
        }
    }

    /// Whether the database file is an SQLite file of exactly one page without an application
    /// id. Read only here, with the lock held exclusively, so no SQLite connection of any handle
    /// has the file open and closing this descriptor drops no one's lock.
    fn one_empty_page(&self, bytes: u64) -> Result<bool, StateError> {
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        let failed = |errno: Errno| StateError::io(IoStep::MoveAside)(errno.into());
        let fd = rustix::fs::openat(&self.dir, &self.name, flags, Mode::empty()).map_err(failed)?;
        let mut header = [0_u8; 100];
        let mut read = 0;
        while read < header.len() {
            let Some(rest) = header.get_mut(read..) else {
                break;
            };
            match rustix::io::read(&fd, rest) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(Errno::INTR) => {}
                Err(errno) => return Err(failed(errno)),
            }
        }
        Ok(read == header.len() && is_one_empty_page(&header, bytes))
    }

    fn damaged_name(&self, seconds: u64, attempt: u32) -> OsString {
        let mut name = self.sibling(&self.name, DAMAGED_INFIX);
        if attempt == 0 {
            name.push(seconds.to_string());
        } else {
            name.push(format!("{seconds}-{attempt}"));
        }
        name
    }

    fn exists(&self, name: &OsStr) -> Result<bool, StateError> {
        match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(StateError::io(IoStep::MoveAside)(errno.into())),
        }
    }

    /// Renames `from` to `to` if `from` exists, never replacing `to`.
    fn rename_aside(&self, from: &OsStr, to: &OsStr) -> Result<(), StateError> {
        let dir = &self.dir;
        match rustix::fs::renameat_with(dir, from, dir, to, RenameFlags::NOREPLACE) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            // A file system without RENAME_NOREPLACE: `to` was checked free just before, and no
            // one but the user can write to the folder.
            Err(Errno::INVAL | Errno::NOSYS) => match rustix::fs::renameat(dir, from, dir, to) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(errno) => Err(StateError::io(IoStep::MoveAside)(errno.into())),
            },
            Err(errno) => Err(StateError::io(IoStep::MoveAside)(errno.into())),
        }
    }

    /// The damaged copies in the folder, by their base name, newest first by the time in their
    /// names (which follows the clock: after the clock went back, a new copy can come after
    /// older ones).
    pub(crate) fn damaged_copies(&self) -> Result<Vec<PathBuf>, StateError> {
        Ok(self
            .damaged_bases()?
            .into_iter()
            .map(|(_, base)| self.dir_path.join(base))
            .collect())
    }

    /// The base names of the damaged copies, with the (seconds, attempt) they were named by,
    /// newest first. Only names exactly of the form [`Place::move_aside`] makes are listed.
    fn damaged_bases(&self) -> Result<Vec<(Stamp, OsString)>, StateError> {
        let prefix = self.sibling(&self.name, DAMAGED_INFIX);
        let list = |e: Errno| StateError::io(IoStep::RemoveOldCopy)(e.into());
        let mut bases: Vec<(Stamp, OsString)> = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.dir).map_err(list)? {
            let entry = entry.map_err(list)?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            let Some(rest) = name.as_bytes().strip_prefix(prefix.as_bytes()) else {
                continue;
            };
            let stem = SIDECARS
                .iter()
                .find_map(|suffix| rest.strip_suffix(suffix.as_bytes()))
                .unwrap_or(rest);
            let Some(order) = parse_stamp(stem) else {
                continue;
            };
            let mut base = prefix.clone();
            base.push(OsStr::from_bytes(stem));
            if !bases.iter().any(|(_, known)| *known == base) {
                bases.push((order, base));
            }
        }
        bases.sort_by_key(|(stamp, _)| std::cmp::Reverse(*stamp));
        Ok(bases)
    }

    /// Keeps [`MAX_DAMAGED_COPIES`] copies: `kept`, the copy just made, and the newest of the
    /// others by the time in their names; removes the files of the rest (regular files only;
    /// anything else at such a name is left alone).
    ///
    /// The copy just made is kept whatever its name says. Names carry the clock's time, and
    /// after the clock went back (a wrong clock corrected, a restored snapshot) older copies
    /// can carry later times than it: ordered by name alone, it would be removed at once and
    /// the recovery would name a copy that is gone. The others are still ordered by their
    /// names, the only time of theirs that is ours: a file's change time moves with every
    /// rename or `chmod`, and follows the same clock anyway.
    fn prune(&self, kept: &OsStr) -> Result<(), StateError> {
        let bases = self.damaged_bases()?;
        let others = bases.iter().filter(|(_, base)| base.as_os_str() != kept);
        for (_, base) in others.skip(MAX_DAMAGED_COPIES.saturating_sub(1)) {
            let mut names = vec![base.clone()];
            names.extend(SIDECARS.iter().map(|suffix| self.sibling(base, suffix)));
            for name in names {
                let regular = match rustix::fs::statat(&self.dir, &name, AtFlags::SYMLINK_NOFOLLOW)
                {
                    Ok(stat) => FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
                    Err(Errno::NOENT) => false,
                    Err(errno) => return Err(StateError::io(IoStep::RemoveOldCopy)(errno.into())),
                };
                if regular {
                    match rustix::fs::unlinkat(&self.dir, &name, AtFlags::empty()) {
                        Ok(()) | Err(Errno::NOENT) => {}
                        Err(errno) => {
                            return Err(StateError::io(IoStep::RemoveOldCopy)(errno.into()));
                        }
                    }
                }
            }
        }
        self.sync()
    }

    fn sync(&self) -> Result<(), StateError> {
        rustix::fs::fsync(self.dir.as_fd())
            .map_err(|e| StateError::io(IoStep::SyncFolder)(e.into()))
    }
}

/// The lock files this process holds, by device and inode: one handle per store
/// ([`Place::lock`]).
static OPEN_STORES: Mutex<BTreeSet<FileKey>> = Mutex::new(BTreeSet::new());

/// A file's device and inode.
type FileKey = (u64, u64);

fn file_key(stat: &Stat) -> FileKey {
    // `st_dev` and `st_ino` are unsigned on Linux; the cast only names the width.
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// Takes the lock file's `flock` shared, waiting at most [`crate::BUSY_TIMEOUT`] for a handle
/// of another process that holds it exclusively (only while it moves a damaged database aside).
fn take_shared(file: &File) -> Result<(), StateError> {
    let deadline = std::time::Instant::now() + crate::BUSY_TIMEOUT;
    loop {
        match rustix::fs::flock(file, FlockOperation::NonBlockingLockShared) {
            Ok(()) => return Ok(()),
            Err(Errno::WOULDBLOCK | Errno::INTR) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(Errno::WOULDBLOCK | Errno::INTR) => return Err(StateError::InUse),
            Err(errno) => return Err(StateError::io(IoStep::Lock)(errno.into())),
        }
    }
}

/// The store's lock file, held with a shared `flock` while the handle lives ([`Place::lock`]).
#[derive(Debug)]
pub(crate) struct Lock {
    /// Always `Some` until dropped.
    file: Option<File>,
    key: FileKey,
}

impl Drop for Lock {
    fn drop(&mut self) {
        // The descriptor is closed before the store is let go, so a handle opened next in this
        // process never has its lock dropped by this close (as it would be on NFS).
        drop(self.file.take());
        OPEN_STORES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl Lock {
    fn file(&self) -> Result<&File, StateError> {
        self.file.as_ref().ok_or_else(|| {
            StateError::io(IoStep::Lock)(io::Error::other("the lock file was closed"))
        })
    }

    /// Takes the lock shared again.
    fn shared(&self) -> Result<(), StateError> {
        take_shared(self.file()?)
    }

    /// Turns the shared lock into an exclusive one if no other process holds it; returns whether
    /// it did. Either way the handle holds the lock again when this returns (shared when it
    /// failed: Linux drops the old lock before it tries the new one).
    pub(crate) fn try_exclusive(&self) -> Result<bool, StateError> {
        match rustix::fs::flock(self.file()?, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(true),
            Err(Errno::WOULDBLOCK) => {
                self.shared()?;
                Ok(false)
            }
            Err(errno) => Err(StateError::io(IoStep::Lock)(errno.into())),
        }
    }

    /// Turns an exclusive lock back into a shared one.
    pub(crate) fn release_exclusive(&self) -> Result<(), StateError> {
        self.shared()
    }
}

/// What a name in the folder holds.
enum Inspected {
    Missing,
    Mine,
    Damaged(Damage),
}

/// The verdict of `accessat` on a file of the user's: readable and writable, or
/// [`StateError::Unreadable`]; any other failure is an error of the step.
fn access_verdict(result: Result<(), Errno>) -> Result<Inspected, StateError> {
    match result {
        Ok(()) => Ok(Inspected::Mine),
        Err(errno @ (Errno::ACCESS | Errno::PERM)) => Err(StateError::Unreadable(errno.into())),
        Err(errno) => Err(StateError::io(IoStep::OpenFile)(errno.into())),
    }
}

/// Whether a database header (its first 100 bytes) is SQLite's, for a file of `bytes` bytes that
/// is exactly one page, with no application id: an SQLite file that holds no table.
fn is_one_empty_page(header: &[u8; 100], bytes: u64) -> bool {
    let magic = header.get(..16) == Some(b"SQLite format 3\0".as_slice());
    let page = match header.get(16..18) {
        Some(&[high, low]) => match u16::from_be_bytes([high, low]) {
            1 => 65_536,
            size => u64::from(size),
        },
        _ => 0,
    };
    let application_id = header.get(68..72) == Some([0_u8; 4].as_slice());
    magic && page >= 512 && bytes == page && application_id
}

fn not_ours(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// When a damaged copy was made: the seconds since 1970 and the attempt within that second.
type Stamp = (u64, u32);

/// `<seconds>` or `<seconds>-<attempt>`, decimal digits only.
fn parse_stamp(stem: &[u8]) -> Option<Stamp> {
    fn number<T: std::str::FromStr>(part: &[u8]) -> Option<T> {
        if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    }
    match stem.iter().position(|&byte| byte == b'-') {
        None => Some((number(stem)?, 0)),
        Some(at) => Some((number(stem.get(..at)?)?, number(stem.get(at + 1..)?)?)),
    }
}

/// Whether a file system's magic number (`statfs.f_type`, from `linux/magic.h` and the file
/// systems' own sources) is a network or FUSE file system.
pub(crate) fn is_network_magic(magic: u32) -> bool {
    matches!(
        magic,
        0x0000_6969 // NFS_SUPER_MAGIC
            | 0x0000_517B // SMB_SUPER_MAGIC
            | 0xFF53_4D42 // CIFS_MAGIC_NUMBER
            | 0xFE53_4D42 // SMB2_MAGIC_NUMBER
            | 0x6573_5546 // FUSE_SUPER_MAGIC (sshfs, rclone, gvfs…)
            | 0x00C3_6400 // CEPH_SUPER_MAGIC
            | 0x0102_1997 // V9FS_MAGIC (9p)
            | 0x5346_414F // AFS_FS_MAGIC
            | 0x6B41_4653 // AFS_SUPER_MAGIC
            | 0x7375_7245 // CODA_SUPER_MAGIC
            | 0x0116_1970 // GFS2_MAGIC
            | 0x7461_636F // OCFS2_SUPER_MAGIC
            | 0x0BD0_0BD0 // LL_SUPER_MAGIC (Lustre)
    )
}

fn my_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The user's home folder, resolved, if `$HOME` names one.
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .and_then(|home| fs::canonicalize(home).ok())
}

/// Checks the store's folder itself, on its open descriptor: a folder, belonging to the user
/// (or to root), that neither its group nor others can write to.
fn check_folder(stat: &Stat) -> Result<(), StateError> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(StateError::io(IoStep::CheckFolder)(io::Error::new(
            io::ErrorKind::NotADirectory,
            "the local state folder is not a folder",
        )));
    }
    if stat.st_uid != my_uid() && stat.st_uid != 0 {
        return Err(StateError::UnsafeFolder("belongs to another user"));
    }
    if stat.st_mode & 0o022 != 0 {
        return Err(StateError::UnsafeFolder(
            "can be written by other users or by its group",
        ));
    }
    Ok(())
}

/// Checks every folder above the store's, up to the home folder when the store is inside it
/// (else up to `/`), as OpenSSH's `StrictModes` does and as the vault does: each belongs to the
/// user or to root, and no other user can rename the folder below it. A folder others can write
/// to is accepted only with the sticky bit (like `/tmp`).
fn check_ancestors(dir: &Path, home: Option<&Path>) -> Result<(), StateError> {
    let home = home.filter(|home| dir.starts_with(home));
    let mut current = dir.parent();
    while let Some(folder) = current {
        if home.is_some_and(|home| !folder.starts_with(home)) {
            break;
        }
        let stat =
            rustix::fs::stat(folder).map_err(|e| StateError::io(IoStep::CheckFolder)(e.into()))?;
        if stat.st_uid != my_uid() && stat.st_uid != 0 {
            return Err(StateError::UnsafeFolder(
                "is inside a folder that belongs to another user",
            ));
        }
        let sticky = stat.st_mode & 0o1000 != 0;
        if stat.st_mode & 0o022 != 0 && !sticky {
            return Err(StateError::UnsafeFolder(
                "is inside a folder that other users or its group can write to",
            ));
        }
        current = folder.parent();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_path_follows_xdg_and_ignores_relative_values() {
        let path = default_path_from(Some("/state".into()), Some("/home/u".into()));
        assert_eq!(path, Some(PathBuf::from("/state/my-cm/state.sqlite")));
        let path = default_path_from(Some("relative".into()), Some("/home/u".into()));
        assert_eq!(
            path,
            Some(PathBuf::from("/home/u/.local/state/my-cm/state.sqlite"))
        );
        let path = default_path_from(Some("".into()), Some("/home/u".into()));
        assert_eq!(
            path,
            Some(PathBuf::from("/home/u/.local/state/my-cm/state.sqlite"))
        );
        assert_eq!(default_path_from(None, Some("home".into())), None);
        assert_eq!(default_path_from(None, None), None);
    }

    #[test]
    fn stamps_parse_only_in_the_form_written() {
        assert_eq!(parse_stamp(b"1700000000"), Some((1_700_000_000, 0)));
        assert_eq!(parse_stamp(b"1700000000-12"), Some((1_700_000_000, 12)));
        for bad in [&b""[..], b"-1", b"1-", b"1-2-3", b"x", b"1-x", b"+1", b"1 "] {
            assert_eq!(parse_stamp(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn network_file_systems_are_known_by_their_magic() {
        for magic in [0x6969, 0xFF53_4D42, 0xFE53_4D42, 0x6573_5546, 0x00C3_6400] {
            assert!(is_network_magic(magic), "{magic:#x}");
        }
        // ext4, btrfs, xfs, tmpfs, overlayfs.
        for magic in [0xEF53, 0x9123_683E, 0x5846_5342, 0x0102_1994, 0x794C_7630] {
            assert!(!is_network_magic(magic), "{magic:#x}");
        }
    }

    #[test]
    fn a_file_the_user_cannot_read_is_an_error_not_damage() {
        assert!(matches!(access_verdict(Ok(())), Ok(Inspected::Mine)));
        for errno in [Errno::ACCESS, Errno::PERM] {
            assert!(
                matches!(access_verdict(Err(errno)), Err(StateError::Unreadable(_))),
                "{errno:?}"
            );
        }
        // A read-only file system, say: the step's error.
        assert!(matches!(
            access_verdict(Err(Errno::ROFS)),
            Err(StateError::Io {
                step: IoStep::OpenFile,
                ..
            })
        ));
    }

    fn header(page: u16, application_id: [u8; 4]) -> [u8; 100] {
        let mut header = [0_u8; 100];
        header[..16].copy_from_slice(b"SQLite format 3\0");
        header[16..18].copy_from_slice(&page.to_be_bytes());
        header[68..72].copy_from_slice(&application_id);
        header
    }

    #[test]
    fn only_one_page_without_an_application_id_holds_no_data() {
        assert!(is_one_empty_page(&header(4096, [0; 4]), 4096));
        // 1 means 65,536.
        assert!(is_one_empty_page(&header(1, [0; 4]), 65_536));
        // A second page holds a table or a free page.
        assert!(!is_one_empty_page(&header(4096, [0; 4]), 8192));
        // Ours, or another program's.
        assert!(!is_one_empty_page(&header(4096, *b"mycm"), 4096));
        assert!(!is_one_empty_page(&header(4096, [0, 0, 0, 1]), 4096));
        // Not SQLite's header, or no valid page size.
        let mut other = header(4096, [0; 4]);
        other[0] = b's';
        assert!(!is_one_empty_page(&other, 4096));
        assert!(!is_one_empty_page(&header(0, [0; 4]), 0));
        assert!(!is_one_empty_page(&header(256, [0; 4]), 256));
    }

    /// A place in a fresh private folder, with a database file holding `content`.
    fn place_with(root: &Path, content: &str) -> Place {
        let place = Place::prepare(&root.join("state.sqlite")).unwrap();
        fs::write(place.file(), content).unwrap();
        place
    }

    fn base_names(place: &Place) -> Vec<String> {
        place
            .damaged_copies()
            .unwrap()
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn copies_within_one_second_keep_the_order_they_were_made_in_through_pruning() {
        let root = tempfile::Builder::new()
            .prefix("my-cm-state-")
            .tempdir()
            .unwrap();
        let place = place_with(root.path(), "copy 0");
        let mut made = Vec::new();
        // All in one second; pruning removes the lowest attempts as it goes.
        for n in 0..MAX_DAMAGED_COPIES + 4 {
            fs::write(place.file(), format!("copy {n}")).unwrap();
            made.push(place.keep_copy(1_000).unwrap());
        }
        let names = base_names(&place);
        assert_eq!(
            names,
            [
                "state.sqlite.damaged-1000-6",
                "state.sqlite.damaged-1000-5",
                "state.sqlite.damaged-1000-4"
            ]
        );
        // The newest copies, by what they hold, are the ones kept.
        for (n, path) in made.iter().enumerate() {
            let kept = n + MAX_DAMAGED_COPIES >= made.len();
            assert_eq!(path.exists(), kept, "copy {n}");
            if kept {
                assert_eq!(fs::read_to_string(path).unwrap(), format!("copy {n}"));
            }
        }
    }

    #[test]
    fn a_new_copy_is_named_above_the_highest_of_its_second() {
        let root = tempfile::Builder::new()
            .prefix("my-cm-state-")
            .tempdir()
            .unwrap();
        let place = place_with(root.path(), "now");
        // Only a high attempt of this second is left, and an older second's copy.
        fs::write(root.path().join("state.sqlite.damaged-1000-7"), "seven").unwrap();
        fs::write(root.path().join("state.sqlite.damaged-999"), "older").unwrap();
        let made = place.keep_copy(1_000).unwrap();
        assert!(made.ends_with("state.sqlite.damaged-1000-8"));
        // Another second starts again at 0.
        fs::write(place.file(), "later").unwrap();
        let later = place.keep_copy(1_001).unwrap();
        assert!(later.ends_with("state.sqlite.damaged-1001"));
        assert_eq!(
            base_names(&place),
            [
                "state.sqlite.damaged-1001",
                "state.sqlite.damaged-1000-8",
                "state.sqlite.damaged-1000-7"
            ]
        );
        // The highest attempt there is cannot be passed: no name, nothing moved or removed.
        fs::write(
            root.path()
                .join(format!("state.sqlite.damaged-1002-{}", u32::MAX)),
            "last",
        )
        .unwrap();
        fs::write(place.file(), "kept in place").unwrap();
        assert!(place.keep_copy(1_002).is_err());
        assert_eq!(fs::read_to_string(place.file()).unwrap(), "kept in place");
    }
}
