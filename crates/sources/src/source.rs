//! A source: one folder of connection files, loaded with bounds, kept up to date, and written
//! without ever overwriting what someone else saved.
//!
//! [`Source`] holds the last good read of the folder. [`Source::refresh`] reads it again and says
//! what changed; files whose size, inode and times did not change are not read again, so a
//! refresh of a large source on a network share costs one `stat` per entry. A source that cannot
//! be reached keeps its last read connections and is marked offline (and so read-only) until it
//! comes back.
//!
//! **Ids and local state.** A connection's id is unique in its source, never across sources (a
//! copy of a source has the same ids). Everything my-cm keeps about a connection on this computer
//! (approved powers, pinned identities, recent connections) is keyed by (source, id), never by the
//! id alone. Inside a source, a file that turns up with an id another file holds is ignored, and
//! the file at the path that held the id at the previous refresh keeps it (a move or rename made
//! by my-cm carries that path along); files that appear together with one id, none of which held
//! it, are all ignored until one gets a new id: a copy never takes the original's place, nor its
//! local state. A new item is never given an id an ignored file holds.
//!
//! **Blocking.** Every method does file-system calls and may block, on a network file system for
//! as long as the server takes (a hard NFS mount that is down blocks until it is back). Call them
//! from a blocking thread (`tokio::task::spawn_blocking`), never on an async runtime's own
//! threads, and do not start a second call on a source whose last one has not returned.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use blake2::{Blake2b256, Digest};
use my_cm_model::{Connection, ConnectionId, Folder, FolderId};
use rustix::fs::{Access, FileType, StatVfsMountFlags};
use rustix::io::Errno;

use crate::Revision;
use crate::error::{
    Conflict, FileError, FileWarning, OfflineReason, Problem, ProblemKind, WriteError,
};
use crate::format::{
    check_rewritable, parse_connection, parse_folder, render_connection, render_folder,
};
use crate::fsops::{
    self, ReadError, Replace, Signature, file_type, open_dir, open_path, open_root, read_bounded,
    stat_entry,
};
use crate::names::{
    CONNECTION_SUFFIX, FOLDER_FILE, ItemPath, MAX_PATH_BYTES, connection_file_names,
    deleted_original, folder_dir_names, is_hidden, is_stale_leftover, is_valid_component,
    restore_name, restore_original, temp_name, trash_name,
};
use crate::watch::FsKind;

/// A file whose modification time is closer to the read than this is read again at the next
/// refresh even if nothing else changed: a file system with coarse times (NFS, FAT, some FUSE)
/// can change a file twice within one tick of its clock.
const RACY_WINDOW: Duration = Duration::from_secs(2);
/// How many names are tried for a new file before giving up.
const MAX_NAME_TRIES: usize = 1000;
/// The most problems kept from one refresh; the rest are only counted.
pub const MAX_PROBLEMS: usize = 1000;
/// The deepest folder read whatever [`Limits::max_depth`] says: the scan keeps one open folder
/// per level, and this keeps that far from any limit on open files.
const HARD_MAX_DEPTH: usize = 64;
/// How old a leftover of ours must be before [`Source::sweep_leftovers`] removes it: a week. Its
/// age comes from the clock of the computer that made it, and computers sharing a source do not
/// agree on the time to the minute; a week is far more than any Undo and any clock difference.
/// It is a week, not a day (decided 2026-12-22, `docs/source-format.md` "Deleting"): another
/// user's my-cm sweeps a shared source too, and an Undo asked for on a computer that then lost
/// the source (a laptop away from the share over a weekend or a holiday) is held only by that
/// age; the cost of a longer one is only that a crash's leftovers stay hidden a little longer.
pub const LEFTOVER_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The bounds of a source (ARCHITECTURE section 3.1). A shared source may be written by anyone
/// with access to it; these keep a hostile or broken one from using unbounded memory or time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The largest file read, in bytes: 64 KiB.
    pub max_file_bytes: u64,
    /// The deepest folder read, counting from the source's own folder: 32. More than 64 is
    /// taken as 64.
    pub max_depth: usize,
    /// The most connections and folders read: 100,000.
    pub max_items: usize,
    /// The most entries of any kind (including ignored ones) looked at: 1,000,000.
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024,
            max_depth: 32,
            max_items: 100_000,
            max_entries: 1_000_000,
        }
    }
}

/// Whether a source can be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceState {
    /// Read at the last refresh.
    Online {
        /// Whether my-cm may write to it.
        writable: bool,
    },
    /// Not reachable: its last read connections are kept and shown read-only.
    Offline {
        /// Since when.
        since: SystemTime,
        /// Why.
        reason: OfflineReason,
    },
}

impl SourceState {
    /// Whether changes can be saved now.
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::Online { writable: true })
    }
}

/// A connection read from a source.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionItem {
    /// Its file.
    pub path: ItemPath,
    /// The connection.
    pub connection: Connection,
    /// The version read; give it back when saving, so a change by someone else is noticed.
    pub revision: Revision,
    /// Keys this version of my-cm does not know (kept on rewrite; shown in Advanced).
    pub unknown_keys: Vec<String>,
    /// Findings that did not stop it from loading.
    pub warnings: Vec<FileWarning>,
}

/// A folder read from a source.
#[derive(Debug, Clone, PartialEq)]
pub struct FolderItem {
    /// Its directory.
    pub path: ItemPath,
    /// What its `folder.toml` says; `None` for a folder without one (made by hand), which has
    /// no id until my-cm saves its properties.
    pub folder: Option<Folder>,
    /// The version of its `folder.toml` read, `None` when there is none.
    pub revision: Option<Revision>,
    /// Keys of its `folder.toml` this version does not know.
    pub unknown_keys: Vec<String>,
    /// Findings that did not stop it from loading.
    pub warnings: Vec<FileWarning>,
}

impl FolderItem {
    /// The name the tree shows: the one in `folder.toml`, or the directory's.
    pub fn name(&self) -> &str {
        self.folder
            .as_ref()
            .map_or_else(|| self.path.file_name(), |f| f.name.as_str())
    }
}

/// A connection or a folder.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// A folder.
    Folder(FolderItem),
    /// A connection (boxed: it is much larger than a folder).
    Connection(Box<ConnectionItem>),
}

impl Item {
    /// Its path.
    pub fn path(&self) -> &ItemPath {
        match self {
            Self::Folder(f) => &f.path,
            Self::Connection(c) => &c.path,
        }
    }
}

/// What a refresh found changed, by path. A rename or a move shows as one path removed and one
/// added, with the same id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A new item.
    Added(ItemPath),
    /// An item whose file changed.
    Changed(ItemPath),
    /// An item that is gone.
    Removed(ItemPath),
    /// The source's folder is not the one read before (another device or inode at its path: a
    /// share was unmounted and its empty mount point is read, or the folder was replaced). The
    /// other changes of the same refresh say what that did to the items; the caller should say
    /// so before the user acts on them.
    SourceReplaced,
}

/// A save that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// Where the item is now (a rename moves its file).
    pub path: ItemPath,
    /// Its new version.
    pub revision: Revision,
    /// Whether the folder was synced to disk after the write. `false`: the change is saved and
    /// everyone sees it, but a crash of the computer in the next seconds could undo it.
    pub synced: bool,
}

/// What [`Source::restore_kept`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restored {
    /// Where the items brought back are now.
    pub restored: Vec<ItemPath>,
    /// Items that could not be brought back yet; they stay kept, and are tried again next time.
    pub failed: usize,
}

/// What [`Source::sweep_leftovers`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    /// Leftovers removed.
    pub removed: usize,
    /// Leftovers (or folders) that could not be removed or listed; tried again at the next sweep.
    pub failed: usize,
}

/// The entries of a folder the tree does not show, found when it was about to be deleted
/// ([`Conflict::UnshownEntries`]). Give it back to [`Source::delete_folder`] once the user agreed
/// to delete them too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unshown {
    entries: Vec<String>,
    more: usize,
    /// BLAKE2b-256 of every entry's path, in the order found, so an agreement covers exactly
    /// the entries shown and counted.
    digest: [u8; 32],
}

impl Unshown {
    /// The first [`MAX_UNSHOWN_LISTED`] entries, as paths inside the source (names that are not
    /// allowed shown with U+FFFD).
    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    /// How many more there are.
    pub fn more(&self) -> usize {
        self.more
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.more == 0
    }
}

/// The most unshown entries listed by name; the rest are counted.
pub const MAX_UNSHOWN_LISTED: usize = 100;

/// Unshown entries being collected.
#[derive(Default)]
struct UnshownList {
    entries: Vec<String>,
    more: usize,
    hasher: Blake2b256,
}

impl UnshownList {
    fn push(&mut self, path: &str) {
        let len = u64::try_from(path.len()).unwrap_or(u64::MAX);
        self.hasher.update(len.to_be_bytes());
        self.hasher.update(path.as_bytes());
        if self.entries.len() < MAX_UNSHOWN_LISTED {
            self.entries.push(path.to_owned());
        } else {
            self.more += 1;
        }
    }

    fn finish(self) -> Unshown {
        Unshown {
            entries: self.entries,
            more: self.more,
            digest: self.hasher.finalize().into(),
        }
    }
}

/// An item left out because another holds its id.
#[derive(Debug, Clone, Copy)]
struct Dropped {
    /// The signature it was read with.
    signature: Option<Signature>,
    /// The id it has.
    id: DroppedId,
}

/// The id of an item left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DroppedId {
    Connection(ConnectionId),
    Folder(FolderId),
}

/// A deleted item kept under a hidden name in its folder until [`Source::finish_delete`] (when
/// the 8 seconds of Undo are over) or [`Source::undo_delete`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a deleted item stays in its folder under a hidden name until it is finished or undone"]
pub struct Deleted {
    parent: ItemPath,
    original: String,
    hidden: String,
    is_folder: bool,
}

impl Deleted {
    /// Where the item was.
    pub fn path(&self) -> ItemPath {
        self.parent.join(&self.original)
    }

    /// The folder it is in, and its hidden name there: what to keep, outside the source, to
    /// bring it back later with [`Source::undo_hidden`] (after my-cm was closed while the
    /// source could not be written).
    pub fn hidden(&self) -> (&ItemPath, &str) {
        (&self.parent, &self.hidden)
    }
}

/// The cached state of one item.
#[derive(Debug, Clone)]
struct Entry {
    item: Item,
    /// The signature of its file (`folder.toml` for a folder) at the last read.
    signature: Option<Signature>,
    /// Whether that signature may be trusted to mean "unchanged" (outside the racy window).
    trusted: bool,
}

/// A file that could not be used, remembered so it is not parsed again until it changes.
#[derive(Debug, Clone)]
struct Failed {
    signature: Signature,
    error: FileError,
}

/// One source folder.
#[derive(Debug)]
pub struct Source {
    root: PathBuf,
    limits: Limits,
    state: SourceState,
    filesystem: FsKind,
    entries: BTreeMap<ItemPath, Entry>,
    failed: HashMap<ItemPath, Failed>,
    dirs: Vec<ItemPath>,
    problems: Vec<Problem>,
    problems_not_listed: usize,
    /// Items not loaded because another holds their id.
    dropped: HashMap<ItemPath, Dropped>,
    /// The device and inode of the source's folder at the last refresh that reached it.
    identity: Option<(u64, u64)>,
}

/// The result of reading the whole folder, or a part of it.
struct Scan {
    now: SystemTime,
    entries: BTreeMap<ItemPath, Entry>,
    failed: HashMap<ItemPath, Failed>,
    dirs: Vec<ItemPath>,
    problems: Vec<Problem>,
    problems_not_listed: usize,
    /// Items not loaded because another holds their id.
    dropped: HashMap<ItemPath, Dropped>,
    /// Entries the tree does not show, collected when a folder is read before it is deleted.
    unshown: Option<UnshownList>,
    /// Hidden entries that are the caller's own deleted items, still held for Undo: they go
    /// with the folder, and are not counted as unshown.
    own: Vec<ItemPath>,
    /// Entries looked at so far.
    seen: usize,
    /// Items found so far.
    items: usize,
    /// A limit was reached: nothing more is read.
    stopped: bool,
}

impl Source {
    /// Opens the source at `root` and reads it. A folder that cannot be reached gives a source
    /// that is offline and empty, never an error: it is read when it comes back.
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self::with_limits(root, Limits::default())
    }

    /// [`Source::open`] with other limits (tests use small ones).
    pub fn with_limits(root: impl Into<PathBuf>, limits: Limits) -> Self {
        let mut source = Self {
            root: root.into(),
            limits,
            state: SourceState::Offline {
                since: SystemTime::now(),
                reason: OfflineReason::Missing,
            },
            filesystem: FsKind::Local,
            entries: BTreeMap::new(),
            failed: HashMap::new(),
            dirs: Vec::new(),
            problems: Vec::new(),
            problems_not_listed: 0,
            dropped: HashMap::new(),
            identity: None,
        };
        source.refresh();
        source
    }

    /// The source's folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The limits it is read with.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Whether it can be used, and written.
    pub fn state(&self) -> &SourceState {
        &self.state
    }

    /// The kind of file system it is on, as found at the last refresh that reached it.
    pub fn filesystem(&self) -> FsKind {
        self.filesystem
    }

    /// Every item, folders and connections, in path order.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.entries.values().map(|e| &e.item)
    }

    /// The item at `path`.
    pub fn item(&self, path: &ItemPath) -> Option<&Item> {
        self.entries.get(path).map(|e| &e.item)
    }

    /// The connection with this id.
    pub fn connection(&self, id: ConnectionId) -> Option<&ConnectionItem> {
        self.items().find_map(|item| match item {
            Item::Connection(c) if c.connection.id == id => Some(&**c),
            _ => None,
        })
    }

    /// Every folder read, the source's own folder first (to watch them).
    pub fn directories(&self) -> &[ItemPath] {
        &self.dirs
    }

    /// What the last refresh found wrong (files not loaded, links ignored, limits reached): the
    /// first [`MAX_PROBLEMS`], in the order found.
    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    /// How many more problems the last refresh found than [`Source::problems`] lists.
    pub fn problems_not_listed(&self) -> usize {
        self.problems_not_listed
    }

    /// Reads the folder again and says what changed. When it cannot be reached, the source goes
    /// offline and keeps its items (no change is reported).
    pub fn refresh(&mut self) -> Vec<Change> {
        let root = match open_root(&self.root) {
            Ok(root) => root,
            Err(error) => {
                self.go_offline(offline_reason(&error));
                return Vec::new();
            }
        };
        let identity = match rustix::fs::fstat(&root) {
            Ok(stat) => (stat.st_dev, stat.st_ino),
            Err(errno) => {
                self.go_offline(offline_reason(&errno.into()));
                return Vec::new();
            }
        };
        if let Ok(statfs) = rustix::fs::fstatfs(&root) {
            self.filesystem = FsKind::from_magic(statfs.f_type as u64);
        }
        let scan = match self.scan(root.as_fd()) {
            Ok(scan) => scan,
            Err(error) => {
                self.go_offline(offline_reason(&error));
                return Vec::new();
            }
        };
        self.state = SourceState::Online {
            writable: is_writable(&self.root, root.as_fd()),
        };
        let mut changes = Vec::new();
        if self.identity.is_some_and(|old| old != identity) {
            tracing::info!("a source's folder was replaced");
            changes.push(Change::SourceReplaced);
        }
        self.identity = Some(identity);
        changes.extend(diff(&self.entries, &scan.entries));
        tracing::debug!(
            items = scan.entries.len(),
            problems = scan.problems.len(),
            changes = changes.len(),
            "source read"
        );
        self.entries = scan.entries;
        self.failed = scan.failed;
        self.dirs = scan.dirs;
        self.problems = scan.problems;
        self.problems_not_listed = scan.problems_not_listed;
        self.dropped = scan.dropped;
        changes
    }

    fn go_offline(&mut self, reason: OfflineReason) {
        if let SourceState::Offline { reason: old, .. } = &mut self.state {
            *old = reason;
            return;
        }
        tracing::info!("a source went offline");
        self.state = SourceState::Offline {
            since: SystemTime::now(),
            reason,
        };
    }

    fn scan(&self, root: BorrowedFd<'_>) -> io::Result<Scan> {
        let mut scan = Scan::new();
        let dir = open_dir(root, ".")?;
        self.scan_dir(dir.as_fd(), &ItemPath::root(), &mut scan)?;
        scan.dirs.sort();
        remove_duplicate_ids(&mut scan, &self.entries);
        Ok(scan)
    }

    /// The deepest folder read.
    fn max_depth(&self) -> usize {
        self.limits.max_depth.min(HARD_MAX_DEPTH)
    }

    /// Reads the folder `dir` at `path`, and every folder in it, depth first. Only the folders on
    /// the way down are open (one per level, at most [`HARD_MAX_DEPTH`] + 1), however many a
    /// folder holds. An error means the source as a whole cannot be reached.
    fn scan_dir(&self, dir: BorrowedFd<'_>, path: &ItemPath, scan: &mut Scan) -> io::Result<()> {
        scan.dirs.push(path.clone());
        let budget = self.limits.max_entries.saturating_sub(scan.seen);
        let (names, more) = match fsops::list(dir, budget) {
            Ok(listing) => listing,
            Err(error) if fsops::is_unreachable(&error) => return Err(error),
            Err(error) => {
                scan.problem(path.as_str(), ProblemKind::Unreadable(error.to_string()));
                scan.unshown(path.as_str());
                return Ok(());
            }
        };
        scan.seen += names.len();
        let mut too_long = false;
        for raw in names {
            if scan.stopped {
                return Ok(());
            }
            let Ok(name) = std::str::from_utf8(&raw) else {
                let shown = path.join(&shown_name(&String::from_utf8_lossy(&raw)));
                scan.problem(shown.as_str(), ProblemKind::BadName);
                scan.unshown(shown.as_str());
                continue;
            };
            if is_hidden(name) {
                let hidden = path.join(name);
                if !scan.own.contains(&hidden) {
                    scan.unshown(hidden.as_str());
                }
                continue;
            }
            if !is_valid_component(name) {
                let shown = path.join(&shown_name(name));
                scan.problem(shown.as_str(), ProblemKind::BadName);
                scan.unshown(shown.as_str());
                continue;
            }
            let Some(child) = path.child(name) else {
                if !too_long {
                    scan.problem(path.as_str(), ProblemKind::PathTooLong);
                    too_long = true;
                }
                scan.unshown(path.join(name).as_str());
                continue;
            };
            let stat = match stat_entry(dir, name) {
                Ok(Some(stat)) => stat,
                // Removed while we looked.
                Ok(None) => continue,
                Err(error) if fsops::is_unreachable(&error) => return Err(error),
                Err(error) => {
                    scan.problem(child.as_str(), ProblemKind::Unreadable(error.to_string()));
                    scan.unshown(child.as_str());
                    continue;
                }
            };
            let kind = file_type(&stat);
            let is_connection = kind == FileType::RegularFile
                && name.ends_with(CONNECTION_SUFFIX)
                && name != FOLDER_FILE;
            match kind {
                FileType::Symlink => {
                    scan.problem(child.as_str(), ProblemKind::SymbolicLink);
                    scan.unshown(child.as_str());
                    continue;
                }
                FileType::Directory if child.depth() > self.max_depth() => {
                    let max = self.max_depth();
                    scan.problem(child.as_str(), ProblemKind::TooDeep { max });
                    scan.unshown(child.as_str());
                    continue;
                }
                FileType::Directory => {}
                _ if is_connection => {}
                // A folder's own file belongs to the folder item.
                FileType::RegularFile if name == FOLDER_FILE => continue,
                // Other files (a README, an editor's backup) and special files are not ours.
                _ => {
                    scan.unshown(child.as_str());
                    continue;
                }
            }
            scan.items += 1;
            if scan.items > self.limits.max_items {
                let max = self.limits.max_items;
                scan.problem(path.as_str(), ProblemKind::TooManyItems { max });
                scan.stopped = true;
                return Ok(());
            }
            if kind == FileType::Directory {
                let child_dir = match open_dir(dir, name) {
                    Ok(fd) => fd,
                    Err(error) if fsops::is_unreachable(&error) => return Err(error),
                    Err(error) => {
                        scan.problem(child.as_str(), ProblemKind::Unreadable(error.to_string()));
                        scan.unshown(child.as_str());
                        continue;
                    }
                };
                self.load_folder(child_dir.as_fd(), &child, scan)?;
                // `child_dir` stays open only while its own folders are read.
                self.scan_dir(child_dir.as_fd(), &child, scan)?;
            } else {
                self.load_connection(dir, &child, scan)?;
            }
        }
        if more {
            let max = self.limits.max_entries;
            scan.problem(path.as_str(), ProblemKind::TooManyItems { max });
            scan.stopped = true;
        }
        Ok(())
    }

    /// Reads a file unless its cached state says it did not change. `Ok(None)` when it went
    /// away while we looked.
    fn read_file(
        &self,
        dir: BorrowedFd<'_>,
        name: &str,
        key: &ItemPath,
        cached: Option<Signature>,
        scan: &mut Scan,
    ) -> io::Result<Option<FileRead>> {
        let current = match stat_entry(dir, name)? {
            Some(stat) if file_type(&stat) == FileType::RegularFile => Signature::of(&stat),
            Some(stat) => {
                if file_type(&stat) == FileType::Symlink {
                    scan.problem(key.as_str(), ProblemKind::SymbolicLink);
                }
                return Ok(None);
            }
            None => return Ok(None),
        };
        if cached == Some(current) {
            return Ok(Some(FileRead::Unchanged(current)));
        }
        if let Some(failed) = self.failed.get(key)
            && failed.signature == current
            && is_trusted(&current, SystemTime::now())
        {
            scan.failed.insert(key.clone(), failed.clone());
            scan.problem(key.as_str(), failed.error.clone().into());
            return Ok(Some(FileRead::Failed));
        }
        match read_bounded(dir, name, self.limits.max_file_bytes) {
            Ok((bytes, signature)) => Ok(Some(FileRead::Read(bytes, signature))),
            Err(ReadError::NotFound | ReadError::NotRegular) => Ok(None),
            Err(ReadError::TooLarge) => {
                let error = FileError::TooLarge {
                    max: self.limits.max_file_bytes,
                };
                scan.fail(key, current, error);
                Ok(Some(FileRead::Failed))
            }
            Err(ReadError::Io(error)) if fsops::is_unreachable(&error) => Err(error),
            Err(ReadError::Io(error)) => {
                scan.problem(key.as_str(), ProblemKind::Unreadable(error.to_string()));
                Ok(Some(FileRead::Failed))
            }
        }
    }

    fn load_connection(
        &self,
        dir: BorrowedFd<'_>,
        path: &ItemPath,
        scan: &mut Scan,
    ) -> io::Result<()> {
        let now = scan.now;
        let previous = self.entries.get(path).filter(|e| e.trusted);
        let cached = previous.and_then(|e| e.signature);
        match self.read_file(dir, path.file_name(), path, cached, scan)? {
            None | Some(FileRead::Failed) => {}
            Some(FileRead::Unchanged(_)) => {
                if let Some(previous) = previous {
                    scan.entries.insert(path.clone(), previous.clone());
                }
            }
            Some(FileRead::Read(bytes, signature)) => {
                match parse_connection(&bytes, self.limits.max_file_bytes) {
                    Ok(parsed) => {
                        let item = Item::Connection(Box::new(ConnectionItem {
                            path: path.clone(),
                            connection: parsed.value,
                            revision: Revision::of(&bytes),
                            unknown_keys: parsed.unknown_keys,
                            warnings: parsed.warnings,
                        }));
                        scan.entries
                            .insert(path.clone(), Entry::new(item, signature, now));
                    }
                    Err(error) => scan.fail(path, signature, error),
                }
            }
        }
        Ok(())
    }

    fn load_folder(&self, dir: BorrowedFd<'_>, path: &ItemPath, scan: &mut Scan) -> io::Result<()> {
        let now = scan.now;
        let file_key = path.join(FOLDER_FILE);
        let previous = self.entries.get(path).filter(|e| e.trusted);
        let cached = previous.and_then(|e| e.signature);
        let bare = |path: &ItemPath| FolderItem {
            path: path.clone(),
            folder: None,
            revision: None,
            unknown_keys: Vec::new(),
            warnings: Vec::new(),
        };
        let entry = match self.read_file(dir, FOLDER_FILE, &file_key, cached, scan)? {
            None | Some(FileRead::Failed) => Entry {
                item: Item::Folder(bare(path)),
                signature: None,
                trusted: true,
            },
            Some(FileRead::Unchanged(signature)) => match previous {
                Some(previous) => previous.clone(),
                None => Entry::new(Item::Folder(bare(path)), signature, now),
            },
            Some(FileRead::Read(bytes, signature)) => {
                let item = match parse_folder(&bytes, self.limits.max_file_bytes, path.file_name())
                {
                    Ok(parsed) => FolderItem {
                        path: path.clone(),
                        folder: Some(parsed.value),
                        revision: Some(Revision::of(&bytes)),
                        unknown_keys: parsed.unknown_keys,
                        warnings: parsed.warnings,
                    },
                    Err(error) => {
                        scan.fail(&file_key, signature, error);
                        FolderItem {
                            revision: Some(Revision::of(&bytes)),
                            ..bare(path)
                        }
                    }
                };
                Entry::new(Item::Folder(item), signature, now)
            }
        };
        scan.entries.insert(path.clone(), entry);
        Ok(())
    }

    // Writing.

    fn root_for_write(&mut self) -> Result<OwnedFd, WriteError> {
        match &self.state {
            SourceState::Offline { reason, .. } => return Err(WriteError::Offline(reason.clone())),
            SourceState::Online { writable: false } => return Err(WriteError::ReadOnly),
            SourceState::Online { writable: true } => {}
        }
        let root = open_root(&self.root).map_err(|error| {
            let reason = offline_reason(&error);
            self.go_offline(reason.clone());
            WriteError::Offline(reason)
        })?;
        let stat = rustix::fs::fstat(&root).map_err(|errno| WriteError::Io(errno.into()))?;
        if self.identity != Some((stat.st_dev, stat.st_ino)) {
            return Err(WriteError::SourceReplaced);
        }
        Ok(root)
    }

    fn check_new_connection_id(
        &self,
        id: ConnectionId,
        except: Option<&ItemPath>,
    ) -> Result<(), WriteError> {
        let taken = self.items().any(|item| match item {
            Item::Connection(c) => c.connection.id == id && Some(&c.path) != except,
            Item::Folder(_) => false,
        }) || self
            .dropped
            .iter()
            .any(|(path, d)| d.id == DroppedId::Connection(id) && Some(path) != except);
        if taken {
            Err(WriteError::DuplicateId)
        } else {
            Ok(())
        }
    }

    fn check_room(&self) -> Result<(), WriteError> {
        if self.entries.len() >= self.limits.max_items {
            return Err(WriteError::TooManyItems {
                max: self.limits.max_items,
            });
        }
        Ok(())
    }

    fn check_size(&self, text: &str) -> Result<(), WriteError> {
        if u64::try_from(text.len()).map_or(true, |len| len > self.limits.max_file_bytes) {
            return Err(WriteError::TooLarge {
                max: self.limits.max_file_bytes,
            });
        }
        Ok(())
    }

    /// Records a connection just written, as if it had been read.
    fn remember_connection(&mut self, dir: BorrowedFd<'_>, path: ItemPath, text: &str) {
        let signature = stat_entry(dir, path.file_name())
            .ok()
            .flatten()
            .map(|stat| Signature::of(&stat));
        if let Ok(parsed) = parse_connection(text.as_bytes(), self.limits.max_file_bytes) {
            let item = Item::Connection(Box::new(ConnectionItem {
                path: path.clone(),
                connection: parsed.value,
                revision: Revision::of(text.as_bytes()),
                unknown_keys: parsed.unknown_keys,
                warnings: parsed.warnings,
            }));
            // Written just now: inside the racy window, so the next refresh reads it once more.
            self.entries.insert(
                path,
                Entry {
                    item,
                    signature,
                    trusted: false,
                },
            );
        }
    }

    /// Saves a new connection in `folder` (the root for the top level), under a file name made
    /// from its name. Returns where it was saved.
    pub fn create_connection(
        &mut self,
        folder: &ItemPath,
        connection: &Connection,
    ) -> Result<Saved, WriteError> {
        connection.check().map_err(WriteError::Invalid)?;
        self.check_new_connection_id(connection.id, None)?;
        self.check_room()?;
        let names: Vec<String> = connection_file_names(connection.name.as_str())
            .take(MAX_NAME_TRIES)
            .collect();
        if !fits(folder, &names) {
            return Err(WriteError::PathTooLong);
        }
        let root = self.root_for_write()?;
        let dir = open_path(root.as_fd(), folder).map_err(not_found)?;
        let text = render_connection(connection, None);
        self.check_size(&text)?;
        for name in names {
            if stat_entry(dir.as_fd(), &name)?.is_some() {
                continue;
            }
            match fsops::write_atomic(dir.as_fd(), &name, text.as_bytes(), Replace::New) {
                Ok(written) => {
                    let path = folder.join(&name);
                    self.remember_connection(dir.as_fd(), path.clone(), &text);
                    return Ok(Saved {
                        path,
                        revision: Revision::of(text.as_bytes()),
                        synced: written.synced,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(write_error(error)),
            }
        }
        Err(WriteError::Io(io::Error::other(
            "no free file name: a thousand files already have this connection's name",
        )))
    }

    /// Saves an edited connection over the version `base` it was read as.
    ///
    /// If the file changed or went away since (someone else saved it), nothing is written and
    /// [`WriteError::Conflict`] carries their version: both are kept, and the caller shows the
    /// conflict screen. Keys this version does not know and comments are kept. A new name renames
    /// the file to match, after the content is written: a crash in between, or a rename that
    /// fails, leaves the new content under the old file name, never two files; the file name is
    /// only a convenience, the connection is saved either way.
    pub fn save_connection(
        &mut self,
        path: &ItemPath,
        base: &Revision,
        connection: &Connection,
    ) -> Result<Saved, WriteError> {
        if !matches!(self.item(path), Some(Item::Connection(_))) {
            return Err(WriteError::NotFound);
        }
        connection.check().map_err(WriteError::Invalid)?;
        self.check_new_connection_id(connection.id, Some(path))?;
        let root = self.root_for_write()?;
        let parent = path.parent();
        let dir = match open_path(root.as_fd(), &parent) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(WriteError::Conflict(Conflict::Deleted));
            }
            Err(error) => return Err(WriteError::Io(error)),
        };
        let name = path.file_name();
        let (bytes, signature) = match read_bounded(dir.as_fd(), name, self.limits.max_file_bytes) {
            Ok(read) => read,
            Err(ReadError::NotFound | ReadError::NotRegular) => {
                return Err(WriteError::Conflict(Conflict::Deleted));
            }
            Err(ReadError::TooLarge) => {
                return Err(WriteError::Unreadable(FileError::TooLarge {
                    max: self.limits.max_file_bytes,
                }));
            }
            Err(ReadError::Io(error)) => return Err(WriteError::Io(error)),
        };
        let current = Revision::of(&bytes);
        let theirs = parse_connection(&bytes, self.limits.max_file_bytes);
        if current != *base {
            return Err(WriteError::Conflict(Conflict::Changed {
                theirs: Box::new(theirs.map(|p| p.value)),
                revision: current,
                modified: signature.modified(),
            }));
        }
        check_rewritable(&bytes, self.limits.max_file_bytes).map_err(WriteError::Unreadable)?;
        let previous_text = String::from_utf8_lossy(&bytes);
        let old_name = theirs.as_ref().ok().map(|p| p.value.name.clone());
        if let Ok(theirs) = &theirs
            && theirs.value.id != connection.id
        {
            return Err(WriteError::IdChanged);
        }
        // Nothing changed: the file is left exactly as it is (no write to a shared folder, no
        // change event for everyone else).
        if let Ok(theirs) = &theirs
            && theirs.value == *connection
        {
            return Ok(Saved {
                path: path.clone(),
                revision: current,
                synced: true,
            });
        }
        let text = render_connection(connection, Some(&previous_text));
        self.check_size(&text)?;
        let written = fsops::write_atomic(dir.as_fd(), name, text.as_bytes(), Replace::Existing)
            .map_err(write_error)?;
        let mut synced = written.synced;

        // The content is saved; from here on nothing fails the save.
        let mut final_path = path.clone();
        if old_name.as_ref() != Some(&connection.name) {
            for candidate in connection_file_names(connection.name.as_str()).take(MAX_NAME_TRIES) {
                if candidate == name {
                    break;
                }
                let Some(candidate_path) = parent.child(&candidate) else {
                    break;
                };
                match stat_entry(dir.as_fd(), &candidate) {
                    Ok(None) => {}
                    Ok(Some(_)) => continue,
                    Err(_) => break,
                }
                match fsops::rename(dir.as_fd(), name, dir.as_fd(), &candidate) {
                    Ok(rename_synced) => {
                        final_path = candidate_path;
                        synced &= rename_synced;
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(_) => {
                        tracing::debug!("a saved connection kept its old file name");
                        break;
                    }
                }
            }
        }
        self.entries.remove(path);
        self.remember_connection(dir.as_fd(), final_path.clone(), &text);
        Ok(Saved {
            path: final_path,
            revision: Revision::of(text.as_bytes()),
            synced,
        })
    }

    /// Makes a folder in `parent` with a `folder.toml`, atomically: it is built under a hidden
    /// name and renamed into place, so others never see it half made.
    pub fn create_folder(
        &mut self,
        parent: &ItemPath,
        folder: &Folder,
    ) -> Result<ItemPath, WriteError> {
        let max = self.max_depth();
        if parent.depth() + 1 > max {
            return Err(WriteError::TooDeep { max });
        }
        let id_taken = self.items().any(|item| {
            matches!(item, Item::Folder(FolderItem { folder: Some(f), .. }) if f.id == folder.id)
        }) || self
            .dropped
            .values()
            .any(|d| d.id == DroppedId::Folder(folder.id));
        if id_taken {
            return Err(WriteError::DuplicateId);
        }
        self.check_room()?;
        let names: Vec<String> = folder_dir_names(folder.name.as_str())
            .take(MAX_NAME_TRIES)
            .collect();
        if !fits(parent, &names) {
            return Err(WriteError::PathTooLong);
        }
        let root = self.root_for_write()?;
        let parent_dir = open_path(root.as_fd(), parent).map_err(not_found)?;
        let text = render_folder(folder, None);
        let hidden = temp_name(names.first().map_or("folder", String::as_str));
        fsops::make_dir(parent_dir.as_fd(), &hidden).map_err(write_error)?;
        let built = (|| {
            let dir = open_dir(parent_dir.as_fd(), &hidden)?;
            fsops::write_atomic(dir.as_fd(), FOLDER_FILE, text.as_bytes(), Replace::New)?;
            for name in names {
                if stat_entry(parent_dir.as_fd(), &name)?.is_some() {
                    continue;
                }
                match fsops::rename(parent_dir.as_fd(), &hidden, parent_dir.as_fd(), &name) {
                    Ok(_) => return Ok(name),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(io::Error::other(
                "no free folder name: a thousand folders already have this name",
            ))
        })();
        let name = match built {
            Ok(name) => name,
            Err(error) => {
                // The hidden folder is ours; if removing it fails it is a leftover that
                // `sweep_leftovers` removes later.
                let _ = fsops::remove(parent_dir.as_fd(), &hidden);
                return Err(write_error(error));
            }
        };
        let path = parent.join(&name);
        self.refresh();
        Ok(path)
    }

    /// Saves a folder's name and notes into its `folder.toml` (made if it has none), over the
    /// version `base` it was read as (`None`: it had no file). A new name renames the folder,
    /// after the file is written; if that rename fails, the folder keeps its directory name and
    /// the new name is still saved. Returns where the folder is.
    pub fn save_folder(
        &mut self,
        path: &ItemPath,
        base: Option<&Revision>,
        folder: &Folder,
    ) -> Result<ItemPath, WriteError> {
        let Some(Item::Folder(item)) = self.item(path) else {
            return Err(WriteError::NotFound);
        };
        let old_name = item.name().to_owned();
        let root = self.root_for_write()?;
        let dir = open_path(root.as_fd(), path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => WriteError::Conflict(Conflict::Deleted),
            _ => WriteError::Io(error),
        })?;
        let current = self.read_folder_file(dir.as_fd())?;
        let current_revision = current.as_deref().map(Revision::of);
        if current_revision.as_ref() != base {
            return Err(WriteError::Conflict(Conflict::FolderChanged {
                revision: current_revision,
            }));
        }
        if let Some(bytes) = &current {
            check_rewritable(bytes, self.limits.max_file_bytes).map_err(WriteError::Unreadable)?;
        }
        let previous_text = current.as_deref().map(String::from_utf8_lossy);
        let text = render_folder(folder, previous_text.as_deref());
        self.check_size(&text)?;
        let replace = if current.is_some() {
            Replace::Existing
        } else {
            Replace::New
        };
        match fsops::write_atomic(dir.as_fd(), FOLDER_FILE, text.as_bytes(), replace) {
            Ok(_) => {}
            // Someone made the file since it was read as missing.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let revision = self
                    .read_folder_file(dir.as_fd())?
                    .as_deref()
                    .map(Revision::of);
                return Err(WriteError::Conflict(Conflict::FolderChanged { revision }));
            }
            Err(error) => return Err(write_error(error)),
        }

        // The file is saved; from here on nothing fails the save.
        let mut new_path = path.clone();
        if old_name != folder.name.as_str()
            && let Ok(parent_dir) = open_path(root.as_fd(), &path.parent())
        {
            new_path = self.rename_folder(parent_dir.as_fd(), path, folder);
            self.rekey(path, &new_path);
        }
        self.refresh();
        Ok(new_path)
    }

    /// Reads a folder's `folder.toml`: `None` when it has none.
    fn read_folder_file(&self, dir: BorrowedFd<'_>) -> Result<Option<Vec<u8>>, WriteError> {
        match read_bounded(dir, FOLDER_FILE, self.limits.max_file_bytes) {
            Ok((bytes, _)) => Ok(Some(bytes)),
            Err(ReadError::NotFound) => Ok(None),
            Err(ReadError::NotRegular) => Err(WriteError::Unreadable(FileError::NotAFile)),
            Err(ReadError::TooLarge) => Err(WriteError::Unreadable(FileError::TooLarge {
                max: self.limits.max_file_bytes,
            })),
            Err(ReadError::Io(error)) => Err(WriteError::Io(error)),
        }
    }

    /// Renames the folder at `path` to a directory name made from its new name, if one is free;
    /// returns where it is. A failure keeps the old name.
    fn rename_folder(
        &self,
        parent_dir: BorrowedFd<'_>,
        path: &ItemPath,
        folder: &Folder,
    ) -> ItemPath {
        let parent = path.parent();
        let longest = self.longest_path_under(path);
        for candidate in folder_dir_names(folder.name.as_str()).take(MAX_NAME_TRIES) {
            if candidate == path.file_name() {
                break;
            }
            let Some(candidate_path) = parent.child(&candidate) else {
                break;
            };
            let grows = candidate.len().saturating_sub(path.file_name().len());
            if longest + grows > MAX_PATH_BYTES {
                break;
            }
            match stat_entry(parent_dir, &candidate) {
                Ok(None) => {}
                Ok(Some(_)) => continue,
                Err(_) => break,
            }
            match fsops::rename(parent_dir, path.file_name(), parent_dir, &candidate) {
                Ok(_) => return candidate_path,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => break,
            }
        }
        path.clone()
    }

    /// Moves what was read at `from` and inside it to `to`, after my-cm itself moved it there, so
    /// the next refresh sees the items that held their ids still holding them (a copy of one of
    /// them elsewhere must not make the original look new).
    fn rekey(&mut self, from: &ItemPath, to: &ItemPath) {
        if from == to {
            return;
        }
        let moved = |p: &ItemPath| {
            let rest = &p.as_str()[from.as_str().len()..];
            ItemPath::from_trusted(format!("{to}{rest}"))
        };
        let keys: Vec<ItemPath> = self
            .entries
            .keys()
            .filter(|p| p.starts_with(from))
            .cloned()
            .collect();
        for key in keys {
            if let Some(mut entry) = self.entries.remove(&key) {
                let new_key = moved(&key);
                match &mut entry.item {
                    Item::Connection(c) => c.path = new_key.clone(),
                    Item::Folder(f) => f.path = new_key.clone(),
                }
                self.entries.insert(new_key, entry);
            }
        }
        let failed: Vec<ItemPath> = self
            .failed
            .keys()
            .filter(|p| p.starts_with(from))
            .cloned()
            .collect();
        for key in failed {
            if let Some(entry) = self.failed.remove(&key) {
                self.failed.insert(moved(&key), entry);
            }
        }
    }

    /// The length of the longest path read inside `path` (its own if nothing is in it).
    fn longest_path_under(&self, path: &ItemPath) -> usize {
        self.entries
            .keys()
            .filter(|p| p.starts_with(path))
            .map(|p| p.as_str().len())
            .max()
            .unwrap_or(path.as_str().len())
    }

    /// Moves a connection or a folder into `new_parent` in the same source, keeping its file
    /// name when it is free there. (To another source is a copy with a new id and a delete.)
    pub fn move_item(
        &mut self,
        path: &ItemPath,
        new_parent: &ItemPath,
    ) -> Result<ItemPath, WriteError> {
        let Some(item) = self.item(path) else {
            return Err(WriteError::NotFound);
        };
        if new_parent.starts_with(path) {
            return Err(WriteError::IntoItself);
        }
        let candidates: Vec<String> = match item {
            Item::Connection(c) => std::iter::once(path.file_name().to_owned())
                .chain(connection_file_names(c.connection.name.as_str()))
                .take(MAX_NAME_TRIES)
                .collect(),
            Item::Folder(f) => {
                let deepest = self
                    .entries
                    .keys()
                    .filter(|p| p.starts_with(path))
                    .filter(|p| matches!(self.item(p), Some(Item::Folder(_))))
                    .map(ItemPath::depth)
                    .max()
                    .unwrap_or(path.depth());
                let max = self.max_depth();
                if deepest - path.depth() + new_parent.depth() + 1 > max {
                    return Err(WriteError::TooDeep { max });
                }
                std::iter::once(path.file_name().to_owned())
                    .chain(folder_dir_names(f.name()))
                    .take(MAX_NAME_TRIES)
                    .collect()
            }
        };
        // Everything under the item moves with it: the longest of those paths must still fit.
        let inner = self.longest_path_under(path) - path.as_str().len();
        let fits_under = |name: &str| {
            new_parent
                .child(name)
                .is_some_and(|p| p.as_str().len() + inner <= MAX_PATH_BYTES)
        };
        let root = self.root_for_write()?;
        let old_dir = open_path(root.as_fd(), &path.parent()).map_err(not_found)?;
        let new_dir = open_path(root.as_fd(), new_parent).map_err(not_found)?;
        for name in candidates {
            if !fits_under(&name) {
                return Err(WriteError::PathTooLong);
            }
            if stat_entry(new_dir.as_fd(), &name)?.is_some() {
                continue;
            }
            match fsops::rename(old_dir.as_fd(), path.file_name(), new_dir.as_fd(), &name) {
                Ok(_) => {
                    let new_path = new_parent.join(&name);
                    self.rekey(path, &new_path);
                    self.refresh();
                    return Ok(new_path);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(WriteError::Conflict(Conflict::Deleted));
                }
                Err(error) => return Err(write_error(error)),
            }
        }
        Err(WriteError::Io(io::Error::other(
            "no free name in the target folder",
        )))
    }

    /// Deletes a connection over the version `base` it was read as, recoverably: it is renamed to
    /// a hidden name in the same folder (`.my-cm-deleted.<uuid v7>.<name>`) and disappears from
    /// the source at once, for everyone. If the file changed since it was read, nothing is
    /// deleted and the conflict carries their version. [`Source::undo_delete`] brings it back;
    /// [`Source::finish_delete`] removes it for good when Undo is no longer offered. A leftover
    /// from a crash is removed by [`Source::sweep_leftovers`].
    pub fn delete_connection(
        &mut self,
        path: &ItemPath,
        base: &Revision,
    ) -> Result<Deleted, WriteError> {
        if !matches!(self.item(path), Some(Item::Connection(_))) {
            return Err(WriteError::NotFound);
        }
        let root = self.root_for_write()?;
        let dir = open_path(root.as_fd(), &path.parent()).map_err(not_found)?;
        let name = path.file_name();
        match read_bounded(dir.as_fd(), name, self.limits.max_file_bytes) {
            Ok((bytes, signature)) => {
                let current = Revision::of(&bytes);
                if *base != current {
                    let theirs = parse_connection(&bytes, self.limits.max_file_bytes);
                    return Err(WriteError::Conflict(Conflict::Changed {
                        theirs: Box::new(theirs.map(|p| p.value)),
                        revision: current,
                        modified: signature.modified(),
                    }));
                }
            }
            Err(ReadError::NotFound | ReadError::NotRegular) => {
                return Err(WriteError::Conflict(Conflict::Deleted));
            }
            Err(ReadError::TooLarge) => {
                return Err(WriteError::Unreadable(FileError::TooLarge {
                    max: self.limits.max_file_bytes,
                }));
            }
            Err(ReadError::Io(error)) => return Err(WriteError::Io(error)),
        }
        self.trash(dir.as_fd(), path, false)
    }

    /// Deletes a folder with everything in it, recoverably, as [`Source::delete_connection`]
    /// does.
    ///
    /// The folder is read again first, and nothing is deleted when
    ///
    /// - what it holds changed since it was read (a connection or folder added, changed or
    ///   removed by someone else, a file that could not be read changed):
    ///   [`Conflict::FolderContentsChanged`], and a refresh shows what changed;
    /// - it holds entries the tree does not show (a README, a file whose name is not allowed, a
    ///   symbolic link, a folder nested too deep, a hidden entry, a file that could not be read,
    ///   a copy left out for its id): [`Conflict::UnshownEntries`] lists them, so the user is
    ///   asked. Calling again with that list as `accepted` deletes them too, as long as they
    ///   are still exactly those entries.
    pub fn delete_folder(
        &mut self,
        path: &ItemPath,
        accepted: Option<&Unshown>,
    ) -> Result<Deleted, WriteError> {
        self.delete_folder_holding(path, accepted, &[])
    }

    /// [`Source::delete_folder`] for a folder that holds items the caller deleted itself and
    /// still holds for Undo (`own`): they are not entries the user did not see, and go with the
    /// folder. Bringing the folder back brings them back where they were, for their own Undo.
    pub fn delete_folder_holding(
        &mut self,
        path: &ItemPath,
        accepted: Option<&Unshown>,
        own: &[Deleted],
    ) -> Result<Deleted, WriteError> {
        if path.is_root() || !matches!(self.item(path), Some(Item::Folder(_))) {
            return Err(WriteError::NotFound);
        }
        let root = self.root_for_write()?;
        let dir = open_path(root.as_fd(), &path.parent()).map_err(not_found)?;
        let folder_dir = match open_dir(dir.as_fd(), path.file_name()) {
            Ok(fd) => fd,
            Err(error)
                if matches!(
                    error.raw_os_error().map(Errno::from_raw_os_error),
                    Some(Errno::NOENT | Errno::NOTDIR | Errno::LOOP)
                ) =>
            {
                return Err(WriteError::Conflict(Conflict::Deleted));
            }
            Err(error) => return Err(WriteError::Io(error)),
        };
        // Read what it holds now, as a refresh would, and compare with what was read.
        let mut now = Scan::new();
        now.unshown = Some(UnshownList::default());
        now.own = own
            .iter()
            .filter(|deleted| deleted.parent.starts_with(path))
            .map(|deleted| deleted.parent.join(&deleted.hidden))
            .collect();
        self.load_folder(folder_dir.as_fd(), path, &mut now)?;
        self.scan_dir(folder_dir.as_fd(), path, &mut now)?;
        drop(folder_dir);
        // What the last refresh left out for a duplicate id is left out of this read too, as
        // long as it did not change.
        let mut left_out = Vec::new();
        now.entries.retain(|p, entry| {
            if self.dropped.get(p).map(|d| d.signature) != Some(entry.signature) {
                return true;
            }
            match &mut entry.item {
                Item::Connection(_) => {
                    left_out.push(p.clone());
                    false
                }
                Item::Folder(f) => {
                    f.folder = None;
                    left_out.push(p.join(FOLDER_FILE));
                    true
                }
            }
        });
        let read_before = self
            .entries
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(p, e)| (p, &e.item));
        let read_now = now.entries.iter().map(|(p, e)| (p, &e.item));
        let failed_before = self
            .failed
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(p, f)| (p, f.signature))
            .collect::<BTreeMap<_, _>>();
        let failed_now = now
            .failed
            .iter()
            .map(|(p, f)| (p, f.signature))
            .collect::<BTreeMap<_, _>>();
        if now.stopped || !read_before.eq(read_now) || failed_before != failed_now {
            return Err(WriteError::Conflict(Conflict::FolderContentsChanged));
        }
        let mut list = now.unshown.take().unwrap_or_default();
        for failed in failed_now.keys() {
            list.push(failed.as_str());
        }
        left_out.sort();
        for path in &left_out {
            list.push(path.as_str());
        }
        let unshown = list.finish();
        if !unshown.is_empty() && accepted != Some(&unshown) {
            return Err(WriteError::Conflict(Conflict::UnshownEntries(unshown)));
        }
        self.trash(dir.as_fd(), path, true)
    }

    /// Renames an item to its hidden deleted name and forgets it.
    fn trash(
        &mut self,
        dir: BorrowedFd<'_>,
        path: &ItemPath,
        is_folder: bool,
    ) -> Result<Deleted, WriteError> {
        let name = path.file_name();
        let hidden = trash_name(name);
        fsops::rename(dir, name, dir, &hidden).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => WriteError::Conflict(Conflict::Deleted),
            _ => write_error(error),
        })?;
        self.entries.retain(|p, _| !p.starts_with(path));
        self.failed.retain(|p, _| !p.starts_with(path));
        self.dropped.retain(|p, _| !p.starts_with(path));
        self.dirs.retain(|p| !p.starts_with(path));
        Ok(Deleted {
            parent: path.parent(),
            original: name.to_owned(),
            hidden,
            is_folder,
        })
    }

    /// Brings a deleted item back, under its old name, or a free one like it if that was taken
    /// meanwhile. Returns where it is. It takes the item by reference: when it fails (the source
    /// is offline or read-only, no free name is left), the caller still holds it, to try again
    /// or to [`Source::keep_for_restore`] it. If someone renamed or moved a folder above it
    /// meanwhile, it is found by its hidden name, which is unique, and comes back there;
    /// [`WriteError::NotFound`] means it is nowhere in the source any more.
    pub fn undo_delete(&mut self, deleted: &Deleted) -> Result<ItemPath, WriteError> {
        match self.undo_in_place(deleted) {
            Err(WriteError::NotFound) => {}
            done => return done,
        }
        match self.find_hidden(&deleted.parent, &deleted.hidden)? {
            Some((parent, is_folder)) if parent != deleted.parent => self.undo_in_place(&Deleted {
                parent,
                original: deleted.original.clone(),
                hidden: deleted.hidden.clone(),
                is_folder,
            }),
            _ => Err(WriteError::NotFound),
        }
    }

    /// [`Source::undo_delete`] in the folder the item was deleted in.
    fn undo_in_place(&mut self, deleted: &Deleted) -> Result<ItemPath, WriteError> {
        let root = self.root_for_write()?;
        let dir = open_path(root.as_fd(), &deleted.parent).map_err(not_found)?;
        let stem = deleted
            .original
            .strip_suffix(CONNECTION_SUFFIX)
            .unwrap_or(&deleted.original);
        let candidates: Vec<String> = if deleted.is_folder {
            std::iter::once(deleted.original.clone())
                .chain(folder_dir_names(stem))
                .take(MAX_NAME_TRIES)
                .collect()
        } else {
            std::iter::once(deleted.original.clone())
                .chain(connection_file_names(stem))
                .take(MAX_NAME_TRIES)
                .collect()
        };
        for name in candidates {
            // Longer than the original only by a `-<n>` suffix; a folder's contents were read
            // within the limit under its original name.
            if deleted.parent.child(&name).is_none() {
                continue;
            }
            if stat_entry(dir.as_fd(), &name)?.is_some() {
                continue;
            }
            match fsops::rename(dir.as_fd(), &deleted.hidden, dir.as_fd(), &name) {
                Ok(_) => {
                    self.refresh();
                    return Ok(deleted.parent.join(&name));
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(WriteError::NotFound);
                }
                Err(error) => return Err(write_error(error)),
            }
        }
        Err(WriteError::Io(io::Error::other(
            "no free name to restore to",
        )))
    }

    /// Keeps a deleted item whose Undo was asked for but could not be done (the source was
    /// offline or read-only, no free name was left): it is renamed to a name that
    /// [`Source::sweep_leftovers`] never removes, and [`Source::restore_kept`] brings it back
    /// when the source can be written again. Returns the item under its new name, for a later
    /// [`Source::undo_delete`]; on failure the item is still under its old name.
    pub fn keep_for_restore(&mut self, deleted: &Deleted) -> Result<Deleted, WriteError> {
        let Some(kept) = restore_name(&deleted.hidden) else {
            // Already kept.
            return Ok(deleted.clone());
        };
        let root = self.root_for_write()?;
        let dir = open_path(root.as_fd(), &deleted.parent).map_err(not_found)?;
        match fsops::rename_noreplace(dir.as_fd(), &deleted.hidden, dir.as_fd(), &kept) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(WriteError::NotFound);
            }
            Err(error) => return Err(write_error(error)),
        }
        if fsops::sync_dir(dir.as_fd()).is_err() {
            tracing::debug!("a folder could not be synced after a deleted item was kept");
        }
        Ok(Deleted {
            hidden: kept,
            ..deleted.clone()
        })
    }

    /// Brings back the deleted item called `hidden` in the folder `parent` (what
    /// [`Deleted::hidden`] gave), as [`Source::undo_delete`] does; if a folder above it was
    /// renamed or moved meanwhile, it is found by its name, which is unique, in any folder read.
    /// A name that is not a deleted item's is refused with [`WriteError::NotFound`], as is one
    /// that is nowhere any more.
    pub fn undo_hidden(&mut self, parent: &ItemPath, hidden: &str) -> Result<ItemPath, WriteError> {
        let original = match deleted_original(hidden) {
            Some(original)
                if is_valid_component(hidden)
                    && is_valid_component(original)
                    && !is_hidden(original) =>
            {
                original.to_owned()
            }
            _ => return Err(WriteError::NotFound),
        };
        let Some((parent, is_folder)) = self.find_hidden(parent, hidden)? else {
            return Err(WriteError::NotFound);
        };
        self.undo_delete(&Deleted {
            parent,
            original,
            hidden: hidden.to_owned(),
            is_folder,
        })
    }

    /// Where the deleted item called `hidden` is now, and whether it is a folder: in `parent`,
    /// where it was deleted, or, if someone renamed or moved a folder above it meanwhile, in
    /// whichever folder holds that name (it is unique: it carries a UUID), looked for in the
    /// folders read, then once more after reading the source again. `None` when none holds it.
    fn find_hidden(
        &mut self,
        parent: &ItemPath,
        hidden: &str,
    ) -> Result<Option<(ItemPath, bool)>, WriteError> {
        {
            let root = self.root_for_write()?;
            match open_path(root.as_fd(), parent) {
                Ok(dir) => {
                    if let Some(stat) = stat_entry(dir.as_fd(), hidden).map_err(write_error)? {
                        return Ok(Some((
                            parent.clone(),
                            file_type(&stat) == FileType::Directory,
                        )));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(write_error(error)),
            }
        }
        for read_again in [false, true] {
            if read_again {
                self.refresh();
            }
            let root = self.root_for_write()?;
            for path in self.dirs.iter().filter(|path| *path != parent) {
                // A folder that cannot be opened now is passed over.
                let Ok(dir) = open_path(root.as_fd(), path) else {
                    continue;
                };
                if let Ok(Some(stat)) = stat_entry(dir.as_fd(), hidden) {
                    return Ok(Some((
                        path.clone(),
                        file_type(&stat) == FileType::Directory,
                    )));
                }
            }
        }
        Ok(None)
    }

    /// Brings back every item kept by [`Source::keep_for_restore`] in the folders read, as
    /// [`Source::undo_delete`] does. An item that cannot be brought back yet is counted and
    /// stays kept.
    pub fn restore_kept(&mut self) -> Result<Restored, WriteError> {
        let root = self.root_for_write()?;
        let mut found = Vec::new();
        let mut budget = self.limits.max_entries;
        for path in &self.dirs {
            let Ok(dir) = open_path(root.as_fd(), path) else {
                continue;
            };
            let mut looked = 0usize;
            let listed = fsops::each_name(dir.as_fd(), budget, |raw| {
                looked += 1;
                let Ok(name) = std::str::from_utf8(raw) else {
                    return;
                };
                // The name may be anyone's who can write the folder: only one that brings
                // back an item under a name an item may have is taken.
                let Some(original) = restore_original(name)
                    .filter(|original| is_valid_component(original) && !is_hidden(original))
                else {
                    return;
                };
                let is_folder = matches!(
                    stat_entry(dir.as_fd(), name),
                    Ok(Some(stat)) if file_type(&stat) == FileType::Directory
                );
                found.push(Deleted {
                    parent: path.clone(),
                    original: original.to_owned(),
                    hidden: name.to_owned(),
                    is_folder,
                });
            });
            budget = budget.saturating_sub(looked);
            if matches!(listed, Ok(true)) {
                break;
            }
        }
        drop(root);
        let mut restored = Restored::default();
        for deleted in found {
            match self.undo_delete(&deleted) {
                Ok(path) => restored.restored.push(path),
                Err(error) => {
                    tracing::debug!("a kept item could not be brought back yet: {error}");
                    restored.failed += 1;
                }
            }
        }
        Ok(restored)
    }

    /// Removes a deleted item for good. Once it is removed this succeeds, even if the folder
    /// could not be synced to disk afterwards (at worst a crash brings the hidden item back, and
    /// the next sweep removes it).
    pub fn finish_delete(&mut self, deleted: Deleted) -> Result<(), WriteError> {
        let root = self.root_for_write()?;
        let dir = match open_path(root.as_fd(), &deleted.parent) {
            Ok(dir) => dir,
            // Its folder went too: nothing left to remove.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(WriteError::Io(error)),
        };
        fsops::remove(dir.as_fd(), &deleted.hidden).map_err(write_error)?;
        if fsops::sync_dir(dir.as_fd()).is_err() {
            tracing::debug!("a folder could not be synced after a deleted item was removed");
        }
        Ok(())
    }

    /// Removes my-cm's own leftovers older than [`LEFTOVER_AGE`] (a week) in every folder read:
    /// deleted items whose Undo ended without [`Source::finish_delete`] (a crash), and temporary
    /// files of interrupted writes. Their age comes from the UUID v7 in their names, never from
    /// the file's dates. A leftover that cannot be removed is counted and left; the sweep goes on
    /// with the others. Folders are read entry by entry, without holding their listing, and at
    /// most [`Limits::max_entries`] entries are looked at in all.
    pub fn sweep_leftovers(&mut self) -> Result<Swept, WriteError> {
        let root = self.root_for_write()?;
        let now = SystemTime::now();
        let mut swept = Swept::default();
        let mut budget = self.limits.max_entries;
        for path in &self.dirs {
            let dir = match open_path(root.as_fd(), path) {
                Ok(dir) => dir,
                // Gone since the refresh.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    swept.failed += 1;
                    continue;
                }
            };
            let mut looked = 0usize;
            let listed = fsops::each_name(dir.as_fd(), budget, |raw| {
                looked += 1;
                let Ok(name) = std::str::from_utf8(raw) else {
                    return;
                };
                if is_stale_leftover(name, now, LEFTOVER_AGE) {
                    match fsops::remove(dir.as_fd(), name) {
                        Ok(()) => swept.removed += 1,
                        Err(_) => swept.failed += 1,
                    }
                }
            });
            budget = budget.saturating_sub(looked);
            match listed {
                Ok(false) => {}
                // The budget is spent.
                Ok(true) => break,
                Err(_) => swept.failed += 1,
            }
        }
        if swept.removed > 0 && fsops::sync_dir(root.as_fd()).is_err() {
            tracing::debug!("a source's folder could not be synced after a sweep");
        }
        tracing::debug!(
            removed = swept.removed,
            failed = swept.failed,
            "leftovers swept"
        );
        Ok(swept)
    }
}

/// How a file read went.
enum FileRead {
    /// Same signature as cached.
    Unchanged(Signature),
    /// Read now.
    Read(Vec<u8>, Signature),
    /// Could not be used; the problem was recorded.
    Failed,
}

impl Entry {
    fn new(item: Item, signature: Signature, now: SystemTime) -> Self {
        Self {
            item,
            signature: Some(signature),
            trusted: is_trusted(&signature, now),
        }
    }
}

fn is_trusted(signature: &Signature, now: SystemTime) -> bool {
    signature
        .modified()
        .and_then(|modified| now.duration_since(modified).ok())
        .is_some_and(|age| age >= RACY_WINDOW)
}

impl Scan {
    fn new() -> Self {
        Self {
            now: SystemTime::now(),
            entries: BTreeMap::new(),
            failed: HashMap::new(),
            dirs: Vec::new(),
            problems: Vec::new(),
            problems_not_listed: 0,
            dropped: HashMap::new(),
            unshown: None,
            own: Vec::new(),
            seen: 0,
            items: 0,
            stopped: false,
        }
    }

    /// Records an entry the tree does not show, when they are being collected.
    fn unshown(&mut self, path: &str) {
        if let Some(list) = &mut self.unshown {
            list.push(path);
        }
    }

    /// Records a problem: the first [`MAX_PROBLEMS`] are kept, the rest counted.
    fn problem(&mut self, path: &str, kind: ProblemKind) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(Problem {
                path: path.to_owned(),
                kind,
            });
        } else {
            self.problems_not_listed += 1;
        }
    }

    fn fail(&mut self, key: &ItemPath, signature: Signature, error: FileError) {
        self.problem(key.as_str(), error.clone().into());
        self.failed.insert(key.clone(), Failed { signature, error });
    }
}

/// What happens to the items that share one id.
enum Resolution {
    /// The item that held the id at the previous refresh keeps it; these are dropped.
    Kept {
        kept: ItemPath,
        dropped: Vec<ItemPath>,
    },
    /// None held it: all of them are dropped.
    Neither(Vec<ItemPath>),
}

/// Resolves every id held by more than one path in `held` (path order). `previous_holder` says
/// whether a path held the id at the previous refresh.
fn resolve<I: std::hash::Hash + Eq>(
    held: Vec<(I, ItemPath)>,
    previous_holder: impl Fn(&I, &ItemPath) -> bool,
) -> Vec<Resolution> {
    let mut by_id: HashMap<I, Vec<ItemPath>> = HashMap::new();
    for (id, path) in held {
        by_id.entry(id).or_default().push(path);
    }
    let mut resolutions: Vec<(ItemPath, Resolution)> = by_id
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(id, paths)| {
            let first = paths[0].clone();
            let resolution = match paths.iter().position(|p| previous_holder(&id, p)) {
                Some(at) => {
                    let mut dropped = paths;
                    let kept = dropped.remove(at);
                    Resolution::Kept { kept, dropped }
                }
                None => Resolution::Neither(paths),
            };
            (first, resolution)
        })
        .collect();
    // In path order, so the problems read the same at every refresh.
    resolutions.sort_by(|a, b| a.0.cmp(&b.0));
    resolutions.into_iter().map(|(_, r)| r).collect()
}

/// Applies the rule for ids held by more than one file (the module's documentation): the item
/// that held the id at the previous refresh keeps it; if none did, none is loaded. A dropped
/// connection is not loaded; a dropped folder keeps its place in the tree but loses its
/// `folder.toml`'s properties.
fn remove_duplicate_ids(scan: &mut Scan, previous: &BTreeMap<ItemPath, Entry>) {
    let connections: Vec<(ConnectionId, ItemPath)> = scan
        .entries
        .iter()
        .filter_map(|(path, entry)| match &entry.item {
            Item::Connection(c) => Some((c.connection.id, path.clone())),
            Item::Folder(_) => None,
        })
        .collect();
    let held_connection = |id: &ConnectionId, path: &ItemPath| {
        matches!(
            previous.get(path).map(|e| &e.item),
            Some(Item::Connection(c)) if c.connection.id == *id
        )
    };
    for resolution in resolve(connections, held_connection) {
        for (path, kind) in dropped_with_reasons(resolution, |p| p.clone()) {
            if let Some(entry) = scan.entries.remove(&path)
                && let Item::Connection(c) = &entry.item
            {
                let dropped = Dropped {
                    signature: entry.signature,
                    id: DroppedId::Connection(c.connection.id),
                };
                scan.dropped.insert(path.clone(), dropped);
            }
            scan.problem(path.as_str(), kind);
        }
    }

    let folders: Vec<(FolderId, ItemPath)> = scan
        .entries
        .iter()
        .filter_map(|(path, entry)| match &entry.item {
            Item::Folder(FolderItem {
                folder: Some(f), ..
            }) => Some((f.id, path.clone())),
            _ => None,
        })
        .collect();
    let held_folder = |id: &FolderId, path: &ItemPath| {
        matches!(
            previous.get(path).map(|e| &e.item),
            Some(Item::Folder(FolderItem { folder: Some(f), .. })) if f.id == *id
        )
    };
    for resolution in resolve(folders, held_folder) {
        for (path, kind) in dropped_with_reasons(resolution, |p| p.join(FOLDER_FILE)) {
            if let Some(Entry {
                item: Item::Folder(f),
                signature,
                ..
            }) = scan.entries.get_mut(&path)
                && let Some(folder) = f.folder.take()
            {
                let dropped = Dropped {
                    signature: *signature,
                    id: DroppedId::Folder(folder.id),
                };
                scan.dropped.insert(path.clone(), dropped);
            }
            scan.problem(path.join(FOLDER_FILE).as_str(), kind);
        }
    }
}

/// The paths a resolution drops, each with the problem reported for it. `file` gives the file a
/// path's id is in (a folder's is its `folder.toml`).
fn dropped_with_reasons(
    resolution: Resolution,
    file: impl Fn(&ItemPath) -> ItemPath,
) -> Vec<(ItemPath, ProblemKind)> {
    match resolution {
        Resolution::Kept { kept, dropped } => dropped
            .into_iter()
            .map(|path| (path, ProblemKind::DuplicateId { kept: file(&kept) }))
            .collect(),
        Resolution::Neither(paths) => {
            let others: Vec<ItemPath> = paths
                .iter()
                .enumerate()
                .map(|(at, _)| file(&paths[if at == 0 { 1 } else { 0 }]))
                .collect();
            paths
                .into_iter()
                .zip(others)
                .map(|(path, other)| (path, ProblemKind::IdConflict { other }))
                .collect()
        }
    }
}

/// Whether every one of `names` fits under `parent` within [`MAX_PATH_BYTES`].
fn fits(parent: &ItemPath, names: &[String]) -> bool {
    names.iter().all(|name| parent.child(name).is_some())
}

fn diff(old: &BTreeMap<ItemPath, Entry>, new: &BTreeMap<ItemPath, Entry>) -> Vec<Change> {
    let mut changes = Vec::new();
    for (path, entry) in new {
        match old.get(path) {
            None => changes.push(Change::Added(path.clone())),
            Some(previous) if previous.item != entry.item => {
                changes.push(Change::Changed(path.clone()));
            }
            Some(_) => {}
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            changes.push(Change::Removed(path.clone()));
        }
    }
    changes
}

/// A name that is not allowed, made safe to show: every character that is not allowed becomes
/// U+FFFD, and it is cut to 255 bytes.
fn shown_name(name: &str) -> String {
    let mut shown: String = name
        .chars()
        .map(|c| {
            if is_valid_component(&c.to_string()) || c == '.' {
                c
            } else {
                '\u{FFFD}'
            }
        })
        .collect();
    while shown.len() > 255 {
        shown.pop();
    }
    shown
}

fn offline_reason(error: &io::Error) -> OfflineReason {
    match error.raw_os_error().map(Errno::from_raw_os_error) {
        Some(Errno::NOENT) => OfflineReason::Missing,
        Some(Errno::NOTDIR) => OfflineReason::NotAFolder,
        Some(Errno::ACCESS | Errno::PERM) => OfflineReason::PermissionDenied,
        _ => OfflineReason::Unreachable(error.to_string()),
    }
}

fn is_writable(root: &Path, fd: BorrowedFd<'_>) -> bool {
    let read_only_mount = rustix::fs::fstatvfs(fd)
        .map(|vfs| vfs.f_flag.contains(StatVfsMountFlags::RDONLY))
        .unwrap_or(false);
    !read_only_mount && rustix::fs::access(root, Access::WRITE_OK | Access::EXEC_OK).is_ok()
}

fn not_found(error: io::Error) -> WriteError {
    if error.kind() == io::ErrorKind::NotFound {
        WriteError::NotFound
    } else {
        WriteError::Io(error)
    }
}

fn write_error(error: io::Error) -> WriteError {
    match error.raw_os_error().map(Errno::from_raw_os_error) {
        Some(Errno::ROFS) => WriteError::ReadOnly,
        _ => WriteError::Io(error),
    }
}
