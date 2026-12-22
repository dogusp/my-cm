//! The store: opening it (recovering from damage), the connection's settings, and every read and
//! write of local state.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use my_cm_model::{ConnectionId, CredentialName, Host, Port, PowersDigest, SourceId};
use my_cm_sources::ItemPath;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use uuid::Uuid;

use crate::error::{Damage, StateError};
use crate::file::{Lock, Place, default_path};
use crate::schema::{self, MIGRATIONS, MigrateError, SCHEMA_VERSION};
use crate::values::{
    Approval, Bell, ConnectionKey, CredentialService, CredentialTarget, CredentialUse, CursorShape,
    DownloadFolder, DownloadPath, FontSize, MAX_EXPANDED, MAX_RECENT, NameClash, Overrides,
    RecentConnection, SchemeName, Scrollback, Switch, TreeRow, TreeState, WindowState,
    canonical_host,
};

/// How long a handle waits for another one that holds the database locked before it gives up
/// ([`StateError::Busy`]). Every write is one short transaction, so a wait this long means
/// something is wrong (a stopped process, a stuck network file system).
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a handle sleeps between tries while another one holds the database. SQLite's own
/// handler sleeps up to 100 ms between tries, so a writer waiting for one that commits back to
/// back (each commit with `FULL` holds the lock for the whole `fsync`, 25 ms on btrfs) keeps
/// missing the moments between commits and was starved for the whole timeout (measured
/// 2026-12-22 with the two-handle test). Trying every millisecond lets it in at the first free
/// moment; it costs at most 5,000 short sleeps, and only while waiting.
const BUSY_POLL: Duration = Duration::from_millis(1);

/// [`MAX_RECENT`] as SQLite takes it.
// 50 fits.
#[allow(clippy::cast_possible_wrap)]
const RECENT_LIMIT: i64 = MAX_RECENT as i64;

/// The largest the write-ahead log is left after a checkpoint, in bytes.
const JOURNAL_SIZE_LIMIT: i64 = 4 * 1024 * 1024;

/// How the database keeps its writes safe until they are in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Journal {
    /// SQLite's write-ahead log: readers never wait for the writer. On local file systems.
    WriteAheadLog,
    /// The rollback journal: on network and FUSE file systems, where the write-ahead log's shared
    /// memory index cannot work.
    Rollback,
    /// In memory ([`Store::in_memory`]).
    Memory,
}

/// A damaged database replaced by a fresh one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// What was wrong with it.
    pub damage: Damage,
    /// Where it was moved (its SQLite files beside it, with their suffixes); `None` when it
    /// never held data (an empty file, or an SQLite file with no table) and was removed instead.
    pub moved_to: Option<PathBuf>,
}

/// A store just opened, and the recovery that opening needed, if any.
#[derive(Debug)]
pub struct Opened {
    /// The store.
    pub store: Store,
    /// Set when the database was damaged and a fresh one was made: the interface says so once
    /// ("my-cm's local state was damaged and started afresh; approvals will be asked again").
    pub recovery: Option<Recovery>,
}

/// my-cm's local state: what is never shared and belongs to this user on this computer
/// (ARCHITECTURE section 3.4).
///
/// **Every method blocks** on SQLite, and every write waits for the disk (`fsync`), for up to
/// [`BUSY_TIMEOUT`] when another handle holds the database: call it from a blocking thread
/// (`tokio::task::spawn_blocking`) or before the event loop starts, never on the interface
/// thread or a runtime worker. The store is `Send` and `Sync`: a process opens it **once** (a
/// second open of the same store is [`StateError::AlreadyOpen`]) and shares that handle, which
/// serialises its calls with a mutex. Handles of different processes share the file through
/// SQLite's locks. Each handle also holds a shared lock on `<name>.lock` for its whole life,
/// which tells a handle that finds the database damaged whether another process has it open.
///
/// my-cm opens its store only after it has taken its single-instance name on the session bus,
/// so normally one process has it open; a second session of the same user (another seat, a
/// nested session) is a second process and shares the file safely.
pub struct Store {
    pub(crate) conn: Mutex<Connection>,
    place: Option<Place>,
    journal: Journal,
    /// Dropped after the connection (fields drop in order): the lock outlives every use.
    _lock: Option<Lock>,
    /// The durability of each write, for the tests of which writes wait for the disk.
    #[cfg(test)]
    pub(crate) durabilities: Mutex<Vec<Durability>>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("place", &self.place)
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

/// Opening flags: read and write an existing file only (it was made by `Place::check_files`,
/// mode 0600), refuse a symbolic link anywhere in the path, extended result codes. One handle's
/// connection is used under the handle's mutex, so SQLite's own per-connection mutex is not
/// needed.
///
/// URI file names: the bundled SQLite is compiled with `SQLITE_USE_URI`, so a name starting
/// with `file:` would be read as a URI with options (`?vfs=`, `?mode=`, `?immutable=`). The name
/// given here is always a resolved absolute path, which starts with `/` and is never read as
/// one, so the setting is harmless here.
fn open_flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_EXRESCODE
}

/// The largest string, blob or row SQLite handles on our connections (`SQLITE_LIMIT_LENGTH`),
/// and the longest SQL text it compiles. The largest value my-cm writes is a 4,096-byte path,
/// the largest row (a connection's overrides) under 8.5 KiB, the longest SQL text it sends
/// (version 1's statements) about 4 KiB: 64 KiB leaves room for later versions while a file
/// written by anything else cannot make SQLite allocate up to its default of 1,000,000,000 bytes
/// for one value; such a value fails with `SQLITE_TOOBIG`, which opening treats as damage.
pub const MAX_VALUE_BYTES: i32 = 64 * 1024;

/// The limits set on every connection, each far above what the store's own statements need and
/// far below SQLite's defaults, so a database or a statement that is not ours costs little.
const LIMITS: [(Limit, i32); 11] = [
    (Limit::SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES),
    (Limit::SQLITE_LIMIT_SQL_LENGTH, MAX_VALUE_BYTES),
    // The widest table has 14 columns.
    (Limit::SQLITE_LIMIT_COLUMN, 64),
    // The `CHECK`s and queries nest a few levels.
    (Limit::SQLITE_LIMIT_EXPR_DEPTH, 100),
    // No compound SELECT, no LIKE or GLOB, no attached database, no worker threads.
    (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 2),
    (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 64),
    (Limit::SQLITE_LIMIT_ATTACHED, 0),
    (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    // The largest program (the integrity check) has a few hundred instructions.
    (Limit::SQLITE_LIMIT_VDBE_OP, 100_000),
    // `coalesce` takes two arguments, the widest statement 14 parameters.
    (Limit::SQLITE_LIMIT_FUNCTION_ARG, 8),
    (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 32),
    // Not `SQLITE_LIMIT_SCHEMA`: a schema over it fails with a plain `SQLITE_ABORT` ("too many
    // schema objects", measured 2026-12-22), which cannot be told from a passing failure, so a
    // planted schema would keep my-cm in memory at every start instead of being moved aside.
    // Objects that are not ours are found by the schema comparison (`schema::migrate`).
];

/// The settings of every connection, before anything is read. A setting SQLite does not take
/// as asked is an error ([`StateError::Refused`]), never ignored.
///
/// - `synchronous = FULL` while opening (the schema's migration is waited for on the disk);
///   [`set_journal`] then chooses the setting for normal work.
/// - Waiting for another handle: tried every [`BUSY_POLL`] for at most [`BUSY_TIMEOUT`]; and
///   the [`LIMITS`].
/// - Hardening, since the file is parsed by the main process: the defensive flag (no writing
///   the schema directly, no corruption through `PRAGMA`s), no trusted schema (functions with
///   side effects cannot run from it), no triggers or views (we have none; one written into the
///   file would otherwise run with our writes), no double-quoted string literals, `ATTACH`
///   neither creating nor writing files, no loading of extensions (compiled into the bundled
///   SQLite, off by default, and switched off here explicitly), and `cell_size_check`, which
///   checks each page's cells before using them.
/// - Foreign keys on (the tree's expanded rows belong to its source's row), and deleted rows
///   overwritten with zeros (`secure_delete`), so a forgotten source's paths do not stay in the
///   file's free pages.
pub(crate) fn configure(conn: &mut Connection) -> Result<(), StateError> {
    let mut since: Option<Instant> = None;
    conn.busy_handler(Some(move |count: i32| {
        let now = Instant::now();
        // Each wait starts again at 0.
        if count == 0 {
            since = Some(now);
        }
        let started = *since.get_or_insert(now);
        if now.duration_since(started) >= BUSY_TIMEOUT {
            return false;
        }
        std::thread::sleep(BUSY_POLL);
        true
    }))?;
    for (limit, value) in LIMITS {
        conn.set_limit(limit, value)?;
        if conn.limit(limit)? != value {
            return Err(StateError::Refused("a limit"));
        }
    }
    for (option, on, what) in [
        (
            DbConfig::SQLITE_DBCONFIG_DEFENSIVE,
            true,
            "the defensive flag",
        ),
        (
            DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA,
            false,
            "no trusted schema",
        ),
        (
            DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
            false,
            "no triggers",
        ),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false, "no views"),
        (
            DbConfig::SQLITE_DBCONFIG_DQS_DML,
            false,
            "no double-quoted strings",
        ),
        (
            DbConfig::SQLITE_DBCONFIG_DQS_DDL,
            false,
            "no double-quoted strings",
        ),
        (
            DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE,
            false,
            "no ATTACH creating files",
        ),
        (
            DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE,
            false,
            "no ATTACH writing",
        ),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true, "foreign keys"),
    ] {
        if conn.set_db_config(option, on)? != on {
            return Err(StateError::Refused(what));
        }
    }
    if !disable_load_extension(conn) {
        return Err(StateError::Refused("no extension loading"));
    }
    for (pragma, value) in [("secure_delete", 1), ("cell_size_check", 1)] {
        conn.pragma_update(None, pragma, value)?;
        let now: i64 = conn.pragma_query_value(None, pragma, |row| row.get(0))?;
        if now != value {
            return Err(StateError::Refused(pragma));
        }
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}

/// Switches off the C interface for loading extensions (`SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION`,
/// which rusqlite's `DbConfig` does not name) and returns whether SQLite reports it off. The
/// SQL function `load_extension()` is off already unless enabled with
/// `sqlite3_enable_load_extension`, which nothing here calls.
fn disable_load_extension(conn: &Connection) -> bool {
    let mut now: std::ffi::c_int = -1;
    // SAFETY: `handle` is the open connection's own pointer, used on this thread while the
    // connection is borrowed and not closed. `sqlite3_db_config` with this option takes
    // exactly an `int` (0 to switch off) and an `int *` that SQLite writes the new state to;
    // `now` lives for the call.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_db_config(
            conn.handle(),
            rusqlite::ffi::SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
            0 as std::ffi::c_int,
            &raw mut now,
        )
    };
    rc == rusqlite::ffi::SQLITE_OK && now == 0
}

/// Sets the journal and the matching `synchronous` setting. Returns the journal SQLite reports.
///
/// - On a local file system, the **write-ahead log** with `synchronous = NORMAL`, SQLite's
///   recommended pair: never corrupted by a crash or a power cut, and a commit does not wait
///   for the disk (measured on btrfs, 2026-12-22: 0.03 ms a commit, against 24.8 ms with
///   `FULL`, during which the write lock is held and another handle waits). A power cut can
///   lose the last commits; for every write that takes a permission away or makes a check
///   stricter (a withdrawn approval or credential, an approval replacing another, a forgotten
///   connection or source, the line-break paste question switched on, a connection's overrides
///   unless they switch that question off) the store switches to `FULL` for that one commit
///   ([`Durability::OnDisk`]), so it is on the disk before the call returns and a power cut
///   never brings the laxer state back. A lost approval or window size only means asking again.
/// - On a network file system, the **rollback journal** with `synchronous = FULL`, because
///   with that journal `NORMAL` can corrupt the database on a power cut.
fn set_journal(conn: &Connection, network: bool) -> rusqlite::Result<Journal> {
    let wanted = if network { "DELETE" } else { "WAL" };
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", wanted, |row| row.get(0))?;
    conn.pragma_update(None, "journal_size_limit", JOURNAL_SIZE_LIMIT)?;
    let journal = match mode.to_ascii_lowercase().as_str() {
        "wal" => Journal::WriteAheadLog,
        "memory" => Journal::Memory,
        _ => Journal::Rollback,
    };
    conn.pragma_update(
        None,
        "synchronous",
        synchronous(journal, Durability::Committed),
    )?;
    Ok(journal)
}

/// How sure a write must be to be on the disk when the call returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
    /// Committed: a crash cannot undo it; with the write-ahead log, a power cut right after it
    /// can.
    Committed,
    /// On the disk, whatever happens next: for writes that take a permission away or make a
    /// check stricter.
    OnDisk,
}

/// The `synchronous` setting for a journal and a durability.
fn synchronous(journal: Journal, durability: Durability) -> &'static str {
    match (journal, durability) {
        (Journal::WriteAheadLog, Durability::Committed) => "NORMAL",
        _ => "FULL",
    }
}

/// Opens the checked file and brings it to the current schema. The file is not written until
/// the version check passed: a newer database is left exactly as it is.
///
/// When it fails, the connection is closed without a checkpoint, so a damaged database is moved
/// aside as it was found: SQLite would otherwise copy its write-ahead log into it on closing.
fn connect(file: &Path, network: bool) -> Result<(Connection, Journal), MigrateError> {
    let mut conn = Connection::open_with_flags(file, open_flags())?;
    let prepared = configure(&mut conn)
        .map_err(|error| match error {
            // Some settings read the file's header (`synchronous` reads the schema).
            StateError::Database(error) => MigrateError::from(error),
            other => MigrateError::Failed(other),
        })
        .and_then(|()| schema::quick_check(&conn))
        .and_then(|()| schema::migrate(&mut conn, MIGRATIONS))
        .and_then(|()| Ok(set_journal(&conn, network)?));
    match prepared {
        Ok(journal) => Ok((conn, journal)),
        Err(error) => {
            // Best effort: if even this fails, the checkpoint only writes the log's pages.
            let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true);
            Err(error)
        }
    }
}

impl Store {
    /// Opens the store at `path`, making it (and its folder, mode 0700) if it is missing.
    ///
    /// The folder and every folder above it must belong to the user or to root and be writable
    /// by no one else ([`StateError::UnsafeFolder`]). A database that is damaged (not a regular
    /// file, another user's, hard linked, not a database, corrupt, or another program's) is moved
    /// aside to `<name>.damaged-<seconds>` and a fresh one is made: what it held is lost, so
    /// approvals are asked again, never granted ([`Opened::recovery`]). That happens only when no
    /// other process has the database open; otherwise it is left as it is
    /// ([`StateError::DamagedInUse`]), since moving it would split the state between the two.
    /// A database written by a newer my-cm is refused and left unchanged
    /// ([`StateError::Newer`]); a file the user cannot read is refused too
    /// ([`StateError::Unreadable`]). On any of these errors my-cm runs with
    /// [`Store::in_memory`]. A second open of the same store in one process is
    /// [`StateError::AlreadyOpen`]: the first handle is the one to share.
    pub fn open(path: &Path) -> Result<Opened, StateError> {
        let place = Place::prepare(path)?;
        let network = place.is_network()?;
        let lock = place.lock()?;
        let mut recovery: Option<Recovery> = None;
        loop {
            let checked = place.check_files()?;
            let damage = match checked {
                Some(damage) => damage,
                None => match connect(&place.file(), network) {
                    Ok((conn, journal)) => {
                        return Ok(Opened {
                            store: Self {
                                conn: Mutex::new(conn),
                                place: Some(place),
                                journal,
                                _lock: Some(lock),
                                #[cfg(test)]
                                durabilities: Mutex::new(Vec::new()),
                            },
                            recovery,
                        });
                    }
                    Err(MigrateError::Damaged(damage)) => damage,
                    Err(MigrateError::Newer(found)) => {
                        return Err(StateError::Newer {
                            found,
                            supported: SCHEMA_VERSION,
                        });
                    }
                    Err(MigrateError::Failed(error)) => return Err(error),
                },
            };
            if recovery.is_some() {
                return Err(StateError::DamagedAgain(damage));
            }
            // No connection of this handle is open, and no other handle of this process exists;
            // with the lock exclusive, no other process has the file open either.
            if !lock.try_exclusive()? {
                tracing::warn!(%damage, "local state is damaged but in use by another my-cm: left as it is");
                return Err(StateError::DamagedInUse(damage));
            }
            let moved = place.move_aside();
            lock.release_exclusive()?;
            let moved_to = moved?;
            match &moved_to {
                Some(copy) => {
                    tracing::warn!(%damage, "local state was damaged: moved aside, started afresh");
                    tracing::debug!(copy = %copy.display(), "the damaged local state was kept");
                }
                None => {
                    tracing::warn!(%damage, "local state was damaged and held nothing: started afresh");
                }
            }
            recovery = Some(Recovery { damage, moved_to });
        }
    }

    /// Opens the store at its place for this user ([`crate::default_path`]).
    pub fn open_default() -> Result<Opened, StateError> {
        Self::open(&default_path().ok_or(StateError::NoLocation)?)
    }

    /// A store in memory, kept only while it is open: for when the file cannot be used (a newer
    /// my-cm's, an unsafe folder), so my-cm still runs and asks what it would have remembered.
    pub fn in_memory() -> Result<Self, StateError> {
        let mut conn = Connection::open_in_memory()?;
        configure(&mut conn)?;
        schema::migrate(&mut conn, MIGRATIONS).map_err(|error| match error {
            MigrateError::Failed(error) => error,
            MigrateError::Damaged(damage) => StateError::DamagedAgain(damage),
            MigrateError::Newer(found) => StateError::Newer {
                found,
                supported: SCHEMA_VERSION,
            },
        })?;
        Ok(Self {
            conn: Mutex::new(conn),
            place: None,
            journal: Journal::Memory,
            _lock: None,
            #[cfg(test)]
            durabilities: Mutex::new(Vec::new()),
        })
    }

    /// The database's path, resolved; `None` in memory.
    pub fn path(&self) -> Option<PathBuf> {
        self.place.as_ref().map(Place::file)
    }

    /// How the database journals its writes.
    pub fn journal(&self) -> Journal {
        self.journal
    }

    /// The damaged copies kept beside the database, newest first (at most
    /// [`crate::MAX_DAMAGED_COPIES`]).
    pub fn damaged_copies(&self) -> Result<Vec<PathBuf>, StateError> {
        match &self.place {
            Some(place) => place.damaged_copies(),
            None => Ok(Vec::new()),
        }
    }

    /// The connection, waiting for this handle's other callers.
    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A caller that panicked while holding the lock dropped its transaction, which rolled
        // back: the connection is in a consistent state, and is used as it is.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` in an immediate transaction (the write lock taken at its start, so it never
    /// fails half-way for another writer) and commits.
    fn write<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, StateError>,
    ) -> Result<T, StateError> {
        self.write_with(Durability::Committed, f)
    }

    /// [`Store::write`], waiting until the commit is on the disk: for writes that take a
    /// permission away or make a check stricter.
    fn write_on_disk<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, StateError>,
    ) -> Result<T, StateError> {
        self.write_with(Durability::OnDisk, f)
    }

    pub(crate) fn write_with<T>(
        &self,
        durability: Durability,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, StateError>,
    ) -> Result<T, StateError> {
        #[cfg(test)]
        self.durabilities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(durability);
        let mut conn = self.conn();
        let normal = synchronous(self.journal, Durability::Committed);
        let wanted = synchronous(self.journal, durability);
        if wanted != normal {
            conn.pragma_update(None, "synchronous", wanted)?;
        }
        let result = (|| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let out = f(&tx)?;
            tx.commit()?;
            Ok(out)
        })();
        if wanted != normal {
            // Restored whatever happened. If even this fails, the write itself is done and is
            // reported as done; later commits stay on `FULL`, only slower.
            if let Err(error) = conn.pragma_update(None, "synchronous", normal) {
                tracing::warn!(%error, "local state: could not go back to synchronous = NORMAL");
            }
        }
        result
    }

    /// Runs `f` in a read transaction, so its statements see one state of the database.
    fn read<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, StateError>,
    ) -> Result<T, StateError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    // Recent connections.

    /// Records that a connection was opened at `at`; keeps the newest [`MAX_RECENT`].
    pub fn record_opened(&self, key: ConnectionKey, at: SystemTime) -> Result<(), StateError> {
        self.write(|tx| {
            let seq = match next_seq(tx)? {
                Some(seq) => seq,
                None => {
                    renumber_recent(tx)?;
                    next_seq(tx)?.ok_or(StateError::Refused("renumbering the recent list"))?
                }
            };
            tx.execute(
                "INSERT INTO recent (source, connection, opened_ms, seq) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (source, connection)
                 DO UPDATE SET opened_ms = excluded.opened_ms, seq = excluded.seq",
                params![
                    source_bytes(key.source),
                    connection_bytes(key.connection),
                    millis(at),
                    seq
                ],
            )?;
            tx.execute(
                "DELETE FROM recent WHERE seq NOT IN
                 (SELECT seq FROM recent ORDER BY seq DESC LIMIT ?1)",
                [RECENT_LIMIT],
            )?;
            Ok(())
        })
    }

    /// The connections opened recently, the last opened first; at most [`MAX_RECENT`].
    /// Connections that no longer exist are the caller's to skip (or to forget).
    pub fn recent(&self) -> Result<Vec<RecentConnection>, StateError> {
        self.read(|tx| {
            let mut statement = tx.prepare(
                "SELECT source, connection, opened_ms FROM recent ORDER BY seq DESC LIMIT ?1",
            )?;
            let rows = statement.query_map([RECENT_LIMIT], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            let mut recent = Vec::new();
            for row in rows {
                let (source, connection, opened) = row?;
                if let Some(key) = key_from(&source, &connection) {
                    recent.push(RecentConnection {
                        key,
                        opened: time(opened),
                    });
                }
            }
            Ok(recent)
        })
    }

    /// Takes a connection off the recent list. Returns whether it was on it.
    pub fn forget_recent(&self, key: ConnectionKey) -> Result<bool, StateError> {
        self.write(|tx| {
            let removed = tx.execute(
                "DELETE FROM recent WHERE source = ?1 AND connection = ?2",
                params![source_bytes(key.source), connection_bytes(key.connection)],
            )?;
            Ok(removed > 0)
        })
    }

    // The window and the tree.

    /// The window's last size and the pane's width, if they were saved.
    pub fn window(&self) -> Result<Option<WindowState>, StateError> {
        self.read(|tx| {
            let row = tx
                .query_row(
                    "SELECT width, height, maximized, pane_width FROM window WHERE id = 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, bool>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()?;
            Ok(row.and_then(|(width, height, maximized, pane_width)| {
                let state = WindowState {
                    width: u32::try_from(width).ok()?,
                    height: u32::try_from(height).ok()?,
                    maximized,
                    pane_width: u32::try_from(pane_width).ok()?,
                };
                state.check().ok().map(|()| state)
            }))
        })
    }

    /// Saves the window's size and the pane's width.
    pub fn save_window(&self, state: &WindowState) -> Result<(), StateError> {
        state.check()?;
        self.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO window (id, width, height, maximized, pane_width)
                 VALUES (1, ?1, ?2, ?3, ?4)",
                params![state.width, state.height, state.maximized, state.pane_width],
            )?;
            Ok(())
        })
    }

    /// The tree's current row, if one was saved.
    pub fn current_row(&self) -> Result<Option<TreeRow>, StateError> {
        self.read(|tx| {
            let row = tx
                .query_row(
                    "SELECT source, path FROM current_row WHERE id = 1",
                    [],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?;
            Ok(row.and_then(|(source, path)| {
                Some(TreeRow {
                    source: source_from(&source)?,
                    path: ItemPath::parse(&path)?,
                })
            }))
        })
    }

    /// Saves the tree's current row, or that there is none.
    pub fn save_current_row(&self, row: Option<&TreeRow>) -> Result<(), StateError> {
        self.write(|tx| {
            match row {
                Some(row) => tx.execute(
                    "INSERT OR REPLACE INTO current_row (id, source, path) VALUES (1, ?1, ?2)",
                    params![source_bytes(row.source), row.path.as_str()],
                )?,
                None => tx.execute("DELETE FROM current_row", [])?,
            };
            Ok(())
        })
    }

    /// What was expanded in a source's part of the tree, if it was saved; `None` for a source
    /// whose tree was never saved (the interface shows its default).
    pub fn tree(&self, source: SourceId) -> Result<Option<TreeState>, StateError> {
        self.read(|tx| {
            let saved = tx
                .query_row(
                    "SELECT 1 FROM tree WHERE source = ?1",
                    [source_bytes(source)],
                    |_| Ok(()),
                )
                .optional()?;
            if saved.is_none() {
                return Ok(None);
            }
            // In the order of the key, so a list longer than any my-cm saves (written by
            // something else) always gives the same first rows.
            let mut statement =
                tx.prepare("SELECT path FROM tree_expanded WHERE source = ?1 ORDER BY path")?;
            let paths =
                statement.query_map([source_bytes(source)], |row| row.get::<_, String>(0))?;
            let mut state = TreeState::new();
            for path in paths {
                if state.expanded().len() >= MAX_EXPANDED {
                    break;
                }
                // A path a source no longer allows is left out, as a row that is gone would be.
                if let Some(path) = ItemPath::parse(&path?) {
                    state.set_expanded(path, true)?;
                }
            }
            Ok(Some(state))
        })
    }

    /// Saves what is expanded in a source's part of the tree, replacing what was saved.
    pub fn save_tree(&self, source: SourceId, state: &TreeState) -> Result<(), StateError> {
        self.write(|tx| {
            let source = source_bytes(source);
            tx.execute("DELETE FROM tree WHERE source = ?1", [&source])?;
            tx.execute("INSERT INTO tree (source) VALUES (?1)", [&source])?;
            let mut insert =
                tx.prepare("INSERT INTO tree_expanded (source, path) VALUES (?1, ?2)")?;
            for path in state.expanded() {
                insert.execute(params![source, path.as_str()])?;
            }
            Ok(())
        })
    }

    // Per-user overrides.

    /// One user's own settings for a connection; all "as in Settings" when none were saved.
    pub fn overrides(&self, key: ConnectionKey) -> Result<Overrides, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT font_size, color_scheme, cursor_shape, cursor_blink, scrollback, bell,
                            copy_on_select, paste_line_break_question, show_hidden_files,
                            download_to, download_folder, name_clash
                     FROM overrides WHERE source = ?1 AND connection = ?2",
                    params![source_bytes(key.source), connection_bytes(key.connection)],
                    |row| {
                        let download_to: Option<String> = row.get(9)?;
                        let download_folder: Option<Vec<u8>> = row.get(10)?;
                        Ok(Overrides {
                            font_size: row
                                .get::<_, Option<u8>>(0)?
                                .and_then(|points| FontSize::new(points).ok()),
                            color_scheme: row
                                .get::<_, Option<String>>(1)?
                                .and_then(|name| SchemeName::new(name).ok()),
                            cursor_shape: row
                                .get::<_, Option<String>>(2)?
                                .and_then(|word| cursor_shape_from(&word)),
                            cursor_blink: row.get(3)?,
                            scrollback: row
                                .get::<_, Option<u32>>(4)?
                                .and_then(|lines| Scrollback::new(lines).ok()),
                            bell: row
                                .get::<_, Option<String>>(5)?
                                .and_then(|word| bell_from(&word)),
                            copy_on_select: row.get(6)?,
                            paste_line_break_question: row.get(7)?,
                            show_hidden_files: row.get(8)?,
                            download_folder: download_from(download_to.as_deref(), download_folder),
                            name_clash: row
                                .get::<_, Option<String>>(11)?
                                .and_then(|word| name_clash_from(&word)),
                        })
                    },
                )
                .optional()?;
            Ok(found.unwrap_or_default())
        })
    }

    /// Saves one user's own settings for a connection; all "as in Settings" removes them.
    ///
    /// Waits for the disk unless the line-break paste question is switched off for the
    /// connection: any other value may make pastes stricter than before (asking again, or
    /// following the switch), and a power cut must not bring the laxer value back.
    pub fn save_overrides(
        &self,
        key: ConnectionKey,
        overrides: &Overrides,
    ) -> Result<(), StateError> {
        let durability = if overrides.paste_line_break_question == Some(false) {
            Durability::Committed
        } else {
            Durability::OnDisk
        };
        self.write_with(durability, |tx| {
            let (source, connection) = (source_bytes(key.source), connection_bytes(key.connection));
            if overrides.is_empty() {
                tx.execute(
                    "DELETE FROM overrides WHERE source = ?1 AND connection = ?2",
                    params![source, connection],
                )?;
                return Ok(());
            }
            let (download_to, download_folder) = match &overrides.download_folder {
                None => (None, None),
                Some(DownloadFolder::Downloads) => (Some("downloads"), None),
                Some(DownloadFolder::AskEveryTime) => (Some("ask"), None),
                Some(DownloadFolder::Folder(path)) => (
                    Some("folder"),
                    Some(path.as_path().as_os_str().as_bytes().to_vec()),
                ),
            };
            tx.execute(
                "INSERT OR REPLACE INTO overrides
                 (source, connection, font_size, color_scheme, cursor_shape, cursor_blink,
                  scrollback, bell, copy_on_select, paste_line_break_question, show_hidden_files,
                  download_to, download_folder, name_clash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    source,
                    connection,
                    overrides.font_size.map(FontSize::points),
                    overrides.color_scheme.as_ref().map(SchemeName::as_str),
                    overrides.cursor_shape.map(cursor_shape_word),
                    overrides.cursor_blink,
                    overrides.scrollback.map(Scrollback::lines),
                    overrides.bell.map(bell_word),
                    overrides.copy_on_select,
                    overrides.paste_line_break_question,
                    overrides.show_hidden_files,
                    download_to,
                    download_folder,
                    overrides.name_clash.map(name_clash_word),
                ],
            )?;
            Ok(())
        })
    }

    // Switches.

    /// A switch's value: the user's, or its default until the user changed it.
    pub fn switch(&self, switch: Switch) -> Result<bool, StateError> {
        self.read(|tx| Ok(switch_value(tx, switch)?))
    }

    /// Sets a switch. Setting it to its safe value ([`Switch::safe_value`]) waits for the
    /// disk, as every write that takes a permission away does.
    pub fn set_switch(&self, switch: Switch, on: bool) -> Result<(), StateError> {
        let durability = if on == switch.safe_value() {
            Durability::OnDisk
        } else {
            Durability::Committed
        };
        self.write_with(durability, |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO switches (name, value) VALUES (?1, ?2)",
                params![switch.name(), on],
            )?;
            Ok(())
        })
    }

    /// Whether to ask before a paste whose line breaks would run at once, for this connection:
    /// its own override, else the user's switch for all connections
    /// ([`Switch::PasteLineBreakQuestion`]), else yes. Nothing a source writes takes part.
    pub fn asks_before_line_break_paste(&self, key: ConnectionKey) -> Result<bool, StateError> {
        self.read(|tx| {
            let own: Option<Option<bool>> = tx
                .query_row(
                    "SELECT paste_line_break_question FROM overrides
                     WHERE source = ?1 AND connection = ?2",
                    params![source_bytes(key.source), connection_bytes(key.connection)],
                    |row| row.get(0),
                )
                .optional()?;
            match own.flatten() {
                Some(ask) => Ok(ask),
                None => Ok(switch_value(tx, Switch::PasteLineBreakQuestion)?),
            }
        })
    }

    // Approvals of powers.

    /// Records the user's approval of a connection's powers with this digest, replacing an
    /// approval of other powers. Waits for the disk: replacing an approval withdraws the old
    /// one, which a power cut must not bring back.
    pub fn approve(
        &self,
        key: ConnectionKey,
        digest: &PowersDigest,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.write_on_disk(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO approvals (source, connection, digest, approved_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    source_bytes(key.source),
                    connection_bytes(key.connection),
                    digest.as_bytes().as_slice(),
                    millis(at)
                ],
            )?;
            Ok(())
        })
    }

    /// Whether the user approved exactly these powers for this connection. An approval of any
    /// other digest, or for the same id in another source, does not count.
    pub fn is_approved(
        &self,
        key: ConnectionKey,
        digest: &PowersDigest,
    ) -> Result<bool, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM approvals WHERE source = ?1 AND connection = ?2 AND digest = ?3",
                    params![
                        source_bytes(key.source),
                        connection_bytes(key.connection),
                        digest.as_bytes().as_slice()
                    ],
                    |_| Ok(()),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// The connection's approval, whatever powers it was for: the editor's card compares its
    /// digest with the connection's own ([`Approval::digest`]).
    pub fn approval(&self, key: ConnectionKey) -> Result<Option<Approval>, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT digest, approved_ms FROM approvals WHERE source = ?1 AND connection = ?2",
                    params![source_bytes(key.source), connection_bytes(key.connection)],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?;
            Ok(found.and_then(|(digest, approved)| {
                Some(Approval {
                    digest: PowersDigest::from_bytes(digest.try_into().ok()?),
                    approved: time(approved),
                })
            }))
        })
    }

    /// Withdraws the connection's approval (DESIGN, the approval card's Withdraw). Returns
    /// whether there was one.
    pub fn withdraw(&self, key: ConnectionKey) -> Result<bool, StateError> {
        self.write_on_disk(|tx| {
            let removed = tx.execute(
                "DELETE FROM approvals WHERE source = ?1 AND connection = ?2",
                params![source_bytes(key.source), connection_bytes(key.connection)],
            )?;
            Ok(removed > 0)
        })
    }

    // Credentials allowed for a service, host and port.

    /// Records that the user allowed the credential named `credential` to be sent to `target`.
    pub fn allow_credential(
        &self,
        credential: &CredentialName,
        target: &CredentialTarget,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO credential_targets
                 (credential_name, service, host, port, allowed_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    credential.as_str(),
                    target.service.as_str(),
                    canonical_host(&target.host),
                    target.port.get(),
                    millis(at)
                ],
            )?;
            Ok(())
        })
    }

    /// Whether the user allowed the credential named `credential` to be sent to `target`: the
    /// same service, host and port. Host names are compared without regard to ASCII case.
    pub fn is_credential_allowed(
        &self,
        credential: &CredentialName,
        target: &CredentialTarget,
    ) -> Result<bool, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM credential_targets
                     WHERE credential_name = ?1 AND service = ?2 AND host = ?3 AND port = ?4",
                    params![
                        credential.as_str(),
                        target.service.as_str(),
                        canonical_host(&target.host),
                        target.port.get()
                    ],
                    |_| Ok(()),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// Where the credential named `credential` was allowed, by host, then service, then port.
    pub fn credential_uses(
        &self,
        credential: &CredentialName,
    ) -> Result<Vec<CredentialUse>, StateError> {
        self.read(|tx| {
            let mut statement = tx.prepare(
                "SELECT service, host, port, allowed_ms FROM credential_targets
                 WHERE credential_name = ?1 ORDER BY host, service, port",
            )?;
            let rows = statement.query_map([credential.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?;
            let mut uses = Vec::new();
            for row in rows {
                let (service, host, port, allowed) = row?;
                let target = (|| {
                    Some(CredentialTarget {
                        service: CredentialService::from_word(&service)?,
                        host: Host::parse(&host).ok()?,
                        port: Port::new(u16::try_from(port).ok()?).ok()?,
                    })
                })();
                if let Some(target) = target {
                    uses.push(CredentialUse {
                        credential: credential.clone(),
                        target,
                        allowed: time(allowed),
                    });
                }
            }
            Ok(uses)
        })
    }

    /// Withdraws the use of a credential with a target. Returns whether it was allowed.
    pub fn withdraw_credential(
        &self,
        credential: &CredentialName,
        target: &CredentialTarget,
    ) -> Result<bool, StateError> {
        self.write_on_disk(|tx| {
            let removed = tx.execute(
                "DELETE FROM credential_targets
                 WHERE credential_name = ?1 AND service = ?2 AND host = ?3 AND port = ?4",
                params![
                    credential.as_str(),
                    target.service.as_str(),
                    canonical_host(&target.host),
                    target.port.get()
                ],
            )?;
            Ok(removed > 0)
        })
    }

    // Forgetting.

    /// Forgets everything kept for one connection (recent use, overrides, approval), when it is
    /// deleted for good (after its Undo is no longer offered). The tree's rows are kept by path
    /// and go with the next save of the tree.
    pub fn forget_connection(&self, key: ConnectionKey) -> Result<(), StateError> {
        self.write_on_disk(|tx| {
            let key = params![source_bytes(key.source), connection_bytes(key.connection)];
            for table in ["recent", "overrides", "approvals"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE source = ?1 AND connection = ?2"),
                    key,
                )?;
            }
            Ok(())
        })
    }

    /// Forgets everything kept for a source, when it is removed from my-cm: its recent
    /// connections, tree, current row, overrides and approvals.
    pub fn forget_source(&self, source: SourceId) -> Result<(), StateError> {
        self.write_on_disk(|tx| {
            let source = source_bytes(source);
            for table in ["recent", "overrides", "approvals", "tree", "current_row"] {
                tx.execute(&format!("DELETE FROM {table} WHERE source = ?1"), [&source])?;
            }
            Ok(())
        })
    }
}

fn switch_value(tx: &Transaction<'_>, switch: Switch) -> rusqlite::Result<bool> {
    let value: Option<bool> = tx
        .query_row(
            "SELECT value FROM switches WHERE name = ?1",
            [switch.name()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(value.unwrap_or(switch.default_value()))
}

fn source_bytes(source: SourceId) -> [u8; 16] {
    source.as_uuid().into_bytes()
}

/// The order number of the next recent connection, `None` when the last one is at the end of
/// the numbers (only a file written by something else, or eighteen quintillion openings, gets
/// there).
fn next_seq(tx: &Transaction<'_>) -> Result<Option<i64>, StateError> {
    let last: Option<i64> = tx.query_row("SELECT max(seq) FROM recent", [], |row| row.get(0))?;
    Ok(last.unwrap_or(0).max(0).checked_add(1))
}

/// Numbers the recent connections 1, 2, 3… in their order, so the list goes on.
fn renumber_recent(tx: &Transaction<'_>) -> Result<(), StateError> {
    let keys: Vec<(Vec<u8>, Vec<u8>)> = {
        let mut statement =
            tx.prepare("SELECT source, connection FROM recent ORDER BY seq, source, connection")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let mut update =
        tx.prepare("UPDATE recent SET seq = ?1 WHERE source = ?2 AND connection = ?3")?;
    for (seq, (source, connection)) in (1_i64..).zip(&keys) {
        update.execute(params![seq, source, connection])?;
    }
    Ok(())
}

fn connection_bytes(connection: ConnectionId) -> [u8; 16] {
    connection.as_uuid().into_bytes()
}

fn uuid_from(bytes: &[u8]) -> Option<Uuid> {
    Some(Uuid::from_bytes(bytes.try_into().ok()?))
}

fn source_from(bytes: &[u8]) -> Option<SourceId> {
    SourceId::from_uuid(uuid_from(bytes)?).ok()
}

fn key_from(source: &[u8], connection: &[u8]) -> Option<ConnectionKey> {
    Some(ConnectionKey {
        source: source_from(source)?,
        connection: ConnectionId::from_uuid(uuid_from(connection)?).ok()?,
    })
}

/// Milliseconds since 1970 (UTC); times before it are kept as 1970.
fn millis(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |since| {
        i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
    })
}

fn time(millis: i64) -> SystemTime {
    let millis = u64::try_from(millis).unwrap_or(0);
    UNIX_EPOCH
        .checked_add(Duration::from_millis(millis))
        .unwrap_or(UNIX_EPOCH)
}

fn cursor_shape_word(shape: CursorShape) -> &'static str {
    match shape {
        CursorShape::Block => "block",
        CursorShape::Bar => "bar",
        CursorShape::Underline => "underline",
    }
}

fn cursor_shape_from(word: &str) -> Option<CursorShape> {
    match word {
        "block" => Some(CursorShape::Block),
        "bar" => Some(CursorShape::Bar),
        "underline" => Some(CursorShape::Underline),
        _ => None,
    }
}

fn bell_word(bell: Bell) -> &'static str {
    match bell {
        Bell::Off => "off",
        Bell::MarkTab => "mark-tab",
        Bell::Sound => "sound",
    }
}

fn bell_from(word: &str) -> Option<Bell> {
    match word {
        "off" => Some(Bell::Off),
        "mark-tab" => Some(Bell::MarkTab),
        "sound" => Some(Bell::Sound),
        _ => None,
    }
}

fn name_clash_word(clash: NameClash) -> &'static str {
    match clash {
        NameClash::Ask => "ask",
        NameClash::KeepBoth => "keep-both",
        NameClash::Skip => "skip",
    }
}

fn name_clash_from(word: &str) -> Option<NameClash> {
    match word {
        "ask" => Some(NameClash::Ask),
        "keep-both" => Some(NameClash::KeepBoth),
        "skip" => Some(NameClash::Skip),
        _ => None,
    }
}

fn download_from(to: Option<&str>, folder: Option<Vec<u8>>) -> Option<DownloadFolder> {
    match to? {
        "downloads" => Some(DownloadFolder::Downloads),
        "ask" => Some(DownloadFolder::AskEveryTime),
        "folder" => {
            let bytes = folder?;
            let path = PathBuf::from(OsStr::from_bytes(&bytes));
            DownloadPath::new(path).ok().map(DownloadFolder::Folder)
        }
        _ => None,
    }
}
