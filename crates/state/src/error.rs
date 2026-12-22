//! The errors of the local state store, and the damage it recovers from by itself.

use std::fmt;
use std::io;

use thiserror::Error;

/// The step of opening the store, or of moving a damaged one aside, that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IoStep {
    /// Making the folder.
    CreateFolder,
    /// Checking the folder and the folders above it.
    CheckFolder,
    /// Checking, creating or opening the database file.
    OpenFile,
    /// Moving a damaged database aside.
    MoveAside,
    /// Removing an old damaged copy.
    RemoveOldCopy,
    /// Writing the folder's entries to the disk.
    SyncFolder,
    /// Opening or taking the store's lock file.
    Lock,
}

impl fmt::Display for IoStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CreateFolder => "make the local state folder",
            Self::CheckFolder => "check the local state folder",
            Self::OpenFile => "open the local state file",
            Self::MoveAside => "move the damaged local state aside",
            Self::RemoveOldCopy => "remove an old damaged copy of the local state",
            Self::SyncFolder => "write the local state folder to the disk",
            Self::Lock => "take the local state's lock",
        })
    }
}

/// Why a database was found damaged and moved aside ([`crate::Recovery`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Damage {
    /// Something other than a regular file was at its name, or at the name of one of SQLite's
    /// files beside it (a link, a folder, a pipe).
    NotARegularFile,
    /// It belonged to another user (left by `sudo my-cm`, say).
    OtherOwner,
    /// It had other names too (hard links): a file shared with another path is not ours alone.
    HardLinked,
    /// It was not an SQLite database.
    NotADatabase,
    /// SQLite found it corrupt.
    Corrupt,
    /// It was an SQLite database, but not my-cm's local state: another program's application
    /// id, or a schema other than the one its version has.
    NotOurs,
    /// It held a value larger than any my-cm writes ([`crate::MAX_VALUE_BYTES`]).
    OutOfBounds,
}

impl fmt::Display for Damage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotARegularFile => "it was not a regular file",
            Self::OtherOwner => "it belonged to another user",
            Self::HardLinked => "it had other names (hard links)",
            Self::NotADatabase => "it was not a database",
            Self::Corrupt => "it was corrupt",
            Self::NotOurs => "it was not my-cm's local state",
            Self::OutOfBounds => "it held a value larger than my-cm writes",
        })
    }
}

/// A value that is out of its bounds, refused before it is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum InvalidValue {
    /// A window side outside 1 to [`crate::MAX_WINDOW_SIDE`] pixels.
    #[error("a window side must be 1 to {} pixels", crate::MAX_WINDOW_SIDE)]
    WindowSide,
    /// A pane width above [`crate::MAX_WINDOW_SIDE`] pixels.
    #[error("the pane width must be at most {} pixels", crate::MAX_WINDOW_SIDE)]
    PaneWidth,
    /// A font size outside [`crate::FontSize::MIN`] to [`crate::FontSize::MAX`] points.
    #[error(
        "a font size must be {} to {} points",
        crate::FontSize::MIN,
        crate::FontSize::MAX
    )]
    FontSize,
    /// A scrollback above [`crate::Scrollback::MAX`] lines.
    #[error("the scrollback must be at most {} lines", crate::Scrollback::MAX)]
    Scrollback,
    /// A colour scheme's name that is empty, too long or not one plain line.
    #[error(
        "a colour scheme's name must be 1 to {} characters on one line",
        crate::SchemeName::MAX_CHARS
    )]
    SchemeName,
    /// A download folder that is not an absolute path of at most 4,096 bytes without NUL.
    #[error("a download folder must be a full path of at most 4,096 bytes")]
    DownloadFolder,
    /// More expanded rows than [`crate::MAX_EXPANDED`] for one source.
    #[error(
        "at most {} rows of a source can be kept expanded",
        crate::MAX_EXPANDED
    )]
    TooManyExpanded,
}

/// An error of the local state store.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StateError {
    /// Neither `XDG_STATE_HOME` nor `HOME` names a full path.
    #[error(
        "my-cm cannot find a folder for its local state: set HOME or XDG_STATE_HOME to a full path"
    )]
    NoLocation,
    /// The folder, or one above it, can be changed by another user.
    #[error("the local state folder {0}")]
    UnsafeFolder(&'static str),
    /// A file system step failed.
    #[error("could not {step}")]
    Io {
        /// Which step.
        step: IoStep,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// The database was written by a newer my-cm. It is left exactly as it is.
    #[error(
        "the local state was written by a newer my-cm (version {found}; this one reads up to \
         {supported}) and is left unchanged"
    )]
    Newer {
        /// The schema version found.
        found: u32,
        /// The newest schema version this build reads.
        supported: u32,
    },
    /// The user cannot read or write the database file although it is theirs (an immutable
    /// file, a security module). Not damage: the file is left as it is.
    #[error("the local state file cannot be read or written; it is left as it is")]
    Unreadable(#[source] io::Error),
    /// The database is damaged, but another process (another my-cm of this user) has it open, so
    /// it cannot be moved aside without splitting the state between them. It is left as it is.
    #[error("the local state is damaged ({0}) but another my-cm is using it; it is left as it is")]
    DamagedInUse(Damage),
    /// This process has the store open already. my-cm opens it once and shares that handle; a
    /// second open is a mistake of the caller, refused so the lock keeps its meaning on every
    /// file system ([`crate::Store::open`]).
    #[error("the local state is already open in this process")]
    AlreadyOpen,
    /// Another process held the store's lock file exclusively for longer than the busy timeout.
    #[error("the local state is busy: another my-cm kept it locked for too long")]
    InUse,
    /// SQLite did not take a safety setting the store asks for.
    #[error("SQLite refused a safety setting of the local state: {0}")]
    Refused(&'static str),
    /// Another handle kept the database locked longer than the busy timeout
    /// ([`crate::BUSY_TIMEOUT`]).
    #[error("the local state is busy: another my-cm kept it locked for too long")]
    Busy(#[source] rusqlite::Error),
    /// The database was damaged again right after a fresh one was made in its place.
    #[error("a fresh local state file was damaged at once ({0}); the disk may be failing")]
    DamagedAgain(Damage),
    /// SQLite failed.
    #[error("the local state database failed")]
    Database(#[source] rusqlite::Error),
    /// A value out of its bounds.
    #[error(transparent)]
    Invalid(#[from] InvalidValue),
}

impl StateError {
    pub(crate) fn io(step: IoStep) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io { step, source }
    }
}

impl From<rusqlite::Error> for StateError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::Busy(error)
            }
            _ => Self::Database(error),
        }
    }
}

/// The damage an SQLite error means, if it means any. Only what is certainly the file's own
/// fault counts: a database moved aside for a passing cause (no descriptors left, a full disk)
/// would lose the user's approvals for nothing. Things that are not files of ours are found
/// before SQLite opens anything (`file::check_files`); a file the user cannot read is an error,
/// not damage ([`StateError::Unreadable`]). A value over the store's
/// length limit can only have been written by something else, since every value of ours is
/// checked far below it.
pub(crate) fn damage_of(error: &rusqlite::Error) -> Option<Damage> {
    match error.sqlite_error_code()? {
        rusqlite::ErrorCode::NotADatabase => Some(Damage::NotADatabase),
        rusqlite::ErrorCode::DatabaseCorrupt => Some(Damage::Corrupt),
        rusqlite::ErrorCode::TooBig => Some(Damage::OutOfBounds),
        _ => None,
    }
}
