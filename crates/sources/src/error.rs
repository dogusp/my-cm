//! Errors of this crate: what is wrong with one file ([`FileError`]), what a load found
//! ([`Problem`]), why a write did not happen ([`WriteError`]) and why a watch could not start
//! ([`WatchError`]).
//!
//! Every message is a sentence the interface can show. Text taken from a file (a key path, a
//! name) is never put into a message except as a known key name of the format; values from the
//! file are not quoted, so a message cannot carry what a hostile file wrote.

use std::fmt;
use std::io;

use my_cm_model::{Connection, FieldError, FieldProblem};

use crate::Revision;
use crate::names::ItemPath;

/// Where in a file a problem is: a key path such as `ssh.tunnels[2].listen_port`, built from the
/// format's own key names only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyPath(String);

impl KeyPath {
    pub(crate) fn top(key: &str) -> Self {
        Self(key.to_owned())
    }

    pub(crate) fn child(&self, key: &str) -> Self {
        if self.0.is_empty() {
            Self(key.to_owned())
        } else {
            Self(format!("{}.{key}", self.0))
        }
    }

    pub(crate) fn index(&self, index: usize) -> Self {
        Self(format!("{}[{index}]", self.0))
    }

    /// The path as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why one source file cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// Larger than the limit.
    #[error("The file is larger than {max} bytes.")]
    TooLarge {
        /// The limit in bytes.
        max: u64,
    },
    /// Not UTF-8 text.
    #[error("The file is not UTF-8 text.")]
    NotUtf8,
    /// Not a regular file: a symbolic link, a folder, a device or a pipe in a file's place.
    #[error("It is not a regular file (a link, a folder or a device), so it is left as it is.")]
    NotAFile,
    /// Not valid TOML.
    #[error("The file is not valid TOML (line {line}, column {column}): {message}")]
    Syntax {
        /// The line, from 1.
        line: usize,
        /// The column, from 1, in characters.
        column: usize,
        /// The parser's description of the problem. It does not quote the file; it is still made
        /// plain (no control or invisible characters) and cut to 200 characters before it is kept.
        message: String,
    },
    /// No `format` key: not a my-cm file.
    #[error("The file has no `format` key, so it is not a my-cm file.")]
    NoFormat,
    /// A format this version does not read.
    #[error(
        "The file is in format {found}, which this version of my-cm does not read; it is left as it is."
    )]
    UnsupportedFormat {
        /// The format the file names.
        found: i64,
    },
    /// A required key is missing.
    #[error("`{key}` is missing.")]
    Missing {
        /// The key.
        key: KeyPath,
    },
    /// A key has a value of the wrong type.
    #[error("`{key}` must be {expected}.")]
    WrongType {
        /// The key.
        key: KeyPath,
        /// What it must be, in words.
        expected: &'static str,
    },
    /// A key's value is not one of the allowed words.
    #[error("`{key}` must be one of: {allowed}.")]
    UnknownValue {
        /// The key.
        key: KeyPath,
        /// The allowed values.
        allowed: &'static str,
    },
    /// A key's value is not valid.
    #[error("`{key}`: {problem}")]
    Invalid {
        /// The key.
        key: KeyPath,
        /// What is wrong.
        problem: FieldProblem,
    },
    /// A key that is only allowed together with another one.
    #[error("`{key}` needs `{needs}`.")]
    Needs {
        /// The key.
        key: KeyPath,
        /// The key it needs.
        needs: &'static str,
    },
    /// The connection's fields are each valid but do not fit together.
    #[error("{}", join_errors(.0))]
    Check(Vec<FieldError>),
}

fn join_errors(errors: &[FieldError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A finding about a file that was loaded anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileWarning {
    /// A key my-cm does not know, whose name says it holds a secret (`password`, `token`…).
    /// my-cm never writes one and never uses it; the person who keeps the source should remove
    /// it, because everyone who can read the source can read it. Its value is never shown.
    SecretLikeKey(String),
    /// A value my-cm knows, free text (notes, a proxy command), that looks like it holds a secret
    /// (a private key block, a password given to a command): everyone who can read the source can
    /// read it. The key path is given; the value is never shown.
    SecretLikeValue(String),
}

impl fmt::Display for FileWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretLikeKey(_) => f.write_str(
                "The file has a key that looks like a secret. my-cm does not use it; remove it \
                 from the file, because everyone who can read the source can read it.",
            ),
            Self::SecretLikeValue(_) => f.write_str(
                "Some text in this file looks like a password or a private key. Keep secrets in \
                 your vault and refer to them by name, because everyone who can read the source \
                 can read this file.",
            ),
        }
    }
}

/// What a load of a source found wrong, for one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The path inside the source, as text (names that are not UTF-8 shown with replacement
    /// characters).
    pub path: String,
    /// What is wrong.
    pub kind: ProblemKind,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.kind)
    }
}

/// What a load found wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProblemKind {
    /// The file cannot be used.
    #[error(transparent)]
    File(#[from] FileError),
    /// A symbolic link: never followed, so a source cannot point outside its folder.
    #[error("Symbolic links are not followed; this one is ignored.")]
    SymbolicLink,
    /// A name that is not UTF-8 or holds control or direction-changing characters.
    #[error("The name is not allowed (it is not UTF-8 or has control characters); it is ignored.")]
    BadName,
    /// A folder deeper than the limit.
    #[error("Folders nest deeper than {max} levels here; this one is not read.")]
    TooDeep {
        /// The limit.
        max: usize,
    },
    /// More items than the limit: the rest of the source was not read.
    #[error("The source has more than {max} items; the rest were not read.")]
    TooManyItems {
        /// The limit.
        max: usize,
    },
    /// A file with an id that another file held at the last read, and still holds (a copied
    /// file): the other keeps it, this one is ignored.
    #[error(
        "This file has the same id as {kept}, which keeps it; this one is ignored. Give it a new id."
    )]
    DuplicateId {
        /// The file that keeps the id.
        kept: ItemPath,
    },
    /// Two or more files that appeared with the same id, none of which held it before: none is
    /// loaded, so a copy can never take the place of the original.
    #[error(
        "This file has the same id as {other}; neither is loaded until one of them gets a new id."
    )]
    IdConflict {
        /// Another file with the id.
        other: ItemPath,
    },
    /// The paths in this folder would be longer than 4,096 bytes: what is in it is not read.
    #[error(
        "The paths in this folder would be longer than 4,096 bytes; what it holds is not read."
    )]
    PathTooLong,
    /// The entry could not be read.
    #[error("It could not be read: {0}")]
    Unreadable(String),
}

/// Why a source cannot be reached: the reason shown next to "Offline".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfflineReason {
    /// The folder does not exist (an unmounted share, a removed disk).
    #[error("The folder is not there.")]
    Missing,
    /// The path exists but is not a folder.
    #[error("The path is not a folder.")]
    NotAFolder,
    /// The folder may not be read.
    #[error("my-cm may not read the folder.")]
    PermissionDenied,
    /// The file system did not answer, or answered with an error.
    #[error("The folder could not be read: {0}")]
    Unreachable(String),
}

/// A file changed or was removed by someone else while it was being edited.
#[derive(Debug, Clone, PartialEq)]
pub enum Conflict {
    /// It was changed. Both versions are kept: the caller still has its own, and this is theirs.
    Changed {
        /// Their version, or why it cannot be read.
        theirs: Box<Result<Connection, FileError>>,
        /// The revision of their version, to save over it once the user chose.
        revision: Revision,
        /// When it was saved, from the file's modification time.
        modified: Option<std::time::SystemTime>,
    },
    /// It was changed, and is a folder's file.
    FolderChanged {
        /// The revision of their version (`None` if they removed the file).
        revision: Option<Revision>,
    },
    /// A folder about to be deleted holds something that changed since it was read (a
    /// connection added, changed or removed by someone else): nothing was deleted.
    FolderContentsChanged,
    /// A folder about to be deleted holds entries the tree does not show (a README, a link, a
    /// badly named or hidden file…): nothing was deleted. Ask, and delete again with this list
    /// to delete them too.
    UnshownEntries(crate::source::Unshown),
    /// It was deleted (or moved away).
    Deleted,
}

/// Why a write did not happen. Nothing was changed on disk when one of these is returned, except
/// where a variant says otherwise.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The source cannot be reached.
    #[error("The source is offline: {0}")]
    Offline(OfflineReason),
    /// The source's folder may not be written.
    #[error("The source is read-only.")]
    ReadOnly,
    /// The file changed on disk since it was read; nothing was overwritten.
    #[error("Someone else changed this while you were editing. Nothing was overwritten.")]
    Conflict(Conflict),
    /// The connection's fields do not fit together.
    #[error("{}", join_errors(.0))]
    Invalid(Vec<FieldError>),
    /// Another item in the source already has this id.
    #[error("Another connection or folder in this source already has this id.")]
    DuplicateId,
    /// The edited connection has another id than the file it is saved over.
    #[error("A connection's id cannot change.")]
    IdChanged,
    /// The source holds as many items as its limit.
    #[error("The source already holds {max} items, its limit.")]
    TooManyItems {
        /// The limit.
        max: usize,
    },
    /// No such item in the source.
    #[error("There is no such item in the source.")]
    NotFound,
    /// A folder cannot be moved into itself.
    #[error("A folder cannot be moved into itself.")]
    IntoItself,
    /// The folder would be nested deeper than the limit.
    #[error("Folders cannot nest deeper than {max} levels.")]
    TooDeep {
        /// The limit.
        max: usize,
    },
    /// The path would be longer than 4,096 bytes.
    #[error("The path would be longer than 4,096 bytes.")]
    PathTooLong,
    /// The source's folder is no longer the one that was read (a share was unmounted, the folder
    /// was replaced); nothing was written. Refresh the source first.
    #[error("The source's folder was replaced since it was read; nothing was written.")]
    SourceReplaced,
    /// The file would be larger than the limit (unknown keys kept from a newer my-cm can make
    /// it so).
    #[error("The file would be larger than {max} bytes.")]
    TooLarge {
        /// The limit.
        max: u64,
    },
    /// The file on disk cannot be read as a my-cm file of this format, so it is not rewritten.
    #[error("The file on disk cannot be rewritten: {0}")]
    Unreadable(FileError),
    /// The system refused or failed.
    #[error("The file could not be written: {0}")]
    Io(#[from] io::Error),
}

/// Why a watch on a source could not start or stopped.
#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    /// inotify could not be set up (no instances or watches left, or not supported): the caller
    /// polls instead.
    #[error("Changes cannot be watched here ({0}); the folder is checked on a timer instead.")]
    Inotify(io::Error),
    /// The watcher was made outside a Tokio runtime.
    #[error("Watching for changes needs the async runtime, and none is running.")]
    NoRuntime,
    /// A polling period of zero.
    #[error("The period of checking for changes must be longer than zero.")]
    ZeroPeriod,
    /// Reading events failed.
    #[error("Watching for changes failed: {0}")]
    Io(#[from] io::Error),
}
