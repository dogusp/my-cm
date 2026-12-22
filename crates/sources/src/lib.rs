//! Source folders of my-cm (ARCHITECTURE section 3.1; the format is `docs/source-format.md`).
//!
//! A source is a folder: one TOML file per connection, one directory per folder (with an
//! optional `folder.toml`). The default source lives in the user's data directory
//! ([`default_location`]); others are any folder the user adds, local or on a share, where other
//! people may write too. This crate owns everything about them:
//!
//! - the file format ([`parse_connection`], [`render_connection`], [`parse_folder`],
//!   [`render_folder`]): strict about what it knows, keeping what it does not (unknown keys and
//!   comments survive a rewrite);
//! - loading with bounds ([`Source`], [`Limits`]): file size, nesting, item count; symbolic links
//!   never followed; a bad file reported ([`Problem`]) while the rest loads; offline and
//!   read-only sources reported as states ([`SourceState`]);
//! - writing atomically and never over someone else's change ([`Source::save_connection`],
//!   [`Conflict`]); deleting recoverably, for Undo ([`Source::delete_connection`],
//!   [`Source::delete_folder`]);
//! - noticing changes by others ([`Watcher`]): inotify on local file systems, a timer on
//!   network ones ([`FsKind`]).
//!
//! Everything in a source may have been written by someone else (ARCHITECTURE section 10.2):
//! it is parsed with bounds by a memory-safe parser, fuzzed (`fuzz/fuzz_targets/source_file.rs`),
//! and every value is checked by the model's types before it is used or shown. No secret is ever
//! written to a source: connections name their credentials (my-cm-model).

mod error;
mod format;
mod fsops;
mod location;
mod names;
mod source;
mod watch;

use std::fmt;

use blake2::{Blake2b256, Digest};

pub use error::{
    Conflict, FileError, FileWarning, KeyPath, OfflineReason, Problem, ProblemKind, WatchError,
    WriteError,
};
pub use format::{
    FORMAT, Parsed, parse_connection, parse_folder, render_connection, render_folder,
};
pub use location::{create_default_source, default_location, default_location_from};
pub use names::{CONNECTION_SUFFIX, FOLDER_FILE, ItemPath, MAX_PATH_BYTES, stem_for};
pub use source::{
    Change, ConnectionItem, Deleted, FolderItem, Item, LEFTOVER_AGE, Limits, MAX_PROBLEMS,
    MAX_UNSHOWN_LISTED, Restored, Saved, Source, SourceState, Swept, Unshown,
};
pub use watch::{FsKind, Notice, POLL_INTERVAL, WatchMethod, Watcher};

/// One version of a file: the BLAKE2b-256 hash of its bytes. An edit is saved only over the
/// version it started from; any other means someone else changed the file meanwhile.
///
/// A cryptographic hash, because a source may be written by others: with a weaker one, a writer
/// could craft a change that keeps the hash and so slips past the conflict check.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Revision([u8; 32]);

impl Revision {
    /// The revision of these bytes.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Blake2b256::digest(bytes).into())
    }
}

impl fmt::Debug for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Revision(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}
