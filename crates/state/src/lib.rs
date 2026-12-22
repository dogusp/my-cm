//! my-cm's local state: what belongs to this user on this computer and is never shared
//! (ARCHITECTURE section 3.4). Used by the main process only.
//!
//! One SQLite file, `$XDG_STATE_HOME/my-cm/state.sqlite` ([`default_path`]), holds:
//!
//! - **recent connections** ([`Store::recent`]), at most [`MAX_RECENT`];
//! - **the window and the tree**: the window's size, the pane's width, what is expanded in each
//!   source and the current row ([`WindowState`], [`TreeState`], [`TreeRow`]);
//! - **per-user overrides** of a connection's appearance and habits ([`Overrides`]: font size,
//!   colours, cursor, scrollback, bell, copy on select, the paste question, hidden files, the
//!   download folder, name clashes), which never go into the connection's file (DESIGN "The M2
//!   screens");
//! - **switches** that hold for all connections ([`Switch`]: the line-break paste question);
//! - **approvals of powers** keyed by (source, connection id, digest) ([`Store::approve`],
//!   ARCHITECTURE section 10.3), with the time and Withdraw;
//! - **credentials allowed for a service, host and port** ([`Store::allow_credential`],
//!   [`CredentialTarget`], ARCHITECTURE section 10.3).
//!
//! Everything about a connection is keyed by [`ConnectionKey`], (source's local id, connection
//! id), never by the id alone. Not here, by the documents: the list of sources with their local
//! ids, folders and names is in the settings (`settings.toml`, ARCHITECTURE section 3.1), and
//! pinned certificates are in `pins.toml` beside the known hosts (ARCHITECTURE section 3), because
//! losing a pin must never turn a changed certificate into a new one, while losing local state
//! only asks again.
//!
//! **No secret is kept here**: no table has a column for a password, key, passphrase or token
//! (the schema test `no_column_can_hold_a_secret`), a credential is only ever named.
//!
//! **Damage** is recovered by itself: a database that is not a regular file, another user's, hard
//! linked, not a database, corrupt, another program's or holding a schema other than its
//! version's is moved aside with the time in its name ([`Recovery`]) and a fresh one made; one
//! that never held data is removed instead. Approvals it held are then asked again, never
//! granted. That happens only while no other process has the database open (each holds a shared
//! lock on `state.sqlite.lock`); otherwise it is left as it is ([`StateError::DamagedInUse`]). A
//! database written by a newer my-cm is refused and left unchanged ([`StateError::Newer`]), and a
//! file the user cannot read is refused, not counted as damage ([`StateError::Unreadable`]).
//!
//! **Threads**: every method blocks ([`Store`]); call it off the interface thread.

mod error;
mod file;
mod schema;
mod store;
mod values;

pub use error::{Damage, InvalidValue, IoStep, StateError};
pub use file::{MAX_DAMAGED_COPIES, default_path, default_path_from};
pub use schema::SCHEMA_VERSION;
pub use store::{BUSY_TIMEOUT, Journal, MAX_VALUE_BYTES, Opened, Recovery, Store};
pub use values::{
    Approval, Bell, ConnectionKey, CredentialService, CredentialTarget, CredentialUse, CursorShape,
    DownloadFolder, DownloadPath, FontSize, MAX_EXPANDED, MAX_FOLDER_BYTES, MAX_RECENT,
    MAX_WINDOW_SIDE, NameClash, Overrides, RecentConnection, SchemeName, Scrollback, Switch,
    TreeRow, TreeState, WindowState, canonical_host,
};

#[cfg(test)]
mod tests;
