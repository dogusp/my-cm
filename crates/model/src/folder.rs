//! Folders: a name, notes and a stable id. Which folder a connection is in is where its file is
//! (crates/sources), not a field of the connection.

use crate::id::FolderId;
use crate::text::{Name, Notes};

/// A folder of connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// Its stable id.
    pub id: FolderId,
    /// Its name in the tree.
    pub name: Name,
    /// Free notes.
    pub notes: Option<Notes>,
}

impl Folder {
    /// A new folder with a fresh id.
    pub fn new(name: Name) -> Self {
        Self {
            id: FolderId::generate(),
            name,
            notes: None,
        }
    }
}
