//! What the connection tree knows of one source: a copy of the source's folders and connections
//! with only what the tree shows and acts on, taken after each refresh of the source
//! (`crate::library`) and handed to the interface thread, which never touches the files.

use my_cm_model::{ConnectionId, Folder, Protocol};
use my_cm_sources::{FsKind, Item, ItemPath, OfflineReason, Revision, Source, SourceState};

/// Whether a source can be used and written, as the tree shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    /// Not read yet (my-cm just started; a share can take a while to answer).
    Reading,
    /// Read at the last refresh, and my-cm may write to it.
    Writable,
    /// Read at the last refresh, but my-cm may not write to it.
    ReadOnly,
    /// Not reachable: its last read items are kept, read-only.
    Offline(OfflineReason),
}

impl Availability {
    /// Whether changes can be saved now.
    #[must_use]
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::Writable)
    }
}

/// A folder of a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderNode {
    /// Its directory inside the source.
    pub path: ItemPath,
    /// The name the tree shows.
    pub name: String,
    /// What its `folder.toml` says; `None` for a folder made by hand, without one.
    pub folder: Option<Folder>,
    /// The version of its `folder.toml` read, to save over (`None`: it has none).
    pub revision: Option<Revision>,
}

/// A connection of a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionNode {
    /// Its file inside the source.
    pub path: ItemPath,
    /// Its stable id (unique in its source).
    pub id: ConnectionId,
    /// The name the tree shows.
    pub name: String,
    /// Its protocol.
    pub protocol: Protocol,
    /// Where it connects to, as "Copy the address" copies it: the host, with the port when it
    /// is not the protocol's own (`web-01.example.org`, `192.0.2.7:2222`, `[2001:db8::1]:2222`).
    pub address: String,
    /// The version of its file read, to save or delete over.
    pub revision: Revision,
}

/// What a folder holds as the tree showed it: the folder itself and every folder and
/// connection in it, with the version read, by path. A folder is deleted only if it still holds
/// exactly this (DESIGN "The connection pane": deleting acts on what was seen).
pub type Contents = Vec<(ItemPath, Option<Revision>)>;

/// One source as the tree shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSnapshot {
    /// The source's name ("My connections").
    pub name: String,
    /// The kind of file system it is on.
    pub kind: FsKind,
    /// Whether it can be used and written.
    pub availability: Availability,
    /// Every folder, in no particular order.
    pub folders: Vec<FolderNode>,
    /// Every connection, in no particular order.
    pub connections: Vec<ConnectionNode>,
}

impl SourceSnapshot {
    /// A source with nothing in it yet, before its first read, or one that could not be set up.
    #[must_use]
    pub fn empty(name: impl Into<String>, availability: Availability) -> Self {
        Self {
            name: name.into(),
            kind: FsKind::Local,
            availability,
            folders: Vec::new(),
            connections: Vec::new(),
        }
    }

    /// What the folder at `folder` holds ([`Contents`]), sorted by path.
    #[must_use]
    pub fn contents_of(&self, folder: &ItemPath) -> Contents {
        let mut contents: Contents = self
            .folders
            .iter()
            .filter(|f| f.path.starts_with(folder))
            .map(|f| (f.path.clone(), f.revision))
            .chain(
                self.connections
                    .iter()
                    .filter(|c| c.path.starts_with(folder))
                    .map(|c| (c.path.clone(), Some(c.revision))),
            )
            .collect();
        contents.sort_by(|a, b| a.0.cmp(&b.0));
        contents
    }

    /// The tree's copy of `source`, called `name`. Reads only what the source holds in memory
    /// (no file-system call).
    #[must_use]
    pub fn of(name: impl Into<String>, source: &Source) -> Self {
        let availability = match source.state() {
            SourceState::Online { writable: true } => Availability::Writable,
            SourceState::Online { writable: false } => Availability::ReadOnly,
            SourceState::Offline { reason, .. } => Availability::Offline(reason.clone()),
        };
        let mut folders = Vec::new();
        let mut connections = Vec::new();
        for item in source.items() {
            match item {
                Item::Folder(folder) => folders.push(FolderNode {
                    path: folder.path.clone(),
                    name: folder.name().to_owned(),
                    folder: folder.folder.clone(),
                    revision: folder.revision,
                }),
                Item::Connection(item) => {
                    let connection = &item.connection;
                    connections.push(ConnectionNode {
                        path: item.path.clone(),
                        id: connection.id,
                        name: connection.name.as_str().to_owned(),
                        protocol: connection.protocol(),
                        address: address_of(connection),
                        revision: item.revision,
                    });
                }
            }
        }
        Self {
            name: name.into(),
            kind: source.filesystem(),
            availability,
            folders,
            connections,
        }
    }

    /// How many connections it holds.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }
}

/// The address "Copy the address" copies: the host alone on the protocol's own port, else the
/// host and port (an IPv6 address in brackets then, as URLs and `ssh -p`-less tools write it).
#[must_use]
pub fn address_of(connection: &my_cm_model::Connection) -> String {
    let port = connection.effective_port();
    if port == connection.protocol().default_port() {
        connection.host.to_string()
    } else {
        format!("{}:{}", connection.host.with_brackets(), port.get())
    }
}

#[cfg(test)]
mod tests {
    use my_cm_model::{Connection, Host, Name, Port};

    use super::*;

    fn connection(host: &str, protocol: Protocol, port: Option<u16>) -> Connection {
        let mut connection = Connection::new(
            Name::new("example").unwrap(),
            Host::parse(host).unwrap(),
            protocol,
        );
        connection.port = port.map(|port| Port::new(port).unwrap());
        connection
    }

    #[test]
    fn the_address_has_the_port_only_when_it_is_not_the_protocols() {
        assert_eq!(
            address_of(&connection("web-01.example.org", Protocol::Ssh, None)),
            "web-01.example.org"
        );
        assert_eq!(
            address_of(&connection("web-01.example.org", Protocol::Ssh, Some(22))),
            "web-01.example.org"
        );
        assert_eq!(
            address_of(&connection("192.0.2.7", Protocol::Ssh, Some(2222))),
            "192.0.2.7:2222"
        );
        assert_eq!(
            address_of(&connection("2001:db8::1", Protocol::Rdp, Some(3390))),
            "[2001:db8::1]:3390"
        );
        assert_eq!(
            address_of(&connection("2001:db8::1", Protocol::Vnc, None)),
            "2001:db8::1"
        );
    }
}
