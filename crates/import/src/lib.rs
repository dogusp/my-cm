//! Imports of other connection managers' files into my-cm's connection model (ARCHITECTURE
//! 3.3): `~/.ssh/config` ([`ssh_config`]), Microsoft `.rdp` files ([`rdp`]), Remmina profiles
//! ([`remmina`]), mRemoteNG's `confCons.xml` ([`mremoteng`]), Remote Desktop Manager exports
//! ([`rdm`]) and CSV ([`csv`]).
//!
//! Every file is untrusted: it may have been written by an attacker to crash, stall or fool the
//! reader. Each reader therefore works on bytes it is handed (it opens no file and reaches
//! nothing), keeps the bounds of [`limits`], and turns every value into the model's checked types
//! or leaves it out and says so; text the file holds is kept as data, never interpreted, and
//! whatever a report quotes from it is a plain [`Label`]. The import helper runs these readers
//! in a confined process (ARCHITECTURE 2.3); the main process takes their result only through
//! the model's types again.
//!
//! An import gives an [`Import`]: folders and connections with fresh ids, ready to be written to
//! a source; a note for everything carried with a change or left out; and every item skipped
//! with its reason. Passwords and passphrases found in a file are **never** part of a
//! connection: they come apart as [`FoundSecret`]s that wipe themselves, so the interface can
//! offer to keep each in the user's vault under a credential name, which
//! [`Import::assign_credential`] then writes into the connections that use it.
//!
//! No reader logs anything.

pub mod csv;
pub mod limits;
pub mod mremoteng;
pub mod names;
pub mod rdm;
pub mod rdp;
pub mod remmina;
pub mod ssh_config;

mod build;
mod error;
mod fold_table;
mod ini;
mod report;
mod secret;
mod text;
mod xml;

use std::collections::{HashMap, HashSet};

use my_cm_model::{
    Connection, ConnectionId, CredentialName, Folder, FolderId, Host, JumpError, JumpHop, Settings,
    SshSignIn, jump_chain,
};

pub use crate::error::{ImportError, XmlProblem};
pub use crate::names::NameSet;
pub use crate::report::{
    Adjustment, CredentialProblem, CredentialRole, FileNote, FileProblem, Label, NotCarriedReason,
    Note, RenameReason, SkipReason, Skipped,
};
pub use crate::secret::{FoundSecret, SecretKind};

/// One file handed to a reader: its name (for reports and for naming a connection after it, as
/// `.rdp` files are) and its bytes.
#[derive(Clone, Copy)]
pub struct InputFile<'a> {
    /// The file's name as the user chose it, without its folder.
    pub name: &'a str,
    /// Its contents.
    pub bytes: &'a [u8],
}

impl std::fmt::Debug for InputFile<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The contents can hold passwords: only their size is shown.
        f.debug_struct("InputFile")
            .field("name", &Label::new(self.name))
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// A folder an import makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFolder {
    /// The folder, with a fresh id.
    pub folder: Folder,
    /// Its parent, as an index into [`Import::folders`] (always lower than this folder's own);
    /// `None` for a folder at the top of the import.
    pub parent: Option<usize>,
    /// What the import says about it.
    pub notes: Vec<Note>,
}

/// A connection an import makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedConnection {
    /// The connection, with a fresh id. Its jump host, if any, is another connection of the
    /// same import (or, after [`Import::skip_present`], one already in my-cm).
    pub connection: Connection,
    /// Its folder, as an index into [`Import::folders`]; `None` at the top of the import.
    pub folder: Option<usize>,
    /// The found credentials it uses, by index into [`Import::secrets`].
    pub credentials: Vec<CredentialUse>,
    /// What the import says about it.
    pub notes: Vec<Note>,
}

/// A found credential a connection uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CredentialUse {
    /// The credential, as an index into [`Import::secrets`].
    pub secret: usize,
    /// What it signs in to.
    pub role: CredentialRole,
}

/// The result of an import.
#[derive(Debug, Default)]
pub struct Import {
    /// The folders, parents before their children.
    pub folders: Vec<ImportedFolder>,
    /// The connections, in the file's order; a jump host the import adds (one the file names
    /// without describing it as a connection of its own) comes before the first connection
    /// that needs it.
    pub connections: Vec<ImportedConnection>,
    /// The passwords and passphrases found, each once (the same secret for the same user is one
    /// credential, however many connections use it).
    pub secrets: Vec<FoundSecret>,
    /// What was not imported, and why; at most [`limits::MAX_SKIPPED_LISTED`].
    pub skipped: Vec<Skipped>,
    /// How many more were skipped than [`Import::skipped`] lists.
    pub skipped_unlisted: usize,
    /// What holds for the whole file.
    pub file_notes: Vec<FileNote>,
}

/// Why [`Import::assign_credential`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssignError {
    /// There is no found credential with this index.
    #[error("There is no such credential in this import.")]
    NoSuchSecret,
    /// A key passphrase is not named by connections: the vault finds it by its key file.
    #[error("A key passphrase is found by its key file, not named by connections.")]
    KeyPassphrase,
}

/// What [`Import::check`] found wrong. The readers never make such an import; the check is
/// for an import that crossed a process boundary (the import helper's answer, ARCHITECTURE
/// 3.3), which the main process takes only once it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportCheckError {
    /// A folder's parent is not a folder listed before it.
    #[error("Folder {0} names a parent that does not come before it.")]
    FolderParent(usize),
    /// A connection's folder is not in the import.
    #[error("Connection {0} is in a folder that is not in the import.")]
    ConnectionFolder(usize),
    /// A connection uses a found credential that is not in the import.
    #[error("Connection {0} uses a credential that is not in the import.")]
    Secret(usize),
    /// A connection's own fields do not hold together ([`Connection::check`]).
    #[error("Connection {0} is not valid.")]
    Connection(usize),
    /// A connection's jump host in the import is not SSH, or the chain loops or is too long.
    #[error("Connection {0} goes through jump hosts that cannot be used.")]
    Jump(usize),
    /// Two items of one folder have the same name (DESIGN "Names").
    #[error("Two items of one folder have the same name.")]
    Name,
    /// Two items have the same id.
    #[error("Two items have the same id.")]
    Id,
    /// More items than [`limits::MAX_ITEMS`], or folders deeper than
    /// [`limits::MAX_FOLDER_DEPTH`].
    #[error("The import is larger or deeper than a source holds.")]
    TooLarge,
}

impl Import {
    /// Checks that the import holds together: indices in range and pointing backwards for
    /// folders, every connection valid by the model's checks, jump hosts inside the import SSH
    /// connections without loops, names used once per folder, ids unique, and within the
    /// bounds of a source. A jump host outside the import (one my-cm has, after
    /// [`Import::skip_present`]) is checked when the connection is saved, as any edit is.
    ///
    /// # Errors
    /// The first problem found.
    pub fn check(&self) -> Result<(), ImportCheckError> {
        if self.folders.len() + self.connections.len() > limits::MAX_ITEMS {
            return Err(ImportCheckError::TooLarge);
        }
        let mut depth: Vec<usize> = Vec::with_capacity(self.folders.len());
        let mut names: HashMap<Option<usize>, NameSet> = HashMap::new();
        let mut folder_ids: HashSet<FolderId> = HashSet::new();
        for (at, folder) in self.folders.iter().enumerate() {
            let level = match folder.parent {
                None => 1,
                Some(parent) if parent < at => depth.get(parent).copied().unwrap_or(0) + 1,
                Some(_) => return Err(ImportCheckError::FolderParent(at)),
            };
            if level > limits::MAX_FOLDER_DEPTH {
                return Err(ImportCheckError::TooLarge);
            }
            depth.push(level);
            if !names
                .entry(folder.parent)
                .or_default()
                .insert(folder.folder.name.as_str())
            {
                return Err(ImportCheckError::Name);
            }
            if !folder_ids.insert(folder.folder.id) {
                return Err(ImportCheckError::Id);
            }
        }
        let hops: HashMap<ConnectionId, JumpHop> = self
            .connections
            .iter()
            .map(|c| {
                (
                    c.connection.id,
                    JumpHop {
                        protocol: c.connection.protocol(),
                        jump: c.connection.jump,
                    },
                )
            })
            .collect();
        if hops.len() != self.connections.len() {
            return Err(ImportCheckError::Id);
        }
        for (at, imported) in self.connections.iter().enumerate() {
            let connection = &imported.connection;
            if imported.folder.is_some_and(|f| f >= self.folders.len()) {
                return Err(ImportCheckError::ConnectionFolder(at));
            }
            if imported
                .credentials
                .iter()
                .any(|u| u.secret >= self.secrets.len())
            {
                return Err(ImportCheckError::Secret(at));
            }
            if connection.check().is_err() {
                return Err(ImportCheckError::Connection(at));
            }
            match jump_chain(connection.id, connection.jump, |id| hops.get(&id).copied()) {
                Ok(_) | Err(JumpError::Missing(_)) => {}
                Err(_) => return Err(ImportCheckError::Jump(at)),
            }
            if !names
                .entry(imported.folder)
                .or_default()
                .insert(connection.name.as_str())
            {
                return Err(ImportCheckError::Name);
            }
        }
        Ok(())
    }

    /// Writes `name` into every connection that uses found credential `secret`, once the user
    /// kept the secret in their vault under that name: as the SSH sign-in, the RDP or VNC
    /// credential, or the gateway's credential, as each use says. Returns how many
    /// connections now name it.
    ///
    /// A key passphrase ([`SecretKind::KeyPassphrase`]) is kept with its key file and found by
    /// it when the key is used; its connections keep signing in with the key file, so it is
    /// refused here.
    ///
    /// # Errors
    /// [`AssignError`] for an index out of range or a key passphrase.
    pub fn assign_credential(
        &mut self,
        secret: usize,
        name: &CredentialName,
    ) -> Result<usize, AssignError> {
        let found = self.secrets.get(secret).ok_or(AssignError::NoSuchSecret)?;
        if matches!(found.kind, SecretKind::KeyPassphrase { .. }) {
            return Err(AssignError::KeyPassphrase);
        }
        let mut count = 0;
        for imported in &mut self.connections {
            let mut named = false;
            for credential_use in imported.credentials.iter().filter(|u| u.secret == secret) {
                named |=
                    set_credential(&mut imported.connection.settings, credential_use.role, name);
            }
            count += usize::from(named);
        }
        Ok(count)
    }

    /// Makes the names at the top of the import unique in the folder it goes into: each
    /// folder and connection whose name `taken` holds (the names already in that folder,
    /// compared by the name rule of [`names`]) gets " (2)", " (3)" and on, with a
    /// [`RenameReason::Taken`] note. Names inside imported folders are unique already.
    pub fn place_into(&mut self, taken: &NameSet) {
        let mut taken = taken.clone();
        let mut ours: Vec<(bool, usize)> = Vec::new();
        for (at, folder) in self.folders.iter().enumerate() {
            if folder.parent.is_none() {
                ours.push((true, at));
            }
        }
        for (at, connection) in self.connections.iter().enumerate() {
            if connection.folder.is_none() {
                ours.push((false, at));
            }
        }
        // The import's own top-level names are unique among themselves; the ones that are free
        // in the target keep their names, and only the others move on to a free number.
        let mut clashing = Vec::new();
        for &(is_folder, at) in &ours {
            let name = match is_folder {
                true => self.folders.get(at).map(|f| f.folder.name.clone()),
                false => self.connections.get(at).map(|c| c.connection.name.clone()),
            };
            let Some(name) = name else { continue };
            if !taken.insert(name.as_str()) {
                clashing.push((is_folder, at, name));
            }
        }
        for (is_folder, at, name) in clashing {
            let Some((unique, _)) = names::unique_name(&name, &mut taken) else {
                continue;
            };
            let note = Note::Renamed {
                from: Label::new(name.as_str()),
                reason: RenameReason::Taken,
            };
            if is_folder {
                if let Some(folder) = self.folders.get_mut(at) {
                    folder.folder.name = unique;
                    folder.notes.push(note);
                }
            } else if let Some(connection) = self.connections.get_mut(at) {
                connection.connection.name = unique;
                connection.notes.push(note);
            }
        }
    }

    /// Leaves out the connections my-cm already has: one of `existing` with the same protocol,
    /// host (names compared without case), port and user. Each is listed in
    /// [`Import::skipped`] as [`SkipReason::AlreadyPresent`]; a connection of the import that
    /// went through one now goes through the existing connection, and a found credential no
    /// connection uses any longer is dropped. Returns how many were left out.
    pub fn skip_present<'a>(
        &mut self,
        existing: impl IntoIterator<Item = &'a Connection>,
    ) -> usize {
        let mut present: HashMap<PresenceKey, ConnectionId> = HashMap::new();
        for connection in existing {
            present
                .entry(PresenceKey::of(connection))
                .or_insert(connection.id);
        }
        let mut replaced: HashMap<ConnectionId, ConnectionId> = HashMap::new();
        let mut kept = Vec::with_capacity(self.connections.len());
        let mut skipped = Vec::new();
        for imported in std::mem::take(&mut self.connections) {
            match present.get(&PresenceKey::of(&imported.connection)) {
                Some(&existing) => {
                    replaced.insert(imported.connection.id, existing);
                    skipped.push(Skipped {
                        item: Label::new(imported.connection.name.as_str()),
                        reason: SkipReason::AlreadyPresent { existing },
                    });
                }
                None => kept.push(imported),
            }
        }
        for imported in &mut kept {
            if let Some(jump) = imported.connection.jump
                && let Some(&existing) = replaced.get(&jump)
            {
                imported.connection.jump = Some(existing);
            }
        }
        self.connections = kept;
        let count = skipped.len();
        for skip in skipped {
            build::push_skipped(&mut self.skipped, &mut self.skipped_unlisted, skip);
        }
        self.drop_unused_secrets();
        count
    }

    /// Drops the found credentials no connection uses, and renumbers the uses.
    fn drop_unused_secrets(&mut self) {
        let used: HashSet<usize> = self
            .connections
            .iter()
            .flat_map(|c| c.credentials.iter().map(|u| u.secret))
            .collect();
        let mut renumber = HashMap::new();
        let mut kept = Vec::with_capacity(used.len());
        for (at, secret) in std::mem::take(&mut self.secrets).into_iter().enumerate() {
            if used.contains(&at) {
                renumber.insert(at, kept.len());
                kept.push(secret);
            }
        }
        self.secrets = kept;
        for imported in &mut self.connections {
            for credential_use in &mut imported.credentials {
                if let Some(&to) = renumber.get(&credential_use.secret) {
                    credential_use.secret = to;
                }
            }
        }
    }
}

/// Sets the credential `role` names in `settings`; whether it applied.
fn set_credential(settings: &mut Settings, role: CredentialRole, name: &CredentialName) -> bool {
    match (settings, role) {
        (Settings::Ssh(ssh), CredentialRole::SignIn) => {
            ssh.sign_in = SshSignIn::Credential(name.clone());
            true
        }
        (Settings::Rdp(rdp), CredentialRole::SignIn) => {
            rdp.credential = Some(name.clone());
            true
        }
        (Settings::Rdp(rdp), CredentialRole::Gateway) => match &mut rdp.gateway {
            Some(gateway) => {
                gateway.credential = Some(name.clone());
                true
            }
            None => false,
        },
        (Settings::Vnc(vnc), CredentialRole::SignIn) => {
            vnc.credential = Some(name.clone());
            true
        }
        _ => false,
    }
}

/// What makes two connections the same for [`Import::skip_present`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PresenceKey {
    protocol: my_cm_model::Protocol,
    host: String,
    port: u16,
    user: Option<String>,
}

impl PresenceKey {
    fn of(connection: &Connection) -> Self {
        let host = match &connection.host {
            Host::Name(name) => name.trim_end_matches('.').to_ascii_lowercase(),
            other => other.to_string(),
        };
        Self {
            protocol: connection.protocol(),
            host,
            port: connection.effective_port().get(),
            user: connection.user.as_ref().map(|u| u.as_str().to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use my_cm_model::{Name, Protocol, UserName};
    use secrecy::ExposeSecret;

    use super::*;

    fn csv_import(text: &str) -> Import {
        csv::import(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_credential_is_written_into_every_connection_that_uses_it() {
        let mut import = csv_import(
            "name,protocol,host,user,password\n\
             web,ssh,web.example.com,alice,hunter2\n\
             db,rdp,192.0.2.10,alice,hunter2\n\
             vnc,vnc,192.0.2.11,,other\n",
        );
        assert_eq!(
            import.secrets.len(),
            2,
            "one password for alice, one for the VNC host"
        );
        assert_eq!(import.secrets[0].value.expose_secret(), "hunter2");
        let name = CredentialName::new("alice-imported").unwrap();
        assert_eq!(import.assign_credential(0, &name), Ok(2));
        let settings: Vec<&Settings> = import
            .connections
            .iter()
            .map(|c| &c.connection.settings)
            .collect();
        assert!(
            matches!(settings[0], Settings::Ssh(s) if s.sign_in == SshSignIn::Credential(name.clone()))
        );
        assert!(matches!(settings[1], Settings::Rdp(r) if r.credential.as_ref() == Some(&name)));
        assert!(matches!(settings[2], Settings::Vnc(v) if v.credential.is_none()));
        assert_eq!(
            import.assign_credential(9, &name),
            Err(AssignError::NoSuchSecret)
        );
    }

    #[test]
    fn top_level_names_move_on_when_the_target_has_them() {
        let mut import = csv_import(
            "name,host,folder\nweb,web.example.com,\nWeb-2,192.0.2.2,\ndb,192.0.2.3,Prod\n",
        );
        let taken = NameSet::from_names(["WEB", "prod", "other"]);
        import.place_into(&taken);
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["web (2)", "Web-2", "db"]);
        assert_eq!(import.folders[0].folder.name.as_str(), "Prod (2)");
        assert!(import.connections[0].notes.contains(&Note::Renamed {
            from: Label::new("web"),
            reason: RenameReason::Taken
        }));
        assert!(import.connections[1].notes.is_empty());
    }

    #[test]
    fn connections_already_present_are_left_out_and_jumps_follow_them() {
        let mut import = csv_import(
            "name,host,user,jump,password\n\
             bastion,bastion.example.com,alice,,s3cret\n\
             web,web.example.com,alice,bastion,\n",
        );
        let mut existing = Connection::new(
            Name::new("Bastion").unwrap(),
            Host::parse("BASTION.example.com").unwrap(),
            Protocol::Ssh,
        );
        existing.user = Some(UserName::new("alice").unwrap());
        assert_eq!(import.skip_present([&existing]), 1);
        assert_eq!(import.connections.len(), 1);
        assert_eq!(import.connections[0].connection.jump, Some(existing.id));
        assert!(
            import.secrets.is_empty(),
            "bastion's password has no user left"
        );
        assert_eq!(
            import.skipped,
            [Skipped {
                item: Label::new("bastion"),
                reason: SkipReason::AlreadyPresent {
                    existing: existing.id
                }
            }]
        );
    }

    #[test]
    fn another_port_or_user_is_another_connection() {
        let mut import =
            csv_import("name,host,port,user\na,192.0.2.1,2222,alice\nb,192.0.2.1,22,bob\n");
        let mut existing = Connection::new(
            Name::new("x").unwrap(),
            Host::parse("192.0.2.1").unwrap(),
            Protocol::Ssh,
        );
        existing.user = Some(UserName::new("alice").unwrap());
        assert_eq!(import.skip_present([&existing]), 0);
        assert_eq!(import.connections.len(), 2);
    }

    #[test]
    fn a_broken_import_does_not_pass_the_check() {
        let good = csv_import("name,host,folder,jump\nb,192.0.2.1,F,\nw,192.0.2.2,F,b\n");
        assert_eq!(good.check(), Ok(()));
        let broken = |change: &dyn Fn(&mut Import)| {
            let mut import = csv_import("name,host,folder,jump\nb,192.0.2.1,F,\nw,192.0.2.2,F,b\n");
            change(&mut import);
            import.check()
        };
        assert_eq!(
            broken(&|i| i.folders[0].parent = Some(0)),
            Err(ImportCheckError::FolderParent(0))
        );
        assert_eq!(
            broken(&|i| i.connections[0].folder = Some(5)),
            Err(ImportCheckError::ConnectionFolder(0))
        );
        assert_eq!(
            broken(&|i| i.connections[0].credentials.push(CredentialUse {
                secret: 0,
                role: CredentialRole::SignIn
            })),
            Err(ImportCheckError::Secret(0))
        );
        assert_eq!(
            broken(&|i| i.connections[1].connection.name = i.connections[0].connection.name.clone()),
            Err(ImportCheckError::Name)
        );
        assert_eq!(
            broken(&|i| i.connections[1].connection.id = i.connections[0].connection.id),
            Err(ImportCheckError::Id)
        );
        assert_eq!(
            broken(&|i| {
                let w = i.connections[1].connection.id;
                i.connections[0].connection.jump = Some(w);
            }),
            Err(ImportCheckError::Jump(0))
        );
        assert_eq!(
            broken(&|i| {
                let own = i.connections[0].connection.id;
                i.connections[0].connection.jump = Some(own);
            }),
            Err(ImportCheckError::Connection(0))
        );
        // A jump host outside the import is one my-cm has: checked when it is saved.
        assert_eq!(
            broken(&|i| i.connections[0].connection.jump = Some(ConnectionId::generate())),
            Ok(())
        );
    }

    #[test]
    fn input_files_do_not_print_their_contents() {
        let file = InputFile {
            name: "a.rdp",
            bytes: b"password:s:hunter2",
        };
        let shown = format!("{file:?}");
        assert!(!shown.contains("hunter2"));
    }
}
