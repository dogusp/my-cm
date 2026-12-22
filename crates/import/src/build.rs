//! What every reader shares: turning a file's values into the model's checked types, the
//! folder tree, the bounds on items and depth, unique names, the found secrets, the jump hosts
//! resolved and checked once every connection is known, and the report. A reader describes each
//! connection as a [`Draft`] and the [`Builder`] makes the [`Import`].

use std::collections::HashMap;

use my_cm_model::{
    Connection, ConnectionId, CredentialName, Field, FieldProblem, Folder, Host, MAX_JUMP_HOPS,
    Name, Notes, Port, Protocol, Settings, UserName, sanitize_line,
};
use unicode_normalization::UnicodeNormalization;

use crate::limits::{MAX_FOLDER_DEPTH, MAX_ITEMS, MAX_NOTES_PER_ITEM, MAX_SKIPPED_LISTED};
use crate::names::{NameSet, name_key, unique_name};
use crate::report::{
    CredentialProblem, CredentialRole, FileNote, Label, Note, RenameReason, SkipReason, Skipped,
};
use crate::secret::{FoundSecret, RawSecret, SecretKind, same_value};
use crate::text::notes;
use crate::{CredentialUse, Import, ImportedConnection, ImportedFolder};

/// The name used when neither the file's name nor the host gives one.
const LAST_RESORT_NAME: &str = "Imported";

/// Adds `skip` to a report's list, or counts it once the list is full.
pub(crate) fn push_skipped(list: &mut Vec<Skipped>, unlisted: &mut usize, skip: Skipped) {
    if list.len() < MAX_SKIPPED_LISTED {
        list.push(skip);
    } else {
        *unlisted = unlisted.saturating_add(1);
    }
}

/// `raw` made a name: characters a name refuses replaced with U+FFFD, NFC, trimmed and cut at
/// [`Name::MAX_CHARS`]; `fallback` (the host) when nothing is left. The notes say what changed.
pub(crate) fn clean_name(raw: &str, fallback: &str) -> (Name, Vec<Note>) {
    let mut notes = Vec::new();
    let from = Label::new(raw);
    let mut candidate = make_name(raw);
    if candidate
        .as_ref()
        .is_some_and(|(_, changes)| !changes.is_empty())
    {
        for reason in candidate
            .iter()
            .flat_map(|(_, changes)| changes.iter().copied())
        {
            notes.push(Note::Renamed {
                from: from.clone(),
                reason,
            });
        }
    }
    if candidate.is_none() {
        if !raw.is_empty() || !fallback.is_empty() {
            notes.push(Note::Renamed {
                from: from.clone(),
                reason: RenameReason::Empty,
            });
        }
        candidate = make_name(fallback);
    }
    match candidate {
        Some((name, _)) => (name, notes),
        None => (fallback_name(), notes),
    }
}

/// The last-resort name.
fn fallback_name() -> Name {
    // Eight ASCII letters: one line, no surrounding spaces, no refused character, within 128
    // characters; every rule a name has holds.
    Name::new(LAST_RESORT_NAME).unwrap_or_else(|_| unreachable!("a plain ASCII word is a name"))
}

/// `raw` as a name and what had to change, or `None` when nothing is left of it.
fn make_name(raw: &str) -> Option<(Name, Vec<RenameReason>)> {
    let mut changes = Vec::new();
    let sanitized = sanitize_line(raw);
    if sanitized != raw {
        changes.push(RenameReason::Characters);
    }
    let normalised: String = sanitized.nfc().collect();
    let trimmed = normalised.trim();
    if trimmed.len() != normalised.len() {
        changes.push(RenameReason::Spaces);
    }
    let mut cut: String = trimmed.chars().take(Name::MAX_CHARS).collect();
    if cut.len() != trimmed.len() {
        changes.push(RenameReason::TooLong);
    }
    // Cutting can leave a joiner without the character it joins: check once more.
    let again = sanitize_line(&cut);
    if again != cut {
        cut = again;
        if !changes.contains(&RenameReason::Characters) {
            changes.push(RenameReason::Characters);
        }
    }
    let cut = cut.trim();
    if cut.is_empty() {
        return None;
    }
    Name::new(cut).ok().map(|name| (name, changes))
}

/// A connection's jump host, as a reader knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JumpRef {
    /// Another draft, by its index.
    Draft(usize),
    /// A connection of the file by its name, resolved once all are known (by the name rule).
    Name(String),
}

/// A found secret on its way into the import.
pub(crate) struct DraftSecret {
    kind: SecretKind,
    value: RawSecret,
    role: CredentialRole,
    suggested: Option<String>,
}

/// One connection as a reader describes it. Every setter checks its value with the model's
/// types; a value refused is left out with a note, never carried unchecked.
pub(crate) struct Draft {
    id: ConnectionId,
    label: String,
    fallback_name: String,
    folder: Option<usize>,
    host: Host,
    /// The port.
    pub(crate) port: Option<Port>,
    /// The user.
    pub(crate) user: Option<UserName>,
    notes_text: Option<Notes>,
    /// The protocol's settings, which the reader fills.
    pub(crate) settings: Settings,
    notes: Vec<Note>,
    secrets: Vec<DraftSecret>,
    /// The jump host.
    pub(crate) jump: Option<JumpRef>,
}

impl Draft {
    /// The label of the item in reports.
    pub(crate) fn label(&self) -> Label {
        Label::new(&self.label)
    }

    /// The host.
    pub(crate) fn host(&self) -> &Host {
        &self.host
    }

    /// Replaces the host.
    pub(crate) fn set_host(&mut self, host: Host) {
        self.host = host;
    }

    /// The folder.
    pub(crate) fn folder(&self) -> Option<usize> {
        self.folder
    }

    /// The protocol.
    pub(crate) fn protocol(&self) -> Protocol {
        self.settings.protocol()
    }

    /// Adds a note.
    pub(crate) fn note(&mut self, note: Note) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// Notes a setting that is not carried.
    pub(crate) fn not_carried(&mut self, setting: &str, reason: crate::NotCarriedReason) {
        self.note(Note::NotCarried {
            setting: Label::new(setting),
            reason,
        });
    }

    /// Notes a credential the file has that is not imported.
    pub(crate) fn credential_not_imported(
        &mut self,
        role: CredentialRole,
        problem: CredentialProblem,
    ) {
        self.note(Note::CredentialNotImported { role, problem });
    }

    /// Sets the port from text: refused ports skip the connection (it would reach another
    /// service).
    pub(crate) fn set_port_text(&mut self, raw: &str) -> Result<(), SkipReason> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(());
        }
        match raw.parse::<u32>().ok().and_then(|n| u16::try_from(n).ok()) {
            Some(n) => self.set_port(n, raw),
            None => Err(SkipReason::Port {
                value: Label::new(raw),
            }),
        }
    }

    /// Sets the port from a number; the protocol's default is kept as no port.
    pub(crate) fn set_port(&mut self, port: u16, raw: &str) -> Result<(), SkipReason> {
        let port = Port::new(port).map_err(|_| SkipReason::Port {
            value: Label::new(raw),
        })?;
        self.port = (port != self.protocol().default_port()).then_some(port);
        Ok(())
    }

    /// Sets the user, or leaves it out with a note when my-cm refuses it (the connection then
    /// asks).
    pub(crate) fn set_user(&mut self, raw: &str) {
        let raw = raw.trim();
        if raw.is_empty() {
            return;
        }
        self.user = self.typed(Field::User, raw, UserName::new);
    }

    /// Sets the notes from free text.
    pub(crate) fn set_notes(&mut self, raw: &str) {
        let (kept, changed) = notes(raw);
        if changed {
            self.note(Note::Dropped {
                field: Field::Notes,
                problem: FieldProblem::ControlCharacter,
                value: Label::new(""),
            });
        }
        self.notes_text = kept;
    }

    /// A value checked by the model's `make`, or `None` with a note saying why it was left
    /// out. Empty text is no value, without a note.
    pub(crate) fn typed<T>(
        &mut self,
        field: Field,
        raw: &str,
        make: impl FnOnce(String) -> Result<T, FieldProblem>,
    ) -> Option<T> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        match make(raw.to_owned()) {
            Ok(value) => Some(value),
            Err(problem) => {
                self.note(Note::Dropped {
                    field,
                    problem,
                    value: Label::new(raw),
                });
                None
            }
        }
    }

    /// Attaches a found secret. One that the vault cannot keep (empty or too long) is left out
    /// with a note; an empty one is no secret at all.
    pub(crate) fn secret(
        &mut self,
        kind: SecretKind,
        value: RawSecret,
        role: CredentialRole,
        suggested: Option<&str>,
    ) {
        if value.as_str().is_empty() {
            return;
        }
        if !value.is_usable() {
            self.credential_not_imported(role, CredentialProblem::Unusable);
            return;
        }
        self.secrets.push(DraftSecret {
            kind,
            value,
            role,
            suggested: suggested.map(str::to_owned),
        });
    }
}

/// Builds an [`Import`] from what a reader finds.
#[derive(Default)]
pub(crate) struct Builder {
    folders: Vec<ImportedFolder>,
    depth: Vec<usize>,
    taken: HashMap<Option<usize>, NameSet>,
    by_path: HashMap<(Option<usize>, String), usize>,
    drafts: Vec<Draft>,
    skipped: Vec<Skipped>,
    skipped_unlisted: usize,
    file_notes: Vec<FileNote>,
}

impl Builder {
    /// An empty import.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// How many folders and connections there are.
    fn items(&self) -> usize {
        self.folders.len() + self.drafts.len()
    }

    /// Notes something about the whole file, once.
    pub(crate) fn file_note(&mut self, note: FileNote) {
        if !self.file_notes.contains(&note) {
            self.file_notes.push(note);
        }
    }

    /// Lists an item as skipped.
    pub(crate) fn skip(&mut self, item: &str, reason: SkipReason) {
        push_skipped(
            &mut self.skipped,
            &mut self.skipped_unlisted,
            Skipped {
                item: Label::new(item),
                reason,
            },
        );
    }

    /// A new folder in `parent`, named uniquely there (a tree format: two folders of one name
    /// stay two folders).
    pub(crate) fn new_folder(
        &mut self,
        parent: Option<usize>,
        raw_name: &str,
        notes_text: Option<&str>,
    ) -> Result<usize, SkipReason> {
        let depth = match parent {
            Some(parent) => self.depth.get(parent).copied().unwrap_or(0) + 1,
            None => 1,
        };
        if depth > MAX_FOLDER_DEPTH {
            return Err(SkipReason::TooDeep);
        }
        if self.items() >= MAX_ITEMS {
            return Err(SkipReason::TooMany);
        }
        let (name, mut item_notes) = clean_name(raw_name, "");
        let taken = self.taken.entry(parent).or_default();
        let Some((name, renamed)) = unique_name(&name, taken) else {
            return Err(SkipReason::TooMany);
        };
        if renamed {
            item_notes.push(Note::Renamed {
                from: Label::new(raw_name),
                reason: RenameReason::Taken,
            });
        }
        let mut folder = Folder::new(name);
        if let Some(text) = notes_text {
            let (kept, changed) = notes(text);
            folder.notes = kept;
            if changed {
                item_notes.push(Note::Dropped {
                    field: Field::Notes,
                    problem: FieldProblem::ControlCharacter,
                    value: Label::new(""),
                });
            }
        }
        let at = self.folders.len();
        self.folders.push(ImportedFolder {
            folder,
            parent,
            notes: cap_notes(item_notes),
        });
        self.depth.push(depth);
        Ok(at)
    }

    /// The folder at a path of names, made where missing (a path format: the same path is the
    /// same folder, by the name rule). An empty path is the top.
    pub(crate) fn folder_path<'p>(
        &mut self,
        path: impl IntoIterator<Item = &'p str>,
    ) -> Result<Option<usize>, SkipReason> {
        let mut parent = None;
        for segment in path {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let (name, _) = clean_name(segment, "");
            let key = (parent, name_key(name.as_str()));
            parent = Some(match self.by_path.get(&key) {
                Some(&at) => at,
                None => {
                    let at = self.new_folder(parent, segment, None)?;
                    self.by_path.insert(key, at);
                    at
                }
            });
        }
        Ok(parent)
    }

    /// Sets the notes of a folder already made, from free text.
    pub(crate) fn set_folder_notes(&mut self, at: usize, text: &str) {
        let (kept, changed) = notes(text);
        if let Some(folder) = self.folders.get_mut(at) {
            folder.folder.notes = kept;
            if changed {
                folder.notes.push(Note::Dropped {
                    field: Field::Notes,
                    problem: FieldProblem::ControlCharacter,
                    value: Label::new(""),
                });
            }
        }
    }

    /// Starts a connection: `raw_name` as the file names it, `raw_host` its host. A host my-cm
    /// refuses skips it.
    pub(crate) fn draft(
        &self,
        protocol: Protocol,
        folder: Option<usize>,
        raw_name: &str,
        raw_host: &str,
    ) -> Result<Draft, SkipReason> {
        let host_text = raw_host.trim();
        if host_text.is_empty() {
            return Err(SkipReason::NoHost);
        }
        let host = Host::parse(host_text).map_err(|problem| SkipReason::Host {
            problem,
            value: Label::new(host_text),
        })?;
        Ok(Draft {
            id: ConnectionId::generate(),
            label: if raw_name.trim().is_empty() {
                host_text.to_owned()
            } else {
                raw_name.to_owned()
            },
            fallback_name: host_text.to_owned(),
            folder,
            host,
            port: None,
            user: None,
            notes_text: None,
            settings: protocol.default_settings(),
            notes: Vec::new(),
            secrets: Vec::new(),
            jump: None,
        })
    }

    /// Adds a connection; its index for [`JumpRef::Draft`], or `None` when the import is full
    /// (it is then listed as skipped).
    pub(crate) fn add(&mut self, draft: Draft) -> Option<usize> {
        if self.items() >= MAX_ITEMS {
            self.skip(&draft.label, SkipReason::TooMany);
            return None;
        }
        self.drafts.push(draft);
        Some(self.drafts.len() - 1)
    }

    /// A draft already added.
    pub(crate) fn draft_mut(&mut self, at: usize) -> Option<&mut Draft> {
        self.drafts.get_mut(at)
    }

    /// Resolves the jump hosts, names the connections, gathers the secrets and makes the
    /// [`Import`].
    pub(crate) fn finish(mut self) -> Import {
        let dropped = self.check_jumps();
        let mut import = Import {
            folders: self.folders,
            connections: Vec::with_capacity(self.drafts.len()),
            secrets: Vec::new(),
            skipped: self.skipped,
            skipped_unlisted: self.skipped_unlisted,
            file_notes: self.file_notes,
        };
        let ids: Vec<ConnectionId> = self.drafts.iter().map(|d| d.id).collect();
        let mut secret_names = NameSet::new();
        for (at, mut draft) in self.drafts.into_iter().enumerate() {
            if let Some(Some(reason)) = dropped.get(at) {
                push_skipped(
                    &mut import.skipped,
                    &mut import.skipped_unlisted,
                    Skipped {
                        item: Label::new(&draft.label),
                        reason: reason.clone(),
                    },
                );
                continue;
            }
            let (name, name_notes) = clean_name(&draft.label, &draft.fallback_name);
            let taken = self.taken.entry(draft.folder).or_default();
            let name = match unique_name(&name, taken) {
                Some((unique, renamed)) => {
                    if renamed {
                        draft.notes.insert(
                            0,
                            Note::Renamed {
                                from: Label::new(&draft.label),
                                reason: RenameReason::Taken,
                            },
                        );
                    }
                    unique
                }
                None => {
                    push_skipped(
                        &mut import.skipped,
                        &mut import.skipped_unlisted,
                        Skipped {
                            item: Label::new(&draft.label),
                            reason: SkipReason::TooMany,
                        },
                    );
                    continue;
                }
            };
            for (n, note) in name_notes.into_iter().enumerate() {
                draft.notes.insert(n, note);
            }
            let jump = match &draft.jump {
                Some(JumpRef::Draft(target)) => ids.get(*target).copied(),
                _ => None,
            };
            let mut credentials = Vec::new();
            for secret in std::mem::take(&mut draft.secrets) {
                let role = secret.role;
                let index = add_secret(&mut import.secrets, &mut secret_names, secret, &name);
                let credential_use = CredentialUse {
                    secret: index,
                    role,
                };
                if !credentials.contains(&credential_use) {
                    credentials.push(credential_use);
                }
            }
            import.connections.push(ImportedConnection {
                connection: Connection {
                    id: draft.id,
                    name,
                    host: draft.host,
                    port: draft.port,
                    user: draft.user,
                    jump,
                    notes: draft.notes_text,
                    settings: draft.settings,
                },
                folder: draft.folder,
                credentials,
                notes: cap_notes(draft.notes),
            });
        }
        import
    }

    /// Resolves each draft's jump host and finds the drafts that cannot be imported because of
    /// it, by index: a jump host missing or named twice, not SSH, not imported itself, or a
    /// chain that loops or is too long.
    fn check_jumps(&mut self) -> Vec<Option<SkipReason>> {
        let count = self.drafts.len();
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (at, draft) in self.drafts.iter().enumerate() {
            by_name
                .entry(name_key(draft.label.trim()))
                .or_default()
                .push(at);
        }
        let mut dropped: Vec<Option<SkipReason>> = vec![None; count];
        for (at, draft) in self.drafts.iter_mut().enumerate() {
            let Some(JumpRef::Name(name)) = &draft.jump else {
                continue;
            };
            let found = by_name.get(&name_key(name.trim())).map(Vec::as_slice);
            draft.jump = match found {
                Some([one]) if *one != at => Some(JumpRef::Draft(*one)),
                Some([_, _, ..]) => {
                    dropped[at] = Some(SkipReason::JumpAmbiguous {
                        jump: Label::new(name),
                    });
                    None
                }
                _ => {
                    dropped[at] = Some(SkipReason::JumpNotFound {
                        jump: Label::new(name),
                    });
                    None
                }
            };
        }
        let target = |draft: &Draft| match draft.jump {
            Some(JumpRef::Draft(t)) => Some(t),
            _ => None,
        };
        for (at, draft) in self.drafts.iter().enumerate() {
            if let Some(t) = target(draft)
                && let Some(jump) = self.drafts.get(t)
                && jump.protocol() != Protocol::Ssh
            {
                dropped[at] = Some(SkipReason::JumpNotSsh { jump: jump.label() });
            }
        }
        for (at, draft) in self.drafts.iter().enumerate() {
            if dropped[at].is_some() {
                continue;
            }
            let mut seen = vec![at];
            let mut next = target(draft);
            while let Some(t) = next {
                if seen.contains(&t) || seen.len() > MAX_JUMP_HOPS {
                    dropped[at] = Some(SkipReason::JumpChain);
                    break;
                }
                seen.push(t);
                next = self.drafts.get(t).and_then(target);
            }
        }
        // A connection whose jump host is not imported is not imported either; repeat until
        // nothing changes (each round drops at least one, so this ends).
        loop {
            let mut changed = false;
            for at in 0..count {
                if dropped[at].is_some() {
                    continue;
                }
                let Some(t) = self.drafts.get(at).and_then(target) else {
                    continue;
                };
                if dropped.get(t).is_some_and(Option::is_some) {
                    let jump = self
                        .drafts
                        .get(t)
                        .map(Draft::label)
                        .unwrap_or_else(|| Label::new(""));
                    dropped[at] = Some(SkipReason::JumpNotImported { jump });
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        dropped
    }
}

/// Adds a found secret, or finds the same one (same kind, same value) already found; its index.
fn add_secret(
    secrets: &mut Vec<FoundSecret>,
    names: &mut NameSet,
    secret: DraftSecret,
    connection: &Name,
) -> usize {
    if let Some(at) = secrets
        .iter()
        .position(|s| s.kind == secret.kind && same_value(&s.value, &secret.value))
    {
        return at;
    }
    let base = secret.suggested.as_deref().unwrap_or(connection.as_str());
    let (base, _) = clean_name(base, connection.as_str());
    let suggested = unique_name(&base, names)
        .map(|(name, _)| name)
        .unwrap_or(base);
    // A credential name has exactly a name's rule (one line, 1 to 128 characters, no
    // surrounding spaces, the same characters refused), so every name is one.
    let suggested_name = CredentialName::new(suggested.as_str())
        .unwrap_or_else(|_| unreachable!("a name is a valid credential name (same rule)"));
    secrets.push(FoundSecret {
        kind: secret.kind,
        value: secret.value.to_secret(),
        suggested_name,
    });
    secrets.len() - 1
}

/// At most [`MAX_NOTES_PER_ITEM`] notes, the last one counting the rest.
fn cap_notes(mut notes: Vec<Note>) -> Vec<Note> {
    if notes.len() > MAX_NOTES_PER_ITEM {
        let count = notes.len() - (MAX_NOTES_PER_ITEM - 1);
        notes.truncate(MAX_NOTES_PER_ITEM - 1);
        notes.push(Note::More { count });
    }
    notes
}
