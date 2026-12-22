//! The connection tree of the pane (DESIGN `main.png`, `context-menu.png`, `deleted.png`,
//! `empty-main.png`): its rows, their order, what is expanded, the filter, the current row, the
//! keyboard, and which actions the current row allows. The bridge (`crate::bridge::tree`) shows
//! [`TreeState::rows`] through a list model and turns input into calls here; the files are
//! read and written by `crate::library`, never here.
//!
//! The tree is shown as a flat list of the rows that are visible, each with its depth, the way
//! a tree view lays it out; expanding a folder inserts its rows, collapsing removes them. Keeping
//! that list here, instead of in Qt's `TreeView`, keeps what is expanded, what the filter shows
//! and where the keyboard goes in Rust, where it is tested.
//!
//! **Order** (DESIGN "Connection pane"; `my_cm_model::natural_cmp`): sources in the order they
//! were added, each as a section; inside every folder, folders first, then connections, each by
//! name the way people read numbers, ignoring case, then by id so the order never depends on how
//! a folder was read.
//!
//! **Filter** (decided 2026-12-22, DESIGN "Connection pane"): a connection is shown when its
//! name or address holds the filter text, ignoring case; a folder when its name does, with
//! everything in it; folders above what is shown are shown expanded (Left still collapses one
//! while the filter stays). Sources with nothing shown are left out; when nothing at all is
//! shown, one row says so.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use my_cm_model::{Folder, Name, Protocol, natural_cmp};
use my_cm_sources::{ItemPath, Revision};

use super::rowdiff::{self, ModelOp};
use super::snapshot::{Availability, ConnectionNode, Contents, FolderNode, SourceSnapshot};

/// The place of a source in the list of sources.
pub type SourceIndex = usize;

/// How long typed letters add up to one search before a new one starts (WAI-ARIA's tree view
/// pattern leaves it open; one second is what GTK and Qt's item views use).
pub const TYPE_AHEAD_RESET: Duration = Duration::from_secs(1);

/// What a row is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// A source, drawn as a section heading: a level-1 item of the tree.
    Section,
    /// A folder.
    Folder,
    /// A connection.
    Connection,
    /// A line of text in place of rows (an empty source, no match): not an item of the tree,
    /// never current.
    Placeholder,
}

impl RowKind {
    /// The number QML reads (`Tree.kind`).
    #[must_use]
    pub fn code(self) -> i32 {
        match self {
            Self::Section => 0,
            Self::Folder => 1,
            Self::Connection => 2,
            Self::Placeholder => 3,
        }
    }
}

/// The session state a connection's row shows (DESIGN principle 2: by shape, never colour
/// alone). Sessions come with M3; until then no row has a mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mark {
    /// No open session.
    #[default]
    None,
    /// Filled circle.
    Connected,
    /// Ring.
    Connecting,
    /// Triangle.
    Lost,
    /// Triangle.
    Failed,
}

impl Mark {
    /// The number QML reads (`StatusMark.mark`).
    #[must_use]
    pub fn code(self) -> i32 {
        match self {
            Self::None => 0,
            Self::Connected => 1,
            Self::Connecting => 2,
            Self::Lost => 3,
            Self::Failed => 4,
        }
    }

    /// The mark's accessible name (DESIGN principle 2); empty for none.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Connected => "Connected",
            Self::Connecting => "Connecting",
            Self::Lost => "Connection lost",
            Self::Failed => "Failed",
        }
    }
}

/// Which row this is, kept across changes of the list: the current row and what is expanded
/// follow it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RowKey {
    /// A source's heading.
    Section(SourceIndex),
    /// A folder or connection of a source, by its path there.
    Item(SourceIndex, ItemPath),
    /// The line shown in an empty source.
    Placeholder(SourceIndex),
    /// The line shown when the filter matches nothing, or there is no source at all.
    Notice,
}

/// One visible row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Which row this is.
    pub key: RowKey,
    /// What it is.
    pub kind: RowKind,
    /// How many indent steps (DESIGN "Tree row": 16 px each) the row is drawn in by: 0 for a
    /// section and for what is directly in a source.
    pub indent: u32,
    /// Its level in the tree for screen readers, from 1 (a source).
    pub level: u32,
    /// The name shown; plain text, as it may come from a shared source.
    pub name: String,
    /// A connection's protocol badge ("SSH"); empty for others.
    pub badge: &'static str,
    /// Whether it has rows under it to show.
    pub expandable: bool,
    /// Whether those rows are shown.
    pub expanded: bool,
    /// A section's kind and state, on its right ("Local folder", "Offline · read-only").
    pub detail: String,
    /// Whether `detail` is a warning (an offline source).
    pub warning: bool,
    /// Whether a lock is drawn before `detail` (a source my-cm may not write).
    pub locked: bool,
    /// What a screen reader says after the name.
    pub description: String,
    /// A connection's session mark.
    pub mark: Mark,
}

/// A move of the current row by the keyboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Up: the row above.
    Previous,
    /// Down: the row below.
    Next,
    /// Home: the first row.
    First,
    /// End: the last row.
    Last,
    /// Page Up: this many rows up.
    PageUp(usize),
    /// Page Down: this many rows down.
    PageDown(usize),
}

/// What the current row allows, for the context menu and the keys (DESIGN `context-menu.png`).
/// The words and keys of the menu are the interface's; whether each item works is decided here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Actions {
    /// Which menu the row has: none (no current row, a section), a folder's, a connection's.
    pub menu: Menu,
    /// Open, Open beside, Connect as someone else: sessions come with M3.
    pub open: bool,
    /// Edit…: the connection editor is not built yet.
    pub edit: bool,
    /// Duplicate.
    pub duplicate: bool,
    /// Rename.
    pub rename: bool,
    /// Copy the address.
    pub copy_address: bool,
    /// Move to… and Copy to another source…: their folder and source pickers are not drawn yet.
    pub move_to: bool,
    /// Delete.
    pub delete: bool,
}

/// Which context menu a row has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Menu {
    /// None: no current row, or a section, which has no menu.
    #[default]
    None,
    /// A folder's: Rename and Delete.
    Folder,
    /// A connection's (`context-menu.png`).
    Connection,
}

impl Menu {
    /// The number QML reads (`Tree.menuKind`).
    #[must_use]
    pub fn code(self) -> i32 {
        match self {
            Self::None => 0,
            Self::Folder => 1,
            Self::Connection => 2,
        }
    }
}

/// What a delete asks the library to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteRequest {
    /// Where.
    pub source: SourceIndex,
    /// What.
    pub path: ItemPath,
    /// Its name, for the message.
    pub name: String,
    /// A connection's version as shown; `None` for a folder, which is read again before it is
    /// deleted.
    pub revision: Option<Revision>,
    /// For a folder, what it held as the tree showed it; it is deleted only if it still holds
    /// exactly this. Empty for a connection.
    pub contents: Contents,
}

/// What a duplicate asks the library to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateRequest {
    /// Where.
    pub source: SourceIndex,
    /// The connection to copy.
    pub path: ItemPath,
    /// Its name as shown, for a message.
    pub name: String,
    /// Its version as shown.
    pub revision: Revision,
}

/// What a rename asks the library to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameRequest {
    /// Where.
    pub source: SourceIndex,
    /// What.
    pub path: ItemPath,
    /// The new name.
    pub name: Name,
    /// The name as shown, for a message.
    pub old_name: String,
    /// What is renamed, with the version it was shown as.
    pub target: RenameTarget,
}

/// The item a rename changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenameTarget {
    /// A connection, saved over this version of its file.
    Connection(Revision),
    /// A folder: its `folder.toml` as read (none for a folder made by hand, which gets one with
    /// a new id).
    Folder {
        /// What its file says.
        folder: Option<Folder>,
        /// The version of its file.
        revision: Option<Revision>,
    },
}

/// How a rename that was typed ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenameOutcome {
    /// Nothing to save: the name did not change, or the row went away.
    Unchanged,
    /// Save this.
    Save(RenameRequest),
    /// The name cannot be used; the field stays open and this says why.
    Refused(String),
}

/// One source and its items in tree order.
#[derive(Clone, Debug)]
struct Built {
    snapshot: SourceSnapshot,
    /// For each folder path (the root too), its children in order.
    children: HashMap<ItemPath, Vec<Child>>,
    folders: HashMap<ItemPath, usize>,
    connections: HashMap<ItemPath, usize>,
}

#[derive(Clone, Copy, Debug)]
enum Child {
    Folder(usize),
    Connection(usize),
}

impl Built {
    fn new(snapshot: SourceSnapshot) -> Self {
        let mut children: HashMap<ItemPath, Vec<Child>> = HashMap::new();
        for (i, folder) in snapshot.folders.iter().enumerate() {
            children
                .entry(folder.path.parent())
                .or_default()
                .push(Child::Folder(i));
        }
        for (i, connection) in snapshot.connections.iter().enumerate() {
            children
                .entry(connection.path.parent())
                .or_default()
                .push(Child::Connection(i));
        }
        for list in children.values_mut() {
            list.sort_by(|a, b| compare(&snapshot, *a, *b));
        }
        let folders = snapshot
            .folders
            .iter()
            .enumerate()
            .map(|(i, f)| (f.path.clone(), i))
            .collect();
        let connections = snapshot
            .connections
            .iter()
            .enumerate()
            .map(|(i, c)| (c.path.clone(), i))
            .collect();
        Self {
            snapshot,
            children,
            folders,
            connections,
        }
    }

    fn children(&self, path: &ItemPath) -> &[Child] {
        self.children.get(path).map_or(&[], Vec::as_slice)
    }

    fn folder(&self, path: &ItemPath) -> Option<&FolderNode> {
        self.folders
            .get(path)
            .and_then(|&i| self.snapshot.folders.get(i))
    }

    fn connection(&self, path: &ItemPath) -> Option<&ConnectionNode> {
        self.connections
            .get(path)
            .and_then(|&i| self.snapshot.connections.get(i))
    }
}

/// Folders first, then connections; by name in natural order; then by id (a folder without a
/// `folder.toml` has none, and goes by its path).
fn compare(snapshot: &SourceSnapshot, a: Child, b: Child) -> Ordering {
    match (a, b) {
        (Child::Folder(_), Child::Connection(_)) => Ordering::Less,
        (Child::Connection(_), Child::Folder(_)) => Ordering::Greater,
        (Child::Folder(a), Child::Folder(b)) => {
            let (a, b) = (&snapshot.folders[a], &snapshot.folders[b]);
            natural_cmp(&a.name, &b.name)
                .then_with(|| {
                    let id = |f: &FolderNode| f.folder.as_ref().map(|f| f.id);
                    id(a).cmp(&id(b))
                })
                .then_with(|| a.path.cmp(&b.path))
        }
        (Child::Connection(a), Child::Connection(b)) => {
            let (a, b) = (&snapshot.connections[a], &snapshot.connections[b]);
            natural_cmp(&a.name, &b.name)
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.path.cmp(&b.path))
        }
    }
}

/// Letters typed to jump to a row.
#[derive(Clone, Debug, Default)]
struct TypeAhead {
    text: String,
    last: Option<Instant>,
}

/// The connection tree.
#[derive(Clone, Debug, Default)]
pub struct TreeState {
    sources: Vec<Built>,
    /// Why there is no source at all, when there is none.
    no_source: Option<String>,
    expanded: HashSet<(SourceIndex, ItemPath)>,
    /// The filter as typed.
    filter: String,
    /// The filter as matched: lower case, without spaces at the ends; `None` when empty.
    needle: Option<String>,
    /// Folders collapsed while the current filter is shown.
    collapsed_in_filter: HashSet<(SourceIndex, ItemPath)>,
    rows: Vec<Row>,
    current: Option<RowKey>,
    current_index: Option<usize>,
    /// A row to make current as soon as it is shown (a duplicate, a restored item). It is
    /// dropped when the selection moves, or once its source was read again without showing it
    /// (it may be filtered out), so it never jumps in later.
    pending: Option<RowKey>,
    /// Items whose delete was asked for and not yet seen gone; a second delete of one (a key
    /// pressed twice before the list changed) is refused.
    deleting: HashSet<(SourceIndex, ItemPath)>,
    renaming: Option<RowKey>,
    /// The row whose context menu is open (DESIGN principle 3: outlined while the menu is open;
    /// the current row stays where it was). The menu's actions act on it.
    menu_target: Option<RowKey>,
    type_ahead: TypeAhead,
}

impl TreeState {
    /// An empty tree, before any source is read.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The visible rows, top to bottom.
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The current row's place, if there is one.
    #[must_use]
    pub fn current_row(&self) -> Option<usize> {
        self.current_index
    }

    /// The row being renamed, if any.
    #[must_use]
    pub fn renaming_row(&self) -> Option<usize> {
        let key = self.renaming.as_ref()?;
        self.rows.iter().position(|row| row.key == *key)
    }

    /// The row whose context menu is open, if any.
    #[must_use]
    pub fn menu_row(&self) -> Option<usize> {
        let key = self.menu_target.as_ref()?;
        self.rows.iter().position(|row| row.key == *key)
    }

    /// The context menu opens for `row` (a right click; `None`: the current row, from the
    /// keyboard). Returns whether there is a menu for it, and the changes of the rows.
    pub fn open_menu(&mut self, row: Option<usize>) -> (bool, Vec<ModelOp>) {
        let row = row.or(self.current_index);
        let Some(target) = row.and_then(|row| self.rows.get(row)) else {
            return (false, Vec::new());
        };
        if !matches!(target.kind, RowKind::Folder | RowKind::Connection) {
            return (false, Vec::new());
        }
        let key = target.key.clone();
        let mut ops = self.close_menu();
        self.menu_target = Some(key);
        if let Some(row) = row {
            ops.push(ModelOp::Update {
                first: row,
                last: row,
            });
        }
        (true, ops)
    }

    /// The context menu closed. Returns the changes of the rows.
    pub fn close_menu(&mut self) -> Vec<ModelOp> {
        let row = self.menu_row();
        self.menu_target = None;
        row.map(|row| ModelOp::Update {
            first: row,
            last: row,
        })
        .into_iter()
        .collect()
    }

    /// Whether letters typed now continue a type-ahead search (so a space is part of it).
    #[must_use]
    pub fn typing_ahead(&self, now: Instant) -> bool {
        !self.type_ahead.text.is_empty()
            && self
                .type_ahead
                .last
                .is_some_and(|last| now.saturating_duration_since(last) <= TYPE_AHEAD_RESET)
    }

    /// The filter as typed.
    #[must_use]
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// How many sources there are.
    #[must_use]
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// A source as last read.
    #[must_use]
    pub fn source(&self, index: SourceIndex) -> Option<&SourceSnapshot> {
        self.sources.get(index).map(|built| &built.snapshot)
    }

    /// Whether any source holds a connection (the session area's empty state says so when none
    /// does, `empty-main.png`).
    #[must_use]
    pub fn has_connections(&self) -> bool {
        self.sources
            .iter()
            .any(|built| !built.snapshot.connections.is_empty())
    }

    /// Sets the list of sources, as read (or as known before they are read). Returns the
    /// changes of the rows.
    pub fn set_sources(&mut self, sources: Vec<SourceSnapshot>) -> Vec<ModelOp> {
        // A new list of sources is a new tree: what was expanded, current, being renamed or
        // under the menu belonged to the old list, whose indexes may now name other sources.
        // Only the filter stays, as the field still shows it.
        let mut ops = Vec::new();
        if !self.rows.is_empty() {
            ops.push(ModelOp::Remove {
                first: 0,
                last: self.rows.len() - 1,
            });
        }
        *self = Self {
            sources: sources.into_iter().map(Built::new).collect(),
            filter: std::mem::take(&mut self.filter),
            needle: self.needle.take(),
            ..Self::default()
        };
        ops.extend(self.rebuild());
        ops
    }

    /// There is no source to show, and this says why (no data folder could be found).
    pub fn set_no_source(&mut self, why: String) -> Vec<ModelOp> {
        self.sources.clear();
        self.expanded.clear();
        self.no_source = Some(why);
        self.rebuild()
    }

    /// A source was read again. An index past the list is ignored.
    pub fn update_source(&mut self, index: SourceIndex, snapshot: SourceSnapshot) -> Vec<ModelOp> {
        let Some(slot) = self.sources.get_mut(index) else {
            return Vec::new();
        };
        *slot = Built::new(snapshot);
        // Folders that are gone are forgotten; a folder made again under the same name later
        // starts collapsed.
        let built = &self.sources[index];
        self.expanded
            .retain(|(source, path)| *source != index || built.folders.contains_key(path));
        // A delete is over once the item is gone; an item still there was not deleted yet
        // (this read came first) and stays refused until it is gone or the delete is answered.
        self.deleting.retain(|(source, path)| {
            *source != index
                || built.folders.contains_key(path)
                || built.connections.contains_key(path)
        });
        let ops = self.rebuild();
        // A row to select that this read did not show is not waited for any longer.
        if matches!(&self.pending, Some(RowKey::Item(source, _)) if *source == index) {
            self.pending = None;
        }
        ops
    }

    /// A delete was sent for `request`; until the item is gone, it is not deleted again.
    pub fn delete_started(&mut self, request: &DeleteRequest) {
        self.deleting.insert((request.source, request.path.clone()));
    }

    /// The delete of `path` was answered (done, refused, or done already): whatever is at that
    /// path from now on may be deleted, as the reads show it.
    pub fn delete_ended(&mut self, source: SourceIndex, path: &ItemPath) {
        self.deleting.remove(&(source, path.clone()));
    }

    /// The filter text changed.
    pub fn set_filter(&mut self, text: &str) -> Vec<ModelOp> {
        if text == self.filter {
            return Vec::new();
        }
        text.clone_into(&mut self.filter);
        let needle = text.trim().to_lowercase();
        let needle = (!needle.is_empty()).then_some(needle);
        if needle != self.needle {
            if needle.is_none() {
                self.reveal_subjects();
            }
            self.needle = needle;
            self.collapsed_in_filter.clear();
        }
        self.rebuild()
    }

    /// The filter is cleared: the current item and the one being renamed stay in view, with
    /// the folders above them expanded (the user found them through the filter; clearing it
    /// must not hide them in a collapsed folder).
    fn reveal_subjects(&mut self) {
        let subjects: Vec<(SourceIndex, ItemPath)> = [&self.current, &self.renaming]
            .into_iter()
            .flatten()
            .filter_map(|key| match key {
                RowKey::Item(source, path) => Some((*source, path.clone())),
                _ => None,
            })
            .collect();
        for (source, path) in subjects {
            let mut folder = path.parent();
            while !folder.is_root() {
                let parent = folder.parent();
                self.expanded.insert((source, folder));
                folder = parent;
            }
        }
    }

    /// Makes `row` current (a click). A placeholder or a row past the end changes nothing.
    pub fn select(&mut self, row: usize) -> Vec<ModelOp> {
        match self.rows.get(row) {
            Some(target) if target.kind != RowKind::Placeholder => {
                let key = target.key.clone();
                self.set_current(Some(key))
            }
            _ => Vec::new(),
        }
    }

    /// The tree got the keyboard focus: with no current row, the first becomes current (the
    /// WAI-ARIA tree view pattern), so the focus is always on an item.
    pub fn focus_entered(&mut self) -> Vec<ModelOp> {
        if self.current_index.is_some() {
            return Vec::new();
        }
        let first = self.selectable().next();
        match first {
            Some(first) => {
                let key = self.rows[first].key.clone();
                self.set_current(Some(key))
            }
            None => Vec::new(),
        }
    }

    /// Up, Down, Home, End, Page Up and Page Down.
    pub fn step(&mut self, step: Step) -> Vec<ModelOp> {
        let selectable: Vec<usize> = self.selectable().collect();
        let (Some(&first), Some(&last)) = (selectable.first(), selectable.last()) else {
            return Vec::new();
        };
        // Where the current row is among the selectable ones.
        let at = self
            .current_index
            .and_then(|current| selectable.iter().position(|&row| row == current));
        let target = match (step, at) {
            (Step::First, _) | (Step::Next | Step::PageDown(_), None) => first,
            (Step::Last, _) | (Step::Previous | Step::PageUp(_), None) => last,
            (Step::Previous, Some(at)) => selectable[at.saturating_sub(1)],
            (Step::Next, Some(at)) => selectable[(at + 1).min(selectable.len() - 1)],
            (Step::PageUp(page), Some(at)) => {
                // A page of rows, counted in rows on screen, not in selectable rows.
                let row = selectable[at].saturating_sub(page.max(1));
                selectable
                    .iter()
                    .copied()
                    .find(|&r| r >= row)
                    .unwrap_or(first)
            }
            (Step::PageDown(page), Some(at)) => {
                let row = selectable[at].saturating_add(page.max(1));
                selectable
                    .iter()
                    .rev()
                    .copied()
                    .find(|&r| r <= row)
                    .unwrap_or(last)
            }
        };
        let key = self.rows[target].key.clone();
        self.set_current(Some(key))
    }

    /// Right: expands a collapsed folder; on an expanded one, goes to its first row.
    pub fn right(&mut self) -> Vec<ModelOp> {
        let Some(current) = self.current_index else {
            return self.focus_entered();
        };
        let row = &self.rows[current];
        if row.expandable && !row.expanded {
            let key = row.key.clone();
            return self.set_expanded(&key, true);
        }
        if row.expandable && row.expanded {
            let child = self
                .rows
                .get(current + 1)
                .filter(|next| next.level > row.level && next.kind != RowKind::Placeholder)
                .map(|next| next.key.clone());
            if let Some(child) = child {
                return self.set_current(Some(child));
            }
        }
        Vec::new()
    }

    /// Left: collapses an expanded folder; otherwise goes to the row it is in.
    pub fn left(&mut self) -> Vec<ModelOp> {
        let Some(current) = self.current_index else {
            return self.focus_entered();
        };
        let row = &self.rows[current];
        if row.expandable && row.expanded && row.kind == RowKind::Folder {
            let key = row.key.clone();
            return self.set_expanded(&key, false);
        }
        let level = row.level;
        let parent = self.rows[..current]
            .iter()
            .rev()
            .find(|above| above.level < level)
            .map(|above| above.key.clone());
        match parent {
            Some(parent) => self.set_current(Some(parent)),
            None => Vec::new(),
        }
    }

    /// Expands or collapses the folder at `row` (a click on its chevron, a double click, Enter).
    pub fn toggle(&mut self, row: usize) -> Vec<ModelOp> {
        match self.rows.get(row) {
            Some(target) if target.expandable && target.kind == RowKind::Folder => {
                let (key, expanded) = (target.key.clone(), target.expanded);
                self.set_expanded(&key, !expanded)
            }
            _ => Vec::new(),
        }
    }

    /// Typed text jumps to the next row whose name starts with what was typed in the last
    /// second ([`TYPE_AHEAD_RESET`]), ignoring case; typing one letter again and again goes from
    /// one row starting with it to the next. A space continues a name being typed and never
    /// starts one.
    pub fn type_ahead(&mut self, typed: &str, now: Instant) -> Vec<ModelOp> {
        if typed.chars().any(char::is_control) || typed.is_empty() {
            return Vec::new();
        }
        if !self.typing_ahead(now) {
            if typed.trim().is_empty() {
                return Vec::new();
            }
            self.type_ahead.text.clear();
        }
        self.type_ahead.last = Some(now);
        self.type_ahead.text.push_str(&typed.to_lowercase());
        let text = &self.type_ahead.text;
        let mut chars = text.chars();
        let repeated = chars.next().is_some_and(|first| chars.all(|c| c == first));
        // One letter, or the same letter again: look from the row after the current one. More
        // letters: the current row may still match, so look from it.
        let (needle, skip_current) = if repeated {
            (text.chars().take(1).collect::<String>(), true)
        } else {
            (text.clone(), false)
        };
        let selectable: Vec<usize> = self.selectable().collect();
        if selectable.is_empty() {
            return Vec::new();
        }
        let start = self
            .current_index
            .and_then(|current| selectable.iter().position(|&row| row == current))
            .map_or(0, |at| if skip_current { at + 1 } else { at });
        let found = (0..selectable.len())
            .map(|offset| selectable[(start + offset) % selectable.len()])
            .find(|&row| self.rows[row].name.to_lowercase().starts_with(&needle));
        match found {
            Some(row) => {
                let key = self.rows[row].key.clone();
                self.set_current(Some(key))
            }
            None => Vec::new(),
        }
    }

    /// What the row the actions act on allows: the one whose menu is open, else the current
    /// one.
    #[must_use]
    pub fn actions(&self) -> Actions {
        let Some(row) = self.subject_index().and_then(|i| self.rows.get(i)) else {
            return Actions::default();
        };
        let RowKey::Item(source, _) = &row.key else {
            return Actions::default();
        };
        let writable = self
            .sources
            .get(*source)
            .is_some_and(|built| built.snapshot.availability.is_writable());
        match row.kind {
            RowKind::Folder => Actions {
                menu: Menu::Folder,
                rename: writable,
                delete: writable,
                ..Actions::default()
            },
            RowKind::Connection => Actions {
                menu: Menu::Connection,
                open: false,
                edit: false,
                duplicate: writable,
                rename: writable,
                copy_address: true,
                move_to: false,
                delete: writable,
            },
            RowKind::Section | RowKind::Placeholder => Actions::default(),
        }
    }

    /// The connection's address, for "Copy the address", with its name.
    #[must_use]
    pub fn current_address(&self) -> Option<(String, String)> {
        let (built, path) = self.subject_item()?;
        let connection = built.connection(path)?;
        Some((connection.name.clone(), connection.address.clone()))
    }

    /// What deleting the row asks for, when it may be deleted.
    #[must_use]
    pub fn delete_request(&self) -> Option<DeleteRequest> {
        if !self.actions().delete {
            return None;
        }
        let (source, path) = self.subject_key()?;
        // Already on its way out, or inside a folder that is.
        if self
            .deleting
            .iter()
            .any(|(s, deleting)| *s == source && path.starts_with(deleting))
        {
            return None;
        }
        let built = self.sources.get(source)?;
        if let Some(connection) = built.connection(path) {
            return Some(DeleteRequest {
                source,
                path: path.clone(),
                name: connection.name.clone(),
                revision: Some(connection.revision),
                contents: Contents::new(),
            });
        }
        let folder = built.folder(path)?;
        Some(DeleteRequest {
            source,
            path: path.clone(),
            name: folder.name.clone(),
            revision: None,
            contents: built.snapshot.contents_of(path),
        })
    }

    /// What duplicating the connection asks for, when it may be duplicated.
    #[must_use]
    pub fn duplicate_request(&self) -> Option<DuplicateRequest> {
        if !self.actions().duplicate {
            return None;
        }
        let (source, path) = self.subject_key()?;
        let connection = self.sources.get(source)?.connection(path)?;
        Some(DuplicateRequest {
            source,
            path: path.clone(),
            name: connection.name.clone(),
            revision: connection.revision,
        })
    }

    /// Starts renaming the row, when it may be renamed. Returns the changes of the rows (the
    /// row now shows its field).
    pub fn begin_rename(&mut self) -> Vec<ModelOp> {
        if !self.actions().rename {
            return Vec::new();
        }
        let Some(index) = self.subject_index() else {
            return Vec::new();
        };
        let old = self.renaming_row();
        self.renaming = Some(self.rows[index].key.clone());
        let mut ops = Vec::new();
        if let Some(old) = old.filter(|&old| old != index) {
            ops.push(ModelOp::Update {
                first: old,
                last: old,
            });
        }
        ops.push(ModelOp::Update {
            first: index,
            last: index,
        });
        ops
    }

    /// Ends renaming without a change (Escape, or the field lost the focus with the name as
    /// it was). Returns the changes of the rows.
    pub fn cancel_rename(&mut self) -> Vec<ModelOp> {
        let row = self.renaming_row();
        self.renaming = None;
        row.map(|row| ModelOp::Update {
            first: row,
            last: row,
        })
        .into_iter()
        .collect()
    }

    /// Enter in the rename field. A name that cannot be used keeps the field open; otherwise
    /// renaming ends, and the request says what to save. Spaces at the ends are taken off.
    pub fn finish_rename(&mut self, text: &str) -> (RenameOutcome, Vec<ModelOp>) {
        let Some(RowKey::Item(source, path)) = self.renaming.clone() else {
            let ops = self.cancel_rename();
            return (RenameOutcome::Unchanged, ops);
        };
        let name = match Name::new(text.trim()) {
            Ok(name) => name,
            Err(problem) => return (RenameOutcome::Refused(problem.to_string()), Vec::new()),
        };
        let ops = self.cancel_rename();
        let Some(built) = self.sources.get(source) else {
            return (RenameOutcome::Unchanged, ops);
        };
        let (old_name, target) = if let Some(connection) = built.connection(&path) {
            (
                connection.name.clone(),
                RenameTarget::Connection(connection.revision),
            )
        } else if let Some(folder) = built.folder(&path) {
            (
                folder.name.clone(),
                RenameTarget::Folder {
                    folder: folder.folder.clone(),
                    revision: folder.revision,
                },
            )
        } else {
            return (RenameOutcome::Unchanged, ops);
        };
        if old_name == name.as_str() {
            return (RenameOutcome::Unchanged, ops);
        }
        let request = RenameRequest {
            source,
            path,
            name,
            old_name,
            target,
        };
        (RenameOutcome::Save(request), ops)
    }

    /// The rename field lost the focus some other way than Enter or Escape (a click
    /// elsewhere): what is in it is saved, as file managers do; a name that cannot be used is
    /// dropped (the outcome says why, for the message) and renaming ends either way.
    pub fn rename_left(&mut self, text: &str) -> (RenameOutcome, Vec<ModelOp>) {
        if self.renaming.is_none() {
            return (RenameOutcome::Unchanged, Vec::new());
        }
        let (outcome, mut ops) = self.finish_rename(text);
        if matches!(outcome, RenameOutcome::Refused(_)) {
            ops.extend(self.cancel_rename());
        }
        (outcome, ops)
    }

    /// Makes the item at `path` current as soon as it is shown (now, if it is). Returns the
    /// changes of the rows.
    pub fn select_item(&mut self, source: SourceIndex, path: ItemPath) -> Vec<ModelOp> {
        let key = RowKey::Item(source, path);
        if self.rows.iter().any(|row| row.key == key) {
            self.pending = None;
            self.set_current(Some(key))
        } else {
            self.pending = Some(key);
            Vec::new()
        }
    }

    /// The row the actions act on: the one whose menu is open, else the current one.
    fn subject_index(&self) -> Option<usize> {
        self.menu_row().or(self.current_index)
    }

    fn subject_key(&self) -> Option<(SourceIndex, &ItemPath)> {
        match &self.rows.get(self.subject_index()?)?.key {
            RowKey::Item(source, path) => Some((*source, path)),
            _ => None,
        }
    }

    fn subject_item(&self) -> Option<(&Built, &ItemPath)> {
        let (source, path) = self.subject_key()?;
        Some((self.sources.get(source)?, path))
    }

    /// The rows that can be current, top to bottom.
    fn selectable(&self) -> impl Iterator<Item = usize> + '_ {
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.kind != RowKind::Placeholder)
            .map(|(i, _)| i)
    }

    fn set_expanded(&mut self, key: &RowKey, expanded: bool) -> Vec<ModelOp> {
        let RowKey::Item(source, path) = key else {
            return Vec::new();
        };
        let entry = (*source, path.clone());
        if self.needle.is_some() {
            if expanded {
                self.collapsed_in_filter.remove(&entry);
            } else {
                self.collapsed_in_filter.insert(entry);
            }
        } else if expanded {
            self.expanded.insert(entry);
        } else {
            self.expanded.remove(&entry);
        }
        self.rebuild()
    }

    /// Makes `key` the current row: the selection moves, so a row waiting to be selected is
    /// not waited for any longer, and an outline left from a menu goes. Returns the updates of
    /// the rows that gain or lose it.
    fn set_current(&mut self, key: Option<RowKey>) -> Vec<ModelOp> {
        self.pending = None;
        let before = self.current_index;
        let index = key
            .as_ref()
            .and_then(|key| self.rows.iter().position(|row| row.key == *key));
        self.current = key.filter(|_| index.is_some());
        self.current_index = index;
        if before == index {
            return Vec::new();
        }
        let mut ops = self.close_menu();
        ops.extend(
            [before, index]
                .into_iter()
                .flatten()
                .map(|row| ModelOp::Update {
                    first: row,
                    last: row,
                }),
        );
        ops
    }

    /// Builds the rows again and says how they changed. The current row stays on its item; if
    /// that went away, the row now in its place (or the one above, at the end) becomes current.
    fn rebuild(&mut self) -> Vec<ModelOp> {
        let rows = self.build_rows();
        let old = std::mem::replace(&mut self.rows, rows);
        let mut ops = rowdiff::diff(&old, &self.rows, |row| row.key.clone(), |a, b| a == b);
        let old_key = self.current.clone();

        if let Some(pending) = &self.pending
            && self.rows.iter().any(|row| row.key == *pending)
        {
            self.current = self.pending.take();
        }
        let before = self.current_index;
        let mut index = self
            .current
            .as_ref()
            .and_then(|key| self.rows.iter().position(|row| row.key == *key));
        if index.is_none()
            && let Some(before) = before
        {
            // The item went away (deleted, moved, filtered out): the row in its place.
            let below = (before..self.rows.len()).find(|&r| self.is_selectable(r));
            let above = (0..before.min(self.rows.len()))
                .rev()
                .find(|&r| self.is_selectable(r));
            index = below.or(above);
        }
        self.current = index.map(|row| self.rows[row].key.clone());
        self.current_index = index;
        if let Some(renaming) = &self.renaming
            && !self.rows.iter().any(|row| row.key == *renaming)
        {
            self.renaming = None;
        }
        if let Some(target) = &self.menu_target
            && !self.rows.iter().any(|row| row.key == *target)
        {
            self.menu_target = None;
        }
        // The row that was current and still is shown stops showing it; the row that is current
        // now shows it. Both are updated whenever the current row may have moved.
        let moved = before != index
            || index.is_some_and(|i| old.get(i).is_none_or(|r| r.key != self.rows[i].key));
        if moved {
            let was = old_key
                .as_ref()
                .and_then(|key| self.rows.iter().position(|row| row.key == *key))
                .filter(|&was| Some(was) != index);
            for row in was.into_iter().chain(index) {
                ops.push(ModelOp::Update {
                    first: row,
                    last: row,
                });
            }
        }
        ops
    }

    fn is_selectable(&self, row: usize) -> bool {
        self.rows
            .get(row)
            .is_some_and(|row| row.kind != RowKind::Placeholder)
    }

    fn build_rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        if let Some(why) = &self.no_source {
            rows.push(placeholder(RowKey::Notice, 0, 1, why.clone()));
            return rows;
        }
        for (index, built) in self.sources.iter().enumerate() {
            let mut items = Vec::new();
            self.walk(index, built, &ItemPath::root(), false, &mut items);
            if self.needle.is_some() && items.is_empty() {
                continue;
            }
            rows.push(section_row(index, &built.snapshot));
            if items.is_empty() {
                let text = match &built.snapshot.availability {
                    Availability::Offline(reason) => reason.to_string(),
                    Availability::Reading => "Reading the folder\u{2026}".to_owned(),
                    Availability::Writable | Availability::ReadOnly => {
                        "No connections yet".to_owned()
                    }
                };
                rows.push(placeholder(RowKey::Placeholder(index), 0, 2, text));
            }
            rows.extend(items);
        }
        if rows.is_empty() && self.needle.is_some() {
            let text = format!(
                "No connections match \u{201c}{}\u{201d}",
                self.filter.trim()
            );
            rows.push(placeholder(RowKey::Notice, 0, 1, text));
        }
        rows
    }

    /// Appends the visible rows under `parent`; returns nothing, `out` grows. `shown_whole`:
    /// a folder above matched the filter, so everything under it is shown.
    fn walk(
        &self,
        source: SourceIndex,
        built: &Built,
        parent: &ItemPath,
        shown_whole: bool,
        out: &mut Vec<Row>,
    ) {
        let filtering = self.needle.is_some() && !shown_whole;
        for child in built.children(parent) {
            match *child {
                Child::Connection(i) => {
                    let connection = &built.snapshot.connections[i];
                    if filtering && !self.matches_connection(connection) {
                        continue;
                    }
                    out.push(connection_row(source, connection));
                }
                Child::Folder(i) => {
                    let folder = &built.snapshot.folders[i];
                    let entry = (source, folder.path.clone());
                    if self.needle.is_none() {
                        let has_children = !built.children(&folder.path).is_empty();
                        let expanded = has_children && self.expanded.contains(&entry);
                        out.push(folder_row(source, folder, has_children, expanded));
                        if expanded {
                            self.walk(source, built, &folder.path, false, out);
                        }
                        continue;
                    }
                    let whole = shown_whole || self.matches_folder(folder);
                    let mut inner = Vec::new();
                    self.walk(source, built, &folder.path, whole, &mut inner);
                    if !whole && inner.is_empty() {
                        continue;
                    }
                    let has_children = !inner.is_empty();
                    let expanded = has_children && !self.collapsed_in_filter.contains(&entry);
                    out.push(folder_row(source, folder, has_children, expanded));
                    if expanded {
                        out.append(&mut inner);
                    }
                }
            }
        }
    }

    fn matches_connection(&self, connection: &ConnectionNode) -> bool {
        self.needle.as_deref().is_none_or(|needle| {
            connection.name.to_lowercase().contains(needle)
                || connection.address.to_lowercase().contains(needle)
        })
    }

    fn matches_folder(&self, folder: &FolderNode) -> bool {
        self.needle
            .as_deref()
            .is_none_or(|needle| folder.name.to_lowercase().contains(needle))
    }
}

/// The protocol badge (DESIGN `badge` style).
#[must_use]
pub fn badge(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Ssh => "SSH",
        Protocol::Rdp => "RDP",
        Protocol::Vnc => "VNC",
    }
}

/// Indent steps and screen-reader level of an item at `path` (depth 1 is directly in the
/// source).
fn depth_of(path: &ItemPath) -> (u32, u32) {
    let depth = u32::try_from(path.depth()).unwrap_or(u32::MAX);
    (depth.saturating_sub(1), depth.saturating_add(1))
}

fn section_row(index: SourceIndex, snapshot: &SourceSnapshot) -> Row {
    let (detail, description, warning, locked) = match &snapshot.availability {
        Availability::Reading => (String::new(), String::new(), false, false),
        Availability::Writable => {
            let kind = snapshot.kind.describe();
            (kind.to_owned(), kind.to_owned(), false, false)
        }
        Availability::ReadOnly => {
            let kind = snapshot.kind.describe();
            (
                format!("{kind} \u{b7} read-only"),
                format!("{kind}, read-only"),
                false,
                true,
            )
        }
        Availability::Offline(_) => (
            "Offline \u{b7} read-only".to_owned(),
            "Offline, read-only".to_owned(),
            true,
            true,
        ),
    };
    Row {
        key: RowKey::Section(index),
        kind: RowKind::Section,
        indent: 0,
        level: 1,
        name: snapshot.name.clone(),
        badge: "",
        // A source's heading always shows what is in it; it is not collapsed (DESIGN
        // `main.png` draws no chevron on it). Screen readers get no expanded state for what
        // cannot be collapsed (WAI-ARIA: `aria-expanded` only on nodes that can be).
        expandable: false,
        expanded: false,
        detail,
        warning,
        locked,
        description,
        mark: Mark::None,
    }
}

fn folder_row(source: SourceIndex, folder: &FolderNode, expandable: bool, expanded: bool) -> Row {
    let (indent, level) = depth_of(&folder.path);
    Row {
        key: RowKey::Item(source, folder.path.clone()),
        kind: RowKind::Folder,
        indent,
        level,
        name: folder.name.clone(),
        badge: "",
        expandable,
        expanded,
        detail: String::new(),
        warning: false,
        locked: false,
        description: if expandable {
            "Folder".to_owned()
        } else {
            "Empty folder".to_owned()
        },
        mark: Mark::None,
    }
}

fn connection_row(source: SourceIndex, connection: &ConnectionNode) -> Row {
    let (indent, level) = depth_of(&connection.path);
    let badge = badge(connection.protocol);
    // Sessions come with M3; until then no connection has a status mark.
    let mark = Mark::None;
    let description = format!("{badge} connection");
    Row {
        key: RowKey::Item(source, connection.path.clone()),
        kind: RowKind::Connection,
        indent,
        level,
        name: connection.name.clone(),
        badge,
        expandable: false,
        expanded: false,
        detail: String::new(),
        warning: false,
        locked: false,
        description,
        mark,
    }
}

fn placeholder(key: RowKey, indent: u32, level: u32, text: String) -> Row {
    Row {
        key,
        kind: RowKind::Placeholder,
        indent,
        level,
        name: text,
        badge: "",
        expandable: false,
        expanded: false,
        detail: String::new(),
        warning: false,
        locked: false,
        description: String::new(),
        mark: Mark::None,
    }
}

#[cfg(test)]
mod tests;
