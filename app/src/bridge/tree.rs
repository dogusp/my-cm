//! `Tree`: the QML singleton of the connection pane. A list model of the visible rows of the
//! connection tree ([`TreeState`]), with properties for the current row, what it allows and the
//! in-window message, and invokables that turn the pane's input into calls on the state and
//! requests to the sources' tasks (`crate::library`).
//!
//! Rows change only through Qt's begin/end pairs, as [`TreeState`] reports them
//! ([`ModelOp`]); the model is never reset for a change, so the list keeps its scroll position
//! and delegates.

use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::{
    QByteArray, QHash, QHashPair_i32_QByteArray, QList, QModelIndex, QString, QVariant,
};

use crate::bridge::qtglue;
use crate::library::{Client, Event, Outcome, Request};
use crate::view::keys::{self, Command, Press};
use crate::view::message::{Effects, Message, Messages, isolate};
use crate::view::rowdiff::ModelOp;
use crate::view::tree::{RenameOutcome, Row, TreeState};

/// The QObject declaration (generated into C++ and Rust by cxx-qt).
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++Qt" {
        include!(<QtCore/QAbstractListModel>);
        /// Qt's list model.
        #[qobject]
        type QAbstractListModel;
    }

    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        /// Qt's string.
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qvariant.h");
        /// Qt's variant.
        type QVariant = cxx_qt_lib::QVariant;
        include!("cxx-qt-lib/qmodelindex.h");
        /// Qt's model index.
        type QModelIndex = cxx_qt_lib::QModelIndex;
        include!("cxx-qt-lib/qhash.h");
        /// The role names.
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;
        include!("cxx-qt-lib/qlist.h");
        /// A list of roles.
        type QList_i32 = cxx_qt_lib::QList<i32>;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        /// The connection tree for the QML side. Every property is read-only there.
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(i32, current_row, READ, NOTIFY)]
        #[qproperty(i32, renaming_row, READ, NOTIFY)]
        #[qproperty(QString, filter_text, READ, NOTIFY)]
        #[qproperty(bool, has_connections, READ, NOTIFY)]
        #[qproperty(i32, menu_kind, READ, NOTIFY)]
        #[qproperty(bool, can_open, READ, NOTIFY)]
        #[qproperty(bool, can_edit, READ, NOTIFY)]
        #[qproperty(bool, can_duplicate, READ, NOTIFY)]
        #[qproperty(bool, can_rename, READ, NOTIFY)]
        #[qproperty(bool, can_copy_address, READ, NOTIFY)]
        #[qproperty(bool, can_move, READ, NOTIFY)]
        #[qproperty(bool, can_delete, READ, NOTIFY)]
        #[qproperty(bool, message_shown, READ, NOTIFY)]
        #[qproperty(QString, message_text, READ, NOTIFY)]
        #[qproperty(bool, message_undo, READ, NOTIFY)]
        #[qproperty(bool, message_failure, READ, NOTIFY)]
        type Tree = super::TreeRust;

        /// The pane should open the current row's context menu (Shift+F10, the Menu key).
        #[qsignal]
        fn menu_requested(self: Pin<&mut Tree>);

        /// The pane should move the keyboard focus to the filter field (Ctrl+F, or Escape in
        /// the list while it filters).
        #[qsignal]
        fn filter_requested(self: Pin<&mut Tree>);

        /// A key while the list has the focus: Qt's key code, modifiers and text, whether it
        /// repeats (held down), and how many rows the list shows. Returns whether the list took
        /// it.
        #[qinvokable]
        fn key(
            self: Pin<&mut Tree>,
            key: i32,
            modifiers: i32,
            text: &QString,
            auto_repeat: bool,
            page: i32,
        ) -> bool;

        /// The list got the keyboard focus.
        #[qinvokable]
        fn focus_entered(self: Pin<&mut Tree>);

        /// A click on a row.
        #[qinvokable]
        fn select(self: Pin<&mut Tree>, row: i32);

        /// A click on a folder's chevron.
        #[qinvokable]
        fn toggle(self: Pin<&mut Tree>, row: i32);

        /// A double click on a row.
        #[qinvokable]
        fn activate(self: Pin<&mut Tree>, row: i32);

        /// A right click on a row. Returns whether it has a menu to open.
        #[qinvokable]
        fn open_menu(self: Pin<&mut Tree>, row: i32) -> bool;

        /// The context menu closed.
        #[qinvokable]
        fn close_menu(self: Pin<&mut Tree>);

        /// The filter field's text changed.
        #[qinvokable]
        fn set_filter(self: Pin<&mut Tree>, text: &QString);

        /// Rename (the menu item; F2 comes through `key`).
        #[qinvokable]
        fn begin_rename(self: Pin<&mut Tree>);

        /// Enter in the rename field. Returns whether the field closes (a name that cannot be
        /// used keeps it open, and the message says why).
        #[qinvokable]
        fn finish_rename(self: Pin<&mut Tree>, text: &QString) -> bool;

        /// Escape in the rename field.
        #[qinvokable]
        fn cancel_rename(self: Pin<&mut Tree>);

        /// The rename field lost the focus some other way (a click elsewhere): what it holds is
        /// saved, or dropped if it cannot be a name (the message says why).
        #[qinvokable]
        fn rename_left(self: Pin<&mut Tree>, text: &QString);

        /// Delete (the menu item).
        #[qinvokable]
        fn delete_current(self: Pin<&mut Tree>);

        /// Duplicate (the menu item).
        #[qinvokable]
        fn duplicate_current(self: Pin<&mut Tree>);

        /// Copy the address (the menu item).
        #[qinvokable]
        fn copy_address(self: Pin<&mut Tree>);

        /// The message's Undo button.
        #[qinvokable]
        fn undo(self: Pin<&mut Tree>);

        /// The message's close button.
        #[qinvokable]
        fn dismiss_message(self: Pin<&mut Tree>);

        /// The pointer or the keyboard focus came into the message, or left it.
        #[qinvokable]
        fn hold_message(self: Pin<&mut Tree>, held: bool);

        /// The window came to the front: sources are read again (ARCHITECTURE section 3.1).
        #[qinvokable]
        fn window_activated(self: Pin<&mut Tree>);
    }

    unsafe extern "RustQt" {
        /// Qt's: rows `first` to `last` are about to be inserted.
        #[inherit]
        #[cxx_name = "beginInsertRows"]
        fn begin_insert_rows(self: Pin<&mut Tree>, parent: &QModelIndex, first: i32, last: i32);
        /// Qt's: the rows are inserted.
        #[inherit]
        #[cxx_name = "endInsertRows"]
        fn end_insert_rows(self: Pin<&mut Tree>);
        /// Qt's: rows `first` to `last` are about to be removed.
        #[inherit]
        #[cxx_name = "beginRemoveRows"]
        fn begin_remove_rows(self: Pin<&mut Tree>, parent: &QModelIndex, first: i32, last: i32);
        /// Qt's: the rows are removed.
        #[inherit]
        #[cxx_name = "endRemoveRows"]
        fn end_remove_rows(self: Pin<&mut Tree>);
        /// Qt's index of a row and column.
        #[inherit]
        #[cxx_name = "index"]
        fn model_index(self: &Tree, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex;

        /// Qt's signal that rows show something else.
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut Tree>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QList_i32,
        );
    }

    extern "RustQt" {
        #[cxx_override]
        #[cxx_name = "data"]
        fn data(self: &Tree, index: &QModelIndex, role: i32) -> QVariant;

        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &Tree, parent: &QModelIndex) -> i32;

        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &Tree) -> QHash_i32_QByteArray;
    }

    impl cxx_qt::Initialize for Tree {}
    impl cxx_qt::Threading for Tree {}
}

/// The roles of a row (`Qt::UserRole` is 256), with the names QML reads them by.
const ROLES: &[(i32, &str)] = &[
    (ROLE_NAME, "name"),
    (ROLE_KIND, "kind"),
    (ROLE_INDENT, "indent"),
    (ROLE_LEVEL, "treeLevel"),
    (ROLE_BADGE, "badge"),
    (ROLE_EXPANDABLE, "expandable"),
    (ROLE_EXPANDED, "expanded"),
    (ROLE_DETAIL, "detail"),
    (ROLE_WARNING, "warning"),
    (ROLE_LOCKED, "locked"),
    (ROLE_DESCRIPTION, "description"),
    (ROLE_MARK, "mark"),
    (ROLE_SELECTED, "selected"),
    (ROLE_RENAMING, "renaming"),
    (ROLE_MENU_TARGET, "menuTarget"),
    (ROLE_MARK_NAME, "markName"),
];
const ROLE_NAME: i32 = 256;
const ROLE_KIND: i32 = 257;
const ROLE_INDENT: i32 = 258;
const ROLE_LEVEL: i32 = 259;
const ROLE_BADGE: i32 = 260;
const ROLE_EXPANDABLE: i32 = 261;
const ROLE_EXPANDED: i32 = 262;
const ROLE_DETAIL: i32 = 263;
const ROLE_WARNING: i32 = 264;
const ROLE_LOCKED: i32 = 265;
const ROLE_DESCRIPTION: i32 = 266;
const ROLE_MARK: i32 = 267;
const ROLE_SELECTED: i32 = 268;
const ROLE_RENAMING: i32 = 269;
const ROLE_MENU_TARGET: i32 = 270;
const ROLE_MARK_NAME: i32 = 271;

/// The `Tree` the QML engine created last, for the core's threads (the program has one; the
/// QML tests create one per test file, and the latest is the live one).
static TREE_THREAD: Mutex<Option<CxxQtThread<qobject::Tree>>> = Mutex::new(None);

/// The handle through which the core's threads reach the `Tree`, once QML has created it.
#[must_use]
pub fn tree_thread() -> Option<CxxQtThread<qobject::Tree>> {
    TREE_THREAD
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

impl cxx_qt::Initialize for qobject::Tree {
    fn initialize(self: Pin<&mut Self>) {
        *TREE_THREAD.lock().unwrap_or_else(PoisonError::into_inner) = Some(self.qt_thread());
    }
}

/// The Rust side of `Tree`.
pub struct TreeRust {
    state: TreeState,
    /// The rows as Qt has been told about them; equal to `state.rows()` between calls.
    shown: Vec<Row>,
    messages: Messages,
    /// The sources' tasks; `None` until the program (or a test) attaches them.
    client: Option<Client>,
    current_row: i32,
    renaming_row: i32,
    filter_text: QString,
    has_connections: bool,
    menu_kind: i32,
    can_open: bool,
    can_edit: bool,
    can_duplicate: bool,
    can_rename: bool,
    can_copy_address: bool,
    can_move: bool,
    can_delete: bool,
    message_shown: bool,
    message_text: QString,
    message_undo: bool,
    message_failure: bool,
}

impl Default for TreeRust {
    fn default() -> Self {
        Self {
            state: TreeState::new(),
            shown: Vec::new(),
            messages: Messages::new(),
            client: None,
            current_row: -1,
            renaming_row: -1,
            filter_text: QString::default(),
            has_connections: false,
            menu_kind: 0,
            can_open: false,
            can_edit: false,
            can_duplicate: false,
            can_rename: false,
            can_copy_address: false,
            can_move: false,
            can_delete: false,
            message_shown: false,
            message_text: QString::default(),
            message_undo: false,
            message_failure: false,
        }
    }
}

/// Row numbers are small; one past `i32::MAX` cannot happen in a list Qt can show.
fn to_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn to_row(value: i32) -> Option<usize> {
    usize::try_from(value).ok()
}

impl qobject::Tree {
    /// Gives the tree the sources' tasks; their events come through [`Self::handle_event`].
    pub fn attach(self: Pin<&mut Self>, client: Client) {
        self.rust_mut().get_mut().client = Some(client);
    }

    /// There is no source to show, and this says why.
    pub fn set_no_source(self: Pin<&mut Self>, why: String) {
        self.change(|state| state.set_no_source(why));
    }

    /// Sets the sources, as known before they are read.
    pub fn set_sources(self: Pin<&mut Self>, sources: Vec<crate::view::snapshot::SourceSnapshot>) {
        self.change(|state| state.set_sources(sources));
    }

    /// An event from a source's task.
    pub fn handle_event(mut self: Pin<&mut Self>, event: Event) {
        match event {
            Event::Snapshot { source, snapshot } => {
                self.change(|state| state.update_source(source, snapshot));
            }
            Event::Outcome { source, outcome } => match outcome {
                Outcome::Deleted { ticket, name, path } => {
                    self.as_mut()
                        .rust_mut()
                        .get_mut()
                        .state
                        .delete_ended(source, &path);
                    let effects = self
                        .as_mut()
                        .rust_mut()
                        .get_mut()
                        .messages
                        .deleted(&name, ticket);
                    self.as_mut().carry_out(effects);
                    self.sync();
                }
                Outcome::UndoFailed {
                    ticket,
                    name,
                    reason,
                } => {
                    let effects = self
                        .as_mut()
                        .rust_mut()
                        .get_mut()
                        .messages
                        .undo_failed(&name, &reason, ticket);
                    self.as_mut().carry_out(effects);
                    self.sync();
                }
                Outcome::Restored { path }
                | Outcome::Duplicated { path }
                | Outcome::Renamed { path } => {
                    self.change(|state| state.select_item(source, path));
                }
                Outcome::AlreadyDeleted { path } => {
                    self.as_mut()
                        .rust_mut()
                        .get_mut()
                        .state
                        .delete_ended(source, &path);
                }
                Outcome::NotDeleted { path, message } => {
                    self.as_mut()
                        .rust_mut()
                        .get_mut()
                        .state
                        .delete_ended(source, &path);
                    self.show_message(Message::plain(message, true));
                }
                Outcome::Failed { message } => {
                    self.show_message(Message::plain(message, true));
                }
            },
        }
    }

    /// Runs `change` on the state, tells Qt how the rows changed, then updates the properties.
    fn change(mut self: Pin<&mut Self>, change: impl FnOnce(&mut TreeState) -> Vec<ModelOp>) {
        let ops = change(&mut self.as_mut().rust_mut().get_mut().state);
        self.as_mut().apply(&ops);
        self.sync();
    }

    /// Brings Qt's rows to the state's, through begin/end pairs.
    fn apply(mut self: Pin<&mut Self>, ops: &[ModelOp]) {
        let root = QModelIndex::default();
        for op in ops {
            match *op {
                ModelOp::Remove { first, last } => {
                    self.as_mut()
                        .begin_remove_rows(&root, to_i32(first), to_i32(last));
                    self.as_mut().rust_mut().get_mut().shown.drain(first..=last);
                    self.as_mut().end_remove_rows();
                }
                ModelOp::Insert { first, last } => {
                    self.as_mut()
                        .begin_insert_rows(&root, to_i32(first), to_i32(last));
                    let rust = self.as_mut().rust_mut().get_mut();
                    let fresh = rust.state.rows()[first..=last].to_vec();
                    rust.shown.splice(first..first, fresh);
                    self.as_mut().end_insert_rows();
                }
                ModelOp::Update { first, last } => {
                    let rust = self.as_mut().rust_mut().get_mut();
                    for row in first..=last {
                        rust.shown[row] = rust.state.rows()[row].clone();
                    }
                    let top = self.model_index(to_i32(first), 0, &root);
                    let bottom = self.model_index(to_i32(last), 0, &root);
                    self.as_mut().data_changed(&top, &bottom, &QList::default());
                }
            }
        }
        debug_assert_eq!(self.rust().shown.len(), self.rust().state.rows().len());
    }

    /// Copies the state into the properties, telling QML about each one that changed.
    fn sync(mut self: Pin<&mut Self>) {
        let this = self.as_ref();
        let rust = this.rust();
        let state = &rust.state;
        let actions = state.actions();
        let current_row = state.current_row().map_or(-1, to_i32);
        let renaming_row = state.renaming_row().map_or(-1, to_i32);
        let filter_text = QString::from(state.filter());
        let has_connections = state.has_connections();
        let message = rust.messages.shown().cloned();
        let message_shown = message.is_some();
        let message_text = QString::from(message.as_ref().map_or("", |m| m.text.as_str()));
        let message_undo = message.as_ref().is_some_and(|m| !m.undo.is_empty());
        let message_failure = message.as_ref().is_some_and(|m| m.failure);

        macro_rules! update {
            ($field:ident, $value:expr, $notify:ident) => {
                if self.as_ref().rust().$field != $value {
                    self.as_mut().rust_mut().get_mut().$field = $value;
                    self.as_mut().$notify();
                }
            };
        }
        update!(current_row, current_row, current_row_changed);
        update!(renaming_row, renaming_row, renaming_row_changed);
        update!(filter_text, filter_text, filter_text_changed);
        update!(has_connections, has_connections, has_connections_changed);
        update!(menu_kind, actions.menu.code(), menu_kind_changed);
        update!(can_open, actions.open, can_open_changed);
        update!(can_edit, actions.edit, can_edit_changed);
        update!(can_duplicate, actions.duplicate, can_duplicate_changed);
        update!(can_rename, actions.rename, can_rename_changed);
        update!(
            can_copy_address,
            actions.copy_address,
            can_copy_address_changed
        );
        update!(can_move, actions.move_to, can_move_changed);
        update!(can_delete, actions.delete, can_delete_changed);
        update!(message_shown, message_shown, message_shown_changed);
        update!(message_text, message_text, message_text_changed);
        update!(message_undo, message_undo, message_undo_changed);
        update!(message_failure, message_failure, message_failure_changed);
    }

    fn show_message(mut self: Pin<&mut Self>, message: Message) {
        let effects = self.as_mut().rust_mut().get_mut().messages.show(message);
        self.as_mut().carry_out(effects);
        self.sync();
    }

    /// Does what a change of the message asks: make an Undo final, start a countdown.
    fn carry_out(self: Pin<&mut Self>, effects: Effects) {
        let Some(client) = self.rust().client.clone() else {
            return;
        };
        for ticket in effects.finish {
            client.send(ticket.source, Request::Finish(ticket.number));
        }
        if let Some(countdown) = effects.countdown {
            let thread = self.qt_thread();
            client.runtime().spawn(async move {
                tokio::time::sleep(countdown.after).await;
                // The window may be gone by then; nothing is left to do.
                let _ = thread.queue(move |tree| tree.message_expired(countdown.generation));
            });
        }
    }

    fn message_expired(mut self: Pin<&mut Self>, generation: u64) {
        let effects = self
            .as_mut()
            .rust_mut()
            .get_mut()
            .messages
            .expired(generation);
        self.as_mut().carry_out(effects);
        self.sync();
    }

    fn send(&self, source: usize, request: Request) {
        match &self.rust().client {
            Some(client) => {
                if !client.send(source, request) {
                    tracing::warn!("a source's task is not running; the request is dropped");
                }
            }
            None => tracing::warn!("no sources are attached; the request is dropped"),
        }
    }

    fn key(
        mut self: Pin<&mut Self>,
        key: i32,
        modifiers: i32,
        text: &QString,
        auto_repeat: bool,
        page: i32,
    ) -> bool {
        let text = String::from(text);
        let page = to_row(page).unwrap_or(1).max(1);
        let press = Press {
            key,
            modifiers,
            text: &text,
            auto_repeat,
        };
        let typing_ahead = self.rust().state.typing_ahead(Instant::now());
        let Some(command) = keys::command_for(press, page, typing_ahead) else {
            return false;
        };
        match command {
            Command::Step(step) => self.change(|state| state.step(step)),
            Command::Left => self.change(TreeState::left),
            Command::Right => self.change(TreeState::right),
            Command::Activate => {
                let Some(row) = self.rust().state.current_row() else {
                    return true;
                };
                self.activate(to_i32(row));
            }
            // The editor is not built yet: the key is the list's, and does nothing.
            Command::Edit => {}
            Command::Rename => self.begin_rename(),
            Command::Delete => self.delete_current(),
            Command::Undo => {
                if self
                    .rust()
                    .messages
                    .shown()
                    .is_some_and(|m| !m.undo.is_empty())
                {
                    self.undo();
                }
            }
            Command::Ignore => {}
            Command::Duplicate => self.duplicate_current(),
            Command::Menu => {
                let mut open = false;
                self.as_mut().change(|state| {
                    let (opened, ops) = state.open_menu(None);
                    open = opened;
                    ops
                });
                if open {
                    self.menu_requested();
                }
            }
            Command::Filter => self.filter_requested(),
            Command::Escape => {
                if self.rust().state.filter().is_empty() {
                    return false;
                }
                self.filter_requested();
            }
            Command::TypeAhead(text) => {
                let now = Instant::now();
                self.change(|state| state.type_ahead(&text, now));
            }
        }
        true
    }

    fn focus_entered(self: Pin<&mut Self>) {
        self.change(TreeState::focus_entered);
    }

    fn select(self: Pin<&mut Self>, row: i32) {
        let Some(row) = to_row(row) else {
            return;
        };
        self.change(|state| state.select(row));
    }

    fn toggle(self: Pin<&mut Self>, row: i32) {
        let Some(row) = to_row(row) else {
            return;
        };
        self.change(|state| state.toggle(row));
    }

    fn activate(self: Pin<&mut Self>, row: i32) {
        // A folder opens and closes; a connection opens a session, which comes with M3.
        self.toggle(row);
    }

    fn open_menu(self: Pin<&mut Self>, row: i32) -> bool {
        let Some(row) = to_row(row) else {
            return false;
        };
        let mut open = false;
        self.change(|state| {
            let (opened, ops) = state.open_menu(Some(row));
            open = opened;
            ops
        });
        open
    }

    fn close_menu(self: Pin<&mut Self>) {
        self.change(TreeState::close_menu);
    }

    fn set_filter(self: Pin<&mut Self>, text: &QString) {
        let text = String::from(text);
        self.change(|state| state.set_filter(&text));
    }

    fn begin_rename(self: Pin<&mut Self>) {
        self.change(TreeState::begin_rename);
    }

    fn finish_rename(mut self: Pin<&mut Self>, text: &QString) -> bool {
        let text = String::from(text);
        let mut outcome = RenameOutcome::Unchanged;
        self.as_mut().change(|state| {
            let (result, ops) = state.finish_rename(&text);
            outcome = result;
            ops
        });
        match outcome {
            RenameOutcome::Unchanged => true,
            RenameOutcome::Save(request) => {
                self.send(request.source, Request::Rename(request));
                true
            }
            RenameOutcome::Refused(why) => {
                self.show_message(Message::plain(why, true));
                false
            }
        }
    }

    fn cancel_rename(self: Pin<&mut Self>) {
        self.change(TreeState::cancel_rename);
    }

    fn rename_left(mut self: Pin<&mut Self>, text: &QString) {
        let text = String::from(text);
        let mut outcome = RenameOutcome::Unchanged;
        self.as_mut().change(|state| {
            let (result, ops) = state.rename_left(&text);
            outcome = result;
            ops
        });
        match outcome {
            RenameOutcome::Unchanged => {}
            RenameOutcome::Save(request) => self.send(request.source, Request::Rename(request)),
            RenameOutcome::Refused(why) => {
                self.show_message(Message::plain(
                    format!("The name was not changed. {why}"),
                    true,
                ));
            }
        }
    }

    fn delete_current(mut self: Pin<&mut Self>) {
        let Some(request) = self.rust().state.delete_request() else {
            return;
        };
        self.as_mut()
            .rust_mut()
            .get_mut()
            .state
            .delete_started(&request);
        self.send(request.source, Request::Delete(request));
    }

    fn duplicate_current(self: Pin<&mut Self>) {
        if let Some(request) = self.rust().state.duplicate_request() {
            self.send(request.source, Request::Duplicate(request));
        }
    }

    fn copy_address(self: Pin<&mut Self>) {
        let Some((name, address)) = self.rust().state.current_address() else {
            return;
        };
        qtglue::ffi::set_clipboard_text(&address);
        self.show_message(Message::plain(
            format!("The address of {} was copied.", isolate(&name)),
            false,
        ));
    }

    fn undo(mut self: Pin<&mut Self>) {
        let tickets = self.as_mut().rust_mut().get_mut().messages.take_undo();
        for ticket in tickets {
            self.send(ticket.source, Request::Undo(ticket.number));
        }
        self.sync();
    }

    fn dismiss_message(mut self: Pin<&mut Self>) {
        let effects = self.as_mut().rust_mut().get_mut().messages.dismiss();
        self.as_mut().carry_out(effects);
        self.sync();
    }

    fn hold_message(mut self: Pin<&mut Self>, held: bool) {
        let effects = self.as_mut().rust_mut().get_mut().messages.hold(held);
        self.as_mut().carry_out(effects);
        self.sync();
    }

    /// Each source's task reads it again, unless it did in the last seconds (several
    /// activations in a row read a network share once; `library::REFRESH_COALESCE`).
    fn window_activated(self: Pin<&mut Self>) {
        if let Some(client) = &self.rust().client {
            client.send_all(&Request::Activated);
        }
    }

    fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Some(row) = to_row(index.row()).and_then(|i| self.rust().shown.get(i)) else {
            return QVariant::default();
        };
        let at = to_row(index.row());
        let string = |text: &str| QVariant::from(&QString::from(text));
        match role {
            ROLE_NAME => string(&row.name),
            ROLE_KIND => QVariant::from(&row.kind.code()),
            ROLE_INDENT => QVariant::from(&i32::try_from(row.indent).unwrap_or(i32::MAX)),
            ROLE_LEVEL => QVariant::from(&i32::try_from(row.level).unwrap_or(i32::MAX)),
            ROLE_BADGE => string(row.badge),
            ROLE_EXPANDABLE => QVariant::from(&row.expandable),
            ROLE_EXPANDED => QVariant::from(&row.expanded),
            ROLE_DETAIL => string(&row.detail),
            ROLE_WARNING => QVariant::from(&row.warning),
            ROLE_LOCKED => QVariant::from(&row.locked),
            ROLE_DESCRIPTION => string(&row.description),
            ROLE_MARK => QVariant::from(&row.mark.code()),
            ROLE_MARK_NAME => string(row.mark.words()),
            ROLE_SELECTED => QVariant::from(&(at == self.rust().state.current_row())),
            ROLE_RENAMING => QVariant::from(&(at == self.rust().state.renaming_row())),
            ROLE_MENU_TARGET => QVariant::from(&(at == self.rust().state.menu_row())),
            _ => QVariant::default(),
        }
    }

    fn row_count(&self, parent: &QModelIndex) -> i32 {
        if parent.is_valid() {
            return 0;
        }
        to_i32(self.rust().shown.len())
    }

    fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        for (role, name) in ROLES {
            roles.insert(*role, QByteArray::from(*name));
        }
        roles
    }
}
