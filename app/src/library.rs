//! The user's sources, read and kept up to date away from the interface thread (ARCHITECTURE
//! section 3.1).
//!
//! Each source has one task on the core's runtime that owns its [`Source`]: it reads the folder,
//! watches it ([`Watcher`]: inotify on a local file system, a timer on a network one), and does
//! the writes the tree asks for (delete with Undo, rename, duplicate), one at a time, each on a
//! blocking thread, since a source on a network share can block for as long as its server takes.
//! After every read and write the task hands a [`SourceSnapshot`] to the interface, which never
//! touches the files.
//!
//! A deleted item stays recoverable in its folder (`Source::delete_connection`) while the
//! interface offers Undo; when the offer ends, or my-cm closes, it is removed for good. A crash
//! leaves it to `Source::sweep_leftovers`, which runs when the source is first read.
//!
//! An Undo that was asked for is never turned into a final delete (decided 2026-12-22): if it
//! cannot be done now (the source went offline or read-only), the item stays held, Undo stays
//! offered, and it is tried again whenever the source is read and may be written. If my-cm
//! closes first, the item is kept under a name no sweep removes (`Source::keep_for_restore`);
//! if the source cannot be written at all then, the Undo is kept on this computer instead
//! ([`Kept`]), and the source is not swept until it is done. Both are done at the next start,
//! as soon as the source may be written.
//!
//! Watching falls back to polling when inotify fails (no watches left, no `/proc`); the
//! fallback sticks, and inotify is tried again only after [`INOTIFY_RETRY`], twice as long after
//! each failure up to [`INOTIFY_RETRY_MAX`], so a source never uses up the user's watches in a
//! loop.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use my_cm_model::{ConnectionId, Folder, Name};
use my_cm_sources::{
    Conflict, Deleted, Item, ItemPath, POLL_INTERVAL, Source, WatchMethod, Watcher, WriteError,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::view::message::{Ticket, isolate};

mod kept;
use crate::view::snapshot::SourceSnapshot;
use crate::view::tree::{DeleteRequest, DuplicateRequest, RenameRequest, RenameTarget};
pub use kept::{FILE_NAME as KEPT_FILE_NAME, Kept};

/// How long after inotify failed a source is polled before inotify is tried again.
pub const INOTIFY_RETRY: Duration = Duration::from_secs(5 * 60);

/// The longest wait between tries of inotify, after it failed again and again.
pub const INOTIFY_RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// An activation of the window within this time of the last read of a source does not read it
/// again (the window coming to the front several times in a row reads a network share once).
pub const REFRESH_COALESCE: Duration = Duration::from_secs(2);

/// The name of the default source in the tree (DESIGN `main.png`).
pub const DEFAULT_SOURCE_NAME: &str = "My connections";

/// What the tree says when there is no folder for the default source.
pub const NO_DATA_FOLDER: &str = "my-cm cannot find a folder for its connections: set HOME (or \
     XDG_DATA_HOME) to a full path and start it again.";

/// A source to read.
#[derive(Clone, Debug)]
pub struct SourceConfig {
    /// The name the tree shows ("My connections").
    pub name: String,
    /// Its folder.
    pub root: PathBuf,
    /// Whether this is the default source, whose folder is made at first start
    /// (`my_cm_sources::create_default_source`).
    pub default: bool,
}

/// What a source's task tells the interface.
#[derive(Clone, Debug)]
pub enum Event {
    /// The source as read now.
    Snapshot {
        /// Which source.
        source: usize,
        /// What it holds.
        snapshot: SourceSnapshot,
    },
    /// A request was done, or failed. Sent before the snapshot that shows its result.
    Outcome {
        /// Which source.
        source: usize,
        /// What happened.
        outcome: Outcome,
    },
}

/// What became of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Deleted, recoverably: [`Request::Undo`] brings it back, [`Request::Finish`] ends that.
    Deleted {
        /// What undoes it.
        ticket: Ticket,
        /// Its name, for the message.
        name: String,
        /// Where it was.
        path: ItemPath,
    },
    /// A delete asked for again was not needed: the item is already deleted, with its Undo
    /// offered.
    AlreadyDeleted {
        /// What was to be deleted.
        path: ItemPath,
    },
    /// A delete was not done; the message says why.
    NotDeleted {
        /// What was to be deleted.
        path: ItemPath,
        /// What happened and what to do.
        message: String,
    },
    /// An Undo could not be done now. The item is still held: Undo with the same ticket tries
    /// again, and it is tried again by itself whenever the source can be written.
    UndoFailed {
        /// What Undo still undoes.
        ticket: Ticket,
        /// Its name, for the message.
        name: String,
        /// Why, in words.
        reason: String,
    },
    /// A delete was undone.
    Restored {
        /// Where the item is again.
        path: ItemPath,
    },
    /// A copy of a connection was saved.
    Duplicated {
        /// Where.
        path: ItemPath,
    },
    /// A connection or folder was renamed.
    Renamed {
        /// Where it is now (its file or directory follows its name).
        path: ItemPath,
    },
    /// Nothing was changed, and this says why, in words for the in-window message.
    Failed {
        /// What happened and what to do.
        message: String,
    },
}

/// What the interface asks a source's task to do.
#[derive(Clone, Debug)]
pub enum Request {
    /// Delete a connection or a folder, recoverably.
    Delete(DeleteRequest),
    /// Save a copy of a connection next to it.
    Duplicate(DuplicateRequest),
    /// Rename a connection or a folder.
    Rename(RenameRequest),
    /// Bring a deleted item back.
    Undo(u64),
    /// Remove a deleted item for good: its Undo is no longer offered. Ignored for an item
    /// whose Undo was asked for.
    Finish(u64),
    /// Read the folder again now.
    Refresh,
    /// The window came to the front: read the folder again, unless it was read in the last
    /// seconds ([`REFRESH_COALESCE`]; several activations in a row read a network share once).
    Activated,
}

/// Where a task's events go. Returns `false` once nobody listens any more.
pub type Sink = Arc<dyn Fn(Event) -> bool + Send + Sync>;

/// How the interface reaches the sources' tasks; cheap to clone.
#[derive(Clone, Debug)]
pub struct Client {
    senders: Vec<mpsc::UnboundedSender<Message>>,
    runtime: tokio::runtime::Handle,
}

impl Client {
    /// Sends `request` to the task of `source`. Returns `false` if there is no such source, or
    /// its task has ended.
    pub fn send(&self, source: usize, request: Request) -> bool {
        self.senders
            .get(source)
            .is_some_and(|sender| sender.send(Message::Request(request)).is_ok())
    }

    /// Sends `request` to every source's task.
    pub fn send_all(&self, request: &Request) {
        for sender in &self.senders {
            // A task that ended has nothing to do.
            let _ = sender.send(Message::Request(request.clone()));
        }
    }

    /// The runtime the tasks run on, for the interface's own timers.
    #[must_use]
    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.runtime
    }
}

/// The running tasks.
#[derive(Debug)]
pub struct Library {
    client: Client,
    tasks: Vec<JoinHandle<()>>,
}

/// What goes to a task.
#[derive(Debug)]
enum Message {
    Request(Request),
    /// Make every deleted item final and end.
    Shutdown,
}

impl Library {
    /// Starts one task per source on `runtime`; each reads its source and sends its first
    /// snapshot to `sink` as soon as it can.
    #[must_use]
    pub fn start(
        runtime: &tokio::runtime::Handle,
        sources: Vec<SourceConfig>,
        kept: Option<Kept>,
        sink: Sink,
    ) -> Self {
        let mut senders = Vec::with_capacity(sources.len());
        let mut tasks = Vec::with_capacity(sources.len());
        for (index, config) in sources.into_iter().enumerate() {
            let (sender, receiver) = mpsc::unbounded_channel();
            senders.push(sender);
            tasks.push(runtime.spawn(run(index, config, sink.clone(), kept.clone(), receiver)));
        }
        Self {
            client: Client {
                senders,
                runtime: runtime.clone(),
            },
            tasks,
        }
    }

    /// The handle the interface sends requests through.
    #[must_use]
    pub fn client(&self) -> Client {
        self.client.clone()
    }

    /// Brings back the deleted items whose Undo was asked for (or keeps them to be brought back
    /// at the next start), makes every other deleted item final, and ends the tasks, waiting at
    /// most `grace` for them. Returns whether they all ended in time.
    pub async fn shutdown(self, grace: Duration) -> bool {
        for sender in &self.client.senders {
            let _ = sender.send(Message::Shutdown);
        }
        let all = async {
            for task in self.tasks {
                if let Err(error) = task.await {
                    tracing::warn!("a source's task ended badly: {error}");
                }
            }
        };
        tokio::time::timeout(grace, all).await.is_ok()
    }
}

/// One source's task.
struct Task {
    index: usize,
    config: SourceConfig,
    sink: Sink,
    /// `None` only while a blocking call holds it.
    source: Option<Source>,
    /// Undos asked for and not done yet, kept on this computer so a crash, a kill or a power
    /// loss cannot lose them.
    kept: Option<Kept>,
    /// Whether the Undos left from the last run were done and old leftovers swept.
    recovered: bool,
    /// The file of kept Undos could not be read (said once; nothing is swept meanwhile).
    kept_unreadable: bool,
    watcher: Option<Watcher>,
    /// Since when inotify failed and the source is polled instead.
    fallback: Option<Fallback>,
    /// Deleted items while their Undo is offered, by ticket number.
    pending: HashMap<u64, Pending>,
    next_ticket: u64,
    /// The last snapshot sent, so an unchanged refresh sends nothing.
    last: Option<SourceSnapshot>,
    /// When the source was last read.
    last_refresh: Option<Instant>,
    /// Nobody listens any more.
    closed: bool,
}

/// A deleted item held while its Undo is offered.
struct Pending {
    deleted: Deleted,
    /// Its name, for the messages.
    name: String,
    /// The version (a connection's) or the contents (a folder's) the delete was asked over.
    shown: (
        Option<my_cm_sources::Revision>,
        crate::view::snapshot::Contents,
    ),
    /// Undo was asked for: it is brought back, never made final.
    undo_wanted: bool,
    /// The Undo as kept on this computer, once it was asked for and written there.
    kept: Option<kept::Entry>,
}

/// Why an Undo was not done.
enum UndoError {
    /// The item is not there any more (someone else removed it); its name.
    Gone(String),
    /// Not now (the source is offline or read-only…); why, in words. It is tried again.
    NotNow(String),
}

/// Polling in place of inotify, after inotify failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fallback {
    /// When inotify failed last.
    since: Instant,
    /// How long after that it is tried again.
    retry_after: Duration,
}

impl Fallback {
    /// Inotify failed at `now`. Returns the fallback after it, and whether this is the first
    /// failure (which is worth a warning; the others are not).
    fn failed(previous: Option<Self>, now: Instant) -> (Self, bool) {
        match previous {
            None => (
                Self {
                    since: now,
                    retry_after: INOTIFY_RETRY,
                },
                true,
            ),
            Some(previous) => (
                Self {
                    since: now,
                    retry_after: previous
                        .retry_after
                        .saturating_mul(2)
                        .min(INOTIFY_RETRY_MAX),
                },
                false,
            ),
        }
    }

    /// How the source is watched at `now`, given how its file system is best watched.
    fn method(fallback: Option<Self>, wanted: WatchMethod, now: Instant) -> WatchMethod {
        match (wanted, fallback) {
            (WatchMethod::Inotify, Some(fallback))
                if now.saturating_duration_since(fallback.since) < fallback.retry_after =>
            {
                WatchMethod::Poll(POLL_INTERVAL)
            }
            _ => wanted,
        }
    }
}

async fn run(
    index: usize,
    config: SourceConfig,
    sink: Sink,
    kept: Option<Kept>,
    mut receiver: mpsc::UnboundedReceiver<Message>,
) {
    let root = config.root.clone();
    let default = config.default;
    let source = tokio::task::spawn_blocking(move || {
        if default && let Err(error) = my_cm_sources::create_default_source(&root) {
            // The source then reads as offline, and the tree says why.
            tracing::warn!("my-cm could not make its connections folder: {error}");
        }
        Source::open(root)
    })
    .await;
    let source = match source {
        Ok(source) => source,
        Err(error) => {
            tracing::error!("a source could not be read: {error}");
            return;
        }
    };
    let mut task = Task {
        index,
        config,
        sink,
        source: Some(source),
        kept,
        recovered: false,
        kept_unreadable: false,
        watcher: None,
        fallback: None,
        pending: HashMap::new(),
        next_ticket: 1,
        last: None,
        last_refresh: None,
        closed: false,
    };
    task.recover().await;
    task.publish();
    task.rewatch().await;

    while !task.closed {
        // `Watcher::changed` is cancel-safe: a request that comes in while a burst of changes
        // is gathered loses none of them.
        let message = if let Some(watcher) = task.watcher.as_mut() {
            tokio::select! {
                message = receiver.recv() => message,
                notice = watcher.changed() => {
                    match notice {
                        Ok(notice) => tracing::trace!(?notice, "a source changed"),
                        Err(error) => task.watch_failed(&error),
                    }
                    task.refresh().await;
                    continue;
                }
            }
        } else {
            receiver.recv().await
        };
        match message {
            Some(Message::Request(request)) => task.handle(request).await,
            Some(Message::Shutdown) | None => break,
        }
    }
    task.finish_all().await;
}

impl Task {
    /// Runs `call` on the source on a blocking thread.
    async fn blocking<T: Send + 'static>(
        &mut self,
        call: impl FnOnce(&mut Source) -> T + Send + 'static,
    ) -> Option<T> {
        let mut source = self.source.take()?;
        let root = self.config.root.clone();
        match tokio::task::spawn_blocking(move || {
            let result = call(&mut source);
            (source, result)
        })
        .await
        {
            Ok((source, result)) => {
                self.source = Some(source);
                Some(result)
            }
            Err(error) => {
                // Library code does not panic; if it ever did, the source is read afresh.
                tracing::error!("a source call failed: {error}");
                self.source = tokio::task::spawn_blocking(move || Source::open(root))
                    .await
                    .ok();
                None
            }
        }
    }

    /// Sends the source as it is now, unless it is what was sent last.
    fn publish(&mut self) {
        let Some(source) = &self.source else {
            return;
        };
        let snapshot = SourceSnapshot::of(self.config.name.clone(), source);
        if self.last.as_ref() == Some(&snapshot) {
            return;
        }
        self.last = Some(snapshot.clone());
        self.send(Event::Snapshot {
            source: self.index,
            snapshot,
        });
    }

    fn send(&mut self, event: Event) {
        if !(self.sink)(event) {
            self.closed = true;
        }
    }

    fn outcome(&mut self, outcome: Outcome) {
        self.send(Event::Outcome {
            source: self.index,
            outcome,
        });
    }

    async fn refresh(&mut self) {
        self.last_refresh = Some(Instant::now());
        let _ = self.blocking(Source::refresh).await;
        self.publish();
        self.retry_undos().await;
        self.rewatch().await;
    }

    /// Inotify failed: the source is polled, and inotify is tried again later.
    fn watch_failed(&mut self, error: &dyn std::fmt::Display) {
        let (fallback, first) = Fallback::failed(self.fallback, Instant::now());
        self.fallback = Some(fallback);
        if first {
            tracing::warn!(
                "a source cannot be watched, it is polled instead (inotify is tried again in \
                 {} minutes): {error}",
                fallback.retry_after.as_secs() / 60
            );
        } else {
            tracing::debug!("inotify failed again for a source, it stays polled: {error}");
        }
        self.watcher = poll_watcher(&self.config.root);
    }

    /// Watches the source's folders as they are now; a new folder is read once more after its
    /// watch is set, as something may have been written into it before.
    async fn rewatch(&mut self) {
        let Some(source) = &self.source else {
            return;
        };
        let method = Fallback::method(
            self.fallback,
            source.filesystem().watch_method(),
            Instant::now(),
        );
        let dirs = source.directories().to_vec();
        if self.watcher.as_ref().is_none_or(|w| w.method() != method) {
            match Watcher::new(&self.config.root, method) {
                Ok(watcher) => self.watcher = Some(watcher),
                Err(error) => {
                    self.watch_failed(&error);
                    return;
                }
            }
        }
        let Some(watcher) = self.watcher.as_mut() else {
            return;
        };
        match watcher.watch(&dirs) {
            Ok(added) => {
                if method == WatchMethod::Inotify && self.fallback.take().is_some() {
                    tracing::info!("a source is watched with inotify again");
                }
                if added {
                    let _ = self.blocking(Source::refresh).await;
                    self.publish();
                }
            }
            Err(error) => self.watch_failed(&error),
        }
    }

    async fn handle(&mut self, request: Request) {
        match request {
            Request::Refresh => self.refresh().await,
            Request::Activated => {
                if read_on_activation(self.last_refresh, Instant::now()) {
                    self.refresh().await;
                }
            }
            Request::Delete(request) => self.delete(request).await,
            Request::Duplicate(request) => self.duplicate(request).await,
            Request::Rename(request) => self.rename(request).await,
            Request::Undo(number) => self.undo(number).await,
            Request::Finish(number) => self.finish(number).await,
        }
    }

    async fn delete(&mut self, request: DeleteRequest) {
        // A second Delete of the very item, as shown, whose delete is done but not yet shown
        // (a key pressed twice): it is already deleted, with its Undo offered. A new item made
        // under the same name meanwhile is shown with another version, and is deleted.
        // It is skipped only while nothing is at that path any more: an item made again there
        // meanwhile, even with the same bytes, is deleted. Either way the tree hears back.
        let shown = (request.revision, request.contents.clone());
        let repeat = self
            .pending
            .values()
            .any(|pending| pending.deleted.path() == request.path && pending.shown == shown);
        let gone = self
            .source
            .as_ref()
            .is_some_and(|source| source.item(&request.path).is_none());
        if repeat && gone {
            self.outcome(Outcome::AlreadyDeleted { path: request.path });
            return;
        }
        let path = request.path.clone();
        let revision = request.revision;
        let seen = request.contents.clone();
        let name = self.config.name.clone();
        // Items deleted in the folder just before, still held for Undo, go with it: they are
        // not files the user did not see. Not those whose Undo was asked for and is waiting:
        // they must stay where their Undo finds them.
        let own: Vec<Deleted> = self
            .pending
            .values()
            .filter(|pending| !pending.undo_wanted)
            .map(|pending| pending.deleted.clone())
            .collect();
        let result = self
            .blocking(move |source| match revision {
                Some(revision) => source.delete_connection(&path, &revision),
                None => {
                    // The folder as the tree showed it, not only as this task read it last.
                    if SourceSnapshot::of(name, source).contents_of(&path) != seen {
                        return Err(WriteError::Conflict(Conflict::FolderContentsChanged));
                    }
                    source.delete_folder_holding(&path, None, &own)
                }
            })
            .await;
        match result {
            Some(Ok(deleted)) => {
                let number = self.next_ticket;
                self.next_ticket += 1;
                self.pending.insert(
                    number,
                    Pending {
                        deleted,
                        name: request.name.clone(),
                        shown,
                        undo_wanted: false,
                        kept: None,
                    },
                );
                self.outcome(Outcome::Deleted {
                    ticket: Ticket {
                        source: self.index,
                        number,
                    },
                    name: request.name,
                    path: request.path,
                });
                self.publish();
            }
            Some(Err(error)) => {
                let message = not_done(&request.name, "deleted", &error);
                self.outcome(Outcome::NotDeleted {
                    path: request.path,
                    message,
                });
                self.refresh().await;
            }
            None => self.outcome(Outcome::NotDeleted {
                path: request.path,
                message: went_wrong(&request.name, "deleted"),
            }),
        }
    }

    /// Undo: brings the item back. If that cannot be done now, the item stays held and Undo
    /// stays offered.
    async fn undo(&mut self, number: u64) {
        if !self.pending.contains_key(&number) {
            return;
        }
        // A folder deleted after this item, with the item in it, comes back first: the item
        // is in it.
        let mut chain = self.enclosing(number);
        chain.push(number);
        for &number in &chain {
            self.want_undo(number).await;
        }
        // Undo again after a failure: the source is read first, as it may be back.
        if !self.writable() {
            let _ = self.blocking(Source::refresh).await;
        }
        for number in chain {
            match self.try_undo(number).await {
                Ok(()) => {}
                Err(UndoError::Gone(name)) => {
                    self.outcome(Outcome::Failed {
                        message: format!(
                            "{} could not be brought back: someone else removed it meanwhile.",
                            isolate(&name)
                        ),
                    });
                }
                Err(UndoError::NotNow(reason)) => {
                    let name = self
                        .pending
                        .get(&number)
                        .map(|p| p.name.clone())
                        .unwrap_or_default();
                    tracing::warn!("undo failed: {reason}");
                    self.outcome(Outcome::UndoFailed {
                        ticket: Ticket {
                            source: self.index,
                            number,
                        },
                        name,
                        reason,
                    });
                    // What it is in did not come back: it cannot either.
                    break;
                }
            }
        }
        self.publish();
    }

    /// The deleted folders still held that hold the item of `number` (deleted after it, with
    /// it inside), outermost first.
    fn enclosing(&self, number: u64) -> Vec<u64> {
        let Some(item) = self.pending.get(&number) else {
            return Vec::new();
        };
        let (parent, _) = item.deleted.hidden();
        let mut folders: Vec<(usize, u64)> = self
            .pending
            .iter()
            .filter(|(other, _)| **other != number)
            .map(|(other, pending)| (*other, pending.deleted.path()))
            .filter(|(_, folder)| parent.starts_with(folder))
            .map(|(other, folder)| (folder.as_str().len(), other))
            .collect();
        folders.sort_unstable();
        folders.into_iter().map(|(_, other)| other).collect()
    }

    /// Marks the Undo of `number` as asked for, and keeps it on this computer before it is
    /// tried, so that no crash, kill or power loss between now and its success can turn it
    /// into a final delete (and no sweep removes its item while it is kept).
    async fn want_undo(&mut self, number: u64) {
        let Some(pending) = self.pending.get_mut(&number) else {
            return;
        };
        pending.undo_wanted = true;
        if pending.kept.is_some() {
            return;
        }
        let (parent, hidden) = pending.deleted.hidden();
        let entry = kept::Entry {
            root: self.config.root.clone(),
            parent: parent.clone(),
            hidden: hidden.to_owned(),
        };
        let written = self.kept_call({
            let entry = entry.clone();
            move |kept| kept.add(entry)
        });
        match written.await {
            Some(Ok(())) => {
                if let Some(pending) = self.pending.get_mut(&number) {
                    pending.kept = Some(entry);
                }
            }
            Some(Err(error)) => tracing::warn!(
                "an Undo asked for could not be kept on this computer; it is tried now: {error}"
            ),
            None => {}
        }
    }

    /// One try at bringing back the item of `number`; on success it is no longer held, and
    /// the interface is told where it is. An item no longer there (someone else removed it)
    /// is no longer held either.
    async fn try_undo(&mut self, number: u64) -> Result<(), UndoError> {
        let Some(deleted) = self.pending.get(&number).map(|p| p.deleted.clone()) else {
            return Ok(());
        };
        // Inside a folder deleted after it: not to be looked for (it would not be found, and be
        // taken as removed), until that folder is back.
        if !self.enclosing(number).is_empty() {
            return Err(UndoError::NotNow(
                "The folder it was in was deleted after it, and is not back yet.".to_owned(),
            ));
        }
        match self
            .blocking(move |source| source.undo_delete(&deleted))
            .await
        {
            Some(Ok(path)) => {
                if let Some(pending) = self.pending.remove(&number) {
                    self.forget_kept(pending.kept).await;
                }
                self.outcome(Outcome::Restored { path });
                Ok(())
            }
            // Not where it was deleted, nor in any folder of the source (`undo_delete` looks
            // for it by its unique name): someone else removed it.
            Some(Err(WriteError::NotFound)) => {
                let Some(pending) = self.pending.remove(&number) else {
                    return Ok(());
                };
                self.forget_kept(pending.kept).await;
                Err(UndoError::Gone(pending.name))
            }
            Some(Err(error)) => Err(UndoError::NotNow(error.to_string())),
            None => Err(UndoError::NotNow(
                "Something went wrong inside my-cm.".to_owned(),
            )),
        }
    }

    /// Once the source may be written: the Undos left from the last run are done (items kept
    /// in the source by `Source::keep_for_restore`, then those kept on this computer), and
    /// old leftovers are swept, unless an Undo kept on this computer is still not done, or the
    /// file of kept Undos cannot be read (an item the sweep would remove may be named there).
    async fn recover(&mut self) {
        if self.recovered || !self.writable() {
            return;
        }
        let root = self.config.root.clone();
        let (later, readable) = match self.kept_call(move |kept| kept.for_source(&root)).await {
            None => (Vec::new(), true),
            Some(Ok(entries)) => (entries, true),
            Some(Err(error)) => {
                if !self.kept_unreadable {
                    tracing::warn!(
                        "the Undos kept on this computer cannot be read; nothing is swept until \
                         they can: {error}"
                    );
                }
                self.kept_unreadable = true;
                (Vec::new(), false)
            }
        };
        if readable {
            self.kept_unreadable = false;
        }
        // This run's own Undos are this task's to do; while one waits, nothing is swept.
        let waiting = self.pending.values().any(|pending| pending.undo_wanted);
        let mut later: Vec<kept::Entry> = later
            .into_iter()
            .filter(|entry| {
                !self
                    .pending
                    .values()
                    .any(|pending| pending.kept.as_ref() == Some(entry))
            })
            .collect();
        // Outer first: a folder deleted with an item of it deleted before comes back first, so
        // that the item is found in it.
        later.sort_by_key(|entry| entry.parent.as_str().len());
        let Some((restored, failed, left, gone)) = self
            .blocking(move |source| {
                let mut restored = 0usize;
                let mut failed = 0usize;
                match source.restore_kept() {
                    Ok(done) => {
                        restored += done.restored.len();
                        failed += done.failed;
                    }
                    Err(error) => {
                        tracing::debug!("kept items not brought back yet: {error}");
                        failed += 1;
                    }
                }
                let mut left = Vec::new();
                let mut gone = Vec::new();
                for entry in later {
                    match source.undo_hidden(&entry.parent, &entry.hidden) {
                        Ok(_) => {
                            restored += 1;
                            gone.push(entry);
                        }
                        // Nowhere in the source any more: nothing to bring back.
                        Err(WriteError::NotFound) => gone.push(entry),
                        Err(error) => {
                            tracing::warn!("an Undo kept for later is not done yet: {error}");
                            left.push(entry);
                        }
                    }
                }
                if left.is_empty() && readable && !waiting {
                    match source.sweep_leftovers() {
                        Ok(swept) if swept.removed > 0 || swept.failed > 0 => tracing::info!(
                            removed = swept.removed,
                            failed = swept.failed,
                            "old leftovers of my-cm swept from a source"
                        ),
                        Ok(_) => {}
                        Err(error) => tracing::debug!("leftovers not swept: {error}"),
                    }
                }
                (restored, failed, left, gone)
            })
            .await
        else {
            return;
        };
        for entry in gone {
            self.forget_kept(Some(entry)).await;
        }
        if restored > 0 || failed > 0 {
            tracing::info!(
                restored,
                failed,
                "deleted items whose Undo was asked for at the last closing were brought back"
            );
        }
        self.recovered = left.is_empty() && readable && !waiting;
    }

    /// Runs `call` on the file of kept Undos on a blocking thread; `None` when there is no
    /// such file (tests without one) or the call did not come back.
    async fn kept_call<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Kept) -> std::io::Result<T> + Send + 'static,
    ) -> Option<std::io::Result<T>> {
        let kept = self.kept.clone()?;
        match tokio::task::spawn_blocking(move || call(&kept)).await {
            Ok(result) => Some(result),
            Err(error) => {
                tracing::error!("the file of kept Undos was not reached: {error}");
                None
            }
        }
    }

    /// Forgets a kept Undo that is done, or whose item is gone.
    async fn forget_kept(&self, entry: Option<kept::Entry>) {
        let Some(entry) = entry else {
            return;
        };
        if let Some(Err(error)) = self.kept_call(move |kept| kept.remove(&entry)).await {
            tracing::warn!("an Undo done is still listed for later: {error}");
        }
    }

    fn writable(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| source.state().is_writable())
    }

    /// The items whose Undo was asked for and failed are tried again, now that the source was
    /// read and may be written.
    async fn retry_undos(&mut self) {
        if !self.writable() {
            return;
        }
        self.recover().await;
        let mut numbers: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| p.undo_wanted)
            .map(|(n, _)| *n)
            .collect();
        // Newest first: a folder deleted after an item in it comes back before the item.
        numbers.sort_unstable_by(|a, b| b.cmp(a));
        for number in numbers {
            let _ = self.try_undo(number).await;
        }
        // What came back is shown (nothing is sent when nothing changed).
        self.publish();
    }

    async fn finish(&mut self, number: u64) {
        if self.pending.get(&number).is_none_or(|p| p.undo_wanted) {
            // Nothing held, or its Undo was asked for: an Undo asked for is never made final.
            return;
        }
        let Some(pending) = self.pending.remove(&number) else {
            return;
        };
        let deleted = pending.deleted;
        if let Some(Err(error)) = self
            .blocking(move |source| source.finish_delete(deleted))
            .await
        {
            // It stays under its hidden name; the next sweep removes it.
            tracing::warn!("a deleted item could not be removed yet: {error}");
        }
    }

    /// my-cm is closing: the items whose Undo was asked for are brought back, or kept to be
    /// brought back at the next start; every other deleted item is made final. The Undos go
    /// first: they matter more than a removal, which the sweep does later anyway.
    async fn finish_all(&mut self) {
        let mut wanted: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| p.undo_wanted)
            .map(|(n, _)| *n)
            .collect();
        // Newest first: a folder deleted after an item in it comes back before the item.
        wanted.sort_unstable_by(|a, b| b.cmp(a));
        // Folders that did not come back: what was deleted in them before is not looked for
        // (it would not be found and be taken as removed); its Undo stays kept on this
        // computer, done at the next start once the folder is back.
        let mut not_back: Vec<ItemPath> = Vec::new();
        for number in wanted {
            let Some(path) = self.pending.get(&number).map(|p| p.deleted.path()) else {
                continue;
            };
            let inside = not_back
                .iter()
                .any(|folder| path.parent().starts_with(folder));
            if !inside && self.try_undo(number).await.is_ok() {
                continue;
            }
            not_back.push(path);
            let Some(pending) = self.pending.remove(&number) else {
                continue;
            };
            if inside {
                if pending.kept.is_none() {
                    let (parent, hidden) = pending.deleted.hidden();
                    let entry = kept::Entry {
                        root: self.config.root.clone(),
                        parent: parent.clone(),
                        hidden: hidden.to_owned(),
                    };
                    if !matches!(
                        self.kept_call(move |kept| kept.add(entry)).await,
                        Some(Ok(()))
                    ) {
                        tracing::error!(
                            "an Undo inside a folder that did not come back could not be kept; \
                             its item stays hidden in that folder"
                        );
                    }
                }
                continue;
            }
            let deleted = pending.deleted;
            let (parent, hidden) = deleted.hidden();
            let entry = pending.kept.clone().unwrap_or_else(|| kept::Entry {
                root: self.config.root.clone(),
                parent: parent.clone(),
                hidden: hidden.to_owned(),
            });
            match self
                .blocking(move |source| source.keep_for_restore(&deleted))
                .await
            {
                // Under a name no sweep removes, brought back at the next start: the entry on
                // this computer is not needed any more.
                Some(Ok(_)) => {
                    tracing::info!(
                        "a deleted item whose Undo was asked for is kept in its folder, to be \
                         brought back at the next start"
                    );
                    self.forget_kept(pending.kept).await;
                }
                // The source cannot be written: the Undo stays kept on this computer, and its
                // item is not swept until it is done.
                _ if pending.kept.is_some() => tracing::info!(
                    "an Undo that could not be done is kept on this computer for the next start"
                ),
                _ => match self.kept_call(move |kept| kept.add(entry)).await {
                    Some(Ok(())) => tracing::info!(
                        "an Undo that could not be done is kept on this computer for the next \
                         start"
                    ),
                    Some(Err(error)) => tracing::error!(
                        "an Undo that could not be done could not be kept either; its item stays \
                         hidden in its folder: {error}"
                    ),
                    None => tracing::error!(
                        "a deleted item whose Undo was asked for could not be kept; it stays \
                         hidden in its folder"
                    ),
                },
            }
        }
        let numbers: Vec<u64> = self.pending.keys().copied().collect();
        for number in numbers {
            self.finish(number).await;
        }
    }

    async fn duplicate(&mut self, request: DuplicateRequest) {
        let DuplicateRequest {
            path,
            revision,
            name: shown,
            ..
        } = request;
        let label = shown.clone();
        let result = self
            .blocking(move |source| {
                let Some(Item::Connection(item)) = source.item(&path) else {
                    return Err(Refused::Gone(shown));
                };
                if item.revision != revision {
                    return Err(Refused::Changed(shown));
                }
                let mut copy = item.connection.clone();
                let parent = path.parent();
                let taken: HashSet<String> = source
                    .items()
                    .filter_map(|item| match item {
                        Item::Connection(c) if c.path.parent() == parent => {
                            Some(c.connection.name.as_str().to_owned())
                        }
                        _ => None,
                    })
                    .collect();
                copy.id = ConnectionId::generate();
                copy.name = copy_name(&copy.name, &taken);
                source
                    .create_connection(&parent, &copy)
                    .map(|saved| saved.path)
                    .map_err(|error| Refused::Write(shown, error))
            })
            .await;
        match result {
            Some(Ok(path)) => {
                self.outcome(Outcome::Duplicated { path });
                self.publish();
            }
            Some(Err(refused)) => {
                self.outcome(Outcome::Failed {
                    message: refused.words("duplicated"),
                });
                self.refresh().await;
            }
            None => self.outcome(Outcome::Failed {
                message: went_wrong(&label, "duplicated"),
            }),
        }
    }

    async fn rename(&mut self, request: RenameRequest) {
        let RenameRequest {
            path,
            name,
            old_name: old,
            target,
            ..
        } = request;
        let label = old.clone();
        let result = self
            .blocking(move |source| match target {
                RenameTarget::Connection(revision) => {
                    let Some(Item::Connection(item)) = source.item(&path) else {
                        return Err(Refused::Gone(old));
                    };
                    if item.revision != revision {
                        return Err(Refused::Changed(old));
                    }
                    let mut connection = item.connection.clone();
                    connection.name = name;
                    source
                        .save_connection(&path, &revision, &connection)
                        .map(|saved| saved.path)
                        .map_err(|error| Refused::Write(old, error))
                }
                RenameTarget::Folder { folder, revision } => {
                    if !matches!(source.item(&path), Some(Item::Folder(_))) {
                        return Err(Refused::Gone(old));
                    }
                    let folder = match folder {
                        Some(mut folder) => {
                            folder.name = name;
                            folder
                        }
                        None => Folder::new(name),
                    };
                    source
                        .save_folder(&path, revision.as_ref(), &folder)
                        .map_err(|error| Refused::Write(old, error))
                }
            })
            .await;
        match result {
            Some(Ok(path)) => {
                self.outcome(Outcome::Renamed { path });
                self.publish();
            }
            Some(Err(refused)) => {
                self.outcome(Outcome::Failed {
                    message: refused.words("renamed"),
                });
                self.refresh().await;
            }
            None => self.outcome(Outcome::Failed {
                message: went_wrong(&label, "renamed"),
            }),
        }
    }
}

/// Whether the window coming to the front at `now` reads a source last read at `last`.
fn read_on_activation(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| now.saturating_duration_since(last) >= REFRESH_COALESCE)
}

/// A timer in place of inotify.
fn poll_watcher(root: &std::path::Path) -> Option<Watcher> {
    match Watcher::new(root, WatchMethod::Poll(POLL_INTERVAL)) {
        Ok(watcher) => Some(watcher),
        Err(error) => {
            tracing::error!("a source cannot be polled either: {error}");
            None
        }
    }
}

/// Why a write the tree asked for was not done.
enum Refused {
    /// The item is not in the source any more; its name as shown.
    Gone(String),
    /// The item changed since the tree showed it; its name as shown.
    Changed(String),
    /// The source refused; the item's name.
    Write(String, WriteError),
}

impl Refused {
    fn words(&self, done: &str) -> String {
        match self {
            Self::Gone(name) => gone_meanwhile(name, done),
            Self::Changed(name) => changed_meanwhile(name, done),
            Self::Write(name, error) => not_done(name, done, error),
        }
    }
}

/// A blocking call into the source did not come back (it panicked, or the runtime is
/// stopping).
fn went_wrong(name: &str, done: &str) -> String {
    format!(
        "{} was not {done}. Something went wrong inside my-cm; try again.",
        isolate(name)
    )
}

fn gone_meanwhile(name: &str, done: &str) -> String {
    format!(
        "{} was not {done}: someone else deleted or moved it meanwhile.",
        isolate(name)
    )
}

fn changed_meanwhile(name: &str, done: &str) -> String {
    format!(
        "{} was not {done}: someone else changed it meanwhile. The list now shows their \
         version; try again.",
        isolate(name)
    )
}

/// What happened, and what to do, when `name` was not `done` (DESIGN principle 5).
fn not_done(name: &str, done: &str, error: &WriteError) -> String {
    match error {
        WriteError::Conflict(Conflict::Deleted) => gone_meanwhile(name, done),
        WriteError::Conflict(Conflict::Changed { .. } | Conflict::FolderChanged { .. }) => {
            changed_meanwhile(name, done)
        }
        WriteError::Conflict(Conflict::FolderContentsChanged) => format!(
            "{} was not {done}: what is in it changed meanwhile. Look at it again, then try \
             again.",
            isolate(name)
        ),
        WriteError::Conflict(Conflict::UnshownEntries(unshown)) => {
            let count = unshown.entries().len() + unshown.more();
            let files = if count == 1 { "file" } else { "files" };
            format!(
                "{} was not {done}: it holds {count} {files} my-cm does not show. Remove them in \
                 a file manager first.",
                isolate(name)
            )
        }
        other => format!("{} was not {done}. {other}", isolate(name)),
    }
}

/// The name of a copy of `name` among the names `taken` next to it: "web-02 (copy)", then
/// "web-02 (copy 2)", "web-02 (copy 3)"…; a copy of a copy counts on from the original's name.
/// Shortened to fit the longest name.
fn copy_name(name: &Name, taken: &HashSet<String>) -> Name {
    let base = strip_copy(name.as_str());
    for n in 1..=1000u32 {
        let suffix = if n == 1 {
            " (copy)".to_owned()
        } else {
            format!(" (copy {n})")
        };
        let room = Name::MAX_CHARS.saturating_sub(suffix.chars().count());
        let kept: String = base.chars().take(room).collect();
        let Ok(candidate) = Name::new(format!("{}{suffix}", kept.trim_end())) else {
            continue;
        };
        if !taken.contains(candidate.as_str()) {
            return candidate;
        }
    }
    // A thousand copies side by side: one more with the same name, which the file name tells
    // apart.
    name.clone()
}

/// `name` without a copy suffix: "web (copy 3)" is "web".
fn strip_copy(name: &str) -> &str {
    let Some(open) = name.rfind(" (copy") else {
        return name;
    };
    let rest = &name[open + " (copy".len()..];
    let plain = rest == ")";
    let numbered = rest
        .strip_prefix(' ')
        .and_then(|r| r.strip_suffix(')'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if (plain || numbered) && open > 0 {
        &name[..open]
    } else {
        name
    }
}

#[cfg(test)]
mod tests;
