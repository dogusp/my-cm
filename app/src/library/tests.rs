//! The library against real folders: first read, changes by another writer noticed, delete with
//! Undo, a delete made final, rename and duplicate, and closing.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use my_cm_model::{Connection, Folder, Host, Name, Protocol};
use my_cm_sources::{ItemPath, Source};
use tokio::sync::mpsc;

use super::*;
use crate::view::snapshot::Availability;

/// Long enough for inotify and a refresh on a busy machine; the tests wait for events, never
/// for this long when things work.
const WAIT: Duration = Duration::from_secs(20);

struct Harness {
    library: Option<Library>,
    events: mpsc::UnboundedReceiver<Event>,
    snapshot: Option<SourceSnapshot>,
    /// Holds the file of Undos kept for later.
    _state: tempfile::TempDir,
}

impl Harness {
    fn start(root: &Path, default: bool) -> Self {
        Self::start_keeping(root, default, tempfile::tempdir().unwrap())
    }

    /// Starts with the Undos kept for later in `state` (a later start of my-cm finds them).
    fn start_keeping(root: &Path, default: bool, state: tempfile::TempDir) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let sink: Sink = Arc::new(move |event| sender.send(event).is_ok());
        let library = Library::start(
            &tokio::runtime::Handle::current(),
            vec![SourceConfig {
                name: "My connections".to_owned(),
                root: root.to_path_buf(),
                default,
            }],
            Some(Kept::new(state.path().join(KEPT_FILE_NAME))),
            sink,
        );
        Self {
            library: Some(library),
            events,
            snapshot: None,
            _state: state,
        }
    }

    /// Closes my-cm and hands back the folder of Undos kept for later.
    async fn shutdown_keeping(mut self) -> tempfile::TempDir {
        self.shutdown().await;
        self._state
    }

    fn client(&self) -> Client {
        self.library.as_ref().unwrap().client()
    }

    /// The next event; snapshots are remembered.
    async fn next(&mut self) -> Event {
        let event = tokio::time::timeout(WAIT, self.events.recv())
            .await
            .expect("an event in time")
            .expect("the library is running");
        if let Event::Snapshot { snapshot, .. } = &event {
            self.snapshot = Some(snapshot.clone());
        }
        event
    }

    /// Waits for a snapshot that satisfies `check`.
    async fn snapshot_where(&mut self, check: impl Fn(&SourceSnapshot) -> bool) -> SourceSnapshot {
        loop {
            if let Some(snapshot) = &self.snapshot
                && check(snapshot)
            {
                return snapshot.clone();
            }
            self.next().await;
        }
    }

    /// The next outcome, skipping snapshots.
    async fn outcome(&mut self) -> Outcome {
        loop {
            if let Event::Outcome { outcome, .. } = self.next().await {
                return outcome;
            }
        }
    }

    async fn shutdown(&mut self) {
        let library = self.library.take().unwrap();
        assert!(library.shutdown(WAIT).await, "the tasks end in time");
    }

    /// my-cm is killed (a crash, SIGKILL, a power loss): the tasks stop where they are, with
    /// no closing; hands back the folder of Undos kept for later.
    async fn crash(mut self) -> tempfile::TempDir {
        let library = self.library.take().unwrap();
        for task in library.tasks {
            task.abort();
            let _ = task.await;
        }
        self._state
    }
}

fn names(snapshot: &SourceSnapshot) -> Vec<String> {
    let mut names: Vec<String> = snapshot
        .connections
        .iter()
        .map(|c| c.name.clone())
        .chain(snapshot.folders.iter().map(|f| format!("{}/", f.name)))
        .collect();
    names.sort();
    names
}

/// Another writer (another computer sharing the folder) adds a connection.
fn add_connection(root: &Path, folder: &str, name: &str) -> ItemPath {
    let mut other = Source::open(root);
    let connection = Connection::new(
        Name::new(name).unwrap(),
        Host::parse("web-01.example.org").unwrap(),
        Protocol::Ssh,
    );
    other
        .create_connection(&ItemPath::parse(folder).unwrap(), &connection)
        .unwrap()
        .path
}

/// Hidden entries my-cm leaves in a folder (deleted items while Undo is offered).
fn hidden_entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with('.'))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_source_is_made_and_read() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("my-cm").join("connections");
    let mut harness = Harness::start(&root, true);
    let snapshot = harness.snapshot_where(|_| true).await;
    assert_eq!(snapshot.name, "My connections");
    assert_eq!(snapshot.availability, Availability::Writable);
    assert!(snapshot.connections.is_empty());
    assert!(root.is_dir());
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_folder_is_offline_and_comes_online_when_it_appears() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("share");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|_| true).await;
    assert!(matches!(snapshot.availability, Availability::Offline(_)));
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    // Picked up by the watcher's retry timer, or at once by a refresh the window asks for.
    assert!(harness.client().send(0, Request::Refresh));
    let snapshot = harness
        .snapshot_where(|s| s.availability == Availability::Writable)
        .await;
    assert_eq!(names(&snapshot), ["web-01"]);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_by_another_writer_are_noticed() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut harness = Harness::start(&root, false);
    harness.snapshot_where(|_| true).await;
    add_connection(&root, "", "web-01");
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    // A folder made by another writer, then a connection in it: the new folder is watched too.
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(
            &ItemPath::root(),
            &Folder::new(Name::new("Production").unwrap()),
        )
        .unwrap();
    harness
        .snapshot_where(|s| names(s) == ["Production/", "web-01"])
        .await;
    add_connection(&root, folder.as_str(), "db-primary");
    harness
        .snapshot_where(|s| names(s) == ["Production/", "db-primary", "web-01"])
        .await;
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_is_undone_or_made_final() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    add_connection(&root, "", "web-02");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let target = snapshot
        .connections
        .iter()
        .find(|c| c.name == "web-02")
        .unwrap()
        .clone();
    let delete = Request::Delete(delete_of(&target));

    assert!(harness.client().send(0, delete.clone()));
    let Outcome::Deleted { ticket, name, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    assert_eq!(name, "web-02");
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    assert_eq!(hidden_entries(&root).len(), 1, "kept for Undo");

    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            path: target.path.clone()
        }
    );
    harness
        .snapshot_where(|s| names(s) == ["web-01", "web-02"])
        .await;
    assert!(hidden_entries(&root).is_empty());

    // Deleted again (the restored file has the same version), then made final.
    assert!(harness.client().send(0, delete));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    assert!(harness.client().send(0, Request::Finish(ticket.number)));
    // An Undo after that has nothing to undo.
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert!(harness.client().send(0, Request::Refresh));
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    harness.shutdown().await;
    assert!(hidden_entries(&root).is_empty(), "removed for good");
    assert!(!root.join(target.path.as_str()).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_makes_a_pending_delete_final() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    assert_eq!(hidden_entries(&root).len(), 1);
    harness.shutdown().await;
    assert!(hidden_entries(&root).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_over_someone_elses_change_is_refused() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let shown = snapshot.connections[0].clone();
    // The version shown is not the one on disk any more.
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: shown.path.clone(),
            name: shown.name.clone(),
            revision: Some(my_cm_sources::Revision::of(b"an older version")),
            contents: Vec::new(),
        }),
    );
    let Outcome::NotDeleted { path, message } = harness.outcome().await else {
        panic!("refused");
    };
    assert_eq!(path, shown.path);
    assert_eq!(
        message,
        "\u{2068}web-01\u{2069} was not deleted: someone else changed it meanwhile. The list \
         now shows their version; try again."
    );
    assert!(root.join(shown.path.as_str()).exists());
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_and_duplicate_save_to_the_source() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut other = Source::open(&root);
    other
        .create_folder(
            &ItemPath::root(),
            &Folder::new(Name::new("Production").unwrap()),
        )
        .unwrap();
    // A folder made by hand, without a folder.toml.
    std::fs::create_dir(root.join("by-hand")).unwrap();
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.folders.len() == 2).await;
    let web = snapshot.connections[0].clone();

    harness.client().send(
        0,
        Request::Duplicate(DuplicateRequest {
            source: 0,
            path: web.path.clone(),
            name: web.name.clone(),
            revision: web.revision,
        }),
    );
    let Outcome::Duplicated { path } = harness.outcome().await else {
        panic!("duplicated");
    };
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let copy = snapshot
        .connections
        .iter()
        .find(|c| c.path == path)
        .unwrap();
    assert_eq!(copy.name, "web-01 (copy)");
    assert_ne!(copy.id, web.id);

    harness.client().send(
        0,
        Request::Rename(RenameRequest {
            source: 0,
            path: web.path.clone(),
            name: Name::new("web-01a").unwrap(),
            old_name: web.name.clone(),
            target: RenameTarget::Connection(web.revision),
        }),
    );
    let Outcome::Renamed { path } = harness.outcome().await else {
        panic!("renamed");
    };
    assert_eq!(path.as_str(), "web-01a.toml");

    for folder in snapshot.folders.clone() {
        harness.client().send(
            0,
            Request::Rename(RenameRequest {
                source: 0,
                path: folder.path.clone(),
                name: Name::new(format!("{} renamed", folder.name)).unwrap(),
                old_name: folder.name.clone(),
                target: RenameTarget::Folder {
                    folder: folder.folder.clone(),
                    revision: folder.revision,
                },
            }),
        );
        assert!(matches!(harness.outcome().await, Outcome::Renamed { .. }));
    }
    let snapshot = harness
        .snapshot_where(|s| s.folders.iter().all(|f| f.name.ends_with(" renamed")))
        .await;
    assert_eq!(
        names(&snapshot),
        [
            "Production renamed/",
            "by-hand renamed/",
            "web-01 (copy)",
            "web-01a"
        ]
    );
    harness.shutdown().await;
}

#[test]
fn a_copys_name_fits_and_counts_on() {
    let none = HashSet::new();
    let long = Name::new("x".repeat(Name::MAX_CHARS)).unwrap();
    let copy = copy_name(&long, &none);
    assert_eq!(copy.as_str().chars().count(), Name::MAX_CHARS);
    assert!(copy.as_str().ends_with(" (copy)"));
    let web = Name::new("web-02").unwrap();
    assert_eq!(copy_name(&web, &none).as_str(), "web-02 (copy)");
    let taken: HashSet<String> = ["web-02 (copy)".to_owned(), "web-02 (copy 2)".to_owned()]
        .into_iter()
        .collect();
    assert_eq!(copy_name(&web, &taken).as_str(), "web-02 (copy 3)");
    // A copy of a copy counts on from the original's name.
    let copy = Name::new("web-02 (copy)").unwrap();
    assert_eq!(copy_name(&copy, &taken).as_str(), "web-02 (copy 3)");
    let copy = Name::new("web-02 (copy 2)").unwrap();
    assert_eq!(copy_name(&copy, &taken).as_str(), "web-02 (copy 3)");
    // Only our own suffix is taken off.
    let other = Name::new("web (copy of prod)").unwrap();
    assert_eq!(
        copy_name(&other, &none).as_str(),
        "web (copy of prod) (copy)"
    );
}

/// What the tree sends to delete `connection`.
fn delete_of(connection: &crate::view::snapshot::ConnectionNode) -> DeleteRequest {
    DeleteRequest {
        source: 0,
        path: connection.path.clone(),
        name: connection.name.clone(),
        revision: Some(connection.revision),
        contents: Vec::new(),
    }
}

/// A change by another writer that comes while the task handles a request, inside the
/// watcher's quiet wait, is still shown (the review's probe, 2026-12-22: the wait was dropped
/// with its notice).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_during_the_quiet_wait_loses_no_change() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    let mut harness = Harness::start(&root, false);
    harness
        .snapshot_where(|s| s.availability == Availability::Writable)
        .await;
    // Let the watcher settle.
    tokio::time::sleep(Duration::from_millis(300)).await;
    add_connection(&root, "", "web-07");
    // Inside the watcher's 200 ms quiet wait, a request that changes nothing arrives.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(harness.client().send(0, Request::Finish(999)));
    let seen = tokio::time::timeout(
        Duration::from_secs(5),
        harness.snapshot_where(|s| s.connections.iter().any(|c| c.name == "web-07")),
    )
    .await;
    assert!(seen.is_ok(), "the change by another writer was never shown");
    harness.shutdown().await;
}

/// An Undo that cannot be done (the folder went away) keeps its item and its Undo; a Finish for
/// it is ignored; once the folder is back, the Undo is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_undo_keeps_the_item_until_it_can_be_done() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    let away = data.path().join("away");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };

    std::fs::rename(&root, &away).unwrap();
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    let Outcome::UndoFailed {
        ticket: again,
        name,
        ..
    } = harness.outcome().await
    else {
        panic!("the Undo fails");
    };
    assert_eq!((again, name.as_str()), (ticket, "web-01"));
    // The message's time ending must not make it final now.
    assert!(harness.client().send(0, Request::Finish(ticket.number)));
    assert_eq!(hidden_entries(&away).len(), 1, "still kept");

    std::fs::rename(&away, &root).unwrap();
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            path: target.path.clone()
        }
    );
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    assert!(hidden_entries(&root).is_empty());
    harness.shutdown().await;
}

/// Closing with an Undo asked for and not done: with the folder back but read-only, the item
/// is kept on this computer and brought back at the next start; with the folder writable, it
/// is brought back at closing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_never_makes_an_undo_asked_for_final() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
    assert!(harness.client().send(0, Request::Refresh));
    harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert!(matches!(
        harness.outcome().await,
        Outcome::UndoFailed { .. }
    ));
    let state = harness.shutdown_keeping().await;
    assert_eq!(hidden_entries(&root).len(), 1, "not removed at closing");
    assert!(state.path().join(KEPT_FILE_NAME).exists(), "kept for later");

    // The next start, while it is still read-only: nothing is lost, nothing swept.
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|_| true).await;
    let state = harness.shutdown_keeping().await;
    assert_eq!(hidden_entries(&root).len(), 1);

    // Writable again: the next start brings it back and forgets it.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    let state = harness.shutdown_keeping().await;
    assert!(hidden_entries(&root).is_empty());
    assert!(!state.path().join(KEPT_FILE_NAME).exists());
}

/// A folder is deleted only if it holds what the tree showed: a connection added by someone
/// else that the tree had not shown yet keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_is_deleted_only_as_it_was_shown() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let mut contents = shown.contents_of(&folder);
    // What the tree showed lacks one connection the task has read.
    contents.retain(|(path, _)| path.depth() == 1);
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents,
        }),
    );
    let Outcome::NotDeleted { message, .. } = harness.outcome().await else {
        panic!("refused");
    };
    assert_eq!(
        message,
        "\u{2068}Web\u{2069} was not deleted: what is in it changed meanwhile. Look at it again, \
         then try again."
    );
    assert!(root.join(folder.as_str()).is_dir());

    // As shown: deleted.
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    harness.shutdown().await;
}

/// A folder holding files my-cm does not show is not deleted; the message says how many.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_with_unshown_files_is_not_deleted() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    std::fs::write(root.join(folder.as_str()).join("README"), "notes").unwrap();
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.folders.len() == 1).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    let Outcome::NotDeleted { message, .. } = harness.outcome().await else {
        panic!("refused");
    };
    assert_eq!(
        message,
        "\u{2068}Web\u{2069} was not deleted: it holds 1 file my-cm does not show. Remove them \
         in a file manager first."
    );
    harness.shutdown().await;
}

/// A second Delete of an item already deleted (the key pressed twice before the list changed)
/// deletes nothing, and is answered: the first delete keeps its Undo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_delete_of_the_same_item_deletes_nothing() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = snapshot.connections[0].clone();
    let client = harness.client();
    client.send(0, Request::Delete(delete_of(&target)));
    client.send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    assert_eq!(
        harness.outcome().await,
        Outcome::AlreadyDeleted {
            path: target.path.clone()
        }
    );
    client.send(0, Request::Undo(ticket.number));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            path: target.path.clone()
        }
    );
    harness.shutdown().await;
}

#[test]
fn the_polling_fallback_sticks_and_inotify_is_tried_again_rarely() {
    let start = Instant::now();
    let (first, warn) = Fallback::failed(None, start);
    assert!(warn, "the first failure is worth a warning");
    assert_eq!(first.retry_after, INOTIFY_RETRY);
    let poll = WatchMethod::Poll(POLL_INTERVAL);
    assert_eq!(
        Fallback::method(Some(first), WatchMethod::Inotify, start),
        poll
    );
    assert_eq!(
        Fallback::method(
            Some(first),
            WatchMethod::Inotify,
            start + INOTIFY_RETRY - Duration::from_secs(1)
        ),
        poll,
        "polled until the retry"
    );
    assert_eq!(
        Fallback::method(Some(first), WatchMethod::Inotify, start + INOTIFY_RETRY),
        WatchMethod::Inotify,
        "inotify is tried again"
    );
    // A file system that is polled anyway stays polled.
    assert_eq!(Fallback::method(Some(first), poll, start), poll);
    assert_eq!(
        Fallback::method(None, WatchMethod::Inotify, start),
        WatchMethod::Inotify
    );

    // Failing again doubles the wait, up to the longest, without another warning.
    let mut fallback = first;
    for _ in 0..10 {
        let (next, warn) = Fallback::failed(Some(fallback), start);
        assert!(!warn);
        assert!(next.retry_after >= fallback.retry_after);
        fallback = next;
    }
    assert_eq!(fallback.retry_after, INOTIFY_RETRY_MAX);
}

/// A deleted item that cannot be removed for good now (the folder became read-only) stays
/// hidden in its folder, for a later sweep; nothing else changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finish_that_fails_leaves_the_item_hidden() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    add_connection(&root, "", "web-02");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let target = snapshot.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
    assert!(harness.client().send(0, Request::Finish(ticket.number)));
    assert!(harness.client().send(0, Request::Refresh));
    let snapshot = harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    assert_eq!(snapshot.connections.len(), 1);
    harness.shutdown().await;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(hidden_entries(&root).len(), 1, "kept hidden for the sweep");
}

/// The window coming to the front again and again reads a source once, not each time.
#[test]
fn activations_in_a_row_read_a_source_once() {
    let now = Instant::now();
    assert!(read_on_activation(None, now), "never read yet");
    assert!(!read_on_activation(Some(now), now));
    assert!(!read_on_activation(
        Some(now),
        now + REFRESH_COALESCE - Duration::from_millis(1)
    ));
    assert!(read_on_activation(Some(now), now + REFRESH_COALESCE));
}

/// An Undo asked for is kept on this computer before it is tried: if my-cm is killed while it
/// cannot be done (no closing at all), the next start brings the item back, and nothing sweeps
/// it meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_asked_for_survives_a_crash() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&snapshot.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
    assert!(harness.client().send(0, Request::Refresh));
    harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    assert!(harness.client().send(0, Request::Undo(ticket.number)));
    assert!(matches!(
        harness.outcome().await,
        Outcome::UndoFailed { .. }
    ));
    let state = harness.crash().await;
    assert!(
        state.path().join(KEPT_FILE_NAME).exists(),
        "kept before it was tried"
    );
    assert_eq!(hidden_entries(&root).len(), 1);

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|s| names(s) == ["web-01"]).await;
    let state = harness.shutdown_keeping().await;
    assert!(hidden_entries(&root).is_empty());
    assert!(
        !state.path().join(KEPT_FILE_NAME).exists(),
        "forgotten once done"
    );
}

/// An Undo that is done forgets what was kept for it: nothing is left in the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_done_is_not_kept() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    add_connection(&root, "", "web-01");
    let mut harness = Harness::start(&root, false);
    let snapshot = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&snapshot.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    harness.client().send(0, Request::Undo(ticket.number));
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    let state = harness.crash().await;
    assert!(!state.path().join(KEPT_FILE_NAME).exists());
}

/// A folder deleted right after an item in it is deleted (the item is this task's own, not a
/// file the user did not see); Undo of both, newest first as the message sends them, brings
/// both back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_deleted_after_an_item_in_it_comes_back_with_it() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    add_connection(&root, folder.as_str(), "web-01");
    add_connection(&root, folder.as_str(), "web-02");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 2).await;
    let item = shown
        .connections
        .iter()
        .find(|c| c.name == "web-01")
        .unwrap()
        .clone();
    harness.client().send(0, Request::Delete(delete_of(&item)));
    let Outcome::Deleted { ticket: first, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    let Outcome::Deleted { ticket: second, .. } = harness.outcome().await else {
        panic!("the folder is deleted");
    };
    harness.snapshot_where(|s| s.folders.is_empty()).await;

    let mut messages = crate::view::message::Messages::new();
    messages.deleted("web-01", first);
    messages.deleted("Web", second);
    for ticket in messages.take_undo() {
        harness.client().send(0, Request::Undo(ticket.number));
    }
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    harness
        .snapshot_where(|s| names(s) == ["Web/", "web-01", "web-02"])
        .await;
    assert!(hidden_entries(&root.join(folder.as_str())).is_empty());
    harness.shutdown().await;
}

/// The child's Undo alone, while the folder it was in is deleted after it: the folder comes
/// back first, then the child.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_items_undo_brings_back_the_folder_deleted_after_it() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket: first, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let shown = harness.snapshot_where(|s| s.connections.is_empty()).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    harness.client().send(0, Request::Undo(first.number));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            path: folder.clone()
        }
    );
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    harness
        .snapshot_where(|s| names(s) == ["Web/", "web-01"])
        .await;
    harness.shutdown().await;
}

/// Someone renamed the folder of a deleted item meanwhile: its Undo finds it there, by its
/// unique hidden name, instead of saying it is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_finds_its_item_after_its_folder_was_renamed() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    std::fs::rename(root.join(folder.as_str()), root.join("frontend")).unwrap();
    harness.client().send(0, Request::Undo(ticket.number));
    assert_eq!(
        harness.outcome().await,
        Outcome::Restored {
            path: ItemPath::parse("frontend/web-01.toml").unwrap()
        }
    );
    harness.shutdown().await;
}

/// A file of kept Undos that cannot be read: nothing is swept (an old leftover stays), and the
/// file is not rewritten when an Undo is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_file_of_kept_undos_stops_the_sweep() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    // A deleted item from long ago (its UUID v7 says 1970), its Undo perhaps kept in a file
    // this run cannot read.
    let leftover = ".my-cm-deleted.00000000-0001-7000-8000-000000000001.web-01.toml".to_owned();
    std::fs::write(root.join(&leftover), "").unwrap();
    let state = tempfile::tempdir().unwrap();
    let file = state.path().join(KEPT_FILE_NAME);
    std::fs::write(&file, "kept\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    add_connection(&root, "", "web-02");

    let mut harness = Harness::start_keeping(&root, false, state);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    harness.client().send(0, Request::Undo(ticket.number));
    assert!(matches!(harness.outcome().await, Outcome::Restored { .. }));
    let state = harness.shutdown_keeping().await;
    assert_eq!(hidden_entries(&root), [leftover], "not swept");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "kept\n",
        "not rewritten"
    );

    // Readable again: the sweep runs.
    std::fs::remove_file(&file).unwrap();
    let mut harness = Harness::start_keeping(&root, false, state);
    harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness.shutdown().await;
    assert!(hidden_entries(&root).is_empty(), "swept");
}

/// An item made again under the name of one just deleted, with the same bytes, is deleted
/// too; a Delete for a path with nothing there any more is answered, so the tree lets go of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_item_made_again_identically_is_deleted_again() {
    let data = tempfile::tempdir().unwrap();
    let root = data.path().to_path_buf();
    add_connection(&root, "", "web-01");
    let bytes = std::fs::read(root.join("web-01.toml")).unwrap();
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    let target = shown.connections[0].clone();
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert_eq!(
        harness.outcome().await,
        Outcome::AlreadyDeleted {
            path: target.path.clone()
        }
    );
    harness.snapshot_where(|s| s.connections.is_empty()).await;
    std::fs::write(root.join("web-01.toml"), &bytes).unwrap();
    let again = harness.snapshot_where(|s| s.connections.len() == 1).await;
    assert_eq!(
        again.connections[0].revision, target.revision,
        "the same bytes"
    );
    harness
        .client()
        .send(0, Request::Delete(delete_of(&target)));
    assert!(matches!(harness.outcome().await, Outcome::Deleted { .. }));
    harness.snapshot_where(|s| s.connections.is_empty()).await;
    harness.shutdown().await;
}

/// Undo of an item and of the folder deleted after it, both failing (read-only), then closing:
/// the item is not taken as removed for not being found inside the hidden folder; the next
/// start brings back the folder, then the item in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_and_an_item_in_it_both_waiting_come_back_at_the_next_start() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("src");
    std::fs::create_dir(&root).unwrap();
    let mut other = Source::open(&root);
    let folder = other
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    add_connection(&root, folder.as_str(), "web-01");
    let mut harness = Harness::start(&root, false);
    let shown = harness.snapshot_where(|s| s.connections.len() == 1).await;
    harness
        .client()
        .send(0, Request::Delete(delete_of(&shown.connections[0])));
    let Outcome::Deleted { ticket: first, .. } = harness.outcome().await else {
        panic!("deleted");
    };
    let shown = harness.snapshot_where(|s| s.connections.is_empty()).await;
    harness.client().send(
        0,
        Request::Delete(DeleteRequest {
            source: 0,
            path: folder.clone(),
            name: "Web".to_owned(),
            revision: None,
            contents: shown.contents_of(&folder),
        }),
    );
    let Outcome::Deleted { ticket: second, .. } = harness.outcome().await else {
        panic!("the folder is deleted");
    };
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
    assert!(harness.client().send(0, Request::Refresh));
    harness
        .snapshot_where(|s| s.availability == Availability::ReadOnly)
        .await;
    for ticket in [second, first] {
        harness.client().send(0, Request::Undo(ticket.number));
        assert!(matches!(
            harness.outcome().await,
            Outcome::UndoFailed { .. }
        ));
    }
    let state = harness.shutdown_keeping().await;

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut harness = Harness::start_keeping(&root, false, state);
    harness
        .snapshot_where(|s| names(s) == ["Web/", "web-01"])
        .await;
    let state = harness.shutdown_keeping().await;
    assert!(hidden_entries(&root).is_empty());
    assert!(hidden_entries(&root.join(folder.as_str())).is_empty());
    assert!(!state.path().join(KEPT_FILE_NAME).exists());
}
