//! Noticing changes by others: inotify on a local folder, the timer on a polled one, and a source
//! refresh that finds what the notice was about.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::fs;
use std::path::Path;
use std::time::Duration;

use my_cm_model::{Connection, Host, Name, Protocol};
use my_cm_sources::{
    Change, FsKind, ItemPath, Notice, POLL_INTERVAL, Source, WatchError, WatchMethod, Watcher,
    render_connection,
};

/// Long enough for a loaded machine; a notice normally comes within 200 ms.
const PATIENCE: Duration = Duration::from_secs(10);

fn write_connection(dir: &Path, file: &str, name: &str) {
    let connection = Connection::new(
        Name::new(name).unwrap(),
        Host::parse("192.0.2.10").unwrap(),
        Protocol::Ssh,
    );
    fs::write(dir.join(file), render_connection(&connection, None)).unwrap();
}

#[tokio::test]
async fn inotify_notices_a_new_file_and_a_new_folder() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    assert_eq!(source.filesystem(), FsKind::Local);
    assert_eq!(source.filesystem().watch_method(), WatchMethod::Inotify);
    let mut watcher = Watcher::new(dir.path(), WatchMethod::Inotify).unwrap();
    assert!(watcher.watch(source.directories()).unwrap());

    write_connection(dir.path(), "web.toml", "web");
    let notice = tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notice, Notice::Changed);
    assert_eq!(
        source.refresh(),
        [Change::Added(ItemPath::parse("web.toml").unwrap())]
    );

    // A new folder: noticed, then watched itself once the refresh lists it.
    fs::create_dir(dir.path().join("production")).unwrap();
    tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    source.refresh();
    assert!(
        watcher.watch(source.directories()).unwrap(),
        "the new folder is watched"
    );
    write_connection(&dir.path().join("production"), "db.toml", "db");
    tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        source.refresh(),
        [Change::Added(
            ItemPath::parse("production/db.toml").unwrap()
        )]
    );

    // Removed folders are no longer watched.
    fs::remove_file(dir.path().join("production/db.toml")).unwrap();
    fs::remove_dir(dir.path().join("production")).unwrap();
    tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    source.refresh();
    assert!(!watcher.watch(source.directories()).unwrap());
}

#[tokio::test]
async fn hidden_names_alone_give_no_notice() {
    let dir = tempfile::tempdir().unwrap();
    let source = Source::open(dir.path());
    let mut watcher = Watcher::new(dir.path(), WatchMethod::Inotify).unwrap();
    watcher.watch(source.directories()).unwrap();
    // my-cm's own temporary files are hidden; only the rename that ends a write counts.
    fs::write(dir.path().join(".my-cm-tmp.x"), "partial").unwrap();
    let quiet = tokio::time::timeout(Duration::from_millis(500), watcher.changed()).await;
    assert!(quiet.is_err(), "a hidden file gave a notice: {quiet:?}");
    fs::rename(dir.path().join(".my-cm-tmp.x"), dir.path().join("web.toml")).unwrap();
    tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_burst_of_changes_is_one_notice() {
    let dir = tempfile::tempdir().unwrap();
    let source = Source::open(dir.path());
    let mut watcher = Watcher::new(dir.path(), WatchMethod::Inotify).unwrap();
    watcher.watch(source.directories()).unwrap();
    for n in 0..50 {
        write_connection(dir.path(), &format!("c{n}.toml"), &format!("c{n}"));
    }
    tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    let again = tokio::time::timeout(Duration::from_millis(500), watcher.changed()).await;
    assert!(again.is_err(), "the burst gave a second notice: {again:?}");
}

/// A caller that stops waiting while a burst is still being gathered (a `select!` taking
/// another branch) loses nothing: the next wait gives the notice (the review's probe, 2026-12-22).
#[tokio::test]
async fn a_wait_given_up_during_a_burst_keeps_its_notice() {
    let dir = tempfile::tempdir().unwrap();
    let source = Source::open(dir.path());
    let mut watcher = Watcher::new(dir.path(), WatchMethod::Inotify).unwrap();
    watcher.watch(source.directories()).unwrap();
    write_connection(dir.path(), "web.toml", "web");
    // Long enough to read the events, too short for the 200 ms quiet time to pass.
    let given_up = tokio::time::timeout(Duration::from_millis(60), watcher.changed()).await;
    assert!(
        given_up.is_err(),
        "the notice came before the quiet time: {given_up:?}"
    );
    let notice = tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notice, Notice::Changed);
}

#[tokio::test]
async fn polling_finds_changes_on_its_timer() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let mut watcher =
        Watcher::new(dir.path(), WatchMethod::Poll(Duration::from_millis(50))).unwrap();
    assert_eq!(
        watcher.method(),
        WatchMethod::Poll(Duration::from_millis(50))
    );
    assert!(!watcher.watch(source.directories()).unwrap());

    write_connection(dir.path(), "web.toml", "web");
    let notice = tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notice, Notice::Tick);
    assert_eq!(
        source.refresh(),
        [Change::Added(ItemPath::parse("web.toml").unwrap())]
    );
    tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source.refresh(), []);
}

#[test]
fn a_watcher_needs_a_runtime_and_a_period() {
    let dir = tempfile::tempdir().unwrap();
    for method in [WatchMethod::Inotify, WatchMethod::Poll(POLL_INTERVAL)] {
        assert!(matches!(
            Watcher::new(dir.path(), method),
            Err(WatchError::NoRuntime)
        ));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        assert!(matches!(
            Watcher::new(dir.path(), WatchMethod::Poll(Duration::ZERO)),
            Err(WatchError::ZeroPeriod)
        ));
    });
}

#[tokio::test]
async fn a_folder_swapped_for_a_link_is_not_watched() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("a/b")).unwrap();
    fs::create_dir_all(outside.path().join("b")).unwrap();
    let source = Source::open(dir.path());
    let dirs = source.directories().to_vec();
    assert_eq!(dirs.len(), 3);
    // Someone swaps `a` for a link to a folder outside the source before the watch is set up.
    fs::remove_dir_all(dir.path().join("a")).unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("a")).unwrap();
    let mut watcher = Watcher::new(dir.path(), WatchMethod::Inotify).unwrap();
    // Only the source's own folder is watched.
    assert!(watcher.watch(&dirs).unwrap());
    fs::write(outside.path().join("b/activity"), b"x").unwrap();
    fs::write(outside.path().join("activity"), b"x").unwrap();
    let quiet = tokio::time::timeout(Duration::from_millis(500), watcher.changed()).await;
    assert!(
        quiet.is_err(),
        "a folder outside the source gave a notice: {quiet:?}"
    );
    // The source's own folder still is watched.
    write_connection(dir.path(), "web.toml", "web");
    tokio::time::timeout(PATIENCE, watcher.changed())
        .await
        .unwrap()
        .unwrap();
}
