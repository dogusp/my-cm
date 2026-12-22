//! Several handles on one database at once.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

mod common;

use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use my_cm_model::{ConnectionId, PowersDigest, SourceId};
use my_cm_sources::ItemPath;
use my_cm_state::{
    BUSY_TIMEOUT, ConnectionKey, SCHEMA_VERSION, StateError, Store, Switch, TreeState,
};

fn folder() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("my-cm-state-")
        .tempdir()
        .unwrap()
}

fn digest(n: usize) -> PowersDigest {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
    PowersDigest::from_bytes(bytes)
}

const WRITES: usize = 200;

/// One process's part of the two-handle test: opens the store, says it is ready, waits for the
/// start, writes, and lists the keys it wrote in `<shared>/written-<n>`.
fn write_as(n: usize, path: &Path, shared: &Path, source: SourceId) {
    let store = Store::open(path).unwrap().store;
    common::signal(&shared.join(format!("ready-{n}")));
    common::wait_for(&shared.join("go"));
    let mut written = String::new();
    for i in 0..WRITES {
        let key = ConnectionKey::new(source, ConnectionId::generate());
        store.approve(key, &digest(i), UNIX_EPOCH).unwrap();
        store.record_opened(key, UNIX_EPOCH).unwrap();
        store
            .set_switch(Switch::PasteLineBreakQuestion, i % 2 == n)
            .unwrap();
        let row = ItemPath::parse(&format!("handle {n}/{i}")).unwrap();
        store
            .save_tree(source, &TreeState::from_expanded([row]).unwrap())
            .unwrap();
        // A read between writes sees a whole state.
        assert!(store.tree(source).unwrap().is_some());
        written.push_str(&format!("{} {i}\n", key.connection));
    }
    std::fs::write(shared.join(format!("written-{n}")), written).unwrap();
}

/// Checks, as one process, that every key both wrote is there.
fn check_all(path: &Path, shared: &Path, source: SourceId) {
    let store = Store::open(path).unwrap().store;
    let mut count = 0;
    for n in 0..2 {
        let written = std::fs::read_to_string(shared.join(format!("written-{n}"))).unwrap();
        for line in written.lines() {
            let (connection, i) = line.split_once(' ').unwrap();
            let key = ConnectionKey::new(source, ConnectionId::parse(connection).unwrap());
            assert!(store.is_approved(key, &digest(i.parse().unwrap())).unwrap());
            count += 1;
        }
    }
    assert_eq!(count, 2 * WRITES);
    assert_eq!(store.recent().unwrap().len(), my_cm_state::MAX_RECENT);
    assert_eq!(store.tree(source).unwrap().unwrap().expanded().len(), 1);
}

#[test]
fn two_processes_write_at_once_and_see_each_others_writes() {
    const TEST: &str = "two_processes_write_at_once_and_see_each_others_writes";
    if let Some(role) = common::role() {
        let (path, shared) = (common::var(common::PATH), common::var(common::SHARED));
        let source = SourceId::parse(&common::var(common::VALUE)).unwrap();
        match role.as_str() {
            "writer" => write_as(1, Path::new(&path), Path::new(&shared), source),
            "checker" => check_all(Path::new(&path), Path::new(&shared), source),
            other => panic!("{other}"),
        }
        return;
    }
    let root = folder();
    let path = root.path().join("state.sqlite");
    let shared = root.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    let source = SourceId::generate();
    let mut other = common::spawn(TEST, "writer", &path, &shared, &source.to_string());
    let parent = thread::spawn({
        let (path, shared) = (path.clone(), shared.clone());
        move || write_as(0, &path, &shared, source)
    });
    common::wait_for(&shared.join("ready-0"));
    common::wait_for(&shared.join("ready-1"));
    common::signal(&shared.join("go"));
    parent.join().unwrap();
    assert!(other.wait().unwrap().success(), "the other writer failed");
    // Both views: this process's and another's.
    check_all(&path, &shared, source);
    common::run(TEST, "checker", &path, &shared, &source.to_string());
}

#[test]
fn processes_opening_a_new_database_at_once_make_it_once() {
    const TEST: &str = "processes_opening_a_new_database_at_once_make_it_once";
    const PROCESSES: usize = 8;
    if let Some(role) = common::role() {
        assert_eq!(role, "opener");
        let (path, shared) = (common::var(common::PATH), common::var(common::SHARED));
        let n = common::var(common::VALUE);
        common::signal(&Path::new(&shared).join(format!("ready-{n}")));
        common::wait_for(&Path::new(&shared).join("go"));
        let opened = Store::open(Path::new(&path)).unwrap();
        assert!(opened.recovery.is_none());
        let key = ConnectionKey::new(SourceId::generate(), ConnectionId::generate());
        opened.store.approve(key, &digest(1), UNIX_EPOCH).unwrap();
        assert!(opened.store.is_approved(key, &digest(1)).unwrap());
        return;
    }
    let root = folder();
    let path = root.path().join("my-cm").join("state.sqlite");
    let shared = root.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    let children: Vec<_> = (0..PROCESSES)
        .map(|n| common::spawn(TEST, "opener", &path, &shared, &n.to_string()))
        .collect();
    for n in 0..PROCESSES {
        common::wait_for(&shared.join(format!("ready-{n}")));
    }
    common::signal(&shared.join("go"));
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    let store = Store::open(&path).unwrap().store;
    assert_eq!(store.damaged_copies().unwrap().len(), 0);
    drop(store);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: u32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION);
    let approvals: i64 = conn
        .query_row("SELECT count(*) FROM approvals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(approvals, i64::try_from(PROCESSES).unwrap());
}

#[test]
fn threads_share_one_handle_and_a_second_open_is_refused() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let store = Arc::new(Store::open(&path).unwrap().store);
    // The same store by another spelling of its path is the same store.
    std::os::unix::fs::symlink(root.path(), root.path().join("again")).unwrap();
    for other in [path.clone(), root.path().join("again").join("state.sqlite")] {
        assert!(matches!(
            Store::open(&other).unwrap_err(),
            StateError::AlreadyOpen
        ));
    }
    // Another store in the same process is fine.
    let elsewhere = folder();
    let second = Store::open(&elsewhere.path().join("state.sqlite"))
        .unwrap()
        .store;
    let start = Arc::new(Barrier::new(4));
    let source = SourceId::generate();
    let workers: Vec<_> = (0..4_usize)
        .map(|n| {
            let (store, start) = (store.clone(), start.clone());
            thread::spawn(move || {
                start.wait();
                for i in 0..50 {
                    let key = ConnectionKey::new(source, ConnectionId::generate());
                    store
                        .approve(key, &digest(n * 100 + i), UNIX_EPOCH)
                        .unwrap();
                    store.record_opened(key, UNIX_EPOCH).unwrap();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(store.recent().unwrap().len(), my_cm_state::MAX_RECENT);
    assert!(second.recent().unwrap().is_empty());
    // Once the handle is gone, the store opens again.
    drop(Arc::into_inner(store).unwrap());
    Store::open(&path).unwrap();
}

#[test]
fn a_writer_held_up_too_long_gives_up_while_readers_go_on() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let store = Store::open(&path).unwrap().store;
    let key = ConnectionKey::new(SourceId::generate(), ConnectionId::generate());
    store.record_opened(key, UNIX_EPOCH).unwrap();
    let holder = rusqlite::Connection::open(&path).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE;").unwrap();
    // The write-ahead log lets readers read while a writer holds the lock.
    assert_eq!(store.recent().unwrap().len(), 1);
    let started = Instant::now();
    let error = store.approve(key, &digest(1), UNIX_EPOCH).unwrap_err();
    let waited = started.elapsed();
    assert!(matches!(error, StateError::Busy(_)), "{error:?}");
    assert!(
        waited >= BUSY_TIMEOUT - Duration::from_millis(50),
        "{waited:?}"
    );
    assert!(waited < BUSY_TIMEOUT * 3, "{waited:?}");
    holder.execute_batch("ROLLBACK;").unwrap();
    store.approve(key, &digest(1), UNIX_EPOCH).unwrap();
    assert!(store.is_approved(key, &digest(1)).unwrap());
}
