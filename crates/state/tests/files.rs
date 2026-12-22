//! The store on disk: where and how its files are made, and what happens to damaged ones.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

mod common;

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use my_cm_model::{ConnectionId, PowersDigest, SourceId};
use my_cm_state::{
    ConnectionKey, Damage, Journal, MAX_DAMAGED_COPIES, Opened, SCHEMA_VERSION, StateError, Store,
};

/// A private folder for one test, under `TMPDIR`.
fn folder() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("my-cm-state-")
        .tempdir()
        .unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn open(path: &Path) -> Opened {
    Store::open(path).unwrap()
}

fn key() -> ConnectionKey {
    ConnectionKey::new(SourceId::generate(), ConnectionId::generate())
}

fn digest() -> PowersDigest {
    PowersDigest::from_bytes([9; 32])
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The names in a folder, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_new_store_is_private_and_uses_the_write_ahead_log() {
    let root = folder();
    let path = root.path().join("my-cm").join("state.sqlite");
    let opened = open(&path);
    assert!(opened.recovery.is_none());
    let store = opened.store;
    assert_eq!(mode(&root.path().join("my-cm")), 0o700);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(store.journal(), Journal::WriteAheadLog);
    assert_eq!(store.path(), Some(fs::canonicalize(&path).unwrap()));
    store.approve(key(), &digest(), UNIX_EPOCH).unwrap();
    // SQLite gives its own files the database file's mode.
    for suffix in ["-wal", "-shm"] {
        assert_eq!(mode(&sibling(&path, suffix)), 0o600, "{suffix}");
    }
}

#[test]
fn what_is_written_is_there_after_reopening() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let (approved, withdrawn) = (key(), key());
    {
        let store = open(&path).store;
        store.approve(approved, &digest(), UNIX_EPOCH).unwrap();
        store.approve(withdrawn, &digest(), UNIX_EPOCH).unwrap();
        store.withdraw(withdrawn).unwrap();
        store.record_opened(approved, UNIX_EPOCH).unwrap();
    }
    let store = open(&path).store;
    assert!(store.is_approved(approved, &digest()).unwrap());
    assert!(!store.is_approved(withdrawn, &digest()).unwrap());
    assert_eq!(store.recent().unwrap().len(), 1);
}

#[test]
fn wider_modes_of_our_own_files_and_folder_are_narrowed() {
    let root = folder();
    let dir = root.path().join("my-cm");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let path = dir.join("state.sqlite");
    fs::write(&path, b"").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    open(&path);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&path), 0o600);
    // A file of ours the user cannot even read is ours to set right, not damage.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let opened = open(&path);
    assert!(opened.recovery.is_none());
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn a_folder_others_can_write_to_is_refused() {
    let root = folder();
    let dir = root.path().join("shared");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
    let error = Store::open(&dir.join("state.sqlite")).unwrap_err();
    assert!(matches!(error, StateError::UnsafeFolder(_)), "{error:?}");
    assert!(!dir.join("state.sqlite").exists());

    let below = dir.join("below");
    fs::create_dir(&below).unwrap();
    fs::set_permissions(&below, fs::Permissions::from_mode(0o700)).unwrap();
    let error = Store::open(&below.join("state.sqlite")).unwrap_err();
    assert!(matches!(error, StateError::UnsafeFolder(_)), "{error:?}");
}

#[test]
fn a_relative_path_is_refused() {
    let error = Store::open(Path::new("state.sqlite")).unwrap_err();
    assert!(matches!(error, StateError::Io { .. }), "{error:?}");
}

#[test]
fn a_linked_folder_is_resolved_once() {
    let root = folder();
    let real = root.path().join("real");
    fs::create_dir(&real).unwrap();
    symlink(&real, root.path().join("link")).unwrap();
    let store = open(&root.path().join("link").join("state.sqlite")).store;
    assert_eq!(
        store.path(),
        Some(fs::canonicalize(&real).unwrap().join("state.sqlite"))
    );
    assert!(real.join("state.sqlite").is_file());
}

/// Opens `path`, expects it to be moved aside for `damage`, and returns the copy's path.
fn expect_recovery(path: &Path, damage: Damage) -> PathBuf {
    let opened = open(path);
    let recovery = opened.recovery.expect("the damaged file was moved aside");
    assert_eq!(recovery.damage, damage);
    // The fresh store works and is empty.
    let key = key();
    assert!(!opened.store.is_approved(key, &digest()).unwrap());
    opened.store.approve(key, &digest(), UNIX_EPOCH).unwrap();
    assert!(opened.store.is_approved(key, &digest()).unwrap());
    assert_eq!(mode(path), 0o600);
    assert!(
        opened
            .store
            .damaged_copies()
            .unwrap()
            .contains(recovery.moved_to.as_ref().expect("a copy was kept"))
    );
    recovery.moved_to.unwrap()
}

#[test]
fn a_file_that_is_not_a_database_is_moved_aside_and_kept() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    fs::write(
        &path,
        b"this is not a database, but someone's text file\n".repeat(200),
    )
    .unwrap();
    let copy = expect_recovery(&path, Damage::NotADatabase);
    assert!(
        copy.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("state.sqlite.damaged-")
    );
    assert_eq!(
        fs::read(&copy).unwrap(),
        b"this is not a database, but someone's text file\n".repeat(200)
    );
    // Opened again: nothing more to recover.
    assert!(open(&path).recovery.is_none());
}

#[test]
fn a_database_with_a_corrupt_page_is_moved_aside() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    {
        let store = open(&path).store;
        for _ in 0..200 {
            store.record_opened(key(), UNIX_EPOCH).unwrap();
            store.approve(key(), &digest(), UNIX_EPOCH).unwrap();
        }
    }
    assert!(
        !sibling(&path, "-wal").exists(),
        "the log was checkpointed on close"
    );
    let mut file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    // Page 2 onwards (4,096-byte pages): table pages, not the header.
    file.seek(SeekFrom::Start(4096 + 8)).unwrap();
    file.write_all(&[0xA5; 3000]).unwrap();
    drop(file);
    expect_recovery(&path, Damage::Corrupt);
}

#[test]
fn another_programs_database_is_moved_aside() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    {
        let other = rusqlite::Connection::open(&path).unwrap();
        other
            .execute_batch("CREATE TABLE notes (text TEXT); INSERT INTO notes VALUES ('mine');")
            .unwrap();
    }
    let copy = expect_recovery(&path, Damage::NotOurs);
    let other = rusqlite::Connection::open(&copy).unwrap();
    let text: String = other
        .query_row("SELECT text FROM notes", [], |row| row.get(0))
        .unwrap();
    assert_eq!(text, "mine");
}

#[test]
fn things_that_are_not_files_are_moved_aside_and_link_targets_left_alone() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("inside"), b"kept").unwrap();
    let copy = expect_recovery(&path, Damage::NotARegularFile);
    assert_eq!(fs::read(copy.join("inside")).unwrap(), b"kept");

    let root = folder();
    let path = root.path().join("state.sqlite");
    let target = root.path().join("target");
    fs::write(&target, b"not ours to touch").unwrap();
    symlink(&target, &path).unwrap();
    let copy = expect_recovery(&path, Damage::NotARegularFile);
    assert!(
        fs::symlink_metadata(&copy)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&target).unwrap(), b"not ours to touch");

    // A link in place of the write-ahead log moves the whole set aside.
    let root = folder();
    let path = root.path().join("state.sqlite");
    drop(open(&path));
    symlink(&target, sibling(&path, "-wal")).unwrap();
    let copy = expect_recovery(&path, Damage::NotARegularFile);
    assert!(
        fs::symlink_metadata(sibling(&copy, "-wal"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&target).unwrap(), b"not ours to touch");
}

#[test]
fn a_damaged_databases_log_goes_with_it_and_is_never_replayed_into_the_fresh_one() {
    // SQLite reads a page from the log when the log holds it, page 1 with the header included:
    // beside another database's log, a short file (an empty database to SQLite) and a long
    // unreadable one both read as that other database, which is not ours.
    let cases: [(&[u8], Damage); 2] = [
        (b"garbage", Damage::NotOurs),
        (&[0x5A; 8192], Damage::NotOurs),
    ];
    for (content, damage) in cases {
        let root = folder();
        let path = root.path().join("state.sqlite");
        // A healthy log of another database, left beside a damaged one.
        let other = root.path().join("other.sqlite");
        let writer = rusqlite::Connection::open(&other).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE planted (x); INSERT INTO planted VALUES (1);",
            )
            .unwrap();
        fs::copy(sibling(&other, "-wal"), sibling(&path, "-wal")).unwrap();
        drop(writer);
        fs::write(&path, content).unwrap();
        let opened = open(&path);
        let recovery = opened.recovery.unwrap();
        assert_eq!(recovery.damage, damage);
        assert!(sibling(recovery.moved_to.as_ref().unwrap(), "-wal").is_file());
        drop(opened.store);
        let fresh = rusqlite::Connection::open(&path).unwrap();
        let planted: i64 = fresh
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'planted'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(planted, 0, "{damage:?}");
    }
}

#[test]
fn only_the_newest_damaged_copies_are_kept() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let unrelated = root.path().join("state.sqlite.damaged-notes.txt");
    fs::write(&unrelated, b"the user's").unwrap();
    let mut copies = Vec::new();
    for round in 0..MAX_DAMAGED_COPIES + 2 {
        fs::write(&path, format!("garbage {round}")).unwrap();
        copies.push(open(&path).recovery.unwrap().moved_to.unwrap());
    }
    let store = open(&path).store;
    let kept = store.damaged_copies().unwrap();
    let newest: Vec<PathBuf> = copies
        .iter()
        .rev()
        .take(MAX_DAMAGED_COPIES)
        .cloned()
        .collect();
    assert_eq!(kept, newest);
    for gone in copies.iter().take(2) {
        assert!(!gone.exists(), "{gone:?}");
    }
    let last = format!("garbage {}", MAX_DAMAGED_COPIES + 1);
    assert_eq!(fs::read(&kept[0]).unwrap(), last.as_bytes());
    assert_eq!(fs::read(&unrelated).unwrap(), b"the user's");
}

#[test]
fn a_newer_database_is_refused_and_left_exactly_as_it_is() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    drop(open(&path));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = DELETE; PRAGMA user_version = {};
             CREATE TABLE from_the_future (x); INSERT INTO from_the_future VALUES (1);",
            SCHEMA_VERSION + 1
        ))
        .unwrap();
    }
    let before = fs::read(&path).unwrap();
    let before_names = names(root.path());
    let error = Store::open(&path).unwrap_err();
    match error {
        StateError::Newer { found, supported } => {
            assert_eq!(found, SCHEMA_VERSION + 1);
            assert_eq!(supported, SCHEMA_VERSION);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(names(root.path()), before_names);
    // my-cm then runs with a store in memory.
    let fallback = Store::in_memory().unwrap();
    assert_eq!(fallback.journal(), Journal::Memory);
}

#[test]
fn times_survive_a_reopen_to_the_millisecond() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let when = UNIX_EPOCH + Duration::from_millis(1_766_400_123_456);
    let key = key();
    open(&path).store.approve(key, &digest(), when).unwrap();
    let approval = open(&path).store.approval(key).unwrap().unwrap();
    assert_eq!(approval.approved, when);
}

fn key_from(text: &str) -> ConnectionKey {
    let (source, connection) = text.split_once(':').unwrap();
    ConnectionKey::new(
        SourceId::parse(source).unwrap(),
        ConnectionId::parse(connection).unwrap(),
    )
}

fn key_text(key: ConnectionKey) -> String {
    format!("{}:{}", key.source, key.connection)
}

#[test]
fn a_damaged_database_another_process_has_open_is_left_alone() {
    const TEST: &str = "a_damaged_database_another_process_has_open_is_left_alone";
    if let Some(role) = common::role() {
        assert_eq!(role, "opener");
        match Store::open(Path::new(&common::var(common::PATH))).unwrap_err() {
            StateError::DamagedInUse(Damage::HardLinked) => {}
            other => panic!("{other:?}"),
        }
        return;
    }
    let root = folder();
    let path = root.path().join("state.sqlite");
    let first = open(&path).store;
    let key = key();
    first.approve(key, &digest(), UNIX_EPOCH).unwrap();
    // A second name for the file makes it damaged for whoever opens it next.
    let other_name = root.path().join("elsewhere");
    fs::hard_link(&path, &other_name).unwrap();
    let before = names(root.path());
    common::run(TEST, "opener", &path, root.path(), "");
    // Nothing was moved, and the first process goes on with the same file: a withdrawal there
    // is the only one, never split from a copy the other process would have started.
    assert_eq!(names(root.path()), before);
    assert!(first.is_approved(key, &digest()).unwrap());
    assert!(first.withdraw(key).unwrap());
    assert!(!first.is_approved(key, &digest()).unwrap());
    drop(first);
    // Alone, the next open moves it aside; the other name still has what the file held.
    let copy = expect_recovery(&path, Damage::HardLinked);
    assert!(copy.is_file());
    assert!(other_name.is_file());
    let conn = rusqlite::Connection::open(&other_name).unwrap();
    let tables: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
        .unwrap();
    assert!(tables > 0);
}

#[test]
fn processes_share_the_lock_file_and_a_link_there_is_refused() {
    const TEST: &str = "processes_share_the_lock_file_and_a_link_there_is_refused";
    if let Some(role) = common::role() {
        let store = open(Path::new(&common::var(common::PATH))).store;
        let key = key_from(&common::var(common::VALUE));
        match role.as_str() {
            "approver" => store.approve(key, &digest(), UNIX_EPOCH).unwrap(),
            "checker" => assert!(!store.is_approved(key, &digest()).unwrap()),
            other => panic!("{other}"),
        }
        return;
    }
    let root = folder();
    let path = root.path().join("state.sqlite");
    let first = open(&path).store;
    let lock = sibling(&path, ".lock");
    assert!(fs::symlink_metadata(&lock).unwrap().is_file());
    assert_eq!(mode(&lock), 0o600);
    let key = key();
    // Another process opens the store while this one has it open.
    common::run(TEST, "approver", &path, root.path(), &key_text(key));
    assert!(first.is_approved(key, &digest()).unwrap());
    first.withdraw(key).unwrap();
    common::run(TEST, "checker", &path, root.path(), &key_text(key));
    drop(first);

    fs::remove_file(&lock).unwrap();
    let target = root.path().join("target");
    fs::write(&target, b"the user's").unwrap();
    symlink(&target, &lock).unwrap();
    match Store::open(&path).unwrap_err() {
        StateError::Io {
            step: my_cm_state::IoStep::Lock,
            ..
        } => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&target).unwrap(), b"the user's");
}

#[test]
fn a_new_copy_is_kept_even_when_older_ones_carry_later_times() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    // Three copies named after the clock went back: their names carry later times.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let future: Vec<PathBuf> = (1..=3)
        .map(|n| {
            let copy = root
                .path()
                .join(format!("state.sqlite.damaged-{}", now + 1000 * n));
            fs::write(&copy, format!("copy {n}")).unwrap();
            copy
        })
        .collect();
    fs::write(&path, b"damaged now").unwrap();
    let opened = open(&path);
    let made = opened.recovery.unwrap().moved_to.unwrap();
    // The copy just made is there, with what the database held.
    assert_eq!(fs::read(&made).unwrap(), b"damaged now");
    // Of the others, the newest by their names are kept, up to the limit with the new one.
    let kept = opened.store.damaged_copies().unwrap();
    assert_eq!(kept.len(), MAX_DAMAGED_COPIES);
    assert!(kept.contains(&made));
    assert!(kept.contains(&future[2]) && kept.contains(&future[1]));
    assert!(!future[0].exists());
}

/// Makes `path` damaged although it holds nothing: a second name for an empty file.
fn empty_and_linked(path: &Path, link: &Path, one_page: bool) {
    if one_page {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch("PRAGMA user_version = 7;").unwrap();
    } else {
        fs::write(path, b"").unwrap();
    }
    fs::hard_link(path, link).unwrap();
}

#[test]
fn a_damaged_file_that_never_held_data_is_removed_and_pushes_no_copy_out() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    fs::write(&path, b"a real copy, as far as anyone knows").unwrap();
    let real = expect_recovery(&path, Damage::NotADatabase);
    for round in 0..MAX_DAMAGED_COPIES + 2 {
        fs::remove_file(&path).unwrap();
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(sibling(&path, suffix));
        }
        let link = root.path().join(format!("link-{round}"));
        empty_and_linked(&path, &link, round % 2 == 1);
        let opened = open(&path);
        let recovery = opened.recovery.unwrap();
        assert_eq!(recovery.damage, Damage::HardLinked);
        assert_eq!(recovery.moved_to, None, "round {round}");
        assert_eq!(
            opened.store.damaged_copies().unwrap(),
            std::slice::from_ref(&real)
        );
        // The other name was not touched.
        assert!(link.is_file());
    }
    assert_eq!(
        fs::read(&real).unwrap(),
        b"a real copy, as far as anyone knows"
    );
}

#[test]
fn a_schema_changed_by_something_else_is_moved_aside() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    drop(open(&path));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE planted (x);").unwrap();
    }
    let copy = expect_recovery(&path, Damage::NotOurs);
    assert!(copy.is_file());
    let fresh = rusqlite::Connection::open(&path).unwrap();
    let planted: i64 = fresh
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name = 'planted'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(planted, 0);
}

#[test]
fn a_value_larger_than_any_written_is_refused_not_read() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let source = SourceId::generate();
    {
        let opened = open(&path);
        opened
            .store
            .save_tree(source, &my_cm_state::TreeState::new())
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        conn.execute(
            "INSERT INTO tree_expanded (source, path) VALUES (?1, ?2)",
            rusqlite::params![
                source.as_uuid().into_bytes().as_slice(),
                "x".repeat(100_000)
            ],
        )
        .unwrap();
    }
    let opened = open(&path);
    match opened.recovery {
        Some(recovery) => assert_eq!(recovery.damage, Damage::OutOfBounds),
        None => panic!("opened with the value in it"),
    }
}

#[test]
fn a_schema_beyond_the_limits_is_moved_aside() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    // Many more objects than the schema has (no limit is set on their number), and a table
    // wider than the column limit.
    let many: String = (0..100)
        .map(|n| format!("CREATE TABLE planted{n} (x);"))
        .collect();
    let columns: Vec<String> = (0..100).map(|n| format!("c{n}")).collect();
    let wide = format!("CREATE TABLE wide ({});", columns.join(", "));
    // Too many objects are not ours; a table SQLite will not parse under the limits is a
    // malformed schema to it.
    for (planted, damage) in [(many, Damage::NotOurs), (wide, Damage::Corrupt)] {
        drop(open(&path));
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(&planted).unwrap();
        }
        let recovery = open(&path).recovery.expect("moved aside");
        assert_eq!(recovery.damage, damage);
        assert!(recovery.moved_to.unwrap().is_file());
    }
}
