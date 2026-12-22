//! Opening a database of every older schema version keeps what it holds.
//!
//! Each version has a fixture, built from **a frozen copy** of that version's statements and
//! rows written by hand, never from the crate's own (later) code: a migration that changed or
//! lost what an older version wrote fails here. When version N+1 is added, the fixture of
//! version N stays as it is and a fixture for N+1 is added.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use my_cm_model::{ConnectionId, CredentialName, Host, Port, PowersDigest, SourceId};
use my_cm_sources::ItemPath;
use my_cm_state::{
    Bell, ConnectionKey, CredentialService, CredentialTarget, CursorShape, DownloadFolder,
    NameClash, SCHEMA_VERSION, Store, Switch, TreeRow, WindowState,
};

fn folder() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("my-cm-state-")
        .tempdir()
        .unwrap()
}

const SOURCE: &str = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c01";
const CONNECTION: &str = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c02";

fn key() -> ConnectionKey {
    ConnectionKey::new(
        SourceId::parse(SOURCE).unwrap(),
        ConnectionId::parse(CONNECTION).unwrap(),
    )
}

/// Version 1's statements, frozen on 2026-12-22. Never edited.
const V1_FROZEN: &str = r"
CREATE TABLE recent (
    source BLOB NOT NULL CHECK (length(source) = 16),
    connection BLOB NOT NULL CHECK (length(connection) = 16),
    opened_ms INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY (source, connection)
) STRICT, WITHOUT ROWID;
CREATE INDEX recent_by_seq ON recent (seq);
CREATE TABLE window (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    width INTEGER NOT NULL CHECK (width BETWEEN 1 AND 32767),
    height INTEGER NOT NULL CHECK (height BETWEEN 1 AND 32767),
    maximized INTEGER NOT NULL CHECK (maximized IN (0, 1)),
    pane_width INTEGER NOT NULL CHECK (pane_width BETWEEN 0 AND 32767)
) STRICT;
CREATE TABLE current_row (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source BLOB NOT NULL CHECK (length(source) = 16),
    path TEXT NOT NULL CHECK (length(CAST(path AS BLOB)) <= 4096)
) STRICT;
CREATE TABLE tree (
    source BLOB PRIMARY KEY CHECK (length(source) = 16)
) STRICT, WITHOUT ROWID;
CREATE TABLE tree_expanded (
    source BLOB NOT NULL REFERENCES tree (source) ON DELETE CASCADE,
    path TEXT NOT NULL CHECK (length(CAST(path AS BLOB)) <= 4096),
    PRIMARY KEY (source, path)
) STRICT, WITHOUT ROWID;
CREATE TABLE overrides (
    source BLOB NOT NULL CHECK (length(source) = 16),
    connection BLOB NOT NULL CHECK (length(connection) = 16),
    font_size INTEGER CHECK (font_size BETWEEN 6 AND 72),
    color_scheme TEXT CHECK (length(color_scheme) BETWEEN 1 AND 64),
    cursor_shape TEXT CHECK (cursor_shape IN ('block', 'bar', 'underline')),
    cursor_blink INTEGER CHECK (cursor_blink IN (0, 1)),
    scrollback INTEGER CHECK (scrollback BETWEEN 0 AND 100000),
    bell TEXT CHECK (bell IN ('off', 'mark-tab', 'sound')),
    copy_on_select INTEGER CHECK (copy_on_select IN (0, 1)),
    paste_line_break_question INTEGER CHECK (paste_line_break_question IN (0, 1)),
    show_hidden_files INTEGER CHECK (show_hidden_files IN (0, 1)),
    download_to TEXT CHECK (download_to IN ('downloads', 'ask', 'folder')),
    download_folder BLOB CHECK (length(download_folder) BETWEEN 1 AND 4096),
    name_clash TEXT CHECK (name_clash IN ('ask', 'keep-both', 'skip')),
    CHECK ((download_to IS 'folder') = (download_folder IS NOT NULL)),
    PRIMARY KEY (source, connection)
) STRICT, WITHOUT ROWID;
CREATE TABLE switches (
    name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    value INTEGER NOT NULL CHECK (value IN (0, 1))
) STRICT, WITHOUT ROWID;
CREATE TABLE approvals (
    source BLOB NOT NULL CHECK (length(source) = 16),
    connection BLOB NOT NULL CHECK (length(connection) = 16),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    approved_ms INTEGER NOT NULL,
    PRIMARY KEY (source, connection)
) STRICT, WITHOUT ROWID;
CREATE TABLE credential_targets (
    credential_name TEXT NOT NULL CHECK (length(credential_name) BETWEEN 1 AND 128),
    service TEXT NOT NULL CHECK (service IN ('ssh', 'rdp', 'vnc', 'rdp-gateway')),
    host TEXT NOT NULL CHECK (length(CAST(host AS BLOB)) BETWEEN 1 AND 300),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    allowed_ms INTEGER NOT NULL,
    PRIMARY KEY (credential_name, service, host, port)
) STRICT, WITHOUT ROWID;
PRAGMA application_id = 1836671853;
PRAGMA user_version = 1;
";

/// Version 1's rows, frozen with it: one of each kind of state.
const V1_ROWS: &str = r"
INSERT INTO recent VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', x'0193b2c47d1e7a3b9c4d5e6f7a8b9c02', 1766400000000, 1);
INSERT INTO window VALUES (1, 1280, 800, 1, 264);
INSERT INTO current_row VALUES (1, x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', 'Production/web-01.toml');
INSERT INTO tree VALUES (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01');
INSERT INTO tree_expanded VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', ''),
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', 'Production');
INSERT INTO overrides VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', x'0193b2c47d1e7a3b9c4d5e6f7a8b9c02',
     14, 'Production red', 'bar', 1, 20000, 'sound', 0, 0, 1, 'folder',
     CAST('/home/u/Transfers' AS BLOB), 'skip');
INSERT INTO switches VALUES ('paste-line-break-question', 0);
INSERT INTO approvals VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', x'0193b2c47d1e7a3b9c4d5e6f7a8b9c02',
     x'0707070707070707070707070707070707070707070707070707070707070707', 1766400000000);
INSERT INTO credential_targets VALUES
    ('team-deploy', 'ssh', 'db.example.org', 22, 1766400000000);
";

/// Builds a database at version `version` at `path`, with its frozen rows.
fn fixture(version: u32, path: &Path) {
    match version {
        // Version 0: an empty file, as a first start leaves before SQLite writes anything.
        0 => fs::write(path, b"").unwrap(),
        1 => {
            let conn = rusqlite::Connection::open(path).unwrap();
            conn.execute_batch(V1_FROZEN).unwrap();
            conn.execute_batch(V1_ROWS).unwrap();
        }
        other => panic!("no fixture for version {other}: add one with the migration"),
    }
}

fn at(millis: u64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_millis(millis)
}

/// What the fixture of `version` must still say after opening.
fn check(version: u32, store: &Store) {
    if version == 0 {
        assert!(store.recent().unwrap().is_empty());
        assert_eq!(store.window().unwrap(), None);
        assert!(store.switch(Switch::PasteLineBreakQuestion).unwrap());
        return;
    }
    let key = key();
    let recent = store.recent().unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].key, key);
    assert_eq!(recent[0].opened, at(1_766_400_000_000));
    assert_eq!(
        store.window().unwrap(),
        Some(WindowState {
            width: 1280,
            height: 800,
            maximized: true,
            pane_width: 264
        })
    );
    assert_eq!(
        store.current_row().unwrap(),
        Some(TreeRow {
            source: key.source,
            path: ItemPath::parse("Production/web-01.toml").unwrap()
        })
    );
    let tree = store.tree(key.source).unwrap().unwrap();
    assert!(tree.is_expanded(&ItemPath::root()));
    assert!(tree.is_expanded(&ItemPath::parse("Production").unwrap()));
    assert_eq!(tree.expanded().len(), 2);
    let overrides = store.overrides(key).unwrap();
    assert_eq!(overrides.font_size.map(|size| size.points()), Some(14));
    assert_eq!(
        overrides.color_scheme.as_ref().map(|name| name.as_str()),
        Some("Production red")
    );
    assert_eq!(overrides.cursor_shape, Some(CursorShape::Bar));
    assert_eq!(overrides.cursor_blink, Some(true));
    assert_eq!(
        overrides.scrollback.map(|lines| lines.lines()),
        Some(20_000)
    );
    assert_eq!(overrides.bell, Some(Bell::Sound));
    assert_eq!(overrides.copy_on_select, Some(false));
    assert_eq!(overrides.paste_line_break_question, Some(false));
    assert_eq!(overrides.show_hidden_files, Some(true));
    match &overrides.download_folder {
        Some(DownloadFolder::Folder(path)) => {
            assert_eq!(path.as_path(), Path::new("/home/u/Transfers"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(overrides.name_clash, Some(NameClash::Skip));
    assert!(!store.switch(Switch::PasteLineBreakQuestion).unwrap());
    assert!(
        store
            .is_approved(key, &PowersDigest::from_bytes([7; 32]))
            .unwrap()
    );
    let name = CredentialName::new("team-deploy").unwrap();
    let target = CredentialTarget::new(
        CredentialService::Ssh,
        Host::parse("db.example.org").unwrap(),
        Port::SSH,
    );
    assert!(store.is_credential_allowed(&name, &target).unwrap());
}

/// The schema's statements, as SQLite keeps them, in order.
fn statements(path: &Path) -> Vec<(String, String)> {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.prepare("SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn every_version_opens_with_what_it_held() {
    for version in 0..=SCHEMA_VERSION {
        let root = folder();
        let path = root.path().join("state.sqlite");
        fixture(version, &path);
        let opened = Store::open(&path).unwrap();
        assert!(opened.recovery.is_none(), "version {version}");
        check(version, &opened.store);
        drop(opened);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let reached: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(reached, SCHEMA_VERSION, "from version {version}");
    }
}

#[test]
fn a_migrated_database_has_the_schema_of_a_new_one() {
    let fresh_root = folder();
    let fresh: PathBuf = fresh_root.path().join("state.sqlite");
    drop(Store::open(&fresh).unwrap());
    for version in 0..=SCHEMA_VERSION {
        let root = folder();
        let path = root.path().join("state.sqlite");
        fixture(version, &path);
        drop(Store::open(&path).unwrap());
        assert_eq!(
            statements(&path),
            statements(&fresh),
            "from version {version}"
        );
    }
}
