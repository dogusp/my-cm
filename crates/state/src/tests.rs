//! Unit tests of the store's behaviour, in memory, and of its schema.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use my_cm_model::{ConnectionId, CredentialName, Host, Port, PowersDigest, Protocol, SourceId};
use my_cm_sources::ItemPath;

use crate::*;

fn store() -> Store {
    Store::in_memory().unwrap()
}

fn key() -> ConnectionKey {
    ConnectionKey::new(SourceId::generate(), ConnectionId::generate())
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_766_000_000 + seconds)
}

fn path(text: &str) -> ItemPath {
    ItemPath::parse(text).unwrap()
}

fn digest(byte: u8) -> PowersDigest {
    PowersDigest::from_bytes([byte; 32])
}

/// Every table and column of the schema, with its declared type. A new column is added here in
/// the same change as its migration, after checking it cannot hold a secret.
const SCHEMA: &[(&str, &[(&str, &str)])] = &[
    (
        "approvals",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("digest", "BLOB"),
            ("approved_ms", "INTEGER"),
        ],
    ),
    (
        "credential_targets",
        &[
            ("credential_name", "TEXT"),
            ("service", "TEXT"),
            ("host", "TEXT"),
            ("port", "INTEGER"),
            ("allowed_ms", "INTEGER"),
        ],
    ),
    (
        "current_row",
        &[("id", "INTEGER"), ("source", "BLOB"), ("path", "TEXT")],
    ),
    (
        "overrides",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("font_size", "INTEGER"),
            ("color_scheme", "TEXT"),
            ("cursor_shape", "TEXT"),
            ("cursor_blink", "INTEGER"),
            ("scrollback", "INTEGER"),
            ("bell", "TEXT"),
            ("copy_on_select", "INTEGER"),
            ("paste_line_break_question", "INTEGER"),
            ("show_hidden_files", "INTEGER"),
            ("download_to", "TEXT"),
            ("download_folder", "BLOB"),
            ("name_clash", "TEXT"),
        ],
    ),
    (
        "recent",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("opened_ms", "INTEGER"),
            ("seq", "INTEGER"),
        ],
    ),
    ("switches", &[("name", "TEXT"), ("value", "INTEGER")]),
    ("tree", &[("source", "BLOB")]),
    ("tree_expanded", &[("source", "BLOB"), ("path", "TEXT")]),
    (
        "window",
        &[
            ("id", "INTEGER"),
            ("width", "INTEGER"),
            ("height", "INTEGER"),
            ("maximized", "INTEGER"),
            ("pane_width", "INTEGER"),
        ],
    ),
];

fn raw(store: &Store) -> std::sync::MutexGuard<'_, rusqlite::Connection> {
    store.conn.lock().unwrap()
}

fn schema_of(conn: &rusqlite::Connection) -> Vec<(String, Vec<(String, String)>)> {
    let mut tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables.retain(|name| !name.starts_with("sqlite_"));
    tables
        .into_iter()
        .map(|table| {
            let columns = conn
                .prepare("SELECT name, type FROM pragma_table_info(?1) ORDER BY cid")
                .unwrap()
                .query_map([&table], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            (table, columns)
        })
        .collect()
}

#[test]
fn no_column_can_hold_a_secret() {
    let store = store();
    let found = schema_of(&raw(&store));
    let expected: Vec<(String, Vec<(String, String)>)> = SCHEMA
        .iter()
        .map(|(table, columns)| {
            (
                (*table).to_owned(),
                columns
                    .iter()
                    .map(|(name, kind)| ((*name).to_owned(), (*kind).to_owned()))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        found, expected,
        "the schema changed: review it for secrets, then update SCHEMA"
    );
    for (table, columns) in &found {
        for name in std::iter::once(table).chain(columns.iter().map(|(name, _)| name)) {
            for word in [
                "password",
                "passphrase",
                "secret",
                "token",
                "private",
                "key",
                "pin",
                "otp",
            ] {
                assert!(
                    !name.contains(word),
                    "{table}.{name} is named like a secret"
                );
            }
        }
    }
}

#[test]
fn the_store_is_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Store>();
}

#[test]
fn bounds_are_checked_by_the_schema_too() {
    let store = store();
    let conn = raw(&store);
    let source = [1_u8; 16];
    for sql in [
        "INSERT INTO overrides (source, connection, font_size) VALUES (?1, ?1, 5)",
        "INSERT INTO overrides (source, connection, scrollback) VALUES (?1, ?1, 100001)",
        "INSERT INTO overrides (source, connection, bell) VALUES (?1, ?1, 'loud')",
        "INSERT INTO overrides (source, connection, download_to) VALUES (?1, ?1, 'folder')",
        "INSERT INTO approvals (source, connection, digest, approved_ms) VALUES (?1, ?1, ?1, 0)",
        "INSERT INTO recent (source, connection, opened_ms, seq) VALUES (x'01', ?1, 0, 1)",
        "INSERT INTO window (id, width, height, maximized, pane_width) VALUES (1, 0, 1, 0, 0)",
        "INSERT INTO window (id, width, height, maximized, pane_width) VALUES (2, 1, 1, 0, 0)",
        "INSERT INTO switches (name, value) VALUES ('x', 2)",
        "INSERT INTO current_row (id, source, path) VALUES (1, ?1, zeroblob(10))",
    ] {
        let params: &[&dyn rusqlite::ToSql] = if sql.contains("?1") { &[&source] } else { &[] };
        assert!(conn.execute(sql, params).is_err(), "accepted: {sql}");
    }
    let long = "a".repeat(4097);
    assert!(
        conn.execute(
            "INSERT INTO current_row (id, source, path) VALUES (1, ?1, ?2)",
            rusqlite::params![source, long],
        )
        .is_err()
    );
}

#[test]
fn triggers_written_into_the_file_do_not_run() {
    let store = store();
    raw(&store)
        .execute_batch(
            "CREATE TRIGGER planted AFTER INSERT ON recent BEGIN
                 INSERT INTO switches (name, value) VALUES ('paste-line-break-question', 0);
             END;",
        )
        .unwrap();
    store.record_opened(key(), at(0)).unwrap();
    assert!(store.switch(Switch::PasteLineBreakQuestion).unwrap());
}

#[test]
fn recent_connections_are_newest_first_and_bounded() {
    let store = store();
    let keys: Vec<ConnectionKey> = (0..MAX_RECENT + 5).map(|_| key()).collect();
    for (n, key) in keys.iter().enumerate() {
        store.record_opened(*key, at(n as u64)).unwrap();
    }
    let recent = store.recent().unwrap();
    assert_eq!(recent.len(), MAX_RECENT);
    assert_eq!(recent[0].key, keys[MAX_RECENT + 4]);
    assert_eq!(recent[0].opened, at((MAX_RECENT + 4) as u64));
    assert_eq!(recent[MAX_RECENT - 1].key, keys[5]);
    // Opening one again puts it first, once, even with an earlier clock.
    store.record_opened(keys[10], at(0)).unwrap();
    let recent = store.recent().unwrap();
    assert_eq!(recent.len(), MAX_RECENT);
    assert_eq!(recent[0].key, keys[10]);
    assert_eq!(recent[0].opened, at(0));
    assert_eq!(recent.iter().filter(|r| r.key == keys[10]).count(), 1);
    assert!(store.forget_recent(keys[10]).unwrap());
    assert!(!store.forget_recent(keys[10]).unwrap());
    assert_eq!(store.recent().unwrap().len(), MAX_RECENT - 1);
}

#[test]
fn times_before_1970_are_kept_as_1970() {
    let store = store();
    let key = key();
    store
        .record_opened(key, UNIX_EPOCH - Duration::from_secs(5))
        .unwrap();
    assert_eq!(store.recent().unwrap()[0].opened, UNIX_EPOCH);
}

#[test]
fn the_window_round_trips_and_refuses_bad_sizes() {
    let store = store();
    assert_eq!(store.window().unwrap(), None);
    let state = WindowState {
        width: 1280,
        height: 800,
        maximized: true,
        pane_width: 264,
    };
    store.save_window(&state).unwrap();
    assert_eq!(store.window().unwrap(), Some(state));
    let bad = WindowState { width: 0, ..state };
    assert!(matches!(
        store.save_window(&bad),
        Err(StateError::Invalid(InvalidValue::WindowSide))
    ));
    assert_eq!(store.window().unwrap(), Some(state));
}

#[test]
fn the_current_row_round_trips() {
    let store = store();
    assert_eq!(store.current_row().unwrap(), None);
    let row = TreeRow {
        source: SourceId::generate(),
        path: path("Production/web-01.toml"),
    };
    store.save_current_row(Some(&row)).unwrap();
    assert_eq!(store.current_row().unwrap(), Some(row.clone()));
    let section = TreeRow {
        source: row.source,
        path: ItemPath::root(),
    };
    store.save_current_row(Some(&section)).unwrap();
    assert_eq!(store.current_row().unwrap(), Some(section));
    store.save_current_row(None).unwrap();
    assert_eq!(store.current_row().unwrap(), None);
}

#[test]
fn the_tree_is_saved_per_source_and_replaced_whole() {
    let store = store();
    let (one, two) = (SourceId::generate(), SourceId::generate());
    assert_eq!(store.tree(one).unwrap(), None);
    // Saved with nothing expanded is not the same as never saved.
    store.save_tree(one, &TreeState::new()).unwrap();
    assert_eq!(store.tree(one).unwrap(), Some(TreeState::new()));
    let state =
        TreeState::from_expanded([ItemPath::root(), path("Production"), path("Production/Web")])
            .unwrap();
    store.save_tree(one, &state).unwrap();
    assert_eq!(store.tree(one).unwrap(), Some(state));
    assert_eq!(store.tree(two).unwrap(), None);
    let smaller = TreeState::from_expanded([path("Staging")]).unwrap();
    store.save_tree(one, &smaller).unwrap();
    assert_eq!(store.tree(one).unwrap(), Some(smaller));
}

fn full_overrides() -> Overrides {
    Overrides {
        font_size: Some(FontSize::new(13).unwrap()),
        color_scheme: Some(SchemeName::new("Production red").unwrap()),
        cursor_shape: Some(CursorShape::Underline),
        cursor_blink: Some(true),
        scrollback: Some(Scrollback::new(0).unwrap()),
        bell: Some(Bell::Sound),
        copy_on_select: Some(false),
        paste_line_break_question: Some(false),
        show_hidden_files: Some(true),
        download_folder: Some(DownloadFolder::Folder(
            DownloadPath::new(PathBuf::from("/home/u/Transfers")).unwrap(),
        )),
        name_clash: Some(NameClash::KeepBoth),
    }
}

#[test]
fn overrides_round_trip_and_empty_ones_are_removed() {
    let store = store();
    let key = key();
    assert_eq!(store.overrides(key).unwrap(), Overrides::default());
    let overrides = full_overrides();
    store.save_overrides(key, &overrides).unwrap();
    assert_eq!(store.overrides(key).unwrap(), overrides);
    for folder in [DownloadFolder::Downloads, DownloadFolder::AskEveryTime] {
        let changed = Overrides {
            download_folder: Some(folder),
            ..overrides.clone()
        };
        store.save_overrides(key, &changed).unwrap();
        assert_eq!(store.overrides(key).unwrap(), changed);
    }
    store.save_overrides(key, &Overrides::default()).unwrap();
    assert_eq!(store.overrides(key).unwrap(), Overrides::default());
    let rows: i64 = raw(&store)
        .query_row("SELECT count(*) FROM overrides", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn the_paste_question_is_the_connections_then_the_users_then_yes() {
    let store = store();
    let (asked, quiet) = (key(), key());
    assert!(store.switch(Switch::PasteLineBreakQuestion).unwrap());
    assert!(store.asks_before_line_break_paste(asked).unwrap());
    let off = Overrides {
        paste_line_break_question: Some(false),
        ..Overrides::default()
    };
    store.save_overrides(quiet, &off).unwrap();
    assert!(!store.asks_before_line_break_paste(quiet).unwrap());
    assert!(store.asks_before_line_break_paste(asked).unwrap());
    store
        .set_switch(Switch::PasteLineBreakQuestion, false)
        .unwrap();
    assert!(!store.asks_before_line_break_paste(asked).unwrap());
    let on = Overrides {
        paste_line_break_question: Some(true),
        ..Overrides::default()
    };
    store.save_overrides(asked, &on).unwrap();
    assert!(store.asks_before_line_break_paste(asked).unwrap());
    // Another override without the question follows the switch.
    let font = Overrides {
        font_size: Some(FontSize::new(20).unwrap()),
        ..Overrides::default()
    };
    store.save_overrides(quiet, &font).unwrap();
    assert!(!store.asks_before_line_break_paste(quiet).unwrap());
    store
        .set_switch(Switch::PasteLineBreakQuestion, true)
        .unwrap();
    assert!(store.asks_before_line_break_paste(quiet).unwrap());
}

#[test]
fn an_approval_answers_only_for_its_digest_and_can_be_withdrawn() {
    let store = store();
    let key = key();
    assert!(!store.is_approved(key, &digest(1)).unwrap());
    assert_eq!(store.approval(key).unwrap(), None);
    store.approve(key, &digest(1), at(7)).unwrap();
    assert!(store.is_approved(key, &digest(1)).unwrap());
    assert!(!store.is_approved(key, &digest(2)).unwrap());
    assert_eq!(
        store.approval(key).unwrap(),
        Some(Approval {
            digest: digest(1),
            approved: at(7)
        })
    );
    // Approving other powers replaces the approval: the old digest no longer answers.
    store.approve(key, &digest(2), at(8)).unwrap();
    assert!(!store.is_approved(key, &digest(1)).unwrap());
    assert!(store.is_approved(key, &digest(2)).unwrap());
    assert!(store.withdraw(key).unwrap());
    assert!(!store.withdraw(key).unwrap());
    assert!(!store.is_approved(key, &digest(2)).unwrap());
    assert_eq!(store.approval(key).unwrap(), None);
}

fn target(service: CredentialService, host: &str, port: u16) -> CredentialTarget {
    CredentialTarget::new(
        service,
        Host::parse(host).unwrap(),
        Port::new(port).unwrap(),
    )
}

#[test]
fn credentials_are_allowed_per_service_host_and_port() {
    let store = store();
    let name = CredentialName::new("team-deploy").unwrap();
    let other = CredentialName::new("team-admin").unwrap();
    let ssh = CredentialService::Ssh;
    let allowed = target(ssh, "DB.example.org", 22);
    assert!(!store.is_credential_allowed(&name, &allowed).unwrap());
    store.allow_credential(&name, &allowed, at(1)).unwrap();
    // The same target, its name in another case.
    assert!(
        store
            .is_credential_allowed(&name, &target(ssh, "db.example.org", 22))
            .unwrap()
    );
    // Anything else asks again: another port of the same host (a server someone else runs
    // there), another service, another name (`db.` is not `db` under search domains), another
    // credential.
    for (credential, other_target) in [
        (&name, target(ssh, "db.example.org", 2222)),
        (&name, target(CredentialService::Rdp, "db.example.org", 22)),
        (
            &name,
            target(CredentialService::RdpGateway, "db.example.org", 22),
        ),
        (&name, target(ssh, "db.example.org.", 22)),
        (&other, target(ssh, "db.example.org", 22)),
    ] {
        assert!(
            !store
                .is_credential_allowed(credential, &other_target)
                .unwrap(),
            "{credential:?} {other_target:?}"
        );
    }
    let address = target(CredentialService::Vnc, "2001:DB8::1", 5901);
    store.allow_credential(&name, &address, at(2)).unwrap();
    store
        .allow_credential(&name, &target(ssh, "db.example.org", 2200), at(3))
        .unwrap();
    assert_eq!(
        store.credential_uses(&name).unwrap(),
        vec![
            CredentialUse {
                credential: name.clone(),
                target: target(CredentialService::Vnc, "2001:db8::1", 5901),
                allowed: at(2)
            },
            CredentialUse {
                credential: name.clone(),
                target: target(ssh, "db.example.org", 22),
                allowed: at(1)
            },
            CredentialUse {
                credential: name.clone(),
                target: target(ssh, "db.example.org", 2200),
                allowed: at(3)
            },
        ]
    );
    let lower = target(ssh, "db.example.org", 22);
    assert!(store.withdraw_credential(&name, &lower).unwrap());
    assert!(!store.is_credential_allowed(&name, &allowed).unwrap());
    assert!(!store.withdraw_credential(&name, &lower).unwrap());
    // The other port is still allowed: withdrawing is as narrow as allowing.
    assert!(
        store
            .is_credential_allowed(&name, &target(ssh, "db.example.org", 2200))
            .unwrap()
    );
}

#[test]
fn a_protocol_names_its_credential_service() {
    assert_eq!(
        CredentialService::from(Protocol::Ssh),
        CredentialService::Ssh
    );
    assert_eq!(
        CredentialService::from(Protocol::Rdp),
        CredentialService::Rdp
    );
    assert_eq!(
        CredentialService::from(Protocol::Vnc),
        CredentialService::Vnc
    );
    let words: Vec<&str> = CredentialService::ALL
        .iter()
        .map(|service| service.as_str())
        .collect();
    assert_eq!(words, ["ssh", "rdp", "vnc", "rdp-gateway"]);
}

fn count(store: &Store, table: &str) -> i64 {
    raw(store)
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn forgetting_a_connection_keeps_its_neighbours() {
    let store = store();
    let gone = key();
    let kept = ConnectionKey::new(gone.source, ConnectionId::generate());
    let elsewhere = ConnectionKey::new(SourceId::generate(), gone.connection);
    for key in [gone, kept, elsewhere] {
        store.record_opened(key, at(1)).unwrap();
        store.save_overrides(key, &full_overrides()).unwrap();
        store.approve(key, &digest(3), at(1)).unwrap();
    }
    store.forget_connection(gone).unwrap();
    assert_eq!(store.overrides(gone).unwrap(), Overrides::default());
    assert!(!store.is_approved(gone, &digest(3)).unwrap());
    for key in [kept, elsewhere] {
        assert_eq!(store.overrides(key).unwrap(), full_overrides());
        assert!(store.is_approved(key, &digest(3)).unwrap());
    }
    let recent: Vec<_> = store.recent().unwrap().into_iter().map(|r| r.key).collect();
    assert_eq!(recent.len(), 2);
    assert!(!recent.contains(&gone));
}

#[test]
fn forgetting_a_source_removes_all_it_had_and_nothing_else() {
    let store = store();
    let gone = key();
    let kept = key();
    for key in [gone, kept] {
        store.record_opened(key, at(1)).unwrap();
        store.save_overrides(key, &full_overrides()).unwrap();
        store.approve(key, &digest(4), at(1)).unwrap();
        store
            .save_tree(
                key.source,
                &TreeState::from_expanded([path("A"), path("A/B")]).unwrap(),
            )
            .unwrap();
    }
    store
        .save_current_row(Some(&TreeRow {
            source: gone.source,
            path: path("A"),
        }))
        .unwrap();
    store.forget_source(gone.source).unwrap();
    assert_eq!(store.tree(gone.source).unwrap(), None);
    assert_eq!(store.current_row().unwrap(), None);
    assert_eq!(
        count(&store, "tree_expanded"),
        2,
        "the cascade removed the rows"
    );
    assert_eq!(count(&store, "recent"), 1);
    assert_eq!(count(&store, "overrides"), 1);
    assert_eq!(count(&store, "approvals"), 1);
    assert!(store.is_approved(kept, &digest(4)).unwrap());
    assert!(store.tree(kept.source).unwrap().is_some());
}

#[test]
fn a_store_in_memory_has_no_file() {
    let store = store();
    assert_eq!(store.path(), None);
    assert_eq!(store.journal(), Journal::Memory);
    assert_eq!(store.damaged_copies().unwrap(), Vec::<PathBuf>::new());
}

#[test]
fn writes_that_take_a_permission_away_wait_for_the_disk() {
    let root = tempfile::Builder::new()
        .prefix("my-cm-state-")
        .tempdir()
        .unwrap();
    let store = Store::open(&root.path().join("state.sqlite"))
        .unwrap()
        .store;
    assert_eq!(store.journal(), Journal::WriteAheadLog);
    let level = |tx: &rusqlite::Transaction<'_>| -> Result<i64, StateError> {
        Ok(tx.query_row("PRAGMA synchronous", [], |row| row.get(0))?)
    };
    // 1 is NORMAL, 2 is FULL.
    assert_eq!(
        store
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .write_with(crate::store::Durability::OnDisk, level)
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        1
    );
    // Restored after a failed write too.
    let failed = store.write_with(crate::store::Durability::OnDisk, |_| {
        Err::<(), _>(StateError::Invalid(InvalidValue::FontSize))
    });
    assert!(failed.is_err());
    assert_eq!(
        store
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        1
    );
    // In memory there is no disk to wait for: FULL throughout, harmlessly.
    let memory = Store::in_memory().unwrap();
    assert_eq!(
        memory
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        2
    );
}

fn durabilities(store: &Store) -> Vec<crate::store::Durability> {
    std::mem::take(&mut *store.durabilities.lock().unwrap())
}

#[test]
fn writes_that_make_a_check_stricter_wait_for_the_disk() {
    use crate::store::Durability::{Committed, OnDisk};
    let store = store();
    let key = key();
    let name = CredentialName::new("team-deploy").unwrap();
    let allowed = target(CredentialService::Ssh, "db.example.org", 22);
    store.approve(key, &digest(1), at(1)).unwrap();
    // Replacing an approval withdraws the one before.
    store.approve(key, &digest(2), at(2)).unwrap();
    store.withdraw(key).unwrap();
    assert_eq!(durabilities(&store), [OnDisk, OnDisk, OnDisk]);

    store
        .set_switch(Switch::PasteLineBreakQuestion, false)
        .unwrap();
    store
        .set_switch(Switch::PasteLineBreakQuestion, true)
        .unwrap();
    assert_eq!(durabilities(&store), [Committed, OnDisk]);

    let lax = Overrides {
        paste_line_break_question: Some(false),
        ..Overrides::default()
    };
    let strict = Overrides {
        paste_line_break_question: Some(true),
        ..Overrides::default()
    };
    // Following the switch again may be stricter than "never ask".
    let follow = Overrides {
        font_size: Some(FontSize::new(12).unwrap()),
        ..Overrides::default()
    };
    store.save_overrides(key, &lax).unwrap();
    store.save_overrides(key, &strict).unwrap();
    store.save_overrides(key, &follow).unwrap();
    store.save_overrides(key, &Overrides::default()).unwrap();
    assert_eq!(durabilities(&store), [Committed, OnDisk, OnDisk, OnDisk]);

    store.allow_credential(&name, &allowed, at(3)).unwrap();
    store.withdraw_credential(&name, &allowed).unwrap();
    store.record_opened(key, at(4)).unwrap();
    store.forget_connection(key).unwrap();
    store.forget_source(key.source).unwrap();
    assert_eq!(
        durabilities(&store),
        [Committed, OnDisk, Committed, OnDisk, OnDisk]
    );
}

#[test]
fn safety_settings_and_limits_hold_on_every_connection() {
    let store = store();
    let conn = raw(&store);
    // A value over the length limit is refused, not allocated.
    let too_big = conn.query_row("SELECT zeroblob(?1)", [MAX_VALUE_BYTES + 1], |row| {
        row.get::<_, Vec<u8>>(0)
    });
    assert_eq!(
        too_big.unwrap_err().sqlite_error_code(),
        Some(rusqlite::ErrorCode::TooBig)
    );
    let fits: Vec<u8> = conn
        .query_row("SELECT zeroblob(?1)", [MAX_VALUE_BYTES], |row| row.get(0))
        .unwrap();
    assert_eq!(fits.len(), usize::try_from(MAX_VALUE_BYTES).unwrap());
    // No database can be attached, no extension loaded.
    assert!(conn.execute_batch("ATTACH ':memory:' AS other").is_err());
    assert!(
        conn.query_row("SELECT load_extension('libm')", [], |_| Ok(()))
            .is_err()
    );
    let mut load = -1;
    // SAFETY: as in `disable_load_extension`; a negative value only reads the setting.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_db_config(
            conn.handle(),
            rusqlite::ffi::SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
            -1 as std::ffi::c_int,
            &raw mut load,
        )
    };
    assert_eq!((rc, load), (rusqlite::ffi::SQLITE_OK, 0));
    for (pragma, value) in [("secure_delete", 1), ("cell_size_check", 1)] {
        let now: i64 = conn
            .pragma_query_value(None, pragma, |row| row.get(0))
            .unwrap();
        assert_eq!(now, value, "{pragma}");
    }
    assert_eq!(
        conn.limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED)
            .unwrap(),
        0
    );
    // A statement longer than the limit is not compiled.
    let long = format!("SELECT '{}'", "x".repeat(70_000));
    assert!(conn.query_row(&long, [], |_| Ok(())).is_err());
}

#[test]
fn the_recent_list_is_renumbered_at_the_end_of_the_numbers() {
    let store = store();
    let (first, second, third) = (key(), key(), key());
    store.record_opened(first, at(1)).unwrap();
    store.record_opened(second, at(2)).unwrap();
    // Something else left the order numbers at the end of the range.
    raw(&store)
        .execute_batch(&format!("UPDATE recent SET seq = seq + {}", i64::MAX - 2))
        .unwrap();
    let top: i64 = raw(&store)
        .query_row("SELECT max(seq) FROM recent", [], |row| row.get(0))
        .unwrap();
    assert_eq!(top, i64::MAX);
    store.record_opened(third, at(3)).unwrap();
    let order: Vec<ConnectionKey> = store.recent().unwrap().iter().map(|r| r.key).collect();
    assert_eq!(order, [third, second, first]);
    let top: i64 = raw(&store)
        .query_row("SELECT max(seq) FROM recent", [], |row| row.get(0))
        .unwrap();
    assert_eq!(top, 3, "renumbered from 1");
    store.record_opened(first, at(4)).unwrap();
    let order: Vec<ConnectionKey> = store.recent().unwrap().iter().map(|r| r.key).collect();
    assert_eq!(order, [first, third, second]);
}

#[test]
fn a_tree_longer_than_any_saved_gives_its_first_rows() {
    let store = store();
    let source = SourceId::generate();
    store.save_tree(source, &TreeState::new()).unwrap();
    let extra = 7;
    {
        // Written by something else: more rows than my-cm saves, inserted out of order.
        let mut conn = raw(&store);
        let tx = conn.transaction().unwrap();
        let bytes = source.as_uuid().into_bytes();
        let mut insert = tx
            .prepare("INSERT INTO tree_expanded (source, path) VALUES (?1, ?2)")
            .unwrap();
        for n in (0..MAX_EXPANDED + extra).rev() {
            insert
                .execute(rusqlite::params![bytes.as_slice(), format!("f{n:06}")])
                .unwrap();
        }
        drop(insert);
        tx.commit().unwrap();
    }
    let tree = store.tree(source).unwrap().unwrap();
    assert_eq!(tree.expanded().len(), MAX_EXPANDED);
    assert!(tree.is_expanded(&path("f000000")));
    assert!(tree.is_expanded(&path(&format!("f{:06}", MAX_EXPANDED - 1))));
    assert!(!tree.is_expanded(&path(&format!("f{MAX_EXPANDED:06}"))));
    // The same rows every time.
    assert_eq!(store.tree(source).unwrap().unwrap(), tree);
}
