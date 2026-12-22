//! The database's schema, its versions and the migrations between them.
//!
//! The file says it is my-cm's local state by its application id (SQLite's header field,
//! `PRAGMA application_id`) and which schema it holds by its user version (`PRAGMA
//! user_version`). [`MIGRATIONS`] lists, for each version, the statements that take a database
//! from the version before it there; version 0 is an empty file. Opening runs the missing ones in
//! order, each in its own immediate transaction together with the new version number, so a
//! failure leaves the database at the last version reached, and two handles opening at once
//! never run one twice.
//!
//! Rules for a new version: it is appended, never edited; it only adds (tables, columns with a
//! default, indexes) or moves data into a new shape inside the same transaction, **never drops
//! data** a user had; and it comes with its migration test from every older version (the tests
//! in this file and in `tests/migrations.rs`). A database of a **newer** version than this build
//! knows is refused ([`crate::StateError::Newer`]) and not written at all, so going back to an
//! older my-cm never loses what a newer one kept.
//!
//! Every table is `STRICT` and checks its values' bounds, and none has a column for a secret:
//! local state holds no credential (the test `no_column_can_hold_a_secret`).
//!
//! Opening compares the database's schema with the one its version has, **as SQLite's text**
//! (`sqlite_schema.sql`), made by running the migrations in memory with the SQLite of this
//! build. That holds while every migration only creates objects: SQLite keeps a `CREATE`
//! statement as it was written. `ALTER TABLE` rewrites the stored text, and how it does may
//! change between SQLite versions, so a database migrated by an older my-cm could differ in
//! text from what this build makes, be taken for another program's and moved aside. **Before
//! the first migration that alters a table**, the comparison must change to a normalised
//! structure (columns, types, constraints and indexes read through `pragma_table_xinfo`,
//! `pragma_index_list` and `pragma_index_xinfo`), or each version must keep a binary fixture
//! made by the SQLite of its own release, which later builds must open as theirs.

use rusqlite::{Connection, TransactionBehavior};

use crate::error::{Damage, StateError, damage_of};

/// The application id written into the database's header: `mycm` in ASCII.
pub(crate) const APPLICATION_ID: i32 = 0x6D79_636D;

/// Version 1 (2026-12-22): recent connections, the window, the tree, overrides, switches,
/// approvals of powers and credentials allowed for a service, host and port.
///
/// Ids are their 16 bytes, digests their 32, times milliseconds since 1970 (UTC), booleans 0 or
/// 1, choices their name in words. Paths from a source are at most 4,096 bytes, as a source's
/// item paths are.
const V1: &str = r"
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
";

/// The statements that take a database from each version to the next: index 0 from an empty
/// file to version 1, and so on.
pub(crate) const MIGRATIONS: &[&str] = &[V1];

/// The schema version this build writes and reads.
// The list is a handful of entries long; its length always fits.
#[allow(clippy::cast_possible_truncation)]
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

/// Why a database could not be brought to the current version.
#[derive(Debug)]
pub(crate) enum MigrateError {
    /// It is damaged or not ours: it is moved aside.
    Damaged(Damage),
    /// It is newer than this build: it is left alone.
    Newer(u32),
    /// Anything else.
    Failed(StateError),
}

impl From<rusqlite::Error> for MigrateError {
    fn from(error: rusqlite::Error) -> Self {
        match damage_of(&error) {
            Some(damage) => Self::Damaged(damage),
            None => Self::Failed(error.into()),
        }
    }
}

/// What the header and the schema say about a database.
struct Found {
    application_id: i32,
    version: u32,
    objects: i64,
}

fn found(conn: &Connection) -> Result<Found, MigrateError> {
    let application_id: i32 = conn.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let objects: i64 =
        conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
    // A negative version is no version this or any my-cm wrote.
    let version = u32::try_from(version).map_err(|_| MigrateError::Damaged(Damage::NotOurs))?;
    Ok(Found {
        application_id,
        version,
        objects,
    })
}

/// Checks the database's pages (`PRAGMA quick_check`: every page, record and the free list,
/// without checking indexes against their tables, in O(N) for this small file).
pub(crate) fn quick_check(conn: &Connection) -> Result<(), MigrateError> {
    let verdict: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if verdict == "ok" {
        Ok(())
    } else {
        Err(MigrateError::Damaged(Damage::Corrupt))
    }
}

/// One object of a schema as `sqlite_schema` lists it: its type, name, table and statement.
type SchemaObject = (String, String, String, Option<String>);

/// The objects of the schema of `conn`, by type and name.
fn schema_objects(conn: &Connection) -> rusqlite::Result<Vec<SchemaObject>> {
    let mut statement =
        conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    rows.collect()
}

/// The schema a database of `version` has: the objects the first `version` steps make, run on
/// an empty database in memory. SQLite keeps each object's statement as it was written (and as
/// `ALTER TABLE` rewrote it), so the same steps give the same text.
fn expected_objects(
    migrations: &[&str],
    version: usize,
) -> Result<Vec<SchemaObject>, MigrateError> {
    let failed = |error: rusqlite::Error| MigrateError::Failed(error.into());
    let conn = Connection::open_in_memory().map_err(failed)?;
    for step in migrations.iter().take(version) {
        conn.execute_batch(step).map_err(failed)?;
    }
    schema_objects(&conn).map_err(failed)
}

/// Brings the database to the last version of `migrations`, one immediate transaction per
/// version. Refuses, before writing anything, a database that is not ours
/// ([`Damage::NotOurs`]: an application id of another program, none on a database that already
/// holds tables, or a schema other than the one its version has: a table, index, trigger or view
/// added, missing or changed by something else) and one newer than `migrations` knows.
pub(crate) fn migrate(conn: &mut Connection, migrations: &[&str]) -> Result<(), MigrateError> {
    let mut first = true;
    loop {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let found = found(&tx)?;
        let empty = found.application_id == 0 && found.version == 0 && found.objects == 0;
        if found.application_id != APPLICATION_ID && !empty {
            return Err(MigrateError::Damaged(Damage::NotOurs));
        }
        let at = usize::try_from(found.version).unwrap_or(usize::MAX);
        if at > migrations.len() {
            return Err(MigrateError::Newer(found.version));
        }
        // Later rounds find what the previous round's own step made.
        if first && schema_objects(&tx)? != expected_objects(migrations, at)? {
            return Err(MigrateError::Damaged(Damage::NotOurs));
        }
        first = false;
        let Some(step) = migrations.get(at) else {
            tx.commit()?;
            return Ok(());
        };
        tx.execute_batch(step)?;
        // PRAGMAs take no parameters; both values are numbers of ours.
        tx.execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = {};",
            u64::from(found.version) + 1
        ))?;
        tx.commit()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap_or(-1)
    }

    fn count(conn: &Connection, table: &str) -> i64 {
        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap_or(-1)
    }

    /// A chain of three versions, to test the mechanism itself; the product has one so far.
    const CHAIN: &[&str] = &[
        "CREATE TABLE a (x INTEGER) STRICT;",
        "ALTER TABLE a ADD COLUMN y INTEGER NOT NULL DEFAULT 7;",
        "CREATE TABLE b (z TEXT) STRICT; INSERT INTO b SELECT 'from ' || x FROM a;",
    ];

    #[test]
    fn every_older_version_reaches_the_last_and_keeps_its_rows() {
        for start in 0..=CHAIN.len() {
            let mut conn = Connection::open_in_memory().unwrap();
            migrate(&mut conn, &CHAIN[..start]).unwrap();
            if start >= 1 {
                conn.execute("INSERT INTO a (x) VALUES (1), (2)", [])
                    .unwrap();
            }
            migrate(&mut conn, CHAIN).unwrap();
            assert_eq!(version(&conn), 3, "from {start}");
            let app: i32 = conn
                .query_row("PRAGMA application_id", [], |row| row.get(0))
                .unwrap();
            assert_eq!(app, APPLICATION_ID);
            if start >= 1 {
                assert_eq!(count(&conn, "a"), 2, "from {start}");
                let y: i64 = conn
                    .query_row("SELECT min(y) FROM a", [], |r| r.get(0))
                    .unwrap();
                // Rows written at version 1 got version 2's default.
                assert_eq!(y, 7);
            }
            if (1..=2).contains(&start) {
                assert_eq!(count(&conn, "b"), 2, "version 3 moved the rows of {start}");
            }
        }
    }

    #[test]
    fn a_failing_step_leaves_the_last_version_reached() {
        let mut conn = Connection::open_in_memory().unwrap();
        let broken: &[&str] = &[CHAIN[0], "CREATE TABLE c (q); THIS IS NOT SQL;"];
        assert!(matches!(
            migrate(&mut conn, broken),
            Err(MigrateError::Failed(StateError::Database(_)))
        ));
        assert_eq!(version(&conn), 1);
        // The failed step's first statement was rolled back with it.
        let tables: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'c'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
        migrate(&mut conn, CHAIN).unwrap();
        assert_eq!(version(&conn), 3);
    }

    #[test]
    fn a_newer_database_is_refused_unchanged() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, CHAIN).unwrap();
        assert!(matches!(
            migrate(&mut conn, &CHAIN[..2]),
            Err(MigrateError::Newer(3))
        ));
        assert_eq!(version(&conn), 3);
    }

    #[test]
    fn a_database_of_another_program_is_not_ours() {
        let mut other = Connection::open_in_memory().unwrap();
        other.execute_batch("CREATE TABLE t (x);").unwrap();
        assert!(matches!(
            migrate(&mut other, CHAIN),
            Err(MigrateError::Damaged(Damage::NotOurs))
        ));
        let mut other = Connection::open_in_memory().unwrap();
        other.execute_batch("PRAGMA application_id = 42;").unwrap();
        assert!(matches!(
            migrate(&mut other, CHAIN),
            Err(MigrateError::Damaged(Damage::NotOurs))
        ));
        let mut other = Connection::open_in_memory().unwrap();
        other
            .execute_batch(&format!(
                "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = -1;"
            ))
            .unwrap();
        assert!(matches!(
            migrate(&mut other, CHAIN),
            Err(MigrateError::Damaged(Damage::NotOurs))
        ));
    }

    #[test]
    fn a_schema_other_than_its_version_has_is_not_ours() {
        // Each change is made by something else to a database of version 2.
        let changes = [
            "CREATE TABLE extra (q INTEGER) STRICT;",
            "CREATE INDEX a_by_x ON a (x);",
            "DROP TABLE a; CREATE TABLE a (x INTEGER, y INTEGER) STRICT;",
            "CREATE VIEW v AS SELECT x FROM a;",
            "CREATE TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END;",
        ];
        for change in changes {
            let mut conn = Connection::open_in_memory().unwrap();
            migrate(&mut conn, &CHAIN[..2]).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(
                matches!(
                    migrate(&mut conn, CHAIN),
                    Err(MigrateError::Damaged(Damage::NotOurs))
                ),
                "{change}"
            );
            // Refused before anything was written.
            assert_eq!(version(&conn), 2, "{change}");
        }
        // The same version without changes goes on.
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &CHAIN[..2]).unwrap();
        migrate(&mut conn, CHAIN).unwrap();
        // And the product's own schema at its version passes the check on every open.
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
    }

    #[test]
    fn every_migration_fits_the_sql_length_limit() {
        for (index, step) in MIGRATIONS.iter().enumerate() {
            assert!(
                step.len() < usize::try_from(crate::MAX_VALUE_BYTES).unwrap(),
                "migration {} is {} bytes: SQLite would refuse it on every database at opening \
                 (SQLITE_LIMIT_SQL_LENGTH is MAX_VALUE_BYTES); split the step or raise the limit \
                 with its reasoning in ARCHITECTURE 3.4",
                index + 1,
                step.len()
            );
        }
    }

    #[test]
    fn the_product_schema_migrates_from_an_empty_file() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        assert_eq!(version(&conn), i64::from(SCHEMA_VERSION));
        quick_check(&conn).unwrap();
    }
}
