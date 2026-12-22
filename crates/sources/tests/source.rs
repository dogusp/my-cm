//! A source in real temporary folders: loading with bounds, atomic writes that keep what they do
//! not know, conflicts with someone else's save, delete with undo, offline and read-only
//! sources.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use my_cm_model::{Connection, Folder, Host, Name, Port, Protocol};
use my_cm_sources::{
    Change, Conflict, FileError, FileWarning, Item, ItemPath, Limits, MAX_PATH_BYTES, MAX_PROBLEMS,
    OfflineReason, ProblemKind, Source, SourceState, Swept, WriteError, parse_connection,
    render_connection,
};

fn connection(name: &str) -> Connection {
    Connection::new(
        Name::new(name).unwrap(),
        Host::parse("web-01.example.org").unwrap(),
        Protocol::Ssh,
    )
}

fn write_connection(dir: &Path, file: &str, connection: &Connection) {
    fs::write(dir.join(file), render_connection(connection, None)).unwrap();
}

fn path(text: &str) -> ItemPath {
    ItemPath::parse(text).unwrap()
}

fn connections(source: &Source) -> Vec<String> {
    source
        .items()
        .filter_map(|item| match item {
            Item::Connection(c) => Some(c.path.to_string()),
            Item::Folder(_) => None,
        })
        .collect()
}

fn hidden_entries(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with('.'))
        .collect()
}

fn problem_kinds(source: &Source) -> Vec<(String, ProblemKind)> {
    source
        .problems()
        .iter()
        .map(|p| (p.path.clone(), p.kind.clone()))
        .collect()
}

#[test]
fn folders_and_connections_load_and_other_files_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "web-01.toml", &connection("web-01"));
    fs::create_dir(dir.path().join("production")).unwrap();
    let folder = Folder::new(Name::new("Production").unwrap());
    fs::write(
        dir.path().join("production/folder.toml"),
        my_cm_sources::render_folder(&folder, None),
    )
    .unwrap();
    write_connection(&dir.path().join("production"), "db.toml", &connection("db"));
    fs::create_dir(dir.path().join("Home lab")).unwrap();
    fs::write(dir.path().join("README.md"), "not a connection").unwrap();
    fs::write(dir.path().join(".hidden.toml"), "not loaded").unwrap();
    fs::write(dir.path().join("folder.toml"), "reserved at the top").unwrap();

    let source = Source::open(dir.path());
    assert_eq!(source.state(), &SourceState::Online { writable: true });
    assert_eq!(source.problems(), []);
    assert_eq!(connections(&source), ["production/db.toml", "web-01.toml"]);
    let Some(Item::Folder(production)) = source.item(&path("production")) else {
        panic!("no folder");
    };
    assert_eq!(production.name(), "Production");
    assert_eq!(production.folder.as_ref().map(|f| f.id), Some(folder.id));
    let Some(Item::Folder(home)) = source.item(&path("Home lab")) else {
        panic!("no folder");
    };
    assert_eq!((home.name(), home.folder.as_ref()), ("Home lab", None));
    assert_eq!(
        source.directories(),
        [path(""), path("Home lab"), path("production")]
    );
}

#[test]
fn a_bad_file_is_reported_and_the_rest_loads() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "good.toml", &connection("good"));
    fs::write(dir.path().join("broken.toml"), "format = 1\nname = \n").unwrap();
    fs::write(dir.path().join("newer.toml"), "format = 2\n").unwrap();
    fs::write(dir.path().join("binary.toml"), b"\xff\xfe\x00").unwrap();

    let source = Source::open(dir.path());
    assert_eq!(connections(&source), ["good.toml"]);
    let problems = problem_kinds(&source);
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert_eq!(
        problems[0],
        ("binary.toml".into(), ProblemKind::File(FileError::NotUtf8))
    );
    assert!(matches!(
        &problems[1],
        (p, ProblemKind::File(FileError::Syntax { line: 2, .. })) if p == "broken.toml"
    ));
    assert_eq!(
        problems[2],
        (
            "newer.toml".into(),
            ProblemKind::File(FileError::UnsupportedFormat { found: 2 })
        )
    );
}

#[test]
fn a_huge_file_is_refused_without_reading_it_whole() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = render_connection(&connection("big"), None);
    text.push_str(&format!("padding = \"{}\"\n", "x".repeat(70 * 1024)));
    fs::write(dir.path().join("big.toml"), text).unwrap();
    let source = Source::open(dir.path());
    assert_eq!(connections(&source), Vec::<String>::new());
    assert_eq!(
        problem_kinds(&source),
        [(
            "big.toml".into(),
            ProblemKind::File(FileError::TooLarge { max: 64 * 1024 })
        )]
    );
}

#[test]
fn symbolic_links_are_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    write_connection(outside.path(), "secret.toml", &connection("outside"));
    std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.toml"),
        dir.path().join("link.toml"),
    )
    .unwrap();
    std::os::unix::fs::symlink("/etc/passwd", dir.path().join("passwd.toml")).unwrap();

    let source = Source::open(dir.path());
    assert_eq!(source.items().count(), 0);
    let kinds: Vec<_> = problem_kinds(&source).into_iter().map(|p| p.1).collect();
    assert_eq!(kinds, vec![ProblemKind::SymbolicLink; 3]);
}

#[test]
fn nesting_and_item_count_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("a/b/c")).unwrap();
    write_connection(&dir.path().join("a/b/c"), "deep.toml", &connection("deep"));
    let limits = Limits {
        max_depth: 2,
        ..Limits::default()
    };
    let source = Source::with_limits(dir.path(), limits);
    assert_eq!(
        problem_kinds(&source),
        [("a/b/c".into(), ProblemKind::TooDeep { max: 2 })]
    );
    assert!(source.item(&path("a/b")).is_some());
    assert!(source.item(&path("a/b/c")).is_none());

    let dir = tempfile::tempdir().unwrap();
    for n in 0..5 {
        write_connection(
            dir.path(),
            &format!("c{n}.toml"),
            &connection(&format!("c{n}")),
        );
    }
    let limits = Limits {
        max_items: 3,
        ..Limits::default()
    };
    let source = Source::with_limits(dir.path(), limits);
    assert_eq!(source.items().count(), 3);
    assert_eq!(
        problem_kinds(&source),
        [("".into(), ProblemKind::TooManyItems { max: 3 })]
    );
}

#[test]
fn a_copy_never_takes_the_place_of_the_original() {
    let dir = tempfile::tempdir().unwrap();
    let c = connection("web-01");
    write_connection(dir.path(), "web.toml", &c);
    let mut source = Source::open(dir.path());
    assert_eq!(connections(&source), ["web.toml"]);
    // A copy appears, under a name that sorts first: the original keeps the id.
    let mut copy = c.clone();
    copy.host = Host::parse("192.0.2.66").unwrap();
    write_connection(dir.path(), "0-copy.toml", &copy);
    assert_eq!(source.refresh(), []);
    assert_eq!(connections(&source), ["web.toml"]);
    assert_eq!(
        problem_kinds(&source),
        [(
            "0-copy.toml".into(),
            ProblemKind::DuplicateId {
                kept: path("web.toml")
            }
        )]
    );
    // It stays so at every refresh.
    assert_eq!(source.refresh(), []);
    assert_eq!(connections(&source), ["web.toml"]);
}

#[test]
fn the_original_keeps_its_id_when_my_cm_moves_it_or_its_folder() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let web = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    let lab = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Lab").unwrap()))
        .unwrap();
    let saved = source.create_connection(&web, &connection("web")).unwrap();
    source.refresh();
    // A copy turns up next to it.
    fs::copy(
        dir.path().join("web/web.toml"),
        dir.path().join("web/copy.toml"),
    )
    .unwrap();
    source.refresh();
    assert_eq!(connections(&source), ["web/web.toml"]);
    // Moved by my-cm, the original is still the one that holds the id.
    let moved = source.move_item(&saved.path, &lab).unwrap();
    assert_eq!(connections(&source), [moved.to_string()]);
    // And so when its folder is renamed.
    let Some(Item::Folder(item)) = source.item(&lab) else {
        panic!("no folder");
    };
    let mut folder = item.folder.clone().unwrap();
    folder.name = Name::new("Home lab").unwrap();
    let revision = item.revision;
    let renamed = source
        .save_folder(&lab, revision.as_ref(), &folder)
        .unwrap();
    assert_eq!(connections(&source), [format!("{renamed}/web.toml")]);
    // The folder with the ignored copy in it holds what was read; the copy is not shown, so
    // the user is asked first.
    let Err(WriteError::Conflict(Conflict::UnshownEntries(unshown))) =
        source.delete_folder(&web, None)
    else {
        panic!("not asked");
    };
    assert_eq!(unshown.entries(), ["web/copy.toml"]);
    assert!(source.delete_folder(&web, Some(&unshown)).is_ok());
}

#[test]
fn files_that_appear_with_one_id_are_none_of_them_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let c = connection("web-01");
    write_connection(dir.path(), "a.toml", &c);
    write_connection(dir.path(), "b.toml", &c);
    let mut source = Source::open(dir.path());
    assert_eq!(connections(&source), Vec::<String>::new());
    assert_eq!(
        problem_kinds(&source),
        [
            (
                "a.toml".into(),
                ProblemKind::IdConflict {
                    other: path("b.toml")
                }
            ),
            (
                "b.toml".into(),
                ProblemKind::IdConflict {
                    other: path("a.toml")
                }
            )
        ]
    );
    // Once one is gone the other loads.
    fs::remove_file(dir.path().join("a.toml")).unwrap();
    assert_eq!(source.refresh(), [Change::Added(path("b.toml"))]);
    assert_eq!(source.problems(), []);

    // Folders: the copy keeps its place but not the properties.
    let folder = Folder::new(Name::new("Production").unwrap());
    for name in ["prod", "prod-copy"] {
        fs::create_dir(dir.path().join(name)).unwrap();
        fs::write(
            dir.path().join(name).join("folder.toml"),
            my_cm_sources::render_folder(&folder, None),
        )
        .unwrap();
    }
    source.refresh();
    for name in ["prod", "prod-copy"] {
        let Some(Item::Folder(f)) = source.item(&path(name)) else {
            panic!("no folder");
        };
        assert_eq!(f.folder, None);
    }
    fs::remove_dir_all(dir.path().join("prod-copy")).unwrap();
    source.refresh();
    let Some(Item::Folder(f)) = source.item(&path("prod")) else {
        panic!("no folder");
    };
    assert_eq!(f.folder.as_ref().map(|f| f.id), Some(folder.id));
    fs::create_dir(dir.path().join("a-copy")).unwrap();
    fs::write(
        dir.path().join("a-copy/folder.toml"),
        my_cm_sources::render_folder(&folder, None),
    )
    .unwrap();
    source.refresh();
    assert_eq!(
        problem_kinds(&source),
        [(
            "a-copy/folder.toml".into(),
            ProblemKind::DuplicateId {
                kept: path("prod/folder.toml")
            }
        )]
    );
}

#[test]
fn problems_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    for n in 0..MAX_PROBLEMS + 500 {
        std::os::unix::fs::symlink("/nowhere", dir.path().join(format!("l{n:05}.toml"))).unwrap();
    }
    let source = Source::open(dir.path());
    assert_eq!(source.problems().len(), MAX_PROBLEMS);
    assert_eq!(source.problems_not_listed(), 500);
}

#[test]
fn paths_longer_than_path_max_are_not_read() {
    let dir = tempfile::tempdir().unwrap();
    // 20 levels of 250-byte names: about 5,000 bytes, more than the 4,096 a path may have. They
    // are made one inside the other through descriptors, since the whole path is longer than the
    // system takes in one call.
    let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::RDONLY;
    let mut level = rustix::fs::open(dir.path(), flags, rustix::fs::Mode::empty()).unwrap();
    let mut length = 0;
    let mut depth_read = 0;
    for n in 0..20 {
        let name = format!("{n:02}{}", "x".repeat(248));
        rustix::fs::mkdirat(
            &level,
            name.as_str(),
            rustix::fs::Mode::from_raw_mode(0o755),
        )
        .unwrap();
        level =
            rustix::fs::openat(&level, name.as_str(), flags, rustix::fs::Mode::empty()).unwrap();
        length += name.len() + usize::from(n > 0);
        if length <= MAX_PATH_BYTES {
            depth_read += 1;
        }
    }
    let limits = Limits {
        max_depth: 64,
        ..Limits::default()
    };
    let source = Source::with_limits(dir.path(), limits);
    assert_eq!(source.items().count(), depth_read);
    assert!(
        source
            .items()
            .all(|i| i.path().as_str().len() <= MAX_PATH_BYTES)
    );
    let kinds: Vec<_> = problem_kinds(&source).into_iter().map(|p| p.1).collect();
    assert_eq!(kinds, [ProblemKind::PathTooLong]);
}

/// Set in the child process of [`many_sibling_folders_load_with_few_open_files`].
const FEW_FILES: &str = "MY_CM_TEST_FEW_OPEN_FILES";

/// A source with 3,000 folders side by side loads under a limit of 256 open files: the scan
/// keeps only the folders on its way down open. The limit is set in a child process (this test
/// binary run again for this test alone), never in the process that runs the other tests.
#[test]
fn many_sibling_folders_load_with_few_open_files() {
    if std::env::var_os(FEW_FILES).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "many_sibling_folders_load_with_few_open_files",
                "--test-threads=1",
            ])
            .env(FEW_FILES, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for n in 0..3000 {
        fs::create_dir(dir.path().join(format!("d{n:05}"))).unwrap();
    }
    write_connection(dir.path(), "zz-last.toml", &connection("last"));
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    rustix::process::setrlimit(
        rustix::process::Resource::Nofile,
        rustix::process::Rlimit {
            current: Some(256),
            maximum: limit.maximum,
        },
    )
    .unwrap();
    let source = Source::open(dir.path());
    assert_eq!(source.problems(), []);
    assert_eq!(source.items().count(), 3001);
    assert_eq!(connections(&source), ["zz-last.toml"]);
}

#[test]
fn a_secret_left_in_a_file_is_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let text = render_connection(&connection("web-01"), None).replacen(
        "[ssh]",
        "password = \"hunter2\"\n\n[ssh]",
        1,
    );
    fs::write(dir.path().join("web-01.toml"), text).unwrap();
    let source = Source::open(dir.path());
    let Some(Item::Connection(item)) = source.item(&path("web-01.toml")) else {
        panic!("not loaded");
    };
    assert_eq!(
        item.warnings,
        [FileWarning::SecretLikeKey("password".into())]
    );
}

#[test]
fn create_and_save_are_atomic_and_keep_unknown_keys_and_comments() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let mut c = connection("Web 01");
    let saved = source.create_connection(&ItemPath::root(), &c).unwrap();
    assert_eq!(saved.path, path("web-01.toml"));
    assert_eq!(hidden_entries(dir.path()), Vec::<String>::new());

    // Someone with a newer my-cm adds a key and a comment.
    let file = dir.path().join("web-01.toml");
    let text = fs::read_to_string(&file).unwrap();
    let text = format!(
        "# Kept by the web team\n{}",
        text.replacen("[ssh]", "colour = \"blue\" # newer my-cm\n\n[ssh]", 1)
    );
    fs::write(&file, &text).unwrap();
    assert_eq!(source.refresh(), [Change::Changed(path("web-01.toml"))]);
    let Some(Item::Connection(item)) = source.item(&path("web-01.toml")) else {
        panic!("not loaded");
    };
    assert_eq!(item.unknown_keys, ["colour"]);

    // A save with no change writes nothing.
    let revision = item.revision;
    let before = fs::metadata(&file).unwrap().modified().unwrap();
    let unchanged = source
        .save_connection(&path("web-01.toml"), &revision, &c)
        .unwrap();
    assert_eq!(unchanged.revision, revision);
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), before);

    c.port = Some(Port::new(2222).unwrap());
    let saved = source
        .save_connection(&path("web-01.toml"), &revision, &c)
        .unwrap();
    let written = fs::read_to_string(&file).unwrap();
    assert!(written.starts_with("# Kept by the web team\n"), "{written}");
    assert!(
        written.contains("colour = \"blue\" # newer my-cm"),
        "{written}"
    );
    assert!(written.contains("port = 2222"));
    assert_eq!(
        parse_connection(written.as_bytes(), 65536).unwrap().value,
        c
    );
    assert_eq!(hidden_entries(dir.path()), Vec::<String>::new());
    assert_eq!(source.refresh(), []);
    let Some(Item::Connection(item)) = source.item(&saved.path) else {
        panic!("not loaded");
    };
    assert_eq!(item.revision, saved.revision);
}

#[test]
fn a_new_name_renames_the_file_and_a_taken_name_gets_a_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    source
        .create_connection(&ItemPath::root(), &connection("db"))
        .unwrap();
    let mut c = connection("web");
    let saved = source.create_connection(&ItemPath::root(), &c).unwrap();
    c.name = Name::new("DB").unwrap();
    let renamed = source
        .save_connection(&saved.path, &saved.revision, &c)
        .unwrap();
    assert_eq!(renamed.path, path("db-2.toml"));
    assert!(!dir.path().join("web.toml").exists());
    assert_eq!(connections(&source), ["db-2.toml", "db.toml"]);
    assert_eq!(source.refresh(), []);
}

#[test]
fn a_change_by_someone_else_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let mine = connection("web-01");
    let saved = source.create_connection(&ItemPath::root(), &mine).unwrap();

    // Someone saves the same connection with another port.
    let mut theirs = mine.clone();
    theirs.port = Some(Port::new(2222).unwrap());
    let file = dir.path().join("web-01.toml");
    fs::write(&file, render_connection(&theirs, None)).unwrap();
    let their_text = fs::read(&file).unwrap();

    let mut edited = mine.clone();
    edited.user = Some(my_cm_model::UserName::new("deploy").unwrap());
    let error = source
        .save_connection(&saved.path, &saved.revision, &edited)
        .unwrap_err();
    let WriteError::Conflict(Conflict::Changed {
        theirs: found,
        revision,
        modified,
    }) = error
    else {
        panic!("not a conflict: {error:?}");
    };
    assert_eq!(*found, Ok(theirs.clone()));
    assert!(modified.is_some());
    assert_eq!(
        fs::read(&file).unwrap(),
        their_text,
        "nothing was overwritten"
    );

    // Resolved on the conflict screen: saved over their version.
    let mut merged = edited.clone();
    merged.take(my_cm_model::Field::Port, &theirs);
    source
        .save_connection(&saved.path, &revision, &merged)
        .unwrap();
    let written = parse_connection(&fs::read(&file).unwrap(), 65536)
        .unwrap()
        .value;
    assert_eq!(written, merged);

    // Deleted by someone else.
    let current = source.connection(mine.id).unwrap().revision;
    fs::remove_file(&file).unwrap();
    let error = source
        .save_connection(&saved.path, &current, &merged)
        .unwrap_err();
    assert!(
        matches!(error, WriteError::Conflict(Conflict::Deleted)),
        "{error:?}"
    );
    assert!(!file.exists());
}

#[test]
fn delete_keeps_the_file_hidden_until_undo_or_finish() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web-02"))
        .unwrap();
    let original = fs::read(dir.path().join("web-02.toml")).unwrap();

    let deleted = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    assert_eq!(deleted.path(), saved.path);
    assert!(!dir.path().join("web-02.toml").exists());
    assert_eq!(source.items().count(), 0);
    assert_eq!(hidden_entries(dir.path()).len(), 1);
    // Others (and a refresh) do not see it.
    assert_eq!(source.refresh(), []);
    assert_eq!(source.items().count(), 0);

    let restored = source.undo_delete(&deleted).unwrap();
    assert_eq!(restored, saved.path);
    assert_eq!(fs::read(dir.path().join("web-02.toml")).unwrap(), original);
    assert_eq!(connections(&source), ["web-02.toml"]);

    let deleted = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    source.finish_delete(deleted).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn undo_after_the_name_was_taken_uses_a_free_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web"))
        .unwrap();
    let deleted = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    source
        .create_connection(&ItemPath::root(), &connection("web"))
        .unwrap();
    assert_eq!(source.undo_delete(&deleted).unwrap(), path("web-2.toml"));
    assert_eq!(source.items().count(), 2);
}

/// An Undo that cannot be done (the folder is read-only now) loses nothing: the item is still
/// held, it is kept under a name the sweep never removes, and it comes back once the folder can
/// be written again.
#[test]
fn an_undo_that_fails_keeps_the_item_until_it_can_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    let saved = source
        .create_connection(&ItemPath::root(), &connection("db"))
        .unwrap();
    let file = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    let folder_deleted = source.delete_folder(&folder, None).unwrap();

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    source.refresh();
    assert!(source.undo_delete(&file).is_err(), "a read-only folder");
    assert!(source.keep_for_restore(&file).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    source.refresh();

    let kept = source.keep_for_restore(&file).unwrap();
    let kept_folder = source.keep_for_restore(&folder_deleted).unwrap();
    assert_eq!(kept.path(), saved.path);
    assert_eq!(source.keep_for_restore(&kept).unwrap(), kept, "kept once");
    let names = hidden_entries(dir.path());
    assert_eq!(names.len(), 2);
    assert!(
        names.iter().all(|n| n.starts_with(".my-cm-restore.")),
        "{names:?}"
    );
    assert_eq!(source.items().count(), 0);
    // The sweep leaves them, whatever their age.
    source.sweep_leftovers().unwrap();
    assert_eq!(hidden_entries(dir.path()).len(), 2);
    drop(kept_folder);

    // A new start of my-cm brings them back.
    let mut later = Source::open(dir.path());
    let restored = later.restore_kept().unwrap();
    assert_eq!(restored.failed, 0);
    let mut back = restored.restored.clone();
    back.sort();
    assert_eq!(back, [path("db.toml"), path("web")]);
    assert_eq!(connections(&later), ["db.toml", "web/web-01.toml"]);
    assert!(hidden_entries(dir.path()).is_empty());

    // A name made by someone else to bring back something under a name no item may have is
    // left alone.
    let odd = ".my-cm-restore.0193b2c4-5d6e-7f80-9a1b-2c3d4e5f6a7b...";
    fs::write(dir.path().join(odd), "x").unwrap();
    let restored = later.restore_kept().unwrap();
    assert!(restored.restored.is_empty());
    assert_eq!(hidden_entries(dir.path()), [odd]);
}

/// A deleted item can be brought back by its hidden name alone, by a later run of my-cm that
/// kept that name (outside the source) when it could not write the source.
#[test]
fn a_deleted_item_comes_back_by_its_hidden_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    let deleted = source.delete_folder(&folder, None).unwrap();
    let (parent, hidden) = deleted.hidden();
    let (parent, hidden) = (parent.clone(), hidden.to_owned());
    drop(deleted);

    let mut later = Source::open(dir.path());
    assert!(matches!(
        later.undo_hidden(&parent, ".not-ours"),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        later.undo_hidden(&parent, "web"),
        Err(WriteError::NotFound)
    ));
    assert_eq!(later.undo_hidden(&parent, &hidden).unwrap(), path("web"));
    assert_eq!(connections(&later), ["web/web-01.toml"]);
    assert!(matches!(
        later.undo_hidden(&parent, &hidden),
        Err(WriteError::NotFound)
    ));
}

/// A folder is deleted right after an item in it: the item's own hidden name is not an entry
/// the user did not see. Undoing the folder, then the item, brings both back.
#[test]
fn a_folder_holding_an_item_just_deleted_is_deleted_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    let saved = source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    source
        .create_connection(&folder, &connection("web-02"))
        .unwrap();
    let item = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    // Anyone else's hidden entry is still one the user did not see.
    assert!(matches!(
        source.delete_folder(&folder, None),
        Err(WriteError::Conflict(Conflict::UnshownEntries(_)))
    ));
    let deleted = source
        .delete_folder_holding(&folder, None, std::slice::from_ref(&item))
        .unwrap();
    assert_eq!(source.items().count(), 0);

    // Newest first: the folder, then the item in it.
    source.undo_delete(&deleted).unwrap();
    let (parent, hidden) = item.hidden();
    source.undo_hidden(parent, hidden).unwrap();
    assert_eq!(connections(&source), ["web/web-01.toml", "web/web-02.toml"]);
}

/// Someone renamed the folder above a deleted item: its Undo finds it by its unique name.
#[test]
fn undo_finds_an_item_whose_folder_was_renamed() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    let saved = source
        .create_connection(&folder, &connection("web-01"))
        .unwrap();
    let item = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    fs::rename(dir.path().join("web"), dir.path().join("frontend")).unwrap();
    // Not read since: the folder is found by reading the source again.
    assert_eq!(
        source.undo_delete(&item).unwrap(),
        path("frontend/web-01.toml")
    );
    assert!(matches!(
        source.undo_delete(&item),
        Err(WriteError::NotFound)
    ));

    // The same for an Undo kept by its name.
    let saved = source
        .item(&path("frontend/web-01.toml"))
        .and_then(|item| match item {
            Item::Connection(c) => Some(c.revision),
            Item::Folder(_) => None,
        })
        .unwrap();
    let item = source
        .delete_connection(&path("frontend/web-01.toml"), &saved)
        .unwrap();
    fs::rename(dir.path().join("frontend"), dir.path().join("web")).unwrap();
    let (parent, hidden) = item.hidden();
    assert_eq!(
        source.undo_hidden(parent, hidden).unwrap(),
        path("web/web-01.toml")
    );
    assert!(matches!(
        source.undo_hidden(parent, hidden),
        Err(WriteError::NotFound)
    ));
}

#[test]
fn a_folder_is_deleted_with_everything_in_it_and_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(
            &ItemPath::root(),
            &Folder::new(Name::new("Production").unwrap()),
        )
        .unwrap();
    assert_eq!(folder, path("production"));
    source
        .create_connection(&folder, &connection("db"))
        .unwrap();
    assert_eq!(source.items().count(), 2);

    let deleted = source.delete_folder(&folder, None).unwrap();
    assert_eq!(source.items().count(), 0);
    source.undo_delete(&deleted).unwrap();
    assert_eq!(connections(&source), ["production/db.toml"]);

    let deleted = source.delete_folder(&folder, None).unwrap();
    source.finish_delete(deleted).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_folder_that_changed_since_it_was_read_is_not_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    let saved = source
        .create_connection(&folder, &connection("web"))
        .unwrap();
    source.refresh();
    let conflict = |source: &mut Source| {
        matches!(
            source.delete_folder(&folder, None),
            Err(WriteError::Conflict(Conflict::FolderContentsChanged))
        )
    };
    // Someone adds a connection.
    write_connection(&dir.path().join("web"), "new.toml", &connection("new"));
    assert!(conflict(&mut source));
    fs::remove_file(dir.path().join("web/new.toml")).unwrap();
    // Someone changes one.
    let mut changed = connection("web");
    changed.port = Some(Port::new(2222).unwrap());
    let text = fs::read_to_string(dir.path().join("web/web.toml"))
        .unwrap()
        .replace("name = \"web\"", "name = \"web\"\nport = 2222");
    fs::write(dir.path().join("web/web.toml"), text).unwrap();
    assert!(conflict(&mut source));
    // Someone adds a file that cannot be read.
    source.refresh();
    fs::write(dir.path().join("web/broken.toml"), "not toml [").unwrap();
    assert!(conflict(&mut source));
    // Once read, it is still not shown in the tree, so the user is asked.
    source.refresh();
    let Err(WriteError::Conflict(Conflict::UnshownEntries(unshown))) =
        source.delete_folder(&folder, None)
    else {
        panic!("not asked");
    };
    assert_eq!(unshown.entries(), ["web/broken.toml"]);
    assert!(source.delete_folder(&folder, Some(&unshown)).is_ok());
    assert!(source.item(&saved.path).is_none());
}

#[test]
fn a_folder_with_entries_the_tree_does_not_show_is_deleted_only_when_agreed() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("prod")).unwrap();
    write_connection(&dir.path().join("prod"), "web.toml", &connection("web"));
    let mut source = Source::open(dir.path());
    let prod = path("prod");
    // After the user's refresh, a peer adds things the tree never shows.
    fs::write(dir.path().join("prod/README.md"), b"team notes").unwrap();
    write_connection(
        &dir.path().join("prod"),
        "bad\u{200B}name.toml",
        &connection("w"),
    );
    fs::create_dir(dir.path().join("prod/.hidden")).unwrap();
    std::os::unix::fs::symlink("/nowhere", dir.path().join("prod/link.toml")).unwrap();
    let Err(WriteError::Conflict(Conflict::UnshownEntries(unshown))) =
        source.delete_folder(&prod, None)
    else {
        panic!("not asked");
    };
    assert_eq!(
        unshown.entries(),
        [
            "prod/.hidden",
            "prod/README.md",
            "prod/bad\u{FFFD}name.toml",
            "prod/link.toml"
        ]
    );
    assert_eq!(unshown.more(), 0);
    // Something else turns up meanwhile: what the user agreed to is not what is there.
    fs::write(dir.path().join("prod/notes.txt"), b"more").unwrap();
    let Err(WriteError::Conflict(Conflict::UnshownEntries(again))) =
        source.delete_folder(&prod, Some(&unshown))
    else {
        panic!("deleted what was not agreed");
    };
    assert!(dir.path().join("prod/README.md").exists());
    assert_eq!(again.entries().len(), 5);
    let deleted = source.delete_folder(&prod, Some(&again)).unwrap();
    source.finish_delete(deleted).unwrap();
    assert!(!dir.path().join("prod").exists());
}

#[test]
fn a_new_connection_cannot_take_the_id_of_a_left_out_copy() {
    let dir = tempfile::tempdir().unwrap();
    let c = connection("web");
    write_connection(dir.path(), "a.toml", &c);
    write_connection(dir.path(), "b.toml", &c);
    let mut source = Source::open(dir.path());
    assert_eq!(source.items().count(), 0);
    assert!(matches!(
        source.create_connection(&ItemPath::root(), &c),
        Err(WriteError::DuplicateId)
    ));
}

#[test]
fn items_are_saved_and_deleted_only_as_what_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let folder = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web"))
        .unwrap();
    assert!(matches!(
        source.save_connection(&folder, &saved.revision, &connection("x")),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        source.delete_connection(&folder, &saved.revision),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        source.delete_folder(&saved.path, None),
        Err(WriteError::NotFound)
    ));
    assert!(matches!(
        source.delete_folder(&ItemPath::root(), None),
        Err(WriteError::NotFound)
    ));
    // A stale revision does not delete.
    let other = my_cm_sources::Revision::of(b"something else");
    assert!(matches!(
        source.delete_connection(&saved.path, &other),
        Err(WriteError::Conflict(Conflict::Changed { .. }))
    ));
    assert!(source.item(&saved.path).is_some());
}

#[test]
fn a_folder_file_that_is_not_a_file_is_not_written_over() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("web/folder.toml")).unwrap();
    let mut source = Source::open(dir.path());
    let folder = Folder::new(Name::new("Web").unwrap());
    assert!(matches!(
        source.save_folder(&path("web"), None, &folder),
        Err(WriteError::Unreadable(FileError::NotAFile))
    ));
    // A folder file that appeared since the folder was read is a conflict.
    fs::create_dir(dir.path().join("lab")).unwrap();
    source.refresh();
    fs::write(
        dir.path().join("lab/folder.toml"),
        my_cm_sources::render_folder(&Folder::new(Name::new("Lab").unwrap()), None),
    )
    .unwrap();
    assert!(matches!(
        source.save_folder(&path("lab"), None, &folder),
        Err(WriteError::Conflict(Conflict::FolderChanged {
            revision: Some(_)
        }))
    ));
}

#[test]
fn a_replaced_source_folder_is_reported_and_not_written() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("share");
    fs::create_dir(&root).unwrap();
    write_connection(&root, "web.toml", &connection("web"));
    let mut source = Source::open(&root);
    // The share is unmounted: an empty folder is at its path now.
    fs::rename(&root, parent.path().join("away")).unwrap();
    fs::create_dir(&root).unwrap();
    assert!(matches!(
        source.create_connection(&ItemPath::root(), &connection("x")),
        Err(WriteError::SourceReplaced)
    ));
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    assert_eq!(
        source.refresh(),
        [Change::SourceReplaced, Change::Removed(path("web.toml"))]
    );
    // Read again, it is the source now.
    assert!(
        source
            .create_connection(&ItemPath::root(), &connection("x"))
            .is_ok()
    );
}

#[test]
fn leftovers_of_a_crash_are_swept() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web"))
        .unwrap();
    // Deleted, and my-cm stopped before Undo ran out: too new to sweep.
    let _ = source
        .delete_connection(&saved.path, &saved.revision)
        .unwrap();
    fs::write(dir.path().join(".someone-elses-file"), "kept").unwrap();
    assert_eq!(source.sweep_leftovers().unwrap(), Swept::default());
    assert_eq!(hidden_entries(dir.path()).len(), 2);

    // Leftovers from long ago (their UUID v7 says 1970): one cannot be removed, the other can,
    // and the one does not stop the other.
    let old = "00000000-0001-7000-8000-000000000001";
    fs::create_dir(dir.path().join("a")).unwrap();
    let planted = dir.path().join(format!("a/.my-cm-deleted.{old}.x"));
    fs::create_dir_all(planted.join("locked")).unwrap();
    fs::write(planted.join("locked/f"), b"x").unwrap();
    fs::set_permissions(planted.join("locked"), fs::Permissions::from_mode(0o500)).unwrap();
    fs::create_dir(dir.path().join("z")).unwrap();
    let genuine = dir.path().join(format!("z/.my-cm-tmp.{old}.web.toml"));
    fs::write(&genuine, b"x").unwrap();
    source.refresh();
    let swept = source.sweep_leftovers().unwrap();
    fs::set_permissions(planted.join("locked"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        swept,
        Swept {
            removed: 1,
            failed: 1
        }
    );
    assert!(!genuine.exists());
    assert_eq!(hidden_entries(dir.path()).len(), 2);
}

#[test]
fn folders_are_made_renamed_and_moved() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let web = source
        .create_folder(&ItemPath::root(), &Folder::new(Name::new("Web").unwrap()))
        .unwrap();
    let saved = source
        .create_connection(&ItemPath::root(), &connection("web-01"))
        .unwrap();
    let moved = source.move_item(&saved.path, &web).unwrap();
    assert_eq!(moved, path("web/web-01.toml"));
    assert_eq!(connections(&source), ["web/web-01.toml"]);
    assert!(matches!(
        source.move_item(&web, &web),
        Err(WriteError::IntoItself)
    ));

    let Some(Item::Folder(item)) = source.item(&web) else {
        panic!("no folder");
    };
    let mut folder = item.folder.clone().unwrap();
    let revision = item.revision;
    folder.name = Name::new("Front end").unwrap();
    let renamed = source
        .save_folder(&web, revision.as_ref(), &folder)
        .unwrap();
    assert_eq!(renamed, path("front-end"));
    assert_eq!(connections(&source), ["front-end/web-01.toml"]);
    let Some(Item::Folder(item)) = source.item(&renamed) else {
        panic!("no folder");
    };
    assert_eq!(item.name(), "Front end");
    // A stale revision is a conflict.
    assert!(matches!(
        source.save_folder(&renamed, revision.as_ref(), &folder),
        Err(WriteError::Conflict(Conflict::FolderChanged { .. }))
    ));
}

#[test]
fn changes_by_others_are_found_by_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Source::open(dir.path());
    let c = connection("a");
    write_connection(dir.path(), "a.toml", &c);
    assert_eq!(source.refresh(), [Change::Added(path("a.toml"))]);
    assert_eq!(source.refresh(), []);
    let mut changed = c.clone();
    changed.port = Some(Port::new(2200).unwrap());
    write_connection(dir.path(), "a.toml", &changed);
    assert_eq!(source.refresh(), [Change::Changed(path("a.toml"))]);
    fs::rename(dir.path().join("a.toml"), dir.path().join("b.toml")).unwrap();
    assert_eq!(
        source.refresh(),
        [
            Change::Added(path("b.toml")),
            Change::Removed(path("a.toml"))
        ]
    );
    fs::remove_file(dir.path().join("b.toml")).unwrap();
    assert_eq!(source.refresh(), [Change::Removed(path("b.toml"))]);
}

#[test]
fn a_missing_folder_is_offline_and_keeps_its_last_read() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("share");
    let mut source = Source::open(&root);
    assert!(matches!(
        source.state(),
        SourceState::Offline {
            reason: OfflineReason::Missing,
            ..
        }
    ));
    let error = source
        .create_connection(&ItemPath::root(), &connection("x"))
        .unwrap_err();
    assert!(matches!(error, WriteError::Offline(OfflineReason::Missing)));

    fs::create_dir(&root).unwrap();
    write_connection(&root, "web.toml", &connection("web"));
    assert_eq!(source.refresh(), [Change::Added(path("web.toml"))]);
    assert!(source.state().is_writable());

    // The share goes away: the connection stays, marked offline.
    fs::rename(&root, parent.path().join("elsewhere")).unwrap();
    assert_eq!(source.refresh(), []);
    assert!(matches!(source.state(), SourceState::Offline { .. }));
    assert_eq!(connections(&source), ["web.toml"]);

    fs::write(&root, "a file, not a folder").unwrap();
    source.refresh();
    assert!(matches!(
        source.state(),
        SourceState::Offline {
            reason: OfflineReason::NotAFolder,
            ..
        }
    ));
}

#[test]
fn a_read_only_folder_is_read_but_never_written() {
    let dir = tempfile::tempdir().unwrap();
    write_connection(dir.path(), "web.toml", &connection("web"));
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let mut source = Source::open(dir.path());
    let restore = || fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(source.state(), &SourceState::Online { writable: false });
    assert_eq!(connections(&source), ["web.toml"]);
    let error = source
        .create_connection(&ItemPath::root(), &connection("x"))
        .unwrap_err();
    assert!(matches!(error, WriteError::ReadOnly), "{error:?}");
    restore();
}
