use std::time::{Duration, Instant};

use my_cm_model::{ConnectionId, Folder, FolderId, Name, Protocol};
use my_cm_sources::{FsKind, ItemPath, OfflineReason, Revision};

use super::*;
use crate::view::rowdiff::ModelOp;
use crate::view::snapshot::{Availability, ConnectionNode, FolderNode, SourceSnapshot};

fn path(text: &str) -> ItemPath {
    ItemPath::parse(text).unwrap()
}

fn folder(at: &str, name: &str) -> FolderNode {
    FolderNode {
        path: path(at),
        name: name.to_owned(),
        folder: Some(Folder {
            id: FolderId::generate(),
            name: Name::new(name).unwrap(),
            notes: None,
        }),
        revision: Some(Revision::of(name.as_bytes())),
    }
}

fn connection(at: &str, name: &str, protocol: Protocol, address: &str) -> ConnectionNode {
    ConnectionNode {
        path: path(at),
        id: ConnectionId::generate(),
        name: name.to_owned(),
        protocol,
        address: address.to_owned(),
        revision: Revision::of(at.as_bytes()),
    }
}

/// The sources of `main.png`, with example names.
fn drawn() -> Vec<SourceSnapshot> {
    vec![
        SourceSnapshot {
            name: "My connections".to_owned(),
            kind: FsKind::Local,
            availability: Availability::Writable,
            folders: vec![folder("home-lab", "Home lab")],
            connections: vec![
                connection(
                    "personal-vps.toml",
                    "personal-vps",
                    Protocol::Ssh,
                    "192.0.2.10",
                ),
                connection("home-lab/nas.toml", "nas", Protocol::Ssh, "192.0.2.20"),
            ],
        },
        SourceSnapshot {
            name: "Team".to_owned(),
            kind: FsKind::Nfs,
            availability: Availability::Writable,
            folders: vec![
                folder("staging", "Staging"),
                folder("production", "Production"),
                folder("production/web", "Web"),
                folder("production/databases", "Databases"),
            ],
            connections: vec![
                connection(
                    "production/web/web-10.toml",
                    "web-10",
                    Protocol::Ssh,
                    "web-10.example.org",
                ),
                connection(
                    "production/web/web-02.toml",
                    "web-02",
                    Protocol::Ssh,
                    "web-02.example.org",
                ),
                connection(
                    "production/web/web-01.toml",
                    "web-01",
                    Protocol::Ssh,
                    "web-01.example.org",
                ),
                connection(
                    "production/databases/db-primary.toml",
                    "db-primary",
                    Protocol::Ssh,
                    "db-primary.example.org",
                ),
                connection(
                    "production/win-jump.toml",
                    "win-jump",
                    Protocol::Rdp,
                    "192.0.2.30",
                ),
                connection(
                    "production/kiosk-lobby.toml",
                    "kiosk-lobby",
                    Protocol::Vnc,
                    "192.0.2.31:5901",
                ),
                connection(
                    "staging/stage-01.toml",
                    "stage-01",
                    Protocol::Ssh,
                    "stage-01.example.org",
                ),
            ],
        },
        SourceSnapshot {
            name: "Customer A".to_owned(),
            kind: FsKind::Smb,
            availability: Availability::Offline(OfflineReason::Missing),
            folders: vec![],
            connections: vec![
                connection(
                    "ca-terminal.toml",
                    "ca-terminal",
                    Protocol::Rdp,
                    "192.0.2.40",
                ),
                connection("ca-app-01.toml", "ca-app-01", Protocol::Ssh, "192.0.2.41"),
            ],
        },
    ]
}

fn names(tree: &TreeState) -> Vec<String> {
    tree.rows()
        .iter()
        .map(|row| {
            let mark = match (row.expandable, row.expanded) {
                (true, true) => "v ",
                (true, false) => "> ",
                _ => "",
            };
            format!("{}{mark}{}", "  ".repeat(row.indent as usize), row.name)
        })
        .collect()
}

fn current_name(tree: &TreeState) -> Option<String> {
    tree.current_row().map(|row| tree.rows()[row].name.clone())
}

fn row_of(tree: &TreeState, name: &str) -> usize {
    tree.rows()
        .iter()
        .position(|row| row.name == name)
        .unwrap_or_else(|| panic!("no row {name:?} in {:?}", names(tree)))
}

/// Applies `ops` to `before` (rows as keys) and checks the result is the tree's rows now.
fn check_ops(before: &[RowKey], tree: &TreeState, ops: &[ModelOp]) {
    let mut rows: Vec<Option<RowKey>> = before.iter().cloned().map(Some).collect();
    for op in ops {
        match *op {
            ModelOp::Remove { first, last } => {
                rows.drain(first..=last);
            }
            ModelOp::Insert { first, last } => {
                for at in first..=last {
                    rows.insert(at, None);
                }
            }
            ModelOp::Update { first, last } => assert!(last < rows.len() && first <= last),
        }
    }
    let now: Vec<RowKey> = tree.rows().iter().map(|r| r.key.clone()).collect();
    assert_eq!(rows.len(), now.len(), "{ops:?}");
    for (row, key) in rows.iter().zip(&now) {
        if let Some(row) = row {
            assert_eq!(row, key);
        }
    }
}

fn keys(tree: &TreeState) -> Vec<RowKey> {
    tree.rows().iter().map(|r| r.key.clone()).collect()
}

#[test]
fn sources_are_sections_and_folders_come_first_in_natural_order() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    assert_eq!(
        names(&tree),
        [
            "My connections",
            "> Home lab",
            "personal-vps",
            "Team",
            "> Production",
            "> Staging",
            "Customer A",
            "ca-app-01",
            "ca-terminal",
        ]
    );
    let team = &tree.rows()[3];
    assert_eq!(team.kind, RowKind::Section);
    assert_eq!(team.detail, "NFS share");
    assert_eq!(team.level, 1);
    assert!(!team.locked && !team.warning);
    let customer = &tree.rows()[6];
    assert_eq!(customer.detail, "Offline \u{b7} read-only");
    assert_eq!(customer.description, "Offline, read-only");
    assert!(customer.locked && customer.warning);
    let vps = &tree.rows()[2];
    assert_eq!(vps.badge, "SSH");
    assert_eq!(vps.level, 2);
    assert_eq!(vps.description, "SSH connection");
}

#[test]
fn expanding_inserts_the_rows_and_collapsing_removes_them() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    let before = keys(&tree);
    let ops = tree.toggle(row_of(&tree, "Production"));
    check_ops(&before, &tree, &ops);
    assert_eq!(ops[0], ModelOp::Insert { first: 5, last: 8 });
    let before = keys(&tree);
    let ops = tree.toggle(row_of(&tree, "Web"));
    check_ops(&before, &tree, &ops);
    assert_eq!(
        names(&tree)[4..12],
        [
            "v Production",
            "  > Databases",
            "  v Web",
            "    web-01",
            "    web-02",
            "    web-10",
            "  kiosk-lobby",
            "  win-jump",
        ]
    );
    let web_01 = &tree.rows()[row_of(&tree, "web-01")];
    assert_eq!((web_01.indent, web_01.level), (2, 4));

    let before = keys(&tree);
    let ops = tree.toggle(row_of(&tree, "Production"));
    check_ops(&before, &tree, &ops);
    // Its rows go, and Production itself shows collapsed.
    assert_eq!(
        ops,
        [
            ModelOp::Remove { first: 5, last: 11 },
            ModelOp::Update { first: 4, last: 4 }
        ]
    );
    assert!(!tree.rows()[4].expanded);
    // Web stays expanded inside, as file managers do.
    tree.toggle(row_of(&tree, "Production"));
    assert!(tree.rows()[row_of(&tree, "Web")].expanded);
}

#[test]
fn a_new_list_of_sources_starts_a_new_tree() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    tree.toggle(row_of(&tree, "Production"));
    tree.select(row_of(&tree, "Web"));
    tree.open_menu(Some(row_of(&tree, "personal-vps")));
    tree.set_filter("web");
    let before = keys(&tree);
    let ops = tree.set_sources(drawn());
    check_ops(&before, &tree, &ops);
    assert_eq!(current_name(&tree), None);
    assert_eq!(tree.menu_row(), None);
    assert_eq!(tree.filter(), "web", "the field still shows the filter");
    tree.set_filter("");
    assert!(
        names(&tree).contains(&"> Production".to_owned()),
        "collapsed again"
    );
}

#[test]
fn an_empty_source_says_so_and_an_offline_one_says_why() {
    let mut tree = TreeState::new();
    tree.set_sources(vec![
        SourceSnapshot::empty("My connections", Availability::Writable),
        SourceSnapshot::empty(
            "Team",
            Availability::Offline(OfflineReason::PermissionDenied),
        ),
    ]);
    assert_eq!(
        names(&tree),
        [
            "My connections",
            "No connections yet",
            "Team",
            "my-cm may not read the folder."
        ]
    );
    assert_eq!(tree.rows()[1].kind, RowKind::Placeholder);
    assert!(!tree.has_connections());
    // Placeholders are never current.
    tree.focus_entered();
    tree.step(Step::Next);
    assert_eq!(current_name(&tree).as_deref(), Some("Team"));
    tree.step(Step::Next);
    assert_eq!(current_name(&tree).as_deref(), Some("Team"));
}

#[test]
fn no_source_at_all_is_one_line() {
    let mut tree = TreeState::new();
    tree.set_no_source("my-cm cannot find a folder for its connections.".to_owned());
    assert_eq!(
        names(&tree),
        ["my-cm cannot find a folder for its connections."]
    );
    assert!(tree.focus_entered().is_empty());
}

#[test]
fn the_keyboard_follows_the_tree_view_pattern() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    tree.focus_entered();
    assert_eq!(current_name(&tree).as_deref(), Some("My connections"));
    tree.step(Step::Next);
    assert_eq!(current_name(&tree).as_deref(), Some("Home lab"));
    // Right expands, Right again goes in, Left goes back out, Left collapses.
    tree.right();
    assert!(tree.rows()[row_of(&tree, "Home lab")].expanded);
    assert_eq!(current_name(&tree).as_deref(), Some("Home lab"));
    tree.right();
    assert_eq!(current_name(&tree).as_deref(), Some("nas"));
    tree.right();
    assert_eq!(
        current_name(&tree).as_deref(),
        Some("nas"),
        "a connection has nothing to open"
    );
    tree.left();
    assert_eq!(current_name(&tree).as_deref(), Some("Home lab"));
    tree.left();
    assert!(!tree.rows()[row_of(&tree, "Home lab")].expanded);
    tree.left();
    assert_eq!(current_name(&tree).as_deref(), Some("My connections"));
    tree.left();
    assert_eq!(current_name(&tree).as_deref(), Some("My connections"));

    tree.step(Step::Last);
    assert_eq!(current_name(&tree).as_deref(), Some("ca-terminal"));
    tree.step(Step::Next);
    assert_eq!(current_name(&tree).as_deref(), Some("ca-terminal"));
    tree.step(Step::First);
    assert_eq!(current_name(&tree).as_deref(), Some("My connections"));
    tree.step(Step::Previous);
    assert_eq!(current_name(&tree).as_deref(), Some("My connections"));
    tree.step(Step::PageDown(4));
    assert_eq!(current_name(&tree).as_deref(), Some("Production"));
    tree.step(Step::PageUp(100));
    assert_eq!(current_name(&tree).as_deref(), Some("My connections"));
}

#[test]
fn moving_the_current_row_updates_only_the_two_rows() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    tree.focus_entered();
    let ops = tree.step(Step::Next);
    assert_eq!(
        ops,
        [
            ModelOp::Update { first: 0, last: 0 },
            ModelOp::Update { first: 1, last: 1 }
        ]
    );
}

#[test]
fn type_ahead_jumps_by_prefix_and_cycles_on_one_letter() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    let start = Instant::now();
    tree.type_ahead("P", start);
    assert_eq!(current_name(&tree).as_deref(), Some("personal-vps"));
    tree.type_ahead("r", start + Duration::from_millis(200));
    assert_eq!(current_name(&tree).as_deref(), Some("Production"));
    // After a pause a new search starts; the same letter again moves on.
    let later = start + Duration::from_secs(3);
    tree.type_ahead("c", later);
    assert_eq!(current_name(&tree).as_deref(), Some("Customer A"));
    tree.type_ahead("c", later + Duration::from_millis(100));
    assert_eq!(current_name(&tree).as_deref(), Some("ca-app-01"));
    tree.type_ahead("c", later + Duration::from_millis(200));
    assert_eq!(current_name(&tree).as_deref(), Some("ca-terminal"));
    tree.type_ahead("c", later + Duration::from_millis(300));
    assert_eq!(
        current_name(&tree).as_deref(),
        Some("Customer A"),
        "it wraps"
    );
    // Nothing matches: the current row stays.
    tree.type_ahead("z", later + Duration::from_secs(5));
    assert_eq!(current_name(&tree).as_deref(), Some("Customer A"));
    assert!(
        tree.type_ahead("\u{7f}", later + Duration::from_secs(9))
            .is_empty()
    );
}

#[test]
fn the_filter_shows_matches_with_the_folders_above_them_expanded() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    let before = keys(&tree);
    let ops = tree.set_filter("WEB-0");
    check_ops(&before, &tree, &ops);
    assert_eq!(
        names(&tree),
        [
            "Team",
            "v Production",
            "  v Web",
            "    web-01",
            "    web-02"
        ]
    );
    // By address too.
    tree.set_filter("192.0.2.3");
    assert_eq!(
        names(&tree),
        ["Team", "v Production", "  kiosk-lobby", "  win-jump"]
    );
    // A folder that matches shows everything in it.
    tree.set_filter("databases");
    assert_eq!(
        names(&tree),
        ["Team", "v Production", "  v Databases", "    db-primary"]
    );
    // Left collapses a folder while the filter stays.
    let databases = row_of(&tree, "Databases");
    tree.select(databases);
    tree.left();
    assert_eq!(names(&tree), ["Team", "v Production", "  > Databases"]);
    tree.set_filter("nothing like it");
    assert_eq!(
        names(&tree),
        ["No connections match \u{201c}nothing like it\u{201d}"]
    );
    assert_eq!(tree.rows()[0].kind, RowKind::Placeholder);
    // Clearing the filter brings the tree back as the user left it (with nothing shown there
    // was no current item to keep in view).
    tree.set_filter("  ");
    assert_eq!(names(&tree)[4], "> Production");
}

#[test]
fn the_current_row_follows_its_item_and_moves_on_when_it_goes() {
    let mut tree = TreeState::new();
    let mut sources = drawn();
    tree.set_sources(sources.clone());
    tree.toggle(row_of(&tree, "Production"));
    tree.toggle(row_of(&tree, "Web"));
    tree.select(row_of(&tree, "web-02"));
    // Another computer adds a connection above it: it stays on web-02.
    sources[1].connections.push(connection(
        "production/web/web-00.toml",
        "web-00",
        Protocol::Ssh,
        "web-00.example.org",
    ));
    let before = keys(&tree);
    let ops = tree.update_source(1, sources[1].clone());
    check_ops(&before, &tree, &ops);
    assert_eq!(current_name(&tree).as_deref(), Some("web-02"));
    // web-02 is deleted: the row now in its place becomes current.
    sources[1].connections.retain(|c| c.name != "web-02");
    tree.update_source(1, sources[1].clone());
    assert_eq!(current_name(&tree).as_deref(), Some("web-10"));
    // The last of a folder goes: the next row, out of the folder.
    sources[1].connections.retain(|c| c.name != "web-10");
    tree.update_source(1, sources[1].clone());
    assert_eq!(current_name(&tree).as_deref(), Some("kiosk-lobby"));
    assert!(tree.rows()[row_of(&tree, "Web")].expanded);
    // The last row of all goes: the one above.
    tree.select(row_of(&tree, "ca-terminal"));
    sources[2].connections.retain(|c| c.name != "ca-terminal");
    tree.update_source(2, sources[2].clone());
    assert_eq!(current_name(&tree).as_deref(), Some("ca-app-01"));
}

#[test]
fn a_folder_that_is_gone_is_forgotten_as_expanded() {
    let mut tree = TreeState::new();
    let mut sources = drawn();
    tree.set_sources(sources.clone());
    tree.toggle(row_of(&tree, "Staging"));
    sources[1].folders.retain(|f| f.name != "Staging");
    sources[1]
        .connections
        .retain(|c| !c.path.as_str().starts_with("staging/"));
    tree.update_source(1, sources[1].clone());
    sources[1].folders.push(folder("staging", "Staging"));
    sources[1].connections.push(connection(
        "staging/stage-02.toml",
        "stage-02",
        Protocol::Ssh,
        "stage-02.example.org",
    ));
    tree.update_source(1, sources[1].clone());
    assert!(!tree.rows()[row_of(&tree, "Staging")].expanded);
}

#[test]
fn equal_names_are_ordered_by_id() {
    let mut tree = TreeState::new();
    let mut first = connection("a.toml", "same", Protocol::Ssh, "192.0.2.1");
    let mut second = connection("b.toml", "same", Protocol::Ssh, "192.0.2.2");
    first.id = ConnectionId::parse("0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e").unwrap();
    second.id = ConnectionId::parse("0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d").unwrap();
    tree.set_sources(vec![SourceSnapshot {
        name: "My connections".to_owned(),
        kind: FsKind::Local,
        availability: Availability::Writable,
        folders: vec![],
        connections: vec![first, second],
    }]);
    let RowKey::Item(_, path) = &tree.rows()[1].key else {
        panic!("not an item");
    };
    assert_eq!(path.as_str(), "b.toml");
}

#[test]
fn actions_follow_the_row_and_whether_its_source_is_writable() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    assert_eq!(tree.actions().menu, Menu::None);
    tree.select(row_of(&tree, "Team"));
    assert_eq!(tree.actions(), Actions::default(), "a section has no menu");
    tree.select(row_of(&tree, "personal-vps"));
    let actions = tree.actions();
    assert_eq!(actions.menu, Menu::Connection);
    assert!(actions.duplicate && actions.rename && actions.delete && actions.copy_address);
    assert!(!actions.open && !actions.edit && !actions.move_to);
    tree.select(row_of(&tree, "Home lab"));
    let actions = tree.actions();
    assert_eq!(actions.menu, Menu::Folder);
    assert!(actions.rename && actions.delete && !actions.duplicate);
    // An offline source can only be copied from.
    tree.select(row_of(&tree, "ca-terminal"));
    let actions = tree.actions();
    assert!(!actions.rename && !actions.delete && !actions.duplicate);
    assert!(actions.copy_address);
    assert_eq!(tree.delete_request(), None);
    assert_eq!(
        tree.current_address(),
        Some(("ca-terminal".to_owned(), "192.0.2.40".to_owned()))
    );
}

#[test]
fn delete_and_duplicate_carry_the_version_shown() {
    let mut tree = TreeState::new();
    let sources = drawn();
    tree.set_sources(sources.clone());
    tree.select(row_of(&tree, "personal-vps"));
    let request = tree.delete_request().unwrap();
    assert_eq!(request.source, 0);
    assert_eq!(request.path.as_str(), "personal-vps.toml");
    assert_eq!(request.name, "personal-vps");
    assert_eq!(request.revision, Some(sources[0].connections[0].revision));
    let duplicate = tree.duplicate_request().unwrap();
    assert_eq!(duplicate.revision, sources[0].connections[0].revision);
    tree.select(row_of(&tree, "Home lab"));
    let request = tree.delete_request().unwrap();
    assert_eq!(request.revision, None);
    assert_eq!(tree.duplicate_request(), None);
}

#[test]
fn renaming_checks_the_name_and_says_what_to_save() {
    let mut tree = TreeState::new();
    let sources = drawn();
    tree.set_sources(sources.clone());
    let row = row_of(&tree, "personal-vps");
    tree.select(row);
    assert_eq!(
        tree.begin_rename(),
        [ModelOp::Update {
            first: row,
            last: row
        }]
    );
    assert_eq!(tree.renaming_row(), Some(row));
    let (outcome, _) = tree.finish_rename("   ");
    assert_eq!(outcome, RenameOutcome::Refused("Enter a value.".to_owned()));
    assert_eq!(tree.renaming_row(), Some(row), "the field stays open");
    let (outcome, _) = tree.finish_rename(" personal-vps ");
    assert_eq!(outcome, RenameOutcome::Unchanged);
    assert_eq!(tree.renaming_row(), None);

    tree.begin_rename();
    let (outcome, ops) = tree.finish_rename(" vps-2 ");
    assert_eq!(
        ops,
        [ModelOp::Update {
            first: row,
            last: row
        }]
    );
    let RenameOutcome::Save(request) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(request.name.as_str(), "vps-2");
    assert_eq!(request.path.as_str(), "personal-vps.toml");
    assert_eq!(
        request.target,
        RenameTarget::Connection(sources[0].connections[0].revision)
    );

    tree.select(row_of(&tree, "Home lab"));
    tree.begin_rename();
    let RenameOutcome::Save(request) = tree.finish_rename("Lab").0 else {
        panic!("a folder is renamed too");
    };
    assert!(matches!(
        request.target,
        RenameTarget::Folder {
            folder: Some(_),
            ..
        }
    ));

    // Offline sources are not renamed.
    tree.select(row_of(&tree, "ca-app-01"));
    assert!(tree.begin_rename().is_empty());
    assert_eq!(tree.renaming_row(), None);
}

#[test]
fn a_new_item_is_made_current_once_it_is_shown() {
    let mut tree = TreeState::new();
    let mut sources = drawn();
    tree.set_sources(sources.clone());
    assert!(
        tree.select_item(0, path("personal-vps-copy.toml"))
            .is_empty()
    );
    sources[0].connections.push(connection(
        "personal-vps-copy.toml",
        "personal-vps (copy)",
        Protocol::Ssh,
        "192.0.2.10",
    ));
    tree.update_source(0, sources[0].clone());
    assert_eq!(current_name(&tree).as_deref(), Some("personal-vps (copy)"));
    // One already shown is made current at once.
    let ops = tree.select_item(0, path("personal-vps.toml"));
    assert!(!ops.is_empty());
    assert_eq!(current_name(&tree).as_deref(), Some("personal-vps"));
}

#[test]
fn names_are_kept_as_they_are() {
    let mut tree = TreeState::new();
    let mut sources = drawn();
    sources[0].connections[0].name = "<b>bold</b> &amp;".to_owned();
    tree.set_sources(sources);
    assert!(
        tree.rows()
            .iter()
            .any(|row| row.name == "<b>bold</b> &amp;")
    );
}

#[test]
fn a_large_tree_expands_and_filters() {
    let mut connections = Vec::new();
    let mut folders = Vec::new();
    for f in 0..50 {
        let dir = format!("site-{f:02}");
        folders.push(folder(&dir, &format!("Site {f:02}")));
        for c in 0..200 {
            connections.push(connection(
                &format!("{dir}/host-{c:03}.toml"),
                &format!("host-{f:02}-{c:03}"),
                Protocol::Ssh,
                &format!("host-{f:02}-{c:03}.example.org"),
            ));
        }
    }
    let mut tree = TreeState::new();
    tree.set_sources(vec![SourceSnapshot {
        name: "My connections".to_owned(),
        kind: FsKind::Local,
        availability: Availability::Writable,
        folders,
        connections,
    }]);
    assert_eq!(tree.rows().len(), 51);
    for _ in 0..50 {
        let collapsed = tree
            .rows()
            .iter()
            .position(|row| row.expandable && !row.expanded)
            .unwrap();
        tree.toggle(collapsed);
    }
    assert_eq!(tree.rows().len(), 1 + 50 + 10_000);
    tree.set_filter("host-07-1");
    assert_eq!(tree.rows().len(), 1 + 1 + 100);
}

#[test]
fn the_context_menu_acts_on_its_own_row_and_leaves_the_current_one() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    tree.select(row_of(&tree, "personal-vps"));
    let home = row_of(&tree, "Home lab");
    let (open, ops) = tree.open_menu(Some(home));
    assert!(open);
    assert_eq!(
        ops,
        [ModelOp::Update {
            first: home,
            last: home
        }]
    );
    assert_eq!(tree.menu_row(), Some(home));
    assert_eq!(current_name(&tree).as_deref(), Some("personal-vps"));
    assert_eq!(tree.actions().menu, Menu::Folder);
    assert_eq!(tree.delete_request().unwrap().name, "Home lab");
    tree.begin_rename();
    assert_eq!(tree.renaming_row(), Some(home));
    tree.cancel_rename();
    assert_eq!(
        tree.close_menu(),
        [ModelOp::Update {
            first: home,
            last: home
        }]
    );
    assert_eq!(tree.actions().menu, Menu::Connection);
    // From the keyboard, the menu is the current row's.
    assert!(tree.open_menu(None).0);
    assert_eq!(tree.menu_row(), tree.current_row());
    tree.close_menu();
    // Sections and placeholders have none.
    assert!(!tree.open_menu(Some(row_of(&tree, "Team"))).0);
    assert_eq!(tree.menu_row(), None);
}

#[test]
fn a_folder_delete_carries_what_the_folder_showed() {
    let mut tree = TreeState::new();
    let sources = drawn();
    tree.set_sources(sources.clone());
    tree.select(row_of(&tree, "Home lab"));
    let request = tree.delete_request().unwrap();
    assert_eq!(request.contents, sources[0].contents_of(&path("home-lab")));
    let paths: Vec<&str> = request.contents.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(paths, ["home-lab", "home-lab/nas.toml"]);
    tree.select(row_of(&tree, "personal-vps"));
    assert!(tree.delete_request().unwrap().contents.is_empty());
}

#[test]
fn a_second_delete_waits_until_the_first_is_seen() {
    let mut tree = TreeState::new();
    let mut sources = drawn();
    tree.set_sources(sources.clone());
    tree.toggle(row_of(&tree, "Home lab"));
    tree.select(row_of(&tree, "Home lab"));
    let request = tree.delete_request().unwrap();
    tree.delete_started(&request);
    assert_eq!(tree.delete_request(), None, "the same folder");
    tree.select(row_of(&tree, "nas"));
    assert_eq!(tree.delete_request(), None, "an item in it");
    tree.select(row_of(&tree, "personal-vps"));
    assert!(tree.delete_request().is_some(), "another item");

    // A read from before the delete changes nothing; the failure frees it.
    tree.update_source(0, sources[0].clone());
    tree.select(row_of(&tree, "Home lab"));
    assert_eq!(tree.delete_request(), None);
    tree.delete_ended(0, &path("home-lab"));
    assert!(tree.delete_request().is_some());

    // Once the item is gone, a new one under the same name can be deleted.
    let request = tree.delete_request().unwrap();
    tree.delete_started(&request);
    sources[0].folders.clear();
    sources[0].connections.retain(|c| c.path.depth() == 1);
    tree.update_source(0, sources[0].clone());
    sources = drawn();
    tree.update_source(0, sources[0].clone());
    tree.select(row_of(&tree, "Home lab"));
    assert!(tree.delete_request().is_some());
}

#[test]
fn a_selection_waiting_for_its_row_does_not_jump_in_later() {
    let mut tree = TreeState::new();
    let mut sources = drawn();
    tree.set_sources(sources.clone());
    tree.select(row_of(&tree, "personal-vps"));
    tree.set_filter("personal");
    // A duplicate the filter hides: its source's next read drops the wait.
    tree.select_item(0, path("copy.toml"));
    sources[0]
        .connections
        .push(connection("copy.toml", "copy", Protocol::Ssh, "192.0.2.11"));
    tree.update_source(0, sources[0].clone());
    assert_eq!(current_name(&tree).as_deref(), Some("personal-vps"));
    tree.set_filter("");
    assert_eq!(current_name(&tree).as_deref(), Some("personal-vps"));

    // Moving the selection drops the wait too.
    tree.select_item(0, path("later.toml"));
    tree.step(Step::Next);
    let now = current_name(&tree);
    sources[0].connections.push(connection(
        "later.toml",
        "later",
        Protocol::Ssh,
        "192.0.2.12",
    ));
    tree.update_source(0, sources[0].clone());
    assert_eq!(current_name(&tree), now);
}

#[test]
fn clearing_the_filter_keeps_the_item_found_in_view() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    tree.set_filter("db-pri");
    tree.select(row_of(&tree, "db-primary"));
    tree.set_filter("");
    assert_eq!(current_name(&tree).as_deref(), Some("db-primary"));
    let shown = names(&tree);
    assert!(shown.contains(&"v Production".to_owned()), "{shown:?}");
    assert!(shown.contains(&"  v Databases".to_owned()), "{shown:?}");
    assert!(shown.contains(&"    db-primary".to_owned()), "{shown:?}");
}

#[test]
fn a_space_continues_a_name_typed_but_never_starts_one() {
    let mut tree = TreeState::new();
    let mut sources = drawn();
    sources[0].connections.push(connection(
        "web-a.toml",
        "home web",
        Protocol::Ssh,
        "192.0.2.13",
    ));
    tree.set_sources(sources);
    let start = Instant::now();
    assert!(!tree.typing_ahead(start));
    assert!(tree.type_ahead(" ", start).is_empty());
    assert!(!tree.typing_ahead(start));
    tree.type_ahead("h", start);
    assert!(tree.typing_ahead(start + Duration::from_millis(100)));
    tree.type_ahead("o", start + Duration::from_millis(100));
    tree.type_ahead("m", start + Duration::from_millis(200));
    tree.type_ahead("e", start + Duration::from_millis(300));
    tree.type_ahead(" ", start + Duration::from_millis(400));
    assert_eq!(
        current_name(&tree).as_deref(),
        Some("Home lab"),
        "\"home \" still"
    );
    tree.type_ahead("w", start + Duration::from_millis(500));
    assert_eq!(current_name(&tree).as_deref(), Some("home web"));
    assert!(!tree.typing_ahead(start + Duration::from_secs(3)));
}

#[test]
fn leaving_the_rename_field_saves_or_drops_what_it_holds() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    tree.select(row_of(&tree, "personal-vps"));
    assert_eq!(
        tree.rename_left("x").0,
        RenameOutcome::Unchanged,
        "not renaming"
    );
    tree.begin_rename();
    let (outcome, _) = tree.rename_left("  ");
    assert_eq!(outcome, RenameOutcome::Refused("Enter a value.".to_owned()));
    assert_eq!(tree.renaming_row(), None, "the field closes anyway");
    tree.begin_rename();
    assert!(matches!(
        tree.rename_left("vps-3").0,
        RenameOutcome::Save(_)
    ));
    assert_eq!(tree.renaming_row(), None);
}

#[test]
fn moving_the_selection_takes_the_menu_outline_away() {
    let mut tree = TreeState::new();
    tree.set_sources(drawn());
    tree.select(row_of(&tree, "personal-vps"));
    let home = row_of(&tree, "Home lab");
    tree.open_menu(Some(home));
    let before = keys(&tree);
    let ops = tree.step(Step::Previous);
    check_ops(&before, &tree, &ops);
    assert_eq!(tree.menu_row(), None);
    assert!(
        ops.contains(&ModelOp::Update {
            first: home,
            last: home
        }),
        "the outline's row is drawn again"
    );
    assert_eq!(current_name(&tree).as_deref(), Some("Home lab"));
    // So a later action acts on the current row, not the outlined one.
    tree.step(Step::Next);
    assert_eq!(tree.delete_request().unwrap().name, "personal-vps");
}

/// What a random user and random writers do to the tree.
#[derive(Clone, Debug)]
enum Op {
    /// A source is read again with only some of its items.
    Read(usize, Vec<bool>),
    Toggle(usize),
    Select(usize),
    Step(u8),
    Filter(u8),
    Left,
    Right,
    TypeAhead(char),
    Menu(Option<usize>),
    CloseMenu,
    Rename,
    CancelRename,
}

fn op() -> impl proptest::strategy::Strategy<Value = Op> {
    use proptest::prelude::*;
    prop_oneof![
        (0..3usize, proptest::collection::vec(any::<bool>(), 12)).prop_map(|(s, k)| Op::Read(s, k)),
        (0..30usize).prop_map(Op::Toggle),
        (0..30usize).prop_map(Op::Select),
        (0..6u8).prop_map(Op::Step),
        (0..5u8).prop_map(Op::Filter),
        Just(Op::Left),
        Just(Op::Right),
        proptest::sample::select(vec!['p', 'w', 'd', 'h', 'c', ' ']).prop_map(Op::TypeAhead),
        proptest::option::of(0..30usize).prop_map(Op::Menu),
        Just(Op::CloseMenu),
        Just(Op::Rename),
        Just(Op::CancelRename),
    ]
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

    /// Whatever happens, the changes reported turn the rows Qt has into the tree's rows, and
    /// the current, renaming and menu rows are rows that exist (and can be current).
    #[test]
    fn the_rows_and_the_current_row_stay_consistent(ops in proptest::collection::vec(op(), 1..60)) {
        let full = drawn();
        let mut tree = TreeState::new();
        let mut before = keys(&tree);
        let ops0 = tree.set_sources(full.clone());
        check_ops(&before, &tree, &ops0);
        let start = Instant::now();
        for (step, op) in ops.into_iter().enumerate() {
            before = keys(&tree);
            let now = start + Duration::from_millis(300 * step as u64);
            let changes = match op {
                Op::Read(source, keep) => {
                    let mut snapshot = full[source].clone();
                    let mut flags = keep.into_iter().cycle();
                    snapshot.connections.retain(|_| flags.next().unwrap_or(true));
                    snapshot.folders.retain(|_| flags.next().unwrap_or(true));
                    tree.update_source(source, snapshot)
                }
                Op::Toggle(row) => tree.toggle(row),
                Op::Select(row) => tree.select(row),
                Op::Step(kind) => tree.step(match kind {
                    0 => Step::Previous,
                    1 => Step::Next,
                    2 => Step::First,
                    3 => Step::Last,
                    4 => Step::PageUp(4),
                    _ => Step::PageDown(4),
                }),
                Op::Filter(kind) => tree.set_filter(["", "web", "pro", "zz", " d"][kind as usize]),
                Op::Left => tree.left(),
                Op::Right => tree.right(),
                Op::TypeAhead(c) => tree.type_ahead(&c.to_string(), now),
                Op::Menu(row) => tree.open_menu(row).1,
                Op::CloseMenu => tree.close_menu(),
                Op::Rename => tree.begin_rename(),
                Op::CancelRename => tree.cancel_rename(),
            };
            check_ops(&before, &tree, &changes);
            let rows = tree.rows();
            if let Some(current) = tree.current_row() {
                proptest::prop_assert!(current < rows.len());
                proptest::prop_assert!(rows[current].kind != RowKind::Placeholder);
            } else {
                proptest::prop_assert!(tree.current.is_none());
            }
            for row in [tree.renaming_row(), tree.menu_row()].into_iter().flatten() {
                proptest::prop_assert!(row < rows.len());
                proptest::prop_assert!(
                    matches!(rows[row].kind, RowKind::Folder | RowKind::Connection)
                );
            }
        }
    }
}
