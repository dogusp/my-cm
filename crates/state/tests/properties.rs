//! Property tests: what is stored comes back the same, keys of different sources never meet,
//! and an approval answers for its own digest only.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use my_cm_model::strategies::{connection_id, source_id};
use my_cm_model::{ConnectionId, PowersDigest, SourceId};
use my_cm_sources::ItemPath;
use my_cm_state::{
    Bell, ConnectionKey, CursorShape, DownloadFolder, DownloadPath, FontSize, MAX_RECENT,
    MAX_WINDOW_SIDE, NameClash, Overrides, SchemeName, Scrollback, Store, TreeState, WindowState,
};
use proptest::collection::{btree_set, vec};
use proptest::option;
use proptest::prelude::*;

fn time() -> impl Strategy<Value = SystemTime> {
    (0_u64..=4_102_444_800_000).prop_map(|millis| UNIX_EPOCH + Duration::from_millis(millis))
}

fn digest() -> impl Strategy<Value = PowersDigest> {
    any::<[u8; 32]>().prop_map(PowersDigest::from_bytes)
}

/// A name a source's folder may hold: any script, spaces inside, not hidden.
fn component() -> impl Strategy<Value = String> {
    "[\\p{L}\\p{N}_\\-()][\\p{L}\\p{N} _\\-().]{0,30}"
        .prop_filter("no spaces at the end", |name| !name.ends_with(' '))
}

fn item_path() -> impl Strategy<Value = ItemPath> {
    vec(component(), 0..5).prop_filter_map("a valid item path", |names| {
        ItemPath::parse(&names.join("/"))
    })
}

fn overrides() -> impl Strategy<Value = Overrides> {
    let download = prop_oneof![
        Just(DownloadFolder::Downloads),
        Just(DownloadFolder::AskEveryTime),
        "/[\\PC]{1,200}".prop_filter_map("a full path", |text| {
            DownloadPath::new(PathBuf::from(text))
                .ok()
                .map(DownloadFolder::Folder)
        }),
    ];
    let looks = (
        option::of((FontSize::MIN..=FontSize::MAX).prop_map(|p| FontSize::new(p).ok())),
        option::of("[\\p{L}\\p{N}][\\p{L}\\p{N} ]{0,62}[\\p{L}\\p{N}]"),
        option::of(prop_oneof![
            Just(CursorShape::Block),
            Just(CursorShape::Bar),
            Just(CursorShape::Underline)
        ]),
        option::of(any::<bool>()),
        option::of((0..=Scrollback::MAX).prop_map(|l| Scrollback::new(l).ok())),
        option::of(prop_oneof![
            Just(Bell::Off),
            Just(Bell::MarkTab),
            Just(Bell::Sound)
        ]),
    );
    let habits = (
        option::of(any::<bool>()),
        option::of(any::<bool>()),
        option::of(any::<bool>()),
        option::of(download),
        option::of(prop_oneof![
            Just(NameClash::Ask),
            Just(NameClash::KeepBoth),
            Just(NameClash::Skip)
        ]),
    );
    (looks, habits).prop_map(
        |(
            (font, scheme, cursor_shape, cursor_blink, scrollback, bell),
            (
                copy_on_select,
                paste_line_break_question,
                show_hidden_files,
                download_folder,
                name_clash,
            ),
        )| Overrides {
            font_size: font.flatten(),
            color_scheme: scheme.and_then(|name| SchemeName::new(name).ok()),
            cursor_shape,
            cursor_blink,
            scrollback: scrollback.flatten(),
            bell,
            copy_on_select,
            paste_line_break_question,
            show_hidden_files,
            download_folder,
            name_clash,
        },
    )
}

fn store() -> Store {
    Store::in_memory().unwrap()
}

proptest! {
    #[test]
    fn overrides_round_trip(source in source_id(), connection in connection_id(), o in overrides()) {
        let store = store();
        let key = ConnectionKey::new(source, connection);
        store.save_overrides(key, &o).unwrap();
        prop_assert_eq!(store.overrides(key).unwrap(), o);
    }

    #[test]
    fn the_tree_round_trips(source in source_id(), rows in btree_set(item_path(), 0..40)) {
        let store = store();
        let state = TreeState::from_expanded(rows.clone()).unwrap();
        store.save_tree(source, &state).unwrap();
        let back = store.tree(source).unwrap().unwrap();
        prop_assert_eq!(back.expanded(), &rows);
    }

    #[test]
    fn the_window_round_trips(
        width in 1..=MAX_WINDOW_SIDE,
        height in 1..=MAX_WINDOW_SIDE,
        maximized in any::<bool>(),
        pane_width in 0..=MAX_WINDOW_SIDE,
    ) {
        let store = store();
        let state = WindowState { width, height, maximized, pane_width };
        store.save_window(&state).unwrap();
        prop_assert_eq!(store.window().unwrap(), Some(state));
    }

    #[test]
    fn keys_never_meet_across_sources(
        one in source_id(),
        two in source_id(),
        connection in connection_id(),
        o in overrides(),
        d in digest(),
        rows in btree_set(item_path(), 1..10),
        when in time(),
    ) {
        prop_assume!(one != two);
        let store = store();
        let mine = ConnectionKey::new(one, connection);
        let theirs = ConnectionKey::new(two, connection);
        store.save_overrides(mine, &o).unwrap();
        store.approve(mine, &d, when).unwrap();
        store.record_opened(mine, when).unwrap();
        store.save_tree(one, &TreeState::from_expanded(rows).unwrap()).unwrap();
        prop_assert_eq!(store.overrides(theirs).unwrap(), Overrides::default());
        prop_assert!(!store.is_approved(theirs, &d).unwrap());
        prop_assert_eq!(store.approval(theirs).unwrap(), None);
        prop_assert_eq!(store.tree(two).unwrap(), None);
        prop_assert!(store.recent().unwrap().iter().all(|r| r.key != theirs));
        prop_assert!(store.asks_before_line_break_paste(theirs).unwrap());
        // And the other way: writing theirs leaves mine alone.
        store.save_overrides(theirs, &Overrides::default()).unwrap();
        store.withdraw(theirs).unwrap();
        store.forget_source(two).unwrap();
        prop_assert_eq!(store.overrides(mine).unwrap(), o);
        prop_assert!(store.is_approved(mine, &d).unwrap());
    }

    #[test]
    fn an_approval_for_one_digest_never_answers_for_another(
        source in source_id(),
        connection in connection_id(),
        approved in digest(),
        asked in digest(),
        when in time(),
    ) {
        prop_assume!(approved != asked);
        let store = store();
        let key = ConnectionKey::new(source, connection);
        store.approve(key, &approved, when).unwrap();
        prop_assert!(store.is_approved(key, &approved).unwrap());
        prop_assert!(!store.is_approved(key, &asked).unwrap());
        let approval = store.approval(key).unwrap().unwrap();
        prop_assert_eq!(approval.digest, approved);
        prop_assert_eq!(approval.approved, when);
    }

    #[test]
    fn recent_connections_follow_a_simple_model(opens in vec((0_usize..80, time()), 0..150)) {
        let store = store();
        let source = SourceId::generate();
        let ids: Vec<ConnectionId> = (0..80).map(|_| ConnectionId::generate()).collect();
        // The model: last opened first, each once, the newest MAX_RECENT.
        let mut order: Vec<usize> = Vec::new();
        let mut when_opened: HashMap<usize, SystemTime> = HashMap::new();
        for (n, when) in &opens {
            store.record_opened(ConnectionKey::new(source, ids[*n]), *when).unwrap();
            order.retain(|m| m != n);
            order.insert(0, *n);
            order.truncate(MAX_RECENT);
            when_opened.insert(*n, *when);
        }
        let recent = store.recent().unwrap();
        let expected: Vec<(ConnectionKey, SystemTime)> = order
            .iter()
            .map(|n| (ConnectionKey::new(source, ids[*n]), when_opened[n]))
            .collect();
        let found: Vec<(ConnectionKey, SystemTime)> =
            recent.iter().map(|r| (r.key, r.opened)).collect();
        prop_assert_eq!(found, expected);
        let distinct: BTreeSet<_> = recent.iter().map(|r| r.key).collect();
        prop_assert_eq!(distinct.len(), recent.len());
    }
}
