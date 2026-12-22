//! Frames: the window's model, built only from frames, always equals the terminal's screen;
//! frames are bounded, follow back-pressure, and survive any byte stream.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside `#[test]` functions stop at the line that failed"
)]

mod common;

use common::{FeedAll, Window, run, terminal};
use my_cm_terminal::limits::{
    MAX_COMBINING_MARKS, MAX_FRAMES_IN_FLIGHT, MAX_PENDING_REPLY_BYTES, ROWS_CHUNK_BUDGET,
};
use my_cm_terminal::wire::{ScrollRequest, TerminalCommand, TerminalOutput, TerminalSize};
use my_cm_terminal::{Palette, Terminal};
use proptest::prelude::*;

#[test]
fn a_frame_carries_only_changed_rows() {
    let mut t = terminal(20, 5);
    let mut w = Window::new(&t);
    w.sync(&mut t);
    t.feed_all(b"\x1b[3;1Hchanged");
    let mut out = Vec::new();
    t.take_frame(&mut out);
    let rows: Vec<u16> = out
        .iter()
        .filter_map(|m| match m {
            TerminalOutput::Rows(c) => Some(c.patches.iter().map(|p| p.line).collect::<Vec<_>>()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(rows, [2]);
    w.apply(out);
    w.assert_matches(&t);
}

#[test]
fn nothing_changed_sends_no_frame() {
    let mut t = terminal(20, 5);
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let mut out = Vec::new();
    t.take_frame(&mut out);
    assert!(out.is_empty());
    // Output that changes nothing visible sends nothing either.
    t.feed_all(b"\x1b[m");
    t.take_frame(&mut out);
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn back_pressure_holds_frames_and_folds_changes() {
    let mut t = terminal(20, 3);
    let mut w = Window::new(&t);
    let mut frames = 0;
    for i in 0..10 {
        t.feed_all(format!("line {i}\r\n").as_bytes());
        let mut out = Vec::new();
        t.take_frame(&mut out);
        frames += out
            .iter()
            .filter(|m| matches!(m, TerminalOutput::Frame(_)))
            .count();
        w.apply(out);
    }
    assert_eq!(frames as u64, MAX_FRAMES_IN_FLIGHT);
    // The window catches up: one frame brings it to the current screen.
    let mut out = Vec::new();
    w.command(&mut t, TerminalCommand::FrameShown(MAX_FRAMES_IN_FLIGHT));
    t.take_frame(&mut out);
    assert_eq!(
        out.iter()
            .filter(|m| matches!(m, TerminalOutput::Frame(_)))
            .count(),
        1
    );
    w.apply(out);
    w.assert_matches(&t);
}

#[test]
fn frames_count_the_resizes_they_follow() {
    let mut t = terminal(10, 3);
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert_eq!(w.frame().resizes, 0);
    // There and back again before a frame: the frame names the last resize, so the window
    // knows the size is the one it asked for last and not the first one.
    w.resize(&mut t, 12, 4);
    w.resize(&mut t, 10, 3);
    w.sync(&mut t);
    assert_eq!(w.frame().resizes, 2);
    assert_eq!(w.model().pending_resizes(), 0);
    w.assert_matches(&t);
}

#[test]
fn cell_sizes_keep_the_surface_within_its_limit() {
    let mut t = terminal(200, 200);
    run(
        &mut t,
        TerminalCommand::Resize(TerminalSize {
            columns: 200,
            rows: 200,
            cell_width: 400,
            cell_height: 0,
        }),
    );
    // 16,384 / 200 = 81 pixels at most; never zero.
    assert_eq!(common::replies(&mut t, b"\x1b[14t"), b"\x1b[4;200;16200t");
}

#[test]
fn scrolling_by_any_count_stays_in_the_history() {
    let mut t = terminal(10, 3);
    for i in 0..20 {
        t.feed_all(format!("{i}\r\n").as_bytes());
    }
    let mut w = Window::new(&t);
    for lines in [i32::MAX, i32::MIN, i32::MAX, -1, i32::MIN] {
        run(&mut t, TerminalCommand::Scroll(ScrollRequest::Lines(lines)));
        w.sync(&mut t);
    }
    assert_eq!(w.frame().viewport.offset, 0);
    run(
        &mut t,
        TerminalCommand::Scroll(ScrollRequest::Lines(i32::MAX)),
    );
    w.sync(&mut t);
    assert_eq!(w.frame().viewport.offset, w.frame().viewport.history);
}

#[test]
fn a_resize_and_a_palette_change_redraw() {
    let mut t = terminal(10, 3);
    t.feed_all(b"\x1b[31mred\x1b[m plain");
    let mut w = Window::new(&t);
    w.sync(&mut t);
    w.resize(&mut t, 12, 4);
    w.sync(&mut t);
    w.assert_matches(&t);
    run(&mut t, TerminalCommand::SetPalette(Palette::LIGHT));
    w.sync(&mut t);
    w.assert_matches(&t);
    assert_eq!(
        w.model().cell(0, 0).unwrap().style.fg,
        Palette::LIGHT.ansi[1]
    );
    assert_eq!(
        w.model().cell(0, 5).unwrap().style.bg,
        Palette::LIGHT.background
    );
}

#[test]
fn scrolling_the_view_shows_the_history() {
    let mut t = terminal(10, 3);
    for i in 0..10 {
        t.feed_all(format!("l{i}\r\n").as_bytes());
    }
    let mut w = Window::new(&t);
    w.sync(&mut t);
    run(&mut t, TerminalCommand::Scroll(ScrollRequest::Lines(2)));
    w.sync(&mut t);
    w.assert_matches(&t);
    assert_eq!(w.frame().viewport.offset, 2);
    assert_eq!(w.model().row_text(0).trim_end(), "l6");
    // New output keeps the scrolled view where it is.
    t.feed_all(b"new\r\n");
    w.sync(&mut t);
    assert_eq!(w.model().row_text(0).trim_end(), "l6");
    assert_eq!(w.frame().cursor.position, None);
    run(&mut t, TerminalCommand::Scroll(ScrollRequest::Bottom));
    w.sync(&mut t);
    assert_eq!(w.frame().viewport.offset, 0);
    w.assert_matches(&t);
}

#[test]
fn a_huge_row_is_split_into_bounded_chunks() {
    let mut t = terminal(2048, 40);
    // Every cell a different colour and a cluster: the most expensive row there is.
    let mut row = Vec::new();
    for i in 0..2048u32 {
        row.extend_from_slice(format!("\x1b[38;2;{};{};{}m", i % 256, i / 256, 7).as_bytes());
        row.push(b'a');
        for _ in 0..MAX_COMBINING_MARKS {
            row.extend_from_slice("\u{E0100}".as_bytes());
        }
    }
    for _ in 0..40 {
        t.feed_all(&row);
    }
    let mut out = Vec::new();
    t.take_frame(&mut out);
    let mut chunks = 0;
    for m in &out {
        let bytes = postcard::to_allocvec(m).unwrap();
        if let TerminalOutput::Rows(_) = m {
            chunks += 1;
            assert!(bytes.len() <= ROWS_CHUNK_BUDGET, "{}", bytes.len());
        }
        assert!(bytes.len() <= my_cm_ipc::MAX_PACKET_BYTES - 64);
    }
    assert!(chunks > 40, "{chunks}");
    let mut w = Window::new(&t);
    w.apply(out);
    w.assert_matches(&t);
}

// Property tests: arbitrary output never panics, and frames always rebuild the screen.

fn number() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        (0u32..10).prop_map(|n| n.to_string()),
        (0u32..300).prop_map(|n| n.to_string()),
        Just("65535".to_owned()),
        Just("2147483647".to_owned()),
        (0u32..300, 0u32..300).prop_map(|(a, b)| format!("{a}:{b}")),
    ]
}

fn csi() -> impl Strategy<Value = Vec<u8>> {
    let prefix = prop_oneof![Just(""), Just("?"), Just(">"), Just("="), Just("<")];
    let inter = prop_oneof![
        Just(""),
        Just("$"),
        Just("\""),
        Just(" "),
        Just("*"),
        Just("#")
    ];
    (
        prefix,
        prop::collection::vec(number(), 0..6),
        inter,
        0x40u8..0x7f,
    )
        .prop_map(|(p, params, i, f)| {
            let mut v = format!("\x1b[{p}{}{i}", params.join(";")).into_bytes();
            v.push(f);
            v
        })
}

fn osc() -> impl Strategy<Value = Vec<u8>> {
    let code = prop_oneof![
        Just("0"),
        Just("2"),
        Just("4;1"),
        Just("4;300"),
        Just("8;"),
        Just("8;id=x"),
        Just("10"),
        Just("11"),
        Just("12"),
        Just("52;c"),
        Just("104"),
        Just("110"),
        Just("133"),
    ];
    let body = prop_oneof![
        "[ -~]{0,30}",
        Just("?".to_owned()),
        Just("rgb:12/34/56".to_owned()),
        Just("https://example.org/x".to_owned()),
    ];
    let end = prop_oneof![Just("\x07"), Just("\x1b\\"), Just("")];
    (code, body, end).prop_map(|(c, b, e)| format!("\x1b]{c};{b}{e}").into_bytes())
}

fn token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => "[ -~]{1,20}".prop_map(String::into_bytes),
        2 => prop_oneof![
            Just("漢字"), Just("e\u{301}\u{302}"), Just("👩\u{200D}👧"), Just("İı"),
            Just("\u{FE0F}"), Just("\u{200B}"), Just("\u{202E}"), Just("\t"),
        ].prop_map(|s| s.as_bytes().to_vec()),
        3 => prop::sample::select(vec![
            b"\r".to_vec(), b"\n".to_vec(), b"\x08".to_vec(), b"\x0b".to_vec(),
            b"\x0e".to_vec(), b"\x0f".to_vec(), b"\x07".to_vec(), b"\r\n".to_vec(),
        ]),
        6 => csi(),
        2 => osc(),
        1 => "[ -~]{0,20}".prop_map(|b| format!("\x1bP$q{b}\x1b\\").into_bytes()),
        1 => prop::sample::select(vec![
            b"\x1b[?1049h".to_vec(), b"\x1b[?1049l".to_vec(), b"\x1b[?2026h".to_vec(),
            b"\x1b[?2026l".to_vec(), b"\x1b#8".to_vec(), b"\x1bc".to_vec(), b"\x1b(0".to_vec(),
        ]),
        2 => (0x20u8..0x7f).prop_map(|c| vec![0x1b, c]),
        1 => prop::collection::vec(any::<u8>(), 1..16),
    ]
}

#[test]
fn deleting_lines_while_scrolled_up_keeps_the_view_in_the_scrollback() {
    // `alacritty_terminal` 0.26.0 raises the view's offset for lines deleted below the top of
    // the screen, which go nowhere near the scrollback; drawing the view then read outside the
    // grid (found by `frames_rebuild_the_screen_exactly`).
    let mut t = terminal(10, 3);
    let mut w = Window::new(&t);
    t.feed_all(b"1\r\n2\r\n3\r\n4\r\n5");
    w.sync(&mut t);
    run(&mut t, TerminalCommand::Scroll(ScrollRequest::Top));
    w.sync(&mut t);
    assert_eq!(w.frame().viewport.offset, 2);
    t.feed_all(&b"\x1b[2;1H\x1b[M".repeat(50));
    w.sync(&mut t);
    let viewport = w.frame().viewport;
    assert!(viewport.offset <= viewport.history, "{viewport:?}");
    w.assert_matches(&t);
}

#[derive(Debug, Clone)]
enum Op {
    Feed(Vec<u8>),
    Frame,
    Resize(u16, u16),
    Scroll(i32),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        8 => prop::collection::vec(token(), 1..20).prop_map(|t| Op::Feed(t.concat())),
        3 => Just(Op::Frame),
        1 => (0u16..90, 0u16..30).prop_map(|(c, r)| Op::Resize(c, r)),
        1 => prop_oneof![-20i32..20, Just(i32::MAX), Just(i32::MIN)].prop_map(Op::Scroll),
    ]
}

fn check_invariants(t: &Terminal, w: &Window) {
    let size = t.size();
    assert!(size.is_valid());
    assert!(t.max_marks_per_cell() <= MAX_COMBINING_MARKS);
    if let Some(end) = w.model().frame()
        && let Some(p) = end.cursor.position
    {
        assert!(p.line < end.size.rows && p.column < end.size.columns);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn frames_rebuild_the_screen_exactly(
        columns in 2u16..80,
        rows in 1u16..24,
        ops in prop::collection::vec(op(), 1..30),
    ) {
        let mut t = terminal(columns, rows);
        let mut w = Window::new(&t);
        for op in ops {
            match op {
                Op::Feed(bytes) => {
                    t.feed_all(&bytes);
                    prop_assert!(t.take_replies().len() <= MAX_PENDING_REPLY_BYTES);
                }
                Op::Frame => w.sync(&mut t),
                Op::Resize(c, r) => w.resize(&mut t, c, r),
                Op::Scroll(lines) => {
                    run(&mut t, TerminalCommand::Scroll(ScrollRequest::Lines(lines)));
                }
            }
            check_invariants(&t, &w);
        }
        // A synchronised update still open would hold the screen; end it as its timer would.
        if let Some(deadline) = t.sync_deadline() {
            t.expire_sync(deadline);
        }
        // Every message passed the session and fitted a packet (`Window::apply`).
        w.sync(&mut t);
        w.assert_matches(&t);
    }

    #[test]
    fn random_bytes_never_panic(
        columns in 2u16..120,
        rows in 1u16..40,
        data in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let mut t = terminal(columns, rows);
        t.feed_all(&data);
        let mut w = Window::new(&t);
        w.sync(&mut t);
        w.assert_matches(&t);
        check_invariants(&t, &w);
    }
}
