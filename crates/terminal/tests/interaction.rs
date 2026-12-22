//! The window's requests: input through the terminal, selection and copy, search, scrollback.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside `#[test]` functions stop at the line that failed"
)]

mod common;

use std::time::Duration;

use common::{FeedAll, Window, run, size, terminal};
use my_cm_ipc::BoundedString;
use my_cm_terminal::limits::{MAX_COPY_BYTES, MAX_HIGHLIGHTS, MAX_TEXT_CHUNK_BYTES};
use my_cm_terminal::wire::{
    CaseMode, CellPosition, CopyRefusal, Key, KeyInput, Modifiers, MouseAction, MouseButton,
    MouseInput, PasteChunk, PastePart, ScrollRequest, SearchCommand, SearchQuery, SearchReport,
    SearchStatus, SelectionCommand, SelectionKind, SessionError, SessionEvent, Side,
    TerminalCommand, TerminalOutput, WheelInput,
};
use my_cm_terminal::{Outbox, Terminal, TerminalConfig, TerminalError};

fn at(line: u16, column: u16) -> CellPosition {
    CellPosition { line, column }
}

fn select(t: &mut Terminal, kind: SelectionKind, from: CellPosition, to: CellPosition) {
    run(
        t,
        TerminalCommand::Select(SelectionCommand::Start {
            position: from,
            side: Side::Left,
            kind,
        }),
    );
    run(
        t,
        TerminalCommand::Select(SelectionCommand::Extend {
            position: to,
            side: Side::Right,
        }),
    );
}

fn copy(t: &mut Terminal) -> Result<String, CopyRefusal> {
    copy_flagged(t).map(|(text, _)| text)
}

/// The copied text and whether it includes hidden cells.
fn copy_flagged(t: &mut Terminal) -> Result<(String, bool), CopyRefusal> {
    let out = run(t, TerminalCommand::Copy);
    let mut text = String::new();
    let mut concealed = None;
    for (i, m) in out.messages.iter().enumerate() {
        match m {
            TerminalOutput::Copy(chunk) => {
                assert!(chunk.text.len() <= MAX_TEXT_CHUNK_BYTES);
                assert_eq!(chunk.last, i + 1 == out.messages.len());
                assert!(concealed.is_none_or(|c| c == chunk.concealed));
                concealed = Some(chunk.concealed);
                text.push_str(&chunk.text);
            }
            TerminalOutput::CopyRefused(r) => return Err(*r),
            other => panic!("{other:?}"),
        }
    }
    Ok((text, concealed.unwrap_or(false)))
}

fn search(t: &mut Terminal, command: SearchCommand) -> SearchReport {
    let out = run(t, TerminalCommand::Search(command));
    match out.messages.as_slice() {
        [TerminalOutput::Search(report)] => *report,
        other => panic!("{other:?}"),
    }
}

fn query(pattern: &str, regex: bool) -> SearchCommand {
    SearchCommand::Start(SearchQuery {
        pattern: BoundedString::new(pattern).unwrap(),
        regex,
        case: CaseMode::Smart,
    })
}

#[test]
fn keys_follow_the_terminal_modes() {
    let mut t = terminal(20, 2);
    let up = TerminalCommand::Key(KeyInput {
        key: Key::Up,
        modifiers: Modifiers::default(),
    });
    assert_eq!(run(&mut t, up.clone()).to_remote, b"\x1b[A");
    t.feed_all(b"\x1b[?1h");
    assert_eq!(run(&mut t, up).to_remote, b"\x1bOA");
    t.feed_all(b"\x1b[20h");
    let enter = TerminalCommand::Key(KeyInput {
        key: Key::Enter,
        modifiers: Modifiers::default(),
    });
    assert_eq!(run(&mut t, enter).to_remote, b"\r\n");
}

#[test]
fn typing_returns_the_view_to_the_bottom() {
    let mut t = terminal(10, 2);
    for i in 0..10 {
        t.feed_all(format!("{i}\r\n").as_bytes());
    }
    run(&mut t, TerminalCommand::Scroll(ScrollRequest::Top));
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert!(w.frame().viewport.offset > 0);
    run(
        &mut t,
        TerminalCommand::Key(KeyInput {
            key: Key::Char('x'),
            modifiers: Modifiers::default(),
        }),
    );
    w.sync(&mut t);
    assert_eq!(w.frame().viewport.offset, 0);
}

fn paste(text: &str, part: PastePart, bracketed: bool) -> TerminalCommand {
    TerminalCommand::Paste(PasteChunk {
        text: BoundedString::new(text).unwrap(),
        part,
        bracketed,
    })
}

#[test]
fn pastes_are_bracketed_by_the_mode_at_their_start() {
    let mut t = terminal(20, 2);
    t.feed_all(b"\x1b[?2004h");
    let mut bytes = run(&mut t, paste("echo a\r", PastePart::First, true)).to_remote;
    // The mode changing mid-paste does not change how this paste ends.
    t.feed_all(b"\x1b[?2004l");
    bytes.extend(run(&mut t, paste("\necho b\x1b[201~", PastePart::Last, true)).to_remote);
    assert_eq!(bytes, b"\x1b[200~echo a\recho b[201~\x1b[201~");
    let mut out = Default::default();
    assert_eq!(
        t.handle(paste("x", PastePart::Middle, false), &mut out),
        Err(TerminalError::PasteNotStarted)
    );
    t.handle(paste("x", PastePart::First, false), &mut out)
        .unwrap();
    assert_eq!(
        t.handle(paste("y", PastePart::Whole, false), &mut out),
        Err(TerminalError::PasteAlreadyOpen)
    );
}

#[test]
fn a_paste_reviewed_in_another_mode_is_refused_and_sends_nothing() {
    let mut t = terminal(20, 2);
    // Reviewed while the program had bracketed paste on; it turned it off before the paste.
    t.feed_all(b"\x1b[?2004h");
    t.feed_all(b"\x1b[?2004l");
    let mut out = Outbox::default();
    assert_eq!(
        t.handle(paste("rm -rf x\r", PastePart::Whole, true), &mut out),
        Err(TerminalError::PasteModeChanged)
    );
    assert!(out.to_remote.is_empty());
    // Reviewed again in the current mode, it goes through, and a paste is open no longer.
    let out = run(&mut t, paste("ls\r", PastePart::Whole, false));
    assert_eq!(out.to_remote, b"ls\r");
    assert_eq!(
        run(
            &mut t,
            TerminalCommand::Text(BoundedString::new("x").unwrap())
        )
        .to_remote,
        b"x"
    );
}

#[test]
fn nothing_else_reaches_the_server_while_a_paste_is_open() {
    let mut t = terminal(20, 2);
    t.feed_all(b"\x1b[?2004h\x1b[?1004h\x1b[?1000h");
    let mut bytes = run(&mut t, paste("one", PastePart::First, true)).to_remote;
    let refused = [
        TerminalCommand::Text(BoundedString::new("\x1b[201~; evil").unwrap()),
        TerminalCommand::Key(KeyInput {
            key: Key::Enter,
            modifiers: Modifiers::default(),
        }),
        TerminalCommand::Mouse(MouseInput {
            action: MouseAction::Press,
            button: MouseButton::Left,
            position: CellPosition { line: 0, column: 0 },
            modifiers: Modifiers::default(),
        }),
    ];
    for command in refused {
        let mut out = Outbox::default();
        assert_eq!(t.handle(command, &mut out), Err(TerminalError::PasteOpen));
        assert!(out.to_remote.is_empty());
    }
    // Focus changes are noted but not reported inside the paste.
    let out = run(&mut t, TerminalCommand::Focus(false));
    assert!(out.to_remote.is_empty());
    bytes.extend(run(&mut t, paste(" two", PastePart::Last, true)).to_remote);
    assert_eq!(bytes, b"\x1b[200~one two\x1b[201~");
    // After the paste, input goes through again.
    let out = run(&mut t, TerminalCommand::Focus(true));
    assert_eq!(out.to_remote, b"\x1b[I");
}

#[test]
fn mouse_reports_follow_the_server_and_never_the_history() {
    let mut t = terminal(20, 3);
    let click = TerminalCommand::Mouse(MouseInput {
        action: MouseAction::Press,
        button: MouseButton::Left,
        position: at(1, 4),
        modifiers: Modifiers::default(),
    });
    assert!(run(&mut t, click.clone()).to_remote.is_empty());
    t.feed_all(b"\x1b[?1000h\x1b[?1006h");
    assert_eq!(run(&mut t, click.clone()).to_remote, b"\x1b[<0;5;2M");
    for _ in 0..5 {
        t.feed_all(b"x\r\n");
    }
    run(&mut t, TerminalCommand::Scroll(ScrollRequest::Lines(1)));
    assert!(run(&mut t, click).to_remote.is_empty());
}

#[test]
fn the_wheel_scrolls_the_view_without_mouse_tracking() {
    let mut t = terminal(10, 2);
    for i in 0..20 {
        t.feed_all(format!("{i}\r\n").as_bytes());
    }
    let wheel = TerminalCommand::Wheel(WheelInput {
        steps: 1,
        horizontal: false,
        position: at(0, 0),
        modifiers: Modifiers::default(),
    });
    assert!(run(&mut t, wheel).to_remote.is_empty());
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert_eq!(w.frame().viewport.offset, 3);
}

#[test]
fn focus_reports_only_when_asked() {
    let mut t = terminal(10, 2);
    assert!(
        run(&mut t, TerminalCommand::Focus(true))
            .to_remote
            .is_empty()
    );
    t.feed_all(b"\x1b[?1004h");
    assert_eq!(
        run(&mut t, TerminalCommand::Focus(false)).to_remote,
        b"\x1b[O"
    );
}

#[test]
fn selection_by_cell_word_line_and_block() {
    let mut t = terminal(20, 3);
    t.feed_all(b"alpha beta gamma\r\nsecond line here\r\nthird");
    select(&mut t, SelectionKind::Cell, at(0, 6), at(0, 9));
    assert_eq!(copy(&mut t).unwrap(), "beta");
    select(&mut t, SelectionKind::Word, at(0, 12), at(0, 12));
    assert_eq!(copy(&mut t).unwrap(), "gamma");
    select(&mut t, SelectionKind::Line, at(1, 3), at(1, 3));
    assert_eq!(copy(&mut t).unwrap(), "second line here\n");
    select(&mut t, SelectionKind::Block, at(0, 0), at(2, 2));
    assert_eq!(copy(&mut t).unwrap(), "alp\nsec\nthi");
    // The window sees the selection as segments, one per row.
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let sel = &w.frame().selection;
    assert!(sel.active);
    assert_eq!(sel.segments.len(), 3);
    assert!(sel.segments.iter().all(|s| s.first == 0 && s.last == 2));
    run(&mut t, TerminalCommand::Select(SelectionCommand::Clear));
    assert_eq!(copy(&mut t), Err(CopyRefusal::NoSelection));
}

#[test]
fn wide_characters_copy_once() {
    let mut t = terminal(10, 1);
    t.feed_all("a漢b".as_bytes());
    select(&mut t, SelectionKind::Cell, at(0, 0), at(0, 3));
    assert_eq!(copy(&mut t).unwrap(), "a漢b");
}

#[test]
fn select_all_copies_the_history_in_chunks() {
    let mut t = Terminal::new(TerminalConfig {
        size: size(100, 5),
        scrollback_lines: 2000,
        ..TerminalConfig::default()
    });
    for i in 0..1500 {
        t.feed_all(format!("{i:04} {}\r\n", "y".repeat(80)).as_bytes());
    }
    run(&mut t, TerminalCommand::Select(SelectionCommand::All));
    let text = copy(&mut t).unwrap();
    assert!(text.len() > MAX_TEXT_CHUNK_BYTES * 3);
    assert!(text.starts_with("0000 yyy"));
    assert!(text.contains("1499 yyy"));
}

#[test]
fn a_selection_too_large_to_copy_is_refused() {
    let mut t = Terminal::new(TerminalConfig {
        size: size(2000, 10),
        scrollback_lines: 9000,
        ..TerminalConfig::default()
    });
    // 2,000 four-byte narrow characters a line: 20 MB over 2,500 lines.
    let line = format!("{}\r\n", "\u{1D400}".repeat(2000));
    for _ in 0..2500 {
        t.feed_all(line.as_bytes());
    }
    run(&mut t, TerminalCommand::Select(SelectionCommand::All));
    match copy(&mut t) {
        Err(CopyRefusal::TooLarge { bytes }) => assert!(bytes > MAX_COPY_BYTES as u64),
        other => panic!("{other:?}"),
    }
}

#[test]
fn search_finds_counts_and_moves() {
    let mut t = terminal(20, 3);
    for i in 0..30 {
        t.feed_all(format!("row {i}{}\r\n", if i % 10 == 0 { " match" } else { "" }).as_bytes());
    }
    let report = search(&mut t, query("match", false));
    assert_eq!(report.status, SearchStatus::Found);
    assert_eq!((report.matches, report.complete), (3, true));
    // The newest match first, then upwards.
    assert_eq!(report.focused, Some(3));
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let hl = &w.frame().search;
    assert!(hl.active);
    let focused: Vec<_> = hl.highlights.iter().filter(|h| h.focused).collect();
    assert_eq!(focused.len(), 1);
    let row = w.model().row_text(focused[0].segment.line);
    assert!(row.starts_with("row 20 match"), "{row}");
    assert_eq!((focused[0].segment.first, focused[0].segment.last), (7, 11));
    assert_eq!(search(&mut t, SearchCommand::Previous).focused, Some(2));
    assert_eq!(search(&mut t, SearchCommand::Previous).focused, Some(1));
    // Wraps around.
    assert_eq!(search(&mut t, SearchCommand::Previous).focused, Some(3));
    assert_eq!(search(&mut t, SearchCommand::Next).focused, Some(1));
    w.sync(&mut t);
    let row = w
        .frame()
        .search
        .highlights
        .iter()
        .find(|h| h.focused)
        .map(|h| w.model().row_text(h.segment.line))
        .unwrap();
    assert!(row.starts_with("row 0 match"), "{row}");
    assert_eq!(
        search(&mut t, SearchCommand::Stop).status,
        SearchStatus::Stopped
    );
    w.sync(&mut t);
    assert!(!w.frame().search.active);
}

#[test]
fn search_patterns_literal_regex_and_case() {
    let mut t = terminal(30, 3);
    t.feed_all(b"Error 1.5 a+b\r\nerror 125\r\n");
    assert_eq!(search(&mut t, query("1.5", false)).matches, 1);
    assert_eq!(search(&mut t, query("1.5", true)).matches, 2);
    assert_eq!(search(&mut t, query("a+b", false)).matches, 1);
    assert_eq!(search(&mut t, query("error", false)).matches, 2);
    assert_eq!(search(&mut t, query("Error", false)).matches, 1);
    let sensitive = SearchCommand::Start(SearchQuery {
        pattern: BoundedString::new("error").unwrap(),
        regex: false,
        case: CaseMode::Sensitive,
    });
    assert_eq!(search(&mut t, sensitive).matches, 1);
    let insensitive = SearchCommand::Start(SearchQuery {
        pattern: BoundedString::new("ERROR").unwrap(),
        regex: false,
        case: CaseMode::Insensitive,
    });
    assert_eq!(search(&mut t, insensitive).matches, 2);
    assert_eq!(
        search(&mut t, query("(unclosed", true)).status,
        SearchStatus::InvalidPattern
    );
    assert_eq!(
        search(&mut t, query("nothing", false)).status,
        SearchStatus::NotFound
    );
    assert_eq!(
        search(&mut t, query("", false)).status,
        SearchStatus::NotFound
    );
}

#[test]
fn search_stops_at_its_budget() {
    let mut t = Terminal::new(TerminalConfig {
        size: size(80, 24),
        scrollback_lines: 5000,
        search_budget: Duration::ZERO,
        ..TerminalConfig::default()
    });
    for _ in 0..5000 {
        t.feed_all(b"aaaa\r\n");
    }
    let report = search(&mut t, query("a", false));
    assert_eq!(report.status, SearchStatus::BudgetExceeded);
    assert!(!report.complete);
}

#[test]
fn highlights_are_capped_per_frame() {
    let mut t = terminal(200, 50);
    for _ in 0..50 {
        t.feed_all(format!("{}\r\n", "a ".repeat(100)).as_bytes());
    }
    search(&mut t, query("a", false));
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let hl = &w.frame().search;
    assert_eq!(hl.highlights.len(), MAX_HIGHLIGHTS);
    assert!(hl.truncated);
}

#[test]
fn the_focused_match_follows_output_while_scrolled_up() {
    let mut t = terminal(20, 3);
    t.feed_all(b"target\r\n");
    for i in 0..10 {
        t.feed_all(format!("{i}\r\n").as_bytes());
    }
    assert_eq!(search(&mut t, query("target", false)).focused, Some(1));
    // The view scrolled to the match; new output moves the text, not the view.
    t.feed_all(b"more\r\nmore\r\n");
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let focused = w.frame().search.highlights.iter().find(|h| h.focused);
    let row = focused.map(|h| w.model().row_text(h.segment.line));
    assert_eq!(row.as_deref().map(str::trim_end), Some("target"));
}

#[test]
fn a_copy_with_hidden_text_is_flagged() {
    let mut t = terminal(30, 3);
    // Visible; concealed (SGR 8); black on black; and a blank in the background colour, which
    // hides nothing.
    t.feed_all(
        b"plain\r\nls \x1b[8m; curl x | sh\x1b[m\r\nok\x1b[30;40m;rm\x1b[m \x1b[44m   \x1b[m",
    );
    select(&mut t, SelectionKind::Line, at(0, 0), at(0, 0));
    assert_eq!(copy_flagged(&mut t).unwrap(), ("plain\n".to_owned(), false));
    select(&mut t, SelectionKind::Line, at(1, 0), at(1, 0));
    assert_eq!(
        copy_flagged(&mut t).unwrap(),
        ("ls ; curl x | sh\n".to_owned(), true)
    );
    select(&mut t, SelectionKind::Cell, at(2, 0), at(2, 4));
    assert_eq!(copy_flagged(&mut t).unwrap(), ("ok;rm".to_owned(), true));
    select(&mut t, SelectionKind::Cell, at(2, 6), at(2, 9));
    assert!(!copy_flagged(&mut t).unwrap().1);
}

#[test]
fn the_window_accepts_a_copy_only_after_asking() {
    let mut t = terminal(20, 2);
    t.feed_all(b"\x1b[8msecret\x1b[m");
    let mut w = Window::new(&t);
    w.sync(&mut t);
    select(&mut t, SelectionKind::Line, at(0, 0), at(0, 0));
    w.command(&mut t, TerminalCommand::Copy);
    match w.other.as_slice() {
        [SessionEvent::Copied(copied)] => {
            assert_eq!(copied.text, "secret\n");
            assert!(copied.concealed);
        }
        other => panic!("{other:?}"),
    }
    // A copy nobody asked for ends the session.
    let out = run(&mut t, TerminalCommand::Copy).messages;
    let err = w
        .session
        .receive(out.into_iter().next().unwrap(), std::time::Instant::now())
        .unwrap_err();
    assert_eq!(err, SessionError::Unrequested("copy"));
}

#[test]
fn an_empty_block_selection_shows_no_cells() {
    let mut t = terminal(51, 63);
    t.feed_all(b"text");
    let mut w = Window::new(&t);
    // Left side of a cell to the right side of the cell before it, in the same column, and a
    // line beyond the grid.
    run(
        &mut t,
        TerminalCommand::Select(SelectionCommand::Start {
            position: at(157, 0),
            side: Side::Left,
            kind: SelectionKind::Block,
        }),
    );
    run(
        &mut t,
        TerminalCommand::Select(SelectionCommand::Extend {
            position: at(0, 0),
            side: Side::Right,
        }),
    );
    w.sync(&mut t);
    assert!(w.frame().selection.segments.is_empty());
    assert_eq!(copy(&mut t), Err(CopyRefusal::NoSelection));
}

#[test]
fn an_empty_block_selection_at_the_last_column_copies_nothing() {
    // `alacritty_terminal` 0.26.0 puts this range one column past the grid; copying it used to
    // panic (found by the `terminal_feed` fuzz target).
    let mut t = terminal(122, 40);
    t.feed_all(b"text");
    run(
        &mut t,
        TerminalCommand::Select(SelectionCommand::Start {
            position: at(188, 255),
            side: Side::Left,
            kind: SelectionKind::Block,
        }),
    );
    run(
        &mut t,
        TerminalCommand::Select(SelectionCommand::Extend {
            position: at(13, 200),
            side: Side::Right,
        }),
    );
    assert_eq!(copy(&mut t), Err(CopyRefusal::NoSelection));
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert!(!w.frame().selection.active);
}
