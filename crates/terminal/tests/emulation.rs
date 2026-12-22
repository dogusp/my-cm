//! What the terminal draws and what it answers, checked the way esctest2 and vttest check a
//! terminal (`research/m0/terminal/`): known sequences, the expected screen, the expected reply.
//! Also the hostile cases of the M0 `hostile` harness that this crate's limits answer.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside `#[test]` functions stop at the line that failed"
)]

mod common;

use common::{FeedAll, Window, replies, run, screen, terminal};
use my_cm_terminal::limits::{MAX_COMBINING_MARKS, MAX_TITLE_BYTES, MIN_COLUMNS};
use my_cm_terminal::wire::{CellPosition, TerminalCommand, TerminalOutput, Underline};
use my_cm_terminal::{Palette, Terminal, TerminalConfig};

#[test]
fn cup_ed_el_and_text() {
    let mut t = terminal(10, 4);
    t.feed_all(b"hello\r\nworld\x1b[3;4HX\x1b[1;3H\x1b[K\x1b[4;1Habc\x1b[4;2H\x1b[1K");
    assert_eq!(screen(&t), ["he", "world", "   X", "  c"]);
    t.feed_all(b"\x1b[2J");
    assert_eq!(screen(&t), ["", "", "", ""]);
}

#[test]
fn autowrap_and_its_pending_state() {
    // vttest 1-03: printing in the last column wraps only on the next character.
    let mut t = terminal(5, 3);
    t.feed_all(b"abcde");
    assert_eq!(screen(&t), ["abcde", "", ""]);
    t.feed_all(b"f");
    assert_eq!(screen(&t), ["abcde", "f", ""]);
    // DECAWM off: the last column is overwritten.
    t.feed_all(b"\x1b[?7l\x1b[3;1H123456789");
    assert_eq!(screen(&t)[2], "12349");
}

#[test]
fn scroll_region_insert_and_delete() {
    // vttest 8 (VT102 insert/delete) and esctest's DECSTBM/IL/DL/ICH/DCH groups.
    let mut t = terminal(6, 5);
    t.feed_all(b"1\r\n2\r\n3\r\n4\r\n5");
    t.feed_all(b"\x1b[2;4r\x1b[2;1H\x1b[L");
    assert_eq!(screen(&t), ["1", "", "2", "3", "5"]);
    t.feed_all(b"\x1b[r\x1b[1;1H\x1b[M");
    assert_eq!(screen(&t), ["", "2", "3", "5", ""]);
    t.feed_all(b"\x1b[1;1Habcdef\x1b[1;2H\x1b[2@");
    assert_eq!(screen(&t)[0], "a  bcd");
    t.feed_all(b"\x1b[1;2H\x1b[3P");
    assert_eq!(screen(&t)[0], "acd");
}

#[test]
fn decaln_fills_the_screen() {
    let mut t = terminal(4, 2);
    t.feed_all(b"\x1b#8");
    assert_eq!(screen(&t), ["EEEE", "EEEE"]);
}

#[test]
fn a_repeat_larger_than_a_step_prints_every_character() {
    let mut t = terminal(4, 2);
    // 65,536 `x`s are 16,384 lines: the repeat is split across steps, never shortened, so the
    // scrollback fills to its limit as it would without the split.
    t.feed_all(b"x\x1b[65535b");
    assert_eq!(screen(&t), ["xxxx", "xxxx"]);
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert_eq!(
        w.frame().viewport.history,
        my_cm_terminal::limits::DEFAULT_SCROLLBACK_LINES
    );
    t.feed_all(b"\x1b[H\x1b[2Jab\x1b[3b|");
    assert_eq!(screen(&t), ["abbb", "b|"]);
    // A repeat with an intermediate or a private marker is not a repeat.
    t.feed_all(b"\x1b[H\x1b[2Jq\x1b[?5b\x1b[5$b");
    assert_eq!(screen(&t), ["q", ""]);
}

#[test]
fn feeding_stops_at_the_deadline_between_steps() {
    let mut t = terminal(80, 24);
    // Each `ESC # 8` fills a screen; a step does at least 64 Ki cells of work (35 screens
    // here), then checks the time.
    let flood = b"\x1b#8".repeat(10_000);
    let past = std::time::Instant::now();
    let taken = t.feed(&flood, past);
    assert!(taken > 0 && taken < flood.len(), "{taken}");
    assert_eq!(taken % 3, 0, "a step ends after a whole sequence");
    // Feeding the rest finishes the job.
    t.feed_all(&flood[taken..]);
    assert_eq!(screen(&t)[0], "E".repeat(80));
    assert_eq!(t.feed(b"", past), 0);
    // A repeat larger than a step: the first call takes it whole and prints part of it; the
    // rest is printed by the next calls, even with no new bytes, before any further input.
    let mut t = terminal(80, 24);
    let input = b"\x1b[Hx\x1b[65535bY";
    let taken = t.feed(input, past);
    assert_eq!(taken, input.len() - 1);
    assert!(t.output_pending());
    let mut calls = 0;
    while t.output_pending() {
        assert_eq!(t.feed(b"", past), 0);
        calls += 1;
    }
    assert!(calls >= 2, "{calls}");
    assert_eq!(t.feed(b"Y", past), 1);
    // 65,536 `x`s from the top left: 819 lines and 16 more cells, then `Y`.
    assert_eq!(screen(&t)[23], format!("{}Y", "x".repeat(16)));
}

#[test]
fn dec_special_graphics() {
    let mut t = terminal(6, 1);
    t.feed_all(b"\x1b(0lqk\x1b(Bx");
    assert_eq!(screen(&t), ["┌─┐x"]);
}

#[test]
fn alternate_screen_keeps_the_main_screen() {
    let mut t = terminal(8, 2);
    t.feed_all(b"shell");
    t.feed_all(b"\x1b[?1049h\x1b[2J\x1b[Hvim");
    assert_eq!(screen(&t), ["vim", ""]);
    assert!(t.modes().alt_screen);
    t.feed_all(b"\x1b[?1049l");
    assert_eq!(screen(&t), ["shell", ""]);
    assert!(!t.modes().alt_screen);
}

#[test]
fn sgr_colours_resolve_against_the_palette() {
    let mut t = terminal(10, 1);
    t.feed_all(b"\x1b[31ma\x1b[38;5;196mb\x1b[38;2;1;2;3mc\x1b[7md\x1b[0;2me\x1b[4:3mf");
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let p = Palette::DARK;
    let cell = |c| w.model().cell(0, c).unwrap().style;
    assert_eq!(cell(0).fg, p.ansi[1]);
    assert_eq!(cell(0).bg, p.background);
    assert_eq!(cell(1).fg, p.indexed(196));
    assert_eq!(cell(2).fg.r, 1);
    // Inverse: the true colour becomes the background.
    assert_eq!(cell(3).bg.b, 3);
    assert_eq!(cell(4).fg, p.faint(p.foreground, p.background));
    assert_eq!(cell(5).underline, Underline::Curly);
}

#[test]
fn wide_characters_and_combining_marks() {
    let mut t = terminal(8, 1);
    t.feed_all("漢字e\u{301}x".as_bytes());
    let mut w = Window::new(&t);
    w.sync(&mut t);
    // 2 + 2 + 1 + 1 columns used of 8; wide tails add no text.
    assert_eq!(w.model().row_text(0), "漢字e\u{301}x  ");
    assert_eq!(
        w.frame().cursor.position,
        Some(CellPosition { line: 0, column: 6 })
    );
}

#[test]
fn a_wide_character_at_the_last_column_wraps_whole() {
    let mut t = terminal(5, 2);
    t.feed_all("abcd漢".as_bytes());
    assert_eq!(screen(&t), ["abcd", "漢"]);
}

#[test]
fn a_wide_character_pushed_to_the_last_column_is_drawn_as_a_replacement() {
    let mut t = terminal(3, 1);
    // `a漢`, then a blank inserted before them: the wide character's second half falls off.
    t.feed_all("a漢\x1b[1;1H\x1b[@\x1b[1;3H".as_bytes());
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let cell = w.model().cell(0, 2).unwrap();
    assert_eq!(cell.text(), "\u{FFFD}");
    let cursor = w.frame().cursor;
    assert!(!cursor.wide);
    w.assert_matches(&t);
}

#[test]
fn the_memory_estimate_counts_the_buffers_and_the_worst_cells() {
    use my_cm_terminal::limits::{MAX_COLUMNS, MAX_ROWS, MAX_SCROLLBACK_LINES};
    use my_cm_terminal::memory_estimate;
    use my_cm_terminal::wire::GridSize;
    let small = memory_estimate(GridSize::clamped(80, 24), 1000);
    // The cells, vte's 2 MiB synchronised-update buffer, a search and the title stack.
    assert!(small.typical > 2 * 1024 * 1024 + 16 * 1024 * 1024);
    assert!(small.worst > small.typical + (1048 * 80) * 2000);
    let largest = memory_estimate(GridSize::clamped(MAX_COLUMNS, MAX_ROWS), u32::MAX);
    let capped = memory_estimate(
        GridSize::clamped(MAX_COLUMNS, MAX_ROWS),
        MAX_SCROLLBACK_LINES,
    );
    assert_eq!(largest, capped);
    assert!(largest.worst > largest.typical);
}

#[test]
fn the_grid_is_never_narrower_than_two_columns() {
    // M0: a one-column grid panicked on a wide character or allocated without bound on reflow.
    let mut t = terminal(1, 3);
    assert_eq!(t.size().columns, MIN_COLUMNS);
    t.feed_all("漢字漢字\r\n".as_bytes());
    t.resize(common::size(0, 0));
    assert_eq!(t.size().columns, MIN_COLUMNS);
    assert_eq!(t.size().rows, 1);
    t.feed_all("漢".as_bytes());
}

// Replies.

#[test]
fn device_attributes_are_fixed_answers() {
    let mut t = terminal(80, 24);
    assert_eq!(replies(&mut t, b"\x1b[c"), b"\x1b[?6c");
    assert_eq!(replies(&mut t, b"\x1b[>c"), b"\x1b[>0;2600;1c");
    assert_eq!(replies(&mut t, b"\x1b[5n"), b"\x1b[0n");
}

#[test]
fn cursor_position_report() {
    let mut t = terminal(80, 24);
    assert_eq!(replies(&mut t, b"\x1b[5;7H\x1b[6n"), b"\x1b[5;7R");
}

#[test]
fn mode_reports_carry_only_the_mode_number() {
    let mut t = terminal(80, 24);
    assert_eq!(
        replies(&mut t, b"\x1b[?2004h\x1b[?2004$p"),
        b"\x1b[?2004;1$y"
    );
    assert_eq!(replies(&mut t, b"\x1b[?9999$p"), b"\x1b[?9999;0$y");
}

#[test]
fn colour_queries_are_answered_from_our_palette() {
    let mut t = terminal(80, 24);
    assert_eq!(
        replies(&mut t, b"\x1b]11;?\x07"),
        b"\x1b]11;rgb:0d0d/0f0f/1212\x07"
    );
    assert_eq!(
        replies(&mut t, b"\x1b]4;1;?\x1b\\"),
        b"\x1b]4;1;rgb:f1f1/5e5e/5f5f\x1b\\"
    );
    // A server override wins over the palette.
    assert_eq!(
        replies(&mut t, b"\x1b]10;rgb:12/34/56\x07\x1b]10;?\x07"),
        b"\x1b]10;rgb:1212/3434/5656\x07"
    );
    t.handle(
        TerminalCommand::SetPalette(Palette::LIGHT),
        &mut Default::default(),
    )
    .unwrap();
    assert_eq!(
        replies(&mut t, b"\x1b]11;?\x07"),
        b"\x1b]11;rgb:f8f8/f9f9/fbfb\x07"
    );
}

#[test]
fn size_reports_come_from_our_window() {
    let mut t = terminal(100, 30);
    assert_eq!(replies(&mut t, b"\x1b[18t"), b"\x1b[8;30;100t");
    assert_eq!(replies(&mut t, b"\x1b[14t"), b"\x1b[4;540;900t");
}

#[test]
fn nothing_the_server_wrote_comes_back() {
    // The echo-back attacks of M0's `report-injection` and `decrqcra-leak` cases: title report,
    // screen read-back, DECRQSS, clipboard read, a settable title then reported.
    let mut t = terminal(80, 24);
    let marker = b"rm -rf ~";
    let mut input = Vec::new();
    input.extend_from_slice(b"\x1b]0;rm -rf ~\x07\x1b[21t\x1b[20t");
    input.extend_from_slice(b"\x1bP$qm\x1b\\\x1bP$qr\x1b\\");
    input.extend_from_slice(b"rm -rf ~\x1b[1;1;1;1;1;8*y");
    input.extend_from_slice(b"\x1b]52;c;?\x07\x1b]52;c;cm0gLXJmIH4=\x07");
    let out = replies(&mut t, &input);
    assert!(
        !out.windows(marker.len()).any(|w| w == marker),
        "{:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));
}

#[test]
fn kitty_keyboard_is_not_announced() {
    let mut t = terminal(80, 24);
    assert_eq!(replies(&mut t, b"\x1b[?u"), b"");
}

#[test]
fn a_query_flood_cannot_grow_the_replies_without_bound() {
    let mut t = terminal(80, 24);
    let flood = b"\x1b[6n".repeat(200_000);
    t.feed_all(&flood);
    assert!(t.take_replies().len() <= my_cm_terminal::limits::MAX_PENDING_REPLY_BYTES);
}

// Hostile output.

#[test]
fn osc52_is_refused_and_reported() {
    let mut t = terminal(20, 2);
    t.feed_all(b"\x1b]52;c;aGVsbG8=\x07");
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert_eq!(w.clipboard_refusals, 1);
    // At most once a second, not once per attempt or per frame.
    for _ in 0..5 {
        t.feed_all(&b"\x1b]52;c;aGVsbG8=\x07".repeat(50));
        w.sync(&mut t);
    }
    assert_eq!(w.clipboard_refusals, 1);
}

#[test]
fn titles_arrive_plain_and_bounded() {
    let mut t = terminal(20, 2);
    t.feed_all("\x1b]2;build \u{202E}gpj.exe\x1b[31m\x07".as_bytes());
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert_eq!(w.titles, [Some("build gpj.exe".to_owned())]);
    // The parser itself drops C0 controls inside an OSC string.
    t.feed_all(b"\x1b]2;a\x0bb\x07");
    w.sync(&mut t);
    assert_eq!(w.titles.last().unwrap().as_deref(), Some("ab"));
    let long = format!("\x1b]0;{}\x07", "x".repeat(3000));
    t.feed_all(long.as_bytes());
    w.sync(&mut t);
    assert_eq!(
        w.titles.last().unwrap().as_ref().unwrap().len(),
        MAX_TITLE_BYTES
    );
    t.feed_all(b"\x1b]2;\x07");
    w.sync(&mut t);
    assert_eq!(w.titles.last().unwrap().as_deref(), Some(""));
}

#[test]
fn an_endless_osc_string_is_dropped_whole() {
    // M0 `osc-endless`: 256 MiB of title grew to 1 GiB. Here 64 MiB pass in bounded memory and
    // leave no title; the screen goes on working after it.
    let mut t = terminal(20, 2);
    t.feed_all(b"\x1b]0;");
    let block = vec![b'x'; 1 << 20];
    for _ in 0..64 {
        t.feed_all(&block);
    }
    t.feed_all(b"\x07after");
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert!(w.titles.is_empty());
    assert_eq!(screen(&t)[0], "after");
}

#[test]
fn combining_marks_are_capped_per_cell() {
    // M0 `combining-flood`: 10 million marks on one cell took 44 s.
    let mut t = terminal(10, 2);
    let mut input = b"e".to_vec();
    for _ in 0..1_000_000 {
        input.extend_from_slice("\u{301}".as_bytes());
    }
    let started = std::time::Instant::now();
    t.feed_all(&input);
    assert!(started.elapsed().as_secs() < 30);
    assert_eq!(t.max_marks_per_cell(), MAX_COMBINING_MARKS);
    // The marks land on the cell before the cursor; the next character is untouched.
    t.feed_all("a\u{302}".as_bytes());
    let mut w = Window::new(&t);
    w.sync(&mut t);
    let cell = w.model().cell(0, 0).unwrap();
    assert_eq!(cell.text().chars().count(), 1 + MAX_COMBINING_MARKS);
    assert_eq!(w.model().cell(0, 1).unwrap().text(), "a\u{302}");
}

#[test]
fn hyperlinks_are_kept_only_for_safe_targets() {
    let mut t = terminal(30, 2);
    t.feed_all(b"\x1b]8;;https://example.org/doc\x1b\\docs\x1b]8;;\x1b\\ ");
    t.feed_all(b"\x1b]8;;file:///etc/shadow\x1b\\file\x1b]8;;\x1b\\");
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert!(w.model().cell(0, 0).unwrap().style.hyperlink);
    assert!(!w.model().cell(0, 5).unwrap().style.hyperlink);
    let out = run(
        &mut t,
        TerminalCommand::HyperlinkAt(CellPosition { line: 0, column: 2 }),
    );
    let TerminalOutput::Hyperlink(info) = &out.messages[0] else {
        panic!("{out:?}")
    };
    assert_eq!(info.uri.as_deref(), Some("https://example.org/doc"));
    assert_eq!(info.segments.len(), 1);
    assert_eq!((info.segments[0].first, info.segments[0].last), (0, 3));
    let out = run(
        &mut t,
        TerminalCommand::HyperlinkAt(CellPosition { line: 0, column: 6 }),
    );
    let TerminalOutput::Hyperlink(info) = &out.messages[0] else {
        panic!("{out:?}")
    };
    assert_eq!(info.uri, None);
    // A cell outside the grid is answered, not a panic.
    let out = run(
        &mut t,
        TerminalCommand::HyperlinkAt(CellPosition {
            line: 900,
            column: 900,
        }),
    );
    assert!(matches!(&out.messages[0], TerminalOutput::Hyperlink(i) if i.uri.is_none()));
}

#[test]
fn the_bell_is_reported_at_most_once_a_second() {
    let mut t = terminal(10, 1);
    let mut w = Window::new(&t);
    for _ in 0..10 {
        t.feed_all(b"\x07\x07\x07");
        w.sync(&mut t);
    }
    assert_eq!(w.bells, 1);
}

#[test]
fn synchronised_output_is_held_until_it_ends_or_expires() {
    let mut t = terminal(10, 2);
    let mut w = Window::new(&t);
    w.sync(&mut t);
    t.feed_all(b"\x1b[?2026hpartial");
    let deadline = t.sync_deadline().unwrap();
    w.sync(&mut t);
    assert_eq!(w.model().row_text(0).trim_end(), "", "held back");
    t.feed_all(b"\x1b[?2026l");
    assert!(t.sync_deadline().is_none());
    w.sync(&mut t);
    assert_eq!(w.model().row_text(0).trim_end(), "partial");
    // A server starting the update again cannot hold the screen longer than once.
    t.feed_all(b"\x1b[?2026hmore");
    let deadline2 = t.sync_deadline().unwrap();
    assert!(deadline2 >= deadline);
    t.feed_all(b"\x1b[?2026h\x1b[?2026h");
    assert_eq!(t.sync_deadline(), Some(deadline2));
    w.sync(&mut t);
    assert_eq!(w.model().row_text(0).trim_end(), "partial");
    t.expire_sync(deadline2);
    assert!(t.sync_deadline().is_none());
    w.sync(&mut t);
    assert_eq!(w.model().row_text(0).trim_end(), "partialmor");
}

#[test]
fn synchronised_updates_that_end_and_begin_again_hold_frames_only_once() {
    // A server ending an update and beginning the next in each read (the security review's
    // probe held every frame back for good this way).
    let mut t = terminal(10, 2);
    let mut w = Window::new(&t);
    w.sync(&mut t);
    t.feed_all(b"\x1b[?2026h");
    let deadline = t.sync_deadline().unwrap();
    for _ in 0..5 {
        t.feed_all(b"\x1b[?2026l");
        t.feed_all(b"x\x1b[?2026h");
        assert_eq!(t.sync_deadline(), Some(deadline), "the hold was renewed");
        // The same within one read.
        t.feed_all(b"\x1b[?2026lx\x1b[?2026h");
        assert_eq!(t.sync_deadline(), Some(deadline), "the hold was renewed");
    }
    t.expire_sync(deadline);
    assert!(t.sync_deadline().is_none());
    w.sync(&mut t);
    assert_eq!(w.model().row_text(0), "xxxxxxxxxx");
    // Once the window is up to date, a new update holds frames back from its own start.
    t.feed_all(b"\x1b[?2026h");
    assert!(t.sync_deadline().unwrap() > deadline);
}

#[test]
fn an_update_begun_again_after_its_time_ran_out_holds_nothing() {
    let mut t = terminal(10, 2);
    let mut w = Window::new(&t);
    w.sync(&mut t);
    t.feed_all(b"\x1b[?2026ha");
    let deadline = t.sync_deadline().unwrap();
    t.expire_sync(deadline);
    // No frame went out since: the next update starts with its time already used up.
    t.feed_all(b"\x1b[?2026hb");
    assert_eq!(t.sync_deadline(), Some(deadline));
    t.expire_sync(deadline);
    w.sync(&mut t);
    assert_eq!(w.model().row_text(0).trim_end(), "ab");
}

#[test]
fn titles_go_with_frames_at_most_one_per_frame() {
    let mut t = terminal(10, 2);
    let mut w = Window::new(&t);
    let take = |t: &mut Terminal, w: &mut Window| {
        let mut out = Vec::new();
        t.take_frame(&mut out);
        let kinds: Vec<&str> = out
            .iter()
            .map(|m| match m {
                TerminalOutput::Title(_) => "title",
                TerminalOutput::Rows(_) => "rows",
                TerminalOutput::Frame(_) => "frame",
                _ => "other",
            })
            .collect();
        let kinds = kinds.join(" ");
        // Every message passes the session's checks, the title pacing included.
        w.apply(out);
        kinds
    };
    t.feed_all(b"\x1b]2;a\x07x");
    assert_eq!(take(&mut t, &mut w), "title rows frame");
    // A title that changes nothing on the screen still comes with a frame (its end alone).
    t.feed_all(b"\x1b]2;b\x07");
    assert_eq!(take(&mut t, &mut w), "title frame");
    // Two frames wait for the window: titles wait too, and only the last one goes.
    t.feed_all(b"\x1b]2;c\x07");
    assert_eq!(take(&mut t, &mut w), "");
    t.feed_all(b"\x1b]2;d\x07");
    assert_eq!(take(&mut t, &mut w), "");
    w.command(&mut t, TerminalCommand::FrameShown(2));
    assert_eq!(take(&mut t, &mut w), "title frame");
    assert_eq!(
        w.titles,
        [Some("a".into()), Some("b".into()), Some("d".into())]
    );
}

#[test]
fn scrollback_is_bounded_by_the_configuration() {
    let mut t = Terminal::new(TerminalConfig {
        size: common::size(10, 2),
        scrollback_lines: 5,
        ..TerminalConfig::default()
    });
    for i in 0..50 {
        t.feed_all(format!("{i}\r\n").as_bytes());
    }
    let mut w = Window::new(&t);
    w.sync(&mut t);
    assert_eq!(w.frame().viewport.history, 5);
}

#[test]
fn a_character_split_between_reads_loses_no_following_byte() {
    // `vte` 0.15.0 on its own, given `C3 | A9 1B C3 ...`, completes the `é`, then also consumes
    // the ESC (it skips every valid byte of its 4-byte look-ahead): no reply, and `[6n` printed.
    // The parser ignores the high byte after ESC, so the whole stream is `é` and a query.
    let mut t = terminal(20, 2);
    t.feed_all(b"\xc3");
    t.feed_all(b"\xa9\x1b\xc3[6n");
    assert_eq!(t.take_replies(), b"\x1b[1;2R");
    assert_eq!(screen(&t)[0], "é");
    let mut whole = terminal(20, 2);
    assert_eq!(replies(&mut whole, b"\xc3\xa9\x1b\xc3[6n"), b"\x1b[1;2R");
    assert_eq!(screen(&whole), screen(&t));
}
