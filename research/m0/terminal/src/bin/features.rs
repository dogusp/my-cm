//! Probes of what each core offers an embedder: the replies it gives to
//! common queries, and the state it exposes (modes, damage, hyperlinks,
//! reflow). Everything here is observed by running the core, not read from
//! documentation.

use m0_terminal::cores::alacritty::Alacritty;
use m0_terminal::cores::avt::Avt;
use m0_terminal::cores::make;
use m0_terminal::cores::rio::Rio;
use m0_terminal::cores::vt100::Vt100;
use m0_terminal::cores::wezterm::Wezterm;
use m0_terminal::{CORE_NAMES, Core};

fn esc(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        match b {
            0x1b => s.push_str("\\e"),
            0x07 => s.push_str("\\a"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    if s.is_empty() { "(none)".into() } else { s }
}

/// Feeds `input` to a fresh core and returns what it answered. wezterm-term
/// answers from a thread of its own, so replies are collected for a moment.
fn reply(core: &str, input: &[u8]) -> String {
    let mut c = make(core, 80, 24, 100).expect("known core");
    c.feed(input);
    let mut out = Vec::new();
    for _ in 0..50 {
        c.take_replies(&mut out);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    esc(&out)
}

fn generic(core: &str) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("DA1 (CSI c)", reply(core, b"\x1b[c")),
        ("DA2 (CSI > c)", reply(core, b"\x1b[>c")),
        ("XTVERSION (CSI > q)", reply(core, b"\x1b[>q")),
        ("DSR 6 (CPR) at 5;7", reply(core, b"\x1b[5;7H\x1b[6n")),
        (
            "DECRQM ?2004 after set",
            reply(core, b"\x1b[?2004h\x1b[?2004$p"),
        ),
        ("DECRQM ?2026 (sync output)", reply(core, b"\x1b[?2026$p")),
        (
            "DECRQM ?2027 (grapheme clusters)",
            reply(core, b"\x1b[?2027$p"),
        ),
        (
            "kitty keyboard: push 1, query",
            reply(core, b"\x1b[>1u\x1b[?u"),
        ),
        (
            "DECRQSS SGR after CSI 1;31m",
            reply(core, b"\x1b[1;31m\x1bP$qm\x1b\\"),
        ),
        ("OSC 10 query (foreground)", reply(core, b"\x1b]10;?\x07")),
        ("OSC 52 read query", reply(core, b"\x1b]52;c;?\x07")),
        (
            "title report (CSI 21 t)",
            reply(core, b"\x1b]2;abc\x07\x1b[21t"),
        ),
        (
            "DECRQCRA (screen read-back)",
            reply(core, b"x\x1b[1;1;1;1;1;1*y"),
        ),
    ];
    // Alternate screen keeps the main screen.
    let mut c = make(core, 80, 24, 100).expect("known core");
    c.feed(b"MAIN\x1b[?1049hALT\x1b[?1049l");
    v.push((
        "alt screen restores main",
        c.row_text(0).trim_end().to_string(),
    ));
    // Reflow: 100 x at 80 columns (two rows), then 120 and 40 columns.
    let mut c = make(core, 80, 24, 100).expect("known core");
    c.feed(&[b'x'; 100]);
    c.resize(120, 24);
    let wide = c.row_text(0).matches('x').count();
    c.resize(40, 24);
    let narrow: Vec<usize> = (0..4).map(|r| c.row_text(r).matches('x').count()).collect();
    v.push((
        "reflow: x per row after 80->120",
        format!("row0={wide} (100 means reflowed)"),
    ));
    v.push((
        "reflow: x per row after ->40",
        format!("{narrow:?} (40,40,20 means reflowed)"),
    ));
    v
}

fn specific(core: &str) -> Vec<(&'static str, String)> {
    let modes = b"\x1b[?2004h\x1b[?1002h\x1b[?1006h";
    let link = b"\x1b]8;id=a;https://example.invalid/x\x07L\x1b]8;;\x07";
    match core {
        "alacritty" => {
            use alacritty_terminal::grid::Dimensions;
            use alacritty_terminal::index::{Column, Line};
            use alacritty_terminal::term::{TermDamage, TermMode};
            let mut a = Alacritty::new(80, 24, 100);
            a.feed(modes);
            let m = *a.term.mode();
            let flags = format!(
                "bracketed={} drag={} sgr={}",
                m.contains(TermMode::BRACKETED_PASTE),
                m.contains(TermMode::MOUSE_DRAG),
                m.contains(TermMode::SGR_MOUSE)
            );
            a.term.reset_damage();
            a.feed(b"\x1b[6;4HX");
            let dmg = match a.term.damage() {
                TermDamage::Full => "full".to_string(),
                TermDamage::Partial(it) => it
                    .map(|d| format!("row{} cols{}-{}", d.line, d.left, d.right))
                    .collect::<Vec<_>>()
                    .join(" "),
            };
            let mut a2 = Alacritty::new(80, 24, 100);
            a2.feed(link);
            let h = a2.term.grid()[Line(0)][Column(0)]
                .hyperlink()
                .map(|h| h.uri().to_string());
            let _ = a2.term.columns();
            vec![
                ("modes after 2004h 1002h 1006h", flags),
                ("damage after X at row 6 col 4", dmg),
                ("OSC 8 hyperlink on cell", format!("{h:?}")),
            ]
        }
        "wezterm" => {
            let mut w = Wezterm::new(80, 24, 100);
            w.feed(modes);
            let flags = format!(
                "bracketed={} mouse_grabbed={}",
                w.term.bracketed_paste_enabled(),
                w.term.is_mouse_grabbed()
            );
            let seq = w.term.current_seqno();
            w.feed(b"\x1b[6;4HX");
            let screen = w.term.screen();
            let top = screen.visible_row_to_stable_row(0);
            let changed = screen.get_changed_stable_rows(top..top + 24, seq);
            let rows: Vec<i64> = changed.iter().map(|r| (*r - top) as i64).collect();
            let mut w2 = Wezterm::new(80, 24, 100);
            w2.feed(link);
            let s2 = w2.term.screen();
            let line = s2.lines_in_phys_range(s2.phys_row(0)..s2.phys_row(0) + 1);
            let h = line[0]
                .get_cell(0)
                .and_then(|c| c.attrs().hyperlink().map(|h| h.uri().to_string()));
            vec![
                ("modes after 2004h 1002h 1006h", flags),
                (
                    "damage after X at row 6 col 4",
                    format!("changed visible rows {rows:?} (row granularity, by sequence number)"),
                ),
                ("OSC 8 hyperlink on cell", format!("{h:?}")),
            ]
        }
        "rio" => {
            use rio_vt::crosswords::pos::{Column, Line};
            use rio_vt::crosswords::{Mode, TermDamage};
            let mut r = Rio::new(80, 24, 100);
            r.feed(modes);
            let m = r.term.mode();
            let flags = format!(
                "bracketed={} drag={} sgr={}",
                m.contains(Mode::BRACKETED_PASTE),
                m.contains(Mode::MOUSE_DRAG),
                m.contains(Mode::SGR_MOUSE)
            );
            r.term.reset_damage();
            r.feed(b"\x1b[6;4HX");
            let dmg = match r.term.damage() {
                TermDamage::Full => "full".to_string(),
                TermDamage::Partial(it) => it
                    .map(|d| format!("row{}", d.line))
                    .collect::<Vec<_>>()
                    .join(" "),
                #[allow(unreachable_patterns)]
                _ => "other".to_string(),
            };
            let mut r2 = Rio::new(80, 24, 100);
            r2.feed(link);
            let h = r2
                .term
                .cell_hyperlink(Line(0), Column(0))
                .map(|h| h.uri().to_string());
            vec![
                ("modes after 2004h 1002h 1006h", flags),
                ("damage after X at row 6 col 4", dmg),
                ("OSC 8 hyperlink on cell", format!("{h:?}")),
            ]
        }
        "vt100" => {
            let mut v = Vt100::new(80, 24, 100);
            v.feed(modes);
            let s = v.parser.screen();
            let flags = format!(
                "bracketed={} mouse={:?} encoding={:?}",
                s.bracketed_paste(),
                s.mouse_protocol_mode(),
                s.mouse_protocol_encoding()
            );
            let before = v.parser.screen().clone();
            v.feed(b"\x1b[6;4HX");
            let diff = v.parser.screen().contents_diff(&before);
            vec![
                ("modes after 2004h 1002h 1006h", flags),
                (
                    "damage after X at row 6 col 4",
                    format!(
                        "no damage API; screen diff as bytes: {}",
                        esc(&diff.into_bytes())
                    ),
                ),
                ("OSC 8 hyperlink on cell", "not stored".into()),
            ]
        }
        "avt" => {
            let mut a = Avt::new(80, 24, 100);
            a.feed(modes);
            let flags = format!(
                "bracketed={} (no mouse mode state)",
                a.term.bracketed_paste_mode()
            );
            let mut dirty = avt::observer::DirtyRows::new();
            let _ = a.term.feed_with("", &mut dirty);
            let rows = a.term.feed_with("\x1b[6;4HX", &mut dirty);
            vec![
                ("modes after 2004h 1002h 1006h", flags),
                (
                    "damage after X at row 6 col 4",
                    format!("dirty rows {rows:?}"),
                ),
                ("OSC 8 hyperlink on cell", "not stored".into()),
            ]
        }
        _ => vec![],
    }
}

fn main() {
    let mut table: Vec<(String, Vec<String>)> = Vec::new();
    for (i, core) in CORE_NAMES.iter().enumerate() {
        let mut probes = generic(core);
        probes.extend(specific(core));
        for (k, v) in probes {
            if let Some(row) = table.iter_mut().find(|r| r.0 == k) {
                row.1.push(v);
            } else {
                let mut cols = vec![String::from("-"); i];
                cols.push(v);
                table.push((k.to_string(), cols));
            }
        }
    }
    println!("probe\t{}", CORE_NAMES.join("\t"));
    for (k, v) in table {
        println!("{k}\t{}", v.join("\t"));
    }
}
