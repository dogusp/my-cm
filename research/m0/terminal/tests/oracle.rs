//! The esctest oracle answers from the core's grid; these tests pin what it
//! answers so the esctest numbers rest on a checked harness.

use m0_terminal::CORE_NAMES;
use m0_terminal::cores::make;
use m0_terminal::intercept::Interceptor;

fn run(core: &str, input: &[u8]) -> String {
    let mut c = make(core, 80, 25, 100).expect("known core");
    let mut i = Interceptor::default();
    let mut replies = Vec::new();
    i.process(c.as_mut(), input, &mut replies);
    String::from_utf8(replies).expect("utf-8 replies")
}

#[test]
fn decrqcra_reads_one_cell() {
    for core in CORE_NAMES {
        let r = run(
            core,
            b"\x1b[2;3HAB\x1b[7;0;2;3;2;3*y\x1b[8;0;2;4;2;4*y\x1b[9;0;2;5;2;5*y",
        );
        assert_eq!(
            r, "\x1bP7!~0041\x1b\\\x1bP8!~0042\x1b\\\x1bP9!~0020\x1b\\",
            "{core}"
        );
    }
}

#[test]
fn decrqcra_split_across_reads() {
    for core in CORE_NAMES {
        let mut c = make(core, 80, 25, 100).expect("known core");
        let mut i = Interceptor::default();
        let mut replies = Vec::new();
        for chunk in [&b"X\x1b"[..], b"[1;0;1;1;1", b";1*", b"y"] {
            i.process(c.as_mut(), chunk, &mut replies);
        }
        assert_eq!(
            String::from_utf8(replies).unwrap(),
            "\x1bP1!~0058\x1b\\",
            "{core}"
        );
    }
}

#[test]
fn xtreportsgr_reports_rendition() {
    for core in CORE_NAMES {
        let r = run(
            core,
            b"\x1b[1;31mX\x1b[0;38;2;1;2;3mY\x1b[1;1;1;1#|\x1b[1;2;1;2#|",
        );
        assert_eq!(r, "\x1b[0;1;31m\x1b[0;38:2::1:2:3m", "{core}");
    }
}

#[test]
fn text_area_size() {
    for core in CORE_NAMES {
        assert_eq!(run(core, b"\x1b[18t"), "\x1b[8;25;80t", "{core}");
    }
}

#[test]
fn utf8_continuation_0x9b_is_not_csi() {
    // U+00DB is C3 9B in UTF-8: the 0x9B there is a continuation byte.
    for core in CORE_NAMES {
        let r = run(core, "\u{db}\x1b[1;0;1;1;1;1*y".as_bytes());
        assert_eq!(r, "\x1bP1!~00DB\x1b\\", "{core}");
    }
}

#[test]
fn other_queries_reach_the_core() {
    // DSR 5 (status) is never intercepted; the cores with a reply channel
    // answer it themselves (ECMA-48 8.3.35: CSI 0 n means "ready").
    for core in ["alacritty", "rio"] {
        assert_eq!(run(core, b"\x1b[5n"), "\x1b[0n", "{core}");
    }
}
