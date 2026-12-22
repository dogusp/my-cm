//! The messages on the wire: every output fits one `my-cm-ipc` packet with room for its
//! envelope, encodings round-trip, and the decoder refuses fields above their bounds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside `#[test]` functions stop at the line that failed"
)]

use my_cm_ipc::{BoundedString, BoundedVec, MAX_PACKET_BYTES};
use my_cm_terminal::Palette;
use my_cm_terminal::limits::{
    MAX_HIGHLIGHTS, MAX_HYPERLINK_URI_BYTES, MAX_ROWS, MAX_TEXT_CHUNK_BYTES, MAX_TITLE_BYTES,
};
use my_cm_terminal::wire::{
    CaseMode, CellPosition, CopyChunk, Cursor, CursorShape, FrameEnd, GridSize, Highlight,
    HyperlinkInfo, Key, KeyInput, KeypadKey, Modes, Modifiers, MouseEncoding, MouseTracking,
    PasteChunk, PastePart, Rgb, RowSegment, SearchCommand, SearchOverlay, SearchQuery,
    SelectionOverlay, TerminalCommand, TerminalOutput, TerminalSize, Viewport,
};

/// Room left for `my-cm-ipc`'s enum tag around a terminal message.
const ENVELOPE: usize = 64;

fn segment(i: usize) -> RowSegment {
    RowSegment {
        line: u16::MAX - i as u16,
        first: u16::MAX,
        last: u16::MAX,
    }
}

fn widest_frame_end() -> FrameEnd {
    let white = Rgb {
        r: 255,
        g: 255,
        b: 255,
    };
    FrameEnd {
        frame: u64::MAX,
        size: GridSize {
            columns: u16::MAX,
            rows: u16::MAX,
        },
        resizes: u64::MAX,
        viewport: Viewport {
            offset: u32::MAX,
            history: u32::MAX,
        },
        cursor: Cursor {
            position: Some(CellPosition {
                line: u16::MAX,
                column: u16::MAX,
            }),
            shape: CursorShape::HollowBlock,
            blinking: true,
            wide: true,
            color: white,
            text_color: white,
        },
        modes: Modes {
            app_cursor: true,
            app_keypad: true,
            bracketed_paste: true,
            focus_reporting: true,
            alt_screen: true,
            alternate_scroll: true,
            mouse: MouseTracking::Motion,
            mouse_encoding: MouseEncoding::Sgr,
        },
        selection: SelectionOverlay {
            active: true,
            segments: BoundedVec::new((0..usize::from(MAX_ROWS)).map(segment).collect()).unwrap(),
        },
        search: SearchOverlay {
            active: true,
            highlights: BoundedVec::new(
                (0..MAX_HIGHLIGHTS)
                    .map(|i| Highlight {
                        segment: segment(i),
                        focused: true,
                    })
                    .collect(),
            )
            .unwrap(),
            truncated: true,
        },
    }
}

fn largest_outputs() -> Vec<TerminalOutput> {
    let four_bytes = |max: usize| "\u{10FFFD}".repeat(max / 4);
    vec![
        TerminalOutput::Frame(widest_frame_end()),
        TerminalOutput::Title(Some(
            BoundedString::new(four_bytes(MAX_TITLE_BYTES)).unwrap(),
        )),
        TerminalOutput::Copy(CopyChunk {
            text: BoundedString::new(four_bytes(MAX_TEXT_CHUNK_BYTES)).unwrap(),
            last: true,
            concealed: true,
        }),
        TerminalOutput::Hyperlink(HyperlinkInfo {
            position: CellPosition {
                line: u16::MAX,
                column: u16::MAX,
            },
            uri: Some(BoundedString::new("u".repeat(MAX_HYPERLINK_URI_BYTES)).unwrap()),
            segments: BoundedVec::new((0..usize::from(MAX_ROWS)).map(segment).collect()).unwrap(),
        }),
    ]
}

#[test]
fn every_output_fits_a_packet() {
    for output in largest_outputs() {
        let bytes = postcard::to_allocvec(&output).unwrap();
        assert!(
            bytes.len() + ENVELOPE <= MAX_PACKET_BYTES,
            "{} bytes",
            bytes.len()
        );
        let back: TerminalOutput = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(back, output);
    }
}

#[test]
fn every_command_fits_a_packet_and_round_trips() {
    let commands = vec![
        TerminalCommand::Key(KeyInput {
            key: Key::Keypad(KeypadKey::Digit(9)),
            modifiers: Modifiers {
                shift: true,
                alt: true,
                ctrl: true,
            },
        }),
        TerminalCommand::Paste(PasteChunk {
            text: BoundedString::new("\u{10FFFD}".repeat(MAX_TEXT_CHUNK_BYTES / 4)).unwrap(),
            part: PastePart::Middle,
            bracketed: true,
        }),
        TerminalCommand::Search(SearchCommand::Start(SearchQuery {
            pattern: BoundedString::new("x".repeat(1024)).unwrap(),
            regex: true,
            case: CaseMode::Insensitive,
        })),
        TerminalCommand::Resize(TerminalSize {
            columns: u16::MAX,
            rows: u16::MAX,
            cell_width: u16::MAX,
            cell_height: u16::MAX,
        }),
        TerminalCommand::SetPalette(Palette::LIGHT),
        TerminalCommand::FrameShown(u64::MAX),
    ];
    for command in commands {
        let bytes = postcard::to_allocvec(&command).unwrap();
        assert!(bytes.len() + ENVELOPE <= MAX_PACKET_BYTES);
        let back: TerminalCommand = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(back, command);
    }
}

#[test]
fn the_decoder_refuses_a_title_above_its_bound() {
    let ok = postcard::to_allocvec(&TerminalOutput::Title(Some(
        BoundedString::new("x".repeat(MAX_TITLE_BYTES)).unwrap(),
    )))
    .unwrap();
    assert!(postcard::from_bytes::<TerminalOutput>(&ok).is_ok());
    // The same message with one byte more, as a hostile worker could write it: variant, `Some`,
    // the length as a varint, the text.
    let mut hostile = vec![ok[0], 1];
    let mut len = MAX_TITLE_BYTES + 1;
    while len >= 0x80 {
        hostile.push((len as u8 & 0x7f) | 0x80);
        len >>= 7;
    }
    hostile.push(len as u8);
    hostile.extend(std::iter::repeat_n(b'x', MAX_TITLE_BYTES + 1));
    assert!(postcard::from_bytes::<TerminalOutput>(&hostile).is_err());
}

#[test]
fn the_decoder_refuses_a_stated_length_without_allocating_for_it() {
    // A rows chunk claiming 2^32 patches in a few bytes.
    let mut hostile = vec![0u8, 1, 80, 24];
    hostile.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);
    assert!(postcard::from_bytes::<TerminalOutput>(&hostile).is_err());
}
