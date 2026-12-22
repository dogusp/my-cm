//! Pasting: what is sent, and when to ask first.
//!
//! Pasted text comes from the user's clipboard, which a web page or another program may have
//! filled ("pastejacking"). The rule (2026-12-22), xterm's default (`allowPasteControls: false`):
//!
//! - Control characters other than tab, carriage return and line feed are removed, C1 controls
//!   and DEL too. Without Escape no paste can end bracketed paste early (`ESC [ 201 ~`) and run
//!   the rest as typed commands; without DEL or backspace it cannot erase what the user sees.
//! - Line breaks (`\r\n`, `\n`, `\r`) are sent as carriage returns, as Enter would.
//! - With bracketed paste on (mode 2004) the text goes between `ESC [ 200 ~` and `ESC [ 201 ~`.
//!
//! The window asks before pasting ([`PasteReview::needs_confirmation`]) when the text would
//! run commands (a line break without bracketed paste), when characters were removed, when it
//! holds bidirectional controls (which can make a command read differently from what runs), when
//! it was copied from cells a server hid (concealed text, or text in its background colour), or
//! when it is large.
//!
//! The window reviews a paste with the bracketed-paste mode of the last frame it drew and sends
//! that mode in each [`crate::PasteChunk`]; the worker refuses the paste if its mode differs by
//! then, so a server cannot switch bracketing off between the review and the paste.

use crate::limits::LARGE_PASTE_BYTES;
use crate::text::is_bidi_control;

/// Start of a bracketed paste.
pub const BRACKET_START: &[u8] = b"\x1b[200~";
/// End of a bracketed paste.
pub const BRACKET_END: &[u8] = b"\x1b[201~";

/// Whether a pasted character is removed.
fn removed(c: char) -> bool {
    match c {
        '\t' | '\r' | '\n' => false,
        c => c.is_control(),
    }
}

/// What a paste would do, for the window to decide whether to ask the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PasteReview {
    /// Bytes of the text as given.
    pub bytes: usize,
    /// Line breaks in it.
    pub line_breaks: usize,
    /// Control characters that will be removed.
    pub removed_controls: usize,
    /// Bidirectional control characters (kept: right-to-left text needs some of them).
    pub bidi_controls: usize,
    /// The text was copied from a terminal selection holding hidden cells: concealed text
    /// (SGR 8) or text drawn in its own background colour.
    pub concealed_source: bool,
    /// It ends with a line break (and would run its last line at once without brackets).
    pub ends_with_line_break: bool,
    /// Bracketed paste is on.
    pub bracketed: bool,
}

impl PasteReview {
    /// Ask before pasting: it would run commands, it lost characters, it may read differently
    /// from what runs, it came from hidden cells, or it is large.
    pub fn needs_confirmation(&self) -> bool {
        (self.line_breaks > 0 && !self.bracketed)
            || self.removed_controls > 0
            || self.bidi_controls > 0
            || self.concealed_source
            || self.bytes > LARGE_PASTE_BYTES
    }
}

/// Looks at `text` as a paste into a terminal whose bracketed-paste mode is `bracketed`;
/// `concealed_source` says the text came from a copy that held hidden cells
/// ([`crate::CopiedText::concealed`]).
pub fn inspect_paste(text: &str, bracketed: bool, concealed_source: bool) -> PasteReview {
    let mut review = PasteReview {
        bytes: text.len(),
        bracketed,
        concealed_source,
        ..PasteReview::default()
    };
    let mut previous_cr = false;
    for c in text.chars() {
        match c {
            '\r' => review.line_breaks += 1,
            '\n' if !previous_cr => review.line_breaks += 1,
            c if removed(c) => review.removed_controls += 1,
            c if is_bidi_control(c) => review.bidi_controls += 1,
            _ => {}
        }
        previous_cr = c == '\r';
    }
    review.ends_with_line_break = text.ends_with(['\r', '\n']);
    review
}

/// Turns a paste, given in one or more chunks, into the bytes for the server.
#[derive(Debug, Clone, Default)]
pub struct PasteEncoder {
    /// A paste is open: its first chunk was encoded, its last not yet.
    open: bool,
    /// The open paste is bracketed.
    bracketed: bool,
    /// The previous chunk ended with a carriage return (a `\n` right after it is part of the
    /// same line break).
    after_cr: bool,
}

impl PasteEncoder {
    /// A paste is open (its last chunk has not come).
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Starts a paste; `bracketed` is the terminal's mode now, kept for the whole paste.
    pub fn start(&mut self, bracketed: bool, out: &mut Vec<u8>) {
        self.open = true;
        self.bracketed = bracketed;
        self.after_cr = false;
        if bracketed {
            out.extend_from_slice(BRACKET_START);
        }
    }

    /// Encodes one chunk of the open paste.
    pub fn push(&mut self, text: &str, out: &mut Vec<u8>) {
        out.reserve(text.len());
        let mut buf = [0; 4];
        for c in text.chars() {
            match c {
                '\n' if self.after_cr => {}
                '\r' | '\n' => out.push(b'\r'),
                c if removed(c) => {}
                c => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
            }
            self.after_cr = c == '\r';
        }
    }

    /// Ends the open paste.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.open && self.bracketed {
            out.extend_from_slice(BRACKET_END);
        }
        self.open = false;
        self.after_cr = false;
    }
}

/// Text from an input method: sent as typed, control characters removed.
pub fn encode_typed_text(text: &str, out: &mut Vec<u8>) {
    let mut buf = [0; 4];
    for c in text.chars().filter(|c| !c.is_control()) {
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn paste(chunks: &[&str], bracketed: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = PasteEncoder::default();
        enc.start(bracketed, &mut out);
        for c in chunks {
            enc.push(c, &mut out);
        }
        enc.finish(&mut out);
        out
    }

    #[test]
    fn line_breaks_become_carriage_returns() {
        assert_eq!(paste(&["a\r\nb\nc\rd"], false), b"a\rb\rc\rd");
        // A CR LF split across two chunks is still one line break.
        assert_eq!(paste(&["a\r", "\nb"], false), b"a\rb");
    }

    #[test]
    fn controls_are_removed_and_brackets_cannot_be_closed_early() {
        let hostile = "ls\x1b[201~\nrm -rf ~\x08\x7f\u{9b}\x03\t";
        let out = paste(&[hostile], true);
        assert_eq!(out, b"\x1b[200~ls[201~\rrm -rf ~\t\x1b[201~");
        assert_eq!(out.iter().filter(|b| **b == 0x1b).count(), 2);
    }

    #[test]
    fn review_flags_what_needs_confirmation() {
        let plain = inspect_paste("echo hello", false, false);
        assert!(!plain.needs_confirmation());
        let lines = inspect_paste("make\nmake install\n", false, false);
        assert_eq!(lines.line_breaks, 2);
        assert!(lines.ends_with_line_break);
        assert!(lines.needs_confirmation());
        assert!(!inspect_paste("make\nmake install\n", true, false).needs_confirmation());
        let crlf = inspect_paste("a\r\nb", true, false);
        assert_eq!(crlf.line_breaks, 1);
        let hidden = inspect_paste("ls\x1b[201~", true, false);
        assert_eq!(hidden.removed_controls, 1);
        assert!(hidden.needs_confirmation());
        assert!(
            inspect_paste(&"x".repeat(LARGE_PASTE_BYTES + 1), true, false).needs_confirmation()
        );
        let bidi = inspect_paste("ls \u{202E}txt.exe", true, false);
        assert_eq!(bidi.bidi_controls, 1);
        assert!(bidi.needs_confirmation());
        assert!(inspect_paste("ls -la", true, true).needs_confirmation());
    }

    #[test]
    fn typed_text_drops_controls() {
        let mut out = Vec::new();
        encode_typed_text("ğ\x1bü\n", &mut out);
        assert_eq!(out, "ğü".as_bytes());
    }

    proptest! {
        #[test]
        fn any_paste_has_no_control_bytes_but_its_own(
            text in any::<String>(),
            cut in any::<prop::sample::Index>(),
            bracketed: bool,
        ) {
            let mut at = cut.index(text.len() + 1);
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            let out = paste(&[&text[..at], &text[at..]], bracketed);
            let body = if bracketed {
                prop_assert!(out.starts_with(BRACKET_START) && out.ends_with(BRACKET_END));
                &out[BRACKET_START.len()..out.len() - BRACKET_END.len()]
            } else {
                &out[..]
            };
            let body = std::str::from_utf8(body).unwrap();
            prop_assert!(body.chars().all(|c| c == '\t' || c == '\r' || !c.is_control()));
            // Chunking does not change the result.
            prop_assert_eq!(&out, &paste(&[&text], bracketed));
        }
    }
}
