//! Text a server wrote, made safe to show as plain text (DESIGN principle 7, the
//! `untrusted-remote` skill): control characters made visible, bidirectional controls removed,
//! length bounded.

/// Whether `c` is a bidirectional formatting control (embeddings, overrides, isolates and the
/// directional marks). These reorder the text around them, so a server could make a title or a
/// cell read differently from what it contains.
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// `c` as something visible if it is a control character: C0 controls and DEL become their
/// Unicode control pictures (`␛`, `␤`…), C1 controls the replacement character. Bidirectional
/// controls become nothing. Anything else is returned as it is.
pub fn visible(c: char) -> Option<char> {
    match c {
        '\u{0}'..='\u{1f}' => char::from_u32(0x2400 + c as u32),
        '\u{7f}' => Some('\u{2421}'),
        '\u{80}'..='\u{9f}' => Some('\u{FFFD}'),
        c if is_bidi_control(c) => None,
        c => Some(c),
    }
}

/// `text` with every control character made visible ([`visible`]), cut at a character boundary
/// to at most `max_bytes` bytes.
pub fn plain(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    for c in text.chars().filter_map(visible) {
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

/// `text` cut to at most `max_bytes` bytes at a character boundary, without other changes.
pub fn truncate(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        // Index 0 is always a boundary, so this stops.
        end -= 1;
    }
    text.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn controls_become_pictures() {
        assert_eq!(plain("a\x1b[31mb\r\n\x07\x7f", 100), "a␛[31mb␍␊␇␡");
        assert_eq!(plain("x\u{9b}y", 100), "x\u{FFFD}y");
    }

    #[test]
    fn bidi_controls_are_removed() {
        assert_eq!(plain("abc\u{202E}fed\u{2066}x\u{200F}", 100), "abcfedx");
    }

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(
            plain("İstanbul: vim ~/notes 漢字 👩‍👧", 100),
            "İstanbul: vim ~/notes 漢字 👩‍👧"
        );
    }

    #[test]
    fn cut_at_a_character_boundary() {
        assert_eq!(plain("ab漢", 4), "ab");
        assert_eq!(plain("ab漢", 5), "ab漢");
        let mut s = String::from("ab漢");
        truncate(&mut s, 3);
        assert_eq!(s, "ab");
    }

    proptest! {
        #[test]
        fn plain_output_is_bounded_and_has_no_controls(text in any::<String>(), max in 0usize..64) {
            let out = plain(&text, max);
            prop_assert!(out.len() <= max);
            prop_assert!(!out.chars().any(|c| c.is_control() || is_bidi_control(c)));
        }
    }
}
