//! Text that comes from another program: checked or escaped before it goes anywhere.

use std::fmt::Write as _;

/// Whether `text` is one to `max` bytes of printable ASCII without spaces (0x21 to 0x7E).
///
/// Links (RFC 3986 URIs are ASCII; anything else is percent-encoded) and activation tokens
/// (the compositors' tokens are ASCII) must pass this. It keeps out control characters, bidi
/// overrides, zero-width characters, line and paragraph separators and look-alike letters in one
/// rule.
pub(crate) fn is_printable_ascii(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Whether a character must not reach a log or the screen as it is: the Unicode general
/// categories Cc (controls), Cf (format: bidi controls, zero-width characters, tags…), Zl and Zp
/// (line and paragraph separators). The Cf list is that of Unicode 16.0.
fn must_escape(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        u32::from(c),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// `text` with every character of [`must_escape`] written as `\u{…}`, cut to at most `max`
/// bytes (plus the ellipsis that marks the cut).
pub(crate) fn escape(text: &str, max: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let before = out.len();
        if must_escape(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
        if out.len() > max {
            out.truncate(before);
            out.push('…');
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_ascii_refuses_every_other_class() {
        assert!(is_printable_ascii("ssh://user@example.org:22/", 100));
        assert!(is_printable_ascii("~!#$%&'()*+,-./:;<=>?@[\\]^_`{|}", 100));
        for bad in [
            "",
            "a b",         // space
            "a\tb",        // tab
            "a\u{1b}[31m", // ESC
            "a\u{7f}",     // DEL
            "a\u{85}",     // NEL, C1 control
            "a\u{a0}b",    // no-break space
            "a\u{202a}b",  // LRE
            "a\u{202e}b",  // RLO
            "a\u{2066}b",  // LRI
            "a\u{2069}b",  // PDI
            "a\u{200b}b",  // zero-width space
            "a\u{200d}b",  // zero-width joiner
            "a\u{200f}b",  // RLM
            "a\u{2028}b",  // line separator
            "a\u{2029}b",  // paragraph separator
            "a\u{feff}b",  // BOM
            "\u{430}pple", // Cyrillic a
            "a\u{e0041}",  // tag character
        ] {
            assert!(!is_printable_ascii(bad, 100), "{bad:?}");
        }
        assert!(is_printable_ascii(&"x".repeat(10), 10));
        assert!(!is_printable_ascii(&"x".repeat(11), 10));
    }

    #[test]
    fn escape_writes_controls_format_and_separators_as_code_points() {
        assert_eq!(escape("plain text ü", 100), "plain text ü");
        assert_eq!(escape("a\u{1b}[31mb", 100), "a\\u{1b}[31mb");
        assert_eq!(escape("a\nb\u{7f}", 100), "a\\u{a}b\\u{7f}");
        assert_eq!(escape("\u{202e}evil", 100), "\\u{202e}evil");
        assert_eq!(escape("x\u{2066}\u{2069}", 100), "x\\u{2066}\\u{2069}");
        assert_eq!(escape("\u{200b}\u{feff}", 100), "\\u{200b}\\u{feff}");
        assert_eq!(escape("\u{2028}\u{2029}", 100), "\\u{2028}\\u{2029}");
        assert_eq!(escape("\u{ad}\u{e0041}", 100), "\\u{ad}\\u{e0041}");
    }

    #[test]
    fn escape_cuts_at_the_limit_on_a_character_boundary() {
        let long = "ü".repeat(1000);
        let cut = escape(&long, 11);
        assert!(cut.len() <= 11 + '…'.len_utf8());
        assert!(cut.ends_with('…'));
        assert_eq!(escape("abc", 3), "abc");
        // An escape is never cut in half.
        assert_eq!(escape("ab\u{1b}", 5), "ab…");
    }
}
