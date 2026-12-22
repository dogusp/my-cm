//! Text helpers shared by the readers: decoding a file's bytes (UTF-8 or UTF-16 by its byte
//! order mark), splitting `host:port`, reading the booleans and numbers other programs write,
//! and making free text fit the model's notes.

use my_cm_model::{Notes, sanitize_line};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::InputFile;
use crate::error::ImportError;
use crate::limits::{MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES};

/// A decoded file's text: borrowed from the caller's bytes when they were UTF-8, otherwise a
/// copy that is wiped when dropped (it may hold the file's passwords).
pub(crate) enum Text<'a> {
    /// The caller's own bytes, which the caller wipes.
    Borrowed(&'a str),
    /// Decoded from UTF-16, wiped on drop.
    Owned(Zeroizing<String>),
}

impl std::ops::Deref for Text<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Owned(text) => text,
        }
    }
}

/// Decodes a file: UTF-16 (little or big endian) when it starts with that byte order mark,
/// otherwise UTF-8, with or without its mark. Nothing is guessed and nothing is replaced: bytes
/// that are not valid text refuse the file.
pub(crate) fn decode(bytes: &[u8]) -> Result<Text<'_>, ImportError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, u16::from_le_bytes).map(Text::Owned);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, u16::from_be_bytes).map(Text::Owned);
    }
    let rest = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(rest)
        .map(Text::Borrowed)
        .map_err(|_| ImportError::NotText)
}

/// Decodes UTF-16 into a string allocated once at its largest size (a UTF-16 unit is at most
/// three bytes of UTF-8; a pair of them, four), so no reallocation leaves an unwiped copy.
fn decode_utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Result<Zeroizing<String>, ImportError> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(ImportError::NotText);
    }
    let mut text = Zeroizing::new(String::with_capacity(pairs.len().saturating_mul(3)));
    for c in char::decode_utf16(pairs.iter().map(|pair| unit(*pair))) {
        text.push(c.map_err(|_| ImportError::NotText)?);
    }
    Ok(text)
}

/// Checks the size of one file against [`MAX_FILE_BYTES`] and that it is not empty.
pub(crate) fn check_size(bytes: &[u8]) -> Result<(), ImportError> {
    if bytes.is_empty() {
        return Err(ImportError::Empty);
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    Ok(())
}

/// Checks a set of files against [`MAX_FILES`] and [`MAX_TOTAL_BYTES`].
pub(crate) fn check_files(files: &[InputFile<'_>]) -> Result<(), ImportError> {
    if files.is_empty() {
        return Err(ImportError::Empty);
    }
    let total = files
        .iter()
        .map(|f| f.bytes.len())
        .fold(0usize, usize::saturating_add);
    if files.len() > MAX_FILES || total > MAX_TOTAL_BYTES {
        return Err(ImportError::TooManyFiles);
    }
    Ok(())
}

/// A host and an optional port as other programs write them together: `host`, `host:port`,
/// `[2001:db8::1]:port`, `[2001:db8::1]`, or a bare IPv6 address (more than one colon, no
/// brackets: all of it is the host).
pub(crate) fn split_host_port(text: &str) -> (&str, Option<&str>) {
    let text = text.trim();
    if let Some(inner) = text.strip_prefix('[')
        && let Some((host, after)) = inner.split_once(']')
    {
        return match after.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None => (host, None),
        };
    }
    match text.split_once(':') {
        Some((host, port)) if !port.contains(':') => (host, Some(port)),
        _ => (text, None),
    }
}

/// A boolean as .NET's `bool.TryParse` reads it (`True`, `false`, in any case, with spaces
/// around), which mRemoteNG and Remote Desktop Manager write.
pub(crate) fn dotnet_bool(text: &str) -> Option<bool> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("true") {
        Some(true)
    } else if text.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// A whole number, with spaces around allowed and an optional sign.
pub(crate) fn int(text: &str) -> Option<i64> {
    text.trim().parse().ok()
}

/// A number that is not 0, as `1`/`0` switches are written (Remmina, `.rdp`).
pub(crate) fn flag(text: &str) -> Option<bool> {
    int(text).map(|n| n != 0)
}

/// Free text made into notes: line ends made `\n`, each character a note refuses (control,
/// direction-changing and invisible characters, but not tabs and new lines) replaced with
/// U+FFFD, NFC, trimmed, cut at the notes' length. `None` when nothing is left; the flag says
/// whether anything was replaced or cut.
pub(crate) fn notes(text: &str) -> (Option<Notes>, bool) {
    let unified = text.replace("\r\n", "\n").replace('\r', "\n");
    let cleaned: String = unified
        .split('\n')
        .map(|line| {
            line.split('\t')
                .map(sanitize_line)
                .collect::<Vec<_>>()
                .join("\t")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut changed = cleaned != unified;
    let normalised: String = cleaned.nfc().collect();
    let trimmed = normalised.trim();
    let cut: String = trimmed.chars().take(Notes::MAX_CHARS).collect();
    if cut.len() != trimmed.len() {
        changed = true;
    }
    if cut.trim().is_empty() {
        return (None, changed);
    }
    match Notes::new(cut.trim_end()) {
        Ok(notes) => (Some(notes), changed),
        // Every character a note refuses was replaced above; what is left cannot be refused.
        // Should the model's rule ever grow stricter than `sanitize_line`, the notes are
        // dropped rather than the connection.
        Err(_) => (None, true),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn files_are_decoded_by_their_byte_order_mark() {
        assert_eq!(&*decode(b"abc").unwrap(), "abc");
        assert_eq!(&*decode(b"\xEF\xBB\xBFabc").unwrap(), "abc");
        assert_eq!(&*decode(b"\xFF\xFEa\0b\0").unwrap(), "ab");
        assert_eq!(&*decode(b"\xFE\xFF\0a\0b").unwrap(), "ab");
        assert!(matches!(decode(b"\xFF\xFEa\0b"), Err(ImportError::NotText)));
        // Four-byte characters from surrogate pairs, at the largest size allocated.
        let wide: Vec<u8> = "\u{1F600}\u{10FFFF}a"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let bytes = [&[0xFF, 0xFE][..], &wide].concat();
        let text = decode(&bytes).unwrap();
        assert_eq!(&*text, "\u{1F600}\u{10FFFF}a");
        assert!(matches!(text, Text::Owned(_)));
        // A lone surrogate is not text.
        assert!(matches!(
            decode(b"\xFF\xFE\x00\xD8"),
            Err(ImportError::NotText)
        ));
        assert!(matches!(decode(b"\xC3\x28"), Err(ImportError::NotText)));
    }

    #[test]
    fn hosts_and_ports_are_split_as_written() {
        assert_eq!(
            split_host_port("web.example.com"),
            ("web.example.com", None)
        );
        assert_eq!(
            split_host_port(" web.example.com:2222 "),
            ("web.example.com", Some("2222"))
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:3390"),
            ("2001:db8::1", Some("3390"))
        );
        assert_eq!(split_host_port("[2001:db8::1]"), ("2001:db8::1", None));
        assert_eq!(split_host_port("2001:db8::1"), ("2001:db8::1", None));
        assert_eq!(split_host_port("192.0.2.1:"), ("192.0.2.1", Some("")));
    }

    #[test]
    fn dotnet_booleans_ignore_case() {
        assert_eq!(dotnet_bool("True"), Some(true));
        assert_eq!(dotnet_bool(" FALSE "), Some(false));
        assert_eq!(dotnet_bool("1"), None);
        assert_eq!(flag("0"), Some(false));
        assert_eq!(flag(" 2"), Some(true));
        assert_eq!(flag("x"), None);
    }

    #[test]
    fn notes_keep_lines_and_tabs_and_replace_the_rest() {
        let (kept, changed) = notes("first\r\nsecond\tcolumn");
        assert_eq!(kept.unwrap().as_str(), "first\nsecond\tcolumn");
        assert!(!changed);
        let (kept, changed) = notes("a\u{202E}b\u{1b}[31m");
        assert_eq!(kept.unwrap().as_str(), "a\u{FFFD}b\u{FFFD}[31m");
        assert!(changed);
        let (kept, changed) = notes(&"x".repeat(Notes::MAX_CHARS + 5));
        assert_eq!(kept.unwrap().as_str().chars().count(), Notes::MAX_CHARS);
        assert!(changed);
        assert_eq!(notes("  \n ").0, None);
    }

    proptest! {
        #[test]
        fn notes_always_fit(text in "\\PC{0,64}|[\\x00-\\x1f\u{202a}-\u{202e}\u{200b} a]{0,64}") {
            let (kept, _) = notes(&text);
            if let Some(kept) = kept {
                prop_assert!(Notes::new(kept.as_str()).is_ok());
            }
        }

        #[test]
        fn decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = decode(&bytes);
        }
    }
}
