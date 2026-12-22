//! Reading known_hosts files line by line, as OpenSSH 10.6p1 does (`hostkeys_foreach_file`,
//! `check_markers` and `sshkey_read`; the format is `sshd(8)`, "SSH_KNOWN_HOSTS FILE FORMAT").
//!
//! A line is `[marker] hostnames keytype base64-key [comment]`, fields separated by spaces or
//! tabs. Blank lines and lines starting with `#` are comments. A line that cannot be read is
//! skipped, never fatal, as OpenSSH skips it; the reason is reported so the interface can say
//! which line of which file was ignored.

use std::fmt;

use crate::error::KeyError;
use crate::hashed;
use crate::key::{PublicKey, decode_key_fields};
use crate::pattern::{ListMatch, match_hostname};

/// The longest line read, in bytes; a longer one is skipped as [`LineProblem::TooLong`].
///
/// An RSA-16384 key line is about 2.8 KiB and an ML-DSA-44+Ed25519 one about 1.8 KiB, which
/// leaves ample room for long host lists.
pub const MAX_LINE_LENGTH: usize = 64 * 1024;

/// The largest file read, in bytes; a larger one is not read at all
/// ([`crate::KnownHostsError::FileTooLarge`]). Real files with tens of thousands of hosts are a
/// few MiB.
pub const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;

/// A line's marker (`sshd(8)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Marker {
    /// `@cert-authority`: the key is a CA trusted to sign host certificates for the names.
    CertAuthority,
    /// `@revoked`: the key must never be accepted, for the names on the line.
    Revoked,
}

/// Why a line was skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LineProblem {
    /// Longer than [`MAX_LINE_LENGTH`].
    TooLong,
    /// An unknown marker, two markers, or a marker without a following field.
    BadMarker,
    /// The line ends before the key.
    Truncated,
    /// A hashed host name (`|1|…`) that cannot be read.
    BadHash,
    /// The key cannot be read or is of a type OpenSSH 10.6 does not accept.
    BadKey(String),
}

impl fmt::Display for LineProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "the line is longer than {MAX_LINE_LENGTH} bytes"),
            Self::BadMarker => f.write_str("the line has an unknown marker"),
            Self::Truncated => f.write_str("the line ends before its key"),
            Self::BadHash => f.write_str("the hashed host name cannot be read"),
            Self::BadKey(reason) => write!(f, "the key cannot be read: {reason}"),
        }
    }
}

impl From<KeyError> for LineProblem {
    fn from(error: KeyError) -> Self {
        Self::BadKey(error.to_string())
    }
}

/// One entry line of a known_hosts file, split but not yet decoded: the key is decoded only
/// for lines whose names match, as OpenSSH does.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    line: usize,
    marker: Option<Marker>,
    hosts: &'a [u8],
    key_name: &'a [u8],
    key_base64: &'a [u8],
    comment: &'a [u8],
}

impl<'a> Entry<'a> {
    /// The 1-based line number.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    /// The marker, if any.
    #[must_use]
    pub fn marker(&self) -> Option<Marker> {
        self.marker
    }

    /// Whether the host names are hashed (`|1|…`).
    #[must_use]
    pub fn is_hashed(&self) -> bool {
        self.hosts.first() == Some(&b'|')
    }

    /// The host-names field as written (for a hashed line, the hash). From a file: show as
    /// plain text only.
    #[must_use]
    pub fn hosts(&self) -> String {
        String::from_utf8_lossy(self.hosts).into_owned()
    }

    /// The comment after the key, as written (possibly empty).
    #[must_use]
    pub fn comment(&self) -> String {
        String::from_utf8_lossy(self.comment).into_owned()
    }

    /// Whether the line names `name` (`match_maybe_hashed`): a hashed field must equal the
    /// hash of `name`; a pattern list must match it positively, with no negated item matching.
    ///
    /// # Errors
    /// [`LineProblem::BadHash`] for a hashed field that cannot be read.
    pub fn matches(&self, name: &str) -> Result<bool, LineProblem> {
        if self.is_hashed() {
            hashed::matches(name, self.hosts).map_err(|_| LineProblem::BadHash)
        } else {
            Ok(match_hostname(name, self.hosts) == ListMatch::Positive)
        }
    }

    /// Decodes the key.
    ///
    /// # Errors
    /// [`LineProblem::BadKey`] when the key is malformed, of an unsupported type, a
    /// certificate, or its named type differs from the encoded one.
    pub fn key(&self) -> Result<PublicKey, LineProblem> {
        Ok(decode_key_fields(self.key_name, self.key_base64)?)
    }
}

/// What one line of a file is.
#[derive(Debug, Clone)]
pub enum Line<'a> {
    /// A blank line or a comment.
    Comment,
    /// An entry.
    Entry(Entry<'a>),
    /// A line that is skipped, and why.
    Skipped(LineProblem),
}

/// Splits a file into its lines (`\n`; one `\r` before it is dropped, so files written on
/// other systems read the same, as OpenSSH's Base64 decoder ignores it). Yields the 1-based
/// line number with each line.
pub fn lines(contents: &[u8]) -> impl Iterator<Item = (usize, Line<'_>)> {
    let mut rest = contents;
    let mut number = 0usize;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        number += 1;
        let (line, tail) = match rest.iter().position(|&b| b == b'\n') {
            Some(end) => (&rest[..end], &rest[end + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = tail;
        Some((number, parse_line(number, line)))
    })
}

fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn skip_blanks(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&b| !is_blank(b)).unwrap_or(s.len());
    &s[start..]
}

/// Splits `s` at its first space or tab.
fn split_field(s: &[u8]) -> (&[u8], &[u8]) {
    match s.iter().position(|&b| is_blank(b)) {
        Some(end) => (&s[..end], &s[end..]),
        None => (s, &s[s.len()..]),
    }
}

/// Reads one line (without its `\n`).
pub fn parse_line(number: usize, line: &[u8]) -> Line<'_> {
    if line.len() > MAX_LINE_LENGTH {
        return Line::Skipped(LineProblem::TooLong);
    }
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut cp = skip_blanks(line);
    if cp.is_empty() || cp[0] == b'#' {
        return Line::Comment;
    }

    // Markers (`check_markers`): at most one. As in OpenSSH 10.6, a marker ends at the first
    // space anywhere on the rest of the line, or, only when there is no space at all, at the
    // first tab; so `@revoked<TAB>host key` with a space later is not a valid marker and the
    // line is skipped, as `ssh` skips it.
    let mut marker = None;
    while cp.first() == Some(&b'@') {
        if marker.is_some() {
            return Line::Skipped(LineProblem::BadMarker);
        }
        let Some(end) = cp
            .iter()
            .position(|&b| b == b' ')
            .or_else(|| cp.iter().position(|&b| b == b'\t'))
        else {
            return Line::Skipped(LineProblem::BadMarker);
        };
        let (word, rest) = cp.split_at(end);
        if word.len() < 2 || word.len() >= 32 {
            return Line::Skipped(LineProblem::BadMarker);
        }
        marker = Some(match word {
            b"@cert-authority" => Marker::CertAuthority,
            b"@revoked" => Marker::Revoked,
            _ => return Line::Skipped(LineProblem::BadMarker),
        });
        cp = skip_blanks(rest);
    }

    let (hosts, rest) = split_field(cp);
    if rest.is_empty() {
        return Line::Skipped(LineProblem::Truncated);
    }
    let rest = skip_blanks(rest);
    if rest.is_empty() || rest[0] == b'#' {
        return Line::Skipped(LineProblem::Truncated);
    }

    // `sshkey_read`: the type, then the Base64 key, then the comment.
    let (key_name, rest) = split_field(rest);
    if rest.is_empty() {
        return Line::Skipped(LineProblem::Truncated);
    }
    let (key_base64, rest) = split_field(skip_blanks(rest));
    if key_base64.is_empty() {
        return Line::Skipped(LineProblem::Truncated);
    }
    let comment = skip_blanks(rest);
    let comment = &comment[..comment
        .iter()
        .rposition(|&b| !is_blank(b))
        .map_or(0, |end| end + 1)];

    Line::Entry(Entry {
        line: number,
        marker,
        hosts,
        key_name,
        key_base64,
        comment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";

    fn entry(line: &str) -> Entry<'_> {
        match parse_line(1, line.as_bytes()) {
            Line::Entry(entry) => entry,
            other => panic!("not an entry: {other:?}"),
        }
    }

    #[test]
    fn plain_entries_with_markers_and_comments() {
        let line = format!("@revoked  *.example.org,!a.example.org\t{KEY}  some comment ");
        let e = entry(&line);
        assert_eq!(e.marker(), Some(Marker::Revoked));
        assert_eq!(e.hosts(), "*.example.org,!a.example.org");
        assert_eq!(e.comment(), "some comment");
        assert_eq!(e.matches("b.example.org"), Ok(true));
        assert_eq!(e.matches("a.example.org"), Ok(false));
        assert_eq!(e.key().unwrap().algorithm(), "ssh-ed25519");

        // A tab ends a marker only on a line without spaces (`check_markers`).
        let text = format!("@cert-authority\t*.example.org\t{}", KEY.replace(' ', "\t"));
        let e = entry(&text);
        assert_eq!(e.marker(), Some(Marker::CertAuthority));
        assert_eq!(e.comment(), "");
        let text = format!("@cert-authority\t*.example.org {KEY}");
        assert!(matches!(
            parse_line(1, text.as_bytes()),
            Line::Skipped(LineProblem::BadMarker)
        ));

        let text = format!("   [web.example.org]:2222 {KEY}\r");
        let e = entry(&text);
        assert_eq!(e.matches("[web.example.org]:2222"), Ok(true));
        assert_eq!(e.matches("web.example.org"), Ok(false));
        assert!(e.key().is_ok());
    }

    #[test]
    fn comments_and_damaged_lines() {
        assert!(matches!(parse_line(1, b""), Line::Comment));
        assert!(matches!(parse_line(1, b"  \t"), Line::Comment));
        assert!(matches!(parse_line(1, b"  # x"), Line::Comment));
        for (line, problem) in [
            ("@bogus h k", LineProblem::BadMarker),
            ("@revoked @revoked h k", LineProblem::BadMarker),
            ("@revoked", LineProblem::BadMarker),
            ("@ h k", LineProblem::BadMarker),
            ("hostonly", LineProblem::Truncated),
            ("host   ", LineProblem::Truncated),
            ("host #comment", LineProblem::Truncated),
            ("host ssh-ed25519", LineProblem::Truncated),
            ("host ssh-ed25519   ", LineProblem::Truncated),
        ] {
            match parse_line(3, line.as_bytes()) {
                Line::Skipped(p) => assert_eq!(p, problem, "{line}"),
                other => panic!("{line}: {other:?}"),
            }
        }
        let long = vec![b'a'; MAX_LINE_LENGTH + 1];
        assert!(matches!(
            parse_line(1, &long),
            Line::Skipped(LineProblem::TooLong)
        ));
    }

    #[test]
    fn bad_keys_are_reported_when_decoded() {
        for line in [
            "h ssh-ed25519 !!!!",
            "h ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7",
            "h 1024 35 12345",
            "h ssh-ed25519 AAAA",
        ] {
            assert!(
                matches!(entry(line).key(), Err(LineProblem::BadKey(_))),
                "{line}"
            );
        }
    }

    #[test]
    fn line_numbers_count_every_line() {
        let file = format!("# c\n\nh1 {KEY}\nbroken\r\nh2 {KEY}");
        let parsed: Vec<_> = lines(file.as_bytes()).collect();
        assert_eq!(parsed.len(), 5);
        assert!(matches!(parsed[2], (3, Line::Entry(_))));
        assert!(matches!(
            parsed[3],
            (4, Line::Skipped(LineProblem::Truncated))
        ));
        assert!(matches!(parsed[4], (5, Line::Entry(_))));
    }

    #[test]
    fn hashed_fields_that_cannot_be_read_are_reported() {
        let text = format!("|1|AAAA|BBBB {KEY}");
        let e = entry(&text);
        assert!(e.is_hashed());
        assert_eq!(e.matches("x"), Err(LineProblem::BadHash));
    }
}
