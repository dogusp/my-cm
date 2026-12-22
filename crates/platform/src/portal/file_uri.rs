//! `file:` URIs, as the file chooser portal answers them, turned into paths (in the helper).
//!
//! The portal names chosen files by URI (RFC 8089): `file:///home/user/a%20b.rdp`, or with
//! `localhost` as the host. Inside Flatpak they point into the document portal
//! (`/run/user/<uid>/doc/…`), which is still a local path. Anything else (another host, another
//! scheme such as `smb:` from a desktop that does not mount remote shares, a query or a
//! fragment, an encoded NUL or `/`, bytes that are not UTF-8) is not a file my-cm can open
//! itself and is refused. The decoded path must then pass [`PortalPath::new`].

use crate::portal::values::{PortalFailure, PortalPath};

/// The longest URI read, in bytes: a path of the longest length with every byte
/// percent-encoded, and the scheme and host.
pub(crate) const MAX_FILE_URI_LEN: usize = 3 * crate::portal::values::MAX_PATH_LEN + 32;

/// The path a `file:` URI names, if it names one on this computer that follows the rules of
/// [`PortalPath`].
pub(crate) fn path_from_file_uri(uri: &str) -> Result<PortalPath, PortalFailure> {
    if uri.len() > MAX_FILE_URI_LEN {
        return Err(PortalFailure::NotLocal);
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err(PortalFailure::NotLocal);
    };
    if !scheme.eq_ignore_ascii_case("file") {
        return Err(PortalFailure::NotLocal);
    }
    // `file:///path` or `file://localhost/path`; the short form `file:/path` too (RFC 8089,
    // appendix B), which some programs write.
    let encoded = if let Some(after) = rest.strip_prefix("//") {
        let (host, path) = match after.find('/') {
            Some(at) => after.split_at(at),
            None => return Err(PortalFailure::NotLocal),
        };
        if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
            return Err(PortalFailure::NotLocal);
        }
        path
    } else if rest.starts_with('/') {
        rest
    } else {
        return Err(PortalFailure::NotLocal);
    };
    // A query or a fragment means the URI names something else than a plain file.
    if encoded.contains(['?', '#']) {
        return Err(PortalFailure::NotLocal);
    }
    let bytes = percent_decode(encoded).ok_or(PortalFailure::NotLocal)?;
    let text = String::from_utf8(bytes).map_err(|_| PortalFailure::NotLocal)?;
    PortalPath::new(text).map_err(|_| PortalFailure::NotLocal)
}

/// Decodes `%XX` escapes. `None` for a malformed escape, an encoded NUL or an encoded `/`
/// (which would join two components into one the user never saw), or a byte outside printable
/// ASCII that was not encoded.
fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let high = hex(bytes.next()?)?;
                let low = hex(bytes.next()?)?;
                let decoded = (high << 4) | low;
                if decoded == 0 || decoded == b'/' {
                    return None;
                }
                out.push(decoded);
            }
            0x21..=0x7e => out.push(byte),
            _ => return None,
        }
    }
    Some(out)
}

fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn path(uri: &str) -> Option<String> {
        path_from_file_uri(uri).ok().map(|p| p.as_str().to_owned())
    }

    #[test]
    fn local_file_uris_become_paths() {
        assert_eq!(
            path("file:///home/u/a.rdp").as_deref(),
            Some("/home/u/a.rdp")
        );
        assert_eq!(
            path("file://localhost/home/u/a%20b.rdp").as_deref(),
            Some("/home/u/a b.rdp")
        );
        assert_eq!(path("FILE:///x").as_deref(), Some("/x"));
        assert_eq!(path("file:/short/form").as_deref(), Some("/short/form"));
        assert_eq!(path("file:///%C3%BC%E2%82%AC").as_deref(), Some("/ü€"));
        assert_eq!(
            path("file:///run/user/1000/doc/abc123/export.csv").as_deref(),
            Some("/run/user/1000/doc/abc123/export.csv")
        );
        assert_eq!(path("file:///").as_deref(), Some("/"));
    }

    #[test]
    fn everything_else_is_refused() {
        for bad in [
            "",
            "file:",
            "file://",
            "file://host/x",
            "file://evil.example/etc/passwd",
            "smb://server/share/x",
            "sftp://host/x",
            "https://example.org/x",
            "file:relative",
            "file:///a?b",
            "file:///a#b",
            "file:///a%00b",
            "file:///a%2Fb",
            "file:///a%2fb",
            "file:///a%zz",
            "file:///a%4",
            "file:///a%",
            "file:///a b",
            "file:///\u{e9}",
            "file:///%FF",
            "file:///a/../b",
            "file:///a/./b",
            "file:///a//b",
            "file:///a/",
            "file:///a%0Ab",
            "file:///a%1B%5B31m",
            "file:///%E2%80%AEfdp.exe",
        ] {
            assert_eq!(
                path_from_file_uri(bad),
                Err(PortalFailure::NotLocal),
                "{bad:?}"
            );
        }
        let long = format!("file:///{}", "a".repeat(MAX_FILE_URI_LEN));
        assert_eq!(path_from_file_uri(&long), Err(PortalFailure::NotLocal));
    }

    proptest! {
        #[test]
        fn any_text_decodes_to_a_valid_path_or_is_refused(uri in ".{0,64}") {
            if let Ok(path) = path_from_file_uri(&uri) {
                prop_assert!(PortalPath::new(path.as_path()).is_ok());
            }
        }

        #[test]
        fn encoded_plain_paths_round_trip(parts in proptest::collection::vec("[a-zA-Z0-9 ü€_.-]{1,12}", 1..6)) {
            let parts: Vec<String> = parts.into_iter().filter(|p| p != "." && p != "..").collect();
            prop_assume!(!parts.is_empty());
            let path = format!("/{}", parts.join("/"));
            let mut uri = String::from("file://");
            for byte in path.bytes() {
                if byte.is_ascii_alphanumeric() || byte == b'/' {
                    uri.push(char::from(byte));
                } else {
                    uri.push_str(&format!("%{byte:02X}"));
                }
            }
            prop_assert_eq!(path_from_file_uri(&uri).map(|p| p.as_str().to_owned()), Ok(path));
        }
    }
}
