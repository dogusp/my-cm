//! Percent-encoding (RFC 3986 section 2.1) of path segments and query values, and decoding of
//! `application/x-www-form-urlencoded` query strings and form bodies (the WHATWG URL standard).
//!
//! Small enough to own: every byte outside RFC 3986's unreserved set is encoded, so an encoded
//! segment can never carry a `/`, `?`, `#`, `%` or a space of its own. The decoder writes into a
//! string allocated once at its final upper bound, so a decoded secret (an authorisation code)
//! leaves no reallocated copy behind.

/// Whether `byte` is RFC 3986 `unreserved` (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Appends `text` to `out`, every byte outside the unreserved set written as `%XX`.
pub(crate) fn encode_into(out: &mut String, text: &str) {
    for &byte in text.as_bytes() {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}

/// `text` percent-encoded.
#[cfg(test)]
pub(crate) fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    encode_into(&mut out, text);
    out
}

/// The length of `text` once encoded.
pub(crate) fn encoded_len(text: &str) -> usize {
    text.bytes()
        .map(|byte| if is_unreserved(byte) { 1 } else { 3 })
        .sum()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes one form-encoded component: `+` is a space, `%XX` a byte. A `%` not followed by two
/// hexadecimal digits is kept as it is (as the WHATWG decoder does). `None` when the result is
/// not UTF-8.
pub(crate) fn decode_component(component: &str) -> Option<String> {
    let input = component.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut index = 0;
    while let Some(&byte) = input.get(index) {
        match byte {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => match (
                input.get(index + 1).copied().and_then(hex_value),
                input.get(index + 2).copied().and_then(hex_value),
            ) {
                (Some(high), Some(low)) => {
                    out.push((high << 4) | low);
                    index += 3;
                }
                _ => {
                    out.push(b'%');
                    index += 1;
                }
            },
            _ => {
                out.push(byte);
                index += 1;
            }
        }
    }
    match String::from_utf8(out) {
        Ok(text) => Some(text),
        Err(error) => {
            // Wipe the bytes that were not text before they are freed.
            let mut bytes = error.into_bytes();
            zeroize::Zeroize::zeroize(&mut bytes);
            None
        }
    }
}

/// The raw `name=value` pairs of a query string or form body, split on `&`, not yet decoded.
/// A pair without `=` has an empty value; empty pairs are skipped.
pub(crate) fn raw_pairs(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn reserved_bytes_are_encoded() {
        assert_eq!(
            encode("a/b c?d#e%f+g&h=i"),
            "a%2Fb%20c%3Fd%23e%25f%2Bg%26h%3Di"
        );
        assert_eq!(encode("Az09-._~"), "Az09-._~");
        assert_eq!(encode("é"), "%C3%A9");
        assert_eq!(encoded_len("a/é"), 1 + 3 + 6);
    }

    #[test]
    fn form_components_decode() {
        assert_eq!(decode_component("a+b%20c").as_deref(), Some("a b c"));
        assert_eq!(decode_component("%C3%A9").as_deref(), Some("é"));
        assert_eq!(decode_component("100%").as_deref(), Some("100%"));
        assert_eq!(decode_component("%zz%4").as_deref(), Some("%zz%4"));
        assert_eq!(decode_component("%FF"), None);
    }

    #[test]
    fn pairs_split() {
        let pairs: Vec<_> = raw_pairs("a=1&&b&c=x=y").collect();
        assert_eq!(pairs, vec![("a", "1"), ("b", ""), ("c", "x=y")]);
    }

    proptest! {
        #[test]
        fn encoding_round_trips(text in any::<String>()) {
            let encoded = encode(&text);
            prop_assert_eq!(encoded.len(), encoded_len(&text));
            prop_assert!(encoded.bytes().all(|b| is_unreserved(b) || b == b'%'));
            prop_assert_eq!(decode_component(&encoded), Some(text));
        }

        #[test]
        fn decoding_never_panics(text in any::<String>()) {
            let _ = decode_component(&text);
        }
    }
}
