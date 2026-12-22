//! Reading Vault's JSON: a nesting check before parsing, and `serde_json` with errors that never
//! quote the input.
//!
//! `serde_json`'s own errors can quote a value they did not expect (`invalid type: string
//! "…"`), and that value may be a secret, so they are never shown: a response that does not
//! parse is [`Malformed`], naming only what was being read.

use serde::Deserialize;

/// The deepest nesting of arrays and objects accepted in a response. Vault's answers nest four
/// levels at most; a KV secret's own values may nest further, up to this bound.
pub const MAX_JSON_DEPTH: usize = 32;

/// A response that is not the JSON the request expects. `what` names the response, never its
/// content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the server's answer to {what} was not what Vault sends")]
pub struct Malformed {
    /// The response being read, such as "a KV read".
    pub what: &'static str,
}

/// Nesting deeper than [`MAX_JSON_DEPTH`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the server's answer nests deeper than {MAX_JSON_DEPTH} levels")]
pub(crate) struct TooDeep;

/// Checks that `bytes` never nests arrays and objects deeper than `max`. Brackets inside strings
/// do not count. The bytes need not be valid JSON; the parser decides that afterwards.
pub(crate) fn check_depth(bytes: &[u8], max: usize) -> Result<(), TooDeep> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return Err(TooDeep);
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Parses `bytes` as `T` after the nesting check. Errors say only `what` failed.
pub(crate) fn parse<'de, T: Deserialize<'de>>(
    bytes: &'de [u8],
    what: &'static str,
) -> Result<T, ParseError> {
    check_depth(bytes, MAX_JSON_DEPTH).map_err(|TooDeep| ParseError::TooDeep)?;
    serde_json::from_slice(bytes).map_err(|_| ParseError::Malformed(Malformed { what }))
}

/// Why a response did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseError {
    TooDeep,
    Malformed(Malformed),
}

/// Vault's error body: `{"errors": ["…"]}`. Anything else in an error response is ignored.
#[derive(Deserialize)]
pub(crate) struct ErrorBody<'a> {
    #[serde(default, borrow)]
    pub(crate) errors: Vec<std::borrow::Cow<'a, str>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn depth_counts_outside_strings_only() {
        assert!(check_depth(br#"{"a":[[1]]}"#, 3).is_ok());
        assert_eq!(check_depth(br#"{"a":[[[1]]]}"#, 3), Err(TooDeep));
        assert!(check_depth(br#"{"a":"[[[[[[\"[["}"#, 1).is_ok());
        assert!(check_depth(br#""\\" [[]]"#, 2).is_ok());
        assert_eq!(check_depth(br#""\\" [[[]]]"#, 2), Err(TooDeep));
    }

    #[test]
    fn deep_input_is_refused_before_parsing() {
        let deep = "[".repeat(100_000);
        assert_eq!(
            parse::<serde_json::Value>(deep.as_bytes(), "a test"),
            Err(ParseError::TooDeep)
        );
    }

    #[test]
    fn parse_errors_never_quote_the_input() {
        #[derive(Debug, Deserialize)]
        struct Number {
            #[allow(dead_code, reason = "only parsed")]
            n: u64,
        }
        let error = parse::<Number>(br#"{"n":"hunter2"}"#, "a test").unwrap_err();
        let ParseError::Malformed(malformed) = error else {
            panic!("{error:?}")
        };
        assert!(!malformed.to_string().contains("hunter2"));
        assert!(!format!("{malformed:?}").contains("hunter2"));
    }

    proptest! {
        #[test]
        fn depth_check_agrees_with_a_simple_count(depth in 0usize..80) {
            let doc = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
            prop_assert_eq!(check_depth(doc.as_bytes(), MAX_JSON_DEPTH).is_ok(), depth <= MAX_JSON_DEPTH);
        }

        #[test]
        fn depth_check_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = check_depth(&bytes, MAX_JSON_DEPTH);
        }
    }
}
