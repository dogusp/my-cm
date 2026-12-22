//! Which hyperlinks (OSC 8) a terminal keeps, a rule the worker applies when the server sets a
//! link and the window applies again before it shows or opens one.
//!
//! A link's target is server text, opened only when the user asks; still, a target that runs
//! something or names a local file is refused outright:
//!
//! - `http` and `https` links are kept as written: what they open is what a browser shows, and
//!   the window shows the target before opening it.
//! - `mailto` links are kept only as a plain address (decided 2026-12-22). RFC 6068 lets a
//!   `mailto` URI carry headers and a body, and mail programs honour more than that: Thunderbird
//!   and others accept `attach=` and would attach a local file (such as a private key) to a
//!   message the user only has to send. Keeping `subject` and `body` alone was the other choice;
//!   a link from a server gains nothing from them, so none are kept.
//! - Every other scheme (`file`, `ssh`, `javascript`, custom handlers) is refused: the link
//!   shows as plain text.
//!
//! No control, whitespace or bidirectional control character may appear, so what is shown is
//! what opens. The bounds are VTE's: [`MAX_HYPERLINK_URI_BYTES`] for the target and
//! [`MAX_HYPERLINK_ID_BYTES`] for the id.

use crate::limits::{MAX_HYPERLINK_ID_BYTES, MAX_HYPERLINK_URI_BYTES};
use crate::text::is_bidi_control;

/// Whether a hyperlink with target `uri` and the optional `id` may be kept.
pub fn hyperlink_allowed(uri: &str, id: Option<&str>) -> bool {
    if id.is_some_and(|id| id.len() > MAX_HYPERLINK_ID_BYTES)
        || uri.len() > MAX_HYPERLINK_URI_BYTES
        || uri
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return false;
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        !rest.is_empty()
    } else if scheme.eq_ignore_ascii_case("mailto") {
        is_plain_address(rest)
    } else {
        false
    }
}

/// A plain e-mail address: one `@` between a non-empty local part and a domain, nothing that
/// starts headers (`?`), a fragment (`#`), more recipients (`,`) or an escape (`%`, which could
/// spell any of those).
fn is_plain_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    // RFC 5322 `atext` and the dot, without `#`, `%` and `?`; letters and digits of any
    // script. `&` separates headers only after a `?`, which cannot occur.
    let local_ok = |c: char| c.is_alphanumeric() || "!$&'*+-/=^_`{|}~.".contains(c);
    let domain_ok = |c: char| c.is_alphanumeric() || c == '-' || c == '.';
    !local.is_empty()
        && !domain.is_empty()
        && local.chars().all(local_ok)
        && domain.chars().all(domain_ok)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn web_links_are_kept() {
        assert!(hyperlink_allowed("https://example.org/a?b=c#d", None));
        assert!(hyperlink_allowed("HTTP://example.org", Some("x")));
        assert!(!hyperlink_allowed("https:", None));
    }

    #[test]
    fn mail_links_only_as_a_plain_address() {
        assert!(hyperlink_allowed("mailto:someone@example.org", None));
        assert!(hyperlink_allowed(
            "mailto:first.last+tag@sub.example.org",
            None
        ));
        for refused in [
            "mailto:someone@example.org?attach=/home/user/.ssh/id_ed25519",
            "mailto:someone@example.org?subject=hi",
            "mailto:someone@example.org%3Fattach=x",
            "mailto:a@example.org,b@example.org",
            "mailto:someone@example.org#x",
            "mailto:?to=a@example.org",
            "mailto:example.org",
            "mailto:@example.org",
            "mailto:someone@",
        ] {
            assert!(!hyperlink_allowed(refused, None), "{refused}");
        }
    }

    #[test]
    fn other_schemes_and_hidden_characters_are_refused() {
        for refused in [
            "file:///etc/passwd",
            "ssh://example.org",
            "javascript:alert(1)",
            "no-scheme",
            "https://example.org/\u{202E}gpj.exe",
            "https://example.org/a b",
            "https://example.org/\u{7}",
        ] {
            assert!(!hyperlink_allowed(refused, None), "{refused:?}");
        }
        assert!(!hyperlink_allowed(
            &format!(
                "https://example.org/{}",
                "a".repeat(MAX_HYPERLINK_URI_BYTES)
            ),
            None
        ));
        assert!(!hyperlink_allowed(
            "https://example.org",
            Some(&"i".repeat(MAX_HYPERLINK_ID_BYTES + 1))
        ));
    }

    proptest! {
        #[test]
        fn a_kept_mail_link_is_one_address_without_headers(rest in "[a-z@?#%,&.=-]{0,30}") {
            if hyperlink_allowed(&format!("mailto:{rest}"), None) {
                prop_assert!(!rest.contains(['?', '#', '%', ',']));
                prop_assert_eq!(rest.matches('@').count(), 1);
            }
        }
    }
}
