//! OpenSSH's host-name patterns, ported from `match.c` (OpenSSH 10.6p1): `match_pattern`,
//! `match_pattern_list` and `match_hostname`, byte for byte.
//!
//! A pattern is matched against the whole string; `*` matches any run of bytes (also none) and
//! `?` exactly one byte; every other byte matches itself, so `[` and `]` in `[host]:port` are
//! literal. A list is comma-separated, each item optionally negated with a leading `!`.

/// The result of matching a string against a pattern list (`match_pattern_list`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListMatch {
    /// A negated item matched: the list refuses the string, whatever else matched (-1).
    Negated,
    /// A positive item matched and no negated one did (1).
    Positive,
    /// Nothing matched (0).
    None,
}

/// OpenSSH copies every item into a 1024-byte buffer and gives up on the whole list (answering
/// "no match") once an item reaches 1023 bytes (`match_pattern_list`).
const MAX_ITEM_BYTES: usize = 1022;

/// `match_pattern`: whether `s` matches `pattern` (`*`, `?`, everything else literal).
///
/// Linear in `s` times `pattern`, without backtracking (OpenSSH 10.6 uses the same NFA), so a
/// hostile pattern cannot make it slow beyond the product of the two lengths.
pub(crate) fn match_pattern(s: &[u8], pattern: &[u8]) -> bool {
    let m = pattern.len();
    if m == 0 {
        return s.is_empty();
    }
    // One state per pattern byte plus the accepting state.
    let mut states = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    states[0] = true;
    epsilon_closure(&mut states, pattern);
    for &c in s {
        next.iter_mut().for_each(|state| *state = false);
        for (i, &p) in pattern.iter().enumerate() {
            if !states[i] {
                continue;
            }
            if p == b'*' {
                next[i] = true;
            } else if p == b'?' || p == c {
                next[i + 1] = true;
            }
        }
        epsilon_closure(&mut next, pattern);
        std::mem::swap(&mut states, &mut next);
        if !states.iter().any(|&state| state) {
            return false;
        }
    }
    states[m]
}

/// A `*` lets the automaton move on without consuming a byte.
fn epsilon_closure(states: &mut [bool], pattern: &[u8]) {
    for (i, &p) in pattern.iter().enumerate() {
        if states[i] && p == b'*' {
            states[i + 1] = true;
        }
    }
}

/// `match_pattern_list`: matches `s` against a comma-separated list of patterns, each optionally
/// negated with `!`. With `lowercase`, the patterns are lower-cased (ASCII) before matching;
/// the caller lower-cases `s` itself, as OpenSSH does.
pub(crate) fn match_pattern_list(s: &[u8], list: &[u8], lowercase: bool) -> ListMatch {
    let mut got_positive = false;
    let mut item = Vec::new();
    let mut i = 0;
    while i < list.len() {
        let negated = list[i] == b'!';
        if negated {
            i += 1;
        }
        item.clear();
        while i < list.len() && list[i] != b',' {
            if item.len() > MAX_ITEM_BYTES {
                return ListMatch::None;
            }
            let byte = list[i];
            item.push(if lowercase {
                byte.to_ascii_lowercase()
            } else {
                byte
            });
            i += 1;
        }
        if item.len() > MAX_ITEM_BYTES {
            return ListMatch::None;
        }
        if i < list.len() && list[i] == b',' {
            i += 1;
        }
        if match_pattern(s, &item) {
            if negated {
                return ListMatch::Negated;
            }
            got_positive = true;
        }
    }
    if got_positive {
        ListMatch::Positive
    } else {
        ListMatch::None
    }
}

/// `match_hostname`: the host name is lower-cased (ASCII) and matched case-insensitively.
pub(crate) fn match_hostname(host: &str, list: &[u8]) -> ListMatch {
    let host = host.to_ascii_lowercase();
    match_pattern_list(host.as_bytes(), list, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn wildcards_match_like_openssh() {
        assert!(match_pattern(b"web1.example.org", b"*.example.org"));
        assert!(match_pattern(b"web1.example.org", b"web?.example.org"));
        assert!(!match_pattern(b"web10.example.org", b"web?.example.org"));
        assert!(match_pattern(b"", b""));
        assert!(match_pattern(b"", b"*"));
        assert!(!match_pattern(b"a", b""));
        assert!(match_pattern(b"[h]:2222", b"[h]:2222"));
        assert!(match_pattern(b"[h]:2222", b"[*]:2222"));
        assert!(!match_pattern(b"[h]:2222", b"h"));
        assert!(match_pattern(b"abc", b"a**c"));
        assert!(match_pattern(b"ac", b"a*c"));
    }

    #[test]
    fn a_negated_item_refuses_the_whole_list() {
        let list = b"*.example.org,!bad.example.org";
        assert_eq!(
            match_hostname("good.example.org", list),
            ListMatch::Positive
        );
        assert_eq!(match_hostname("bad.example.org", list), ListMatch::Negated);
        assert_eq!(match_hostname("other.test", list), ListMatch::None);
        // A list of negations alone never matches positively.
        assert_eq!(match_hostname("x", b"!y"), ListMatch::None);
    }

    #[test]
    fn host_names_compare_without_case() {
        assert_eq!(
            match_hostname("Web.Example.ORG", b"WEB.example.org"),
            ListMatch::Positive
        );
        // Plain lists (user names) keep case.
        assert_eq!(match_pattern_list(b"Root", b"root", false), ListMatch::None);
    }

    #[test]
    fn an_overlong_item_gives_up_on_the_list() {
        let mut list = b"host,".to_vec();
        list.extend(std::iter::repeat_n(b'a', 1023));
        assert_eq!(match_hostname("host", &list), ListMatch::None);
        let mut short = b"host,".to_vec();
        short.extend(std::iter::repeat_n(b'a', 1022));
        assert_eq!(match_hostname("host", &short), ListMatch::Positive);
    }

    #[test]
    fn empty_items_and_trailing_commas() {
        assert_eq!(match_hostname("a", b"a,"), ListMatch::Positive);
        assert_eq!(match_hostname("a", b",a"), ListMatch::Positive);
        assert_eq!(match_hostname("a", b"!"), ListMatch::None);
        assert_eq!(match_hostname("a", b""), ListMatch::None);
    }

    /// A reference matcher by plain recursion, for comparison.
    fn reference(s: &[u8], p: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, _) => s.is_empty(),
            (Some(b'*'), _) => reference(s, &p[1..]) || (!s.is_empty() && reference(&s[1..], p)),
            (Some(b'?'), Some(_)) => reference(&s[1..], &p[1..]),
            (Some(&pc), Some(&sc)) => pc == sc && reference(&s[1..], &p[1..]),
            (Some(_), None) => false,
        }
    }

    proptest! {
        #[test]
        fn the_automaton_agrees_with_backtracking(
            s in proptest::collection::vec(prop::sample::select(b"ab.*?".to_vec()), 0..12),
            p in proptest::collection::vec(prop::sample::select(b"ab.*?".to_vec()), 0..8),
        ) {
            prop_assert_eq!(match_pattern(&s, &p), reference(&s, &p));
        }

        #[test]
        fn a_literal_pattern_matches_only_itself(
            s in "[a-z0-9.-]{1,20}",
            t in "[a-z0-9.-]{1,20}",
        ) {
            prop_assert_eq!(match_pattern(s.as_bytes(), t.as_bytes()), s == t);
        }
    }
}
