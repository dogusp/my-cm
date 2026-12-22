//! OpenSSH's wildcard patterns (OpenSSH 10.6p1 `match.c`): `*` and `?` over bytes, comma
//! lists with `!` negation.
//!
//! `match.c` matches by recursive backtracking, which takes time exponential in the number of
//! `*`s on a hostile pattern. The same answers are computed here with a state set (one state
//! per pattern byte), so one match costs at most (text + 1) × (pattern + 1) steps. Every step
//! is charged to a [`Budget`] as it is taken (a pattern byte read, a text byte against the
//! live states), so a configuration cannot make a resolution, or all of them, slow.

use crate::ConfigError;

/// How many matching steps one resolution may use. A real configuration uses thousands; one
/// of 10,000 hosts, a few hundred thousand.
pub(crate) const MATCH_STEPS: u64 = 1 << 24;

/// What one resolution may still spend: matching steps, and walking (a line walked, and one
/// per 16 bytes of it).
#[derive(Debug)]
pub(crate) struct Budget {
    steps: u64,
    bytes: u64,
    granted_steps: u64,
    granted_bytes: u64,
}

/// The budget's matching steps ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OverBudget;

impl Budget {
    /// One resolution's own allowance, with nothing walked.
    pub(crate) fn new() -> Self {
        Self::granted(MATCH_STEPS, u64::MAX)
    }

    /// At most `steps` matching steps and `bytes` of walking.
    pub(crate) fn granted(steps: u64, bytes: u64) -> Self {
        Self {
            steps,
            bytes,
            granted_steps: steps,
            granted_bytes: bytes,
        }
    }

    pub(crate) fn charge(&mut self, steps: u64) -> Result<(), OverBudget> {
        self.steps = self.steps.checked_sub(steps).ok_or(OverBudget)?;
        Ok(())
    }

    fn charge_len(&mut self, len: usize) -> Result<(), OverBudget> {
        self.charge(u64::try_from(len).unwrap_or(u64::MAX).saturating_add(1))
    }

    /// Looking through `len` bytes for one byte (`memchr`, many bytes a step).
    fn charge_scan(&mut self, len: usize) -> Result<(), OverBudget> {
        self.charge(u64::try_from(len / 8).unwrap_or(u64::MAX).saturating_add(1))
    }

    /// `bytes` of walking: lines, and their bytes by sixteen.
    pub(crate) fn walk(&mut self, bytes: usize) -> Result<(), ConfigError> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .ok_or(ConfigError::TooMuchInput)?;
        Ok(())
    }

    /// The steps and bytes spent so far.
    pub(crate) fn spent(&self) -> (u64, u64) {
        (
            self.granted_steps - self.steps,
            self.granted_bytes - self.bytes,
        )
    }
}

/// `match_pattern`: `*` matches any run of bytes, `?` any one byte, anything else itself.
pub(crate) fn match_pattern(
    text: &[u8],
    pattern: &[u8],
    budget: &mut Budget,
) -> Result<bool, OverBudget> {
    budget.charge_scan(pattern.len())?;
    if !pattern.contains(&b'*') {
        // Without `*`, one byte for one byte.
        if pattern.len() != text.len() {
            return Ok(false);
        }
        let mut compared = 0;
        let matched = pattern.iter().zip(text).all(|(&p, &t)| {
            compared += 1;
            p == b'?' || p == t
        });
        budget.charge_len(compared)?;
        return Ok(matched);
    }
    // Runs of `*` are one `*`.
    budget.charge_len(pattern.len())?;
    let mut collapsed = Vec::with_capacity(pattern.len());
    let mut literals = 0usize;
    for &byte in pattern {
        if byte == b'*' {
            if collapsed.last() != Some(&b'*') {
                collapsed.push(byte);
            }
        } else {
            literals += 1;
            collapsed.push(byte);
        }
    }
    // More bytes to match one each than the text has: no match, whatever the rest.
    if literals > text.len() {
        return Ok(false);
    }
    let pattern = collapsed.as_slice();
    let m = pattern.len();
    let per_byte = u64::try_from(m).unwrap_or(u64::MAX).saturating_add(1);
    let closure = |states: &mut [bool]| {
        for i in 0..m {
            if states[i] && pattern[i] == b'*' {
                states[i + 1] = true;
            }
        }
    };
    let mut states = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    states[0] = true;
    closure(&mut states);
    for &byte in text {
        budget.charge(per_byte)?;
        next.iter_mut().for_each(|state| *state = false);
        for i in 0..m {
            if !states[i] {
                continue;
            }
            if pattern[i] == b'*' {
                next[i] = true;
            } else if pattern[i] == b'?' || pattern[i] == byte {
                next[i + 1] = true;
            }
        }
        closure(&mut next);
        std::mem::swap(&mut states, &mut next);
        if !states.iter().any(|&state| state) {
            return Ok(false);
        }
    }
    Ok(states[m])
}

/// `match_pattern_list`: `1` when an item of the comma list matches, `-1` when a negated
/// (`!`) item matches (which wins), `0` otherwise. With `lower`, the items are lower-cased
/// first. An item of 1,023 bytes or more makes the whole list fail, as in OpenSSH.
pub(crate) fn match_pattern_list(
    text: &str,
    list: &str,
    lower: bool,
    budget: &mut Budget,
) -> Result<i32, OverBudget> {
    let bytes = list.as_bytes();
    let mut positive = false;
    let mut i = 0;
    while i < bytes.len() {
        let negated = bytes[i] == b'!';
        if negated {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b',' {
            i += 1;
        }
        if i - start >= 1023 {
            budget.charge_scan(i - start)?;
            return Ok(0);
        }
        let mut item = bytes[start..i].to_vec();
        if lower {
            item.make_ascii_lowercase();
        }
        if i < bytes.len() {
            i += 1; // the comma
        }
        if match_pattern(text.as_bytes(), &item, budget)? {
            if negated {
                return Ok(-1);
            }
            positive = true;
        }
    }
    Ok(i32::from(positive))
}

/// `match_hostname`: the host lower-cased, against the list lower-cased.
pub(crate) fn match_hostname(
    host: &str,
    list: &str,
    budget: &mut Budget,
) -> Result<i32, OverBudget> {
    match_pattern_list(&host.to_ascii_lowercase(), list, true, budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_as_in_match_c() {
        for (text, pattern, expected) in [
            ("", "", true),
            ("a", "", false),
            ("", "*", true),
            ("abc", "a*c", true),
            ("abc", "a?c", true),
            ("ac", "a?c", false),
            ("abc", "*b*", true),
            ("ABC", "abc", false),
            ("a.example.org", "*.example.org", true),
            ("example.org", "*.example.org", false),
            ("aaaaaaaaaaaaaaaaaaaaaaaab", "*a*a*a*a*a*a*b", true),
        ] {
            assert_eq!(
                match_pattern(text.as_bytes(), pattern.as_bytes(), &mut Budget::new()).unwrap(),
                expected,
                "{text} {pattern}"
            );
        }
        assert_eq!(
            match_pattern_list("db", "web,db", false, &mut Budget::new()).unwrap(),
            1
        );
        assert_eq!(
            match_pattern_list("db", "*,!db", false, &mut Budget::new()).unwrap(),
            -1
        );
        assert_eq!(
            match_pattern_list("db", "!web", false, &mut Budget::new()).unwrap(),
            0
        );
        assert_eq!(
            match_pattern_list("db", "DB", false, &mut Budget::new()).unwrap(),
            0
        );
        assert_eq!(
            match_pattern_list("db", "DB", true, &mut Budget::new()).unwrap(),
            1
        );
        assert_eq!(match_hostname("DB", "db", &mut Budget::new()).unwrap(), 1);
        assert_eq!(
            match_pattern_list("db", &"d".repeat(1023), false, &mut Budget::new()).unwrap(),
            0
        );
        assert_eq!(
            match_pattern_list("", ",", false, &mut Budget::new()).unwrap(),
            1
        );
    }

    #[test]
    fn steps_are_charged_as_taken() {
        // `match.c` backtracks exponentially on this; here it is the text times the states.
        let text = "a".repeat(1000);
        let pattern = format!("{}b", "*a".repeat(400));
        let mut budget = Budget::new();
        assert_eq!(
            match_pattern(text.as_bytes(), pattern.as_bytes(), &mut budget),
            Ok(false)
        );
        assert_eq!(budget.spent().0, (801 / 8 + 1) + 802 + 1000 * 802);
        // A literal that differs costs its reading and the bytes compared.
        let mut budget = Budget::new();
        assert_eq!(match_pattern(b"web01", b"db0?1", &mut budget), Ok(false));
        assert_eq!(budget.spent().0, 1 + 2);
        let mut budget = Budget::new();
        assert_eq!(match_pattern(b"web01", b"db", &mut budget), Ok(false));
        assert_eq!(budget.spent().0, 1);
        // More literal bytes than the text has: the pattern is read, no state is run.
        let mut budget = Budget::new();
        let long = format!("*{}", "x".repeat(40_000));
        assert_eq!(
            match_pattern(b"ab", long.as_bytes(), &mut budget),
            Ok(false)
        );
        assert_eq!(budget.spent().0, (40_001 / 8 + 1) + 40_002);
        // The budget runs out rather than the time.
        let mut small = Budget::granted(1_000, 0);
        assert_eq!(
            match_pattern(text.as_bytes(), b"*a*", &mut small),
            Err(OverBudget)
        );
        assert!(matches!(small.walk(1), Err(ConfigError::TooMuchInput)));
    }
}
