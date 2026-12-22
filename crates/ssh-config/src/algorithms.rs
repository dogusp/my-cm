//! Algorithm lists such as `HostKeyAlgorithms`, as written (`+append`, `-remove`, `^first`,
//! or a replacement list) and as OpenSSH 10.6p1 assembles them against a default list and the
//! algorithms the client supports (`kex_assemble_names` and `kex_names_cat` in `kex-names.c`,
//! `match_filter_allowlist` and `match_filter_denylist` in `match.c`).

use std::collections::BTreeSet;

use crate::ConfigError;
use crate::pattern::{Budget, match_pattern_list};

/// How a configured list changes the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgorithmList {
    /// `+a,b`: appended to the default.
    Append(String),
    /// `-a,b*`: removed from the default; items may be patterns.
    Remove(String),
    /// `^a,b`: placed before the default.
    Prepend(String),
    /// `a,b*`: replaces the default; items may be patterns.
    Replace(String),
}

impl AlgorithmList {
    /// Reads a value as written in `ssh_config`.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value.chars().next() {
            Some('+') => Self::Append(value[1..].to_owned()),
            Some('-') => Self::Remove(value[1..].to_owned()),
            Some('^') => Self::Prepend(value[1..].to_owned()),
            _ => Self::Replace(value.to_owned()),
        }
    }

    /// The final list: the change applied to `default`, then every item matched as a pattern
    /// against `supported` (in `supported`'s order), duplicates dropped.
    ///
    /// # Errors
    /// [`ConfigError::BadAlgorithms`] when an item is negated (`!`), which OpenSSH refuses
    /// here, or when nothing is left; [`ConfigError::TooComplex`] when matching the patterns
    /// takes more steps than a resolution may use.
    pub fn apply(
        &self,
        default: &[String],
        supported: &[String],
    ) -> Result<Vec<String>, ConfigError> {
        let mut budget = Budget::new();
        let mut matches = |name: &str, patterns: &str| {
            match_pattern_list(name, patterns, false, &mut budget)
                .map(|matched| matched == 1)
                .map_err(|_| ConfigError::TooComplex)
        };
        let list = match self {
            Self::Remove(patterns) => {
                let mut kept = Vec::new();
                for name in default {
                    if !matches(name, patterns)? {
                        kept.push(name.clone());
                    }
                }
                return non_empty(kept, patterns);
            }
            Self::Append(names) => names_cat(default, &split(names)),
            Self::Prepend(names) => names_cat(&split(names), default),
            Self::Replace(names) => split(names),
        };
        let mut result: Vec<String> = Vec::new();
        for pattern in &list {
            if pattern.starts_with('!') {
                return Err(ConfigError::BadAlgorithms(Some(crate::excerpt(pattern))));
            }
            let mut matching = Vec::new();
            for name in supported {
                if matches(name, pattern)? {
                    matching.push(name.clone());
                }
            }
            result = names_cat(&result, &matching);
        }
        non_empty(result, &list.join(","))
    }
}

fn non_empty(list: Vec<String>, written: &str) -> Result<Vec<String>, ConfigError> {
    if list.is_empty() {
        Err(ConfigError::BadAlgorithms(Some(crate::excerpt(written))))
    } else {
        Ok(list)
    }
}

/// Comma-separated items, up to the first empty one (`kex_names_cat` stops there).
fn split(list: &str) -> Vec<String> {
    list.split(',')
        .take_while(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `kex_names_cat`: `a`, then each item of `b` not already in it.
fn names_cat(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = a.to_vec();
    let mut seen: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    for item in b {
        if seen.insert(item) {
            out.push(item.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(list: &str) -> Vec<String> {
        list.split(',').map(str::to_owned).collect()
    }

    #[test]
    fn the_four_forms() {
        let default = v("ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512");
        let supported = v(
            "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,ssh-rsa,ssh-ed25519-cert-v01@openssh.com",
        );
        let apply = |value: &str| AlgorithmList::parse(value).apply(&default, &supported);
        assert_eq!(
            apply("+ssh-rsa").unwrap(),
            v("ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,ssh-rsa")
        );
        assert_eq!(apply("-ecdsa*").unwrap(), v("ssh-ed25519,rsa-sha2-512"));
        assert_eq!(
            apply("^rsa-sha2-512").unwrap(),
            v("rsa-sha2-512,ssh-ed25519,ecdsa-sha2-nistp256")
        );
        assert_eq!(
            apply("ssh-ed25519*,unknown-alg").unwrap(),
            v("ssh-ed25519,ssh-ed25519-cert-v01@openssh.com")
        );
        assert!(apply("unknown-alg").is_err());
        assert!(apply("-*").is_err());
        assert!(apply("!ssh-rsa").is_err());
    }

    #[test]
    fn patterns_as_match_pattern_list() {
        let default = v("ssh-ed25519,rsa-sha2-512");
        let supported = v("ssh-ed25519,rsa-sha2-512,rsa-sha2-256");
        assert_eq!(
            AlgorithmList::parse("rsa-sha2-*5*")
                .apply(&default, &supported)
                .unwrap(),
            v("rsa-sha2-512,rsa-sha2-256")
        );
        // An item of 1,023 bytes or more matches nothing, as in OpenSSH.
        let long = format!("-{}*", "s".repeat(1023));
        assert_eq!(
            AlgorithmList::parse(&long)
                .apply(&default, &supported)
                .unwrap(),
            default
        );
        // A long list costs set lookups, not a scan per item.
        let many = format!(
            "+{}",
            (0..200_000)
                .map(|i| format!("a{i}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(
            AlgorithmList::parse(&many)
                .apply(&default, &supported)
                .is_ok()
        );
    }
}
