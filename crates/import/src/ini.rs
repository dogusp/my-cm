//! A bounded reader of GLib key files (the INI dialect Remmina writes its profiles and
//! `remmina.pref` in): `[group]` lines, `key=value` lines, `#` comments; values unescaped as
//! `g_key_file_get_string` does (`\s` `\n` `\t` `\r` `\\`). Only the asked group is kept.
//! Values are wiped when dropped: Remmina keeps its encrypted passwords and its key in them.

use std::collections::HashMap;

use zeroize::Zeroize;

use crate::limits::{MAX_KEYS, MAX_VALUE_BYTES};
use crate::report::FileProblem;

/// One group of a key file.
#[derive(Debug, Default)]
pub(crate) struct Group {
    values: HashMap<String, String>,
    /// Lines that are neither a group, a key, a comment nor empty.
    pub(crate) unreadable: usize,
}

impl Drop for Group {
    fn drop(&mut self) {
        for value in self.values.values_mut() {
            value.zeroize();
        }
    }
}

impl Group {
    /// The value of `key`, if set and not empty.
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }
}

/// Reads `group` from a key file's text; `None` when the file has no such group.
pub(crate) fn read_group(text: &str, group: &str) -> Result<Option<Group>, FileProblem> {
    let mut found: Option<Group> = None;
    let mut inside = false;
    let mut keys = 0usize;
    for line in text.lines() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[') {
            let name = name.trim_end();
            inside = name.strip_suffix(']') == Some(group);
            if inside && found.is_none() {
                found = Some(Group::default());
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            if let Some(found) = found.as_mut().filter(|_| inside) {
                found.unreadable += 1;
            }
            continue;
        };
        if !inside {
            continue;
        }
        let Some(found) = found.as_mut() else {
            continue;
        };
        keys += 1;
        if keys > MAX_KEYS {
            return Err(FileProblem::TooBig);
        }
        if value.len() > MAX_VALUE_BYTES || key.len() > MAX_VALUE_BYTES {
            return Err(FileProblem::TooBig);
        }
        let key = key.trim_end();
        // A localised key (`name[de]`) is a translation; Remmina reads the plain one.
        if key.contains('[') {
            continue;
        }
        let value = unescape(value.trim_start());
        // A later line for the same key replaces the earlier one, as GLib reads it.
        if let Some(mut old) = found.values.insert(key.to_owned(), value) {
            old.zeroize();
        }
    }
    Ok(found)
}

/// A value as `g_key_file_get_string` returns it. An unknown escape keeps its backslash.
fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_group_is_read_with_its_escapes() {
        let text = "# comment\n[other]\nname=no\n[remmina]\nname = Web\\s01\nserver=192.0.2.1\n\
                    name[de]=Netz\nnotes=a\\nb\\\\c\\q\njunk line\nempty=\n";
        let group = read_group(text, "remmina").unwrap().unwrap();
        assert_eq!(group.get("name"), Some("Web 01"));
        assert_eq!(group.get("server"), Some("192.0.2.1"));
        assert_eq!(group.get("notes"), Some("a\nb\\c\\q"));
        assert_eq!(group.get("empty"), None);
        assert_eq!(group.unreadable, 1);
        assert!(read_group(text, "missing").unwrap().is_none());
    }

    #[test]
    fn a_later_key_wins() {
        let group = read_group("[g]\nk=1\nk=2\n", "g").unwrap().unwrap();
        assert_eq!(group.get("k"), Some("2"));
    }

    #[test]
    fn bounds_hold() {
        let many: String = (0..=MAX_KEYS).map(|i| format!("k{i}=v\n")).collect();
        assert_eq!(
            read_group(&format!("[g]\n{many}"), "g").unwrap_err(),
            FileProblem::TooBig
        );
        let long = format!("[g]\nk={}\n", "x".repeat(MAX_VALUE_BYTES + 1));
        assert_eq!(read_group(&long, "g").unwrap_err(), FileProblem::TooBig);
    }

    proptest! {
        #[test]
        fn any_text_is_read(text in "[\\[\\]a-z=\\\\#\n ]{0,120}") {
            let _ = read_group(&text, "a");
        }
    }
}
