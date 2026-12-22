//! The name rule (DESIGN "Names", ARCHITECTURE 3.1): a name is used once per folder, compared
//! after Unicode normalisation under full, locale-free case folding, and my-cm writes names in
//! NFC. Imports add " (2)", " (3)" and on to a name that is taken.
//!
//! Two names are the same when their **canonical caseless match** holds (Unicode 16.0, chapter
//! 3.13, D145): `NFD(fold(NFD(a))) == NFD(fold(NFD(b)))`, with `fold` the full case folding of
//! CaseFolding.txt (statuses C and F; never the Turkic T mappings, which depend on a language).
//! This is the DESIGN's "NFC forms equal under full case folding" made exact: folding can leave
//! text that is not normalised (U+0345 COMBINING GREEK YPOGEGRAMMENI folds to an iota that
//! reorders), so the standard decomposes before and after folding. The result is the same for
//! every computer and language: "Web", "WEB" and "web" are one name; "é" written as one code point
//! or as "e" and a combining accent is one name; "ﬁ" and "fi" are two (NFKC would join them).
//!
//! This lives here because no other crate compares names yet; it belongs in `crates/model`, next
//! to [`my_cm_model::Name`], once rename, move and copy follow the rule too (ROADMAP M2, "Names
//! once per folder"), and the table moves with it.

use std::collections::HashSet;

use my_cm_model::Name;
use unicode_normalization::UnicodeNormalization;

use crate::fold_table::FOLDS;

/// The Unicode version of the rule: of its case folding and of the normalisation it uses.
pub const UNICODE_VERSION: (u8, u8, u8) = crate::fold_table::UNICODE_VERSION;

/// The full case folding of one character: what it folds to, or `None` when it folds to itself.
fn fold_char(c: char) -> Option<&'static str> {
    FOLDS
        .binary_search_by(|(from, _)| from.cmp(&c))
        .ok()
        .and_then(|at| FOLDS.get(at))
        .map(|(_, to)| *to)
}

/// `text` under full case folding.
fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match fold_char(c) {
            Some(to) => out.push_str(to),
            None => out.push(c),
        }
    }
    out
}

/// The key two names are compared by: `NFD(fold(NFD(name)))`, Unicode's canonical caseless
/// match (module docs). Two names are the same exactly when their keys are equal.
#[must_use]
pub fn name_key(name: &str) -> String {
    let decomposed: String = name.nfd().collect();
    fold(&decomposed).nfd().collect()
}

/// Whether `a` and `b` are the same name under the rule.
#[must_use]
pub fn same_name(a: &str, b: &str) -> bool {
    name_key(a) == name_key(b)
}

/// `text` in NFC, the form my-cm writes names in.
#[must_use]
pub fn to_nfc(text: &str) -> String {
    text.nfc().collect()
}

/// The names taken in one folder, by their keys.
#[derive(Debug, Clone, Default)]
pub struct NameSet {
    keys: HashSet<String>,
}

impl NameSet {
    /// No names.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The names of a folder's items as they are, in any form.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut set = Self::new();
        for name in names {
            set.insert(name);
        }
        set
    }

    /// Whether `name` is taken.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.keys.contains(&name_key(name))
    }

    /// Takes `name`; `false` if it was taken already.
    pub fn insert(&mut self, name: &str) -> bool {
        self.keys.insert(name_key(name))
    }

    /// How many names are taken.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no name is taken.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// The highest suffix tried before giving up: a folder holds at most 100,000 items (the source
/// limit), so a free one is always found well before it.
const MAX_SUFFIX: u32 = 1_000_000;

/// `name` in NFC, or the first of "`name` (2)", "`name` (3)"… that is not taken in `taken`; the
/// chosen name is then taken. Returns the name and whether it differs from `name` by more than
/// its normalisation. A base too long for its suffix is cut at a character boundary (and its end
/// trimmed of white space), so the result always fits in [`Name::MAX_CHARS`].
///
/// `None` only when every suffix up to a million is taken, which a folder within the source
/// limits cannot reach.
#[must_use]
pub fn unique_name(name: &Name, taken: &mut NameSet) -> Option<(Name, bool)> {
    let nfc = to_nfc(name.as_str());
    if let Ok(normalised) = Name::new(nfc.clone())
        && taken.insert(normalised.as_str())
    {
        return Some((normalised, false));
    }
    for n in 2..=MAX_SUFFIX {
        let suffix = format!(" ({n})");
        let room = Name::MAX_CHARS.saturating_sub(suffix.chars().count());
        let base: String = nfc.chars().take(room).collect();
        let candidate = format!("{}{suffix}", base.trim_end());
        if let Ok(candidate) = Name::new(candidate)
            && taken.insert(candidate.as_str())
        {
            return Some((candidate, true));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn the_table_and_the_normaliser_agree() {
        // The folding table and the NFD must come from one Unicode version; when the
        // normaliser moves on, regenerate the table (tools/case_folding.py).
        assert_eq!(UNICODE_VERSION, unicode_normalization::UNICODE_VERSION);
        assert!(FOLDS.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn case_and_composition_do_not_make_another_name() {
        assert!(same_name("Web", "WEB"));
        assert!(same_name("web", "wEb"));
        assert!(same_name("caf\u{e9}", "cafe\u{301}"));
        assert!(same_name("CAF\u{c9}", "cafe\u{301}"));
        // Full folding: ß is ss, and so is the capital ẞ.
        assert!(same_name("Stra\u{df}e", "STRASSE"));
        assert!(same_name("\u{1e9e}", "ss"));
        // Greek final sigma folds like the other sigmas.
        assert!(same_name("\u{3a3}\u{39f}\u{3a3}", "\u{3c3}\u{3bf}\u{3c2}"));
        // The ypogegrammeni reorders after folding: why the rule decomposes twice.
        assert!(same_name("\u{1f80}", "\u{3b1}\u{313}\u{345}"));
        assert!(same_name("\u{1f88}", "\u{1f00}\u{3b9}"));
    }

    #[test]
    fn compatibility_forms_stay_apart() {
        // Full case folding joins a ligature with its letters (CaseFolding.txt: FB01; F;
        // 0066 0069), but nothing else NFKC would join.
        assert!(same_name("\u{fb01}le", "FILE"));
        assert!(!same_name("x\u{b2}", "x2"), "a superscript stays apart");
        assert!(!same_name("\u{ff37}eb", "Web"), "full-width W");
        assert!(!same_name("web-01", "web-02"));
        assert!(!same_name("web", "web "));
    }

    #[test]
    fn the_turkish_i_follows_the_default_folding() {
        // Default (not Turkic) folding: I is i, the dotted capital İ is i and a combining dot,
        // and the dotless ı folds to nothing else.
        assert!(same_name("ISTANBUL", "istanbul"));
        assert!(!same_name("\u{130}stanbul", "istanbul"));
        assert!(same_name("\u{130}stanbul", "i\u{307}stanbul"));
        assert!(!same_name("\u{131}zmir", "izmir"));
        assert!(!same_name("\u{131}zmir", "Izmir"));
    }

    #[test]
    fn a_taken_name_gets_the_next_number() {
        let mut taken = NameSet::from_names(["web-01", "Web-01 (2)"]);
        let name = Name::new("WEB-01").unwrap();
        let (chosen, renamed) = unique_name(&name, &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "WEB-01 (3)");
        assert!(renamed);
        let (chosen, renamed) = unique_name(&name, &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "WEB-01 (4)");
        assert!(renamed);
        let (chosen, renamed) = unique_name(&Name::new("db").unwrap(), &mut taken).unwrap();
        assert_eq!((chosen.as_str(), renamed), ("db", false));
    }

    #[test]
    fn names_are_written_in_nfc() {
        let mut taken = NameSet::new();
        let (chosen, renamed) =
            unique_name(&Name::new("cafe\u{301}").unwrap(), &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "caf\u{e9}");
        assert!(!renamed, "normalising is not a rename");
        let (chosen, renamed) = unique_name(&Name::new("caf\u{e9}").unwrap(), &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "caf\u{e9} (2)");
        assert!(renamed);
    }

    #[test]
    fn a_long_name_is_cut_to_make_room() {
        let long = "x".repeat(Name::MAX_CHARS - 5) + " yyyy";
        let name = Name::new(long.clone()).unwrap();
        let mut taken = NameSet::from_names([long.as_str()]);
        let (chosen, _) = unique_name(&name, &mut taken).unwrap();
        // 124 characters are left for the base: 123 x and a space, which is trimmed.
        assert_eq!(chosen.as_str().chars().count(), Name::MAX_CHARS - 1);
        assert!(
            chosen.as_str().ends_with("x (2)"),
            "the cut base is trimmed"
        );
    }

    proptest! {
        #[test]
        fn the_key_ignores_composition(text in "\\PC{0,24}") {
            let nfc: String = text.nfc().collect();
            let nfd: String = text.nfd().collect();
            prop_assert_eq!(name_key(&nfc), name_key(&nfd));
            prop_assert_eq!(name_key(&text), name_key(&nfc));
        }

        #[test]
        fn the_key_ignores_case_in_latin_text(text in "[a-zA-Z0-9\u{c0}-\u{ff} ._-]{0,24}") {
            // Upper and lower case are not always inverses of folding in general (uppercasing
            // U+0345 makes a starter of a combining mark), so the property is checked on Latin
            // text, where they are.
            prop_assert_eq!(name_key(&text.to_uppercase()), name_key(&text.to_lowercase()));
        }

        #[test]
        fn the_key_is_stable(text in "\\PC{0,24}") {
            let key = name_key(&text);
            prop_assert_eq!(name_key(&key), key.clone());
            let set = NameSet::from_names([text.as_str()]);
            prop_assert!(set.contains(&text));
            prop_assert!(set.contains(&to_nfc(&text)));
        }

        #[test]
        fn unique_names_never_collide(names in proptest::collection::vec("[a-zA-Z\u{e9}\u{c9} ]{1,6}", 1..40)) {
            let mut taken = NameSet::new();
            let mut chosen = Vec::new();
            for raw in names {
                let trimmed = raw.trim();
                let Ok(name) = Name::new(trimmed) else { continue };
                let (name, _) = unique_name(&name, &mut taken).unwrap();
                chosen.push(name);
            }
            for (i, a) in chosen.iter().enumerate() {
                for b in chosen.iter().skip(i + 1) {
                    prop_assert!(!same_name(a.as_str(), b.as_str()), "{a:?} and {b:?}");
                }
            }
        }
    }
}
