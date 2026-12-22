//! The characters the vault's text fields may hold (docs/VAULT-FORMAT.md, "Limits").
//!
//! Entry names, user names, approved hosts and the other text fields are shown in the interface
//! as plain text, and a name may have been typed by someone else (an import, a shared source
//! asking for it). Two rules apply, one for writing and one for reading:
//!
//! - **Writing** (adding, renaming, approving a host, changing notes) uses the connection
//!   model's rule for one-line text, [`my_cm_model::is_plain_line`] (ARCHITECTURE section 10.2):
//!   no control characters, no direction controls ("Trojan Source", CVE-2021-42574), no
//!   character that draws nothing (General Category Cf, Default_Ignorable_Code_Point) except where
//!   real writing needs it. An entry name is therefore exactly a valid
//!   [`my_cm_model::CredentialName`], the type a connection names its credential with. Notes are
//!   checked line by line, with tabs allowed.
//! - **Reading** a file applies only the part of that rule that is fixed forever, which format
//!   version 1 states: no control characters (except a line break and a tab in the notes), no
//!   line or paragraph separator, no direction control. The invisible characters follow the
//!   Unicode version the model is built with; a vault written under an older one must still open,
//!   so they are not checked again when reading. A file can only have been written by my-cm
//!   (the contents are authenticated with the vault key), so nothing else reaches the reader.

/// What is wrong with a character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CharProblem {
    /// A control character or a line or paragraph separator.
    Control,
    /// A direction control, or (when writing) a character that draws nothing.
    Invisible,
}

/// Which rule a check applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The model's whole rule, for text being written.
    Write,
    /// Format version 1's fixed rule, for text read from a file.
    Read,
}

/// Direction controls: ALM, LRM, RLM, the embeddings and overrides, the isolates.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// The fixed rule of format version 1.
fn fixed_problem(text: &str, multi_line: bool) -> Option<CharProblem> {
    text.chars().find_map(|c| {
        let allowed_control = multi_line && matches!(c, '\n' | '\t');
        if (c.is_control() && !allowed_control) || matches!(c, '\u{2028}' | '\u{2029}') {
            Some(CharProblem::Control)
        } else if is_bidi_control(c) {
            Some(CharProblem::Invisible)
        } else {
            None
        }
    })
}

/// The first problem of a character in `text` under `rule`; `multi_line` allows line breaks and
/// tabs.
pub(crate) fn first_problem(text: &str, multi_line: bool, rule: Rule) -> Option<CharProblem> {
    if let Some(problem) = fixed_problem(text, multi_line) {
        return Some(problem);
    }
    if rule == Rule::Read {
        return None;
    }
    // A line break or a tab is never what makes an invisible character needed, so the lines
    // and the stretches between tabs are checked on their own.
    let plain = if multi_line {
        text.split(['\n', '\t']).all(my_cm_model::is_plain_line)
    } else {
        my_cm_model::is_plain_line(text)
    };
    (!plain).then_some(CharProblem::Invisible)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Every character a rule could treat differently: the first four planes, where every
    /// assigned character outside private use is, and the tags and variation selectors of
    /// plane 14. Planes 4 to 13 hold no assigned character and 15 and 16 are private use; no
    /// format, ignorable, control or direction character lies there (Unicode 16).
    pub(crate) fn interesting_chars() -> impl Iterator<Item = char> {
        (0..=0x3_FFFFu32)
            .chain(0xE_0000..=0xE_0FFF)
            .filter_map(char::from_u32)
    }

    #[test]
    fn writing_refuses_what_hides_or_fakes_text() {
        let line = |text: &str| first_problem(text, false, Rule::Write);
        assert_eq!(line("team-deploy"), None);
        assert_eq!(line("caf\u{e9} \u{6e2c}\u{8a66}"), None);
        assert_eq!(line("a\u{7}"), Some(CharProblem::Control));
        assert_eq!(line("a\nb"), Some(CharProblem::Control));
        assert_eq!(line("a\u{2028}b"), Some(CharProblem::Control));
        // Trojan Source: an override that makes the name read as something else.
        assert_eq!(line("prod\u{202E}nimda"), Some(CharProblem::Invisible));
        assert_eq!(line("pro\u{200B}d"), Some(CharProblem::Invisible));
        assert_eq!(line("\u{FEFF}prod"), Some(CharProblem::Invisible));
        assert_eq!(line("tag\u{E0041}"), Some(CharProblem::Invisible));
        assert_eq!(line("pro\u{34F}d"), Some(CharProblem::Invisible));
        // Where writing needs a joiner, it is allowed: an emoji sequence.
        assert_eq!(line("\u{1F469}\u{200D}\u{1F4BB}"), None);
        assert_eq!(line("a\u{200D}b"), Some(CharProblem::Invisible));

        let notes = |text: &str| first_problem(text, true, Rule::Write);
        assert_eq!(notes("line\nline\twith a tab"), None);
        assert_eq!(notes("one\r\ntwo"), Some(CharProblem::Control));
        assert_eq!(notes("see\n\u{2066}this"), Some(CharProblem::Invisible));
        assert_eq!(notes("ok\n\u{200B}"), Some(CharProblem::Invisible));
    }

    #[test]
    fn reading_applies_only_the_fixed_rule() {
        let read = |text: &str| first_problem(text, false, Rule::Read);
        assert_eq!(read("a\u{7}"), Some(CharProblem::Control));
        assert_eq!(read("a\u{2029}"), Some(CharProblem::Control));
        assert_eq!(read("prod\u{202E}x"), Some(CharProblem::Invisible));
        // Invisible characters depend on the Unicode version: a file keeps opening.
        assert_eq!(read("pro\u{200B}d"), None);
        assert_eq!(read("pro\u{34F}d"), None);
        assert_eq!(first_problem("a\n\tb", true, Rule::Read), None);
    }

    /// Splitting the notes at line breaks and tabs gives the model's own answer for its notes
    /// (`Notes`, which allows both), for every character next to a break or a tab.
    #[test]
    fn notes_agree_with_the_model() {
        for c in crate::text::tests::interesting_chars() {
            for text in [
                format!("\u{e9}{c}\n\u{e9}"),
                format!("\u{e9}\t{c}\u{e9}"),
                format!("{c}\t"),
            ] {
                assert_eq!(
                    first_problem(&text, true, Rule::Write).is_none(),
                    my_cm_model::Notes::new(text.as_str()).is_ok(),
                    "U+{:04X} in {text:?}",
                    u32::from(c)
                );
            }
        }
    }
}
