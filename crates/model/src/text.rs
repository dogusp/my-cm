//! Checked text: names, user names, credential names, notes and the other free-text fields.
//!
//! Every one of them may come from a shared source or an import, that is from someone else
//! (ARCHITECTURE section 10.2), and is shown as plain text (DESIGN principle 7). So each type here
//! refuses, at construction, what could make text read as something it is not or break a line it
//! is shown on, and lengths beyond a stated maximum:
//!
//! - control characters (escape, carriage return, NUL…, General Category Cc), and the line and
//!   paragraph separators U+2028 and U+2029;
//! - the characters that change the direction of text ("Trojan Source", CVE-2021-42574);
//! - every character that draws nothing: the whole of General Category Cf (zero-width space,
//!   word joiner, byte order mark, invisible operators, tags, the format controls of some
//!   scripts) and the whole of Default_Ignorable_Code_Point (soft hyphen, the combining grapheme
//!   joiner, the Hangul fillers, the Khmer inherent vowels, the Mongolian free variation
//!   selectors, the variation selectors), as of Unicode 16.
//!
//! A few of those are needed by real writing, and are allowed only where they do that, so they
//! can never be what tells two names apart:
//!
//! - the zero-width non-joiner and joiner (U+200C, U+200D) after a virama (RFC 5892, appendix
//!   A.1 and A.2: Indic conjuncts); the non-joiner also between a letter that joins to the
//!   following one and a letter that joins to the preceding one, with only transparent marks
//!   between (A.1, the joining types of Arabic, Persian, Syriac…); the joiner also between two
//!   Extended_Pictographic characters (emoji sequences such as a family), past the emoji
//!   modifiers and U+FE0F of the first;
//! - the text and emoji presentation selectors U+FE0E and U+FE0F after an emoji that is not
//!   ASCII, or after `#`, `*` or a digit that a combining keycap (U+20E3) follows;
//! - the ideographic variation selectors U+E0100 to U+E01EF after a CJK unified ideograph.
//!
//! The properties come from the Unicode Character Database, generated into `unicode_tables.rs`
//! by `crates/model/tools/unicode_tables.py`.
//!
//! A value of these types is therefore always valid; there is no unchecked way to make one.
//! [`is_plain_line`] and [`sanitize_line`] apply the same rule to text that is not a field (a
//! file name, a key name read from a file) before it is shown.

use std::fmt;

use crate::error::FieldProblem;
use crate::unicode_tables::{
    DEFAULT_IGNORABLE, EMOJI, EMOJI_MODIFIER, EXTENDED_PICTOGRAPHIC, FORMAT, JOINS_LEFT,
    JOINS_RIGHT, TRANSPARENT, UNIFIED_IDEOGRAPH, VIRAMA, contains,
};

/// Characters that change the direction of the text around them, or mark it: ALM, LRM, RLM, the
/// embeddings and overrides (LRE, RLE, PDF, LRO, RLO) and the isolates (LRI, RLI, FSI, PDI).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

const ZWNJ: char = '\u{200C}';
const ZWJ: char = '\u{200D}';
const TEXT_PRESENTATION: char = '\u{FE0E}';
const EMOJI_PRESENTATION: char = '\u{FE0F}';
const KEYCAP: char = '\u{20E3}';

/// Whether the joiner at `at` is where a script or an emoji sequence needs it (module docs).
fn joiner_allowed(chars: &[char], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| chars.get(i)).copied();
    if before.is_some_and(|b| contains(VIRAMA, b)) {
        return true;
    }
    let after = chars.get(at + 1).copied();
    match chars.get(at) {
        Some(&ZWNJ) => {
            let left = chars
                .get(..at)
                .unwrap_or_default()
                .iter()
                .rev()
                .find(|c| !contains(TRANSPARENT, **c));
            let right = chars
                .get(at + 1..)
                .unwrap_or_default()
                .iter()
                .find(|c| !contains(TRANSPARENT, **c));
            left.is_some_and(|c| contains(JOINS_LEFT, *c))
                && right.is_some_and(|c| contains(JOINS_RIGHT, *c))
        }
        Some(&ZWJ) => {
            let pictograph = chars
                .get(..at)
                .unwrap_or_default()
                .iter()
                .rev()
                .find(|c| **c != EMOJI_PRESENTATION && !contains(EMOJI_MODIFIER, **c));
            pictograph.is_some_and(|c| contains(EXTENDED_PICTOGRAPHIC, *c))
                && after.is_some_and(|c| contains(EXTENDED_PICTOGRAPHIC, c))
        }
        _ => false,
    }
}

/// Whether the presentation selector at `at` follows an emoji (module docs).
fn presentation_allowed(chars: &[char], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| chars.get(i)).copied();
    let after = chars.get(at + 1).copied();
    match before {
        Some(b) if !b.is_ascii() => contains(EMOJI, b),
        Some('#' | '*' | '0'..='9') => after == Some(KEYCAP),
        _ => false,
    }
}

/// What is wrong with the character at `at` in text shown on one line (or on several, with
/// `multiline`).
fn char_problem(chars: &[char], at: usize, multiline: bool) -> Option<FieldProblem> {
    let c = *chars.get(at)?;
    let allowed_control = multiline && matches!(c, '\n' | '\t');
    if (c.is_control() && !allowed_control) || matches!(c, '\u{2028}' | '\u{2029}') {
        return Some(FieldProblem::ControlCharacter);
    }
    if is_bidi_control(c) {
        return Some(FieldProblem::BidiControl);
    }
    let allowed = match c {
        ZWNJ | ZWJ => joiner_allowed(chars, at),
        TEXT_PRESENTATION | EMOJI_PRESENTATION => presentation_allowed(chars, at),
        '\u{E0100}'..='\u{E01EF}' => at
            .checked_sub(1)
            .and_then(|i| chars.get(i))
            .is_some_and(|b| contains(UNIFIED_IDEOGRAPH, *b)),
        _ => !contains(DEFAULT_IGNORABLE, c) && !contains(FORMAT, c),
    };
    (!allowed).then_some(FieldProblem::InvisibleCharacter)
}

/// The first problem of a character in `text`, with the rule of the one-line or multi-line text
/// types.
fn first_char_problem(text: &str, multiline: bool) -> Option<FieldProblem> {
    let chars: Vec<char> = text.chars().collect();
    (0..chars.len()).find_map(|at| char_problem(&chars, at, multiline))
}

/// Whether `text` holds only characters a one-line text field takes: no control characters, no
/// line separators, no direction controls, no invisible characters outside the places writing
/// needs them (the module's rule). Length and surrounding spaces are not checked.
pub fn is_plain_line(text: &str) -> bool {
    first_char_problem(text, false).is_none()
}

/// `text` made safe to show on one line: every character a one-line text field refuses becomes
/// U+FFFD REPLACEMENT CHARACTER, so a name read from a file can be shown without hiding or
/// faking anything.
pub fn sanitize_line(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    (0..chars.len())
        .map(|at| match char_problem(&chars, at, false) {
            Some(_) => '\u{FFFD}',
            None => chars.get(at).copied().unwrap_or('\u{FFFD}'),
        })
        .collect()
}

/// Whether free text looks like it holds a secret: a PEM block (`-----BEGIN … KEY-----`), a
/// password given to a command (`sshpass -p`, PuTTY's `-pw`, `--password`) or written as
/// `password=…`, `passwd=…`, `token=…`, `secret=…`, `apikey=…`. Used to warn, never to refuse:
/// notes and commands are the user's, and the words can be innocent; but whoever reads a shared
/// source reads them too.
pub fn looks_like_secret(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("-----begin ") {
        return true;
    }
    let words: Vec<&str> = lower.split_whitespace().collect();
    let option_with_value = words.windows(2).enumerate().any(|(at, pair)| match pair {
        [option, _] => {
            matches!(*option, "-pw" | "--password" | "--passwd")
                || (*option == "-p" && words.iter().take(at).any(|w| w.ends_with("sshpass")))
        }
        _ => false,
    });
    if option_with_value {
        return true;
    }
    let squashed: String = lower
        .chars()
        .filter(|c| !matches!(c, '_' | '-') && !c.is_whitespace())
        .collect();
    [
        "password=",
        "passwd=",
        "passphrase=",
        "token=",
        "secret=",
        "apikey=",
    ]
    .iter()
    .any(|pattern| squashed.contains(pattern))
}

/// How a field's text is checked.
#[derive(Clone, Copy)]
struct Rule {
    /// The most characters (Unicode scalar values) allowed.
    max_chars: usize,
    /// New lines and tabs allowed (notes only).
    multiline: bool,
    /// Whether spaces at the start or the end are refused.
    trimmed: bool,
}

impl Rule {
    const fn line(max_chars: usize) -> Self {
        Self {
            max_chars,
            multiline: false,
            trimmed: true,
        }
    }
}

fn check(text: &str, rule: Rule) -> Result<(), FieldProblem> {
    if text.is_empty() {
        return Err(FieldProblem::Empty);
    }
    if text.chars().nth(rule.max_chars).is_some() {
        return Err(FieldProblem::TooLong {
            max: rule.max_chars,
        });
    }
    if let Some(problem) = first_char_problem(text, rule.multiline) {
        return Err(problem);
    }
    if rule.trimmed
        && (text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace))
    {
        return Err(FieldProblem::SurroundingWhitespace);
    }
    Ok(())
}

macro_rules! text_type {
    ($(#[$doc:meta])* $name:ident, $rule:expr $(, extra = $extra:path)?) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// The most characters this field takes.
            pub const MAX_CHARS: usize = $rule.max_chars;

            /// Checks `text` and wraps it.
            pub fn new(text: impl Into<String>) -> Result<Self, FieldProblem> {
                let text = text.into();
                check(&text, $rule)?;
                $($extra(&text)?;)?
                Ok(Self(text))
            }

            /// The text.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The text, owned.
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.0, f)
            }
        }
    };
}

text_type!(
    /// The name of a connection or a folder, as the tree shows it: 1 to 128 characters on one
    /// line, no spaces at the ends.
    Name,
    Rule::line(128)
);

text_type!(
    /// A user name to sign in as: 1 to 256 characters on one line. It may hold `@` and `\`
    /// (`user@example.org`, `EXAMPLE\user`).
    ///
    /// It may not hold whitespace or any of `' ` " $ ; & < > | ( ) { }`, start with `-` or end
    /// with `\`. A user name is expanded into commands (`%u` and `%r` of a `ProxyCommand`, the
    /// `ssh_config` it is exported to), and a shared source could write one that is a command:
    /// this is the set OpenSSH 9.6 refuses in user names for the same reason (`valid_ruser` in
    /// `ssh.c`, CVE-2023-51385), with `$` and every whitespace added, since `$` expands in a shell
    /// and a space splits a word. A Windows account whose name has a space is typed when
    /// connecting instead of being saved.
    UserName,
    Rule::line(256),
    extra = check_user
);

text_type!(
    /// The **name** of a credential, never the credential: 1 to 128 characters on one line.
    ///
    /// A connection says which credential it signs in with by naming it (`team-deploy`); each
    /// user resolves the name in their own store (their vault, HashiCorp Vault / OpenBao, or a
    /// question at every connection). A shared source therefore holds no secret, and this type is
    /// the only way a connection refers to one (CLAUDE.md, "Credentials are referenced, not
    /// copied").
    CredentialName,
    Rule::line(128)
);

text_type!(
    /// The Windows domain of an RDP sign-in: 1 to 255 characters on one line.
    Domain,
    Rule::line(255)
);

text_type!(
    /// Free notes about a connection or a folder: 1 to 2,048 characters; new lines and tabs are
    /// allowed, other control characters are not.
    Notes,
    Rule {
        max_chars: 2048,
        multiline: true,
        trimmed: false
    }
);

text_type!(
    /// A short description of a tunnel ("The database, from here"): 1 to 80 characters on one
    /// line.
    Description,
    Rule::line(80)
);

text_type!(
    /// The HashiCorp Vault / OpenBao SSH role that signs a certificate (`ops`): 1 to 128 letters,
    /// digits, `.`, `_` or `-`, and not only dots. It becomes a segment of a URL path
    /// (`/v1/<mount>/sign/<role>`), so nothing that could leave that segment is allowed.
    VaultRole,
    Rule::line(128),
    extra = check_role
);

text_type!(
    /// The path of an SSH private key file the connection signs in with, as `IdentityFile` names
    /// it: absolute, or starting with `~/`, 1 to 1,024 characters on one line. my-cm keeps only
    /// the path; the key stays where it is and is read by the main process when it signs.
    ///
    /// A key path is a power ([`crate::Powers`]): a shared source could point it at any file of
    /// the user's. Whoever reads the file it names (M3) must therefore: use it only after the
    /// user approved the connection's powers; open it with `O_NONBLOCK | O_NOCTTY | O_CLOEXEC`
    /// (a FIFO or a device put there cannot block or take over a terminal); check with `fstat`
    /// on the open descriptor that it is a regular file; and read at most a bounded size (a
    /// private key file is a few KiB; 64 KiB is plenty), refusing anything larger. The bytes are
    /// a secret from then on.
    KeyPath,
    Rule::line(1024),
    extra = check_key_path
);

text_type!(
    /// An SSH `ProxyCommand` kept from an import: 1 to 1,024 characters on one line.
    ///
    /// It never runs because a file says so: whoever writes a shared source could put any command
    /// here. It runs only after the user approved this exact command for this connection on
    /// their own computer; that approval is local state, never written to a source
    /// (ARCHITECTURE section 10.3, [`crate::Powers`]).
    ///
    /// Whoever runs it (M3) must not let an expanded value become shell syntax, the hole of
    /// CVE-2023-51385: the command is split into words first and run without a shell, each
    /// `%h`, `%p`, `%r`/`%u` and `%%` token expanded inside its own word only (so a value can
    /// never add a word or an operator); or, where a shell is needed, every expanded value is
    /// refused if it holds a character a shell gives meaning to, as OpenSSH 9.6 and later do.
    /// The values are checked here too ([`crate::Host`] holds only letters, digits, `.`, `-`, `_`
    /// and `:`; [`UserName`] refuses shell characters), but the runner does not rely on it.
    ProxyCommand,
    Rule::line(1024)
);

fn check_user(text: &str) -> Result<(), FieldProblem> {
    let shell = |c: char| c.is_whitespace() || "'`\"$;&<>|(){}".contains(c);
    if text.starts_with('-') || text.ends_with('\\') || text.chars().any(shell) {
        return Err(FieldProblem::UnsafeUserName);
    }
    Ok(())
}

fn check_role(text: &str) -> Result<(), FieldProblem> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if !text.chars().all(allowed) || text.chars().all(|c| c == '.') {
        return Err(FieldProblem::InvalidCharacter {
            allowed: "letters, digits, dots, underscores and hyphens",
        });
    }
    Ok(())
}

fn check_key_path(text: &str) -> Result<(), FieldProblem> {
    if text.starts_with('/') || text.starts_with("~/") {
        Ok(())
    } else {
        Err(FieldProblem::NotAbsolutePath)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_are_accepted() {
        for text in [
            "web-01",
            "Home lab",
            "Ünlü sunucu",
            "数据库",
            "a",
            "deploy@example.org",
        ] {
            assert_eq!(
                Name::new(text).map(|n| n.into_string()),
                Ok(text.to_owned())
            );
        }
    }

    #[test]
    fn empty_and_too_long_are_refused() {
        assert_eq!(Name::new(""), Err(FieldProblem::Empty));
        assert!(Name::new("x".repeat(128)).is_ok());
        assert_eq!(
            Name::new("x".repeat(129)),
            Err(FieldProblem::TooLong { max: 128 })
        );
        // Characters, not bytes: 128 four-byte characters fit.
        assert!(Name::new("😀".repeat(128)).is_ok());
    }

    #[test]
    fn control_characters_are_refused() {
        for text in [
            "a\u{1b}[31mb",
            "a\nb",
            "a\rb",
            "a\tb",
            "a\0b",
            "a\u{7f}b",
            "a\u{9b}b",
            "a\u{2028}b",
        ] {
            assert_eq!(
                Name::new(text),
                Err(FieldProblem::ControlCharacter),
                "{text:?}"
            );
        }
    }

    #[test]
    fn direction_changing_characters_are_refused() {
        for c in ['\u{202E}', '\u{2066}', '\u{2069}', '\u{200F}', '\u{061C}'] {
            assert_eq!(
                Name::new(format!("prod{c}dev")),
                Err(FieldProblem::BidiControl)
            );
        }
    }

    #[test]
    fn invisible_formatting_characters_are_refused() {
        for c in [
            '\u{00AD}',  // soft hyphen
            '\u{200B}',  // zero-width space
            '\u{2060}',  // word joiner
            '\u{2063}',  // invisible separator
            '\u{FEFF}',  // byte order mark
            '\u{180E}',  // Mongolian vowel separator
            '\u{E0041}', // tag latin capital letter A
            '\u{E0001}', // language tag
            '\u{3164}',  // Hangul filler
            '\u{115F}',  // Hangul choseong filler
            '\u{FFA0}',  // halfwidth Hangul filler
            '\u{FFF9}',  // interlinear annotation anchor
            '\u{1D173}', // musical symbol begin beam
        ] {
            assert_eq!(
                Name::new(format!("prod{c}dev")),
                Err(FieldProblem::InvisibleCharacter),
                "{c:?}"
            );
            assert_eq!(
                Notes::new(format!("prod{c}dev")),
                Err(FieldProblem::InvisibleCharacter),
                "{c:?}"
            );
        }
        // Every text type has the rule.
        assert_eq!(
            ProxyCommand::new("ssh -W %h:%p\u{200B} jump"),
            Err(FieldProblem::InvisibleCharacter)
        );
        assert_eq!(
            KeyPath::new("~/.ssh/id\u{2060}"),
            Err(FieldProblem::InvisibleCharacter)
        );
    }

    #[test]
    fn joiners_and_selectors_are_kept_only_where_writing_needs_them() {
        for text in [
            // Persian: the non-joiner between a dual-joining and a right-joining letter.
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            // The same with a transparent mark (a fatha) before it.
            "\u{6CC}\u{64E}\u{200C}\u{62E}",
            // Devanagari: the joiner and the non-joiner after a virama.
            "\u{915}\u{94D}\u{200D}\u{937}",
            "\u{915}\u{94D}\u{200C}\u{937}",
            // Emoji: a family, a modifier and a presentation selector inside a sequence.
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
            "\u{1F468}\u{1F3FD}\u{200D}\u{1F9B0}",
            "\u{2764}\u{FE0F}\u{200D}\u{1F525}",
            "\u{2764}\u{FE0F}",
            "\u{2764}\u{FE0E}",
            "1\u{FE0F}\u{20E3}",
            // An ideographic variation sequence.
            "\u{845B}\u{E0100}",
        ] {
            assert!(Name::new(text).is_ok(), "{text:?}");
        }
        // The look-alike pairs of the review: the second of each must be refused.
        for text in [
            "\u{43F}\u{440}\u{200C}\u{43E}\u{434}",
            "\u{6570}\u{636E}\u{200C}\u{5E93}",
            "\u{FC}\u{200C}n\u{FC}",
            "prod\u{FE0F}",
            "prod\u{FE00}",
            "pro\u{34F}d",
            "prod\u{180B}",
            "prod\u{E0100}",
            "prod\u{17B4}",
            "prod\u{200C}dev",
            "prod\u{200D}dev",
            "\u{200D}\u{1F468}",
            "\u{1F468}\u{200D}",
            "\u{1F468}\u{200D}\u{200D}\u{1F469}",
            "\u{1F468}\u{200D} \u{1F469}",
            "1\u{FE0F}",
            "\u{FE0F}",
            "\u{845B}\u{E0100}\u{E0100}",
        ] {
            assert_eq!(
                Name::new(text),
                Err(FieldProblem::InvisibleCharacter),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_tables_say_what_unicode_says() {
        use crate::unicode_tables::*;
        for (table, inside, outside) in [
            (DEFAULT_IGNORABLE, '\u{180B}', 'a'),
            (FORMAT, '\u{200B}', 'b'),
            (VIRAMA, '\u{94D}', '\u{915}'),
            (JOINS_LEFT, '\u{6CC}', '\u{627}'),
            (JOINS_RIGHT, '\u{627}', 'a'),
            (TRANSPARENT, '\u{64E}', '\u{6CC}'),
            (EXTENDED_PICTOGRAPHIC, '\u{1F468}', '1'),
            (EMOJI, '\u{2764}', 'a'),
            (EMOJI_MODIFIER, '\u{1F3FD}', '\u{1F468}'),
            (UNIFIED_IDEOGRAPH, '\u{845B}', '\u{3042}'),
        ] {
            assert!(contains(table, inside), "{inside:?}");
            assert!(!contains(table, outside), "{outside:?}");
            assert!(
                table.windows(2).all(|w| w[0].1 < w[1].0),
                "sorted and apart"
            );
        }
    }

    #[test]
    fn lines_are_sanitized_for_showing() {
        assert!(is_plain_line("web-01.toml"));
        assert!(!is_plain_line("a\u{200B}b"));
        assert_eq!(
            sanitize_line("\u{202e}evil\n\u{1b}[2Jx\u{200B}"),
            "\u{FFFD}evil\u{FFFD}\u{FFFD}[2Jx\u{FFFD}"
        );
        assert_eq!(sanitize_line("api\0token"), "api\u{FFFD}token");
        // One character in, one out: what is kept stays where it was.
        assert_eq!(sanitize_line("Ünlü 数据库"), "Ünlü 数据库");
    }

    #[test]
    fn secrets_in_free_text_are_noticed() {
        for text in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----",
            "plink -pw hunter2 example.org",
            "sshpass -p hunter2 ssh example.org",
            "/usr/bin/sshpass -p hunter2 ssh -W %h:%p jump",
            "tool --password hunter2",
            "tool --password=hunter2",
            "db_password = hunter2",
            "Password=hunter2",
            "api-key=abc",
            "TOKEN=abc",
        ] {
            assert!(looks_like_secret(text), "{text:?}");
        }
        for text in [
            "ssh -W %h:%p jump.example.org",
            "The password is in the team vault, entry team-deploy.",
            "nc -p 22 example.org 22",
            "Nginx front end",
        ] {
            assert!(!looks_like_secret(text), "{text:?}");
        }
    }

    #[test]
    fn surrounding_spaces_are_refused_but_inner_spaces_kept() {
        assert_eq!(Name::new(" web"), Err(FieldProblem::SurroundingWhitespace));
        assert_eq!(
            Name::new("web\u{a0}"),
            Err(FieldProblem::SurroundingWhitespace)
        );
        assert!(Name::new("web 01").is_ok());
    }

    #[test]
    fn notes_take_new_lines_and_tabs_only() {
        assert!(Notes::new("Nginx front end\n\tmoved in May\n").is_ok());
        assert_eq!(Notes::new("a\rb"), Err(FieldProblem::ControlCharacter));
        assert_eq!(Notes::new("a\u{1b}b"), Err(FieldProblem::ControlCharacter));
        assert_eq!(
            Notes::new("x".repeat(2049)),
            Err(FieldProblem::TooLong { max: 2048 })
        );
    }

    #[test]
    fn user_names_cannot_become_shell_syntax() {
        for good in ["deploy", "user@example.org", "EXAMPLE\\user", "a-b.c_d+e"] {
            assert!(UserName::new(good).is_ok(), "{good}");
        }
        for bad in [
            "a b",
            "a\u{a0}b",
            "-oProxyCommand=x",
            "user\\",
            "x;id",
            "x`id`",
            "x$(id)",
            "$HOME",
            "a|b",
            "a&b",
            "a<b",
            "a>b",
            "a'b",
            "a\"b",
            "a{b}",
        ] {
            assert_eq!(
                UserName::new(bad),
                Err(FieldProblem::UnsafeUserName),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn vault_roles_stay_one_url_segment() {
        assert!(VaultRole::new("ops").is_ok());
        assert!(VaultRole::new("ops.read_only-2").is_ok());
        for text in ["..", ".", "ops/../root", "ops?x=1", "ops role", "ops%2f"] {
            assert!(
                matches!(
                    VaultRole::new(text),
                    Err(FieldProblem::InvalidCharacter { .. })
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn key_paths_are_absolute_or_home_relative() {
        assert!(KeyPath::new("~/.ssh/id_ed25519").is_ok());
        assert!(KeyPath::new("/home/user/.ssh/id_ed25519").is_ok());
        assert_eq!(
            KeyPath::new("id_ed25519"),
            Err(FieldProblem::NotAbsolutePath)
        );
        assert_eq!(
            KeyPath::new("~user/.ssh/id"),
            Err(FieldProblem::NotAbsolutePath)
        );
    }

    #[test]
    fn debug_and_display_show_the_text_plainly() {
        let name = CredentialName::new("team-deploy").unwrap();
        assert_eq!(name.to_string(), "team-deploy");
        assert_eq!(format!("{name:?}"), "\"team-deploy\"");
    }
}
