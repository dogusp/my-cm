//! Text a server wrote, made safe to show: bounded, with control and direction-changing
//! characters made visible (the `untrusted-remote` skill: server text is shown plain).

use std::fmt;

/// The most messages kept from one error response.
pub const MAX_SERVER_MESSAGES: usize = 4;
/// The most characters kept from one message; longer ones end in `…`.
pub const MAX_SERVER_MESSAGE_CHARS: usize = 256;

/// Messages from Vault's `errors` list or warnings, kept for Show log.
///
/// At most [`MAX_SERVER_MESSAGES`] messages of at most [`MAX_SERVER_MESSAGE_CHARS`] characters
/// each; control characters (C0, C1, DEL), line and paragraph separators and the bidirectional
/// formatting characters are written as `\u{…}` escapes, so a message can neither move the
/// cursor of a terminal, nor reorder what is shown around it, nor pretend to be several lines.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ServerText {
    messages: Vec<String>,
    omitted: usize,
}

impl ServerText {
    /// Keeps the first messages of `messages`, bounded and escaped.
    pub(crate) fn from_messages<'a>(messages: impl IntoIterator<Item = &'a str>) -> Self {
        let mut text = Self::default();
        for message in messages {
            if text.messages.len() < MAX_SERVER_MESSAGES {
                text.messages.push(escape_bounded(message));
            } else {
                text.omitted = text.omitted.saturating_add(1);
            }
        }
        text
    }

    /// One message of the library's own: a value the server sent that is shown, such as the
    /// host a redirect named.
    pub(crate) fn single(message: &str) -> Self {
        Self::from_messages([message])
    }

    /// The messages, already escaped.
    #[must_use]
    pub fn messages(&self) -> &[String] {
        &self.messages
    }

    /// How many more messages the server sent than were kept.
    #[must_use]
    pub fn omitted(&self) -> usize {
        self.omitted
    }

    /// Whether the server said nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

impl fmt::Display for ServerText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, message) in self.messages.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            f.write_str(message)?;
        }
        if self.omitted > 0 {
            write!(f, " (and {} more)", self.omitted)?;
        }
        Ok(())
    }
}

impl fmt::Debug for ServerText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerText({self})")
    }
}

/// Whether `c` is written as an escape: it controls a terminal, breaks a line or changes the
/// direction of the text around it.
pub(crate) fn must_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}'
                | '\u{200E}' | '\u{200F}' | '\u{061C}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn escape_bounded(message: &str) -> String {
    let mut out = String::new();
    for (count, c) in message.chars().enumerate() {
        if count == MAX_SERVER_MESSAGE_CHARS {
            out.push('…');
            break;
        }
        push_escaped(&mut out, c);
    }
    out
}

/// `text` with the characters of [`must_escape`] written as `\u{…}` escapes, whole: for names
/// and values a server sent that the caller already bounded (field names, custom metadata, a
/// certificate's key id and options), which are shown but also compared.
pub(crate) fn escape(text: &str) -> String {
    if !text.chars().any(must_escape) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        push_escaped(&mut out, c);
    }
    out
}

fn push_escaped(out: &mut String, c: char) {
    if must_escape(c) {
        out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
    } else {
        out.push(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn controls_and_direction_marks_are_visible() {
        let text = ServerText::single("a\x1b[31mred\r\nb\u{202e}c\u{2066}\u{9b}");
        assert_eq!(
            text.messages()[0],
            "a\\u{1b}[31mred\\u{d}\\u{a}b\\u{202e}c\\u{2066}\\u{9b}"
        );
    }

    #[test]
    fn messages_are_bounded() {
        let long = "x".repeat(10_000);
        let many: Vec<&str> = std::iter::repeat_n(long.as_str(), 10).collect();
        let text = ServerText::from_messages(many);
        assert_eq!(text.messages().len(), MAX_SERVER_MESSAGES);
        assert_eq!(
            text.messages()[0].chars().count(),
            MAX_SERVER_MESSAGE_CHARS + 1
        );
        assert!(text.to_string().ends_with("(and 6 more)"));
        assert_eq!(text.omitted(), 6);
    }

    #[test]
    fn names_are_escaped_whole() {
        assert_eq!(escape("password"), "password");
        let long = format!("{}\u{202e}", "x".repeat(1000));
        assert_eq!(escape(&long), format!("{}\\u{{202e}}", "x".repeat(1000)));
    }

    proptest! {
        #[test]
        fn escaped_names_hold_nothing_dangerous(name in any::<String>()) {
            prop_assert!(!escape(&name).chars().any(must_escape));
        }

        #[test]
        fn nothing_dangerous_survives(message in any::<String>()) {
            let text = ServerText::single(&message);
            let shown = text.to_string();
            prop_assert!(!shown.chars().any(must_escape));
            prop_assert!(shown.chars().count() <= MAX_SERVER_MESSAGE_CHARS * 12 + 1);
        }
    }
}
