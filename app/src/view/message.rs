//! The in-window message at the bottom of the window (DESIGN principle 8, `deleted.png`): one at
//! a time, with Undo where something can be undone, gone after [`MESSAGE_TIME`].
//!
//! Decided 2026-12-22 (DESIGN "Messages"): the countdown stops while the pointer is over the
//! message or the keyboard focus is in it, and starts again from the full time when both leave,
//! so nobody loses Undo while reaching for it (WCAG 2.2.1, timing adjustable). A message that says
//! something failed stays until it is closed or another replaces it: a failure must not go
//! unread. A new message replaces the one shown. Deletes in a row join one message whose Undo
//! brings them all back, so pressing Delete twice never makes the first delete final (decided
//! 2026-12-22). A message that says something failed, or that something was deleted, also takes
//! over any Undo still offered and says so ("Undo also brings back web-01."), so no failure can
//! silently make an earlier delete final; only a plain notice (an address copied) ends an Undo
//! still offered, as it did.

use std::time::Duration;

/// How long a message stays (DESIGN principle 8: "for 8 seconds").
pub const MESSAGE_TIME: Duration = Duration::from_secs(8);

/// Something that can be undone, as the library numbers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ticket {
    /// The source it happened in.
    pub source: usize,
    /// Its number there.
    pub number: u64,
}

/// `name` set apart from the text around it for bidirectional text (Unicode's first-strong
/// isolate, U+2068, and pop directional isolate, U+2069): a name from a shared source, written
/// in a right-to-left script or holding direction marks, cannot reorder the words of the message
/// it is quoted in (DESIGN principle 7).
#[must_use]
pub fn isolate(name: &str) -> String {
    format!("\u{2068}{name}\u{2069}")
}

/// What a message is about, for joining the next one with it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// Anything else.
    #[default]
    Other,
    /// Items were deleted; their names, in order.
    Deleted(Vec<String>),
    /// Undo could not bring these back yet; their names.
    UndoFailed(Vec<String>),
}

/// One message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// What it says (plain text; it may quote a name from a shared source).
    pub text: String,
    /// What Undo undoes (it is offered when this is not empty).
    pub undo: Vec<Ticket>,
    /// Whether it says that something failed.
    pub failure: bool,
    /// What it is about.
    pub kind: Kind,
    /// The names of what Undo also brings back, taken over from the message before.
    pub carried: Vec<String>,
}

impl Message {
    /// A message that is not about deleted items.
    #[must_use]
    pub fn plain(text: String, failure: bool) -> Self {
        Self {
            text,
            undo: Vec::new(),
            failure,
            kind: Kind::Other,
            carried: Vec::new(),
        }
    }
}

/// A countdown to start: when it ends, [`Messages::expired`] is called with its generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Countdown {
    /// Which countdown this is; an older one that ends is ignored.
    pub generation: u64,
    /// How long it runs.
    pub after: Duration,
}

/// What a change of the message asks the caller to do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Make these final: their Undo is no longer offered.
    pub finish: Vec<Ticket>,
    /// Start this countdown.
    pub countdown: Option<Countdown>,
}

/// The message shown, if any, and its countdown.
#[derive(Clone, Debug, Default)]
pub struct Messages {
    shown: Option<Message>,
    generation: u64,
    held: bool,
}

impl Messages {
    /// No message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The message shown.
    #[must_use]
    pub fn shown(&self) -> Option<&Message> {
        self.shown.as_ref()
    }

    /// Shows `message` in place of any other. A failure takes over the Undo of the message it
    /// replaces; a plain notice makes it final.
    pub fn show(&mut self, mut message: Message) -> Effects {
        let carry = message.failure || message.kind != Kind::Other;
        let mut finish = Vec::new();
        if let Some(old) = self.shown.take()
            && !old.undo.is_empty()
        {
            if carry {
                let mut carried = old.carried;
                if let Kind::Deleted(names) | Kind::UndoFailed(names) = old.kind {
                    carried.extend(names);
                }
                let mut undo = old.undo;
                undo.append(&mut message.undo);
                message.undo = undo;
                message.carried.splice(0..0, carried);
                message.text = with_carried(message.text, &message.carried);
            } else {
                finish = old.undo;
            }
        }
        let failure = message.failure;
        self.shown = Some(message);
        Effects {
            finish,
            countdown: if failure { self.stop() } else { self.restart() },
        }
    }

    /// An item was deleted, with `ticket` to undo it. Deletes in a row are one message with one
    /// Undo for all of them ("3 items were deleted."), so a second Delete never makes the first
    /// one final; the time starts again.
    pub fn deleted(&mut self, name: &str, ticket: Ticket) -> Effects {
        if let Some(shown) = self.shown.as_mut()
            && let Kind::Deleted(names) = &mut shown.kind
        {
            names.push(name.to_owned());
            shown.undo.push(ticket);
            shown.text = with_carried(deleted_text(names), &shown.carried);
            return Effects {
                finish: Vec::new(),
                countdown: self.restart(),
            };
        }
        let names = vec![name.to_owned()];
        self.show(Message {
            text: deleted_text(&names),
            undo: vec![ticket],
            failure: false,
            kind: Kind::Deleted(names),
            carried: Vec::new(),
        })
    }

    /// Undo could not bring an item back yet: the message says so and keeps Undo offered for it
    /// (Undo tries again). Several such answers in a row are one message.
    pub fn undo_failed(&mut self, name: &str, reason: &str, ticket: Ticket) -> Effects {
        if let Some(shown) = self.shown.as_mut()
            && let Kind::UndoFailed(names) = &mut shown.kind
        {
            names.push(name.to_owned());
            shown.undo.push(ticket);
            shown.text = with_carried(undo_failed_text(names, reason), &shown.carried);
            return Effects::default();
        }
        let names = vec![name.to_owned()];
        self.show(Message {
            text: undo_failed_text(&names, reason),
            undo: vec![ticket],
            failure: true,
            kind: Kind::UndoFailed(names),
            carried: Vec::new(),
        })
    }

    /// The pointer or the keyboard focus came into the message (`true`) or left it (`false`).
    pub fn hold(&mut self, held: bool) -> Effects {
        if held == self.held {
            return Effects::default();
        }
        self.held = held;
        let lasting = self.shown.as_ref().is_some_and(|m| !m.failure);
        Effects {
            finish: Vec::new(),
            countdown: if held || !lasting {
                self.stop()
            } else {
                self.restart()
            },
        }
    }

    /// A countdown ended. If it is the current one, the message goes, and what its Undo would
    /// have undone is made final.
    pub fn expired(&mut self, generation: u64) -> Effects {
        if generation != self.generation || self.held {
            return Effects::default();
        }
        Effects {
            finish: self.shown.take().map(|m| m.undo).unwrap_or_default(),
            countdown: None,
        }
    }

    /// The message's close button: it goes, and its Undo is no longer offered.
    pub fn dismiss(&mut self) -> Effects {
        self.stop();
        Effects {
            finish: self.shown.take().map(|m| m.undo).unwrap_or_default(),
            countdown: None,
        }
    }

    /// Undo (its button, or Ctrl+Z in the list): returns what to undo, newest first (a folder
    /// deleted after an item in it comes back before the item); the message goes.
    pub fn take_undo(&mut self) -> Vec<Ticket> {
        if self.shown.as_ref().is_none_or(|m| m.undo.is_empty()) {
            return Vec::new();
        }
        self.stop();
        let mut undo = self.shown.take().map(|m| m.undo).unwrap_or_default();
        undo.reverse();
        undo
    }

    /// The countdown for the message shown, from the full time, unless it is held.
    fn restart(&mut self) -> Option<Countdown> {
        self.generation = self.generation.wrapping_add(1);
        (!self.held).then_some(Countdown {
            generation: self.generation,
            after: MESSAGE_TIME,
        })
    }

    /// No countdown runs: any that ends is ignored.
    fn stop(&mut self) -> Option<Countdown> {
        self.generation = self.generation.wrapping_add(1);
        None
    }
}

fn deleted_text(names: &[String]) -> String {
    match names {
        [one] => format!("{} was deleted.", isolate(one)),
        many => format!("{} items were deleted.", many.len()),
    }
}

/// `text`, and what Undo also brings back.
fn with_carried(text: String, carried: &[String]) -> String {
    match carried {
        [] => text,
        [one] => format!("{text} Undo also brings back {}.", isolate(one)),
        many => format!("{text} Undo also brings back {} other items.", many.len()),
    }
}

fn undo_failed_text(names: &[String], reason: &str) -> String {
    let what = match names {
        [one] => isolate(one),
        many => format!("{} items", many.len()),
    };
    format!("{what} could not be brought back: {reason} Try again with Undo.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(number: u64) -> Ticket {
        Ticket { source: 0, number }
    }

    #[test]
    fn a_message_goes_after_its_time_and_its_undo_is_made_final() {
        let mut messages = Messages::new();
        let effects = messages.deleted("web-02", ticket(1));
        let countdown = effects.countdown.unwrap();
        assert_eq!(countdown.after, MESSAGE_TIME);
        assert!(effects.finish.is_empty());
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}web-02\u{2069} was deleted."
        );
        let effects = messages.expired(countdown.generation);
        assert_eq!(effects.finish, [ticket(1)]);
        assert!(messages.shown().is_none());
    }

    #[test]
    fn holding_it_stops_the_countdown_and_leaving_it_starts_it_again() {
        let mut messages = Messages::new();
        let first = messages.deleted("web-02", ticket(1)).countdown.unwrap();
        assert_eq!(messages.hold(true).countdown, None);
        assert_eq!(messages.expired(first.generation), Effects::default());
        assert!(messages.shown().is_some());
        let again = messages.hold(false).countdown.unwrap();
        assert_ne!(again.generation, first.generation);
        assert_eq!(again.after, MESSAGE_TIME);
        assert_eq!(messages.expired(first.generation), Effects::default());
        assert!(!messages.expired(again.generation).finish.is_empty());
    }

    #[test]
    fn deletes_in_a_row_are_one_message_with_one_undo() {
        let mut messages = Messages::new();
        let first = messages.deleted("web-01", ticket(1)).countdown.unwrap();
        let effects = messages.deleted("web-02", ticket(2));
        assert!(
            effects.finish.is_empty(),
            "the first delete is not made final"
        );
        let second = effects.countdown.unwrap();
        assert_ne!(first.generation, second.generation, "the time starts again");
        messages.deleted("web-03", ticket(3));
        assert_eq!(messages.shown().unwrap().text, "3 items were deleted.");
        assert_eq!(
            messages.take_undo(),
            [ticket(3), ticket(2), ticket(1)],
            "newest first"
        );
        assert!(messages.shown().is_none());
        assert!(messages.take_undo().is_empty());
    }

    #[test]
    fn another_message_makes_the_deletes_final() {
        let mut messages = Messages::new();
        messages.deleted("web-01", ticket(1));
        messages.deleted("web-02", ticket(2));
        let effects = messages.show(Message::plain("The address was copied.".to_owned(), false));
        assert_eq!(effects.finish, [ticket(1), ticket(2)]);
        // A delete after it starts a new message.
        messages.deleted("web-03", ticket(3));
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}web-03\u{2069} was deleted."
        );
    }

    #[test]
    fn a_failed_undo_stays_and_keeps_undo_offered() {
        let mut messages = Messages::new();
        messages.deleted("web-01", ticket(1));
        assert_eq!(messages.take_undo(), [ticket(1)]);
        let effects = messages.undo_failed("web-01", "The folder is not there.", ticket(1));
        assert_eq!(
            effects.countdown, None,
            "a failure stays until it is closed"
        );
        let shown = messages.shown().unwrap();
        assert!(shown.failure);
        assert_eq!(shown.undo, [ticket(1)]);
        assert_eq!(
            shown.text,
            "\u{2068}web-01\u{2069} could not be brought back: The folder is not there. Try \
             again with Undo."
        );
        messages.undo_failed("web-02", "The folder is not there.", ticket(2));
        assert_eq!(messages.take_undo(), [ticket(2), ticket(1)]);
    }

    /// A failure never makes a delete still offered for Undo final: it takes the Undo over,
    /// says so, and stays until it is closed; a delete after it joins them all.
    #[test]
    fn a_failure_keeps_the_undo_of_the_deletes_before_it() {
        let mut messages = Messages::new();
        messages.deleted("web-01", ticket(1));
        let effects = messages.show(Message::plain(
            "\u{2068}Web\u{2069} was not deleted: it changed meanwhile.".to_owned(),
            true,
        ));
        assert!(effects.finish.is_empty());
        assert_eq!(effects.countdown, None);
        let shown = messages.shown().unwrap();
        assert_eq!(shown.undo, [ticket(1)]);
        assert_eq!(
            shown.text,
            "\u{2068}Web\u{2069} was not deleted: it changed meanwhile. Undo also brings back \
             \u{2068}web-01\u{2069}."
        );
        let effects = messages.deleted("Web", ticket(2));
        assert!(effects.finish.is_empty());
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}Web\u{2069} was deleted. Undo also brings back \u{2068}web-01\u{2069}."
        );
        messages.deleted("db-01", ticket(3));
        assert_eq!(
            messages.shown().unwrap().text,
            "2 items were deleted. Undo also brings back \u{2068}web-01\u{2069}."
        );
        // A failed Undo takes the rest over too.
        messages.show(Message::plain("Something failed.".to_owned(), true));
        messages.undo_failed("x", "The source is offline.", ticket(4));
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}x\u{2069} could not be brought back: The source is offline. Try again \
             with Undo. Undo also brings back 3 other items."
        );
        assert_eq!(
            messages.take_undo(),
            [ticket(4), ticket(3), ticket(2), ticket(1)]
        );
        // Closing a failure that carries Undo makes it final.
        messages.deleted("web-02", ticket(5));
        messages.show(Message::plain("Something failed.".to_owned(), true));
        assert_eq!(messages.dismiss().finish, [ticket(5)]);
    }

    #[test]
    fn a_failure_stays_until_it_is_closed() {
        let mut messages = Messages::new();
        let effects = messages.show(Message::plain(
            "web-02 was not deleted. The source is read-only.".to_owned(),
            true,
        ));
        assert_eq!(effects.countdown, None);
        assert_eq!(messages.hold(true), Effects::default());
        assert_eq!(messages.hold(false).countdown, None);
        assert_eq!(messages.dismiss(), Effects::default());
        assert!(messages.shown().is_none());
    }

    #[test]
    fn closing_makes_its_undo_final() {
        let mut messages = Messages::new();
        let countdown = messages.deleted("web-02", ticket(7)).countdown.unwrap();
        assert_eq!(messages.dismiss().finish, [ticket(7)]);
        assert_eq!(messages.expired(countdown.generation), Effects::default());
    }

    #[test]
    fn names_are_set_apart_from_the_words_around_them() {
        assert_eq!(isolate("\u{202e}evil"), "\u{2068}\u{202e}evil\u{2069}");
    }
}
