//! Which key does what in the connection list (DESIGN "Keyboard", `context-menu.png`, and the
//! WAI-ARIA tree view pattern). The interface reports each key it gets while the list has the
//! focus, with Qt's key code and modifiers; what the key means is decided here.
//!
//! The list's keys without Shift work only while the list has the focus (DESIGN "Keyboard"), so
//! they never reach a session; this is the only place they are read.

use super::tree::Step;

/// Qt's key codes (`Qt::Key`, qnamespace.h), as QML's `KeyEvent.key` reports them.
mod qt {
    pub(super) const KEY_ESCAPE: i32 = 0x0100_0000;
    pub(super) const KEY_RETURN: i32 = 0x0100_0004;
    pub(super) const KEY_ENTER: i32 = 0x0100_0005;
    pub(super) const KEY_DELETE: i32 = 0x0100_0007;
    pub(super) const KEY_HOME: i32 = 0x0100_0010;
    pub(super) const KEY_END: i32 = 0x0100_0011;
    pub(super) const KEY_LEFT: i32 = 0x0100_0012;
    pub(super) const KEY_UP: i32 = 0x0100_0013;
    pub(super) const KEY_RIGHT: i32 = 0x0100_0014;
    pub(super) const KEY_DOWN: i32 = 0x0100_0015;
    pub(super) const KEY_PAGE_UP: i32 = 0x0100_0016;
    pub(super) const KEY_PAGE_DOWN: i32 = 0x0100_0017;
    pub(super) const KEY_F2: i32 = 0x0100_0031;
    pub(super) const KEY_F10: i32 = 0x0100_0039;
    pub(super) const KEY_MENU: i32 = 0x0100_0055;
    pub(super) const KEY_D: i32 = 0x44;
    pub(super) const KEY_F: i32 = 0x46;
    pub(super) const KEY_Z: i32 = 0x5a;

    // `Qt::KeyboardModifier`.
    pub(super) const SHIFT: i32 = 0x0200_0000;
    pub(super) const CONTROL: i32 = 0x0400_0000;
    pub(super) const ALT: i32 = 0x0800_0000;
    pub(super) const META: i32 = 0x1000_0000;
    pub(super) const KEYPAD: i32 = 0x2000_0000;
}

/// What a key asks of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Move the current row.
    Step(Step),
    /// Left: collapse, or go to the row above in the tree.
    Left,
    /// Right: expand, or go into the folder.
    Right,
    /// Enter: open a connection, expand or collapse a folder.
    Activate,
    /// Alt+Enter: edit the connection.
    Edit,
    /// F2: rename.
    Rename,
    /// Delete: delete, with Undo.
    Delete,
    /// Ctrl+Z: undo the last delete while its message is shown.
    Undo,
    /// Ctrl+D: duplicate (`context-menu.png`).
    Duplicate,
    /// Shift+F10 or the Menu key: open the current row's context menu.
    Menu,
    /// Ctrl+F: go to the filter field.
    Filter,
    /// Escape: leave the list for the filter, when it filters (the interface decides nothing:
    /// it is a key the list does not take otherwise).
    Escape,
    /// Letters typed: jump to a row by its name.
    TypeAhead(String),
    /// A key the list takes and does nothing with: a held key that repeats a command that must
    /// happen once per press (decided 2026-12-22: holding Delete must not delete row after row).
    Ignore,
}

/// A key pressed, as QML's `KeyEvent` reports it.
#[derive(Clone, Copy, Debug)]
pub struct Press<'a> {
    /// Qt's key code.
    pub key: i32,
    /// Qt's modifiers.
    pub modifiers: i32,
    /// The text it types.
    pub text: &'a str,
    /// Whether it is the key held down, repeating.
    pub auto_repeat: bool,
}

/// The command for a key, or `None` when the list does not take it (it goes on to the window:
/// Tab, the Ctrl+Shift shortcuts…). `page` is how many rows the list shows, for Page Up and
/// Page Down; `typing_ahead` says whether a type-ahead search is going on, in which a space is
/// part of the name typed (and otherwise is not the list's).
#[must_use]
pub fn command_for(press: Press<'_>, page: usize, typing_ahead: bool) -> Option<Command> {
    use qt::*;
    let Press {
        key,
        modifiers,
        text,
        auto_repeat,
    } = press;
    // The keypad's own keys are the same keys.
    let modifiers = modifiers & !KEYPAD;
    let plain = modifiers == 0;
    let command = match key {
        KEY_UP if plain => Command::Step(Step::Previous),
        KEY_DOWN if plain => Command::Step(Step::Next),
        KEY_HOME if plain => Command::Step(Step::First),
        KEY_END if plain => Command::Step(Step::Last),
        KEY_PAGE_UP if plain => Command::Step(Step::PageUp(page)),
        KEY_PAGE_DOWN if plain => Command::Step(Step::PageDown(page)),
        KEY_LEFT if plain => Command::Left,
        KEY_RIGHT if plain => Command::Right,
        KEY_RETURN | KEY_ENTER if plain => Command::Activate,
        KEY_RETURN | KEY_ENTER if modifiers == ALT => Command::Edit,
        KEY_F2 if plain => Command::Rename,
        KEY_DELETE if plain => Command::Delete,
        KEY_Z if modifiers == CONTROL => Command::Undo,
        KEY_D if modifiers == CONTROL => Command::Duplicate,
        KEY_F if modifiers == CONTROL => Command::Filter,
        KEY_F10 if modifiers == SHIFT => Command::Menu,
        KEY_MENU if plain => Command::Menu,
        KEY_ESCAPE if plain => Command::Escape,
        _ => {
            // Printable text with no modifier but Shift: a letter typed. A space only continues
            // a name being typed ("web 01"); it never starts one.
            let typing = modifiers & (CONTROL | ALT | META) == 0
                && !text.is_empty()
                && !text.chars().any(char::is_control)
                && (typing_ahead || !text.trim().is_empty());
            return typing.then(|| Command::TypeAhead(text.to_owned()));
        }
    };
    let once = matches!(
        command,
        Command::Activate
            | Command::Edit
            | Command::Rename
            | Command::Delete
            | Command::Undo
            | Command::Duplicate
            | Command::Menu
            | Command::Escape
    );
    Some(if auto_repeat && once {
        Command::Ignore
    } else {
        command
    })
}

#[cfg(test)]
mod tests {
    use super::qt::*;
    use super::*;

    fn press(key: i32, modifiers: i32, text: &str, page: usize) -> Option<Command> {
        command_for(
            Press {
                key,
                modifiers,
                text,
                auto_repeat: false,
            },
            page,
            false,
        )
    }

    fn held(key: i32, modifiers: i32, text: &str) -> Option<Command> {
        command_for(
            Press {
                key,
                modifiers,
                text,
                auto_repeat: true,
            },
            10,
            false,
        )
    }

    #[test]
    fn the_tree_view_keys() {
        assert_eq!(
            press(KEY_UP, 0, "", 10),
            Some(Command::Step(Step::Previous))
        );
        assert_eq!(
            press(KEY_DOWN, KEYPAD, "", 10),
            Some(Command::Step(Step::Next))
        );
        assert_eq!(press(KEY_HOME, 0, "", 10), Some(Command::Step(Step::First)));
        assert_eq!(press(KEY_END, 0, "", 10), Some(Command::Step(Step::Last)));
        assert_eq!(
            press(KEY_PAGE_DOWN, 0, "", 12),
            Some(Command::Step(Step::PageDown(12)))
        );
        assert_eq!(press(KEY_LEFT, 0, "", 10), Some(Command::Left));
        assert_eq!(press(KEY_RIGHT, 0, "", 10), Some(Command::Right));
        assert_eq!(press(KEY_RETURN, 0, "\r", 10), Some(Command::Activate));
        assert_eq!(press(KEY_ENTER, KEYPAD, "\r", 10), Some(Command::Activate));
    }

    #[test]
    fn the_designed_list_keys() {
        assert_eq!(press(KEY_RETURN, ALT, "", 10), Some(Command::Edit));
        assert_eq!(press(KEY_F2, 0, "", 10), Some(Command::Rename));
        assert_eq!(press(KEY_DELETE, 0, "", 10), Some(Command::Delete));
        assert_eq!(press(KEY_Z, CONTROL, "\u{1a}", 10), Some(Command::Undo));
        assert_eq!(press(KEY_D, CONTROL, "\u{4}", 10), Some(Command::Duplicate));
        assert_eq!(press(KEY_F, CONTROL, "\u{6}", 10), Some(Command::Filter));
        assert_eq!(press(KEY_F10, SHIFT, "", 10), Some(Command::Menu));
        assert_eq!(press(KEY_MENU, 0, "", 10), Some(Command::Menu));
        assert_eq!(press(KEY_ESCAPE, 0, "\u{1b}", 10), Some(Command::Escape));
    }

    #[test]
    fn letters_jump_and_shortcuts_go_on_to_the_window() {
        assert_eq!(
            press(0x57, SHIFT, "W", 10),
            Some(Command::TypeAhead("W".to_owned()))
        );
        assert_eq!(
            press(0, 0, "ş", 10),
            Some(Command::TypeAhead("ş".to_owned()))
        );
        // Ctrl+Shift shortcuts are the window's (DESIGN principle 1), and so is Tab.
        assert_eq!(press(0x4b, CONTROL | SHIFT, "\u{b}", 10), None);
        assert_eq!(press(KEY_Z, CONTROL | SHIFT, "", 10), None);
        assert_eq!(press(0x0100_0001, 0, "\t", 10), None);
        assert_eq!(press(0x20, 0, " ", 10), None);
        assert_eq!(press(0x41, ALT, "a", 10), None);
        assert_eq!(press(KEY_UP, SHIFT, "", 10), None);
    }

    #[test]
    fn a_held_key_repeats_moves_but_never_a_command_done_once() {
        use qt::*;
        assert_eq!(held(KEY_DELETE, 0, ""), Some(Command::Ignore));
        assert_eq!(held(KEY_D, CONTROL, "\u{4}"), Some(Command::Ignore));
        assert_eq!(held(KEY_F2, 0, ""), Some(Command::Ignore));
        assert_eq!(held(KEY_Z, CONTROL, "\u{1a}"), Some(Command::Ignore));
        assert_eq!(held(KEY_RETURN, 0, "\r"), Some(Command::Ignore));
        assert_eq!(held(KEY_MENU, 0, ""), Some(Command::Ignore));
        assert_eq!(held(KEY_DOWN, 0, ""), Some(Command::Step(Step::Next)));
        assert_eq!(held(KEY_LEFT, 0, ""), Some(Command::Left));
        assert_eq!(held(0x57, 0, "w"), Some(Command::TypeAhead("w".to_owned())));
    }

    #[test]
    fn a_space_continues_a_name_being_typed() {
        let space = Press {
            key: 0x20,
            modifiers: 0,
            text: " ",
            auto_repeat: false,
        };
        assert_eq!(command_for(space, 10, false), None);
        assert_eq!(
            command_for(space, 10, true),
            Some(Command::TypeAhead(" ".to_owned()))
        );
    }
}
