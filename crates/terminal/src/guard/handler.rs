//! The `vte` handler between the parser and `Term`: every call is passed on, except the few this
//! crate's policy changes.
//!
//! - Zero-width characters beyond [`MAX_COMBINING_MARKS`] on one cell are dropped.
//! - Titles are cut to [`MAX_TITLE_BYTES`] before `Term` keeps them (and its 4,096-deep title
//!   stack).
//! - OSC 52 clipboard writes and reads are refused here, whatever `Term`'s configuration says,
//!   and the refusal is reported to the window.
//! - Hyperlinks (OSC 8) are kept only as [`hyperlink_allowed`] says (`http`, `https`, a plain
//!   `mailto` address); others leave the text as plain text.
//! - Synchronised output (mode 2026) is noted for the terminal, which holds frames back while
//!   it lasts; the parser itself is never asked to buffer (see `crate::emulator`).
//!
//! Every method of `vte::ansi::Handler` (0.15.0) is listed: a method left out would silently
//! fall back to the trait's empty default. `alacritty_terminal` and its `vte` are pinned
//! exactly, and an update re-checks this list against the trait.

use alacritty_terminal::Term;
use alacritty_terminal::index::Column;
use alacritty_terminal::term::cell::Flags;
use cursor_icon::CursorIcon;
use my_cm_terminal_wire::link::hyperlink_allowed;
use unicode_width::UnicodeWidthChar;
use vte::ansi::{
    Attr, CharsetIndex, ClearMode, CursorShape, CursorStyle, Handler, Hyperlink, KeyboardModes,
    KeyboardModesApplyBehavior, LineClearMode, Mode, ModifyOtherKeys, NamedPrivateMode,
    PrivateMode, Rgb, ScpCharPath, ScpUpdateMode, StandardCharset, TabulationClearMode,
};

use crate::emulator::Listener;
use crate::limits::{MAX_COMBINING_MARKS, MAX_TITLE_BYTES};
use crate::text::truncate;

/// What the guard noticed while parsing, for the next frame.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GuardEvents {
    /// The server tried to use the clipboard.
    pub(crate) clipboard_refused: bool,
    /// The server began (`Some(true)`) or ended (`Some(false)`) a synchronised update; the last
    /// of these in a step.
    pub(crate) sync: Option<bool>,
}

fn is_sync_update(mode: &PrivateMode) -> bool {
    matches!(mode, PrivateMode::Named(NamedPrivateMode::SyncUpdate))
}

/// The handler the parser drives for one step.
pub(crate) struct Guard<'a> {
    pub(crate) term: &'a mut Term<Listener>,
    pub(crate) events: &'a mut GuardEvents,
}

impl Guard<'_> {
    /// Whether the cell a zero-width character would join already holds the most marks. The
    /// cell is found exactly as `Term::input` finds it (alacritty_terminal 0.26.0,
    /// `term/mod.rs`): the cell before the cursor unless a wrap is pending, moved back once
    /// more off a wide character's spacer.
    fn marks_full(&self) -> bool {
        let grid = self.term.grid();
        let cursor = &grid.cursor;
        let mut column = cursor.point.column;
        if !cursor.input_needs_wrap {
            column = Column(column.0.saturating_sub(1));
        }
        let line = cursor.point.line;
        // The cursor is always inside the grid (`Term` keeps it there), so these indices are in
        // range; `Term::input` indexes the same cells right after.
        let row = &grid[line];
        if row[column].flags.contains(Flags::WIDE_CHAR_SPACER) {
            column = Column(column.0.saturating_sub(1));
        }
        row[column]
            .zerowidth()
            .is_some_and(|marks| marks.len() >= MAX_COMBINING_MARKS)
    }
}

macro_rules! forward {
    ($( fn $name:ident(&mut self $(, $arg:ident : $ty:ty)* ); )*) => {
        $(
            #[inline]
            fn $name(&mut self $(, $arg: $ty)*) {
                Handler::$name(self.term $(, $arg)*)
            }
        )*
    };
}

impl Handler for Guard<'_> {
    fn input(&mut self, c: char) {
        if c.width() == Some(0) && self.marks_full() {
            return;
        }
        Handler::input(self.term, c);
    }

    fn set_title(&mut self, title: Option<String>) {
        let title = title.map(|mut t| {
            truncate(&mut t, MAX_TITLE_BYTES);
            t
        });
        Handler::set_title(self.term, title);
    }

    fn set_hyperlink(&mut self, link: Option<Hyperlink>) {
        let link = link.filter(|l| hyperlink_allowed(&l.uri, l.id.as_deref()));
        Handler::set_hyperlink(self.term, link);
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        if is_sync_update(&mode) {
            self.events.sync = Some(true);
        }
        Handler::set_private_mode(self.term, mode);
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        if is_sync_update(&mode) {
            self.events.sync = Some(false);
        }
        Handler::unset_private_mode(self.term, mode);
    }

    fn clipboard_store(&mut self, _clipboard: u8, _base64: &[u8]) {
        self.events.clipboard_refused = true;
    }

    fn clipboard_load(&mut self, _clipboard: u8, _terminator: &str) {
        self.events.clipboard_refused = true;
    }

    forward! {
        fn set_cursor_style(&mut self, style: Option<CursorStyle>);
        fn set_cursor_shape(&mut self, shape: CursorShape);
        fn goto(&mut self, line: i32, col: usize);
        fn goto_line(&mut self, line: i32);
        fn goto_col(&mut self, col: usize);
        fn insert_blank(&mut self, count: usize);
        fn move_up(&mut self, count: usize);
        fn move_down(&mut self, count: usize);
        fn identify_terminal(&mut self, intermediate: Option<char>);
        fn device_status(&mut self, arg: usize);
        fn move_forward(&mut self, col: usize);
        fn move_backward(&mut self, col: usize);
        fn move_down_and_cr(&mut self, row: usize);
        fn move_up_and_cr(&mut self, row: usize);
        fn put_tab(&mut self, count: u16);
        fn backspace(&mut self);
        fn carriage_return(&mut self);
        fn linefeed(&mut self);
        fn bell(&mut self);
        fn substitute(&mut self);
        fn newline(&mut self);
        fn set_horizontal_tabstop(&mut self);
        fn scroll_up(&mut self, count: usize);
        fn scroll_down(&mut self, count: usize);
        fn insert_blank_lines(&mut self, count: usize);
        fn delete_lines(&mut self, count: usize);
        fn erase_chars(&mut self, count: usize);
        fn delete_chars(&mut self, count: usize);
        fn move_backward_tabs(&mut self, count: u16);
        fn move_forward_tabs(&mut self, count: u16);
        fn save_cursor_position(&mut self);
        fn restore_cursor_position(&mut self);
        fn clear_line(&mut self, mode: LineClearMode);
        fn clear_screen(&mut self, mode: ClearMode);
        fn clear_tabs(&mut self, mode: TabulationClearMode);
        fn set_tabs(&mut self, interval: u16);
        fn reset_state(&mut self);
        fn reverse_index(&mut self);
        fn terminal_attribute(&mut self, attr: Attr);
        fn set_mode(&mut self, mode: Mode);
        fn unset_mode(&mut self, mode: Mode);
        fn report_mode(&mut self, mode: Mode);
        fn report_private_mode(&mut self, mode: PrivateMode);
        fn set_scrolling_region(&mut self, top: usize, bottom: Option<usize>);
        fn set_keypad_application_mode(&mut self);
        fn unset_keypad_application_mode(&mut self);
        fn set_active_charset(&mut self, index: CharsetIndex);
        fn configure_charset(&mut self, index: CharsetIndex, charset: StandardCharset);
        fn set_color(&mut self, index: usize, color: Rgb);
        fn dynamic_color_sequence(&mut self, prefix: String, index: usize, terminator: &str);
        fn reset_color(&mut self, index: usize);
        fn decaln(&mut self);
        fn push_title(&mut self);
        fn pop_title(&mut self);
        fn text_area_size_pixels(&mut self);
        fn text_area_size_chars(&mut self);
        fn set_mouse_cursor_icon(&mut self, icon: CursorIcon);
        fn report_keyboard_mode(&mut self);
        fn push_keyboard_mode(&mut self, mode: KeyboardModes);
        fn pop_keyboard_modes(&mut self, to_pop: u16);
        fn set_keyboard_mode(&mut self, mode: KeyboardModes, behavior: KeyboardModesApplyBehavior);
        fn set_modify_other_keys(&mut self, mode: ModifyOtherKeys);
        fn report_modify_other_keys(&mut self);
        fn set_scp(&mut self, char_path: ScpCharPath, update_mode: ScpUpdateMode);
    }
}
