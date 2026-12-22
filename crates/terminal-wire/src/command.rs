//! What the window asks of a terminal: input, size, scrolling, selection, search.

use my_cm_ipc::BoundedString;
use serde::{Deserialize, Serialize};

use crate::grid::CellPosition;
use crate::limits::{MAX_SEARCH_PATTERN_BYTES, MAX_TEXT_CHUNK_BYTES};
use crate::palette::Palette;

/// One request from the window to a terminal (main process → worker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalCommand {
    /// A key press, while the terminal has the focus.
    Key(KeyInput),
    /// Text committed by an input method; sent as typed, with control characters removed.
    Text(BoundedString<MAX_TEXT_CHUNK_BYTES>),
    /// Part of a paste. The window inspects the whole paste first
    /// ([`crate::paste::inspect_paste`]) and asks the user when that says so, then sends its
    /// chunks one after another. While a paste is open nothing else reaches the server: keys,
    /// text, mouse and wheel input are refused, and a focus change is not reported.
    Paste(PasteChunk),
    /// A mouse button or motion, for a server that asked for mouse reports.
    Mouse(MouseInput),
    /// The wheel: reported to the server, turned into arrow keys, or scrolling the view.
    Wheel(WheelInput),
    /// The terminal gained (`true`) or lost the focus.
    Focus(bool),
    /// The terminal area changed size.
    Resize(TerminalSize),
    /// Move the view through the scrollback.
    Scroll(ScrollRequest),
    /// Change the selection.
    Select(SelectionCommand),
    /// Copy the selection; answered with [`crate::TerminalOutput::Copy`] chunks or
    /// [`crate::TerminalOutput::CopyRefused`].
    Copy,
    /// Search the screen and scrollback.
    Search(SearchCommand),
    /// What hyperlink is at this cell; answered with
    /// [`crate::TerminalOutput::Hyperlink`].
    HyperlinkAt(CellPosition),
    /// The theme changed.
    SetPalette(Palette),
    /// The window drew this frame; the worker may send more.
    FrameShown(u64),
}

/// The keyboard modifiers held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Modifiers {
    /// Shift.
    pub shift: bool,
    /// Alt.
    pub alt: bool,
    /// Control.
    pub ctrl: bool,
}

/// A key on the keypad, as the keypad reports it with Num Lock on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeypadKey {
    /// A digit, 0 to 9.
    Digit(u8),
    /// The decimal separator.
    Decimal,
    /// `/`.
    Divide,
    /// `*`.
    Multiply,
    /// `-`.
    Subtract,
    /// `+`.
    Add,
    /// The keypad's Enter.
    Enter,
    /// `=`.
    Equal,
}

/// A key, after the keyboard layout: [`Key::Char`] is the character the key produces with Shift
/// already applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Key {
    /// A character key.
    Char(char),
    /// Enter (Return).
    Enter,
    /// Tab.
    Tab,
    /// Backspace.
    Backspace,
    /// Escape.
    Escape,
    /// Up arrow.
    Up,
    /// Down arrow.
    Down,
    /// Left arrow.
    Left,
    /// Right arrow.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Page Up.
    PageUp,
    /// Page Down.
    PageDown,
    /// Insert.
    Insert,
    /// Delete.
    Delete,
    /// A function key, F1 to F20 (F13 to F20 are sent as Shift with F1 to F8, as xterm does).
    Function(u8),
    /// A keypad key.
    Keypad(KeypadKey),
}

/// A key press.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyInput {
    /// The key.
    pub key: Key,
    /// The modifiers held.
    pub modifiers: Modifiers,
}

/// Where a part of a paste sits in the whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PastePart {
    /// The whole paste in one chunk.
    Whole,
    /// The first chunk of several.
    First,
    /// A chunk between the first and the last.
    Middle,
    /// The last chunk.
    Last,
}

/// A paste is sent in chunks of at most [`MAX_TEXT_CHUNK_BYTES`], cut at character boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteChunk {
    /// The text.
    pub text: BoundedString<MAX_TEXT_CHUNK_BYTES>,
    /// Its place in the paste.
    pub part: PastePart,
    /// The bracketed-paste mode the window reviewed the paste with ([`crate::paste`]): the mode
    /// of the last frame it drew. The worker refuses a paste whose first chunk names another
    /// mode than the terminal's, so the review the user saw holds for what is sent.
    pub bracketed: bool,
}

/// A mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MouseButton {
    /// The primary button.
    Left,
    /// The middle button.
    Middle,
    /// The secondary button.
    Right,
    /// The back button (button 8).
    Back,
    /// The forward button (button 9).
    Forward,
    /// No button (motion with nothing held).
    None,
}

/// What the mouse did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MouseAction {
    /// A button went down.
    Press,
    /// A button came up.
    Release,
    /// The pointer moved to another cell; `button` is the one held, if any.
    Motion,
}

/// A mouse event over a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MouseInput {
    /// What happened.
    pub action: MouseAction,
    /// The button.
    pub button: MouseButton,
    /// The cell under the pointer.
    pub position: CellPosition,
    /// The modifiers held.
    pub modifiers: Modifiers,
}

/// A wheel movement over a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WheelInput {
    /// Steps: positive away from the user (up, or right when `horizontal`).
    pub steps: i16,
    /// Sideways.
    pub horizontal: bool,
    /// The cell under the pointer.
    pub position: CellPosition,
    /// The modifiers held.
    pub modifiers: Modifiers,
}

/// The terminal area: cells and the size of one cell in pixels (for the server's pixel-size
/// queries).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TerminalSize {
    /// Columns; clamped into the limits.
    pub columns: u16,
    /// Rows; clamped into the limits.
    pub rows: u16,
    /// One cell's width in pixels; clamped so that the columns span at most
    /// [`crate::limits::MAX_SURFACE_PIXELS`].
    pub cell_width: u16,
    /// One cell's height in pixels; clamped so that the rows span at most
    /// [`crate::limits::MAX_SURFACE_PIXELS`].
    pub cell_height: u16,
}

/// A move of the view through the scrollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScrollRequest {
    /// Lines; positive scrolls up into the history. Clamped to the scrollback.
    Lines(i32),
    /// One screen up.
    PageUp,
    /// One screen down.
    PageDown,
    /// The oldest line.
    Top,
    /// The live screen.
    Bottom,
}

/// Which side of a cell the pointer is on; a selection starting on the right half of a cell
/// leaves that cell out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Side {
    /// The left half.
    Left,
    /// The right half.
    Right,
}

/// How a selection grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SelectionKind {
    /// Cell by cell (a drag).
    Cell,
    /// Word by word (a double click).
    Word,
    /// Line by line (a triple click).
    Line,
    /// A rectangle (a drag with Ctrl held).
    Block,
}

/// A change of the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SelectionCommand {
    /// Start a new selection here.
    Start {
        /// The cell.
        position: CellPosition,
        /// The side of the cell.
        side: Side,
        /// How it grows.
        kind: SelectionKind,
    },
    /// Move the selection's free end here.
    Extend {
        /// The cell.
        position: CellPosition,
        /// The side of the cell.
        side: Side,
    },
    /// Select the whole scrollback and screen.
    All,
    /// Remove the selection.
    Clear,
}

/// Case handling of a search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CaseMode {
    /// Insensitive unless the pattern has an upper-case letter (as in Alacritty and vim).
    #[default]
    Smart,
    /// Always sensitive.
    Sensitive,
    /// Never sensitive.
    Insensitive,
}

/// What to search for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SearchQuery {
    /// The pattern.
    pub pattern: BoundedString<MAX_SEARCH_PATTERN_BYTES>,
    /// The pattern is a regular expression; otherwise it is literal text.
    pub regex: bool,
    /// Case handling.
    pub case: CaseMode,
}

/// A search request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SearchCommand {
    /// Start (or replace) the search and go to the match nearest the bottom.
    Start(SearchQuery),
    /// Go to the next match below.
    Next,
    /// Go to the next match above.
    Previous,
    /// Close the search.
    Stop,
}
