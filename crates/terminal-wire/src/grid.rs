//! The grid a worker sends the window: changed rows as styled spans, then the state of the frame.

use my_cm_ipc::{BoundedString, BoundedVec};
use serde::{Deserialize, Serialize};

use crate::limits::{
    MAX_CLUSTER_BYTES, MAX_COLUMNS, MAX_HIGHLIGHTS, MAX_PATCHES_PER_CHUNK, MAX_ROWS,
    MAX_TEXT_SPAN_BYTES, MIN_COLUMNS, MIN_ROWS,
};

/// A colour, already resolved by the worker against the palette and the server's overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Rgb {
    /// Red.
    pub r: u8,
    /// Green.
    pub g: u8,
    /// Blue.
    pub b: u8,
}

/// How a cell is underlined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Underline {
    /// Not underlined.
    #[default]
    None,
    /// One line.
    Single,
    /// Two lines.
    Double,
    /// A wavy line.
    Curly,
    /// A dotted line.
    Dotted,
    /// A dashed line.
    Dashed,
}

/// How a run of cells is drawn. Inverse video, hidden text and faint text are already applied
/// to the colours; the interface draws exactly these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Style {
    /// The text colour.
    pub fg: Rgb,
    /// The background colour.
    pub bg: Rgb,
    /// The underline.
    pub underline: Underline,
    /// The underline's own colour, when the server set one; otherwise `fg`.
    pub underline_color: Option<Rgb>,
    /// Bold weight.
    pub bold: bool,
    /// Italic.
    pub italic: bool,
    /// Struck through.
    pub strikeout: bool,
    /// The cells carry a hyperlink (OSC 8). Its target is asked for with
    /// [`crate::TerminalCommand::HyperlinkAt`] and is opened only by the user.
    pub hyperlink: bool,
}

/// A run of cells of one style. Text is server text: draw it left to right, one cell at a time,
/// as plain text (no bidirectional reordering, no markup).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Span {
    /// One narrow cell per character of `text`: every character is one column wide (Unicode
    /// width 1), none is a control or bidirectional control.
    Text {
        /// The style of every cell.
        style: Style,
        /// The cells' characters.
        text: BoundedString<MAX_TEXT_SPAN_BYTES>,
    },
    /// One cell holding a character with its combining marks, or a wide character: the base
    /// character is two columns wide exactly when `wide` is set (one otherwise), and every
    /// further character is a zero-width mark, at most
    /// [`crate::limits::MAX_COMBINING_MARKS`] of them; no controls or bidirectional controls.
    Cluster {
        /// The cell's style.
        style: Style,
        /// The base character and its marks.
        text: BoundedString<MAX_CLUSTER_BYTES>,
        /// The cell covers two columns.
        wide: bool,
    },
    /// `count` blank cells.
    Blank {
        /// The cells' style (the background matters).
        style: Style,
        /// How many.
        count: u16,
    },
}

impl Span {
    /// The columns this span covers.
    pub fn columns(&self) -> usize {
        match self {
            Span::Text { text, .. } => text.chars().count(),
            Span::Cluster { wide, .. } => 1 + usize::from(*wide),
            Span::Blank { count, .. } => usize::from(*count),
        }
    }

    /// The style of the span.
    pub fn style(&self) -> &Style {
        match self {
            Span::Text { style, .. } | Span::Cluster { style, .. } | Span::Blank { style, .. } => {
                style
            }
        }
    }
}

/// New contents for part of one row: the cells from `column` on, as many as the spans cover.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RowPatch {
    /// The row, counted from the top of the viewport.
    pub line: u16,
    /// The first column the spans cover.
    pub column: u16,
    /// The cells, left to right.
    pub spans: BoundedVec<Span, { MAX_COLUMNS as usize }>,
}

/// The size of the grid in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GridSize {
    /// Columns, [`MIN_COLUMNS`] to [`MAX_COLUMNS`].
    pub columns: u16,
    /// Rows, [`MIN_ROWS`] to [`MAX_ROWS`].
    pub rows: u16,
}

impl GridSize {
    /// The size, if both sides are within the limits.
    pub fn new(columns: u16, rows: u16) -> Option<Self> {
        let size = Self { columns, rows };
        size.is_valid().then_some(size)
    }

    /// The size clamped into the limits.
    pub fn clamped(columns: u16, rows: u16) -> Self {
        Self {
            columns: columns.clamp(MIN_COLUMNS, MAX_COLUMNS),
            rows: rows.clamp(MIN_ROWS, MAX_ROWS),
        }
    }

    /// Whether both sides are within the limits.
    pub fn is_valid(&self) -> bool {
        (MIN_COLUMNS..=MAX_COLUMNS).contains(&self.columns)
            && (MIN_ROWS..=MAX_ROWS).contains(&self.rows)
    }
}

/// Changed rows of one frame. A frame is zero or more chunks followed by its [`FrameEnd`]; the
/// window applies the chunks and draws when the end arrives. When `size` differs from the
/// previous frame's, the window starts from a blank grid of the new size, and the frame carries
/// every row.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RowsChunk {
    /// The frame this chunk belongs to.
    pub frame: u64,
    /// The grid size of the frame.
    pub size: GridSize,
    /// The changed rows.
    pub patches: BoundedVec<RowPatch, MAX_PATCHES_PER_CHUNK>,
}

/// Where the viewport is in the scrollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Viewport {
    /// Lines the view is scrolled up from the bottom; 0 shows the live screen.
    pub offset: u32,
    /// Lines of scrollback above the screen.
    pub history: u32,
}

/// A cell position in the viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct CellPosition {
    /// The row, from the top of the viewport.
    pub line: u16,
    /// The column.
    pub column: u16,
}

/// The cursor's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CursorShape {
    /// A filled cell.
    #[default]
    Block,
    /// A line under the cell.
    Underline,
    /// A vertical bar before the cell.
    Beam,
    /// An outlined cell.
    HollowBlock,
}

/// The cursor as the window draws it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Cursor {
    /// Where it is; `None` when it is hidden or scrolled out of view.
    pub position: Option<CellPosition>,
    /// Its shape.
    pub shape: CursorShape,
    /// Whether the server asked for it to blink.
    pub blinking: bool,
    /// It sits on a wide character and covers two columns (never at the last column).
    pub wide: bool,
    /// Its colour.
    pub color: Rgb,
    /// The colour of the text under a block cursor.
    pub text_color: Rgb,
}

/// Which mouse events the server asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum MouseTracking {
    /// None: the mouse selects text locally.
    #[default]
    Off,
    /// Presses and releases (mode 1000).
    Click,
    /// Also motion while a button is held (mode 1002).
    Drag,
    /// Also all motion (mode 1003).
    Motion,
}

/// How mouse reports are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum MouseEncoding {
    /// X10 bytes, positions up to 223.
    #[default]
    Default,
    /// UTF-8 positions (mode 1005).
    Utf8,
    /// SGR text (mode 1006).
    Sgr,
}

/// The modes that change what the window does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Modes {
    /// Cursor keys send application sequences (DECCKM).
    pub app_cursor: bool,
    /// The keypad sends application sequences (DECKPAM).
    pub app_keypad: bool,
    /// Pastes are bracketed (mode 2004); a multi-line paste then does not run line by line.
    pub bracketed_paste: bool,
    /// The server wants focus in and out reports (mode 1004).
    pub focus_reporting: bool,
    /// The alternate screen is shown (full-screen programs).
    pub alt_screen: bool,
    /// The wheel sends arrow keys on the alternate screen (mode 1007).
    pub alternate_scroll: bool,
    /// The mouse events the server asked for. With Shift held the window selects locally
    /// instead, as xterm does.
    pub mouse: MouseTracking,
    /// The mouse encoding.
    pub mouse_encoding: MouseEncoding,
}

/// Some cells of one row, from `first` to `last` inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RowSegment {
    /// The row, from the top of the viewport.
    pub line: u16,
    /// The first column.
    pub first: u16,
    /// The last column.
    pub last: u16,
}

/// A visible part of a search match, drawn with DESIGN's `hl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Highlight {
    /// The cells.
    pub segment: RowSegment,
    /// The match the search is on (next and previous move from it).
    pub focused: bool,
}

/// The visible part of the selection, drawn with DESIGN's `sel`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SelectionOverlay {
    /// A selection exists (it may be scrolled out of view); copying is possible.
    pub active: bool,
    /// Its visible cells, one segment per row.
    pub segments: BoundedVec<RowSegment, { MAX_ROWS as usize }>,
}

/// The visible matches of the current search.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SearchOverlay {
    /// A search is open.
    pub active: bool,
    /// The visible match segments.
    pub highlights: BoundedVec<Highlight, MAX_HIGHLIGHTS>,
    /// More matches were visible than [`MAX_HIGHLIGHTS`]; the rest are not highlighted.
    pub truncated: bool,
}

/// The end of a frame: everything but the rows. The window draws the frame when this arrives
/// and then answers [`crate::TerminalCommand::FrameShown`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FrameEnd {
    /// The frame; increases by one per frame.
    pub frame: u64,
    /// The grid size.
    pub size: GridSize,
    /// How many [`crate::TerminalCommand::Resize`] commands the worker had applied: `size` is
    /// the size the last of them asked for (clamped), or the starting size when none came.
    pub resizes: u64,
    /// The scroll position.
    pub viewport: Viewport,
    /// The cursor.
    pub cursor: Cursor,
    /// The modes.
    pub modes: Modes,
    /// The selection.
    pub selection: SelectionOverlay,
    /// The search matches.
    pub search: SearchOverlay,
}
