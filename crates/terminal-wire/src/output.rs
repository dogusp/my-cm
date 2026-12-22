//! What a terminal tells the window: frames, the title, the bell, copied text, search results.

use my_cm_ipc::{BoundedString, BoundedVec};
use serde::{Deserialize, Serialize};

use crate::grid::{CellPosition, FrameEnd, RowSegment, RowsChunk};
use crate::limits::{MAX_HYPERLINK_URI_BYTES, MAX_ROWS, MAX_TEXT_CHUNK_BYTES, MAX_TITLE_BYTES};

/// One message from a terminal to the window (worker → main process). All of it may be written
/// by a compromised worker; [`crate::GridModel`] checks frames as it applies them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalOutput {
    /// Changed rows of a frame.
    Rows(RowsChunk),
    /// The end of a frame.
    Frame(FrameEnd),
    /// The server set the title (already plain: controls made visible, bidirectional controls
    /// removed); `None` puts back the default (the connection's name).
    Title(Option<BoundedString<MAX_TITLE_BYTES>>),
    /// The server rang the bell (once per frame at most).
    Bell,
    /// The server tried to set or read the clipboard (OSC 52) and was refused.
    ClipboardRefused,
    /// Part of the copied selection.
    Copy(CopyChunk),
    /// The selection could not be copied.
    CopyRefused(CopyRefusal),
    /// Where the search stands.
    Search(SearchReport),
    /// The answer to [`crate::TerminalCommand::HyperlinkAt`].
    Hyperlink(HyperlinkInfo),
}

/// Copied text arrives in chunks of at most [`MAX_TEXT_CHUNK_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyChunk {
    /// The text.
    pub text: BoundedString<MAX_TEXT_CHUNK_BYTES>,
    /// The last chunk: the copy is complete.
    pub last: bool,
    /// The selection held hidden cells: concealed text (SGR 8) or text drawn in its own
    /// background colour, which the copy includes although the user could not see it. Set on
    /// every chunk of such a copy; the window passes it to [`crate::paste::inspect_paste`] when
    /// the text is pasted.
    pub concealed: bool,
}

/// Why nothing was copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyRefusal {
    /// There is no selection.
    NoSelection,
    /// The selection holds more than [`crate::limits::MAX_COPY_BYTES`] of text.
    TooLarge {
        /// At least this many bytes.
        bytes: u64,
    },
}

/// The outcome of a search step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchStatus {
    /// A match is focused.
    Found,
    /// Nothing matches.
    NotFound,
    /// The pattern is not a regular expression this search accepts, or is too complex.
    InvalidPattern,
    /// The time budget ran out before the search finished; the counts are partial.
    BudgetExceeded,
    /// The search was closed.
    Stopped,
}

/// Where the search stands, for the search bar ("3 of 12").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchReport {
    /// The outcome.
    pub status: SearchStatus,
    /// Matches counted.
    pub matches: u32,
    /// `matches` is the full count (not cut by the budget or the counting limit).
    pub complete: bool,
    /// The focused match's place among them, from 1 at the top.
    pub focused: Option<u32>,
}

/// A hyperlink under a cell. Its target is server text: show it plainly and open it only when
/// the user asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HyperlinkInfo {
    /// The cell asked about.
    pub position: CellPosition,
    /// The target, if the cell has a link.
    pub uri: Option<BoundedString<MAX_HYPERLINK_URI_BYTES>>,
    /// The visible cells of the same link, to underline together.
    pub segments: BoundedVec<RowSegment, { MAX_ROWS as usize }>,
}
