//! The terminal's side of the boundary between a session worker and the window (ARCHITECTURE
//! section 2.4): the messages, the window's checked copy of the grid, and the rules both sides
//! apply to server text.
//!
//! The main process links this crate and never the emulator: everything here is plain data,
//! checks and pure functions. The worker (`my-cm-terminal`) builds the messages; the main process
//! receives them through a [`TerminalSession`], which checks each one against what the window
//! asked for, applies frames to its [`GridModel`] and re-applies the rules on server text
//! ([`text::plain`], [`link::hyperlink_allowed`]). A compromised worker may send anything a
//! message can encode; the session refuses what breaks a rule, and a refusal ends the session.
//!
//! The types use nothing of the emulator: they are `serde` types whose variable-length fields
//! are `my-cm-ipc`'s bounded strings and lists, so a hostile worker cannot make the main process
//! allocate more than the bounds in [`limits`] allow. They travel inside `my-cm-ipc`'s messages
//! as `ToWorker::Terminal(TerminalCommand)` and `FromWorker::Terminal(TerminalOutput)`; every
//! [`TerminalOutput`] fits one packet with room for that envelope (tested in `tests/wire.rs`).
//!
//! # Frames
//!
//! The worker sends what changed since the last frame, at the display's refresh rate at most,
//! and never more than [`limits::MAX_FRAMES_IN_FLIGHT`] frames ahead of the window: a frame is
//! zero or more [`RowsChunk`]s, each at most [`limits::ROWS_CHUNK_BUDGET`] bytes, then a
//! [`FrameEnd`]. Rows are whole rows (long ones split at span boundaries into several patches),
//! so a frame covers each cell at most once. Changes made while the window is behind are folded
//! into the next frame, never queued. The scrollback stays in the worker; the window moves
//! through it with [`ScrollRequest`] and receives the rows the viewport then shows.

mod command;
mod grid;
pub mod limits;
pub mod link;
mod model;
mod output;
pub mod palette;
pub mod paste;
mod session;
pub mod text;

pub use command::{
    CaseMode, Key, KeyInput, KeypadKey, Modifiers, MouseAction, MouseButton, MouseInput,
    PasteChunk, PastePart, ScrollRequest, SearchCommand, SearchQuery, SelectionCommand,
    SelectionKind, Side, TerminalCommand, TerminalSize, WheelInput,
};
pub use grid::{
    CellPosition, Cursor, CursorShape, FrameEnd, GridSize, Highlight, Modes, MouseEncoding,
    MouseTracking, Rgb, RowPatch, RowSegment, RowsChunk, SearchOverlay, SelectionOverlay, Span,
    Style, Underline, Viewport,
};
pub use model::{CellView, CellWidth, GridModel, ModelError};
pub use output::{
    CopyChunk, CopyRefusal, HyperlinkInfo, SearchReport, SearchStatus, TerminalOutput,
};
pub use palette::Palette;
pub use session::{CopiedText, SessionError, SessionEvent, TerminalSession};
