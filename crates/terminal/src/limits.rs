//! Every bound the terminal core enforces, in one place, each with its reason.
//!
//! The remote side controls the byte stream a terminal parses, so every quantity it can make grow
//! (strings, marks on a cell, replies, matches, work per step) has a maximum. The bounds on the
//! messages between worker and window live in `my-cm-terminal-wire` and are re-exported here;
//! the ones below concern only the worker.

pub use my_cm_terminal_wire::limits::*;

/// The longest OSC string passed to the emulator, in bytes. A longer one is dropped whole, never
/// cut: a cut hyperlink or colour would be a different, wrong one. An endless OSC string grew to
/// 1 GiB in M0; 4 KiB holds the longest legitimate one, an OSC 8 hyperlink with VTE's limits
/// ([`MAX_HYPERLINK_URI_BYTES`] plus [`MAX_HYPERLINK_ID_BYTES`]).
pub const MAX_OSC_BYTES: usize = 4096;

/// The most reply bytes (device attributes, cursor reports, colour answers) waiting to be sent
/// back to the server. A server that floods queries gets its replies dropped beyond this, so a
/// query flood cannot grow the worker's memory.
pub const MAX_PENDING_REPLY_BYTES: usize = 64 * 1024;

/// Bytes handed to the emulator in one step. Replies are collected after every step, so the
/// queue of replies a single step can produce stays small.
pub const FEED_STEP_BYTES: usize = 4096;

/// Lines searched above and below the viewport for matches that start or end outside it.
pub const SEARCH_CONTEXT_LINES: usize = 100;

/// Lines searched between two checks of the time budget.
pub const SEARCH_SLICE_LINES: usize = 512;

/// The least work a single parser step may do, in cells; a step may always do one screen's
/// cells, the most a single sequence costs. Some sequences touch many cells for few bytes
/// (`ESC # 8` fills the screen for three bytes, `CSI n b` repeats a character `n` times, every
/// character printed in insert mode shifts its line), so a step ends once its budget is used
/// up, a repeat larger than the budget is split across steps, and [`crate::Terminal::feed`]
/// checks its deadline between steps. The measurements are in ARCHITECTURE section 4.4 and
/// come from `examples/step_costs.rs`.
pub const MIN_STEP_CELLS: usize = 64 * 1024;

/// The work of one repeated character, in cells of the step budget, whatever its width (the
/// filter does not know which character is repeated). Measured in release on the largest screen
/// (2048 by 1024, 2026-12-22, `examples/step_costs.rs`, three runs on a loaded machine): alone,
/// the fastest of seven runs, a cell of `ESC # 8` took 2.6 to 3.5 ns, a repeated narrow
/// character 8.6 to 12.8 ns and a wide one 17.6 to 25.0 ns; in a flood of `CSI 65535 b`,
/// which also grows the scrollback to its limit (a new 48 KiB line per 1,024 wide characters),
/// a wide character took about 71 ns against 4 ns per cell of `ESC # 8` (the steps' means).
/// Sixteen keeps a step of wide repeats near a step of `ESC # 8`; narrow ones take less. In
/// insert mode each character costs a line's cells more (2.6 ns per column shifted).
pub const REPEAT_CELL_COST: usize = 16;

/// The most lines one scroll request moves the view; the scrollback and a screen are less.
pub const MAX_SCROLL_LINES: i32 = MAX_SCROLLBACK_LINES as i32 + MAX_ROWS as i32;
