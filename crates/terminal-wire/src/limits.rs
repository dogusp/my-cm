//! Every bound on what a terminal worker and the window exchange, in one place, each with its
//! reason. The worker enforces them when it builds a message; the window checks them again when
//! it receives one ([`crate::GridModel`], [`crate::TerminalSession`]), since a compromised worker
//! may send anything a message can encode.

use std::time::Duration;

/// The narrowest grid. `alacritty_terminal` documents two columns as its minimum (a wide
/// character needs two cells) but does not enforce it: a one-column grid panicked or allocated
/// without bound in M0 (`research/m0/terminal/RESULTS.md`, Robustness). A narrower window is
/// clamped to this width.
pub const MIN_COLUMNS: u16 = 2;

/// The widest grid: a [`MAX_SURFACE_PIXELS`] surface at an 8-pixel cell. Wider requests are
/// clamped.
pub const MAX_COLUMNS: u16 = 2048;

/// The largest side of the terminal's surface in pixels, the largest side `my-cm-ipc` accepts
/// for a surface. Cell sizes are clamped so that columns times the cell width (and rows times
/// the cell height) stay within it: size reports to the server (`CSI 14 t`) then always fit.
pub const MAX_SURFACE_PIXELS: u32 = 16_384;

/// The fewest rows.
pub const MIN_ROWS: u16 = 1;

/// The most rows, by the same reasoning as [`MAX_COLUMNS`] with a 16-pixel line.
pub const MAX_ROWS: u16 = 1024;

/// The scrollback a new terminal keeps unless configured otherwise (Alacritty's default).
pub const DEFAULT_SCROLLBACK_LINES: u32 = 10_000;

/// The most scrollback a terminal keeps; larger settings are clamped. This is Alacritty's own
/// maximum; at 200 columns it is about 480 MB of cells, which is why the worker caps its address
/// space (`RLIMIT_AS`, see `my_cm_terminal::memory_estimate`).
pub const MAX_SCROLLBACK_LINES: u32 = 100_000;

/// The most zero-width characters (combining marks, variation selectors, joiners) kept on one
/// cell; further ones are dropped. Ten million marks on one cell took 44 s in M0. Real text
/// stacks a handful (Vietnamese and Thai use up to three); Unicode's Stream-Safe Text Format
/// (UAX #15) allows 30 non-starters in a row, and 16 keeps every real script while bounding
/// both the work per cell and the size of a cell on the wire.
pub const MAX_COMBINING_MARKS: usize = 16;

/// The longest window title kept, in bytes of UTF-8 after control characters were made visible.
/// Titles are shown cut with an ellipsis anyway (DESIGN principle 7).
pub const MAX_TITLE_BYTES: usize = 1024;

/// The longest hyperlink target accepted (VTE's limit, after Internet Explorer's 2,083
/// characters); a longer link is shown as plain text.
pub const MAX_HYPERLINK_URI_BYTES: usize = 2083;

/// The longest hyperlink id accepted (VTE's limit).
pub const MAX_HYPERLINK_ID_BYTES: usize = 250;

/// The estimated encoded size of one [`crate::RowsChunk`], leaving room for the `my-cm-ipc`
/// envelope inside its 64 KiB packet.
pub const ROWS_CHUNK_BUDGET: usize = 48 * 1024;

/// The most row patches in one [`crate::RowsChunk`].
pub const MAX_PATCHES_PER_CHUNK: usize = 1024;

/// The most bytes of one [`crate::Span::Text`]: every column of the widest row, four bytes
/// per character.
pub const MAX_TEXT_SPAN_BYTES: usize = 4 * MAX_COLUMNS as usize;

/// The most bytes of one [`crate::Span::Cluster`]: a base character and its marks.
pub const MAX_CLUSTER_BYTES: usize = 4 * (1 + MAX_COMBINING_MARKS);

/// The most search highlights in one frame. Matches beyond it are not highlighted and the frame
/// says so; a screen full of one-letter matches would otherwise outgrow a packet.
pub const MAX_HIGHLIGHTS: usize = 2048;

/// The longest search pattern, in bytes.
pub const MAX_SEARCH_PATTERN_BYTES: usize = 1024;

/// The most matches a search counts before it reports "at least this many".
pub const MAX_COUNTED_MATCHES: u32 = 10_000;

/// The longest copy, in bytes of UTF-8. A larger selection is refused with its size rather than
/// copied in part.
pub const MAX_COPY_BYTES: usize = 16 * 1024 * 1024;

/// The most bytes of text in one [`crate::CopyChunk`] or [`crate::PasteChunk`].
pub const MAX_TEXT_CHUNK_BYTES: usize = 32 * 1024;

/// A paste longer than this is worth a confirmation (Windows Terminal's threshold).
pub const LARGE_PASTE_BYTES: usize = 5 * 1024;

/// Frames sent but not yet shown by the window. The worker sends no further frame until the
/// window reports one shown; changes meanwhile accumulate in the next frame instead of a queue
/// (ARCHITECTURE section 2.4, back-pressure). The window refuses a frame beyond this
/// ([`crate::SessionError::FrameNotShown`]), so a worker cannot flood it either.
pub const MAX_FRAMES_IN_FLIGHT: u64 = 2;

/// Wheel steps encoded for one wheel event; a larger delta is clamped.
pub const MAX_WHEEL_STEPS: u16 = 32;

/// Sizes the window asked for that no frame has shown yet. The window sends a new size at most
/// once per frame it draws, so a handful is the most a working session has; past this many the
/// window waits for a frame before asking again ([`crate::ModelError::TooManyResizes`]).
pub const MAX_PENDING_RESIZES: usize = 64;

/// Search commands sent and not answered yet; the window sends the next when the last answer
/// came, so more means the window is ahead of the worker by far.
pub const MAX_PENDING_SEARCHES: usize = 16;

/// The bell and a refused clipboard access are reported at most once per this interval, by the
/// worker and again by the window: a server ringing in a loop gets one notice per second.
pub const EVENT_INTERVAL: Duration = Duration::from_secs(1);
