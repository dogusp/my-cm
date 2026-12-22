//! [`Terminal`]: `alacritty_terminal`'s `Term` behind this crate's guard, driven by the worker.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Direction, Line, Point, Side as GridSide};
use alacritty_terminal::selection::{Selection, SelectionRange, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::color::COUNT;
use alacritty_terminal::term::{Config, Osc52, TermMode};
use my_cm_ipc::{BoundedString, BoundedVec};
use thiserror::Error;
use vte::ansi::{self, CursorShape as VteCursorShape, Processor, Timeout};

use crate::guard::{Guard, GuardEvents, OscFilter};
use crate::input::{
    KeyModes, PasteEncoder, WheelAction, encode_focus, encode_key, encode_mouse, encode_typed_text,
    wheel_action,
};
use crate::limits::{
    DEFAULT_SCROLLBACK_LINES, EVENT_INTERVAL, FEED_STEP_BYTES, MAX_COPY_BYTES,
    MAX_FRAMES_IN_FLIGHT, MAX_HYPERLINK_ID_BYTES, MAX_HYPERLINK_URI_BYTES, MAX_OSC_BYTES,
    MAX_PENDING_REPLY_BYTES, MAX_ROWS, MAX_SCROLL_LINES, MAX_SCROLLBACK_LINES, MAX_SURFACE_PIXELS,
    MAX_TEXT_CHUNK_BYTES, MAX_TITLE_BYTES,
};
use crate::palette::Palette;
use crate::search::{self, ActiveSearch, Step};
use crate::snapshot::{Chunker, encode_row, hides_text, table_color};
use crate::text::plain;
use crate::wire::{
    CellPosition, CopyChunk, CopyRefusal, Cursor, CursorShape, FrameEnd, GridSize, Highlight,
    HyperlinkInfo, Modes, MouseEncoding, MouseTracking, PastePart, RowSegment, ScrollRequest,
    SearchCommand, SearchOverlay, SearchReport, SearchStatus, SelectionCommand, SelectionKind,
    SelectionOverlay, Side, Span, TerminalCommand, TerminalOutput, TerminalSize, Viewport,
};

/// Reply bytes counted for a colour or size answer before it is formatted (the longest is
/// `ESC ] 4 ; 255 ; rgb:ffff/ffff/ffff ESC \`, 29 bytes).
const FORMATTED_REPLY_BYTES: usize = 32;

/// The default time a search step (and the highlights of a frame) may take.
pub const DEFAULT_SEARCH_BUDGET: Duration = Duration::from_millis(100);

/// The longest synchronised updates (mode 2026) hold frames back, counted from the first hold
/// after the last frame however often they end and begin again: `vte`'s and Alacritty's
/// timeout for one update.
const SYNC_HOLD: Duration = Duration::from_millis(150);

/// Bytes `vte`'s processor reserves for synchronised updates whether they are used or not
/// (`SYNC_BUFFER_SIZE` in `vte` 0.15.0's `ansi.rs`); counted in [`memory_estimate`].
const VTE_SYNC_BUFFER_BYTES: u64 = 2 * 1024 * 1024;

/// A command the window may not send now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TerminalError {
    /// A paste chunk other than the first came without an open paste.
    #[error("a paste continued without its first part")]
    PasteNotStarted,
    /// A paste started while another was still open.
    #[error("a paste started before the previous one ended")]
    PasteAlreadyOpen,
    /// Input that writes to the server came while a paste was open.
    #[error("input came while a paste was open")]
    PasteOpen,
    /// The paste was reviewed with another bracketed-paste mode than the terminal's now; the
    /// window reviews it again with the current mode.
    #[error("the bracketed-paste mode changed since the paste was reviewed")]
    PasteModeChanged,
}

/// `vte`'s synchronised-update timer, never started: the processor then never buffers a
/// synchronised update (up to 2 MiB, parsed in one go when it ends, which no time budget could
/// interrupt). The terminal holds frames back for the update instead, which shows the window
/// the same thing ([`Terminal::sync_deadline`]).
#[derive(Debug, Default, Clone, Copy)]
struct NeverBuffer;

impl Timeout for NeverBuffer {
    fn set_timeout(&mut self, _duration: Duration) {}

    fn clear_timeout(&mut self) {}

    fn pending_timeout(&self) -> bool {
        false
    }
}

type ColorFormat = Arc<dyn Fn(ansi::Rgb) -> String + Send + Sync>;
type SizeFormat = Arc<dyn Fn(WindowSize) -> String + Send + Sync>;

/// A reply to the server, in the order the server's queries came.
enum Reply {
    Text(String),
    Color(usize, ColorFormat),
    Size(SizeFormat),
}

#[derive(Default)]
struct Pending {
    replies: Vec<Reply>,
    reply_bytes: usize,
    dropped_replies: u64,
    title: Option<Option<String>>,
    bell: bool,
}

impl Pending {
    fn reply(&mut self, reply: Reply, bytes: usize) {
        if self.reply_bytes + bytes > MAX_PENDING_REPLY_BYTES {
            self.dropped_replies += 1;
            return;
        }
        self.reply_bytes += bytes;
        self.replies.push(reply);
    }
}

/// Collects `Term`'s events while it parses. `Term` owns its listener, so the queue is shared.
#[derive(Clone, Default)]
pub(crate) struct Listener {
    pending: Arc<Mutex<Pending>>,
}

impl Listener {
    fn lock(&self) -> MutexGuard<'_, Pending> {
        // Nothing panics while holding the lock, so a poisoned lock still holds a consistent
        // queue.
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        let mut pending = self.lock();
        match event {
            Event::PtyWrite(text) => {
                let len = text.len();
                pending.reply(Reply::Text(text), len);
            }
            Event::ColorRequest(index, format) => {
                pending.reply(Reply::Color(index, format), FORMATTED_REPLY_BYTES);
            }
            Event::TextAreaSizeRequest(format) => {
                pending.reply(Reply::Size(format), FORMATTED_REPLY_BYTES);
            }
            Event::Title(title) => pending.title = Some(Some(title)),
            Event::ResetTitle => pending.title = Some(None),
            Event::Bell => pending.bell = true,
            // Clipboard requests never reach `Term` (the guard refuses them, and OSC 52 is
            // disabled in its configuration as well); the rest concern a window `Term` does not
            // have.
            Event::ClipboardStore(..)
            | Event::ClipboardLoad(..)
            | Event::MouseCursorDirty
            | Event::CursorBlinkingChange
            | Event::Wakeup
            | Event::Exit
            | Event::ChildExit(_) => {}
        }
    }
}

/// `Term`'s view of the grid size.
struct Dims {
    columns: usize,
    rows: usize,
}

impl Dimensions for Dims {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.columns
    }
}

/// How a new terminal starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalConfig {
    /// The terminal area; sides are clamped into the limits.
    pub size: TerminalSize,
    /// Scrollback lines kept, clamped to [`MAX_SCROLLBACK_LINES`].
    pub scrollback_lines: u32,
    /// The colours.
    pub palette: Palette,
    /// The time one search step may take.
    pub search_budget: Duration,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            size: TerminalSize {
                columns: 80,
                rows: 24,
                cell_width: 8,
                cell_height: 16,
            },
            scrollback_lines: DEFAULT_SCROLLBACK_LINES,
            palette: Palette::DARK,
            search_budget: DEFAULT_SEARCH_BUDGET,
        }
    }
}

/// What a command produced: bytes for the server and messages for the window.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outbox {
    /// Bytes to write to the server, in order.
    pub to_remote: Vec<u8>,
    /// Messages for the window, in order.
    pub messages: Vec<TerminalOutput>,
}

/// What was last sent to the window.
#[derive(Default)]
struct Sent {
    /// When the bell and a clipboard refusal were last reported.
    bell: Option<Instant>,
    clipboard: Option<Instant>,
    /// The last frame number used.
    frame: u64,
    /// The last frame the window showed.
    shown: u64,
    size: Option<GridSize>,
    rows: Vec<Vec<Span>>,
    end: Option<FrameEnd>,
}

/// What a terminal may take in memory, in bytes ([`memory_estimate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryEstimate {
    /// Plain cells (screen, alternate screen and scrollback, 24 bytes each), the last frame
    /// kept for comparison, `vte`'s synchronised-update buffer, a full title stack and a search:
    /// what a terminal takes with ordinary output, whatever the server sends.
    pub typical: u64,
    /// The same with every cell also holding [`crate::limits::MAX_COMBINING_MARKS`] marks and a
    /// hyperlink of its own of the longest length. A server reaches it only by sending about as
    /// many bytes (a mark or a link per cell), so memory grows with what it sent, not faster;
    /// an address-space limit below it ends such a session rather than the machine's memory.
    pub worst: u64,
}

/// What a terminal of `size` with `scrollback_lines` may take in memory. The worker sets its
/// address-space limit (`RLIMIT_AS`) from this, plus its protocol's own needs.
pub fn memory_estimate(size: GridSize, scrollback_lines: u32) -> MemoryEstimate {
    /// `alacritty_terminal`'s `Cell`.
    const CELL: u64 = 24;
    /// A row of the last frame: a span per cell at most, with its text.
    const SENT_CELL: u64 = 32;
    /// Four lazy DFAs of a search (forward and backward, for both ends of a match), each with
    /// its 2 MiB cache and an NFA capped at the same size (`alacritty_terminal`'s
    /// `RegexSearch`, `regex-automata`'s default cache capacity).
    const SEARCH: u64 = 4 * 2 * 2 * 1024 * 1024;
    /// `Term`'s title stack: 4,096 titles of at most [`MAX_TITLE_BYTES`].
    const TITLE_STACK: u64 = 4096 * (MAX_TITLE_BYTES as u64 + 32);
    /// A cell's shared extra data with the most marks (16 four-byte characters in a `Vec`, an
    /// `Arc`, an underline colour) and its own longest hyperlink (target and id in an `Arc`).
    const EXTRA: u64 =
        64 + 16 * 4 + 32 + 64 + MAX_HYPERLINK_URI_BYTES as u64 + MAX_HYPERLINK_ID_BYTES as u64;
    let columns = u64::from(size.columns);
    let rows = u64::from(size.rows);
    let cells = (2 * rows + u64::from(scrollback_lines.min(MAX_SCROLLBACK_LINES))) * columns;
    let typical =
        cells * CELL + rows * columns * SENT_CELL + VTE_SYNC_BUFFER_BYTES + TITLE_STACK + SEARCH;
    MemoryEstimate {
        typical,
        worst: typical + cells * EXTRA,
    }
}

/// One terminal: it parses what the server sends, answers its queries, encodes the user's input,
/// and produces frames, selections and search results for the window.
///
/// It runs in the session worker, which treats every byte from the server as hostile. Nothing
/// here blocks. Parsing is CPU work, bounded per step ([`crate::limits::MIN_STEP_CELLS`]):
/// [`Terminal::feed`] parses until a deadline and returns how much it took, and the worker
/// handles the window's commands and sends a frame before it feeds the rest.
pub struct Terminal {
    term: Term<Listener>,
    processor: Processor<NeverBuffer>,
    filter: OscFilter,
    listener: Listener,
    guard_events: GuardEvents,
    palette: Palette,
    cell_width: u16,
    cell_height: u16,
    search_budget: Duration,
    /// The scrollback limit `Term` was configured with.
    max_history: usize,
    scratch: Vec<u8>,
    replies: Vec<u8>,
    dropped_replies: u64,
    paste: PasteEncoder,
    search: Option<ActiveSearch>,
    sent: Sent,
    dirty: bool,
    /// Resize commands applied, reported in every frame.
    resizes: u64,
    /// A synchronised update (mode 2026) is open: frames wait for its end, at most until
    /// [`SYNC_HOLD`] after `held_since`.
    sync: bool,
    /// When a synchronised update first held frames back since the window was last brought up
    /// to date ([`Terminal::take_frame`]). Updates that end and begin again do not move it, so
    /// no sequence of them holds frames back for longer than [`SYNC_HOLD`].
    held_since: Option<Instant>,
}

/// Cell sizes clamped to at least one pixel, and to what keeps the surface within
/// [`MAX_SURFACE_PIXELS`] (size reports to the server then always fit).
fn clamp_cells(grid: GridSize, size: &TerminalSize) -> (u16, u16) {
    let most = |cells: u16| {
        u16::try_from(MAX_SURFACE_PIXELS / u32::from(cells.max(1))).unwrap_or(u16::MAX)
    };
    (
        size.cell_width.clamp(1, most(grid.columns)),
        size.cell_height.clamp(1, most(grid.rows)),
    )
}

impl Terminal {
    /// A terminal with an empty screen.
    pub fn new(config: TerminalConfig) -> Self {
        let size = GridSize::clamped(config.size.columns, config.size.rows);
        let term_config = Config {
            scrolling_history: config.scrollback_lines.min(MAX_SCROLLBACK_LINES) as usize,
            // Not announced: this crate does not encode keys for it (`crate::input`).
            kitty_keyboard: false,
            osc52: Osc52::Disabled,
            ..Config::default()
        };
        let max_history = term_config.scrolling_history;
        let (cell_width, cell_height) = clamp_cells(size, &config.size);
        let mut filter = OscFilter::new(MAX_OSC_BYTES);
        filter.set_screen(usize::from(size.columns), usize::from(size.rows));
        let listener = Listener::default();
        let term = Term::new(
            term_config,
            &Dims {
                columns: usize::from(size.columns),
                rows: usize::from(size.rows),
            },
            listener.clone(),
        );
        Self {
            term,
            processor: Processor::new(),
            filter,
            listener,
            guard_events: GuardEvents::default(),
            palette: config.palette,
            cell_width,
            cell_height,
            search_budget: config.search_budget,
            max_history,
            scratch: Vec::with_capacity(FEED_STEP_BYTES + MAX_OSC_BYTES + 1),
            replies: Vec::new(),
            dropped_replies: 0,
            paste: PasteEncoder::default(),
            search: None,
            sent: Sent::default(),
            dirty: true,
            resizes: 0,
            sync: false,
            held_since: None,
        }
    }

    /// The grid size.
    pub fn size(&self) -> GridSize {
        // `Term`'s size only ever comes from `GridSize::clamped`, so it fits.
        GridSize {
            columns: self.term.columns() as u16,
            rows: self.term.screen_lines() as u16,
        }
    }

    /// The current modes.
    pub fn modes(&self) -> Modes {
        let mode = *self.term.mode();
        Modes {
            app_cursor: mode.contains(TermMode::APP_CURSOR),
            app_keypad: mode.contains(TermMode::APP_KEYPAD),
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            focus_reporting: mode.contains(TermMode::FOCUS_IN_OUT),
            alt_screen: mode.contains(TermMode::ALT_SCREEN),
            alternate_scroll: mode.contains(TermMode::ALTERNATE_SCROLL),
            mouse: if mode.contains(TermMode::MOUSE_MOTION) {
                MouseTracking::Motion
            } else if mode.contains(TermMode::MOUSE_DRAG) {
                MouseTracking::Drag
            } else if mode.contains(TermMode::MOUSE_REPORT_CLICK) {
                MouseTracking::Click
            } else {
                MouseTracking::Off
            },
            mouse_encoding: if mode.contains(TermMode::SGR_MOUSE) {
                MouseEncoding::Sgr
            } else if mode.contains(TermMode::UTF8_MOUSE) {
                MouseEncoding::Utf8
            } else {
                MouseEncoding::Default
            },
        }
    }

    fn key_modes(&self) -> KeyModes {
        let mode = self.term.mode();
        KeyModes {
            app_cursor: mode.contains(TermMode::APP_CURSOR),
            app_keypad: mode.contains(TermMode::APP_KEYPAD),
            newline: mode.contains(TermMode::LINE_FEED_NEW_LINE),
        }
    }

    /// Parses bytes from the server until `deadline`, and returns how many it took: all of
    /// them, or fewer when the deadline passed. Each call does at least one step: it finishes
    /// the work an earlier call left ([`Terminal::output_pending`]) first, and takes at least
    /// one byte of a non-empty input unless that work filled the step, so feeding again with
    /// the rest always makes progress. The worker passes a deadline a few milliseconds ahead,
    /// answers the window, and feeds the rest; it feeds (with no bytes, if none came) for as
    /// long as [`Terminal::output_pending`] says.
    pub fn feed(&mut self, bytes: &[u8], deadline: Instant) -> usize {
        if bytes.is_empty() && !self.output_pending() {
            return 0;
        }
        let before = self.term.grid().display_offset();
        let mut taken = 0;
        while taken < bytes.len() || self.output_pending() {
            let step = &bytes[taken..bytes.len().min(taken + FEED_STEP_BYTES)];
            self.scratch.clear();
            self.filter
                .set_insert(self.term.mode().contains(TermMode::INSERT));
            taken += self.filter.filter(step, &mut self.scratch);
            let mut guard = Guard {
                term: &mut self.term,
                events: &mut self.guard_events,
            };
            self.processor.advance(&mut guard, &self.scratch);
            self.keep_view_in_history();
            self.collect_replies();
            self.note_sync(Instant::now());
            if Instant::now() >= deadline {
                break;
            }
        }
        self.after_output(before);
        self.dirty = true;
        taken
    }

    /// The emulator itself, for the differential tests.
    #[cfg(test)]
    pub(crate) fn term(&self) -> &Term<Listener> {
        &self.term
    }

    /// Sets the work one step may do, for tests that split repeats on small screens (a resize
    /// sets it again from the screen).
    #[cfg(test)]
    pub(crate) fn set_step_budget(&mut self, budget: usize) {
        self.filter.set_budget(budget);
    }

    /// Brings the view's offset back inside the scrollback after a step.
    ///
    /// `alacritty_terminal` 0.26.0 raises the offset of a view scrolled into the scrollback by
    /// every line a scroll moves, also when the scrolled region does not start at the top and
    /// nothing went into the scrollback (`Grid::scroll_up`): deleting lines (`CSI M`), scrolling
    /// a region (`CSI S`) or a line feed at the bottom of a region below the top. The offset
    /// then passes the scrollback, and drawing the view indexes outside the grid: a debug
    /// assertion, and in release a wrong line or, once the offset is far enough past, an index
    /// out of bounds, a panic any server could cause while the user looks at the scrollback.
    /// Found by the frames property test. The scrollback's top is the furthest the view goes.
    fn keep_view_in_history(&mut self) {
        let grid = self.term.grid();
        if grid.display_offset() > grid.history_size() {
            // `Scroll::Delta(0)` clamps the offset to the scrollback (`Grid::scroll_display`).
            self.term.scroll_display(Scroll::Delta(0));
        }
    }

    /// Whether a repeat (`CSI n b`) too large for one step still has characters to print: the
    /// output is not complete until [`Terminal::feed`] ran again, with the next bytes or none.
    pub fn output_pending(&self) -> bool {
        self.filter.repeat_pending()
    }

    /// Opens or closes a synchronised update, as the last step asked. The hold is counted from
    /// the first update since the window was last brought up to date: an update that ends and
    /// another that begins (in one read or across reads) do not start it again, so a server
    /// cannot hold frames back for longer than [`SYNC_HOLD`] between two frames.
    fn note_sync(&mut self, now: Instant) {
        match self.guard_events.sync.take() {
            Some(true) => {
                self.sync = true;
                self.held_since.get_or_insert(now);
            }
            Some(false) => self.sync = false,
            None => {}
        }
    }

    /// While a synchronised update (mode 2026) holds frames back, the time it ends at the
    /// latest. The worker calls [`Terminal::expire_sync`] then (or simply takes a frame).
    pub fn sync_deadline(&self) -> Option<Instant> {
        if self.sync {
            self.held_since.map(|since| since + SYNC_HOLD)
        } else {
            None
        }
    }

    /// Ends a synchronised update whose time is up, so the next frame shows what it held.
    pub fn expire_sync(&mut self, now: Instant) {
        if self.sync_deadline().is_some_and(|until| now >= until) {
            self.sync = false;
            self.dirty = true;
        }
    }

    /// Keeps the focused search match on the text it marked after new output, or lets it go.
    fn after_output(&mut self, offset: usize) {
        let Some(search) = self.search.as_mut() else {
            return;
        };
        let Some(m) = search.focused.clone() else {
            return;
        };
        let grid = self.term.grid();
        let now = grid.display_offset();
        // While the view is scrolled up, `Term` raises the offset by every line that scrolls
        // into the history, up to the scrollback limit; below that limit the raise tells how
        // far the text moved.
        let moved = if offset > 0 && now < self.max_history {
            Some(now as i32 - offset as i32)
        } else {
            None
        };
        search.focused = moved.and_then(|lines| {
            let shift = |p: &Point| Point::new(Line(p.line.0 - lines), p.column);
            let shifted = shift(m.start())..=shift(m.end());
            search::still_matches(&self.term, &mut search.regex, &shifted).then_some(shifted)
        });
    }

    fn collect_replies(&mut self) {
        let (replies, dropped) = {
            let mut pending = self.listener.lock();
            pending.reply_bytes = 0;
            let dropped = std::mem::take(&mut pending.dropped_replies);
            (std::mem::take(&mut pending.replies), dropped)
        };
        self.dropped_replies += dropped;
        for reply in replies {
            let text = match reply {
                Reply::Text(text) => text,
                Reply::Color(index, format) => {
                    let c = table_color(self.term.colors(), &self.palette, index.min(COUNT - 1));
                    format(ansi::Rgb {
                        r: c.r,
                        g: c.g,
                        b: c.b,
                    })
                }
                Reply::Size(format) => format(WindowSize {
                    num_lines: self.term.screen_lines() as u16,
                    num_cols: self.term.columns() as u16,
                    cell_width: self.cell_width,
                    cell_height: self.cell_height,
                }),
            };
            if self.replies.len() + text.len() > MAX_PENDING_REPLY_BYTES {
                self.dropped_replies += 1;
                continue;
            }
            self.replies.extend_from_slice(text.as_bytes());
        }
        if self.dropped_replies > 0 {
            tracing::debug!(
                dropped = self.dropped_replies,
                "dropped replies to a query flood"
            );
            self.dropped_replies = 0;
        }
    }

    /// Takes the bytes waiting for the server: replies to its queries. Input from the window
    /// comes back in [`Outbox::to_remote`] instead.
    pub fn take_replies(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.replies)
    }

    /// Carries out one command from the window.
    pub fn handle(
        &mut self,
        command: TerminalCommand,
        out: &mut Outbox,
    ) -> Result<(), TerminalError> {
        // Nothing else reaches the server inside a paste: in a bracketed one it would become
        // part of the pasted text.
        let writes = matches!(
            command,
            TerminalCommand::Key(_)
                | TerminalCommand::Text(_)
                | TerminalCommand::Mouse(_)
                | TerminalCommand::Wheel(_)
        );
        if writes && self.paste.is_open() {
            return Err(TerminalError::PasteOpen);
        }
        match command {
            TerminalCommand::Key(key) => {
                if let Some(bytes) = encode_key(&key, self.key_modes()) {
                    self.scroll_to_bottom();
                    out.to_remote.extend_from_slice(&bytes);
                }
            }
            TerminalCommand::Text(text) => {
                self.scroll_to_bottom();
                encode_typed_text(&text, &mut out.to_remote);
            }
            TerminalCommand::Paste(chunk) => {
                let starts = matches!(chunk.part, PastePart::Whole | PastePart::First);
                let ends = matches!(chunk.part, PastePart::Whole | PastePart::Last);
                if starts && self.paste.is_open() {
                    return Err(TerminalError::PasteAlreadyOpen);
                }
                if !starts && !self.paste.is_open() {
                    return Err(TerminalError::PasteNotStarted);
                }
                if starts {
                    let bracketed = self.term.mode().contains(TermMode::BRACKETED_PASTE);
                    if chunk.bracketed != bracketed {
                        return Err(TerminalError::PasteModeChanged);
                    }
                    self.scroll_to_bottom();
                    self.paste.start(bracketed, &mut out.to_remote);
                }
                self.paste.push(&chunk.text, &mut out.to_remote);
                if ends {
                    self.paste.finish(&mut out.to_remote);
                }
            }
            TerminalCommand::Mouse(input) => {
                // Reports describe the live screen; over the history the mouse only selects.
                if self.term.grid().display_offset() == 0
                    && let Some(bytes) = encode_mouse(&input, &self.modes())
                {
                    out.to_remote.extend_from_slice(&bytes);
                }
            }
            TerminalCommand::Wheel(input) => match wheel_action(&input, &self.modes()) {
                WheelAction::Send(bytes) => out.to_remote.extend_from_slice(&bytes),
                WheelAction::ScrollView(lines) => self.scroll(ScrollRequest::Lines(lines)),
                WheelAction::Nothing => {}
            },
            TerminalCommand::Focus(focused) => {
                self.term.is_focused = focused;
                // Not reported inside a paste (see above); the next change is.
                if !self.paste.is_open()
                    && let Some(bytes) = encode_focus(focused, &self.modes())
                {
                    out.to_remote.extend_from_slice(bytes);
                }
                self.dirty = true;
            }
            TerminalCommand::Resize(size) => self.resize(size),
            TerminalCommand::Scroll(request) => self.scroll(request),
            TerminalCommand::Select(command) => self.select(command),
            TerminalCommand::Copy => self.copy(&mut out.messages),
            TerminalCommand::Search(command) => {
                let report = self.search(command);
                out.messages.push(TerminalOutput::Search(report));
            }
            TerminalCommand::HyperlinkAt(position) => {
                out.messages
                    .push(TerminalOutput::Hyperlink(self.hyperlink_at(position)));
            }
            TerminalCommand::SetPalette(palette) => self.set_palette(palette),
            TerminalCommand::FrameShown(frame) => self.frame_shown(frame),
        }
        Ok(())
    }

    fn scroll_to_bottom(&mut self) {
        if self.term.grid().display_offset() != 0 {
            self.term.scroll_display(Scroll::Bottom);
            self.dirty = true;
        }
    }

    /// Changes the size; sides outside the limits are clamped, and cell sizes to what keeps
    /// the surface within [`MAX_SURFACE_PIXELS`]. Every call counts as one resize in the
    /// frames ([`crate::wire::FrameEnd::resizes`]), whether the size changed or not.
    pub fn resize(&mut self, size: TerminalSize) {
        let grid = GridSize::clamped(size.columns, size.rows);
        (self.cell_width, self.cell_height) = clamp_cells(grid, &size);
        self.resizes += 1;
        self.dirty = true;
        if grid != self.size() {
            self.term.resize(Dims {
                columns: usize::from(grid.columns),
                rows: usize::from(grid.rows),
            });
            self.filter
                .set_screen(usize::from(grid.columns), usize::from(grid.rows));
            // Reflow moves text: the focused match no longer marks the same cells.
            if let Some(search) = self.search.as_mut() {
                search.focused = None;
            }
            self.dirty = true;
        }
    }

    /// Changes the colours (the theme changed).
    pub fn set_palette(&mut self, palette: Palette) {
        if palette != self.palette {
            self.palette = palette;
            self.dirty = true;
        }
    }

    /// Moves the view through the scrollback.
    pub fn scroll(&mut self, request: ScrollRequest) {
        let scroll = match request {
            // `Term` adds the lines to its offset in an `i32`.
            ScrollRequest::Lines(lines) => {
                Scroll::Delta(lines.clamp(-MAX_SCROLL_LINES, MAX_SCROLL_LINES))
            }
            ScrollRequest::PageUp => Scroll::PageUp,
            ScrollRequest::PageDown => Scroll::PageDown,
            ScrollRequest::Top => Scroll::Top,
            ScrollRequest::Bottom => Scroll::Bottom,
        };
        self.term.scroll_display(scroll);
        self.dirty = true;
    }

    /// The cells the selection covers, if it covers any.
    ///
    /// `alacritty_terminal` 0.26.0 gives a block selection that starts on the right side of the
    /// last column and ends on the left side of the same column (a drag within that column) a
    /// range starting one column past the grid (`Selection::range_block`), and copying it
    /// indexes past the grid and panics. Such a range, like every block range whose first
    /// column is after its last, covers no cell; it is left out here, before anything reads
    /// the grid with it.
    fn selection_range(&self) -> Option<SelectionRange> {
        let range = self.term.selection.as_ref()?.to_range(&self.term)?;
        (!range.is_block || range.start.column <= range.end.column).then_some(range)
    }

    /// The grid point of a viewport cell, clamped into the grid.
    fn point(&self, position: CellPosition) -> Point {
        let offset = self.term.grid().display_offset() as i32;
        let line = (i32::from(position.line) - offset).min(self.term.bottommost_line().0);
        let column = usize::from(position.column).min(self.term.last_column().0);
        Point::new(Line(line), Column(column))
    }

    /// Changes the selection.
    pub fn select(&mut self, command: SelectionCommand) {
        let side = |s: Side| match s {
            Side::Left => GridSide::Left,
            Side::Right => GridSide::Right,
        };
        match command {
            SelectionCommand::Start {
                position,
                side: s,
                kind,
            } => {
                let ty = match kind {
                    SelectionKind::Cell => SelectionType::Simple,
                    SelectionKind::Word => SelectionType::Semantic,
                    SelectionKind::Line => SelectionType::Lines,
                    SelectionKind::Block => SelectionType::Block,
                };
                let point = self.point(position);
                self.term.selection = Some(Selection::new(ty, point, side(s)));
            }
            SelectionCommand::Extend { position, side: s } => {
                let point = self.point(position);
                if let Some(selection) = self.term.selection.as_mut() {
                    selection.update(point, side(s));
                }
            }
            SelectionCommand::All => {
                let top = Point::new(self.term.topmost_line(), Column(0));
                let bottom = Point::new(self.term.bottommost_line(), self.term.last_column());
                let mut selection = Selection::new(SelectionType::Simple, top, GridSide::Left);
                selection.update(bottom, GridSide::Right);
                self.term.selection = Some(selection);
            }
            SelectionCommand::Clear => self.term.selection = None,
        }
        self.dirty = true;
    }

    /// An upper bound of the selection's text in bytes, counted no further than past
    /// [`MAX_COPY_BYTES`], and whether a selected cell hides its text ([`hides_text`]).
    fn scan_selection(&self, range: &SelectionRange) -> (u64, bool) {
        let grid = self.term.grid();
        let colors = self.term.colors();
        let mut bytes: u64 = 0;
        let mut hidden = false;
        for line in range.start.line.0..=range.end.line.0 {
            let row = &grid[Line(line)];
            for column in 0..self.term.columns() {
                let cell = &row[Column(column)];
                bytes += cell.c.len_utf8() as u64;
                if let Some(marks) = cell.zerowidth() {
                    bytes += marks.iter().map(|c| c.len_utf8() as u64).sum::<u64>();
                }
                if !hidden
                    && range.contains(Point::new(Line(line), Column(column)))
                    && hides_text(cell, colors, &self.palette)
                {
                    hidden = true;
                }
            }
            // A line break, and a wrapped wide character `Term` may add at the end.
            bytes += 5;
            if bytes > MAX_COPY_BYTES as u64 {
                break;
            }
        }
        (bytes, hidden)
    }

    /// Copies the selection into chunks of [`MAX_TEXT_CHUNK_BYTES`].
    pub fn copy(&mut self, out: &mut Vec<TerminalOutput>) {
        let Some(range) = self.selection_range() else {
            out.push(TerminalOutput::CopyRefused(CopyRefusal::NoSelection));
            return;
        };
        let (bytes, concealed) = self.scan_selection(&range);
        if bytes > MAX_COPY_BYTES as u64 {
            out.push(TerminalOutput::CopyRefused(CopyRefusal::TooLarge { bytes }));
            return;
        }
        let text = self.term.selection_to_string().unwrap_or_default();
        let mut rest = text.as_str();
        loop {
            let mut cut = rest.len().min(MAX_TEXT_CHUNK_BYTES);
            while !rest.is_char_boundary(cut) {
                // Index 0 is a boundary, so this stops.
                cut -= 1;
            }
            let (chunk, tail) = rest.split_at(cut);
            out.push(TerminalOutput::Copy(CopyChunk {
                // Cut to the chunk size above: always fits.
                text: BoundedString::truncating(chunk),
                last: tail.is_empty(),
                concealed,
            }));
            if tail.is_empty() {
                break;
            }
            rest = tail;
        }
    }

    /// The hyperlink under a viewport cell and its visible cells.
    pub fn hyperlink_at(&self, position: CellPosition) -> HyperlinkInfo {
        let empty = HyperlinkInfo {
            position,
            uri: None,
            segments: BoundedVec::default(),
        };
        let size = self.size();
        if position.line >= size.rows || position.column >= size.columns {
            return empty;
        }
        let grid = self.term.grid();
        let point = self.point(position);
        let Some(link) = grid[point].hyperlink() else {
            return empty;
        };
        let top = -(grid.display_offset() as i32);
        let mut segments = Vec::new();
        'rows: for row in 0..size.rows {
            let cells = &grid[Line(top + i32::from(row))];
            let mut run: Option<u16> = None;
            for column in 0..=size.columns {
                let same = column < size.columns
                    && cells[Column(usize::from(column))].hyperlink().as_ref() == Some(&link);
                match (same, run) {
                    (true, None) => run = Some(column),
                    (false, Some(first)) => {
                        if segments.len() == usize::from(MAX_ROWS) {
                            break 'rows;
                        }
                        segments.push(RowSegment {
                            line: row,
                            first,
                            last: column - 1,
                        });
                        run = None;
                    }
                    _ => {}
                }
            }
        }
        HyperlinkInfo {
            position,
            // The guard keeps only targets within the limit.
            uri: BoundedString::new(link.uri()).ok(),
            // At most `MAX_ROWS` segments, checked above.
            segments: BoundedVec::new(segments).unwrap_or_default(),
        }
    }

    /// Starts, moves or stops the search.
    pub fn search(&mut self, command: SearchCommand) -> SearchReport {
        let deadline = Instant::now() + self.search_budget;
        self.dirty = true;
        let (direction, origin) = match command {
            SearchCommand::Stop => {
                self.search = None;
                return SearchReport {
                    status: SearchStatus::Stopped,
                    matches: 0,
                    complete: true,
                    focused: None,
                };
            }
            SearchCommand::Start(query) => {
                self.search = None;
                if query.pattern.is_empty() {
                    return SearchReport {
                        status: SearchStatus::NotFound,
                        matches: 0,
                        complete: true,
                        focused: None,
                    };
                }
                let Some(regex) = search::compile(&query) else {
                    return SearchReport {
                        status: SearchStatus::InvalidPattern,
                        matches: 0,
                        complete: true,
                        focused: None,
                    };
                };
                self.search = Some(ActiveSearch {
                    regex,
                    focused: None,
                });
                // The newest match first: up from the bottom right.
                let bottom = Point::new(self.term.bottommost_line(), self.term.last_column());
                (Direction::Left, bottom)
            }
            SearchCommand::Next | SearchCommand::Previous => {
                let direction = if command == SearchCommand::Next {
                    Direction::Right
                } else {
                    Direction::Left
                };
                let Some(active) = self.search.as_ref() else {
                    return SearchReport {
                        status: SearchStatus::Stopped,
                        matches: 0,
                        complete: true,
                        focused: None,
                    };
                };
                let origin = match (&active.focused, direction) {
                    (Some(m), Direction::Right) => search::step(&self.term, *m.start(), direction),
                    (Some(m), Direction::Left) => search::step(&self.term, *m.end(), direction),
                    // No focused match (output moved it): from the edge of the view.
                    (None, Direction::Right) => self.point(CellPosition::default()),
                    (None, Direction::Left) => {
                        let size = self.size();
                        self.point(CellPosition {
                            line: size.rows - 1,
                            column: size.columns - 1,
                        })
                    }
                };
                (direction, origin)
            }
        };
        let Some(active) = self.search.as_mut() else {
            return SearchReport {
                status: SearchStatus::Stopped,
                matches: 0,
                complete: true,
                focused: None,
            };
        };
        let status = match search::find(&self.term, &mut active.regex, origin, direction, deadline)
        {
            Step::Found(m) => {
                active.focused = Some(m);
                SearchStatus::Found
            }
            Step::NotFound => {
                active.focused = None;
                SearchStatus::NotFound
            }
            Step::OutOfTime => SearchStatus::BudgetExceeded,
        };
        let (matches, complete, focused) = search::count(
            &self.term,
            &mut active.regex,
            active.focused.as_ref(),
            deadline,
        );
        if let Some(m) = active.focused.clone() {
            self.reveal(*m.start());
        }
        SearchReport {
            status,
            matches,
            complete,
            focused,
        }
    }

    /// Scrolls so that `point` is in view, in the middle when it was not.
    fn reveal(&mut self, point: Point) {
        let rows = self.term.screen_lines() as i32;
        let offset = self.term.grid().display_offset() as i32;
        let top = -offset;
        if point.line.0 >= top && point.line.0 < top + rows {
            return;
        }
        let history = self.term.grid().history_size() as i32;
        let wanted = (rows / 2 - point.line.0).clamp(0, history);
        self.term.scroll_display(Scroll::Delta(wanted - offset));
    }

    /// The window showed `frame`: up to [`MAX_FRAMES_IN_FLIGHT`] further frames may go.
    pub fn frame_shown(&mut self, frame: u64) {
        self.sent.shown = self.sent.shown.max(frame.min(self.sent.frame));
    }

    fn cursor(&self) -> Cursor {
        let grid = self.term.grid();
        let point = grid.cursor.point;
        let style = self.term.cursor_style();
        let visible = self.term.mode().contains(TermMode::SHOW_CURSOR)
            && style.shape != VteCursorShape::Hidden;
        let line = point.line.0 + grid.display_offset() as i32;
        let rows = self.term.screen_lines() as i32;
        // Inside the screen when visible, so it fits a `u16`.
        let position = (visible && (0..rows).contains(&line)).then_some(CellPosition {
            line: line as u16,
            column: point.column.0 as u16,
        });
        let shape = match style.shape {
            VteCursorShape::Underline => CursorShape::Underline,
            VteCursorShape::Beam => CursorShape::Beam,
            VteCursorShape::HollowBlock => CursorShape::HollowBlock,
            VteCursorShape::Block | VteCursorShape::Hidden => CursorShape::Block,
        };
        Cursor {
            position,
            shape,
            blinking: style.blinking,
            // A wide character at the last column is drawn as one narrow cell (`snapshot`).
            wide: grid[point].flags.contains(Flags::WIDE_CHAR)
                && point.column.0 + 1 < self.term.columns(),
            color: table_color(self.term.colors(), &self.palette, 258),
            text_color: table_color(self.term.colors(), &self.palette, 257),
        }
    }

    fn selection_overlay(&self) -> SelectionOverlay {
        if self.term.selection.is_none() {
            return SelectionOverlay::default();
        }
        let Some(range) = self.selection_range() else {
            return SelectionOverlay {
                active: false,
                segments: BoundedVec::default(),
            };
        };
        let rows = self.term.screen_lines() as i32;
        let last = self.term.last_column().0 as u16;
        let top = -(self.term.grid().display_offset() as i32);
        let first_line = range.start.line.0.max(top);
        let last_line = range.end.line.0.min(top + rows - 1);
        let segments: Vec<RowSegment> = (first_line..=last_line)
            .map(|line| RowSegment {
                // Inside the viewport.
                line: (line - top) as u16,
                first: if range.is_block || line == range.start.line.0 {
                    range.start.column.0 as u16
                } else {
                    0
                },
                last: if range.is_block || line == range.end.line.0 {
                    range.end.column.0 as u16
                } else {
                    last
                },
            })
            // Never empty after `selection_range`; kept so that no reversed segment, which the
            // window refuses, can leave whatever `alacritty_terminal` returns.
            .filter(|segment| segment.first <= segment.last)
            .collect();
        SelectionOverlay {
            active: true,
            // One segment per visible row: at most `MAX_ROWS`.
            segments: BoundedVec::new(segments).unwrap_or_default(),
        }
    }

    fn search_overlay(&mut self) -> SearchOverlay {
        let deadline = Instant::now() + self.search_budget;
        let Some(active) = self.search.as_mut() else {
            return SearchOverlay::default();
        };
        let (highlights, truncated): (Vec<Highlight>, bool) =
            search::highlights(&self.term, active, deadline);
        SearchOverlay {
            active: true,
            // `search::highlights` stops at `MAX_HIGHLIGHTS`.
            highlights: BoundedVec::new(highlights).unwrap_or_default(),
            truncated,
        }
    }

    /// Takes what the window should hear about now: the bell and a refused clipboard access
    /// (each at most once per [`EVENT_INTERVAL`]), and a frame if anything visible changed, no
    /// synchronised update holds it back, and the window is not more than
    /// [`MAX_FRAMES_IN_FLIGHT`] frames behind. A new title goes only with a frame, just before
    /// it: at most one title per frame, which the window holds the worker to. Call it at the
    /// display's refresh rate at most.
    pub fn take_frame(&mut self, out: &mut Vec<TerminalOutput>) {
        let now = Instant::now();
        self.expire_sync(now);
        let bell = std::mem::take(&mut self.listener.lock().bell);
        if bell && paced(&mut self.sent.bell, now) {
            out.push(TerminalOutput::Bell);
        }
        if std::mem::take(&mut self.guard_events.clipboard_refused)
            && paced(&mut self.sent.clipboard, now)
        {
            out.push(TerminalOutput::ClipboardRefused);
        }
        if self.sync || self.sent.frame - self.sent.shown >= MAX_FRAMES_IN_FLIGHT {
            return;
        }
        // Nothing holds frames back any more: the window gets everything up to now, or has it.
        self.held_since = None;
        let title = self.listener.lock().title.take();
        if !self.dirty && title.is_none() {
            return;
        }
        self.dirty = false;
        let titled = title.is_some();
        if let Some(title) = title {
            out.push(TerminalOutput::Title(title.map(|t| {
                // `plain` cuts to the limit: always fits.
                BoundedString::truncating(&plain(&t, MAX_TITLE_BYTES))
            })));
        }
        let size = self.size();
        if self.sent.size != Some(size) {
            self.sent.size = Some(size);
            self.sent.rows = vec![Vec::new(); usize::from(size.rows)];
        }
        let frame = self.sent.frame + 1;
        let offset = self.term.grid().display_offset() as i32;
        let start = out.len();
        let mut chunker = Chunker::new(frame, size, out);
        for row in 0..size.rows {
            let spans = encode_row(&self.term, Line(i32::from(row) - offset), &self.palette);
            let sent = &mut self.sent.rows[usize::from(row)];
            if *sent != spans {
                chunker.push_row(row, &spans);
                *sent = spans;
            }
        }
        chunker.finish();
        let end = FrameEnd {
            frame,
            size,
            resizes: self.resizes,
            viewport: Viewport {
                offset: self.term.grid().display_offset() as u32,
                history: self.term.grid().history_size() as u32,
            },
            cursor: self.cursor(),
            modes: self.modes(),
            selection: self.selection_overlay(),
            search: self.search_overlay(),
        };
        let unchanged = self.sent.end.as_ref().is_some_and(|last| {
            FrameEnd {
                frame,
                ..last.clone()
            } == end
        });
        // A frame end that changes nothing is left out, unless a title goes with it.
        if unchanged && out.len() == start && !titled {
            return;
        }
        self.sent.frame = frame;
        self.sent.end = Some(end.clone());
        out.push(TerminalOutput::Frame(end));
    }

    /// The text of a viewport row, wide characters once, for tests and diagnostics.
    pub fn row_text(&self, line: u16) -> String {
        let offset = self.term.grid().display_offset() as i32;
        let spans = encode_row(&self.term, Line(i32::from(line) - offset), &self.palette);
        spans
            .iter()
            .map(|s| match s {
                Span::Text { text, .. } => text.as_str().to_owned(),
                Span::Cluster { text, .. } => text.as_str().to_owned(),
                Span::Blank { count, .. } => " ".repeat(usize::from(*count)),
            })
            .collect()
    }

    /// The window's complete picture of the screen now: every row as the frame after a resize
    /// would send it. For tests that compare it with what the frames built.
    pub fn full_snapshot(&self) -> Vec<Vec<Span>> {
        let offset = self.term.grid().display_offset() as i32;
        (0..self.size().rows)
            .map(|row| encode_row(&self.term, Line(i32::from(row) - offset), &self.palette))
            .collect()
    }

    /// The most zero-width characters on any cell of the screen and scrollback (an invariant
    /// for the tests: never above the limit).
    pub fn max_marks_per_cell(&self) -> usize {
        let grid = self.term.grid();
        let mut most = 0;
        for line in self.term.topmost_line().0..=self.term.bottommost_line().0 {
            let row = &grid[Line(line)];
            for column in 0..self.term.columns() {
                most = most.max(row[Column(column)].zerowidth().map_or(0, <[char]>::len));
            }
        }
        most
    }
}

/// Whether an event may be reported at `now`, at most once per [`EVENT_INTERVAL`].
fn paced(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < EVENT_INTERVAL) {
        return false;
    }
    *last = Some(now);
    true
}
