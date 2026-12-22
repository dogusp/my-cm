//! A row of `Term`'s grid as wire spans, and changed rows packed into bounded chunks.
//!
//! The encoding of one row is a function of the cells, the colour table and the palette alone,
//! so two rows encode the same exactly when they draw the same: frames send the rows whose
//! encoding changed since the last frame, which is the damage by construction (it covers
//! palette changes, selection-independent attributes and anything `Term`'s own damage tracking
//! might miss).
//!
//! Cells map to spans this way:
//!
//! - a wide character covers two columns and the cell after it is not sent; at the last column
//!   (left there by insertions or reflow, without room for its second half) it is sent as one
//!   replacement character (U+FFFD), as is any base character whose width is not the cell's;
//!   the window refuses spans that would not draw in the cells they claim
//!   (`my_cm_terminal_wire::Span`);
//! - an orphan wide-character spacer and the spacer before a wrapped wide character are blanks;
//! - a tab cell (`alacritty_terminal` keeps `\t` where a tab moved over) is a blank;
//! - zero-width characters join their cell as a cluster, at most
//!   [`MAX_COMBINING_MARKS`](crate::limits::MAX_COMBINING_MARKS), bidirectional and other
//!   control characters left out;
//! - runs of eight or more spaces of one style become a blank span.

use alacritty_terminal::Term;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::color::{COUNT, Colors};
use my_cm_ipc::{BoundedString, BoundedVec};
use unicode_width::UnicodeWidthChar;
use vte::ansi::Color;

use crate::emulator::Listener;
use crate::limits::{MAX_COMBINING_MARKS, MAX_PATCHES_PER_CHUNK, ROWS_CHUNK_BUDGET};
use crate::palette::{Palette, contrast_ratio};
use crate::text::is_bidi_control;
use crate::wire::{GridSize, Rgb, RowPatch, RowsChunk, Span, Style, TerminalOutput, Underline};

/// Runs of at least this many spaces of one style are sent as a blank span.
const BLANK_RUN: usize = 8;

fn rgb(c: vte::ansi::Rgb) -> Rgb {
    Rgb {
        r: c.r,
        g: c.g,
        b: c.b,
    }
}

/// Entry `index` of the colour table: the server's override if it set one, else the palette.
pub(crate) fn table_color(colors: &Colors, palette: &Palette, index: usize) -> Rgb {
    if index < COUNT
        && let Some(c) = colors[index]
    {
        return rgb(c);
    }
    palette.entry(index)
}

fn resolve(color: Color, colors: &Colors, palette: &Palette) -> Rgb {
    match color {
        Color::Named(n) => table_color(colors, palette, n as usize),
        Color::Indexed(i) => table_color(colors, palette, usize::from(i)),
        Color::Spec(c) => rgb(c),
    }
}

/// How `cell` is drawn: colours resolved, faint, inverse and hidden applied (in Alacritty's
/// order).
pub(crate) fn resolve_style(cell: &Cell, colors: &Colors, palette: &Palette) -> Style {
    let flags = cell.flags;
    let mut fg = resolve(cell.fg, colors, palette);
    let mut bg = resolve(cell.bg, colors, palette);
    if flags.contains(Flags::DIM) {
        fg = palette.faint(fg, bg);
    }
    if flags.contains(Flags::INVERSE) {
        std::mem::swap(&mut fg, &mut bg);
    }
    if flags.contains(Flags::HIDDEN) {
        fg = bg;
    }
    let underline = if flags.contains(Flags::DOUBLE_UNDERLINE) {
        Underline::Double
    } else if flags.contains(Flags::UNDERCURL) {
        Underline::Curly
    } else if flags.contains(Flags::DOTTED_UNDERLINE) {
        Underline::Dotted
    } else if flags.contains(Flags::DASHED_UNDERLINE) {
        Underline::Dashed
    } else if flags.contains(Flags::UNDERLINE) {
        Underline::Single
    } else {
        Underline::None
    };
    Style {
        fg,
        bg,
        underline,
        underline_color: cell.underline_color().map(|c| resolve(c, colors, palette)),
        bold: flags.contains(Flags::BOLD),
        italic: flags.contains(Flags::ITALIC),
        strikeout: flags.contains(Flags::STRIKEOUT),
        hyperlink: cell.hyperlink().is_some(),
    }
}

/// Text drawn against a background closer than this is treated as hidden: below 1.2:1 the two
/// colours look the same (WCAG's lowest ratio, 1:1, is the same colour).
const HIDDEN_CONTRAST: f64 = 1.2;

/// Whether `cell` holds text the user cannot see: concealed (SGR 8), or drawn in (almost) its
/// background colour. A copy that includes such a cell is flagged for the paste review.
pub(crate) fn hides_text(cell: &Cell, colors: &Colors, palette: &Palette) -> bool {
    let blank =
        (cell.c == ' ' || cell.c.is_control()) && cell.zerowidth().is_none_or(<[char]>::is_empty);
    if blank
        || cell
            .flags
            .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
    {
        return false;
    }
    if cell.flags.contains(Flags::HIDDEN) {
        return true;
    }
    let style = resolve_style(cell, colors, palette);
    contrast_ratio(style.fg, style.bg) < HIDDEN_CONTRAST
}

/// The character a narrow cell shows: controls (which `Term` does not store, but a cell is never
/// trusted to be free of them) and tabs become spaces, anything not one column wide U+FFFD.
fn narrow_char(c: char) -> char {
    if c.is_control() {
        ' '
    } else if c.width() == Some(1) {
        c
    } else {
        '\u{FFFD}'
    }
}

/// `base` with the cell's marks as one string, if it has marks: at most
/// [`MAX_COMBINING_MARKS`] zero-width characters, controls and bidirectional controls left out.
fn cluster_text(cell: &Cell, base: char) -> Option<String> {
    let marks = cell.zerowidth()?;
    let mut text = String::new();
    text.push(base);
    let mut kept = 0;
    for &m in marks {
        if kept == MAX_COMBINING_MARKS {
            break;
        }
        if m.is_control() || is_bidi_control(m) || m.width() != Some(0) {
            continue;
        }
        text.push(m);
        kept += 1;
    }
    (kept > 0).then_some(text)
}

/// Builds the spans of one row.
struct RowBuilder {
    spans: Vec<Span>,
    style: Style,
    text: String,
}

impl RowBuilder {
    fn narrow(&mut self, style: Style, c: char) {
        if style != self.style {
            self.flush();
            self.style = style;
        }
        self.text.push(c);
    }

    fn cluster(&mut self, style: Style, text: &str, wide: bool) {
        self.flush();
        self.spans.push(Span::Cluster {
            style,
            // At most `MAX_COMBINING_MARKS + 1` characters of 4 bytes: always fits, nothing is
            // cut.
            text: BoundedString::truncating(text),
            wide,
        });
    }

    /// Ends the current run of narrow cells, splitting long runs of spaces out as blanks.
    fn flush(&mut self) {
        if self.text.is_empty() {
            return;
        }
        let style = self.style;
        let text = std::mem::take(&mut self.text);
        let mut pending = String::new();
        let mut spaces = 0usize;
        let push_text = |spans: &mut Vec<Span>, pending: &mut String| {
            if !pending.is_empty() {
                spans.push(Span::Text {
                    style,
                    // A row has at most `MAX_COLUMNS` cells of at most 4 bytes: nothing is cut.
                    text: BoundedString::truncating(pending),
                });
                pending.clear();
            }
        };
        for c in text.chars().chain(std::iter::once('\0')) {
            if c == ' ' {
                spaces += 1;
                continue;
            }
            if spaces >= BLANK_RUN {
                push_text(&mut self.spans, &mut pending);
                self.spans.push(Span::Blank {
                    style,
                    // At most `MAX_COLUMNS` (2048) spaces in a row.
                    count: u16::try_from(spaces).unwrap_or(u16::MAX),
                });
            } else {
                pending.extend(std::iter::repeat_n(' ', spaces));
            }
            spaces = 0;
            if c != '\0' {
                pending.push(c);
            }
        }
        push_text(&mut self.spans, &mut pending);
    }
}

/// The spans of `line` (a grid line: negative lines are scrollback).
pub(crate) fn encode_row(term: &Term<Listener>, line: Line, palette: &Palette) -> Vec<Span> {
    let grid = term.grid();
    let colors = term.colors();
    let columns = term.columns();
    let row = &grid[line];
    let mut b = RowBuilder {
        spans: Vec::new(),
        style: Style::default(),
        text: String::new(),
    };
    let mut column = 0;
    while column < columns {
        let cell = &row[Column(column)];
        let style = resolve_style(cell, colors, palette);
        let flags = cell.flags;
        if flags.contains(Flags::WIDE_CHAR) {
            if column + 1 < columns && cell.c.width() == Some(2) {
                let text = cluster_text(cell, cell.c).unwrap_or_else(|| cell.c.to_string());
                b.cluster(style, &text, true);
                column += 2;
            } else {
                b.narrow(style, '\u{FFFD}');
                column += 1;
            }
            continue;
        }
        if flags.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER) {
            b.narrow(style, ' ');
        } else if let Some(text) = cluster_text(cell, narrow_char(cell.c)) {
            b.cluster(style, &text, false);
        } else {
            b.narrow(style, narrow_char(cell.c));
        }
        column += 1;
    }
    b.flush();
    b.spans
}

/// Upper bounds of postcard's encoding (varints: a `u16` takes at most 3 bytes, a `u64` 10, a
/// length below 2^21 at most 3). `tests/wire.rs` checks real encodings stay below them.
const STYLE_BOUND: usize = 3 + 3 + 1 + (1 + 3) + 4;
const PATCH_OVERHEAD: usize = 3 + 3 + 3;
const CHUNK_OVERHEAD: usize = 1 + 10 + 3 + 3 + 3;

/// An upper bound of a span's encoded size.
pub(crate) fn span_bound(span: &Span) -> usize {
    1 + STYLE_BOUND
        + match span {
            Span::Text { text, .. } => 3 + text.len(),
            Span::Cluster { text, .. } => 3 + text.len() + 1,
            Span::Blank { .. } => 3,
        }
}

/// Packs changed rows into [`RowsChunk`]s of at most [`ROWS_CHUNK_BUDGET`] estimated bytes.
pub(crate) struct Chunker<'a> {
    frame: u64,
    size: GridSize,
    out: &'a mut Vec<TerminalOutput>,
    patches: Vec<RowPatch>,
    bytes: usize,
}

impl<'a> Chunker<'a> {
    pub(crate) fn new(frame: u64, size: GridSize, out: &'a mut Vec<TerminalOutput>) -> Self {
        Self {
            frame,
            size,
            out,
            patches: Vec::new(),
            bytes: CHUNK_OVERHEAD,
        }
    }

    fn flush(&mut self) {
        if self.patches.is_empty() {
            return;
        }
        let patches = std::mem::take(&mut self.patches);
        self.bytes = CHUNK_OVERHEAD;
        self.out.push(TerminalOutput::Rows(RowsChunk {
            frame: self.frame,
            size: self.size,
            // `push_patch` flushes before the list reaches `MAX_PATCHES_PER_CHUNK`.
            patches: BoundedVec::new(patches).unwrap_or_default(),
        }));
    }

    fn push_patch(&mut self, line: u16, column: u16, spans: Vec<Span>, bytes: usize) {
        if self.patches.len() == MAX_PATCHES_PER_CHUNK {
            self.flush();
        }
        self.bytes += bytes;
        self.patches.push(RowPatch {
            line,
            column,
            // At most one span per column of the row.
            spans: BoundedVec::new(spans).unwrap_or_default(),
        });
    }

    /// Adds a whole row, split at span boundaries where it does not fit the chunk.
    pub(crate) fn push_row(&mut self, line: u16, spans: &[Span]) {
        let mut start = 0u16;
        let mut column = 0u16;
        let mut current: Vec<Span> = Vec::new();
        let mut current_bytes = PATCH_OVERHEAD;
        for span in spans {
            let size = span_bound(span);
            if self.bytes + current_bytes + size > ROWS_CHUNK_BUDGET {
                if !current.is_empty() {
                    let done = std::mem::take(&mut current);
                    self.push_patch(line, start, done, current_bytes);
                    current_bytes = PATCH_OVERHEAD;
                    start = column;
                }
                self.flush();
            }
            current_bytes += size;
            // A span covers at most a row (`MAX_COLUMNS`), which fits a `u16`.
            column = column.saturating_add(u16::try_from(span.columns()).unwrap_or(u16::MAX));
            current.push(span.clone());
        }
        if !current.is_empty() {
            self.push_patch(line, start, current, current_bytes);
        }
    }

    /// Sends what is left.
    pub(crate) fn finish(mut self) {
        self.flush();
    }
}
