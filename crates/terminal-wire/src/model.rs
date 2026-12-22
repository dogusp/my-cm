//! The window's copy of a terminal grid, built from [`RowsChunk`]s and [`FrameEnd`]s.
//!
//! The main process keeps one per terminal session (inside a [`crate::TerminalSession`]) and
//! draws from it. A compromised worker may send anything a message can encode, so every chunk
//! and frame end is checked whole before anything changes:
//!
//! - sizes: only the size the window started with or asked for, and at a frame's end exactly
//!   the size of the last resize the worker reports having applied ([`FrameEnd::resizes`]);
//! - frames: numbered one after another, one size per frame, each cell covered at most once per
//!   frame (a frame's rows are whole rows), no empty chunk or patch;
//! - cells: rows and columns inside the grid; spans that draw in exactly the cells they claim
//!   (the Unicode widths of [`Span`]), with no control or bidirectional control character;
//! - the frame's end: the cursor, the selection, the search highlights and the scroll position
//!   inside the grid and the scrollback.
//!
//! A rejected chunk or frame end leaves the model as it was; the session ends.
//!
//! Cells are stored without an allocation each: a base character, the style and the width
//! inline, and combining marks in one arena per row, compacted when its garbage outgrows what
//! is in use.

use std::collections::VecDeque;

use thiserror::Error;
use unicode_width::UnicodeWidthChar;

use crate::grid::{FrameEnd, GridSize, RowSegment, RowsChunk, Span, Style};
use crate::limits::{MAX_COMBINING_MARKS, MAX_PENDING_RESIZES, MAX_SCROLLBACK_LINES};
use crate::text::is_bidi_control;

/// Why a chunk, a frame end or a resize was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ModelError {
    /// The grid size is outside the limits.
    #[error("the grid size {columns}x{rows} is outside the limits")]
    InvalidSize {
        /// Columns.
        columns: u16,
        /// Rows.
        rows: u16,
    },
    /// A size the window did not ask for, or not the one the last applied resize asked for.
    #[error("the grid size {columns}x{rows} was not asked for")]
    SizeNotRequested {
        /// Columns.
        columns: u16,
        /// Rows.
        rows: u16,
    },
    /// A frame end reports resizes the window did not send, or fewer than before.
    #[error("the frame reports {got} resizes; {sent} were sent and {confirmed} confirmed")]
    ResizesOutOfOrder {
        /// The count reported.
        got: u64,
        /// Resizes the window sent.
        sent: u64,
        /// Resizes an earlier frame confirmed.
        confirmed: u64,
    },
    /// The window asked for more sizes than [`MAX_PENDING_RESIZES`] without a frame between.
    #[error("too many resizes wait for a frame")]
    TooManyResizes,
    /// A frame number did not follow the previous one.
    #[error("frame {got} is not the next frame, {expected}")]
    FrameOutOfOrder {
        /// The frame received.
        got: u64,
        /// The frame expected.
        expected: u64,
    },
    /// A chunk's size differs from the size of the frame it belongs to.
    #[error("frame {frame} changed the grid size within the frame")]
    SizeChangedWithinFrame {
        /// The frame.
        frame: u64,
    },
    /// A chunk or a patch carries nothing.
    #[error("an empty chunk or patch in frame {frame}")]
    Empty {
        /// The frame.
        frame: u64,
    },
    /// A frame covers more cells than the grid has.
    #[error("frame {frame} covers more cells than the grid has")]
    FrameTooLarge {
        /// The frame.
        frame: u64,
    },
    /// A patch names a row below the grid.
    #[error("row {line} is outside the grid")]
    LineOutOfRange {
        /// The row.
        line: u16,
    },
    /// A patch covers columns past the end of its row.
    #[error("a patch of row {line} runs past the last column")]
    ColumnsOutOfRange {
        /// The row.
        line: u16,
    },
    /// A span is empty, carries a control character, or claims cells its text does not fill.
    #[error("a span of row {line} is not drawable as sent")]
    InvalidSpan {
        /// The row.
        line: u16,
    },
    /// The cursor is outside the grid.
    #[error("the cursor is outside the grid")]
    CursorOutOfRange,
    /// A selection or search segment is outside the grid or out of order.
    #[error("a selection or search segment is outside the grid")]
    OverlayOutOfRange,
    /// The scroll position is beyond the scrollback.
    #[error("the scroll position is beyond the scrollback")]
    ViewportOutOfRange,
}

/// How much of a cell a model cell is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CellWidth {
    /// A narrow cell.
    #[default]
    Single,
    /// The first column of a wide character.
    WideHead,
    /// The second column of a wide character: draw nothing of its own.
    WideTail,
}

/// One stored cell: everything inline but the marks, which live in the row's arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cell {
    base: char,
    style: Style,
    width: CellWidth,
    marks_start: u32,
    marks_len: u8,
}

impl Cell {
    fn blank(style: Style) -> Self {
        Self {
            base: ' ',
            style,
            width: CellWidth::Single,
            marks_start: 0,
            marks_len: 0,
        }
    }
}

/// A cell as the window draws it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellView<'a> {
    /// The base character: a space for a blank cell and for a wide character's second half.
    pub base: char,
    /// Combining marks drawn over the base, at most [`MAX_COMBINING_MARKS`].
    pub marks: &'a [char],
    /// The style.
    pub style: Style,
    /// Narrow, or which half of a wide character.
    pub width: CellWidth,
}

impl CellView<'_> {
    /// The cell's text: the base and its marks, nothing for a wide character's second half.
    pub fn text(&self) -> String {
        let mut text = String::new();
        self.push_text(&mut text);
        text
    }

    /// Appends the cell's text to `out`.
    pub fn push_text(&self, out: &mut String) {
        if self.width != CellWidth::WideTail {
            out.push(self.base);
            out.extend(self.marks);
        }
    }
}

/// One row: its cells and the arena their marks live in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    cells: Vec<Cell>,
    marks: Vec<char>,
    /// Marks in use by the cells (the rest of the arena is garbage).
    live: usize,
}

impl Row {
    fn new(columns: usize) -> Self {
        Self {
            cells: vec![Cell::blank(Style::default()); columns],
            marks: Vec::new(),
            live: 0,
        }
    }

    fn set(&mut self, column: usize, mut cell: Cell, marks: &[char]) {
        self.live -= usize::from(self.cells[column].marks_len);
        if marks.is_empty() {
            cell.marks_start = 0;
            cell.marks_len = 0;
        } else {
            // The arena stays below `2 * live + 64 + MAX_COMBINING_MARKS` (compaction), with
            // `live` at most 2048 columns of 16 marks: far below `u32::MAX`.
            cell.marks_start = self.marks.len() as u32;
            // At most `MAX_COMBINING_MARKS` (16), checked before.
            cell.marks_len = marks.len() as u8;
            self.marks.extend_from_slice(marks);
            self.live += marks.len();
        }
        self.cells[column] = cell;
    }

    /// Drops the arena's garbage once it outgrows what is in use; amortised constant time.
    fn compact(&mut self) {
        if self.marks.len() <= 2 * self.live + 64 {
            return;
        }
        let mut marks = Vec::with_capacity(self.live);
        for cell in &mut self.cells {
            if cell.marks_len > 0 {
                let start = cell.marks_start as usize;
                let end = start + usize::from(cell.marks_len);
                cell.marks_start = marks.len() as u32;
                marks.extend_from_slice(&self.marks[start..end]);
            }
        }
        self.marks = marks;
    }

    fn view(&self, column: usize) -> Option<CellView<'_>> {
        let cell = self.cells.get(column)?;
        let start = cell.marks_start as usize;
        Some(CellView {
            base: cell.base,
            marks: self
                .marks
                .get(start..start + usize::from(cell.marks_len))
                .unwrap_or_default(),
            style: cell.style,
            width: cell.width,
        })
    }
}

/// The window's copy of a terminal grid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GridModel {
    size: GridSize,
    rows: Vec<Row>,
    /// Resizes the window sent, as `(number, size)`, not yet confirmed by a frame end.
    requested: VecDeque<(u64, GridSize)>,
    /// Resizes sent.
    sent: u64,
    /// Resizes the last frame end confirmed, and the size they left.
    confirmed: u64,
    confirmed_size: GridSize,
    /// The last frame that ended.
    drawn: u64,
    /// The frame whose chunks are arriving, its size and the cells it covered so far.
    pending: Option<(u64, GridSize, usize)>,
    last_end: Option<FrameEnd>,
}

impl GridModel {
    /// A blank model of the size the terminal started with (clamped into the limits, as the
    /// worker clamps it).
    pub fn new(size: GridSize) -> Self {
        let size = GridSize::clamped(size.columns, size.rows);
        Self {
            size,
            rows: blank_rows(size),
            requested: VecDeque::new(),
            sent: 0,
            confirmed: 0,
            confirmed_size: size,
            drawn: 0,
            pending: None,
            last_end: None,
        }
    }

    /// The grid size.
    pub fn size(&self) -> GridSize {
        self.size
    }

    /// The end of the last complete frame: cursor, modes, selection and search.
    pub fn frame(&self) -> Option<&FrameEnd> {
        self.last_end.as_ref()
    }

    /// Resizes sent and not yet shown by a frame.
    pub fn pending_resizes(&self) -> usize {
        self.requested.len()
    }

    /// Records a resize the window is sending (call it for every
    /// [`crate::TerminalCommand::Resize`], in order). Refused when
    /// [`MAX_PENDING_RESIZES`] wait for a frame already: the window sends the size later.
    pub fn request_size(&mut self, size: GridSize) -> Result<(), ModelError> {
        if self.requested.len() == MAX_PENDING_RESIZES {
            return Err(ModelError::TooManyResizes);
        }
        self.sent += 1;
        self.requested
            .push_back((self.sent, GridSize::clamped(size.columns, size.rows)));
        Ok(())
    }

    /// The size the worker has once it applied every resize sent: the last one asked for, or
    /// the drawn size when none waits. Answers to commands sent now refer to it.
    pub fn latest_size(&self) -> GridSize {
        self.requested.back().map_or(self.size, |(_, size)| *size)
    }

    /// The cell at `line`, `column`, if inside the grid.
    pub fn cell(&self, line: u16, column: u16) -> Option<CellView<'_>> {
        if column >= self.size.columns {
            return None;
        }
        self.rows.get(usize::from(line))?.view(usize::from(column))
    }

    /// The text of a row, wide characters once.
    pub fn row_text(&self, line: u16) -> String {
        let mut text = String::new();
        for column in 0..self.size.columns {
            if let Some(cell) = self.cell(line, column) {
                cell.push_text(&mut text);
            }
        }
        text
    }

    fn expected_frame(&self) -> u64 {
        self.drawn + 1
    }

    fn check_frame(&self, frame: u64) -> Result<(), ModelError> {
        let expected = self.expected_frame();
        if frame != expected {
            return Err(ModelError::FrameOutOfOrder {
                got: frame,
                expected,
            });
        }
        Ok(())
    }

    /// Whether some frame may have `size`: the size of the last confirmed resize or of one
    /// still waiting.
    fn may_have(&self, size: GridSize) -> bool {
        size == self.confirmed_size || self.requested.iter().any(|(_, s)| *s == size)
    }

    fn check_size(&self, size: GridSize, frame: u64) -> Result<(), ModelError> {
        if !size.is_valid() {
            return Err(ModelError::InvalidSize {
                columns: size.columns,
                rows: size.rows,
            });
        }
        if let Some((pending, pending_size, _)) = self.pending
            && pending == frame
            && pending_size != size
        {
            return Err(ModelError::SizeChangedWithinFrame { frame });
        }
        if !self.may_have(size) {
            return Err(ModelError::SizeNotRequested {
                columns: size.columns,
                rows: size.rows,
            });
        }
        Ok(())
    }

    fn resize_to(&mut self, size: GridSize) {
        if size != self.size {
            self.size = size;
            self.rows = blank_rows(size);
        }
    }

    /// Applies the changed rows of a frame. The chunk is checked whole before anything changes.
    pub fn apply_rows(&mut self, chunk: &RowsChunk) -> Result<(), ModelError> {
        let size = chunk.size;
        let frame = chunk.frame;
        self.check_frame(frame)?;
        self.check_size(size, frame)?;
        if chunk.patches.is_empty() {
            return Err(ModelError::Empty { frame });
        }
        let mut cells = 0usize;
        for patch in chunk.patches.iter() {
            if patch.line >= size.rows {
                return Err(ModelError::LineOutOfRange { line: patch.line });
            }
            if patch.spans.is_empty() {
                return Err(ModelError::Empty { frame });
            }
            let mut covered = usize::from(patch.column);
            for span in patch.spans.iter() {
                covered +=
                    span_columns(span).ok_or(ModelError::InvalidSpan { line: patch.line })?;
            }
            if covered > usize::from(size.columns) {
                return Err(ModelError::ColumnsOutOfRange { line: patch.line });
            }
            cells += covered - usize::from(patch.column);
        }
        let covered_before = match self.pending {
            Some((pending, _, covered)) if pending == frame => covered,
            _ => 0,
        };
        let total = covered_before + cells;
        if total > usize::from(size.columns) * usize::from(size.rows) {
            return Err(ModelError::FrameTooLarge { frame });
        }
        self.pending = Some((frame, size, total));
        self.resize_to(size);
        for patch in chunk.patches.iter() {
            let row = &mut self.rows[usize::from(patch.line)];
            let mut column = usize::from(patch.column);
            for span in patch.spans.iter() {
                column = write_span(row, column, span);
            }
            row.compact();
        }
        Ok(())
    }

    /// Ends a frame: the window may draw it now.
    pub fn apply_frame(&mut self, end: &FrameEnd) -> Result<(), ModelError> {
        let size = end.size;
        self.check_frame(end.frame)?;
        self.check_size(size, end.frame)?;
        // The size must be the one the reported resize left.
        if end.resizes < self.confirmed || end.resizes > self.sent {
            return Err(ModelError::ResizesOutOfOrder {
                got: end.resizes,
                sent: self.sent,
                confirmed: self.confirmed,
            });
        }
        let expected = if end.resizes == self.confirmed {
            self.confirmed_size
        } else {
            self.requested
                .iter()
                .find(|(n, _)| *n == end.resizes)
                .map_or(self.confirmed_size, |(_, s)| *s)
        };
        if size != expected {
            return Err(ModelError::SizeNotRequested {
                columns: size.columns,
                rows: size.rows,
            });
        }
        check_end(end)?;
        self.resize_to(size);
        while self
            .requested
            .front()
            .is_some_and(|(n, _)| *n <= end.resizes)
        {
            self.requested.pop_front();
        }
        self.confirmed = end.resizes;
        self.confirmed_size = size;
        self.pending = None;
        self.drawn = end.frame;
        self.last_end = Some(end.clone());
        Ok(())
    }
}

fn blank_rows(size: GridSize) -> Vec<Row> {
    vec![Row::new(usize::from(size.columns)); usize::from(size.rows)]
}

/// Whether a character may be drawn at all: no control or bidirectional control.
fn drawable(c: char) -> bool {
    !c.is_control() && !is_bidi_control(c)
}

/// The columns a span covers, if it is valid as the worker must send it ([`Span`]).
fn span_columns(span: &Span) -> Option<usize> {
    match span {
        Span::Text { text, .. } => {
            let mut columns = 0;
            for c in text.chars() {
                if !drawable(c) || c.width() != Some(1) {
                    return None;
                }
                columns += 1;
            }
            (columns > 0).then_some(columns)
        }
        Span::Cluster { text, wide, .. } => {
            let mut chars = text.chars();
            let base = chars.next()?;
            let width = if *wide { 2 } else { 1 };
            if !drawable(base) || base.width() != Some(width) {
                return None;
            }
            let mut marks = 0;
            for mark in chars {
                if !drawable(mark) || mark.width() != Some(0) {
                    return None;
                }
                marks += 1;
            }
            (marks <= MAX_COMBINING_MARKS).then_some(width)
        }
        Span::Blank { count, .. } => (*count > 0).then_some(usize::from(*count)),
    }
}

/// Writes a checked span into `row` from `column`; returns the column after it.
fn write_span(row: &mut Row, mut column: usize, span: &Span) -> usize {
    let style = *span.style();
    match span {
        Span::Text { text, .. } => {
            for c in text.chars() {
                row.set(
                    column,
                    Cell {
                        base: c,
                        ..Cell::blank(style)
                    },
                    &[],
                );
                column += 1;
            }
        }
        Span::Cluster { text, wide, .. } => {
            let mut chars = text.chars();
            let base = chars.next().unwrap_or(' ');
            let mut marks = ['\0'; MAX_COMBINING_MARKS];
            let mut count = 0;
            for (slot, mark) in marks.iter_mut().zip(chars) {
                *slot = mark;
                count += 1;
            }
            let width = if *wide {
                CellWidth::WideHead
            } else {
                CellWidth::Single
            };
            row.set(
                column,
                Cell {
                    base,
                    width,
                    ..Cell::blank(style)
                },
                &marks[..count],
            );
            column += 1;
            if *wide {
                row.set(
                    column,
                    Cell {
                        width: CellWidth::WideTail,
                        ..Cell::blank(style)
                    },
                    &[],
                );
                column += 1;
            }
        }
        Span::Blank { count, .. } => {
            for _ in 0..*count {
                row.set(column, Cell::blank(style), &[]);
                column += 1;
            }
        }
    }
    column
}

fn segment_inside(segment: &RowSegment, size: GridSize) -> bool {
    segment.line < size.rows && segment.first <= segment.last && segment.last < size.columns
}

/// The checks of a frame end that do not depend on the model.
fn check_end(end: &FrameEnd) -> Result<(), ModelError> {
    let size = end.size;
    if let Some(p) = end.cursor.position {
        let last = if end.cursor.wide {
            u32::from(p.column) + 1
        } else {
            u32::from(p.column)
        };
        if p.line >= size.rows || last >= u32::from(size.columns) {
            return Err(ModelError::CursorOutOfRange);
        }
    }
    let selection = &end.selection;
    if !selection.active && !selection.segments.is_empty() {
        return Err(ModelError::OverlayOutOfRange);
    }
    let mut previous: Option<u16> = None;
    for segment in selection.segments.iter() {
        if !segment_inside(segment, size) || previous.is_some_and(|p| segment.line <= p) {
            return Err(ModelError::OverlayOutOfRange);
        }
        previous = Some(segment.line);
    }
    let search = &end.search;
    if !search.active && (!search.highlights.is_empty() || search.truncated) {
        return Err(ModelError::OverlayOutOfRange);
    }
    if search
        .highlights
        .iter()
        .any(|h| !segment_inside(&h.segment, size))
    {
        return Err(ModelError::OverlayOutOfRange);
    }
    let viewport = end.viewport;
    if viewport.offset > viewport.history || viewport.history > MAX_SCROLLBACK_LINES {
        return Err(ModelError::ViewportOutOfRange);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use my_cm_ipc::{BoundedString, BoundedVec};

    use super::*;
    use crate::grid::{
        CellPosition, Cursor, Highlight, Modes, RowPatch, SearchOverlay, SelectionOverlay, Viewport,
    };

    fn size(columns: u16, rows: u16) -> GridSize {
        GridSize { columns, rows }
    }

    fn text(s: &str) -> Span {
        Span::Text {
            style: Style::default(),
            text: BoundedString::new(s).unwrap(),
        }
    }

    fn cluster(s: &str, wide: bool) -> Span {
        Span::Cluster {
            style: Style::default(),
            text: BoundedString::new(s).unwrap(),
            wide,
        }
    }

    fn chunk(frame: u64, columns: u16, rows: u16, patches: Vec<RowPatch>) -> RowsChunk {
        RowsChunk {
            frame,
            size: size(columns, rows),
            patches: BoundedVec::new(patches).unwrap(),
        }
    }

    fn patch(line: u16, column: u16, spans: Vec<Span>) -> RowPatch {
        RowPatch {
            line,
            column,
            spans: BoundedVec::new(spans).unwrap(),
        }
    }

    fn end(frame: u64, columns: u16, rows: u16) -> FrameEnd {
        FrameEnd {
            frame,
            size: size(columns, rows),
            resizes: 0,
            viewport: Viewport::default(),
            cursor: Cursor::default(),
            modes: Modes::default(),
            selection: SelectionOverlay::default(),
            search: SearchOverlay::default(),
        }
    }

    #[test]
    fn applies_text_clusters_and_blanks() {
        let mut m = GridModel::new(size(8, 2));
        let spans = vec![
            text("ab"),
            cluster("漢", true),
            cluster("e\u{301}", false),
            Span::Blank {
                style: Style::default(),
                count: 3,
            },
        ];
        m.apply_rows(&chunk(1, 8, 2, vec![patch(1, 0, spans)]))
            .unwrap();
        m.apply_frame(&end(1, 8, 2)).unwrap();
        assert_eq!(m.row_text(1), "ab漢e\u{301}   ");
        assert_eq!(m.cell(1, 3).unwrap().width, CellWidth::WideTail);
        assert_eq!(m.cell(1, 4).unwrap().marks, ['\u{301}']);
        assert_eq!(m.row_text(0), "        ");
    }

    #[test]
    fn rejects_patches_outside_the_grid_without_changing_it() {
        let mut m = GridModel::new(size(4, 2));
        m.apply_rows(&chunk(1, 4, 2, vec![patch(0, 0, vec![text("abcd")])]))
            .unwrap();
        m.apply_frame(&end(1, 4, 2)).unwrap();
        let before = m.clone();
        let cases = [
            (
                chunk(2, 4, 2, vec![patch(2, 0, vec![text("x")])]),
                ModelError::LineOutOfRange { line: 2 },
            ),
            (
                chunk(2, 4, 2, vec![patch(0, 2, vec![text("xyz")])]),
                ModelError::ColumnsOutOfRange { line: 0 },
            ),
            (
                chunk(2, 4, 2, vec![patch(0, 0, vec![text("\x1b")])]),
                ModelError::InvalidSpan { line: 0 },
            ),
            (
                chunk(2, 1, 2, vec![patch(0, 0, vec![text("a")])]),
                ModelError::InvalidSize {
                    columns: 1,
                    rows: 2,
                },
            ),
            (chunk(2, 4, 2, vec![]), ModelError::Empty { frame: 2 }),
            (
                chunk(2, 4, 2, vec![patch(0, 0, vec![])]),
                ModelError::Empty { frame: 2 },
            ),
        ];
        for (c, error) in cases {
            assert_eq!(m.apply_rows(&c), Err(error));
            assert_eq!(m, before);
        }
    }

    #[test]
    fn spans_must_draw_in_the_cells_they_claim() {
        let mut m = GridModel::new(size(8, 1));
        for bad in [
            text("漢"),
            text("a\u{301}"),
            text("a\u{202E}b"),
            cluster("a", true),
            cluster("漢", false),
            cluster("e\u{202E}", false),
            cluster("ex", false),
            cluster(
                &format!("e{}", "\u{301}".repeat(MAX_COMBINING_MARKS + 1)),
                false,
            ),
            Span::Blank {
                style: Style::default(),
                count: 0,
            },
        ] {
            assert_eq!(
                m.apply_rows(&chunk(1, 8, 1, vec![patch(0, 0, vec![bad.clone()])])),
                Err(ModelError::InvalidSpan { line: 0 }),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_frame_covers_each_cell_once_at_most() {
        let mut m = GridModel::new(size(4, 1));
        m.apply_rows(&chunk(1, 4, 1, vec![patch(0, 0, vec![text("abcd")])]))
            .unwrap();
        assert_eq!(
            m.apply_rows(&chunk(1, 4, 1, vec![patch(0, 0, vec![text("a")])])),
            Err(ModelError::FrameTooLarge { frame: 1 })
        );
    }

    #[test]
    fn rejects_frames_out_of_order() {
        let mut m = GridModel::new(size(4, 2));
        assert_eq!(
            m.apply_frame(&end(2, 4, 2)),
            Err(ModelError::FrameOutOfOrder {
                got: 2,
                expected: 1
            })
        );
        m.apply_frame(&end(1, 4, 2)).unwrap();
        assert_eq!(
            m.apply_frame(&end(1, 4, 2)),
            Err(ModelError::FrameOutOfOrder {
                got: 1,
                expected: 2
            })
        );
    }

    #[test]
    fn only_requested_sizes_are_accepted() {
        let mut m = GridModel::new(size(4, 1));
        assert_eq!(
            m.apply_frame(&end(1, 5, 1)),
            Err(ModelError::SizeNotRequested {
                columns: 5,
                rows: 1
            })
        );
        m.request_size(size(5, 1)).unwrap();
        m.request_size(size(4, 1)).unwrap();
        m.request_size(size(5, 1)).unwrap();
        // Before the worker applied any: the old size.
        m.apply_frame(&end(1, 4, 1)).unwrap();
        // The first resize applied: its size, and no other.
        let mut e = end(2, 4, 1);
        e.resizes = 1;
        assert!(matches!(
            m.apply_frame(&e),
            Err(ModelError::SizeNotRequested { .. })
        ));
        e.size = size(5, 1);
        m.apply_frame(&e).unwrap();
        assert_eq!(m.row_text(0), "     ");
        // All three applied.
        let mut e = end(3, 5, 1);
        e.resizes = 3;
        m.apply_frame(&e).unwrap();
        assert_eq!(m.pending_resizes(), 0);
        let mut e = end(4, 5, 1);
        e.resizes = 4;
        assert!(matches!(
            m.apply_frame(&e),
            Err(ModelError::ResizesOutOfOrder { got: 4, .. })
        ));
    }

    #[test]
    fn too_many_resizes_wait_for_a_frame() {
        let mut m = GridModel::new(size(4, 1));
        for i in 0..MAX_PENDING_RESIZES {
            m.request_size(size(5 + (i % 2) as u16, 1)).unwrap();
        }
        assert_eq!(m.request_size(size(9, 1)), Err(ModelError::TooManyResizes));
    }

    #[test]
    fn a_new_size_starts_blank_and_cannot_change_within_a_frame() {
        let mut m = GridModel::new(size(4, 1));
        m.request_size(size(5, 1)).unwrap();
        m.apply_rows(&chunk(1, 4, 1, vec![patch(0, 0, vec![text("abcd")])]))
            .unwrap();
        m.apply_frame(&end(1, 4, 1)).unwrap();
        let mut e = end(2, 5, 1);
        e.resizes = 1;
        m.apply_frame(&e).unwrap();
        assert_eq!(m.row_text(0), "     ");
        m.request_size(size(6, 1)).unwrap();
        m.apply_rows(&chunk(3, 5, 1, vec![patch(0, 0, vec![text("a")])]))
            .unwrap();
        let mut e = end(3, 6, 1);
        e.resizes = 2;
        assert_eq!(
            m.apply_frame(&e),
            Err(ModelError::SizeChangedWithinFrame { frame: 3 })
        );
    }

    #[test]
    fn frame_ends_stay_inside_the_grid() {
        let mut m = GridModel::new(size(4, 2));
        let at = |line, column| Some(CellPosition { line, column });
        let mut bad = Vec::new();
        let mut e = end(1, 4, 2);
        e.cursor.position = at(2, 0);
        bad.push((e, ModelError::CursorOutOfRange));
        let mut e = end(1, 4, 2);
        e.cursor.position = at(0, 3);
        e.cursor.wide = true;
        bad.push((e, ModelError::CursorOutOfRange));
        let segment = |line, first, last| RowSegment { line, first, last };
        for s in [segment(2, 0, 0), segment(0, 2, 1), segment(0, 0, 4)] {
            let mut e = end(1, 4, 2);
            e.selection = SelectionOverlay {
                active: true,
                segments: BoundedVec::new(vec![s]).unwrap(),
            };
            bad.push((e, ModelError::OverlayOutOfRange));
            let mut e = end(1, 4, 2);
            e.search = SearchOverlay {
                active: true,
                highlights: BoundedVec::new(vec![Highlight {
                    segment: s,
                    focused: false,
                }])
                .unwrap(),
                truncated: false,
            };
            bad.push((e, ModelError::OverlayOutOfRange));
        }
        let mut e = end(1, 4, 2);
        e.selection = SelectionOverlay {
            active: true,
            segments: BoundedVec::new(vec![segment(1, 0, 0), segment(1, 1, 1)]).unwrap(),
        };
        bad.push((e, ModelError::OverlayOutOfRange));
        let mut e = end(1, 4, 2);
        e.selection.segments = BoundedVec::new(vec![segment(0, 0, 0)]).unwrap();
        bad.push((e, ModelError::OverlayOutOfRange));
        let mut e = end(1, 4, 2);
        e.viewport = Viewport {
            offset: 5,
            history: 4,
        };
        bad.push((e, ModelError::ViewportOutOfRange));
        let mut e = end(1, 4, 2);
        e.viewport.history = MAX_SCROLLBACK_LINES + 1;
        bad.push((e, ModelError::ViewportOutOfRange));
        let before = m.clone();
        for (e, error) in bad {
            assert_eq!(m.apply_frame(&e), Err(error), "{e:?}");
            assert_eq!(m, before);
        }
        let mut e = end(1, 4, 2);
        e.cursor.position = at(1, 2);
        e.cursor.wide = true;
        m.apply_frame(&e).unwrap();
    }

    #[test]
    fn marks_are_kept_in_a_compact_arena() {
        let mut m = GridModel::new(size(2, 1));
        for frame in 1..=200u64 {
            let spans = vec![
                cluster("e\u{301}\u{302}", false),
                cluster("a\u{300}", false),
            ];
            m.apply_rows(&chunk(frame, 2, 1, vec![patch(0, 0, spans)]))
                .unwrap();
            m.apply_frame(&end(frame, 2, 1)).unwrap();
        }
        assert_eq!(m.row_text(0), "e\u{301}\u{302}a\u{300}");
        assert!(m.rows[0].marks.len() <= 2 * m.rows[0].live + 64 + MAX_COMBINING_MARKS);
    }
}
