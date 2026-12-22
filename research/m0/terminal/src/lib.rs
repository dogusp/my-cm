//! M0 measurement: which terminal emulator core my-cm uses.
//!
//! Every candidate core is wrapped behind the same small [`Core`] trait so the
//! esctest harness, the throughput runs, the hostile-input runs and the fuzz
//! targets treat them identically. The trait only exposes what the
//! measurements need: feed bytes, collect the bytes the core wants to send
//! back to the remote side, and read the visible grid.
//!
//! This is research code. None of it goes into the product.

pub mod cores;
pub mod fuzzing;
pub mod intercept;
pub mod pty;
pub mod workloads;

/// A colour as stored in a cell, normalised across cores.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Color {
    /// The default foreground or background.
    #[default]
    Default,
    /// One of the 256 palette entries.
    Indexed(u8),
    /// A direct (true) colour.
    Rgb(u8, u8, u8),
}

/// Underline style, normalised across cores.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Underline {
    #[default]
    None,
    Single,
    Double,
    /// Curly, dotted, dashed: anything the SGR 4:n sub-parameters select.
    Other,
}

/// The rendition of one cell, normalised across cores.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attrs {
    pub bold: bool,
    pub faint: bool,
    pub italic: bool,
    pub underline: Underline,
    pub blink: bool,
    pub inverse: bool,
    pub hidden: bool,
    pub strike: bool,
    pub fg: Color,
    pub bg: Color,
}

/// One cell of the visible grid.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CellInfo {
    /// The grapheme in the cell (base character plus combining marks).
    /// Empty for a blank cell and for the spacer half of a wide character.
    pub text: String,
    /// Columns the cell's grapheme occupies: 1 or 2, 0 for a spacer.
    pub width: u8,
    pub attrs: Attrs,
}

/// What the harnesses need from a terminal emulator core.
pub trait Core {
    /// The candidate's crate name.
    fn name(&self) -> &'static str;

    /// Feeds bytes written by the remote side (the pty master's output).
    fn feed(&mut self, bytes: &[u8]);

    /// Appends the bytes the core wants written back to the remote side
    /// (answers to DA, DSR, DECRQSS…) to `out`, and forgets them.
    fn take_replies(&mut self, out: &mut Vec<u8>);

    /// Whether the core has any way at all to answer the remote side.
    fn answers_queries(&self) -> bool;

    /// Visible size as (columns, rows).
    fn size(&self) -> (usize, usize);

    /// Cursor as (column, row), 0-based, in the visible screen. A column equal
    /// to the width is the pending-wrap state of cores that keep it that way.
    fn cursor(&self) -> (usize, usize);

    /// The cell at (column, row) of the visible screen.
    fn cell(&self, col: usize, row: usize) -> CellInfo;

    /// Changes the visible size.
    fn resize(&mut self, cols: usize, rows: usize);

    /// Number of lines kept in scrollback right now, if the core exposes it.
    fn scrollback_len(&self) -> Option<usize>;

    /// The window title the remote side set, if any.
    fn title(&self) -> Option<String>;

    /// The text of one visible row, blanks as spaces, wide spacers skipped.
    fn row_text(&self, row: usize) -> String {
        let (cols, _) = self.size();
        let mut s = String::new();
        for col in 0..cols {
            let c = self.cell(col, row);
            if c.width == 0 {
                continue;
            }
            if c.text.is_empty() {
                s.push(' ');
            } else {
                s.push_str(&c.text);
            }
        }
        s
    }
}

/// The names accepted by [`cores::make`].
pub const CORE_NAMES: [&str; 5] = ["alacritty", "wezterm", "rio", "vt100", "avt"];
