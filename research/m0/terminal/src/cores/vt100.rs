//! `vt100` (crates.io): a screen-scraping parser with no reply channel.

use std::sync::{Arc, Mutex};

use super::ReplySink;
use crate::{Attrs, CellInfo, Color, Core, Underline};

#[derive(Default)]
pub struct Callbacks {
    title: Arc<Mutex<Option<String>>>,
    // vt100 has no way to answer the remote side; this stays empty.
    _replies: ReplySink,
}

impl vt100::Callbacks for Callbacks {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        *self.title.lock().expect("poisoned") = Some(String::from_utf8_lossy(title).into_owned());
    }
}

pub struct Vt100 {
    pub parser: vt100::Parser<Callbacks>,
}

impl Vt100 {
    pub fn new(cols: usize, rows: usize, scrollback: usize) -> Self {
        Self {
            parser: vt100::Parser::new_with_callbacks(
                nz(rows),
                nz(cols),
                scrollback,
                Callbacks::default(),
            ),
        }
    }
}

fn nz(v: usize) -> std::num::NonZeroU16 {
    std::num::NonZeroU16::new(v.clamp(1, u16::MAX as usize) as u16).expect("clamped to >= 1")
}

fn color(c: vt100::Color) -> Color {
    match c {
        vt100::Color::Default => Color::Default,
        vt100::Color::Idx(i) => Color::Indexed(i),
        vt100::Color::Rgb(r, g, b) => Color::Rgb(r, g, b),
    }
}

impl Core for Vt100 {
    fn name(&self) -> &'static str {
        "vt100"
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
    }

    fn take_replies(&mut self, _out: &mut Vec<u8>) {}

    fn answers_queries(&self) -> bool {
        false
    }

    fn size(&self) -> (usize, usize) {
        let (rows, cols) = self.parser.screen().size();
        (cols.get() as usize, rows.get() as usize)
    }

    fn cursor(&self) -> (usize, usize) {
        let (row, col) = self.parser.screen().cursor_position();
        (col as usize, row as usize)
    }

    fn cell(&self, col: usize, row: usize) -> CellInfo {
        let Some(cell) = self.parser.screen().cell(row as u16, col as u16) else {
            return CellInfo::default();
        };
        if cell.is_wide_continuation() {
            return CellInfo {
                text: String::new(),
                width: 0,
                attrs: Attrs::default(),
            };
        }
        let text = if cell.contents() == " " {
            String::new()
        } else {
            cell.contents().to_string()
        };
        CellInfo {
            text,
            width: if cell.is_wide() { 2 } else { 1 },
            attrs: Attrs {
                bold: cell.bold(),
                faint: cell.dim(),
                italic: cell.italic(),
                underline: if cell.underline() {
                    Underline::Single
                } else {
                    Underline::None
                },
                blink: false,
                inverse: cell.inverse(),
                hidden: false,
                strike: false,
                fg: color(cell.fgcolor()),
                bg: color(cell.bgcolor()),
            },
        }
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        self.parser.screen_mut().set_size(nz(rows), nz(cols));
    }

    fn scrollback_len(&self) -> Option<usize> {
        None
    }

    fn title(&self) -> Option<String> {
        self.parser
            .callbacks()
            .title
            .lock()
            .expect("poisoned")
            .clone()
    }
}
