//! `wezterm-term` (not on crates.io; built from a pinned wezterm checkout).

use std::sync::Arc;

use wezterm_term::color::{ColorAttribute, ColorPalette};
use wezterm_term::{
    Blink, Intensity, Terminal, TerminalConfiguration, TerminalSize, Underline as WzUnderline,
};

use super::ReplySink;
use crate::{Attrs, CellInfo, Color, Core, Underline};

#[derive(Debug)]
struct Config {
    scrollback: usize,
}

impl TerminalConfiguration for Config {
    fn scrollback_size(&self) -> usize {
        self.scrollback
    }

    fn color_palette(&self) -> ColorPalette {
        ColorPalette::default()
    }

    fn enable_kitty_keyboard(&self) -> bool {
        true
    }
    // Everything else keeps wezterm-term's defaults: title reporting off,
    // DECRQCRA off, kitty graphics off.
}

pub struct Wezterm {
    pub term: Terminal,
    replies: ReplySink,
}

impl Wezterm {
    pub fn new(cols: usize, rows: usize, scrollback: usize) -> Self {
        let replies = ReplySink::default();
        let size = TerminalSize {
            rows,
            cols,
            pixel_width: cols * 10,
            pixel_height: rows * 20,
            dpi: 96,
        };
        let term = Terminal::new(
            size,
            Arc::new(Config { scrollback }),
            "m0-terminal",
            "0",
            Box::new(replies.clone()),
        );
        Self { term, replies }
    }
}

fn color(c: ColorAttribute) -> Color {
    let to_u8 = |v: f32| (v * 255.0).round().clamp(0.0, 255.0) as u8;
    match c {
        ColorAttribute::Default => Color::Default,
        ColorAttribute::PaletteIndex(i) => Color::Indexed(i),
        ColorAttribute::TrueColorWithPaletteFallback(t, _)
        | ColorAttribute::TrueColorWithDefaultFallback(t) => {
            Color::Rgb(to_u8(t.0), to_u8(t.1), to_u8(t.2))
        }
    }
}

impl Core for Wezterm {
    fn name(&self) -> &'static str {
        "wezterm-term"
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.term.advance_bytes(bytes);
    }

    fn take_replies(&mut self, out: &mut Vec<u8>) {
        self.replies.drain_into(out);
    }

    fn answers_queries(&self) -> bool {
        true
    }

    fn size(&self) -> (usize, usize) {
        let s = self.term.get_size();
        (s.cols, s.rows)
    }

    fn cursor(&self) -> (usize, usize) {
        let c = self.term.cursor_pos();
        (c.x, c.y.max(0) as usize)
    }

    fn cell(&self, col: usize, row: usize) -> CellInfo {
        let screen = self.term.screen();
        let phys = screen.phys_row(row as i64);
        let lines = screen.lines_in_phys_range(phys..phys + 1);
        let Some(line) = lines.first() else {
            return CellInfo {
                text: String::new(),
                width: 1,
                attrs: Attrs::default(),
            };
        };
        // wezterm stores a wide character once, in its first column; the
        // following column has no cell of its own in `visible_cells`.
        for cell in line.visible_cells() {
            let start = cell.cell_index();
            let w = cell.width().max(1);
            if col == start || (col > start && col < start + w) {
                if col != start {
                    return CellInfo {
                        text: String::new(),
                        width: 0,
                        attrs: Attrs::default(),
                    };
                }
                let a = cell.attrs();
                let text = if cell.str() == " " {
                    String::new()
                } else {
                    cell.str().to_string()
                };
                return CellInfo {
                    text,
                    width: w as u8,
                    attrs: Attrs {
                        bold: a.intensity() == Intensity::Bold,
                        faint: a.intensity() == Intensity::Half,
                        italic: a.italic(),
                        underline: match a.underline() {
                            WzUnderline::None => Underline::None,
                            WzUnderline::Single => Underline::Single,
                            WzUnderline::Double => Underline::Double,
                            _ => Underline::Other,
                        },
                        blink: a.blink() != Blink::None,
                        inverse: a.reverse(),
                        hidden: a.invisible(),
                        strike: a.strikethrough(),
                        fg: color(a.foreground()),
                        bg: color(a.background()),
                    },
                };
            }
        }
        CellInfo {
            text: String::new(),
            width: 1,
            attrs: Attrs::default(),
        }
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        self.term.resize(TerminalSize {
            rows,
            cols,
            pixel_width: cols * 10,
            pixel_height: rows * 20,
            dpi: 96,
        });
    }

    fn scrollback_len(&self) -> Option<usize> {
        let screen = self.term.screen();
        Some(
            screen
                .scrollback_rows()
                .saturating_sub(screen.physical_rows),
        )
    }

    fn title(&self) -> Option<String> {
        let t = self.term.get_title();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    }
}
