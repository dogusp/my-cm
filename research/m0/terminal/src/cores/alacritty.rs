//! `alacritty_terminal` (crates.io), driven by its re-exported `vte` processor.

use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, Osc52, Term};
use alacritty_terminal::vte::ansi::{self, NamedColor, Processor, Rgb, StdSyncHandler};

use super::palette_rgb;
use crate::{Attrs, CellInfo, Color, Core, Underline};

type ColorFormat = Arc<dyn Fn(Rgb) -> String + Sync + Send + 'static>;

/// Replies in the order the core produced them; colour queries are resolved
/// against the core's own colour table when they are collected, as an
/// embedder does.
enum Reply {
    Bytes(Vec<u8>),
    Color(usize, ColorFormat),
}

#[derive(Clone)]
pub struct Listener {
    queue: Arc<Mutex<Vec<Reply>>>,
    title: Arc<Mutex<Option<String>>>,
    size: Arc<Mutex<(usize, usize)>>,
}

impl Listener {
    fn push(&self, bytes: Vec<u8>) {
        self.queue
            .lock()
            .expect("poisoned")
            .push(Reply::Bytes(bytes));
    }
}

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        match event {
            Event::PtyWrite(text) => self.push(text.into_bytes()),
            Event::ColorRequest(index, format) => {
                self.queue
                    .lock()
                    .expect("poisoned")
                    .push(Reply::Color(index, format));
            }
            Event::TextAreaSizeRequest(format) => {
                // A fixed 10x20 px cell, as an embedder would report it.
                let (cols, rows) = *self.size.lock().expect("poisoned");
                let size = WindowSize {
                    num_lines: rows as u16,
                    num_cols: cols as u16,
                    cell_width: 10,
                    cell_height: 20,
                };
                self.push(format(size).into_bytes());
            }
            Event::Title(t) => *self.title.lock().expect("poisoned") = Some(t),
            Event::ResetTitle => *self.title.lock().expect("poisoned") = None,
            // Clipboard reads are never answered (untrusted-remote skill);
            // stores are dropped here.
            _ => {}
        }
    }
}

struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

pub struct Alacritty {
    pub term: Term<Listener>,
    pub parser: Processor<StdSyncHandler>,
    listener: Listener,
}

impl Alacritty {
    pub fn new(cols: usize, rows: usize, scrollback: usize) -> Self {
        let listener = Listener {
            queue: Arc::default(),
            title: Arc::default(),
            size: Arc::new(Mutex::new((cols, rows))),
        };
        let config = Config {
            scrolling_history: scrollback,
            kitty_keyboard: true,
            osc52: Osc52::Disabled,
            ..Config::default()
        };
        let term = Term::new(config, &Size { cols, rows }, listener.clone());
        Self {
            term,
            parser: Processor::new(),
            listener,
        }
    }
}

fn color(c: ansi::Color, default: NamedColor) -> Color {
    match c {
        ansi::Color::Named(n) if n == default => Color::Default,
        ansi::Color::Named(n) => {
            let i = n as usize;
            if i < 16 {
                Color::Indexed(i as u8)
            } else {
                // Dim and bright variants of the defaults: treat as default.
                Color::Default
            }
        }
        ansi::Color::Indexed(i) => Color::Indexed(i),
        ansi::Color::Spec(rgb) => Color::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

impl Core for Alacritty {
    fn name(&self) -> &'static str {
        "alacritty_terminal"
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut self.term, bytes);
    }

    fn take_replies(&mut self, out: &mut Vec<u8>) {
        let queue = std::mem::take(&mut *self.listener.queue.lock().expect("poisoned"));
        for r in queue {
            match r {
                Reply::Bytes(b) => out.extend_from_slice(&b),
                Reply::Color(index, format) => {
                    let rgb = self.term.colors()[index].unwrap_or_else(|| {
                        let (r, g, b) = palette_rgb(index);
                        Rgb { r, g, b }
                    });
                    out.extend_from_slice(format(rgb).as_bytes());
                }
            }
        }
    }

    fn answers_queries(&self) -> bool {
        true
    }

    fn size(&self) -> (usize, usize) {
        (self.term.columns(), self.term.screen_lines())
    }

    fn cursor(&self) -> (usize, usize) {
        let p = self.term.grid().cursor.point;
        (p.column.0, p.line.0.max(0) as usize)
    }

    fn cell(&self, col: usize, row: usize) -> CellInfo {
        let cell = &self.term.grid()[Line(row as i32)][Column(col)];
        let f = cell.flags;
        if f.contains(Flags::WIDE_CHAR_SPACER) {
            return CellInfo {
                text: String::new(),
                width: 0,
                attrs: Attrs::default(),
            };
        }
        let mut text = String::new();
        // alacritty_terminal keeps a TAB character in the cell a tab moved
        // over (to copy tabs back out); it draws as a blank.
        if (cell.c != ' ' && cell.c != '\t') || cell.zerowidth().is_some() {
            text.push(cell.c);
            if let Some(zw) = cell.zerowidth() {
                text.extend(zw.iter());
            }
        }
        let underline = if f.contains(Flags::DOUBLE_UNDERLINE) {
            Underline::Double
        } else if f.contains(Flags::UNDERLINE) {
            Underline::Single
        } else if f.intersects(Flags::ALL_UNDERLINES) {
            Underline::Other
        } else {
            Underline::None
        };
        CellInfo {
            text,
            width: if f.contains(Flags::WIDE_CHAR) { 2 } else { 1 },
            attrs: Attrs {
                bold: f.contains(Flags::BOLD),
                faint: f.contains(Flags::DIM),
                italic: f.contains(Flags::ITALIC),
                underline,
                // alacritty_terminal does not store blink.
                blink: false,
                inverse: f.contains(Flags::INVERSE),
                hidden: f.contains(Flags::HIDDEN),
                strike: f.contains(Flags::STRIKEOUT),
                fg: color(cell.fg, NamedColor::Foreground),
                bg: color(cell.bg, NamedColor::Background),
            },
        }
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        *self.listener.size.lock().expect("poisoned") = (cols, rows);
        self.term.resize(Size { cols, rows });
    }

    fn scrollback_len(&self) -> Option<usize> {
        Some(self.term.grid().history_size())
    }

    fn title(&self) -> Option<String> {
        self.listener.title.lock().expect("poisoned").clone()
    }
}
