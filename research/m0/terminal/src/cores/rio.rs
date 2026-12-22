//! `rio-vt` (crates.io): the terminal core extracted from the Rio terminal.

use std::sync::{Arc, Mutex};

use rio_vt::ansi::CursorShape;
use rio_vt::config::colors::{AnsiColor, ColorRgb, NamedColor};
use rio_vt::crosswords::pos::{Column, Line, Pos};
use rio_vt::crosswords::square::{ContentTag, Wide};
use rio_vt::crosswords::style::StyleFlags;
use rio_vt::crosswords::{Crosswords, CrosswordsSize};
use rio_vt::event::{EventListener, RioEvent, WindowId, WindowSize};
use rio_vt::performer::handler::Processor;

use super::palette_rgb;
use crate::{Attrs, CellInfo, Color, Core, Underline};

type ColorFormat = Arc<dyn Fn(ColorRgb) -> String + Sync + Send + 'static>;

/// Replies in the order the core produced them; colour queries are resolved
/// against the core's own colour table when they are collected.
enum Reply {
    Bytes(Vec<u8>),
    Color(usize, ColorFormat),
}

#[derive(Clone, Default)]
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
    fn send_event(&self, event: RioEvent, _id: WindowId) {
        match event {
            RioEvent::PtyWrite(_, text) => self.push(text.into_bytes()),
            RioEvent::ColorRequest(_, index, format) => {
                self.queue
                    .lock()
                    .expect("poisoned")
                    .push(Reply::Color(index, format));
            }
            RioEvent::TextAreaSizeRequest(_, format) => {
                let (cols, rows) = *self.size.lock().expect("poisoned");
                let size = WindowSize {
                    rows: rows as u16,
                    cols: cols as u16,
                    width: (cols * 10) as u16,
                    height: (rows * 20) as u16,
                };
                self.push(format(size).into_bytes());
            }
            RioEvent::Title(_, t) => *self.title.lock().expect("poisoned") = Some(t),
            // Clipboard reads are never answered (untrusted-remote skill).
            _ => {}
        }
    }
}

pub struct Rio {
    pub term: Crosswords<Listener>,
    pub parser: Processor,
    listener: Listener,
}

impl Rio {
    pub fn new(cols: usize, rows: usize, scrollback: usize) -> Self {
        let listener = Listener::default();
        *listener.size.lock().expect("poisoned") = (cols, rows);
        let term = Crosswords::new(
            CrosswordsSize::new(cols, rows),
            CursorShape::Block,
            listener.clone(),
            WindowId::from(0),
            0,
            scrollback,
        );
        Self {
            term,
            parser: Processor::default(),
            listener,
        }
    }
}

fn color(c: AnsiColor, default: NamedColor) -> Color {
    match c {
        AnsiColor::Named(n) if n == default => Color::Default,
        AnsiColor::Named(n) => {
            let i = n as usize;
            if i < 16 {
                Color::Indexed(i as u8)
            } else {
                Color::Default
            }
        }
        AnsiColor::Indexed(i) => Color::Indexed(i),
        AnsiColor::Spec(rgb) => Color::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

impl Core for Rio {
    fn name(&self) -> &'static str {
        "rio-vt"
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
                    let to_u8 = |v: f32| (v * 255.0).round().clamp(0.0, 255.0) as u8;
                    let known = if index < 269 {
                        self.term.colors()[index]
                    } else {
                        None
                    };
                    let rgb = match known {
                        Some(c) => ColorRgb {
                            r: to_u8(c[0]),
                            g: to_u8(c[1]),
                            b: to_u8(c[2]),
                        },
                        None => {
                            let (r, g, b) = palette_rgb(index);
                            ColorRgb { r, g, b }
                        }
                    };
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
        let p = self.term.grid.cursor.pos;
        (p.col.0, p.row.0.max(0) as usize)
    }

    fn cell(&self, col: usize, row: usize) -> CellInfo {
        let pos = Pos::new(Line(row as i32), Column(col));
        let sq = self.term.grid[pos];
        if matches!(sq.wide(), Wide::Spacer) {
            return CellInfo {
                text: String::new(),
                width: 0,
                attrs: Attrs::default(),
            };
        }
        match sq.content_tag() {
            ContentTag::BgPalette => {
                return CellInfo {
                    text: String::new(),
                    width: 1,
                    attrs: Attrs {
                        bg: Color::Indexed(sq.bg_palette_index()),
                        ..Attrs::default()
                    },
                };
            }
            ContentTag::BgRgb => {
                let (r, g, b) = sq.bg_rgb();
                return CellInfo {
                    text: String::new(),
                    width: 1,
                    attrs: Attrs {
                        bg: Color::Rgb(r, g, b),
                        ..Attrs::default()
                    },
                };
            }
            ContentTag::Codepoint => {}
        }
        let mut text: String = self.term.grid.cell_text(pos).collect();
        // Like alacritty_terminal, rio-vt keeps a TAB in cells a tab moved
        // over; it draws as a blank.
        if text == " " || text == "\0" || text == "\t" {
            text.clear();
        }
        let style = self.term.grid.style_of(&sq);
        let f = style.flags;
        let underline = if f.contains(StyleFlags::DOUBLE_UNDERLINE) {
            Underline::Double
        } else if f.contains(StyleFlags::UNDERLINE) {
            Underline::Single
        } else if f.intersects(StyleFlags::ALL_UNDERLINES) {
            Underline::Other
        } else {
            Underline::None
        };
        CellInfo {
            text,
            width: if matches!(sq.wide(), Wide::Wide) {
                2
            } else {
                1
            },
            attrs: Attrs {
                bold: f.contains(StyleFlags::BOLD),
                faint: f.contains(StyleFlags::DIM),
                italic: f.contains(StyleFlags::ITALIC),
                underline,
                blink: f.intersects(StyleFlags::ALL_BLINK),
                inverse: f.contains(StyleFlags::INVERSE),
                hidden: f.contains(StyleFlags::HIDDEN),
                strike: f.contains(StyleFlags::STRIKEOUT),
                fg: color(style.fg, NamedColor::Foreground),
                bg: color(style.bg, NamedColor::Background),
            },
        }
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        *self.listener.size.lock().expect("poisoned") = (cols, rows);
        self.term.resize(CrosswordsSize::new(cols, rows));
    }

    fn scrollback_len(&self) -> Option<usize> {
        Some(self.term.history_size())
    }

    fn title(&self) -> Option<String> {
        self.listener.title.lock().expect("poisoned").clone()
    }
}
