//! `avt` (crates.io): asciinema's virtual terminal. It takes `&str`, so the
//! adapter decodes UTF-8 itself, carrying an incomplete trailing sequence over
//! to the next chunk and replacing invalid bytes with U+FFFD. It has no reply
//! channel.

use crate::{Attrs, CellInfo, Color, Core, Underline};

pub struct Avt {
    pub term: avt::Terminal,
    carry: Vec<u8>,
}

impl Avt {
    pub fn new(cols: usize, rows: usize, scrollback: usize) -> Self {
        let term =
            avt::Terminal::with_scrollback(cols, rows, Some(scrollback)).expect("positive size");
        Self {
            term,
            carry: Vec::new(),
        }
    }
}

fn color(c: Option<avt::Color>) -> Color {
    match c {
        None => Color::Default,
        Some(avt::Color::Indexed(i)) => Color::Indexed(i),
        Some(avt::Color::RGB(rgb)) => Color::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

impl Core for Avt {
    fn name(&self) -> &'static str {
        "avt"
    }

    fn feed(&mut self, bytes: &[u8]) {
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(bytes);
        let mut text = String::with_capacity(buf.len());
        let mut rest: &[u8] = &buf;
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    text.push_str(s);
                    break;
                }
                Err(e) => {
                    let good = e.valid_up_to();
                    // SAFETY-free: the prefix was just validated.
                    text.push_str(std::str::from_utf8(&rest[..good]).expect("validated"));
                    match e.error_len() {
                        Some(n) => {
                            text.push('\u{FFFD}');
                            rest = &rest[good + n..];
                        }
                        None => {
                            self.carry = rest[good..].to_vec();
                            break;
                        }
                    }
                }
            }
        }
        self.term.feed(text.as_str());
    }

    fn take_replies(&mut self, _out: &mut Vec<u8>) {}

    fn answers_queries(&self) -> bool {
        false
    }

    fn size(&self) -> (usize, usize) {
        self.term.size()
    }

    fn cursor(&self) -> (usize, usize) {
        let c = self.term.cursor();
        (c.col, c.row)
    }

    fn cell(&self, col: usize, row: usize) -> CellInfo {
        let screen = self.term.screen();
        let Some(r) = screen.row(row) else {
            return CellInfo::default();
        };
        let Some(cell) = r.cells().get(col) else {
            return CellInfo::default();
        };
        if cell.width() == 0 {
            return CellInfo {
                text: String::new(),
                width: 0,
                attrs: Attrs::default(),
            };
        }
        let p = cell.pen();
        let ch = cell.char();
        CellInfo {
            text: if ch == ' ' {
                String::new()
            } else {
                ch.to_string()
            },
            width: cell.width(),
            attrs: Attrs {
                bold: p.is_bold(),
                faint: p.is_faint(),
                italic: p.is_italic(),
                underline: if p.is_underline() {
                    Underline::Single
                } else {
                    Underline::None
                },
                blink: p.is_blink(),
                inverse: p.is_inverse(),
                hidden: false,
                strike: p.is_strikethrough(),
                fg: color(p.foreground()),
                bg: color(p.background()),
            },
        }
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        self.term.resize(cols, rows);
    }

    fn scrollback_len(&self) -> Option<usize> {
        None
    }

    fn title(&self) -> Option<String> {
        None
    }
}
