//! The esctest oracle.
//!
//! esctest observes the screen through three xterm queries: DECRQCRA (a
//! checksum of a rectangle, which it asks for one cell at a time to read
//! characters), XTREPORTSGR (the rendition of a rectangle) and XTWINOPS 18
//! (the text area size). They are introspection, not emulation: a product
//! terminal should not let a remote side read the screen back (DECRQCRA is a
//! known data leak and wezterm-term ships it off), and the size is the
//! embedder's to report. So the harness answers these three itself, from the
//! core's grid through the [`Core`] trait, and forwards everything else to the
//! core. With `assist_cpr` it also answers the cursor position report (DSR 6)
//! from the core's cursor, for cores that have no reply channel at all.
//!
//! The scanner tracks UTF-8 so that a continuation byte 0x9B is not taken for
//! an 8-bit CSI.

use crate::{Attrs, Color, Core, Underline};

#[derive(Default)]
enum State {
    #[default]
    Ground,
    Esc,
    Csi,
}

/// Splits the byte stream at the queries the oracle answers.
#[derive(Default)]
pub struct Interceptor {
    state: State,
    pending: Vec<u8>,
    utf8_left: u8,
    pub assist_cpr: bool,
    /// How many queries of each kind the oracle answered.
    pub answered: [u64; 4],
}

/// Maximum length of a CSI sequence the scanner holds back before giving up
/// and passing it through.
const MAX_CSI: usize = 512;

impl Interceptor {
    /// Feeds `input` to `core`, answering intercepted queries into `replies`
    /// in order with the core's own replies.
    pub fn process(&mut self, core: &mut dyn Core, input: &[u8], replies: &mut Vec<u8>) {
        let mut out: Vec<u8> = Vec::with_capacity(input.len());
        for &b in input {
            match self.state {
                State::Ground => {
                    if self.utf8_left > 0 && (0x80..=0xbf).contains(&b) {
                        self.utf8_left -= 1;
                        out.push(b);
                        continue;
                    }
                    self.utf8_left = match b {
                        0xc2..=0xdf => 1,
                        0xe0..=0xef => 2,
                        0xf0..=0xf4 => 3,
                        _ => 0,
                    };
                    if b == 0x1b {
                        self.state = State::Esc;
                        self.pending.push(b);
                    } else if b == 0x9b {
                        self.state = State::Csi;
                        self.pending.push(b);
                    } else {
                        out.push(b);
                    }
                }
                State::Esc => {
                    if b == 0x1b {
                        // ESC ESC: the first one ends; the second may start a sequence.
                        out.append(&mut self.pending);
                        self.pending.push(b);
                        continue;
                    }
                    self.pending.push(b);
                    if b == b'[' {
                        self.state = State::Csi;
                    } else {
                        out.append(&mut self.pending);
                        self.state = State::Ground;
                    }
                }
                State::Csi => {
                    if b == 0x1b {
                        out.append(&mut self.pending);
                        self.pending.push(b);
                        self.state = State::Esc;
                        continue;
                    }
                    self.pending.push(b);
                    if (0x40..=0x7e).contains(&b) {
                        let seq = std::mem::take(&mut self.pending);
                        self.state = State::Ground;
                        if let Some(answer) = self.answer(core, &seq, &mut out, replies) {
                            replies.extend_from_slice(answer.as_bytes());
                        } else {
                            out.extend_from_slice(&seq);
                        }
                    } else if self.pending.len() > MAX_CSI {
                        out.append(&mut self.pending);
                        self.state = State::Ground;
                    }
                }
            }
        }
        core.feed(&out);
        core.take_replies(replies);
    }

    /// If `seq` (a complete CSI sequence) is one the oracle answers, feeds
    /// everything before it to the core, collects the core's replies so far,
    /// and returns the answer.
    fn answer(
        &mut self,
        core: &mut dyn Core,
        seq: &[u8],
        out: &mut Vec<u8>,
        replies: &mut Vec<u8>,
    ) -> Option<String> {
        let body = if seq[0] == 0x1b { &seq[2..] } else { &seq[1..] };
        let (last, rest) = body.split_last()?;
        let text = std::str::from_utf8(rest).ok()?;
        let kind = match (text.chars().last(), *last) {
            (Some('*'), b'y') => 0,
            (Some('#'), b'|') => 1,
            (_, b't') if text == "18" => 2,
            (_, b'n') if self.assist_cpr && (text == "6" || text == "?6") => 3,
            _ => return None,
        };
        // Bring the core up to date before reading its state.
        core.feed(out);
        out.clear();
        core.take_replies(replies);
        self.answered[kind] += 1;
        let params: Vec<Option<usize>> = text
            .trim_start_matches(['?', '>', '='])
            .trim_end_matches(['*', '#'])
            .split(';')
            .map(|p| p.parse().ok())
            .collect();
        let (cols, rows) = core.size();
        let rect = |first: usize| {
            let get = |i: usize, d: usize| params.get(first + i).copied().flatten().unwrap_or(d);
            let top = get(0, 1).max(1);
            let left = get(1, 1).max(1);
            let bottom = get(2, rows).min(rows);
            let right = get(3, cols).min(cols);
            (top, left, bottom, right)
        };
        Some(match kind {
            0 => {
                let pid = params.first().copied().flatten().unwrap_or(0);
                let (t, l, b, r) = rect(2);
                let mut sum: u32 = 0;
                for row in t..=b {
                    for col in l..=r {
                        let c = core.cell(col - 1, row - 1);
                        if c.width == 0 {
                            continue;
                        }
                        let ch = c.text.chars().next().unwrap_or(' ');
                        sum = sum.wrapping_add(ch as u32);
                    }
                }
                format!("\x1bP{pid}!~{:04X}\x1b\\", sum & 0xffff)
            }
            1 => {
                let (t, l, b, r) = rect(0);
                let mut common: Option<Attrs> = None;
                for row in t..=b {
                    for col in l..=r {
                        let a = core.cell(col - 1, row - 1).attrs;
                        common = Some(match common {
                            None => a,
                            Some(c) => intersect(&c, &a),
                        });
                    }
                }
                format!("\x1b[{}m", sgr_report(&common.unwrap_or_default()))
            }
            2 => format!("\x1b[8;{rows};{cols}t"),
            _ => {
                let (c, r) = core.cursor();
                let (c, r) = (c.min(cols - 1) + 1, r.min(rows - 1) + 1);
                if text.starts_with('?') {
                    format!("\x1b[?{r};{c};1R")
                } else {
                    format!("\x1b[{r};{c}R")
                }
            }
        })
    }
}

fn intersect(a: &Attrs, b: &Attrs) -> Attrs {
    Attrs {
        bold: a.bold && b.bold,
        faint: a.faint && b.faint,
        italic: a.italic && b.italic,
        underline: if a.underline == b.underline {
            a.underline
        } else {
            Underline::None
        },
        blink: a.blink && b.blink,
        inverse: a.inverse && b.inverse,
        hidden: a.hidden && b.hidden,
        strike: a.strike && b.strike,
        fg: if a.fg == b.fg { a.fg } else { Color::Default },
        bg: if a.bg == b.bg { a.bg } else { Color::Default },
    }
}

/// The parameters xterm's XTREPORTSGR reply carries for `a`.
fn sgr_report(a: &Attrs) -> String {
    let mut p: Vec<String> = vec!["0".into()];
    let mut flag = |on: bool, code: &str| {
        if on {
            p.push(code.into());
        }
    };
    flag(a.bold, "1");
    flag(a.faint, "2");
    flag(a.italic, "3");
    flag(
        a.underline == Underline::Single || a.underline == Underline::Other,
        "4",
    );
    flag(a.blink, "5");
    flag(a.inverse, "7");
    flag(a.hidden, "8");
    flag(a.strike, "9");
    flag(a.underline == Underline::Double, "21");
    let color = |c: Color, base: u8, bright: u8, ext: u8| -> Option<String> {
        match c {
            Color::Default => None,
            Color::Indexed(i) if i < 8 => Some(format!("{}", base + i)),
            Color::Indexed(i) if i < 16 => Some(format!("{}", bright + i - 8)),
            Color::Indexed(i) => Some(format!("{ext}:5:{i}")),
            Color::Rgb(r, g, b) => Some(format!("{ext}:2::{r}:{g}:{b}")),
        }
    };
    if let Some(s) = color(a.fg, 30, 90, 38) {
        p.push(s);
    }
    if let Some(s) = color(a.bg, 40, 100, 48) {
        p.push(s);
    }
    p.join(";")
}
