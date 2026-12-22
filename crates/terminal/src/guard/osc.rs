//! A byte filter in front of the `vte` parser: bounds OSC strings and hands the parser whole
//! UTF-8 characters only.
//!
//! With its `std` feature (which `alacritty_terminal` turns on), `vte` 0.15 collects an OSC
//! string in a `Vec` without limit, so an endless one grew to 1 GiB in M0. This filter follows
//! the parser's state machine exactly (`vte::Parser`, states only, transitions copied from
//! `vte` 0.15.0's `lib.rs`) and holds back the contents of each OSC string. When the
//! terminator comes, it passes the contents on if they fit [`crate::limits::MAX_OSC_BYTES`];
//! otherwise it passes only the terminator, so the parser sees an empty OSC, which it ignores.
//! An over-long string is dropped whole: a cut hyperlink or colour would be a different one.
//!
//! **Workaround for a `vte` 0.15.0 bug.** When a character is split between two calls to
//! `advance`, `Parser::advance_partial_utf8` consumes `valid_bytes - old_bytes` bytes instead of
//! the character's own length when the next bytes end in an incomplete or invalid sequence: the
//! ASCII byte after a split two-byte character is lost (a NUL, or an ESC, after which the rest
//! of the sequence prints as text). Server output arrives split anywhere, so this filter also
//! holds back an incomplete UTF-8 sequence at the end of its output in the ground state (at most
//! three bytes) and puts it in front of the next call's output. The parser then never keeps a
//! partial character, never takes that path, and parses exactly what it would from one unsplit
//! stream. The fix belongs upstream (the consumed count should be the first character's length
//! minus `old_bytes`); this hold-back goes when a fixed `vte` is in use.
//!
//! **Work per step.** A few sequences make the emulator touch many cells for few bytes:
//! `ESC # 8` (DECALN) and erasing or scrolling (`CSI J`, `L`, `M`, `S`, `T`) a whole screen,
//! `CSI n b` (REP) a character `n` times (up to 65,535), and while insert mode (IRM, `CSI 4 h`)
//! is on, every printed character shifts the rest of its line. The filter counts the work each
//! byte and sequence may cause (one per byte, the cells for these, [`REPEAT_CELL_COST`] per
//! repeated character, and a line's cells more per character in insert mode) and ends its
//! output once the step's budget (a screen's cells, at least [`MIN_STEP_CELLS`]) is reached,
//! returning how much input it took; the terminal checks its deadline before the next step.
//!
//! A repeat larger than what is left of the budget is **split**, never shortened: the filter
//! gives the parser the sequence as written with an intermediate `$` added, which no handler
//! knows, then `CSI k b` for as many characters as the budget allows, and the rest in the next
//! steps (`CSI k b` again, before any further input; [`OscFilter::repeat_pending`]). `vte`
//! 0.15.0 changes the character to repeat only when it prints one (`Performer::print`, in
//! `ansi.rs`), and nothing is printed between the parts, so the parts add up to exactly the
//! repeat the server wrote, for every character width, mode and screen size, scrollback and
//! view included.
//!
//! Insert mode is followed the way `vte` and `Term` (0.26.0) treat it: `CSI … h` and `CSI … l`
//! without intermediates set and reset it when one of their parameters starts with 4, and RIS
//! (`ESC c`) resets it; nothing else does (`Term` has no soft reset). The terminal also tells
//! the filter the emulator's own mode before every step ([`OscFilter::set_insert`]).
//!
//! The filter changes nothing else: every byte outside OSC strings goes through unchanged and in
//! order, which the differential test below checks against the real parser fed the whole input
//! at once.

use crate::limits::{MIN_STEP_CELLS, REPEAT_CELL_COST};

/// The parser states of `vte::Parser`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    Escape,
    EscapeIntermediate,
    CsiEntry,
    CsiParam,
    CsiIntermediate,
    CsiIgnore,
    DcsEntry,
    DcsParam,
    DcsIntermediate,
    DcsPassthrough,
    DcsIgnore,
    OscString,
    SosPmApcString,
}

/// C0 controls the parser executes (or ignores) without leaving its state: everything below
/// 0x20 but CAN (0x18), SUB (0x1A) and ESC (0x1B).
fn is_c0(byte: u8) -> bool {
    matches!(byte, 0x00..=0x17 | 0x19 | 0x1C..=0x1F)
}

/// The length of the incomplete UTF-8 sequence `bytes` ends with: a lead byte and fewer
/// continuation bytes than it needs, exactly what `vte` would keep as a partial character at the
/// end of a call. Zero if `bytes` ends with a whole character or an invalid sequence.
fn incomplete_suffix(bytes: &[u8]) -> usize {
    // An incomplete sequence is at most three bytes, and starts at the last byte that is not a
    // continuation byte (0x80..=0xBF).
    let window = &bytes[bytes.len().saturating_sub(3)..];
    let Some(lead) = window.iter().rposition(|b| !(0x80..=0xBF).contains(b)) else {
        return 0;
    };
    let candidate = &window[lead..];
    match std::str::from_utf8(candidate) {
        Err(e) if e.valid_up_to() == 0 && e.error_len().is_none() => candidate.len(),
        _ => 0,
    }
}

/// The OSC filter. Keep one per terminal: its state spans calls.
#[derive(Debug, Clone)]
pub(crate) struct OscFilter {
    state: State,
    max: usize,
    contents: Vec<u8>,
    overflowed: bool,
    /// An incomplete UTF-8 sequence held back from the end of the last output, in the ground
    /// state; `tail_len` bytes of it are in use (see the module documentation).
    tail: [u8; 3],
    tail_len: usize,
    /// The CSI sequence being read, as far as the work count needs it.
    csi: Csi,
    /// The escape sequence being read has the intermediate `#` (DECALN is `ESC # 8`).
    esc_hash: bool,
    /// The screen's columns and cells: the cost of a line and of a screen.
    columns: usize,
    cells: usize,
    /// The work one call may do (module documentation).
    budget: usize,
    /// Insert mode, as the parser will have it after the output so far.
    insert: bool,
    /// Characters of a split repeat still to be printed (module documentation).
    repeat_left: usize,
}

/// What the parser will have collected of a CSI sequence: `vte` 0.15.0's `Parser` actions
/// (`action_collect`, `action_param`, `action_subparam`, `action_paramnext`) on counts alone.
#[derive(Debug, Clone, Copy, Default)]
struct Csi {
    intermediates: u8,
    /// Parameters and subparameters ended so far (`Params::len`).
    params: u8,
    param: u16,
    /// The first value of the first parameter: the count of a repeat.
    first: Option<u16>,
    /// The last value ended was a subparameter (`:` followed it), so the next value ended is
    /// not the first of its parameter.
    in_subparams: bool,
    /// A parameter's first value is 4: the mode `CSI … h` and `CSI … l` set for insert mode
    /// (`Mode::new(param[0])` for each parameter in `vte`'s `ansi.rs`).
    mode_four: bool,
    ignoring: bool,
}

/// `vte`'s `MAX_PARAMS` and `MAX_INTERMEDIATES`.
const MAX_PARAMS: u8 = 32;
const MAX_INTERMEDIATES: u8 = 2;

impl Csi {
    fn collect(&mut self) {
        if self.intermediates == MAX_INTERMEDIATES {
            self.ignoring = true;
        } else {
            self.intermediates += 1;
        }
    }

    fn digit(&mut self, byte: u8) {
        if self.params == MAX_PARAMS {
            self.ignoring = true;
        } else {
            self.param = self
                .param
                .saturating_mul(10)
                .saturating_add(u16::from(byte - b'0'));
        }
    }

    /// `;`, `:` and the final byte end a value; `subparam` for `:`, after which the parameter
    /// goes on.
    fn end_value(&mut self, subparam: bool) {
        if self.params == MAX_PARAMS {
            self.ignoring = true;
        } else {
            if self.params == 0 {
                self.first = Some(self.param);
            }
            if !self.in_subparams && self.param == 4 {
                self.mode_four = true;
            }
            self.in_subparams = subparam;
            self.params += 1;
            self.param = 0;
        }
    }

    /// Whether `vte::ansi` runs this sequence ended by `h` or `l` as a mode change that
    /// includes insert mode: no intermediates, nothing ignored, a parameter starting with 4.
    fn sets_insert_mode(&self) -> bool {
        self.intermediates == 0 && !self.ignoring && self.mode_four
    }

    /// The count `vte::ansi` repeats a character with for this sequence ended by `b`, if it is
    /// a repeat: no intermediates, nothing ignored, the first parameter or 1.
    fn repeat_count(&self) -> Option<u16> {
        (self.intermediates == 0 && !self.ignoring)
            .then(|| self.first.filter(|n| *n != 0).unwrap_or(1))
    }
}

impl OscFilter {
    /// A filter passing OSC strings of at most `max` bytes.
    pub(crate) fn new(max: usize) -> Self {
        Self {
            state: State::Ground,
            max,
            contents: Vec::new(),
            overflowed: false,
            tail: [0; 3],
            tail_len: 0,
            csi: Csi::default(),
            esc_hash: false,
            columns: 80,
            cells: 80 * 24,
            budget: MIN_STEP_CELLS,
            insert: false,
            repeat_left: 0,
        }
    }

    /// Sets the work one step may do (tests only; [`OscFilter::set_screen`] sets it otherwise).
    #[cfg(test)]
    pub(crate) fn set_budget(&mut self, budget: usize) {
        self.budget = budget.max(1);
    }

    /// Tells the filter whether the emulator is in insert mode now, after it parsed all the
    /// output so far (call it before every step).
    pub(crate) fn set_insert(&mut self, insert: bool) {
        self.insert = insert;
    }

    /// Whether a split repeat still has characters to print: the next call prints them (up to
    /// its budget) before it takes any input, also with an empty input.
    pub(crate) fn repeat_pending(&self) -> bool {
        self.repeat_left > 0
    }

    /// The work of one repeated character now.
    fn repeat_cost(&self) -> usize {
        REPEAT_CELL_COST + if self.insert { self.columns } else { 0 }
    }

    /// The work of one byte of text now: a line's cells in insert mode.
    fn text_cost(&self) -> usize {
        1 + if self.insert { self.columns } else { 0 }
    }

    /// Appends `CSI k b` for as many of the repeat's characters as `room` allows (at least
    /// one) and returns their work.
    fn emit_repeat(&mut self, room: usize, out: &mut Vec<u8>) -> usize {
        let cost = self.repeat_cost();
        let count = self.repeat_left.min((room / cost).max(1));
        self.repeat_left -= count;
        out.extend_from_slice(b"\x1b[");
        out.extend_from_slice(count.to_string().as_bytes());
        out.push(b'b');
        count * cost
    }

    /// Sets the screen size the work is counted with (call it on every resize).
    pub(crate) fn set_screen(&mut self, columns: usize, rows: usize) {
        self.columns = columns.max(1);
        self.cells = self.columns * rows.max(1);
        self.budget = self.cells.max(MIN_STEP_CELLS);
    }

    /// Appends to `out` what the parser may see of `input`, up to the step's work budget, and
    /// returns how many bytes of `input` it took: all of them, or fewer when the budget was
    /// used up. A split repeat's remaining characters go first ([`OscFilter::repeat_pending`]);
    /// only when they fill the step is nothing taken, otherwise at least one byte of a
    /// non-empty input is.
    #[must_use = "the input after the returned length was not filtered"]
    pub(crate) fn filter(&mut self, input: &[u8], out: &mut Vec<u8>) -> usize {
        let mut work = 0usize;
        if self.repeat_left > 0 {
            // A split repeat ended the last step, in the ground state and with no character
            // held back (the step ended right after the repeat's final byte).
            work = self.emit_repeat(self.budget, out);
            if self.repeat_left > 0 {
                return 0;
            }
        }
        if input.is_empty() {
            return 0;
        }
        // Where the current run of ground-state bytes starts in `out`. A held tail exists only
        // in the ground state, and goes first.
        let mut ground_from = out.len();
        out.extend_from_slice(&self.tail[..self.tail_len]);
        self.tail_len = 0;
        let mut taken = 0;
        while taken < input.len() {
            let rest = &input[taken..];
            if self.state == State::Ground {
                // Only ESC leaves the ground state (also inside a partial UTF-8 sequence:
                // `vte` never consumes an ESC as part of one). In insert mode every character
                // shifts its line, so the run ends where the budget does.
                let cost = self.text_cost();
                let room = (self.budget.saturating_sub(work) / cost).max(1);
                let (text, esc) = match rest.iter().take(room).position(|b| *b == 0x1b) {
                    Some(at) => {
                        self.state = State::Escape;
                        self.esc_hash = false;
                        (at, 1)
                    }
                    None => (rest.len().min(room), 0),
                };
                let run = text + esc;
                out.extend_from_slice(&rest[..run]);
                taken += run;
                work += text * cost + esc;
                if self.state == State::Ground && work >= self.budget {
                    break;
                }
                continue;
            }
            let byte = rest[0];
            taken += 1;
            work += 1;
            if self.state == State::OscString {
                self.osc_byte(byte, out);
            } else {
                work += self.sequence_byte(byte, work, out);
            }
            if self.state == State::Ground {
                ground_from = out.len();
                if work >= self.budget || self.repeat_left > 0 {
                    break;
                }
            }
        }
        if self.state == State::Ground {
            self.hold_incomplete_character(out, ground_from);
        }
        taken
    }

    /// Passes on one byte of an escape, CSI, DCS or SOS/PM/APC sequence, with `work` done in
    /// the step so far; returns the work it causes beyond the byte itself.
    fn sequence_byte(&mut self, byte: u8, work: usize, out: &mut Vec<u8>) -> usize {
        let state = self.state;
        self.state = self.next(byte);
        if byte == 0x1b {
            self.esc_hash = false;
        }
        match state {
            State::Escape | State::EscapeIntermediate => {
                if byte == b'#' {
                    self.esc_hash = true;
                }
                if state == State::Escape && byte == b'[' {
                    self.csi = Csi::default();
                }
                out.push(byte);
                if self.state != State::Ground || is_c0(byte) {
                    return 0;
                }
                match (state, byte) {
                    // RIS resets the screen and the modes; DECALN (`#` then `8`) fills it.
                    (State::Escape, b'c') => {
                        self.insert = false;
                        self.cells
                    }
                    (State::EscapeIntermediate, b'8') if self.esc_hash => self.cells,
                    // Index, next line and reverse index may scroll a line in.
                    (State::Escape, b'D' | b'E' | b'M') => self.columns,
                    _ => 0,
                }
            }
            State::CsiEntry | State::CsiParam | State::CsiIntermediate => {
                if is_c0(byte) {
                    out.push(byte);
                    return 0;
                }
                match (state, byte) {
                    (_, 0x20..=0x2F) | (State::CsiEntry, 0x3C..=0x3F) => self.csi.collect(),
                    (State::CsiEntry | State::CsiParam, 0x30..=0x39) => self.csi.digit(byte),
                    (State::CsiEntry | State::CsiParam, 0x3A) => self.csi.end_value(true),
                    (State::CsiEntry | State::CsiParam, 0x3B) => self.csi.end_value(false),
                    (_, 0x40..=0x7E) => return self.csi_dispatch(byte, work, out),
                    _ => {}
                }
                out.push(byte);
                0
            }
            _ => {
                out.push(byte);
                0
            }
        }
    }

    /// Passes on the final byte of a CSI sequence the parser dispatches, with `work` done in
    /// the step so far; returns its work.
    fn csi_dispatch(&mut self, byte: u8, work: usize, out: &mut Vec<u8>) -> usize {
        self.csi.end_value(false);
        if byte == b'b'
            && let Some(count) = self.csi.repeat_count()
        {
            let count = usize::from(count);
            let room = self.budget.saturating_sub(work);
            if count.saturating_mul(self.repeat_cost()) <= room {
                out.push(byte);
                return count * self.repeat_cost();
            }
            // The sequence as written, made unknown to every handler, then the repeat in parts.
            out.extend_from_slice(b"$b");
            self.repeat_left = count;
            return self.emit_repeat(room, out);
        }
        if matches!(byte, b'h' | b'l') && self.csi.sets_insert_mode() {
            self.insert = byte == b'h';
        }
        out.push(byte);
        match byte {
            // Erase in display, insert and delete lines, scroll up and down.
            b'J' | b'L' | b'M' | b'S' | b'T' => self.cells,
            // Erase in line, erase, insert and delete characters.
            b'K' | b'X' | b'@' | b'P' => self.columns,
            _ => 0,
        }
    }

    /// Moves an incomplete UTF-8 sequence at the end of `out[from..]` into `tail`, so that the
    /// parser gets whole characters only.
    fn hold_incomplete_character(&mut self, out: &mut Vec<u8>, from: usize) {
        let len = incomplete_suffix(&out[from..]);
        if len == 0 {
            return;
        }
        let at = out.len() - len;
        self.tail[..len].copy_from_slice(&out[at..]);
        self.tail_len = len;
        out.truncate(at);
        // What is left may itself end in a lead byte and some continuation bytes, as in
        // `C2 | C2`. Followed by the held lead byte, that is invalid, and the parser would print
        // one U+FFFD for it (its `error_len` is its whole length); alone at the end it would
        // look incomplete. The parser is given the U+FFFD itself, which it prints the same way.
        let invalid = incomplete_suffix(&out[from..]);
        if invalid > 0 {
            out.truncate(out.len() - invalid);
            out.extend_from_slice("\u{FFFD}".as_bytes());
        }
    }

    fn osc_byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        match byte {
            // Ignored by the parser inside an OSC string.
            0x00..=0x06 | 0x08..=0x17 | 0x19 | 0x1C..=0x1F => {}
            // Terminators: BEL, CAN, SUB and ESC (the start of ST or of anything else).
            0x07 | 0x18 | 0x1A | 0x1B => {
                if self.overflowed {
                    tracing::debug!(max = self.max, "dropped an over-long OSC string");
                } else {
                    out.extend_from_slice(&self.contents);
                }
                out.push(byte);
                self.contents.clear();
                self.overflowed = false;
                self.state = match byte {
                    0x1B => State::Escape,
                    _ => State::Ground,
                };
            }
            _ => {
                if self.overflowed {
                    return;
                }
                if self.contents.len() >= self.max {
                    self.overflowed = true;
                    self.contents = Vec::new();
                } else {
                    self.contents.push(byte);
                }
            }
        }
    }

    /// The state after `byte`, for every state but ground and OSC string.
    fn next(&self, byte: u8) -> State {
        use State::*;
        // `vte`'s "anywhere" transitions.
        let anywhere = |state: State| match byte {
            0x18 | 0x1A => Ground,
            0x1B => Escape,
            _ => state,
        };
        let s = self.state;
        match s {
            Ground | OscString => s,
            Escape => match byte {
                b if is_c0(b) => Escape,
                0x20..=0x2F => EscapeIntermediate,
                0x50 => DcsEntry,
                0x58 | 0x5E | 0x5F => SosPmApcString,
                0x5B => CsiEntry,
                0x5D => OscString,
                0x30..=0x7E => Ground,
                0x18 | 0x1A => Ground,
                _ => Escape,
            },
            EscapeIntermediate => match byte {
                b if is_c0(b) => s,
                0x20..=0x2F | 0x7F => s,
                0x30..=0x7E => Ground,
                _ => anywhere(s),
            },
            CsiEntry => match byte {
                b if is_c0(b) => s,
                0x20..=0x2F => CsiIntermediate,
                0x30..=0x3F => CsiParam,
                0x40..=0x7E => Ground,
                _ => anywhere(s),
            },
            CsiParam => match byte {
                b if is_c0(b) => s,
                0x20..=0x2F => CsiIntermediate,
                0x30..=0x3B | 0x7F => s,
                0x3C..=0x3F => CsiIgnore,
                0x40..=0x7E => Ground,
                _ => anywhere(s),
            },
            CsiIntermediate => match byte {
                b if is_c0(b) => s,
                0x20..=0x2F => s,
                0x30..=0x3F => CsiIgnore,
                0x40..=0x7E => Ground,
                _ => anywhere(s),
            },
            CsiIgnore => match byte {
                b if is_c0(b) => s,
                0x20..=0x3F | 0x7F => s,
                0x40..=0x7E => Ground,
                _ => anywhere(s),
            },
            DcsEntry => match byte {
                b if is_c0(b) => s,
                0x20..=0x2F => DcsIntermediate,
                0x30..=0x3F => DcsParam,
                0x40..=0x7E => DcsPassthrough,
                0x7F => s,
                _ => anywhere(s),
            },
            DcsParam => match byte {
                b if is_c0(b) => s,
                0x20..=0x2F => DcsIntermediate,
                0x30..=0x3B | 0x7F => s,
                0x3C..=0x3F => DcsIgnore,
                0x40..=0x7E => DcsPassthrough,
                _ => anywhere(s),
            },
            DcsIntermediate => match byte {
                b if is_c0(b) => s,
                0x20..=0x2F | 0x7F => s,
                0x30..=0x3F => DcsIgnore,
                0x40..=0x7E => DcsPassthrough,
                _ => anywhere(s),
            },
            DcsPassthrough => match byte {
                0x18 | 0x1A | 0x9C => Ground,
                0x1B => Escape,
                _ => s,
            },
            DcsIgnore | SosPmApcString => anywhere(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use vte::{Params, Parser, Perform};

    use super::*;

    /// Everything a parser did, in order.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Record(Vec<Action>);

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Action {
        Print(char),
        Execute(u8),
        Hook(Vec<Vec<u16>>, Vec<u8>, bool, char),
        Put(u8),
        Unhook,
        Osc(Vec<Vec<u8>>, bool),
        Csi(Vec<Vec<u16>>, Vec<u8>, bool, char),
        Esc(Vec<u8>, bool, u8),
    }

    fn params(p: &Params) -> Vec<Vec<u16>> {
        p.iter().map(<[u16]>::to_vec).collect()
    }

    impl Perform for Record {
        fn print(&mut self, c: char) {
            self.0.push(Action::Print(c));
        }
        fn execute(&mut self, byte: u8) {
            self.0.push(Action::Execute(byte));
        }
        fn hook(&mut self, p: &Params, i: &[u8], ignore: bool, action: char) {
            self.0
                .push(Action::Hook(params(p), i.to_vec(), ignore, action));
        }
        fn put(&mut self, byte: u8) {
            self.0.push(Action::Put(byte));
        }
        fn unhook(&mut self) {
            self.0.push(Action::Unhook);
        }
        fn osc_dispatch(&mut self, p: &[&[u8]], bell: bool) {
            self.0
                .push(Action::Osc(p.iter().map(|x| x.to_vec()).collect(), bell));
        }
        fn csi_dispatch(&mut self, p: &Params, i: &[u8], ignore: bool, action: char) {
            self.0
                .push(Action::Csi(params(p), i.to_vec(), ignore, action));
        }
        fn esc_dispatch(&mut self, i: &[u8], ignore: bool, byte: u8) {
            self.0.push(Action::Esc(i.to_vec(), ignore, byte));
        }
    }

    fn run(chunks: &[&[u8]]) -> Record {
        let mut parser: Parser = Parser::new();
        let mut record = Record::default();
        for c in chunks {
            parser.advance(&mut record, c);
        }
        record
    }

    /// The bytes an OSC dispatch was built from: its parameters joined by `;`. A lower bound
    /// once there are 16 parameters, where `vte` stops recording where parameters end.
    fn osc_len(p: &[Vec<u8>]) -> usize {
        p.iter().map(Vec::len).sum::<usize>() + p.len().saturating_sub(1)
    }

    /// The count `vte::ansi` repeats a character with for these parameters.
    fn repeat_count(p: &[Vec<u16>]) -> usize {
        usize::from(p.first().and_then(|g| g.first()).map_or(1, |n| (*n).max(1)))
    }

    /// Whether the parser behind the filter did what it must: the same as without it, except
    /// that an OSC longer than `max` arrives empty and a repeat may arrive split: the sequence
    /// as written with an intermediate `$`, then plain repeats adding up to its count.
    fn agrees(raw: &Record, filtered: &Record, max: usize) -> bool {
        let mut f = filtered.0.iter();
        for r in &raw.0 {
            let Some(got) = f.next() else {
                return false;
            };
            let ok = match r {
                Action::Osc(p, bell) => {
                    let empty = Action::Osc(vec![Vec::new()], *bell);
                    if osc_len(p) > max {
                        *got == empty
                    } else if p.len() >= 16 {
                        got == r || *got == empty
                    } else {
                        got == r
                    }
                }
                Action::Csi(p, i, false, 'b') if i.is_empty() && got != r => {
                    if *got != Action::Csi(p.clone(), vec![b'$'], false, 'b') {
                        return false;
                    }
                    let count = repeat_count(p);
                    let mut sum = 0;
                    while sum < count {
                        match f.next() {
                            Some(Action::Csi(q, i, false, 'b'))
                                if i.is_empty()
                                    && q.len() == 1
                                    && q[0].len() == 1
                                    && q[0][0] > 0 =>
                            {
                                sum += usize::from(q[0][0]);
                            }
                            _ => return false,
                        }
                    }
                    sum == count
                }
                r => got == r,
            };
            if !ok {
                return false;
            }
        }
        f.next().is_none()
    }

    /// Insert mode after `raw`'s actions, as `vte::ansi` and `Term` 0.26.0 keep it.
    fn insert_mode(raw: &Record) -> bool {
        let mut insert = false;
        for action in &raw.0 {
            match action {
                Action::Csi(p, i, false, c @ ('h' | 'l'))
                    if i.is_empty() && p.iter().any(|g| g.first() == Some(&4)) =>
                {
                    insert = *c == 'h';
                }
                Action::Esc(i, _, b'c') if i.is_empty() => insert = false,
                _ => {}
            }
        }
        insert
    }

    /// Feeds `input` through a filter in the pieces `cuts` makes, each piece until the filter
    /// took all of it and finished every repeat, and records what the parser does with the
    /// output, piece by piece.
    fn filtered_with(input: &[u8], cuts: &[usize], filter: &mut OscFilter) -> Record {
        let mut chunks = Vec::new();
        let mut start = 0;
        for &cut in cuts.iter().chain(std::iter::once(&input.len())) {
            let cut = cut.clamp(start, input.len());
            let mut piece = &input[start..cut];
            while !piece.is_empty() || filter.repeat_pending() {
                let pending = filter.repeat_pending();
                let mut out = Vec::new();
                let taken = filter.filter(piece, &mut out);
                assert!(taken <= piece.len());
                assert!(taken > 0 || pending, "no progress");
                piece = &piece[taken..];
                chunks.push(out);
            }
            start = cut;
        }
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        run(&refs)
    }

    fn filtered(input: &[u8], cuts: &[usize], max: usize) -> Record {
        filtered_with(input, cuts, &mut OscFilter::new(max))
    }

    /// Filters `input` in one call that must take all of it.
    fn all(filter: &mut OscFilter, input: &[u8], out: &mut Vec<u8>) {
        assert_eq!(filter.filter(input, out), input.len());
    }

    #[test]
    fn short_osc_strings_pass_long_ones_arrive_empty() {
        let input = b"a\x1b]0;short\x07b\x1b]0;far too long\x1b\\c";
        let record = filtered(input, &[], 8);
        assert_eq!(
            record.0,
            vec![
                Action::Print('a'),
                Action::Osc(vec![b"0".to_vec(), b"short".to_vec()], true),
                Action::Print('b'),
                Action::Osc(vec![Vec::new()], false),
                Action::Esc(Vec::new(), false, b'\\'),
                Action::Print('c'),
            ]
        );
    }

    #[test]
    fn an_endless_osc_string_holds_bounded_memory() {
        let mut filter = OscFilter::new(16);
        let mut out = Vec::new();
        all(&mut filter, b"\x1b]0;", &mut out);
        for _ in 0..1000 {
            all(&mut filter, &[b'x'; 4096], &mut out);
        }
        assert_eq!(out, b"\x1b]");
        assert!(filter.contents.capacity() <= 16);
        all(&mut filter, b"\x07ok", &mut out);
        assert_eq!(out, b"\x1b]\x07ok");
    }

    #[test]
    fn a_character_split_between_calls_loses_nothing() {
        // `vte` 0.15.0 alone loses the NUL here (and the ESC in the second case).
        for input in [
            &b"\xcc\x81\x00\xc3\xa9"[..],
            &b"a\xcc\x81\x1b[31mb\xc3\xa9"[..],
            "\u{1F600}\u{301}x".as_bytes(),
            &b"\xc2\xc2\x80\xe6\xbc\xf0\x9f\x98\x00\x85\xcc"[..],
        ] {
            let whole = run(&[input]);
            for cut in 0..=input.len() {
                for second in cut..=input.len() {
                    let got = filtered(input, &[cut, second], 64);
                    assert_eq!(got, whole, "{input:?} cut at {cut} and {second}");
                }
            }
        }
    }

    #[test]
    fn an_incomplete_character_is_held_and_nothing_else() {
        let mut filter = OscFilter::new(16);
        let mut out = Vec::new();
        all(&mut filter, b"ab\xf0\x9f", &mut out);
        assert_eq!(out, b"ab");
        all(&mut filter, b"\x98", &mut out);
        assert_eq!(out, b"ab");
        all(&mut filter, b"\x80!", &mut out);
        assert_eq!(out, "ab\u{1F600}!".as_bytes());
        // An incomplete sequence followed by another lead byte is invalid: one U+FFFD.
        out.clear();
        all(&mut filter, b"\xe6\xbc\xc3", &mut out);
        assert_eq!(out, "\u{FFFD}".as_bytes());
        all(&mut filter, b"\xa9", &mut out);
        assert_eq!(out, "\u{FFFD}\u{e9}".as_bytes());
        // Invalid bytes are not held: the parser shows them as U+FFFD (or runs a C1) at once.
        out.clear();
        all(&mut filter, b"\xff\x80\xe0\x80", &mut out);
        assert_eq!(out, b"\xff\x80\xe0\x80");
        // Outside the ground state nothing is held (a DCS passthrough byte, here).
        out.clear();
        all(&mut filter, b"\x1bP1$q\xc3", &mut out);
        assert_eq!(out, b"\x1bP1$q\xc3");
    }

    #[test]
    fn work_ends_a_step_after_the_sequence_that_used_it_up() {
        let mut filter = OscFilter::new(16);
        filter.set_screen(300, 300);
        let mut out = Vec::new();
        // A screen's worth of DECALN, one screen a step: the first ends the step.
        let input = b"\x1b#8".repeat(10);
        assert_eq!(filter.filter(&input, &mut out), 3);
        assert_eq!(out, &input[..3]);
        // A small screen still does at least `MIN_STEP_CELLS` of work a step: 35 screens.
        filter.set_screen(80, 24);
        out.clear();
        assert_eq!(filter.filter(&input, &mut out), input.len());
        out.clear();
        let many = b"\x1b#8".repeat(100);
        assert_eq!(filter.filter(&many, &mut out), 35 * 3);
        // Plain text costs its bytes.
        out.clear();
        let text = vec![b'a'; 60_000];
        assert_eq!(filter.filter(&text, &mut out), text.len());
    }

    /// Filters `input` (and every repeat part after it) to the end, returning each step's
    /// output.
    fn steps(filter: &mut OscFilter, input: &[u8]) -> Vec<Vec<u8>> {
        let mut steps = Vec::new();
        let mut rest = input;
        while !rest.is_empty() || filter.repeat_pending() {
            let mut out = Vec::new();
            let taken = filter.filter(rest, &mut out);
            rest = &rest[taken..];
            steps.push(out);
        }
        steps
    }

    #[test]
    fn a_large_repeat_is_split_across_steps_and_adds_up() {
        let mut filter = OscFilter::new(16);
        filter.set_screen(80, 24);
        let budget = MIN_STEP_CELLS;
        // 9 bytes of work before the repeat; what is left of the budget goes to the first part.
        let mut out = Vec::new();
        assert_eq!(filter.filter(b"x\x1b[65535by", &mut out), 9);
        let first = (budget - 9) / REPEAT_CELL_COST;
        assert_eq!(out, format!("x\x1b[65535$b\x1b[{first}b").as_bytes());
        assert!(filter.repeat_pending());
        // Each further step prints a budget's worth before taking any input.
        let per_step = budget / REPEAT_CELL_COST;
        let mut left = 65_535 - first;
        while left > per_step {
            out.clear();
            assert_eq!(filter.filter(b"y", &mut out), 0);
            assert_eq!(out, format!("\x1b[{per_step}b").as_bytes());
            left -= per_step;
        }
        out.clear();
        assert_eq!(filter.filter(b"y", &mut out), 1);
        assert_eq!(out, format!("\x1b[{left}by").as_bytes());
        assert!(!filter.repeat_pending());
        // Without new input the rest is printed all the same.
        out.clear();
        assert_eq!(filter.filter(b"\x1b[20000b", &mut out), 8);
        assert!(filter.repeat_pending());
        let first = (budget - 8) / REPEAT_CELL_COST;
        let parts: Vec<usize> = steps(&mut filter, b"")
            .iter()
            .map(|p| {
                let digits = p.strip_prefix(b"\x1b[").and_then(|p| p.strip_suffix(b"b"));
                std::str::from_utf8(digits.unwrap())
                    .unwrap()
                    .parse()
                    .unwrap()
            })
            .collect();
        assert_eq!(first + parts.iter().sum::<usize>(), 20_000);
        assert!(parts.iter().all(|n| *n <= per_step));
        assert!(!filter.repeat_pending());
        // A repeat that fits passes as written.
        out.clear();
        assert_eq!(filter.filter(b"\x1b[100b", &mut out), 6);
        assert_eq!(out, b"\x1b[100b");
    }

    #[test]
    fn insert_mode_is_followed_and_costs_a_line_per_character() {
        let mut filter = OscFilter::new(16);
        filter.set_screen(2048, 1024);
        let budget = 2048 * 1024;
        let mut out = Vec::new();
        let insert_after = |filter: &mut OscFilter, input: &[u8]| {
            let _ = steps(filter, input);
            filter.insert
        };
        assert!(insert_after(&mut filter, b"\x1b[4h"));
        assert!(!insert_after(&mut filter, b"\x1b[4l"));
        assert!(insert_after(&mut filter, b"\x1b[20;4h"));
        assert!(!insert_after(&mut filter, b"\x1bc"));
        assert!(insert_after(&mut filter, b"\x1b[4:1h"));
        assert!(!insert_after(&mut filter, b"\x1b[4;20l"));
        // Not insert mode: a private mode, a subparameter, an intermediate.
        assert!(!insert_after(&mut filter, b"\x1b[?4h"));
        assert!(!insert_after(&mut filter, b"\x1b[1:4h"));
        assert!(!insert_after(&mut filter, b"\x1b[4$h"));
        assert!(!insert_after(&mut filter, b"\x1b[14h"));
        // Soft reset does not leave insert mode in `Term`.
        assert!(insert_after(&mut filter, b"\x1b[4h\x1b[!p"));
        // In insert mode a repeated character costs 4 plus a line.
        out.clear();
        assert_eq!(filter.filter(b"\x1b[65535b", &mut out), 8);
        let first = (budget - 8) / (REPEAT_CELL_COST + 2048);
        assert_eq!(out, format!("\x1b[65535$b\x1b[{first}b").as_bytes());
        let parts = steps(&mut filter, b"");
        let per_step = budget / (REPEAT_CELL_COST + 2048);
        assert_eq!(parts.len(), (65_535 - first).div_ceil(per_step));
        // And a byte of text a line more than its own.
        out.clear();
        let text = vec![b'x'; 4096];
        assert_eq!(filter.filter(&text, &mut out), budget / 2049 + 1);
        // The terminal's own mode wins at the start of a step.
        filter.set_insert(false);
        out.clear();
        assert_eq!(filter.filter(&text, &mut out), text.len());
    }

    fn token() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            4 => "[ -~]{1,12}".prop_map(String::into_bytes),
            1 => Just("é漢\u{301}".as_bytes().to_vec()),
            2 => (0u8..0x20).prop_map(|b| vec![b]),
            3 => "[0-9;?<=>]{0,6}[ -/]{0,2}[@-~]".prop_map(|s| [b"\x1b[".to_vec(), s.into_bytes()].concat()),
            3 => ("[0-9]{1,3}", "[ -:<-~]{0,30}", prop_oneof![Just(&b"\x07"[..]), Just(&b"\x1b\\"[..]), Just(&b"\x18"[..]), Just(&b""[..])])
                .prop_map(|(c, body, t)| [b"\x1b]".to_vec(), c.into_bytes(), b";".to_vec(), body.into_bytes(), t.to_vec()].concat()),
            1 => "[ -~]{0,20}".prop_map(|s| [b"\x1bP1$q".to_vec(), s.into_bytes(), b"\x1b\\".to_vec()].concat()),
            1 => "[ -~]{0,20}".prop_map(|s| [b"\x1b_".to_vec(), s.into_bytes(), b"\x1b\\".to_vec()].concat()),
            2 => (0x20u8..0x7f).prop_map(|c| vec![0x1b, c]),
            2 => prop::collection::vec(any::<u8>(), 1..8),
            // Lead and continuation bytes, whole or cut characters and invalid sequences.
            2 => prop::collection::vec(0x80u8..=0xff, 1..4),
            // Repeats, small and large; and the sequences that cost a screen.
            2 => (0u32..400).prop_map(|n| format!("\x1b[{n}b").into_bytes()),
            1 => (0u32..70_000).prop_map(|n| format!("\x1b[{n}b").into_bytes()),
            1 => prop::sample::select(vec![
                &b"\x1b#8"[..], b"\x1bc", b"\x1b[2J", b"\x1b[3L", b"\x1b[K", b"\x1bD",
            ]).prop_map(<[u8]>::to_vec),
            // Insert mode on and off, also among other modes and with subparameters.
            2 => prop::sample::select(vec![
                &b"\x1b[4h"[..], b"\x1b[4l", b"\x1b[20;4h", b"\x1b[4:2l", b"\x1b[2:4h",
                b"\x1b[?4h", b"\x1b[4$h", b"\x1b[!p",
            ]).prop_map(<[u8]>::to_vec),
        ]
    }

    proptest! {
        #[test]
        fn the_filter_changes_only_over_long_osc_strings_and_splits_repeats(
            tokens in prop::collection::vec(token(), 0..60),
            cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..6),
            max in 0usize..24,
            columns in 2usize..6,
            rows in 1usize..4,
            budget in 1usize..200,
        ) {
            let input = tokens.concat();
            let mut cuts: Vec<usize> = cuts.iter().map(|i| i.index(input.len() + 1)).collect();
            cuts.sort_unstable();
            let raw = run(&[&input]);
            let mut filter = OscFilter::new(max);
            filter.set_screen(columns, rows);
            filter.budget = budget;
            let got = filtered_with(&input, &cuts, &mut filter);
            prop_assert!(agrees(&raw, &got, max), "raw {:?}\nfiltered {:?}", raw, got);
            prop_assert_eq!(filter.insert, insert_mode(&raw));
        }
    }
}
