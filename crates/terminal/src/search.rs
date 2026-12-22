//! Search over the screen and the scrollback, with a time budget.
//!
//! The pattern is compiled by `alacritty_terminal` into lazy DFAs (`regex-automata`'s hybrid
//! engine): matching is linear in the text, and a pattern whose automaton outgrows its cache
//! gives up instead of using more memory. What is left for a hostile scrollback to abuse is its
//! size (up to [`MAX_SCROLLBACK_LINES`](crate::limits::MAX_SCROLLBACK_LINES) lines), so every
//! walk over it goes in slices of [`SEARCH_SLICE_LINES`] lines and checks a deadline between
//! slices; counting also stops at [`MAX_COUNTED_MATCHES`]. Highlights for a frame only look at
//! the viewport and [`SEARCH_CONTEXT_LINES`] around it.
//!
//! Matches never cross a hard line break (`alacritty_terminal` restarts at each), so slices end
//! on one; a single wrapped line longer than a slice is cut, and a match across that cut is not
//! found.

use std::time::Instant;

use alacritty_terminal::Term;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Boundary, Column, Direction, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::search::{Match, RegexIter, RegexSearch};

use crate::emulator::Listener;
use crate::limits::{
    MAX_COUNTED_MATCHES, MAX_HIGHLIGHTS, SEARCH_CONTEXT_LINES, SEARCH_SLICE_LINES,
};
use crate::wire::{CaseMode, Highlight, RowSegment, SearchQuery};

/// Characters with a meaning in `regex-syntax` (its `is_meta_character`).
const META: &str = "\\.+*?()|[]{}^$#&-~";

/// `text` as a pattern that matches it literally.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if META.contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Compiles a query; `None` if it is not a valid pattern or is too complex.
pub(crate) fn compile(query: &SearchQuery) -> Option<RegexSearch> {
    let body = if query.regex {
        query.pattern.as_str().to_owned()
    } else {
        escape(&query.pattern)
    };
    // `RegexSearch` is case-insensitive unless the pattern has an upper-case letter; an inline
    // flag overrides that for the explicit modes.
    let pattern = match query.case {
        CaseMode::Smart => body,
        CaseMode::Sensitive => format!("(?-i:{body})"),
        CaseMode::Insensitive => format!("(?i:{body})"),
    };
    RegexSearch::new(&pattern).ok()
}

/// The open search.
pub(crate) struct ActiveSearch {
    pub(crate) regex: RegexSearch,
    /// The match next and previous move from.
    pub(crate) focused: Option<Match>,
}

/// The result of looking for the next match.
pub(crate) enum Step {
    Found(Match),
    NotFound,
    OutOfTime,
}

/// The last line of the slice starting at `start`, going down: about a slice of lines, ending on
/// a hard line break when one comes within another slice.
fn slice_end(term: &Term<Listener>, start: Line) -> Line {
    let bottom = term.bottommost_line();
    let last = term.last_column();
    let mut end = Line((start.0 + SEARCH_SLICE_LINES as i32 - 1).min(bottom.0));
    let limit = Line((end.0 + SEARCH_SLICE_LINES as i32).min(bottom.0));
    while end < limit && term.grid()[end][last].flags.contains(Flags::WRAPLINE) {
        end = Line(end.0 + 1);
    }
    end
}

/// The first line of the slice ending at `end`, going up.
fn slice_start(term: &Term<Listener>, end: Line) -> Line {
    let top = term.topmost_line();
    let last = term.last_column();
    let mut start = Line((end.0 - SEARCH_SLICE_LINES as i32 + 1).max(top.0));
    let limit = Line((start.0 - SEARCH_SLICE_LINES as i32).max(top.0));
    // Move up while the line above wraps into this one.
    while start > limit
        && term.grid()[Line(start.0 - 1)][last]
            .flags
            .contains(Flags::WRAPLINE)
    {
        start = Line(start.0 - 1);
    }
    start
}

/// The next match after `origin` going down (`Direction::Right`) or before it going up
/// (`Direction::Left`), wrapping around once.
pub(crate) fn find(
    term: &Term<Listener>,
    regex: &mut RegexSearch,
    origin: Point,
    direction: Direction,
    deadline: Instant,
) -> Step {
    let top = term.topmost_line();
    let bottom = term.bottommost_line();
    let last = term.last_column();
    match direction {
        Direction::Right => {
            // From the origin to the bottom, then from the top to the origin.
            let mut from = origin;
            let mut wrapped = false;
            loop {
                if Instant::now() >= deadline {
                    return Step::OutOfTime;
                }
                let end_line = slice_end(term, from.line);
                let end = Point::new(end_line, last);
                if let Some(m) = RegexIter::new(from, end, Direction::Right, term, regex).next() {
                    if !wrapped || *m.start() < origin {
                        return Step::Found(m);
                    }
                    return Step::NotFound;
                }
                if wrapped && end_line >= origin.line {
                    return Step::NotFound;
                }
                if end_line >= bottom {
                    if wrapped {
                        return Step::NotFound;
                    }
                    wrapped = true;
                    from = Point::new(top, Column(0));
                } else {
                    from = Point::new(Line(end_line.0 + 1), Column(0));
                }
            }
        }
        Direction::Left => {
            let mut from = origin;
            let mut wrapped = false;
            loop {
                if Instant::now() >= deadline {
                    return Step::OutOfTime;
                }
                let start_line = slice_start(term, from.line);
                let end = Point::new(start_line, Column(0));
                if let Some(m) = RegexIter::new(from, end, Direction::Left, term, regex).next() {
                    if !wrapped || *m.end() > origin {
                        return Step::Found(m);
                    }
                    return Step::NotFound;
                }
                if wrapped && start_line <= origin.line {
                    return Step::NotFound;
                }
                if start_line <= top {
                    if wrapped {
                        return Step::NotFound;
                    }
                    wrapped = true;
                    from = Point::new(bottom, last);
                } else {
                    from = Point::new(Line(start_line.0 - 1), last);
                }
            }
        }
    }
}

/// The matches counted from the top, whether that is all of them, and the place of `focused`
/// among them (from 1).
pub(crate) fn count(
    term: &Term<Listener>,
    regex: &mut RegexSearch,
    focused: Option<&Match>,
    deadline: Instant,
) -> (u32, bool, Option<u32>) {
    let bottom = term.bottommost_line();
    let last = term.last_column();
    let mut start = term.topmost_line();
    let mut matches = 0u32;
    let mut ordinal = None;
    loop {
        if Instant::now() >= deadline {
            return (matches, false, ordinal);
        }
        let end = slice_end(term, start);
        let iter = RegexIter::new(
            Point::new(start, Column(0)),
            Point::new(end, last),
            Direction::Right,
            term,
            regex,
        );
        for m in iter {
            matches += 1;
            if focused == Some(&m) {
                ordinal = Some(matches);
            }
            if matches >= MAX_COUNTED_MATCHES {
                return (matches, false, ordinal);
            }
        }
        if end >= bottom {
            return (matches, true, ordinal);
        }
        start = Line(end.0 + 1);
    }
}

/// The parts of `m` visible in the viewport, one segment per row.
pub(crate) fn visible_segments(
    m: &Match,
    top: Line,
    rows: usize,
    columns: usize,
) -> impl Iterator<Item = RowSegment> + '_ {
    let first = m.start().line.0.max(top.0);
    let last = m.end().line.0.min(top.0 + rows as i32 - 1);
    (first..=last).map(move |line| RowSegment {
        // Inside the viewport, so 0..rows, which fits a u16 (`MAX_ROWS`).
        line: (line - top.0) as u16,
        first: if line == m.start().line.0 {
            m.start().column.0 as u16
        } else {
            0
        },
        last: if line == m.end().line.0 {
            m.end().column.0 as u16
        } else {
            (columns - 1) as u16
        },
    })
}

/// The visible matches of a frame, and whether some were left out: more than
/// [`MAX_HIGHLIGHTS`], or the time ran out at `deadline`.
pub(crate) fn highlights(
    term: &Term<Listener>,
    search: &mut ActiveSearch,
    deadline: Instant,
) -> (Vec<Highlight>, bool) {
    let rows = term.screen_lines();
    let columns = term.columns();
    let top = Line(-(term.grid().display_offset() as i32));
    let bottom = Line(top.0 + rows as i32 - 1);
    let from = Line((top.0 - SEARCH_CONTEXT_LINES as i32).max(term.topmost_line().0));
    let to = Line((bottom.0 + SEARCH_CONTEXT_LINES as i32).min(term.bottommost_line().0));
    let mut out = Vec::new();
    let iter = RegexIter::new(
        Point::new(from, Column(0)),
        Point::new(to, term.last_column()),
        Direction::Right,
        term,
        &mut search.regex,
    );
    for m in iter {
        // Out of time: the highlights found so far, marked incomplete.
        if Instant::now() >= deadline {
            return (out, true);
        }
        if m.end().line < top {
            continue;
        }
        if m.start().line > bottom {
            break;
        }
        let focused = search.focused.as_ref() == Some(&m);
        for segment in visible_segments(&m, top, rows, columns) {
            if out.len() == MAX_HIGHLIGHTS {
                return (out, true);
            }
            out.push(Highlight { segment, focused });
        }
    }
    (out, false)
}

/// Whether `m` still matches exactly where it was.
pub(crate) fn still_matches(term: &Term<Listener>, regex: &mut RegexSearch, m: &Match) -> bool {
    let in_grid = |p: &Point| p.line >= term.topmost_line() && p.line <= term.bottommost_line();
    if !in_grid(m.start()) || !in_grid(m.end()) || m.end().column > term.last_column() {
        return false;
    }
    term.regex_search_right(regex, *m.start(), *m.end())
        .as_ref()
        == Some(m)
}

/// The point one cell after `p` (or before it), staying in the grid.
pub(crate) fn step(term: &Term<Listener>, p: Point, direction: Direction) -> Point {
    match direction {
        Direction::Right => p.add(term, Boundary::Grid, 1),
        Direction::Left => p.sub(term, Boundary::Grid, 1),
    }
}

#[cfg(test)]
mod tests {
    use my_cm_ipc::BoundedString;

    use super::*;

    #[test]
    fn literal_patterns_escape_every_meta_character() {
        assert_eq!(escape("a.b*c"), "a\\.b\\*c");
        assert_eq!(escape("ğ+(x)"), "ğ\\+\\(x\\)");
        for query in [
            "1.5", "a+b", "(x)", "[y]", "{z}", "^$", "a|b", "c\\d", "#&-~",
        ] {
            let q = SearchQuery {
                pattern: BoundedString::new(query).unwrap(),
                regex: false,
                case: CaseMode::Smart,
            };
            assert!(compile(&q).is_some(), "{query}");
        }
    }

    #[test]
    fn invalid_regexes_are_refused() {
        let q = SearchQuery {
            pattern: BoundedString::new("(unclosed").unwrap(),
            regex: true,
            case: CaseMode::Smart,
        };
        assert!(compile(&q).is_none());
    }
}
