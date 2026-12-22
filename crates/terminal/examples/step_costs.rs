//! Measures the longest parser step for the inputs that make the emulator do the most work per
//! byte (ARCHITECTURE section 4.4, "Work per step"). Run it optimised, as the worker runs:
//!
//! ```text
//! cargo run --release -p my-cm-terminal --example step_costs
//! ```
//!
//! First the cost of one unit of work of each kind (the fastest of seven runs, in nanoseconds),
//! which sets [`my_cm_terminal::limits::REPEAT_CELL_COST`]; then each 4 KiB input fed one step at
//! a time (the deadline has always passed) on three screen sizes. The numbers depend on the
//! machine and its load: write both down with them. On a loaded machine the longest step is
//! mostly the scheduler's doing; the mean says more.

#![allow(clippy::print_stdout, reason = "a measurement that prints its results")]

use std::time::{Duration, Instant};

use my_cm_terminal::wire::TerminalSize;
use my_cm_terminal::{Terminal, TerminalConfig};

/// The size of each input, a worker's read.
const INPUT_BYTES: usize = 4096;

/// A measurement stops after this much work, which is plenty to see the longest step.
const MAX_TOTAL: Duration = Duration::from_secs(20);

/// `head` followed by `unit` repeated to fill [`INPUT_BYTES`].
fn filled(head: &[u8], unit: &[u8]) -> Vec<u8> {
    let mut input = head.to_vec();
    while input.len() + unit.len() <= INPUT_BYTES {
        input.extend_from_slice(unit);
    }
    input
}

fn terminal(columns: u16, rows: u16) -> Terminal {
    Terminal::new(TerminalConfig {
        size: TerminalSize {
            columns,
            rows,
            cell_width: 8,
            cell_height: 16,
        },
        ..TerminalConfig::default()
    })
}

/// Feeds `input` step by step; returns the steps, the longest one and the total, and whether
/// the measurement stopped at [`MAX_TOTAL`].
fn measure(t: &mut Terminal, input: &[u8]) -> (usize, Duration, Duration, bool) {
    let mut rest = input;
    let (mut steps, mut longest, mut total) = (0, Duration::ZERO, Duration::ZERO);
    while !rest.is_empty() || t.output_pending() {
        let start = Instant::now();
        let taken = t.feed(rest, start);
        let took = start.elapsed();
        rest = &rest[taken..];
        steps += 1;
        longest = longest.max(took);
        total += took;
        if total > MAX_TOTAL {
            return (steps, longest, total, true);
        }
    }
    (steps, longest, total, false)
}

/// The fastest of `runs` timings of `work` on a fresh terminal, in nanoseconds per `units`:
/// the fastest run is the one the machine's load disturbed least.
fn unit_cost(columns: u16, rows: u16, setup: &[u8], work: &[u8], units: usize) -> f64 {
    let runs = 7;
    let mut best = Duration::MAX;
    for _ in 0..runs {
        let mut t = terminal(columns, rows);
        let _ = measure(&mut t, setup);
        let start = Instant::now();
        let mut rest = work;
        while !rest.is_empty() || t.output_pending() {
            let taken = t.feed(rest, start + MAX_TOTAL);
            rest = &rest[taken..];
        }
        best = best.min(start.elapsed());
    }
    best.as_nanos() as f64 / units as f64
}

fn main() {
    // What one unit of work costs: a cell of DECALN, a repeated narrow or wide character, and a
    // repeated character in insert mode per column it shifts.
    for (columns, rows) in [(80u16, 24u16), (2048, 1024)] {
        let cells = usize::from(columns) * usize::from(rows);
        let decaln = unit_cost(columns, rows, b"", &b"\x1b#8".repeat(20), 20 * cells);
        let narrow = unit_cost(columns, rows, b"x", &b"\x1b[65535b".repeat(4), 4 * 65_535);
        let wide = unit_cost(
            columns,
            rows,
            "漢".as_bytes(),
            &b"\x1b[65535b".repeat(4),
            4 * 65_535,
        );
        let insert = unit_cost(
            columns,
            rows,
            b"\x1b[4hx",
            b"\x1b[2000b",
            2000 * usize::from(columns),
        );
        println!(
            "{columns}x{rows} ns per unit: DECALN cell {decaln:.2}, narrow repeat {narrow:.2}, \
             wide repeat {wide:.2}, insert-mode repeat per column {insert:.2}"
        );
    }
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("REP narrow", filled(b"x", b"\x1b[65535b")),
        ("REP wide", filled("漢".as_bytes(), b"\x1b[65535b")),
        ("REP insert mode", filled(b"\x1b[4hx", b"\x1b[65535b")),
        (
            "REP insert mode, wide",
            filled("\x1b[4h漢".as_bytes(), b"\x1b[65535b"),
        ),
        ("text insert mode", filled(b"\x1b[4h", b"x")),
        ("DECALN", filled(b"", b"\x1b#8")),
    ];
    for (columns, rows) in [(80u16, 24u16), (200, 50), (2048, 1024)] {
        for (name, input) in &inputs {
            let mut t = terminal(columns, rows);
            let (steps, longest, total, stopped) = measure(&mut t, input);
            let mean = total / u32::try_from(steps.max(1)).unwrap_or(u32::MAX);
            println!(
                "{columns}x{rows} {name}: {steps} steps, mean {mean:.1?}, longest {longest:.1?}, \
                 total {total:.1?}{}",
                if stopped { " (stopped)" } else { "" }
            );
        }
    }
}
