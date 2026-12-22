//! The driver shared by the cargo-fuzz targets and the proptest suite.
//!
//! The input's first four bytes choose the initial size and a seed; the rest
//! is fed to the core in chunks whose sizes come from that seed, so a fuzzer
//! also explores sequences split across reads. Between chunks the core is
//! sometimes resized. After every chunk the invariants below must hold:
//!
//! - nothing panics, in feeding, collecting replies, resizing or reading;
//! - the cursor stays inside the visible screen; its column may equal the
//!   width, which some cores (wezterm-term, vt100) use for the pending-wrap
//!   state of DEC STD 070 ("last column flag") that others keep as a flag;
//! - the reported size is the size that was set (a remote side cannot resize
//!   the grid by itself);
//! - every visible cell can be read.
//!
//! Sizes are at least [`MIN_COLUMNS`] wide: alacritty_terminal documents a
//! minimum of two columns ("necessary to hold fullwidth unicode characters",
//! `alacritty_terminal::term::MIN_COLUMNS`) without enforcing it, and a
//! one-column grid makes it panic or allocate without bound. The size comes
//! from our own window, never from the remote side, so the product clamps it;
//! the `hostile` cases `wide-in-1-column` and `reflow-wide-to-1-column` keep
//! the one-column behaviour of every core on record.

use crate::cores::make;

/// The smallest width the driver uses; see the module documentation.
pub const MIN_COLUMNS: usize = 2;
use crate::workloads::Rng;

/// One step of [`drive_traced`], for triaging a fuzzer finding.
#[derive(Debug)]
pub enum Step<'a> {
    /// The core was created with this size.
    Start { cols: usize, rows: usize },
    /// These bytes, starting at this offset of the input, were fed.
    Fed { offset: usize, bytes: &'a [u8] },
    /// The core was resized.
    Resized { cols: usize, rows: usize },
}

/// Feeds `data` to a fresh `core` as described in the module documentation.
pub fn drive(core: &str, data: &[u8]) {
    drive_traced(core, data, &mut |_| {});
}

/// [`drive`], reporting every step to `trace` before it is taken.
pub fn drive_traced(core: &str, data: &[u8], trace: &mut dyn FnMut(Step<'_>)) {
    if data.len() < 4 {
        return;
    }
    let mut cols = MIN_COLUMNS + (data[0] as usize % 159);
    let mut rows = 1 + (data[1] as usize % 60);
    let mut rng = Rng::new(u16::from_le_bytes([data[2], data[3]]) as u64);
    trace(Step::Start { cols, rows });
    let mut c = make(core, cols, rows, 200).expect("known core");
    let mut rest = &data[4..];
    let mut sink = Vec::new();
    while !rest.is_empty() {
        let n = (1 + rng.below(257) as usize).min(rest.len());
        trace(Step::Fed {
            offset: data.len() - rest.len(),
            bytes: &rest[..n],
        });
        c.feed(&rest[..n]);
        c.take_replies(&mut sink);
        sink.clear();
        rest = &rest[n..];
        if rng.below(16) == 0 {
            cols = MIN_COLUMNS + rng.below(159) as usize;
            rows = 1 + rng.below(60) as usize;
            trace(Step::Resized { cols, rows });
            c.resize(cols, rows);
        }
        check(c.as_ref(), cols, rows);
    }
    for r in 0..rows {
        for col in 0..cols {
            std::hint::black_box(c.cell(col, r));
        }
    }
}

fn check(c: &dyn crate::Core, cols: usize, rows: usize) {
    assert_eq!(c.size(), (cols, rows), "size changed by input");
    let (x, y) = c.cursor();
    assert!(
        x <= cols && y < rows,
        "cursor ({x},{y}) outside {cols}x{rows}"
    );
}
