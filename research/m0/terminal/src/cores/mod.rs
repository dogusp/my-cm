//! One adapter per candidate core.

pub mod alacritty;
pub mod avt;
pub mod rio;
pub mod vt100;
pub mod wezterm;

use crate::Core;

/// Scrollback lines every core is configured with unless a run says otherwise.
pub const DEFAULT_SCROLLBACK: usize = 10_000;

/// Builds the named core with the given visible size and scrollback limit.
pub fn make(name: &str, cols: usize, rows: usize, scrollback: usize) -> Option<Box<dyn Core>> {
    Some(match name {
        "alacritty" => Box::new(alacritty::Alacritty::new(cols, rows, scrollback)),
        "wezterm" => Box::new(wezterm::Wezterm::new(cols, rows, scrollback)),
        "rio" => Box::new(rio::Rio::new(cols, rows, scrollback)),
        "vt100" => Box::new(vt100::Vt100::new(cols, rows, scrollback)),
        "avt" => Box::new(avt::Avt::new(cols, rows, scrollback)),
        _ => return None,
    })
}

/// A shared, thread-safe byte sink the cores' reply callbacks write into.
#[derive(Clone, Default)]
pub struct ReplySink(pub std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl ReplySink {
    pub fn push(&self, bytes: &[u8]) {
        self.0
            .lock()
            .expect("reply sink poisoned")
            .extend_from_slice(bytes);
    }

    pub fn drain_into(&self, out: &mut Vec<u8>) {
        out.append(&mut self.0.lock().expect("reply sink poisoned"));
    }
}

impl std::io::Write for ReplySink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.push(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The colours the harness answers colour queries with (OSC 4/10/11), so a
/// core that asks its embedder for them can still be measured. Values are
/// xterm's defaults.
pub fn palette_rgb(index: usize) -> (u8, u8, u8) {
    const BASE: [(u8, u8, u8); 16] = [
        (0x00, 0x00, 0x00),
        (0xcd, 0x00, 0x00),
        (0x00, 0xcd, 0x00),
        (0xcd, 0xcd, 0x00),
        (0x00, 0x00, 0xee),
        (0xcd, 0x00, 0xcd),
        (0x00, 0xcd, 0xcd),
        (0xe5, 0xe5, 0xe5),
        (0x7f, 0x7f, 0x7f),
        (0xff, 0x00, 0x00),
        (0x00, 0xff, 0x00),
        (0xff, 0xff, 0x00),
        (0x5c, 0x5c, 0xff),
        (0xff, 0x00, 0xff),
        (0x00, 0xff, 0xff),
        (0xff, 0xff, 0xff),
    ];
    match index {
        0..=15 => BASE[index],
        16..=231 => {
            let i = index - 16;
            let level = |v: usize| if v == 0 { 0 } else { (55 + v * 40) as u8 };
            (level(i / 36), level((i / 6) % 6), level(i % 6))
        }
        232..=255 => {
            let v = (8 + (index - 232) * 10) as u8;
            (v, v, v)
        }
        // Foreground, background, cursor and anything else.
        256 => (0x00, 0x00, 0x00),
        _ => (0xff, 0xff, 0xff),
    }
}
