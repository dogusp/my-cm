//! The producer thread: stands in for a session worker, writing frames at 60 Hz into the shared
//! frames and handing over the damage of each (SPEC "The program").

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use rustix::thread::clock_nanosleep_absolute;
use rustix::time::{ClockId, Timespec};

use crate::frames::{Damage, Frames, HEIGHT, Rect, WIDTH};
use crate::log::{emit, now_ns};
use crate::metrics::metrics;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Partial,
    Scroll,
    Full,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "partial" => Some(Mode::Partial),
            "scroll" => Some(Mode::Scroll),
            "full" => Some(Mode::Full),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Partial => "partial",
            Mode::Scroll => "scroll",
            Mode::Full => "full",
        }
    }
}

const PERIOD_NS: u64 = 1_000_000_000 / 60;
const RECT_W: u32 = 160;
const RECT_H: u32 = 120;
const BAND_Y: u32 = 270;
const BAND_H: u32 = 900;

/// The damage of frame `seq` in `mode`. Frame 1 always paints the whole image.
pub fn damage_for(mode: Mode, seq: u64) -> Damage {
    let mut d = Damage::default();
    if seq == 1 {
        return Damage::full();
    }
    match mode {
        Mode::Partial => {
            for i in 0..8u64 {
                let x = ((seq * 37 + i * 311) % u64::from(WIDTH - RECT_W)) as u32;
                let y = ((seq * 23 + i * 173) % u64::from(HEIGHT - RECT_H)) as u32;
                d.add(Rect {
                    x,
                    y,
                    w: RECT_W,
                    h: RECT_H,
                });
            }
        }
        Mode::Scroll => d.add(Rect {
            x: 0,
            y: BAND_Y,
            w: WIDTH,
            h: BAND_H,
        }),
        Mode::Full => d.add(Rect::FULL),
    }
    d
}

fn colour(seq: u64, i: u64) -> u32 {
    // Opaque BGRA; any changing colour will do, the upload cost does not depend on it.
    let v = (seq
        .wrapping_mul(2654435761)
        .wrapping_add(i.wrapping_mul(40503))) as u32;
    0xff00_0000 | (v & 0x00ff_ffff)
}

fn draw(frames: &Frames, slot: &crate::frames::WriteSlot, mode: Mode, seq: u64, damage: &Damage) {
    if seq == 1 {
        frames.fill_rect(slot, Rect::FULL, |_, y| {
            if (y / 32) % 2 == 0 {
                0xff20_2428
            } else {
                0xff2a_2e33
            }
        });
        return;
    }
    match mode {
        Mode::Partial => {
            for (i, r) in damage.rects().iter().enumerate() {
                let c = colour(seq, i as u64);
                frames.fill_rect(slot, *r, |_, _| c);
            }
        }
        // Stripes that move down 12 px a frame: content scrolling inside the band.
        Mode::Scroll | Mode::Full => {
            for r in damage.rects() {
                frames.fill_rect(slot, *r, |_, y| {
                    let band = (u64::from(y) + seq * 12) / 24;
                    colour(band, 7)
                });
            }
        }
    }
}

pub struct Producer {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Producer {
    pub fn start(frames: Arc<Frames>, mode: Mode, notify: fn()) -> Producer {
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("producer".into())
            .spawn(move || run(&frames, mode, notify, &stop2))
            .expect("spawn producer thread");
        Producer {
            stop,
            handle: Some(handle),
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            emit(
                "producer-error",
                serde_json::json!({"error": "producer thread panicked"}),
            );
        }
    }
}

impl Drop for Producer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(frames: &Frames, mode: Mode, notify: fn(), stop: &AtomicBool) {
    metrics().producer_tid.store(
        rustix::thread::gettid().as_raw_nonzero().get(),
        Ordering::Relaxed,
    );
    let start = now_ns();
    let mut seq: u64 = 0;
    let mut late: u64 = 0;
    let mut draw_ns_total: u64 = 0;
    while !stop.load(Ordering::Acquire) {
        seq += 1;
        let due = start + (seq - 1) * PERIOD_NS;
        let now = now_ns();
        if now < due {
            let ts = Timespec {
                tv_sec: (due / 1_000_000_000) as i64,
                tv_nsec: (due % 1_000_000_000) as i64,
            };
            // EINTR just means we wake a little early; the next loop corrects for it.
            let _ = clock_nanosleep_absolute(ClockId::Monotonic, &ts);
        } else if now > due + PERIOD_NS {
            late += 1;
        }
        let t0 = now_ns();
        let damage = damage_for(mode, seq);
        let slot = frames.begin_write(&damage);
        draw(frames, &slot, mode, seq, &damage);
        frames.publish(slot, seq, damage);
        let t1 = now_ns();
        draw_ns_total += t1 - t0;
        metrics().published(seq, t1);
        notify();
    }
    emit(
        "producer-stopped",
        serde_json::json!({
            "mode": mode.name(),
            "frames": seq,
            "late_frames": late,
            "mean_write_ms": if seq > 0 { draw_ns_total as f64 / seq as f64 / 1e6 } else { 0.0 },
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_sizes_match_the_spec() {
        let full = f64::from(WIDTH) * f64::from(HEIGHT);
        let partial = damage_for(Mode::Partial, 5).area() as f64 / full;
        assert!((0.035..0.045).contains(&partial), "partial is {partial}");
        let scroll = damage_for(Mode::Scroll, 5).area() as f64 / full;
        assert!((0.6..0.65).contains(&scroll), "scroll is {scroll}");
        assert!(damage_for(Mode::Full, 5).is_full());
        assert_eq!(damage_for(Mode::Partial, 5).rects().len(), 8);
    }
}
