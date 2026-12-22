//! The "remote screen" frames: a `memfd` holding three 2560×1440 BGRA slots, mapped once, and
//! the exchange that hands them between the producer thread (standing in for a session worker)
//! and the render thread that uploads the damaged rectangles to the GPU.
//!
//! Ownership protocol (all bookkeeping under one short mutex, never held while pixels move):
//!
//! - the producer owns one slot while it draws; it is never the `ready` slot nor the slot the
//!   consumer holds, so nobody else reads it;
//! - a published frame becomes `ready`; if the consumer has not taken the previous `ready` frame,
//!   that frame is dropped and its damage is carried over into the new one;
//! - the consumer (render thread, during the scene-graph sync) takes `ready` and holds that slot
//!   until its next take, which happens after the frame that uploaded from it has ended
//!   (`QRhi::endFrame`), so the GPU upload can read straight from the mapping without a copy;
//! - before drawing, the producer brings its slot up to date by copying, from the newest slot,
//!   the rectangles published since the slot was last written (minus what the new frame
//!   overwrites anyway). Only damaged rectangles are ever copied, never the whole image unless
//!   the whole image was damaged.

use std::os::fd::OwnedFd;
use std::ptr::NonNull;
use std::sync::Mutex;

use rustix::fs::{MemfdFlags, ftruncate, memfd_create};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};

pub const WIDTH: u32 = 2560;
pub const HEIGHT: u32 = 1440;
pub const BYTES_PER_PIXEL: u32 = 4;
pub const STRIDE: u32 = WIDTH * BYTES_PER_PIXEL;
pub const SLOT_BYTES: usize = (STRIDE as usize) * (HEIGHT as usize);
pub const SLOTS: usize = 3;

/// A damaged rectangle in image pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub const FULL: Rect = Rect {
        x: 0,
        y: 0,
        w: WIDTH,
        h: HEIGHT,
    };

    pub fn area(&self) -> u64 {
        u64::from(self.w) * u64::from(self.h)
    }

    pub fn contains(&self, other: &Rect) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.x + other.w <= self.x + self.w
            && other.y + other.h <= self.y + self.h
    }

    fn is_valid(&self) -> bool {
        self.w > 0 && self.h > 0 && self.x + self.w <= WIDTH && self.y + self.h <= HEIGHT
    }
}

/// A list of damaged rectangles. Collapses to one full-image rectangle once it covers as much
/// area as the image or grows past a small bound, so it never grows without limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Damage {
    rects: Vec<Rect>,
}

impl Damage {
    const MAX_RECTS: usize = 64;

    pub fn full() -> Self {
        Self {
            rects: vec![Rect::FULL],
        }
    }

    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    pub fn is_full(&self) -> bool {
        self.rects.len() == 1 && self.rects[0] == Rect::FULL
    }

    pub fn add(&mut self, rect: Rect) {
        if self.is_full() || self.rects.iter().any(|r| r.contains(&rect)) {
            return;
        }
        self.rects.retain(|r| !rect.contains(r));
        self.rects.push(rect);
        let area: u64 = self.rects.iter().map(Rect::area).sum();
        if self.rects.len() > Self::MAX_RECTS || area >= Rect::FULL.area() {
            *self = Self::full();
        }
    }

    pub fn extend(&mut self, other: &Damage) {
        for rect in &other.rects {
            self.add(*rect);
        }
    }

    pub fn area(&self) -> u64 {
        self.rects.iter().map(Rect::area).sum()
    }
}

/// What the consumer got from [`Frames::take`].
pub struct Taken<'a> {
    pub seq: u64,
    pub slot_ptr: *const u8,
    pub damage: &'a Damage,
}

struct Ready {
    slot: usize,
    seq: u64,
    damage: Damage,
}

struct Exchange {
    ready: Option<Ready>,
    consumer: Option<usize>,
    latest: Option<usize>,
    producer: Option<usize>,
    stale: [Damage; SLOTS],
    /// Damage the consumer has not yet uploaded, carried across dropped frames.
    taken_damage: Damage,
    produced: u64,
    dropped: u64,
}

/// The shared frames. One per remote screen.
pub struct Frames {
    _fd: OwnedFd,
    base: NonNull<u8>,
    len: usize,
    exchange: Mutex<Exchange>,
}

// SAFETY: the mapping is plain shared memory. Who may read or write which slot is decided by
// the exchange protocol above, under `exchange`'s mutex; pixels are only touched through raw
// pointers (never through references that could alias), by the one owner of a slot for writing,
// and by readers only of slots nobody writes.
unsafe impl Send for Frames {}
unsafe impl Sync for Frames {}

#[derive(Debug)]
pub struct FramesError(pub String);

impl std::fmt::Display for FramesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FramesError {}

/// A slot the producer is drawing into. Hand it back with [`Frames::publish`].
pub struct WriteSlot {
    slot: usize,
}

impl Frames {
    pub fn new() -> Result<Self, FramesError> {
        let len = SLOT_BYTES * SLOTS;
        let fd = memfd_create(
            "my-cm-spike-frames",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )
        .map_err(|e| FramesError(format!("memfd_create: {e}")))?;
        ftruncate(&fd, len as u64).map_err(|e| FramesError(format!("ftruncate: {e}")))?;
        // SAFETY: a fresh shared mapping of a file we just sized; nothing else maps it.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &fd,
                0,
            )
        }
        .map_err(|e| FramesError(format!("mmap: {e}")))?;
        let base = NonNull::new(ptr.cast::<u8>())
            .ok_or_else(|| FramesError("mmap returned null".into()))?;
        Ok(Self {
            _fd: fd,
            base,
            len,
            exchange: Mutex::new(Exchange {
                ready: None,
                consumer: None,
                latest: None,
                producer: None,
                stale: Default::default(),
                taken_damage: Damage::default(),
                produced: 0,
                dropped: 0,
            }),
        })
    }

    fn slot_ptr(&self, slot: usize) -> *mut u8 {
        debug_assert!(slot < SLOTS);
        // SAFETY: slot < SLOTS, so the offset stays inside the mapping.
        unsafe { self.base.as_ptr().add(slot * SLOT_BYTES) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Exchange> {
        // A poisoned lock means a panic while bookkeeping; the state is still consistent
        // enough to continue measuring, and the panic itself is reported by its thread.
        self.exchange
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Producer: take a free slot and bring it up to date, except for what `next` overwrites.
    pub fn begin_write(&self, next: &Damage) -> WriteSlot {
        let (slot, latest, stale) = {
            let mut ex = self.lock();
            let busy_ready = ex.ready.as_ref().map(|r| r.slot);
            let slot = (0..SLOTS)
                .find(|s| Some(*s) != busy_ready && Some(*s) != ex.consumer)
                .expect("three slots: one is always free of ready and consumer");
            ex.producer = Some(slot);
            let stale = std::mem::take(&mut ex.stale[slot]);
            (slot, ex.latest, stale)
        };
        if let Some(latest) = latest {
            let src = self.slot_ptr(latest);
            let dst = self.slot_ptr(slot);
            for rect in stale.rects() {
                if next.rects().iter().any(|n| n.contains(rect)) {
                    continue;
                }
                copy_rect(src, dst, rect);
            }
        }
        WriteSlot { slot }
    }

    /// Producer: the pixels of the slot being written, row by row.
    pub fn fill_rect(&self, slot: &WriteSlot, rect: Rect, mut pixel: impl FnMut(u32, u32) -> u32) {
        assert!(rect.is_valid(), "rect outside the image: {rect:?}");
        let base = self.slot_ptr(slot.slot);
        for y in rect.y..rect.y + rect.h {
            // SAFETY: the producer owns this slot exclusively (see the protocol); the row slice
            // lies inside the slot because the rect is inside the image.
            let row = unsafe {
                std::slice::from_raw_parts_mut(
                    base.add(y as usize * STRIDE as usize + rect.x as usize * 4)
                        .cast::<u32>(),
                    rect.w as usize,
                )
            };
            let first = pixel(rect.x, y);
            // Fast path: rows whose colour does not depend on x are filled at memset speed.
            if pixel(rect.x + rect.w - 1, y) == first {
                row.fill(first);
            } else {
                for (i, px) in row.iter_mut().enumerate() {
                    *px = pixel(rect.x + i as u32, y);
                }
            }
        }
    }

    /// Producer: publish the slot with the damage the frame drew. Returns true when the previous
    /// ready frame was dropped (never taken by the consumer).
    pub fn publish(&self, slot: WriteSlot, seq: u64, damage: Damage) -> bool {
        let mut ex = self.lock();
        for (i, stale) in ex.stale.iter_mut().enumerate() {
            if i != slot.slot {
                stale.extend(&damage);
            }
        }
        ex.produced += 1;
        let mut carried = damage;
        let dropped = if let Some(old) = ex.ready.take() {
            ex.dropped += 1;
            let mut merged = old.damage;
            merged.extend(&carried);
            carried = merged;
            true
        } else {
            false
        };
        ex.ready = Some(Ready {
            slot: slot.slot,
            seq,
            damage: carried,
        });
        ex.latest = Some(slot.slot);
        ex.producer = None;
        dropped
    }

    /// Consumer (render thread, scene-graph sync): take the newest frame if there is one. The
    /// returned damage is everything changed since the previous take; the slot stays valid
    /// until the next call.
    pub fn take<R>(&self, f: impl FnOnce(Option<Taken<'_>>) -> R) -> R {
        let mut ex = self.lock();
        match ex.ready.take() {
            Some(ready) => {
                ex.consumer = Some(ready.slot);
                ex.taken_damage = ready.damage;
                let taken = Taken {
                    seq: ready.seq,
                    slot_ptr: self.slot_ptr(ready.slot).cast_const(),
                    damage: &ex.taken_damage,
                };
                f(Some(taken))
            }
            None => f(None),
        }
    }

    /// The slot the consumer holds, for verifying an upload against it.
    pub fn consumer_slot_ptr(&self) -> Option<*const u8> {
        let ex = self.lock();
        ex.consumer.map(|s| self.slot_ptr(s).cast_const())
    }

    pub fn counters(&self) -> (u64, u64) {
        let ex = self.lock();
        (ex.produced, ex.dropped)
    }
}

impl Drop for Frames {
    fn drop(&mut self) {
        // SAFETY: the mapping was created in `new` with this length and is unmapped once.
        let _ = unsafe { munmap(self.base.as_ptr().cast(), self.len) };
    }
}

fn copy_rect(src: *const u8, dst: *mut u8, rect: &Rect) {
    let row_bytes = rect.w as usize * 4;
    for y in rect.y..rect.y + rect.h {
        let off = y as usize * STRIDE as usize + rect.x as usize * 4;
        // SAFETY: src and dst are different slots (the producer never copies onto itself);
        // both ranges lie inside their slots because the rect lies inside the image.
        unsafe { std::ptr::copy_nonoverlapping(src.add(off), dst.add(off), row_bytes) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x: u32, y: u32, w: u32, h: u32) -> Rect {
        Rect { x, y, w, h }
    }

    #[test]
    fn damage_merges_contained_and_collapses_to_full() {
        let mut d = Damage::default();
        d.add(r(0, 0, 10, 10));
        d.add(r(2, 2, 3, 3));
        assert_eq!(d.rects(), &[r(0, 0, 10, 10)]);
        d.add(r(0, 0, 20, 20));
        assert_eq!(d.rects(), &[r(0, 0, 20, 20)]);
        d.add(Rect::FULL);
        assert!(d.is_full());
    }

    fn pixel_at(ptr: *const u8, x: u32, y: u32) -> u32 {
        // SAFETY: test helper, x/y inside the image.
        unsafe {
            ptr.add(y as usize * STRIDE as usize + x as usize * 4)
                .cast::<u32>()
                .read()
        }
    }

    #[test]
    fn consumer_always_sees_every_change_even_across_dropped_frames() {
        let frames = Frames::new().expect("frames");
        // Frame 1: whole image grey.
        let w = frames.begin_write(&Damage::full());
        frames.fill_rect(&w, Rect::FULL, |_, _| 0x11);
        frames.publish(w, 1, Damage::full());
        let first = frames.take(|t| {
            let t = t.expect("frame 1");
            assert!(t.damage.is_full());
            t.seq
        });
        assert_eq!(first, 1);
        // Frames 2 and 3 published without a take: frame 2 is dropped, its damage carried.
        for (seq, rect, colour) in [(2, r(0, 0, 8, 8), 0x22), (3, r(100, 100, 8, 8), 0x33)] {
            let mut d = Damage::default();
            d.add(rect);
            let w = frames.begin_write(&d);
            frames.fill_rect(&w, rect, |_, _| colour);
            frames.publish(w, seq, d);
        }
        frames.take(|t| {
            let t = t.expect("frame 3");
            assert_eq!(t.seq, 3);
            assert_eq!(t.damage.rects(), &[r(0, 0, 8, 8), r(100, 100, 8, 8)]);
            // The slot of frame 3 holds frame 2's change too (copied forward).
            assert_eq!(pixel_at(t.slot_ptr, 1, 1), 0x22);
            assert_eq!(pixel_at(t.slot_ptr, 101, 101), 0x33);
            assert_eq!(pixel_at(t.slot_ptr, 500, 500), 0x11);
        });
        assert_eq!(frames.counters(), (3, 1));
    }

    #[test]
    fn producer_never_writes_the_consumer_slot() {
        let frames = Frames::new().expect("frames");
        for seq in 1..50u64 {
            let w = frames.begin_write(&Damage::full());
            let consumer = frames.consumer_slot_ptr();
            assert_ne!(consumer, Some(frames.slot_ptr(w.slot).cast_const()));
            frames.publish(w, seq, Damage::full());
            if seq % 3 == 0 {
                frames.take(|t| assert!(t.is_some()));
            }
        }
    }
}
