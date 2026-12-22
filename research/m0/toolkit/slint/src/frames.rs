// SPDX-License-Identifier: GPL-3.0-or-later
//! The "remote screen" producer: a thread standing in for a session worker.
//!
//! Frames are 2560×1440 BGRA, written into a `memfd` that is mapped once and holds three
//! full frame slots (triple buffering). Ownership of the slots, not a lock held while copying,
//! keeps the threads apart:
//!
//! * the producer writes only its `back` slot;
//! * the interface reads only its `front` slot (uploading the damaged rectangles to the GPU);
//! * the `middle` slot is the latest published frame, handed over under a mutex that is held
//!   only to swap three indices and take a damage list.
//!
//! Before the producer writes frame N into a slot it brings that slot up to date with the frames
//! it missed, copying only their damaged rectangles from the slot holding frame N-1 (which may be
//! read by the interface at the same time: reads only). A published frame that the interface
//! never takes is merged into the next one (its damage is kept) and counted as dropped.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::fs::{MemfdFlags, ftruncate, memfd_create};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};

use crate::metrics;

pub const WIDTH: usize = 2560;
pub const HEIGHT: usize = 1440;
pub const STRIDE: usize = WIDTH * 4;
pub const SLOT_BYTES: usize = STRIDE * HEIGHT;
const SLOTS: usize = 3;
const FRAME_NS: u64 = 1_000_000_000 / 60;
/// More rectangles than this are replaced by one rectangle covering the whole image.
const MAX_RECTS: usize = 64;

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
        w: WIDTH as u32,
        h: HEIGHT as u32,
    };

    fn area(&self) -> u64 {
        u64::from(self.w) * u64::from(self.h)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// 8 rectangles of 160×120 that move every frame (≈4 % of the image).
    Partial,
    /// A 2560×900 band changes every frame (≈62 %).
    Scroll,
    /// The whole image changes every frame.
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

/// The shared-memory mapping: three frame slots in one `memfd`.
struct Mapping {
    ptr: NonNull<u8>,
    len: usize,
    _fd: OwnedFd,
}

// SAFETY: the mapping is plain shared memory; which thread may write which slot is governed by
// the slot ownership protocol of `Exchange` (see the module documentation).
unsafe impl Send for Mapping {}
unsafe impl Sync for Mapping {}

impl Mapping {
    fn new() -> std::io::Result<Mapping> {
        let len = SLOT_BYTES * SLOTS;
        let fd = memfd_create("my-cm-spike-frames", MemfdFlags::CLOEXEC)?;
        ftruncate(&fd, len as u64)?;
        // SAFETY: a fresh shared mapping of a file we just sized; nothing else maps it.
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &fd,
                0,
            )?
        };
        let ptr = NonNull::new(ptr.cast::<u8>())
            .ok_or_else(|| std::io::Error::other("mmap returned null"))?;
        Ok(Mapping { ptr, len, _fd: fd })
    }

    fn slot_ptr(&self, slot: usize) -> *mut u8 {
        assert!(slot < SLOTS);
        // SAFETY: in bounds of the mapping.
        unsafe { self.ptr.as_ptr().add(slot * SLOT_BYTES) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: we own the mapping and no slice into it outlives `Shared`.
        unsafe {
            let _ = munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

struct Exchange {
    middle: usize,
    /// The interface's slot, recorded so the producer never picks it.
    front: usize,
    /// Middle holds a frame the interface has not taken yet.
    fresh: bool,
    /// Sequence number of the frame in the middle slot.
    middle_seq: u64,
    /// Damage of the middle slot relative to the interface's front slot.
    damage: Vec<Rect>,
    /// Published frames that were replaced before the interface took them.
    dropped: u64,
}

/// What the interface takes for one frame.
pub struct Taken {
    pub slot: usize,
    pub seq: u64,
    pub damage: Vec<Rect>,
}

pub struct Shared {
    map: Mapping,
    exchange: Mutex<Exchange>,
    stop: AtomicBool,
    produced: AtomicU64,
    /// CPU time (user + sys, µs) of the producer thread so far.
    producer_cpu_us: AtomicU64,
}

impl Shared {
    pub fn new() -> std::io::Result<Arc<Shared>> {
        let map = Mapping::new()?;
        // All slots start black and identical (memfd pages are zero; set alpha to opaque).
        for slot in 0..SLOTS {
            // SAFETY: no other thread exists yet.
            let pixels = unsafe { slot_u32_mut(&map, slot) };
            pixels.fill(0xff00_0000);
        }
        Ok(Arc::new(Shared {
            map,
            exchange: Mutex::new(Exchange {
                middle: 1,
                front: 2,
                fresh: false,
                middle_seq: 0,
                damage: Vec::new(),
                dropped: 0,
            }),
            stop: AtomicBool::new(false),
            produced: AtomicU64::new(0),
            producer_cpu_us: AtomicU64::new(0),
        }))
    }

    /// Takes the latest published frame, if there is one the interface does not have yet.
    /// The interface then owns the returned slot until its next successful call.
    pub fn take(&self) -> Option<Taken> {
        let mut ex = self.exchange.lock().unwrap_or_else(|p| p.into_inner());
        if !ex.fresh {
            return None;
        }
        let new_front = ex.middle;
        ex.middle = ex.front;
        ex.front = new_front;
        ex.fresh = false;
        Some(Taken {
            slot: new_front,
            seq: ex.middle_seq,
            damage: std::mem::take(&mut ex.damage),
        })
    }

    /// The bytes of a slot the interface owns (the one returned by `take`, or slot 2 before the
    /// first `take`).
    ///
    /// # Safety
    /// The caller must own `slot` for reading as described in the module documentation and must
    /// not keep the slice past its next call of `take`.
    pub unsafe fn slot_bytes(&self, slot: usize) -> &[u8] {
        // SAFETY: in bounds; the protocol guarantees no writer while the interface owns it.
        unsafe { std::slice::from_raw_parts(self.map.slot_ptr(slot), SLOT_BYTES) }
    }

    pub fn produced(&self) -> u64 {
        self.produced.load(Ordering::Acquire)
    }

    pub fn dropped(&self) -> u64 {
        self.exchange
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .dropped
    }

    pub fn producer_cpu_us(&self) -> u64 {
        self.producer_cpu_us.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// # Safety
/// The caller must have exclusive write ownership of `slot`.
#[allow(clippy::mut_from_ref)]
unsafe fn slot_u32_mut(map: &Mapping, slot: usize) -> &mut [u32] {
    // SAFETY: page-aligned, in bounds, exclusively owned per the caller's contract.
    unsafe { std::slice::from_raw_parts_mut(map.slot_ptr(slot).cast::<u32>(), WIDTH * HEIGHT) }
}

/// # Safety
/// No thread may write `slot` while the returned slice lives.
unsafe fn slot_u32(map: &Mapping, slot: usize) -> &[u32] {
    // SAFETY: see above.
    unsafe { std::slice::from_raw_parts(map.slot_ptr(slot).cast::<u32>(), WIDTH * HEIGHT) }
}

fn merge(into: &mut Vec<Rect>, new: &[Rect]) {
    if into.len() == 1 && into[0] == Rect::FULL {
        return;
    }
    into.extend_from_slice(new);
    let area: u64 = into.iter().map(Rect::area).sum();
    if into.len() > MAX_RECTS || area >= Rect::FULL.area() {
        into.clear();
        into.push(Rect::FULL);
    }
}

/// The damage of frame `seq` in `mode`.
fn damage_for(mode: Mode, seq: u64) -> Vec<Rect> {
    match mode {
        Mode::Partial => (0..8u64)
            .map(|i| {
                let x = (i * 317 + seq * 23) % (WIDTH as u64 - 160);
                let y = (i * 173 + seq * 11) % (HEIGHT as u64 - 120);
                Rect {
                    x: x as u32,
                    y: y as u32,
                    w: 160,
                    h: 120,
                }
            })
            .collect(),
        Mode::Scroll => vec![Rect {
            x: 0,
            y: 270,
            w: WIDTH as u32,
            h: 900,
        }],
        Mode::Full => vec![Rect::FULL],
    }
}

/// A colour that changes with the frame and the row, so every frame really differs.
fn colour(seq: u64, row: u64, salt: u64) -> u32 {
    let v = seq
        .wrapping_mul(2_654_435_761)
        .wrapping_add(row.wrapping_mul(40_503))
        .wrapping_add(salt * 97);
    0xff00_0000 | ((v as u32) & 0x00ff_ffff)
}

fn paint(pixels: &mut [u32], mode: Mode, seq: u64, damage: &[Rect]) {
    for (i, r) in damage.iter().enumerate() {
        for row in r.y..r.y + r.h {
            let start = row as usize * WIDTH + r.x as usize;
            let line = &mut pixels[start..start + r.w as usize];
            match mode {
                // Solid blocks, a different colour per rectangle and frame.
                Mode::Partial => line.fill(colour(seq, 0, i as u64)),
                // Horizontal stripes moving up 8 rows per frame, like a scrolling page.
                Mode::Scroll => line.fill(colour(0, (u64::from(row) + seq * 8) / 16, 1)),
                // A full-screen pattern that changes every frame.
                Mode::Full => line.fill(colour(seq, u64::from(row) / 4, 2)),
            }
        }
    }
}

fn copy_rects(dst: &mut [u32], src: &[u32], rects: &[Rect]) {
    for r in rects {
        for row in r.y..r.y + r.h {
            let start = row as usize * WIDTH + r.x as usize;
            let end = start + r.w as usize;
            dst[start..end].copy_from_slice(&src[start..end]);
        }
    }
}

/// Starts the producer thread. `notify` is called after each published frame (from the
/// producer thread) and must make the interface redraw.
pub fn spawn(
    shared: Arc<Shared>,
    mode: Mode,
    notify: impl Fn() + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("producer".into())
        .spawn(move || run(&shared, mode, notify))
        .expect("spawning the producer thread")
}

fn run(shared: &Shared, mode: Mode, notify: impl Fn()) {
    // Slot contents: the sequence number of the frame each slot holds (0 = initial black).
    let mut version = [0u64; SLOTS];
    // Damage of recent frames, to bring a stale slot up to date.
    let mut history: VecDeque<(u64, Vec<Rect>)> = VecDeque::new();
    let mut back = 0usize;
    let mut latest_slot: Option<usize> = None;
    let start = metrics::mono_ns();
    let mut seq = 0u64;
    while !shared.stop.load(Ordering::Acquire) {
        seq += 1;
        // Bring `back` up to frame seq-1 by copying the damage it missed from the latest slot.
        if let Some(latest) = latest_slot
            && version[back] < seq - 1
        {
            let missed_from = version[back] + 1;
            let mut rects = Vec::new();
            if history.front().is_some_and(|(s, _)| *s <= missed_from) {
                for (s, d) in &history {
                    if *s >= missed_from {
                        merge(&mut rects, d);
                    }
                }
            } else {
                rects.push(Rect::FULL);
            }
            // SAFETY: `back` is the producer's own slot; `latest` is read-only for everyone.
            let (dst, src) = unsafe {
                (
                    slot_u32_mut(&shared.map, back),
                    slot_u32(&shared.map, latest),
                )
            };
            copy_rects(dst, src, &rects);
        }
        let damage = damage_for(mode, seq);
        // SAFETY: `back` is owned by the producer.
        paint(
            unsafe { slot_u32_mut(&shared.map, back) },
            mode,
            seq,
            &damage,
        );
        version[back] = seq;
        history.push_back((seq, damage.clone()));
        while history.len() > 8 {
            history.pop_front();
        }
        // Publish: back becomes middle; the old middle becomes the new back.
        {
            let mut ex = shared.exchange.lock().unwrap_or_else(|p| p.into_inner());
            if ex.fresh {
                ex.dropped += 1;
                merge(&mut ex.damage, &damage);
            } else {
                ex.damage = damage;
            }
            let old_middle = ex.middle;
            ex.middle = back;
            ex.middle_seq = seq;
            ex.fresh = true;
            latest_slot = Some(back);
            back = old_middle;
            debug_assert_ne!(back, ex.front);
        }
        shared.produced.store(seq, Ordering::Release);
        shared
            .producer_cpu_us
            .store(metrics::thread_cpu_us().total(), Ordering::Relaxed);
        notify();
        // Sleep until the next 60 Hz tick (absolute deadlines: no drift).
        let deadline = start + seq * FRAME_NS;
        metrics::sleep_until_mono_ns(deadline);
    }
}

/// Used by tests: wait until a frame is published.
#[allow(dead_code)]
pub fn wait_for_frame(shared: &Shared, timeout: Duration) -> bool {
    let end = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < end {
        if shared.produced() > 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The interface's view must always equal a full repaint of the latest frame it took,
    /// whatever the interleaving: verifies damage merging and slot catch-up.
    #[test]
    fn front_matches_reference_in_every_mode() {
        for mode in [Mode::Partial, Mode::Scroll, Mode::Full] {
            let shared = Shared::new().unwrap();
            let handle = spawn(shared.clone(), mode, || {});
            let mut reference = vec![0xff00_0000u32; WIDTH * HEIGHT];
            let mut ref_seq = 0u64;
            let mut taken = 0;
            let deadline = std::time::Instant::now() + Duration::from_millis(1500);
            while std::time::Instant::now() < deadline {
                if let Some(t) = shared.take() {
                    // Rebuild the reference by painting every frame up to t.seq.
                    for s in ref_seq + 1..=t.seq {
                        paint(&mut reference, mode, s, &damage_for(mode, s));
                    }
                    ref_seq = t.seq;
                    // SAFETY: the test owns the front slot until the next take.
                    let front = unsafe { slot_u32(&shared.map, t.slot) };
                    assert!(
                        front == reference.as_slice(),
                        "mode {mode:?} frame {} differs",
                        t.seq
                    );
                    taken += 1;
                    // Sometimes be slow, so that frames are dropped and merged.
                    if taken % 3 == 0 {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            shared.stop();
            handle.join().unwrap();
            assert!(taken > 10, "mode {mode:?}: only {taken} frames taken");
            assert!(
                shared.dropped() > 0,
                "mode {mode:?}: the slow consumer should have dropped frames"
            );
        }
    }

    #[test]
    fn merge_caps_to_full() {
        let mut d = vec![];
        for _ in 0..10 {
            merge(&mut d, &damage_for(Mode::Partial, 1));
        }
        assert_eq!(d, vec![Rect::FULL]);
    }
}
