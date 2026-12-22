//! The decoders allocate no more than the bounds of the message types allow, whatever bytes they
//! are given: a hostile worker cannot make the main process allocate in proportion to the lengths
//! it claims.
//!
//! A counting allocator wraps the system allocator and records, per thread, the peak of the bytes
//! allocated while a decode runs. Per thread, so that the harness's other threads cannot disturb
//! the measurement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use my_cm_ipc::{
    BoundedVec, BufferId, DamageRect, FatalKind, FatalReport, FromWorker, MAX_DAMAGE_RECTS,
    MAX_FATAL_DETAIL_BYTES, ToWorker,
};
use proptest::prelude::*;

struct Counting;

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn add(bytes: usize) {
    // `try_with` fails only while the thread is being torn down; nothing is measured then.
    let _ = LIVE.try_with(|live| {
        let now = live.get().saturating_add(bytes);
        live.set(now);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
    });
}

fn sub(bytes: usize) {
    let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(bytes)));
}

// SAFETY: every method forwards to the system allocator with the caller's arguments unchanged
// and only updates thread-local counters, which neither allocate nor unwind.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        add(layout.size());
        // SAFETY: forwarded unchanged; the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        add(layout.size());
        // SAFETY: as in `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        sub(layout.size());
        // SAFETY: `ptr` came from this allocator, which got it from `System` with `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        add(new_size);
        sub(layout.size());
        // SAFETY: as in `dealloc`; the caller upholds `realloc`'s contract for `new_size`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most any decoded message may hold on the heap: the larger of a full damage list and a
/// full fatal detail, plus room for the short error texts of refused values.
fn limit() -> usize {
    let rects = MAX_DAMAGE_RECTS * std::mem::size_of::<DamageRect>();
    rects.max(MAX_FATAL_DETAIL_BYTES) + 256
}

/// The peak heap use of `f` on this thread, above what was live when it started.
fn peak_of(f: impl FnOnce()) -> usize {
    let start = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(start));
    f();
    PEAK.with(Cell::get) - start
}

fn decode_both(bytes: &[u8]) -> usize {
    peak_of(|| {
        let _ = std::hint::black_box(ToWorker::decode(bytes));
        let _ = std::hint::black_box(FromWorker::decode(bytes));
    })
}

/// Valid encodings of the largest messages, as seeds for mutation.
fn seeds() -> Vec<Vec<u8>> {
    let Some(rect) = DamageRect::new(1, 2, 3, 4) else {
        return Vec::new();
    };
    let mut seeds = Vec::new();
    if let (Some(id), Ok(rects)) = (
        BufferId::new(1),
        BoundedVec::new(vec![rect; MAX_DAMAGE_RECTS]),
    ) {
        seeds.extend(FromWorker::Damage { buffer: id, rects }.encode().ok());
    }
    let fatal = FatalReport {
        kind: FatalKind::Internal,
        detail: my_cm_ipc::BoundedString::truncating(&"x".repeat(MAX_FATAL_DETAIL_BYTES)),
    };
    seeds.extend(FromWorker::Fatal { report: fatal }.encode().ok());
    seeds.extend(ToWorker::Ping { nonce: u64::MAX }.encode().ok());
    seeds
}

#[test]
fn claimed_lengths_far_beyond_the_bounds_allocate_nothing_for_them() {
    // Damage (variant 5), buffer 0, then a rectangle count of u64::MAX as a varint.
    let mut huge_vec = vec![5, 0];
    huge_vec.extend([0xff; 9]);
    huge_vec.push(0x01);
    // Fatal (variant 3), kind 0, then a string length of 2^32.
    let huge_string = vec![3, 0, 0x80, 0x80, 0x80, 0x80, 0x10, b'a'];
    // Damage claiming exactly one rectangle more than allowed, with all of them present.
    let mut one_too_many = vec![5, 0, 0x81, 0x02];
    for _ in 0..=MAX_DAMAGE_RECTS {
        one_too_many.extend([0, 0, 1, 1]);
    }
    for bytes in [huge_vec, huge_string, one_too_many] {
        assert!(FromWorker::decode(&bytes).is_err());
        let used = decode_both(&bytes);
        assert!(used <= limit(), "{used} bytes allocated, limit {}", limit());
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_stay_within_the_bounds(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let used = decode_both(&bytes);
        prop_assert!(used <= limit(), "{} bytes allocated, limit {}", used, limit());
    }

    #[test]
    fn mutated_messages_stay_within_the_bounds(
        seed in prop::sample::select(seeds()),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..16),
    ) {
        let mut bytes = seed;
        for (at, value) in edits {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        let used = decode_both(&bytes);
        prop_assert!(used <= limit(), "{} bytes allocated, limit {}", used, limit());
    }
}
