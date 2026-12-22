//! Reading a vault file allocates no more than its size allows, whatever bytes it holds: a
//! hostile file cannot make my-cm allocate in proportion to the lengths it claims.
//!
//! A counting allocator wraps the system allocator and records, per thread, the peak of the
//! bytes allocated while a read runs (per thread, so the harness's other threads cannot disturb
//! the measurement). Opening is tried with a keyring key, so no key derivation runs; the
//! password path reads the same parser before it derives anything.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use my_cm_vault::{KeyringKey, MAGIC, Vault, inspect};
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

/// The peak heap use of `f` on this thread, above what was live when it started.
fn peak_of(f: impl FnOnce()) -> usize {
    let start = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(start));
    f();
    PEAK.with(Cell::get).saturating_sub(start)
}

/// Bytes that start like a vault file and then claim whatever the noise says.
fn vault_like(noise: &[u8], version: u16) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(noise);
    bytes
}

proptest! {
    /// Inspecting a file allocates nothing in proportion to it: the parser borrows the bytes.
    #[test]
    fn inspect_allocates_almost_nothing(noise in proptest::collection::vec(any::<u8>(), 0..4096)) {
        for bytes in [noise.clone(), vault_like(&noise, 1)] {
            let peak = peak_of(|| {
                let _ = inspect(&bytes);
            });
            prop_assert!(peak <= 1024, "{peak} bytes for {} input bytes", bytes.len());
        }
    }

    /// Opening a file reads it once and allocates little beyond that copy.
    #[test]
    fn opening_allocates_about_the_file(noise in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.mycm");
        let bytes = vault_like(&noise, 1);
        std::fs::write(&path, &bytes).unwrap();
        let key = KeyringKey::from_bytes(&[7; 32]).unwrap();
        let mut refused = false;
        let peak = peak_of(|| refused = Vault::open_with_keyring_key(&path, &key).is_err());
        prop_assert!(refused);
        // The file's copy (possibly twice while `read_to_end` grows it) and a few path buffers.
        prop_assert!(peak <= 2 * bytes.len() + 16 * 1024, "{peak} bytes for {} input bytes", bytes.len());
    }
}
