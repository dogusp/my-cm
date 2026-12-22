//! Reads arbitrary bytes as a source file (a connection file or a `folder.toml`), which anyone
//! who can write to a shared source may have written: never a panic, never a read past the size
//! limit, and a file that reads writes back, over itself and fresh, to the same connection with
//! the same unknown keys.

#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_sources::{parse_connection, parse_folder, render_connection, render_folder};

/// The default file limit (ARCHITECTURE section 3.1).
const MAX: u64 = 64 * 1024;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(parsed) = parse_connection(bytes, MAX) {
        let previous = std::str::from_utf8(bytes).ok();
        // Over itself: kept keys may make it larger than the limit, so it is read back without.
        let rewritten = render_connection(&parsed.value, previous);
        let again = parse_connection(rewritten.as_bytes(), u64::MAX);
        assert!(
            matches!(&again, Ok(a) if a.value == parsed.value && a.unknown_keys == parsed.unknown_keys)
        );
        // Fresh.
        let fresh = render_connection(&parsed.value, None);
        let again = parse_connection(fresh.as_bytes(), MAX);
        assert!(matches!(&again, Ok(a) if a.value == parsed.value && a.unknown_keys.is_empty()));
    }
    if let Ok(parsed) = parse_folder(bytes, MAX, "folder") {
        let rewritten = render_folder(&parsed.value, std::str::from_utf8(bytes).ok());
        let again = parse_folder(rewritten.as_bytes(), u64::MAX, "folder");
        assert!(matches!(&again, Ok(a) if a.value == parsed.value));
    }
});
