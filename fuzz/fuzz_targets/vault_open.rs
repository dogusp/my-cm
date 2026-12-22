//! Reads arbitrary bytes as a vault file and as decrypted vault contents: never a panic, never
//! an allocation beyond the file's limits, and contents that decode re-encode to the same bytes
//! (docs/VAULT-FORMAT.md).

#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_vault::{KeyringKey, inspect};

fuzz_target!(|bytes: &[u8]| {
    let _ = inspect(bytes);
    if let Ok(key) = KeyringKey::from_bytes(&[0x42; 32]) {
        let _ = my_cm_vault::fuzzing::open_with_keyring_key(bytes, &key);
    }
    assert!(my_cm_vault::fuzzing::contents_round_trip(bytes));
});
