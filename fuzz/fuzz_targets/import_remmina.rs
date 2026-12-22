//! Imported Remmina profiles and `remmina.pref` are written by whoever sent them (ARCHITECTURE
//! 3.3): reading them must never panic, hang or grow without bound, and what they give must
//! hold together ([`my_cm_import::Import::check`]). The input is split at the byte 0x1E: the
//! first part is read as `remmina.pref` (its key opens the passwords when it is usable; a
//! fixed made-up key otherwise), the rest as up to eight profiles.
#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_import::{InputFile, remmina};

/// A made-up `remmina.pref` secret: 32 bytes 0 to 31.
const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fuzz_target!(|data: &[u8]| {
    let mut parts = data.split(|&b| b == 0x1e);
    let pref = parts.next().unwrap_or_default();
    let key =
        remmina::RemminaKey::from_pref(pref).or_else(|_| remmina::RemminaKey::from_secret(SECRET));
    let files: Vec<InputFile<'_>> = parts
        .take(8)
        .map(|bytes| InputFile {
            name: "fuzz.remmina",
            bytes,
        })
        .collect();
    let key = key.ok();
    if let Ok(import) = remmina::import(&files, key.as_ref()) {
        assert_eq!(import.check(), Ok(()));
    }
});
