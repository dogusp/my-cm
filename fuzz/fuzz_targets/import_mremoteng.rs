//! An imported mRemoteNG file is written by whoever sent it (ARCHITECTURE 3.3): reading and
//! decrypting it must never panic, hang or grow without bound (no DTD, no entity, bounded
//! depth and key derivation work), and what it gives must hold together
//! ([`my_cm_import::Import::check`]). Inputs of odd length are read with a made-up user
//! password, the others with mRemoteNG's built-in one.
#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_import::mremoteng;
use secrecy::SecretString;

fuzz_target!(|data: &[u8]| {
    let password = (data.len() % 2 == 1).then(|| SecretString::from("fuzz-password"));
    if let Ok(import) = mremoteng::import(data, password.as_ref()) {
        assert_eq!(import.check(), Ok(()));
    }
});
