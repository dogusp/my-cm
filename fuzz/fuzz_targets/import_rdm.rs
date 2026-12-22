//! An imported Remote Desktop Manager export (XML or JSON) is written by whoever sent it
//! (ARCHITECTURE 3.3): reading it must never panic, hang or grow without bound, and what it
//! gives must hold together ([`my_cm_import::Import::check`]).
#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_import::rdm;

fuzz_target!(|data: &[u8]| {
    if let Ok(import) = rdm::import(data) {
        assert_eq!(import.check(), Ok(()));
    }
});
