//! Decodes arbitrary bytes as a message from the portal helper and checks it the way the main
//! process does (crates/platform, `portal`): the helper is a separate process that talks to
//! other programs over D-Bus, so what it sends is hostile input to the main process. Never a
//! panic; a decoded message encodes again to the same bytes' meaning; an accepted file chooser
//! answer holds absolute, plain, normal paths of the number its kind allows; an escaped fatal
//! detail holds no control character.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Err(broken) = my_cm_platform::portal::fuzz_helper_answer(bytes) {
        panic!("{broken}");
    }
});
