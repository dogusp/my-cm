#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| m0_terminal::fuzzing::drive("alacritty", data));
