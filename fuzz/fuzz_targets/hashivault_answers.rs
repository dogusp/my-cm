//! Answers from HashiCorp Vault and OpenBao are written by a server, and are parsed in the
//! vault-client helper: every parser of them (KV reads, metadata and listings, sign-ins and
//! token lookups, signed SSH certificates, the SSH CA key, the OIDC authorisation URL) must stay
//! bounded, never panic, and never quote the answer in an error other than Vault's own escaped
//! messages (`my_cm_hashivault::fuzzing::MARKER` in the dictionary finds the places it could).
//! The first two bytes are the HTTP status.
#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_hostkeys::PublicKey;

/// An Ed25519 test key (generated for the tests; not anyone's real key).
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";

fuzz_target!(|data: &[u8]| {
    let Some((status, body)) = data.split_first_chunk::<2>() else {
        return;
    };
    // Mostly 200 and 404, sometimes any status.
    let status = match status[0] % 4 {
        0 => 200,
        1 => 404,
        2 => 400 + u16::from(status[1] % 104),
        _ => u16::from_be_bytes(*status),
    };
    let Ok(key) = PublicKey::from_openssh(KEY) else {
        return;
    };
    my_cm_hashivault::fuzzing::parse_answers(status, body, &key);
});
