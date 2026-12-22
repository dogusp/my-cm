//! known_hosts files are written by the user, by other programs and, through shared machines,
//! possibly by an attacker: parsing and matching any bytes must stay bounded and never panic.
#![no_main]

use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use my_cm_hostkeys::{HostKey, Line, PublicKey, Snapshot, Source, Target, lines};

/// An Ed25519 test key (generated for the tests; not anyone's real key).
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";

fuzz_target!(|data: &[u8]| {
    for (_, line) in lines(data) {
        if let Line::Entry(entry) = line {
            let _ = entry.matches("web.example.org");
            let _ = entry.matches("[192.0.2.1]:2222");
            let _ = entry.key();
            let _ = entry.comment();
        }
    }
    let Ok(snapshot) =
        Snapshot::from_contents(vec![(Source::User, PathBuf::from("f"), data.to_vec())])
    else {
        return;
    };
    let Ok(key) = PublicKey::from_openssh(KEY) else {
        return;
    };
    let Ok(wire) = key.to_wire() else {
        return;
    };
    let Ok(offered) = HostKey::from_wire(&wire) else {
        return;
    };
    let now = UNIX_EPOCH + Duration::from_secs(1_796_203_964);
    for target in [
        Target::new("web.example.org", 22),
        Target::new("192.0.2.1", 2222),
    ]
    .into_iter()
    .flatten()
    {
        let _ = snapshot.check(&target, &offered, now);
        let _ = snapshot.saved_keys(&target);
        let _ = snapshot.order_host_key_algorithms(&target, &["ssh-ed25519".to_owned()]);
    }
});
