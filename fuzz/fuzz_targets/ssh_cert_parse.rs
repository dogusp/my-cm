//! A host key or certificate blob comes from the server (ARCHITECTURE section 2.1): reading it,
//! verifying its signature and checking it against known_hosts must never panic.
#![no_main]

use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use my_cm_hostkeys::{HostKey, Snapshot, Source, Target};

/// Trusts an Ed25519 test CA for every host and has a revocation and a plain key line, so a
/// parsed certificate goes through every check.
const KNOWN_HOSTS: &str = "\
@cert-authority * ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7
@revoked * ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPjRpiOKr8vQ48yH970TEqTJs4sJ6LgdW3OVTuLE/OCdwVIwG7oyMxYZHuaXMpdsssPdfdFV4p3QBio2GgNOQ68=
web.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7
";

fuzz_target!(|data: &[u8]| {
    let Ok(key) = HostKey::from_wire(data) else {
        return;
    };
    let _ = key.fingerprint();
    let _ = format!("{key:?}");
    if let Some(certificate) = key.certificate() {
        let _ = certificate.principals();
        let _ = certificate.key().to_openssh();
    }
    let Ok(snapshot) = Snapshot::from_contents(vec![(
        Source::User,
        PathBuf::from("f"),
        KNOWN_HOSTS.as_bytes().to_vec(),
    )]) else {
        return;
    };
    let now = UNIX_EPOCH + Duration::from_secs(1_796_203_964);
    if let Ok(target) = Target::new("web.example.org", 22) {
        let _ = snapshot.check(&target, &key, now);
    }
});
