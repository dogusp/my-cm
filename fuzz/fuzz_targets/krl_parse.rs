//! A `RevokedHostKeys` file (a key revocation list or a list of keys) is read from a path an
//! imported or shared configuration may set (ARCHITECTURE section 2.1): reading it must never
//! panic or take unbounded memory, and a damaged list must never revoke less than nothing; it
//! fails closed instead (`krl.c`).
#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use my_cm_hostkeys::{HostKey, Snapshot, Target};
use ssh_key::PrivateKey;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::Ed25519Keypair;

/// A plain key and a certificate of it, signed by a fixed CA.
fn keys() -> &'static [HostKey; 2] {
    static KEYS: OnceLock<[HostKey; 2]> = OnceLock::new();
    KEYS.get_or_init(|| {
        let ca = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        let host = Ed25519Keypair::from_seed(&[9; 32]);
        let plain = ssh_key::PublicKey::from(host.public)
            .to_bytes()
            .expect("an Ed25519 key encodes");
        let mut builder = Builder::new(vec![0; 32], host.public, 0, u64::MAX).expect("valid");
        builder.cert_type(CertType::Host).expect("valid");
        builder.serial(5).expect("valid");
        builder.key_id("hid").expect("valid");
        builder.valid_principal("web.example.org").expect("valid");
        let certificate = builder.sign(&ca).expect("signs");
        [
            HostKey::from_wire(&plain).expect("parses"),
            HostKey::from_wire(&certificate.to_bytes().expect("encodes")).expect("parses"),
        ]
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(empty) = Snapshot::from_contents(vec![]) else {
        return;
    };
    let Ok(snapshot) = empty.with_revoked_keys(PathBuf::from("revoked"), data.to_vec()) else {
        return;
    };
    let Ok(target) = Target::new("web.example.org", 22) else {
        return;
    };
    let now = UNIX_EPOCH + Duration::from_secs(1_796_083_200);
    for key in keys() {
        let _ = snapshot.check(&target, key, now);
    }
});
