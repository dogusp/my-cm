//! Host certificates with fuzzed fields, correctly signed by a CA that known_hosts trusts
//! (ARCHITECTURE section 2.1): a hostile server can present any certificate its own CA signs,
//! so every field after the signature is checked must be judged as OpenSSH 10.6 judges it.
//! `ssh_cert_parse` finds blobs that parse; this one reaches the checks behind the signature.
//!
//! Oracle: a certificate is trusted through the CA only if it is a host certificate, has
//! principals, carries no critical option and is valid at the time of the check
//! (`sshkey_cert_check_authority`, `PROTOCOL.certkeys`).
#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use my_cm_hostkeys::{HostKey, Snapshot, Source, Target, TrustedBy, Verdict};
use ssh_key::PrivateKey;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::Ed25519Keypair;

/// The time of every check: 2026-12-01.
const NOW: u64 = 1_796_083_200;

fn ca() -> &'static PrivateKey {
    static CA: OnceLock<PrivateKey> = OnceLock::new();
    CA.get_or_init(|| PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32])))
}

fn snapshot() -> &'static Snapshot {
    static SNAPSHOT: OnceLock<Snapshot> = OnceLock::new();
    SNAPSHOT.get_or_init(|| {
        let text = format!(
            "@cert-authority *.example.org {}\n",
            ca().public_key()
                .to_openssh()
                .expect("an Ed25519 key encodes")
        );
        Snapshot::from_contents(vec![(Source::User, PathBuf::from("f"), text.into_bytes())])
            .expect("the fixed file is valid")
    })
}

/// Takes fields from the fuzzer's bytes.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    fn u64(&mut self) -> u64 {
        let mut value = [0; 8];
        for byte in &mut value {
            *byte = self.byte();
        }
        u64::from_be_bytes(value)
    }

    /// A short string, often one of the interesting values.
    fn text(&mut self) -> String {
        const WORDS: &[&str] = &[
            "web.example.org",
            "*.example.org",
            "*",
            "?eb.example.org",
            "WEB.example.org",
            "web.example.org.",
            "!web.example.org",
            "",
            "force-command",
            "source-address",
            "verify-required",
        ];
        let choice = self.byte();
        if let Some(word) = WORDS.get(usize::from(choice)) {
            return (*word).to_owned();
        }
        let len = usize::from(choice % 24).min(self.0.len());
        let (bytes, rest) = self.0.split_at(len);
        self.0 = rest;
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let mut seed = [0; 32];
    for byte in &mut seed {
        *byte = input.byte();
    }
    let subject = Ed25519Keypair::from_seed(&seed);
    let flags = input.byte();
    let mut valid_after = input.u64() % (NOW * 2);
    let mut valid_before = input.u64() % (NOW * 2);
    if flags & 1 != 0 {
        valid_after = NOW - 3600;
        valid_before = NOW + 3600;
    }
    if valid_before < valid_after {
        std::mem::swap(&mut valid_after, &mut valid_before);
    }
    let Ok(mut builder) = Builder::new(vec![0; 32], subject.public, valid_after, valid_before)
    else {
        return;
    };
    let host = flags & 2 == 0;
    let cert_type = if host { CertType::Host } else { CertType::User };
    if builder.cert_type(cert_type).is_err() || builder.serial(input.u64()).is_err() {
        return;
    }
    if builder.key_id(input.text()).is_err() {
        return;
    }
    let principals = input.byte() % 4;
    for _ in 0..principals {
        if builder.valid_principal(input.text()).is_err() {
            return;
        }
    }
    if principals == 0 && builder.all_principals_valid().is_err() {
        return;
    }
    let options = input.byte() % 3;
    for _ in 0..options {
        if builder.critical_option(input.text(), input.text()).is_err() {
            return;
        }
    }
    for _ in 0..input.byte() % 3 {
        if builder.extension(input.text(), input.text()).is_err() {
            return;
        }
    }
    let Ok(certificate) = builder.sign(ca()) else {
        return;
    };
    let Ok(blob) = certificate.to_bytes() else {
        return;
    };
    let Ok(key) = HostKey::from_wire(&blob) else {
        return;
    };
    let Ok(target) = Target::new("web.example.org", 22) else {
        return;
    };
    let now = UNIX_EPOCH + Duration::from_secs(NOW);
    let check = snapshot().check(&target, &key, now);
    if let Verdict::Known(TrustedBy::CertificateAuthority(_)) = check.verdict {
        assert!(host, "a user certificate was trusted");
        assert!(
            principals > 0,
            "a certificate without principals was trusted"
        );
        assert_eq!(
            options, 0,
            "a certificate with critical options was trusted"
        );
        assert!(
            valid_after <= NOW && NOW < valid_before,
            "a certificate outside its validity was trusted"
        );
    }
});
