//! Interoperability with OpenSSH's own tools: keys, hashed names and certificates are made by
//! `ssh-keygen` into temporary folders, and our results are compared with what `ssh-keygen -l`
//! and `ssh-keygen -F` say. OpenSSH must be installed (`ssh-keygen` on `PATH`); the tests fail
//! if it is not, rather than skipping.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]
#![allow(
    clippy::print_stderr,
    reason = "says on stderr which cases this OpenSSH cannot compare"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use my_cm_hostkeys::{
    CertificateOutcome, CertificateProblem, HostKey, KeyError, KnownHosts, Line, PublicKey,
    RevokedKey, Snapshot, Source, Target, TrustedBy, Verdict, lines,
};

fn ssh_keygen(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("ssh-keygen")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("ssh-keygen must be installed for these tests");
    assert!(
        output.status.success(),
        "ssh-keygen {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Whether the installed OpenSSH knows ML-DSA keys (OpenSSH 10.1 and later; Ubuntu 26.04's
/// does not). Where it does not, the ML-DSA cases cannot be compared with it and are left out
/// with a note; `MY_CM_REQUIRE_ML_DSA=1` (set in CI's Fedora job) turns that into a failure, so
/// they are never left out where they are meant to run.
fn openssh_has_ml_dsa() -> bool {
    let output = Command::new("ssh")
        .arg("-Q")
        .arg("key")
        .output()
        .expect("ssh must be installed for these tests");
    let has = String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|name| name == "ssh-mldsa44-ed25519");
    if !has {
        assert!(
            std::env::var_os("MY_CM_REQUIRE_ML_DSA").is_none(),
            "MY_CM_REQUIRE_ML_DSA is set but this OpenSSH has no ML-DSA keys"
        );
        eprintln!("note: this OpenSSH has no ML-DSA keys; its ML-DSA cases are not compared");
    }
    has
}

/// Generates a key pair `<name>` and `<name>.pub` in `dir`.
fn generate(dir: &Path, name: &str, kind: &[&str]) {
    let mut args = vec!["-q", "-N", "", "-C", "test", "-f", name];
    args.extend_from_slice(kind);
    ssh_keygen(dir, &args);
}

fn pub_line(dir: &Path, file: &str) -> String {
    fs::read_to_string(dir.join(file))
        .unwrap()
        .trim()
        .to_owned()
}

fn wire(dir: &Path, file: &str) -> Vec<u8> {
    let line = pub_line(dir, file);
    let encoded = line.split_whitespace().nth(1).unwrap();
    Base64::decode_vec(encoded).unwrap()
}

fn key(dir: &Path, file: &str) -> PublicKey {
    PublicKey::from_openssh(&pub_line(dir, file)).unwrap()
}

fn now() -> SystemTime {
    SystemTime::now()
}

#[test]
fn fingerprints_and_sizes_match_ssh_keygen_l() {
    let dir = tempfile::tempdir().unwrap();
    let kinds: &[(&str, &[&str])] = &[
        ("ed", &["-t", "ed25519"]),
        ("p256", &["-t", "ecdsa", "-b", "256"]),
        ("p384", &["-t", "ecdsa", "-b", "384"]),
        ("p521", &["-t", "ecdsa", "-b", "521"]),
        ("rsa", &["-t", "rsa", "-b", "3072"]),
        ("rsa_odd", &["-t", "rsa", "-b", "2049"]),
        ("mldsa", &["-t", "mldsa44-ed25519"]),
    ];
    let ml_dsa = openssh_has_ml_dsa();
    for (name, kind) in kinds {
        if *name == "mldsa" && !ml_dsa {
            continue;
        }
        generate(dir.path(), name, kind);
        let file = format!("{name}.pub");
        let expected = ssh_keygen(dir.path(), &["-l", "-f", &file]);
        let key = key(dir.path(), &file);
        let ours = format!(
            "{} {} test ({})\n",
            key.bits(),
            key.fingerprint(),
            key.key_type()
        );
        assert_eq!(ours, expected, "{name}");
        // The wire form reads back to the same key.
        assert_eq!(PublicKey::from_wire(&wire(dir.path(), &file)).unwrap(), key);
    }
}

/// The names `ssh-keygen -F` finds in `file`, as (line, marker) pairs.
fn keygen_find(dir: &Path, file: &str, name: &str) -> Vec<(usize, String)> {
    let output = Command::new("ssh-keygen")
        .args(["-F", name, "-f", file])
        .current_dir(dir)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    text.lines()
        .filter_map(|line| line.strip_prefix("# Host "))
        .map(|rest| {
            let after = rest.split(" found: line ").nth(1).unwrap();
            let mut parts = after.split_whitespace();
            let number = parts.next().unwrap().parse().unwrap();
            (number, parts.next().unwrap_or("").to_owned())
        })
        .collect()
}

/// The same, by our matcher. `ssh-keygen -F` lists matching lines without decoding their keys
/// (a line whose key is damaged is listed too, while `ssh` skips it when connecting), so the
/// key is not looked at here.
fn our_find(contents: &[u8], name: &str) -> Vec<(usize, String)> {
    lines(contents)
        .filter_map(|(number, line)| match line {
            Line::Entry(entry) if entry.matches(name) == Ok(true) => {
                let marker = match entry.marker() {
                    None => "",
                    Some(my_cm_hostkeys::Marker::Revoked) => "REVOKED",
                    Some(my_cm_hostkeys::Marker::CertAuthority) => "CA",
                };
                Some((number, marker.to_owned()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn matching_agrees_with_ssh_keygen_f() {
    let dir = tempfile::tempdir().unwrap();
    generate(dir.path(), "a", &["-t", "ed25519"]);
    generate(dir.path(), "b", &["-t", "ecdsa"]);
    let a = pub_line(dir.path(), "a.pub");
    let b = pub_line(dir.path(), "b.pub");
    let a = a.rsplit_once(' ').unwrap().0;
    let b = b.rsplit_once(' ').unwrap().0;
    let file = [
        format!("web.example.org {a}"),
        format!("*.example.org,!bad.example.org {b}"),
        format!("@revoked * {b}"),
        format!("@cert-authority *.example.org {a}"),
        format!("[web.example.org]:2222 {a}"),
        "# a comment".to_owned(),
        "garbage".to_owned(),
        format!("Web?.Example.ORG,192.0.2.* {a} with a comment"),
        format!("[*.example.org]:22* {b}"),
        format!("  \t2001:db8::1,[2001:db8::1]:2200 {a}"),
        format!("!only.negated {a}"),
        format!("@bogus x {a}"),
        "x.example.org ssh-ed25519 AAAA".to_owned(),
    ]
    .join("\n")
        + "\n";
    fs::write(dir.path().join("kh"), &file).unwrap();
    let names = [
        "web.example.org",
        "WEB.example.org",
        "web1.example.org",
        "web12.example.org",
        "bad.example.org",
        "example.org",
        "[web.example.org]:2222",
        "[web.example.org]:22",
        "[db.example.org]:2200",
        "[db.example.org]:220",
        "192.0.2.7",
        "192.0.2.77",
        "198.51.100.1",
        "2001:db8::1",
        "[2001:db8::1]:2200",
        "only.negated",
        "x.example.org",
        "web",
    ];
    for name in names {
        assert_eq!(
            our_find(file.as_bytes(), &name.to_ascii_lowercase()),
            keygen_find(dir.path(), "kh", name),
            "{name}"
        );
    }

    // The damaged key on line 13 is never used.
    let snapshot = Snapshot::from_contents(vec![(
        Source::User,
        PathBuf::from("kh"),
        file.clone().into_bytes(),
    )])
    .unwrap();
    let plain = HostKey::from_wire(&wire(dir.path(), "a.pub")).unwrap();
    let check = snapshot.check(&Target::new("x.example.org", 22).unwrap(), &plain, now());
    assert!(check.skipped.iter().any(|skipped| skipped.entry.line == 13));

    // Hashed with `ssh-keygen -H` (a file of plain lines only: it refuses damaged ones).
    let clean = [
        format!("web.example.org {a}"),
        format!("[web.example.org]:2222 {b}"),
        format!("db.example.org,192.0.2.10 {a}"),
    ]
    .join("\n")
        + "\n";
    fs::write(dir.path().join("hashed"), &clean).unwrap();
    ssh_keygen(dir.path(), &["-H", "-f", "hashed"]);
    let hashed = fs::read(dir.path().join("hashed")).unwrap();
    assert!(String::from_utf8_lossy(&hashed).starts_with("|1|"));
    for name in [
        "web.example.org",
        "[web.example.org]:2222",
        "db.example.org",
        "192.0.2.10",
        "other.example.org",
    ] {
        let ours = our_find(&hashed, name);
        assert_eq!(ours, keygen_find(dir.path(), "hashed", name), "{name}");
    }
    assert_eq!(our_find(&hashed, "db.example.org").len(), 1);
}

/// A CA, a host key, and a certificate for it made with `extra` arguments.
struct CertSetup {
    dir: tempfile::TempDir,
}

impl CertSetup {
    fn new(ca_kind: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        generate(dir.path(), "ca", ca_kind);
        generate(dir.path(), "host", &["-t", "ecdsa"]);
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Signs `host.pub` with `ca`, then returns the certificate blob.
    fn certify(&self, extra: &[&str]) -> Vec<u8> {
        let mut args = vec!["-q", "-s", "ca", "-I", "host-id", "-z", "7"];
        args.extend_from_slice(extra);
        args.push("host.pub");
        ssh_keygen(self.path(), &args);
        wire(self.path(), "host-cert.pub")
    }

    fn snapshot(&self, lines: &[String]) -> Snapshot {
        Snapshot::from_contents(vec![(
            Source::User,
            PathBuf::from("known_hosts"),
            (lines.join("\n") + "\n").into_bytes(),
        )])
        .unwrap()
    }

    fn ca_line(&self, hosts: &str) -> String {
        format!(
            "@cert-authority {hosts} {}",
            key(self.path(), "ca.pub").to_openssh().unwrap()
        )
    }
}

#[test]
fn certificates_are_checked_like_openssh() {
    let setup = CertSetup::new(&["-t", "ed25519"]);
    let target = Target::new("web.example.org", 22).unwrap();
    let trusted = setup.snapshot(&[setup.ca_line("*.example.org")]);

    // Valid, with a wildcard principal.
    let blob = setup.certify(&["-h", "-n", "*.example.org,other", "-V", "-1h:+1h"]);
    let offered = HostKey::from_wire(&blob).unwrap();
    let certificate = offered.certificate().unwrap();
    assert_eq!(certificate.key_id(), "host-id");
    assert_eq!(certificate.serial(), 7);
    assert_eq!(certificate.signature_algorithm(), "ssh-ed25519");
    assert_eq!(certificate.key(), &key(setup.path(), "host.pub"));
    assert_eq!(
        offered.fingerprint(),
        key(setup.path(), "host.pub").fingerprint()
    );
    let check = trusted.check(&target, &offered, now());
    assert!(matches!(
        check.verdict,
        Verdict::Known(TrustedBy::CertificateAuthority(_))
    ));
    assert_eq!(check.certificate, Some(CertificateOutcome::Accepted));

    // The CA is trusted for other names only: the plain key is checked instead.
    let elsewhere = setup.snapshot(&[setup.ca_line("*.example.net")]);
    let check = elsewhere.check(&target, &offered, now());
    assert_eq!(check.verdict, Verdict::Unknown);
    assert_eq!(
        check.certificate,
        Some(CertificateOutcome::NoTrustedAuthority)
    );

    // ... and found as a plain key if it is saved.
    let mut with_plain = vec![setup.ca_line("*.example.net")];
    with_plain.push(format!(
        "web.example.org {}",
        key(setup.path(), "host.pub").to_openssh().unwrap()
    ));
    let check = setup.snapshot(&with_plain).check(&target, &offered, now());
    assert!(matches!(check.verdict, Verdict::Known(TrustedBy::Key(_))));

    // A `@cert-authority` line never trusts a plain key.
    let plain = HostKey::from_wire(&wire(setup.path(), "ca.pub")).unwrap();
    assert_eq!(
        trusted.check(&target, &plain, now()).verdict,
        Verdict::Unknown
    );

    let problem = |extra: &[&str]| {
        let offered = HostKey::from_wire(&setup.certify(extra)).unwrap();
        let check = trusted.check(&target, &offered, now());
        assert_eq!(check.verdict, Verdict::Unknown, "{extra:?}");
        match check.certificate {
            Some(CertificateOutcome::Invalid(problem)) => problem,
            other => panic!("{extra:?}: {other:?}"),
        }
    };
    assert!(matches!(
        problem(&["-h", "-n", "web.example.org", "-V", "-2d:-1d"]),
        CertificateProblem::Expired { .. }
    ));
    assert!(matches!(
        problem(&["-h", "-n", "web.example.org", "-V", "+1d:+2d"]),
        CertificateProblem::NotYetValid { .. }
    ));
    assert!(matches!(
        problem(&["-h", "-n", "db.example.org"]),
        CertificateProblem::NameNotListed { .. }
    ));
    // OpenSSH 10.6 refuses a host certificate without principals.
    assert_eq!(problem(&["-h"]), CertificateProblem::NoPrincipals);
    assert_eq!(
        problem(&["-h", "-n", "web.example.org", "-O", "critical:magic=on"]),
        CertificateProblem::CriticalOptions(vec!["magic".to_owned()])
    );
    // A user certificate is not a host certificate.
    assert_eq!(
        problem(&["-n", "web.example.org"]),
        CertificateProblem::NotAHostCertificate
    );

    // The validity window is checked against the clock given.
    let blob = setup.certify(&["-h", "-n", "web.example.org", "-V", "+1d:+2d"]);
    let offered = HostKey::from_wire(&blob).unwrap();
    let later = now() + Duration::from_secs(36 * 3600);
    assert!(matches!(
        trusted.check(&target, &offered, later).verdict,
        Verdict::Known(TrustedBy::CertificateAuthority(_))
    ));

    // HostKeyAlias: the alias is looked up and must be a principal.
    let blob = setup.certify(&["-h", "-n", "alias.example.org"]);
    let offered = HostKey::from_wire(&blob).unwrap();
    let aliased = Target::new("192.0.2.1", 2222)
        .unwrap()
        .with_alias("Alias.Example.org")
        .unwrap();
    assert!(matches!(
        trusted.check(&aliased, &offered, now()).verdict,
        Verdict::Known(TrustedBy::CertificateAuthority(_))
    ));
}

#[test]
fn revocation_wins_for_certificates() {
    let setup = CertSetup::new(&["-t", "ed25519"]);
    let target = Target::new("web.example.org", 22).unwrap();
    let blob = setup.certify(&["-h", "-n", "web.example.org"]);
    let offered = HostKey::from_wire(&blob).unwrap();
    let ca = key(setup.path(), "ca.pub").to_openssh().unwrap();
    let host = key(setup.path(), "host.pub").to_openssh().unwrap();

    let snapshot = setup.snapshot(&[setup.ca_line("*"), format!("@revoked * {ca}")]);
    let check = snapshot.check(&target, &offered, now());
    assert!(matches!(
        check.verdict,
        Verdict::Revoked {
            what: RevokedKey::CertificateAuthority,
            ..
        }
    ));
    let snapshot = setup.snapshot(&[setup.ca_line("*"), format!("@revoked * {host}")]);
    assert!(matches!(
        snapshot.check(&target, &offered, now()).verdict,
        Verdict::Revoked {
            what: RevokedKey::HostKey,
            ..
        }
    ));
}

#[test]
fn rsa_and_ml_dsa_certificate_authorities() {
    for (ca, signature, expected) in [
        (
            &["-t", "rsa", "-b", "3072"][..],
            "rsa-sha2-512",
            "rsa-sha2-512",
        ),
        (
            &["-t", "rsa", "-b", "3072"][..],
            "rsa-sha2-256",
            "rsa-sha2-256",
        ),
        (&["-t", "ecdsa", "-b", "384"][..], "", "ecdsa-sha2-nistp384"),
        (&["-t", "mldsa44-ed25519"][..], "", "ssh-mldsa44-ed25519"),
    ] {
        if expected == "ssh-mldsa44-ed25519" && !openssh_has_ml_dsa() {
            continue;
        }
        let setup = CertSetup::new(ca);
        let mut args = vec!["-h", "-n", "web.example.org"];
        if !signature.is_empty() {
            args.extend(["-t", signature]);
        }
        let offered = HostKey::from_wire(&setup.certify(&args)).unwrap();
        assert_eq!(
            offered.certificate().unwrap().signature_algorithm(),
            expected
        );
        let snapshot = setup.snapshot(&[setup.ca_line("web.example.org")]);
        let check = snapshot.check(
            &Target::new("web.example.org", 22).unwrap(),
            &offered,
            now(),
        );
        assert!(
            matches!(
                check.verdict,
                Verdict::Known(TrustedBy::CertificateAuthority(_))
            ),
            "{expected}: {check:?}"
        );
    }
}

/// Finds `needle` in `haystack` (once).
fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap()
}

#[test]
fn tampered_certificates_are_refused_outright() {
    let setup = CertSetup::new(&["-t", "ed25519"]);
    let blob = setup.certify(&["-h", "-n", "web.example.org"]);

    // A changed principal: the signature no longer covers it.
    let mut changed = blob.clone();
    let at = find(&changed, b"web.example.org");
    changed[at] = b'x';
    assert!(matches!(
        HostKey::from_wire(&changed),
        Err(KeyError::BadCertificateSignature)
    ));

    // A changed signature byte.
    let mut changed = blob.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert!(matches!(
        HostKey::from_wire(&changed),
        Err(KeyError::BadCertificateSignature)
    ));

    // Truncated, or with a byte appended.
    assert!(HostKey::from_wire(&blob[..blob.len() - 1]).is_err());
    let mut longer = blob.clone();
    longer.push(0);
    assert!(HostKey::from_wire(&longer).is_err());
}

/// An SSH `string`: a 32-bit big-endian length and the bytes.
fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

#[test]
fn sha1_rsa_certificate_signatures_are_never_accepted() {
    // Fedora's OpenSSH no longer signs with SHA-1, so the certificate is made with
    // rsa-sha2-256 and its signature re-labelled `ssh-rsa`. Such a signature is not verified
    // and never accepted (OpenSSH's `CASignatureAlgorithms` refuses it too); the plain key is
    // checked instead.
    let setup = CertSetup::new(&["-t", "rsa", "-b", "3072"]);
    let blob = setup.certify(&["-h", "-n", "web.example.org", "-t", "rsa-sha2-256"]);
    let label = ssh_string(b"rsa-sha2-256");
    let at = blob
        .windows(label.len())
        .rposition(|window| window == label.as_slice())
        .unwrap();
    let signed = &blob[..at - 4];
    let signature_bytes = &blob[at + label.len() + 4..];
    let mut inner = ssh_string(b"ssh-rsa");
    inner.extend(ssh_string(signature_bytes));
    let mut relabelled = signed.to_vec();
    relabelled.extend(ssh_string(&inner));

    let offered = HostKey::from_wire(&relabelled).unwrap();
    let certificate = offered.certificate().unwrap();
    assert_eq!(certificate.signature_algorithm(), "ssh-rsa");
    assert!(!certificate.signature_verified());
    let target = Target::new("web.example.org", 22).unwrap();
    let snapshot = setup.snapshot(&[setup.ca_line("*")]);
    for allowed in [
        my_cm_hostkeys::DEFAULT_CA_SIGNATURE_ALGORITHMS,
        "ssh-rsa,rsa-sha2-256",
    ] {
        let check = snapshot.check_with(&target, &offered, now(), allowed);
        assert_eq!(check.verdict, Verdict::Unknown, "{allowed}");
        assert_eq!(
            check.certificate,
            Some(CertificateOutcome::Invalid(
                CertificateProblem::SignatureAlgorithm("ssh-rsa".to_owned())
            ))
        );
    }

    // A verified algorithm outside the allowed list is refused the same way.
    let offered = HostKey::from_wire(&blob).unwrap();
    let check = snapshot.check_with(&target, &offered, now(), "ssh-ed25519,rsa-sha2-512");
    assert_eq!(
        check.certificate,
        Some(CertificateOutcome::Invalid(
            CertificateProblem::SignatureAlgorithm("rsa-sha2-256".to_owned())
        ))
    );
}

#[test]
fn the_store_trusts_replaces_and_forgets_atomically() {
    let dir = tempfile::tempdir().unwrap();
    generate(dir.path(), "a", &["-t", "ed25519"]);
    generate(dir.path(), "b", &["-t", "ecdsa"]);
    let a = key(dir.path(), "a.pub");
    let b = key(dir.path(), "b.pub");
    let user_file = dir.path().join("user_known_hosts");
    let user_text = format!(
        "# the user's own\nlegacy.example.org {}\n",
        a.to_openssh().unwrap()
    );
    fs::write(&user_file, &user_text).unwrap();
    let store = KnownHosts::new(
        dir.path().join("data/my-cm/known_hosts"),
        vec![user_file.clone()],
        vec![dir.path().join("missing")],
    );
    let target = Target::new("Web.Example.org", 2222).unwrap();
    let offered_a = HostKey::from_wire(&a.to_wire().unwrap()).unwrap();
    let offered_b = HostKey::from_wire(&b.to_wire().unwrap()).unwrap();

    assert_eq!(
        store.check(&target, &offered_a, now()).unwrap().verdict,
        Verdict::Unknown
    );
    let when = UNIX_EPOCH + Duration::from_secs(1_796_203_964);
    store.trust(&target, &a, when).unwrap();
    store.trust(&target, &a, when).unwrap(); // no duplicate
    let own = fs::read_to_string(store.own_path()).unwrap();
    assert_eq!(
        own,
        format!(
            "[web.example.org]:2222 {} my-cm-added:2026-12-02T09:32:44Z\n",
            a.to_openssh().unwrap()
        )
    );
    let mode = fs::metadata(store.own_path()).unwrap().permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
        0o600
    );
    // `ssh-keygen -F` reads what we wrote.
    let found = keygen_find(
        store.own_path().parent().unwrap(),
        "known_hosts",
        "[web.example.org]:2222",
    );
    assert_eq!(found, vec![(1, String::new())]);

    assert!(matches!(
        store.check(&target, &offered_a, now()).unwrap().verdict,
        Verdict::Known(TrustedBy::Key(_))
    ));
    match store.check(&target, &offered_b, now()).unwrap().verdict {
        Verdict::Changed { saved } => {
            assert_eq!(saved.len(), 1);
            assert_eq!(saved[0].key, a);
            assert_eq!(saved[0].added, Some(1_796_203_964));
            assert_eq!(saved[0].entry.source, Source::MyCm);
            assert_eq!(saved[0].entry.line, 1);
        }
        other => panic!("{other:?}"),
    }

    assert_eq!(store.replace(&target, &b, now()).unwrap(), 1);
    assert!(matches!(
        store.check(&target, &offered_b, now()).unwrap().verdict,
        Verdict::Known(TrustedBy::Key(_))
    ));
    assert_eq!(store.forget(&target).unwrap(), 1);
    assert_eq!(store.forget(&target).unwrap(), 0);
    assert_eq!(fs::read_to_string(store.own_path()).unwrap(), "");

    // The user's file is read and never written.
    let legacy = Target::new("legacy.example.org", 22).unwrap();
    assert!(matches!(
        store.check(&legacy, &offered_a, now()).unwrap().verdict,
        Verdict::Known(TrustedBy::Key(ref entry)) if entry.source == Source::User && entry.line == 2
    ));
    assert_eq!(store.forget(&legacy).unwrap(), 0);
    assert_eq!(fs::read_to_string(&user_file).unwrap(), user_text);

    // No temporary file is left behind.
    let leftovers: Vec<_> = fs::read_dir(store.own_path().parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let mut leftovers = leftovers;
    leftovers.sort();
    assert_eq!(
        leftovers,
        vec![
            std::ffi::OsString::from(".known_hosts.gate"),
            std::ffi::OsString::from(".known_hosts.lock"),
            std::ffi::OsString::from("known_hosts")
        ]
    );
}

#[test]
fn names_openssh_would_not_record_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    generate(dir.path(), "a", &["-t", "ed25519"]);
    let a = key(dir.path(), "a.pub");
    let store = KnownHosts::new(dir.path().join("kh"), vec![], vec![]);
    for name in ["a*b", "a?b", "a,b", "!a", "a|b", "a#b", "a@b", "a\"b"] {
        let target = Target::new(name, 22).unwrap();
        assert!(
            matches!(
                store.trust(&target, &a, now()),
                Err(my_cm_hostkeys::KnownHostsError::UnsavableHostName)
            ),
            "{name}"
        );
    }
    for name in ["", "a b", "a\tb", "a\nb"] {
        assert!(Target::new(name, 22).is_err(), "{name:?}");
    }
    assert!(!dir.path().join("kh").exists());
}

/// `ssh-keygen -Q -f <krl> <file>`: whether OpenSSH finds the key or certificate revoked.
fn keygen_revoked(dir: &Path, krl: &str, file: &str) -> bool {
    let output = Command::new("ssh-keygen")
        .args(["-Q", "-f", krl, file])
        .current_dir(dir)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(": REVOKED") || text.contains(": ok"),
        "ssh-keygen -Q: {text} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    text.contains(": REVOKED")
}

/// Our verdict for a file holding a key or certificate, with only the revocation list.
fn our_revoked(dir: &Path, krl: &str, file: &str) -> Option<RevokedKey> {
    let snapshot = Snapshot::from_contents(vec![])
        .unwrap()
        .with_revoked_keys(PathBuf::from(krl), fs::read(dir.join(krl)).unwrap())
        .unwrap();
    let offered = HostKey::from_wire(&wire(dir, file)).unwrap();
    match snapshot
        .check(&Target::new("x.example.org", 22).unwrap(), &offered, now())
        .verdict
    {
        Verdict::Revoked { what, entry } => {
            assert_eq!(entry.source, Source::RevokedKeys);
            Some(what)
        }
        _ => None,
    }
}

#[test]
fn key_revocation_lists_agree_with_ssh_keygen() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for name in ["ca", "ca2", "h", "h2"] {
        generate(d, name, &["-t", "ed25519"]);
    }
    generate(d, "r", &["-t", "rsa", "-b", "2048"]);
    // Certificates of `h` with different serials, key ids and CAs.
    let mut certificates = Vec::new();
    for (ca, serial, id) in [
        ("ca", "0", "hid"),
        ("ca", "3", "x"),
        ("ca", "5", "x"),
        ("ca", "8", "x"),
        ("ca", "100", "x"),
        ("ca", "1000", "x"),
        ("ca", "1003", "x"),
        ("ca", "18446744073709551615", "x"),
        ("ca2", "5", "x"),
        ("ca2", "7", "hid"),
    ] {
        let file = format!("h-{ca}-{serial}-{id}");
        fs::copy(d.join("h.pub"), d.join(format!("{file}.pub"))).unwrap();
        ssh_keygen(
            d,
            &[
                "-q",
                "-s",
                ca,
                "-I",
                id,
                "-z",
                serial,
                "-h",
                "-n",
                "x.example.org",
                &format!("{file}.pub"),
            ],
        );
        certificates.push(format!("{file}-cert.pub"));
    }
    let pub_line = |name: &str| pub_line(d, &format!("{name}.pub"));
    let bitmap: String = (1000..1040)
        .step_by(3)
        .map(|n| format!("serial: {n}\n"))
        .collect();
    let scenarios: Vec<(&str, Vec<&str>, String)> = vec![
        (
            "serials",
            vec!["-s", "ca.pub"],
            "serial: 3-7\nserial: 100\n".to_owned(),
        ),
        ("bitmap", vec!["-s", "ca.pub"], bitmap),
        (
            "top",
            vec!["-s", "ca.pub"],
            "serial: 18446744073709551615\n".to_owned(),
        ),
        ("id", vec!["-s", "ca.pub"], "id: hid\n".to_owned()),
        ("explicit", vec![], format!("key: {}\n", pub_line("h2"))),
        ("sha1", vec![], format!("sha1: {}\n", pub_line("h"))),
        ("sha256", vec![], format!("sha256: {}\n", pub_line("r"))),
        ("ca-key", vec![], format!("key: {}\n", pub_line("ca2"))),
        ("hash", vec![], {
            let fingerprint = ssh_keygen(d, &["-l", "-f", "h2.pub"]);
            format!("hash: {}\n", fingerprint.split(' ').nth(1).unwrap())
        }),
        ("empty", vec![], String::new()),
    ];
    let mut files = vec!["h.pub".to_owned(), "h2.pub".to_owned(), "r.pub".to_owned()];
    files.extend(certificates);
    let mut revoked_somewhere = 0;
    for (name, extra, spec) in scenarios {
        fs::write(d.join(format!("{name}.spec")), spec).unwrap();
        let krl = format!("{name}.krl");
        let mut args = vec!["-k", "-f", &krl];
        args.extend(extra);
        let spec_file = format!("{name}.spec");
        args.push(&spec_file);
        ssh_keygen(d, &args);
        for file in &files {
            let theirs = keygen_revoked(d, &krl, file);
            let ours = our_revoked(d, &krl, file);
            assert_eq!(ours.is_some(), theirs, "{name} {file}");
            revoked_somewhere += usize::from(theirs);
        }
    }
    // A wildcard CA (an empty CA key, `PROTOCOL.krl` 2), which `ssh-keygen -k` does not
    // write: the `id` list made into one, then read by both.
    let wildcard = without_ca_key(&fs::read(d.join("id.krl")).unwrap());
    fs::write(d.join("wildcard.krl"), wildcard).unwrap();
    for file in &files {
        let theirs = keygen_revoked(d, "wildcard.krl", file);
        assert_eq!(
            our_revoked(d, "wildcard.krl", file).is_some(),
            theirs,
            "wildcard {file}"
        );
        revoked_somewhere += usize::from(theirs);
    }
    assert!(keygen_revoked(d, "wildcard.krl", "h-ca2-7-hid-cert.pub"));

    // The scenarios do revoke things (not only "ok" everywhere).
    assert!(revoked_somewhere >= 10, "{revoked_somewhere}");
    // Revoked through its CA.
    assert_eq!(
        our_revoked(d, "ca-key.krl", "h-ca2-5-x-cert.pub"),
        Some(RevokedKey::CertificateAuthority)
    );
}

#[test]
fn rsa_certificate_authorities_up_to_16384_bits() {
    // Made with `ssh-keygen -t rsa -b 16384` (public halves only), valid 2026 to 2036.
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let ca = fs::read_to_string(data.join("rsa16384-ca.pub")).unwrap();
    let ca = PublicKey::from_openssh(ca.trim()).unwrap();
    assert_eq!(ca.bits(), 16384);
    let certificate = fs::read_to_string(data.join("rsa16384-host-cert.pub")).unwrap();
    let blob = Base64::decode_vec(certificate.split_whitespace().nth(1).unwrap()).unwrap();
    let offered = HostKey::from_wire(&blob).unwrap();
    assert_eq!(
        offered.certificate().unwrap().signature_algorithm(),
        "rsa-sha2-512"
    );
    let snapshot = Snapshot::from_contents(vec![(
        Source::User,
        PathBuf::from("known_hosts"),
        format!(
            "@cert-authority *.example.org {}\n",
            ca.to_openssh().unwrap()
        )
        .into_bytes(),
    )])
    .unwrap();
    let in_2030 = UNIX_EPOCH + Duration::from_secs(1_893_456_000);
    let check = snapshot.check(
        &Target::new("web.example.org", 22).unwrap(),
        &offered,
        in_2030,
    );
    assert!(matches!(
        check.verdict,
        Verdict::Known(TrustedBy::CertificateAuthority(_))
    ));
    // The large-key path checks the signature too.
    let mut tampered = blob.clone();
    let at = find(&tampered, b"web.example.org");
    tampered[at] = b'x';
    assert!(matches!(
        HostKey::from_wire(&tampered),
        Err(KeyError::BadCertificateSignature)
    ));
    let mut tampered = blob;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        HostKey::from_wire(&tampered),
        Err(KeyError::BadCertificateSignature)
    ));
}

/// A KRL whose single certificate section names its CA, rewritten with an empty CA key.
fn without_ca_key(krl: &[u8]) -> Vec<u8> {
    let u32_at = |at: usize| u32::from_be_bytes(krl[at..at + 4].try_into().unwrap()) as usize;
    // Magic 8, format 4, version 8, date 8, flags 8, then `reserved` and `comment` strings.
    let mut at = 36;
    at += 4 + u32_at(at);
    at += 4 + u32_at(at);
    assert_eq!(krl[at], 1, "a certificate section");
    let section_len = u32_at(at + 1);
    let section = &krl[at + 5..at + 5 + section_len];
    let ca_len = u32::from_be_bytes(section[..4].try_into().unwrap()) as usize;
    let mut body = 0u32.to_be_bytes().to_vec();
    body.extend_from_slice(&section[4 + ca_len..]);
    let mut out = krl[..at + 1].to_vec();
    out.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend(body);
    out.extend_from_slice(&krl[at + 5 + section_len..]);
    out
}
