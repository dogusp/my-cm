//! Live: our host-key verdicts against `ssh`'s own, for the keys a real OpenSSH server presents.
//!
//! A throwaway, unprivileged `sshd` runs on a free loopback port with a generated host key and
//! a host certificate from a generated CA; `ssh-keyscan` fetches what it presents, and `ssh`
//! (with `StrictHostKeyChecking yes`, so it never asks) connects with each known_hosts and
//! revocation file. Its verdict, read from its messages, must be ours for the same key and
//! files. Nothing of this computer's SSH setup is used: `-F /dev/null`, every file in a
//! temporary folder.
//!
//! Marked `#[ignore]` and run with `MY_CM_LIVE=1` (the `testing` skill):
//! `MY_CM_LIVE=1 cargo test -p my-cm-hostkeys --test live_sshd -- --ignored`.
//! Needs `sshd`, `ssh`, `ssh-keygen` and `ssh-keyscan` (OpenSSH 10).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use base64ct::{Base64, Encoding};
use my_cm_hostkeys::{HostKey, KnownHosts, KnownHostsError, Target, Verdict};

/// `ssh`'s verdict, or ours, in the same words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The key is trusted (`ssh` went on to authentication).
    Accepted,
    /// No key is known for the host.
    Unknown,
    /// Another key is known for the host.
    Changed,
    /// The key (or its CA) is revoked.
    Revoked,
    /// A revocation file is set but cannot be read: the connection stops.
    RevocationFileError,
}

/// The server; stopped when dropped.
struct Sshd {
    child: Child,
    port: u16,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run(dir: &Path, program: &str, args: &[&str]) -> std::process::Output {
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{program} must be installed: {error}"));
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn sshd_program() -> &'static str {
    ["/usr/sbin/sshd", "/usr/bin/sshd"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .expect("sshd must be installed")
}

/// Starts `sshd` on a free loopback port and waits for its banner.
fn start_sshd(dir: &Path) -> Sshd {
    for _ in 0..5 {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = dir.join("sshd_config");
        fs::write(
            &config,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\n\
                 HostCertificate {d}/host-cert.pub\nPidFile none\nUsePAM no\nStrictModes no\n\
                 AuthorizedKeysFile none\nAuthenticationMethods publickey\n\
                 PerSourcePenalties no\nMaxStartups 100\n",
                d = dir.display()
            ),
        )
        .unwrap();
        let child = Command::new(sshd_program())
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Sshd { child, port };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if server.child.try_wait().unwrap().is_some() {
                break; // the port was taken meanwhile: try another
            }
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut banner = [0; 8];
                if stream.read_exact(&mut banner).is_ok() && banner.starts_with(b"SSH-2.0-") {
                    return server;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Not started: `server` is stopped here, and another port is tried.
    }
    panic!("sshd did not start");
}

/// The key the server presents for `-t <type>` (`-c`: its certificate), from `ssh-keyscan`.
fn keyscan(dir: &Path, port: u16, certificate: bool) -> (String, Vec<u8>) {
    let port = port.to_string();
    let mut args = vec!["-T", "5", "-p", &port];
    if certificate {
        args.push("-c");
    } else {
        args.extend(["-t", "ed25519"]);
    }
    args.push("127.0.0.1");
    let output = run(dir, "ssh-keyscan", &args);
    let text = String::from_utf8(output.stdout).unwrap();
    let line = text
        .lines()
        .find(|line| !line.starts_with('#') && !line.trim().is_empty())
        .expect("ssh-keyscan found a key");
    // A key comes as `host type blob`; a certificate (`-c`) as `type blob`, without the host.
    let mut fields = line.split_whitespace();
    if !certificate {
        fields.next().unwrap();
    }
    let (algorithm, blob) = (fields.next().unwrap(), fields.next().unwrap());
    (algorithm.to_owned(), Base64::decode_vec(blob).unwrap())
}

/// `ssh`'s verdict, read from what it writes.
fn ssh_verdict(
    dir: &Path,
    port: u16,
    known_hosts: &Path,
    algorithms: &str,
    revoked: Option<&Path>,
) -> Outcome {
    let port = port.to_string();
    let known = format!("UserKnownHostsFile={}", known_hosts.display());
    let algorithms = format!("HostKeyAlgorithms={algorithms}");
    let mut args = vec![
        "-4",
        "-F",
        "/dev/null",
        "-p",
        &port,
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        &known,
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        &algorithms,
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "ConnectTimeout=10",
    ];
    let revoked_option = revoked.map(|path| format!("RevokedHostKeys={}", path.display()));
    if let Some(option) = &revoked_option {
        args.extend(["-o", option]);
    }
    args.extend(["localhost", "true"]);
    let output = Command::new("ssh")
        .args(&args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "no account signs in");
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("Permission denied") {
        Outcome::Accepted
    } else if stderr.contains("REVOKED HOST KEY DETECTED") || stderr.contains("revoked by file") {
        Outcome::Revoked
    } else if stderr.contains("Error checking host key") {
        Outcome::RevocationFileError
    } else if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
        Outcome::Changed
    } else if stderr.contains("host key is known for") {
        Outcome::Unknown
    } else {
        panic!("unexpected ssh output: {stderr}");
    }
}

/// Our verdict for the same key and files.
fn our_verdict(
    dir: &Path,
    port: u16,
    known_hosts: &Path,
    blob: &[u8],
    revoked: Option<&Path>,
) -> Outcome {
    let store = KnownHosts::new(
        dir.join("own-unused"),
        vec![known_hosts.to_path_buf()],
        vec![],
    )
    .with_revoked_host_keys(revoked.map(Path::to_path_buf).into_iter().collect());
    let snapshot = match store.snapshot() {
        Ok(snapshot) => snapshot,
        Err(KnownHostsError::RevokedKeysFile { .. }) => return Outcome::RevocationFileError,
        Err(error) => panic!("{error}"),
    };
    let key = HostKey::from_wire(blob).unwrap();
    let target = Target::new("localhost", port).unwrap();
    match snapshot.check(&target, &key, SystemTime::now()).verdict {
        Verdict::Known(_) => Outcome::Accepted,
        Verdict::Unknown => Outcome::Unknown,
        Verdict::Changed { .. } => Outcome::Changed,
        Verdict::Revoked { .. } => Outcome::Revoked,
    }
}

fn public_line(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap();
    let mut fields = text.split_whitespace();
    format!("{} {}", fields.next().unwrap(), fields.next().unwrap())
}

#[test]
#[ignore = "live: needs MY_CM_LIVE=1 and OpenSSH's sshd"]
fn verdicts_agree_with_ssh_against_a_live_server() {
    if std::env::var("MY_CM_LIVE").as_deref() != Ok("1") {
        panic!("set MY_CM_LIVE=1 to run the live tests");
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for name in ["host", "ca", "other-ca", "other"] {
        run(
            d,
            "ssh-keygen",
            &["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", name],
        );
    }
    run(
        d,
        "ssh-keygen",
        &[
            "-q",
            "-s",
            "ca",
            "-I",
            "live",
            "-h",
            "-n",
            "localhost",
            "-z",
            "9",
            "host.pub",
        ],
    );
    let server = start_sshd(d);
    let port = server.port;

    // What the server presents is what was configured.
    let (algorithm, plain) = keyscan(d, port, false);
    assert_eq!(algorithm, "ssh-ed25519");
    assert_eq!(
        format!("{algorithm} {}", Base64::encode_string(&plain)),
        public_line(&d.join("host.pub"))
    );
    let (algorithm, certificate) = keyscan(d, port, true);
    assert_eq!(algorithm, "ssh-ed25519-cert-v01@openssh.com");

    let host = public_line(&d.join("host.pub"));
    let ca = public_line(&d.join("ca.pub"));
    let other_ca = public_line(&d.join("other-ca.pub"));
    let other = public_line(&d.join("other.pub"));
    let name = format!("[localhost]:{port}");
    let files: Vec<(&str, String)> = vec![
        ("known", format!("{name} {host}\n")),
        ("ca", format!("@cert-authority localhost {ca}\n")),
        ("ca-wildcard", format!("@cert-authority * {ca}\n")),
        (
            "ca-other-name",
            format!("@cert-authority web.example.org {ca}\n"),
        ),
        ("ca-other-key", format!("@cert-authority * {other_ca}\n")),
        (
            "ca-wrong-but-known",
            format!("@cert-authority * {other_ca}\n{name} {host}\n"),
        ),
        ("empty", String::new()),
        ("changed", format!("{name} {other}\n")),
        ("revoked", format!("{name} {host}\n@revoked * {host}\n")),
        (
            "ca-revoked",
            format!("@cert-authority * {ca}\n@revoked * {ca}\n"),
        ),
        ("hashed", String::new()),
    ];
    for (file, contents) in &files {
        fs::write(d.join(file), contents).unwrap();
    }
    // A hashed entry, written by `ssh-keygen -H`.
    fs::write(d.join("hashed"), format!("{name} {host}\n")).unwrap();
    run(d, "ssh-keygen", &["-q", "-H", "-f", "hashed"]);

    // Revocation files: a KRL revoking the certificate's serial, one revoking the plain key,
    // a key list, and a file that does not exist.
    fs::write(d.join("serial.spec"), "serial: 9\n").unwrap();
    run(
        d,
        "ssh-keygen",
        &[
            "-q",
            "-k",
            "-f",
            "serial.krl",
            "-s",
            "ca.pub",
            "serial.spec",
        ],
    );
    fs::write(d.join("key.spec"), format!("key: {host}\n")).unwrap();
    run(d, "ssh-keygen", &["-q", "-k", "-f", "key.krl", "key.spec"]);
    fs::write(d.join("list"), format!("# revoked\n{host}\n")).unwrap();
    let revocations: [Option<PathBuf>; 5] = [
        None,
        Some(d.join("serial.krl")),
        Some(d.join("key.krl")),
        Some(d.join("list")),
        Some(d.join("missing")),
    ];

    let mut seen = std::collections::BTreeSet::new();
    for (file, _) in &files {
        let known_hosts = d.join(file);
        for (algorithms, blob) in [
            ("ssh-ed25519", &plain),
            ("ssh-ed25519-cert-v01@openssh.com,ssh-ed25519", &certificate),
        ] {
            for revoked in &revocations {
                let theirs = ssh_verdict(d, port, &known_hosts, algorithms, revoked.as_deref());
                let ours = our_verdict(d, port, &known_hosts, blob, revoked.as_deref());
                assert_eq!(ours, theirs, "{file} {algorithms} {revoked:?}");
                seen.insert(format!("{theirs:?}"));
            }
        }
    }
    // Every kind of verdict was compared.
    assert_eq!(seen.len(), 5, "{seen:?}");
    drop(server);
}
