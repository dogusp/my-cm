//! Several writers of my-cm's known_hosts at once, in several processes and several threads
//! of each, never lose an entry: every "trust" is a read, a change and an atomic rename under
//! the writers' lock.
//!
//! The test runs this same test binary again as the other processes: a child sees
//! `MY_CM_HOSTKEYS_WRITER` and runs only the writer.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers stop at the line that failed, as tests do, and report Busy retries"
)]

use std::path::PathBuf;
use std::process::Command;
use std::time::SystemTime;

use my_cm_hostkeys::{KnownHosts, KnownHostsError, PublicKey, Target};

const PROCESSES: usize = 4;
const THREADS: usize = 4;
const HOSTS: usize = 25;
/// How many times one trust may meet [`KnownHostsError::Busy`] before the test fails. Busy is
/// a correct answer under heavy load (16 writers, two `fsync`s each, queue for the lock; at
/// load 142 one trust waited 4.4 s of the 10 s deadline) and documented as safe to retry.
const BUSY_RETRIES: usize = 5;
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";

/// Trusts `HOSTS` names from each of `THREADS` threads, retrying on Busy, and prints how
/// many retries were needed.
fn write_all(own: PathBuf, process: usize) {
    let threads: Vec<_> = (0..THREADS)
        .map(|thread| {
            let own = own.clone();
            std::thread::spawn(move || {
                let store = KnownHosts::new(own, vec![], vec![]);
                let key = PublicKey::from_openssh(KEY).unwrap();
                let mut retries = 0;
                for host in 0..HOSTS {
                    let name = format!("h{process}-{thread}-{host}.example.org");
                    let target = Target::new(&name, 22).unwrap();
                    let mut busy = 0;
                    loop {
                        match store.trust(&target, &key, SystemTime::now()) {
                            Ok(()) => break,
                            Err(KnownHostsError::Busy) if busy < BUSY_RETRIES => busy += 1,
                            Err(error) => panic!("{name}: {error} after {busy} Busy retries"),
                        }
                    }
                    retries += busy;
                }
                retries
            })
        })
        .collect();
    let retries: usize = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .sum();
    eprintln!("writer process {process}: {retries} Busy retries");
}

#[test]
fn writer() {
    // Only does something in a child process started by the test below.
    if let Ok(spec) = std::env::var("MY_CM_HOSTKEYS_WRITER") {
        let (path, process) = spec.rsplit_once('\n').unwrap();
        write_all(PathBuf::from(path), process.parse().unwrap());
    }
}

#[test]
fn concurrent_writers_keep_every_entry() {
    let dir = tempfile::tempdir().unwrap();
    let own = dir.path().join("my-cm").join("known_hosts");
    let exe = std::env::current_exe().unwrap();
    let children: Vec<_> = (1..PROCESSES)
        .map(|process| {
            Command::new(&exe)
                .args([
                    "--exact",
                    "writer",
                    "--test-threads=1",
                    "--quiet",
                    "--nocapture",
                ])
                .env(
                    "MY_CM_HOSTKEYS_WRITER",
                    format!("{}\n{process}", own.display()),
                )
                .spawn()
                .unwrap()
        })
        .collect();
    write_all(own.clone(), 0);
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    let text = std::fs::read_to_string(&own).unwrap();
    let names: std::collections::BTreeSet<&str> = text
        .lines()
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(text.lines().count(), PROCESSES * THREADS * HOSTS);
    assert_eq!(names.len(), PROCESSES * THREADS * HOSTS);
    // Only the file and its two lock files are left: no temporary file.
    let mut left: Vec<String> = std::fs::read_dir(own.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(
        left,
        [".known_hosts.gate", ".known_hosts.lock", "known_hosts"]
    );
}
