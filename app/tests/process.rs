//! The process's own protection (`my_cm::process`), in a test process of its own: not
//! dumpable, no core dumps, and the open files limit raised. Read back from the kernel.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "a test stops at the line that failed"
)]

use my_cm::process;

/// One line of `/proc/self/limits`: the soft and hard values of a limit.
fn limit(name: &str) -> (String, String) {
    let limits = std::fs::read_to_string("/proc/self/limits").expect("/proc/self/limits");
    let line = limits
        .lines()
        .find(|line| line.starts_with(name))
        .unwrap_or_else(|| panic!("{name} in /proc/self/limits"));
    let mut values = line[name.len()..].split_whitespace();
    (
        values.next().expect("a soft limit").to_owned(),
        values.next().expect("a hard limit").to_owned(),
    )
}

#[test]
fn hardening_makes_the_process_private_and_raises_its_file_limit() {
    process::harden().expect("hardening");
    assert_eq!(
        rustix::process::dumpable_behavior().expect("PR_GET_DUMPABLE"),
        rustix::process::DumpableBehavior::NotDumpable
    );
    assert_eq!(
        limit("Max core file size"),
        ("0".to_owned(), "0".to_owned())
    );
    // The hard limit is zero too: nothing in the process can turn core dumps back on.
    assert!(
        rustix::process::setrlimit(
            rustix::process::Resource::Core,
            rustix::process::Rlimit {
                current: Some(4096),
                maximum: Some(4096)
            }
        )
        .is_err()
    );

    let raised = process::raise_open_files_limit().expect("raising the open files limit");
    let (soft, hard) = limit("Max open files");
    assert_eq!(soft, hard);
    assert_eq!(
        raised.map_or_else(|| "unlimited".to_owned(), |n| n.to_string()),
        soft
    );
}
