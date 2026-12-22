//! Running part of a test in another process: a process opens a store once, so two handles on
//! one database are two processes. The test binary runs itself again with `--exact <test>` and
//! the child's role in [`ROLE`]; the test sees the role and plays the child's part.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]
#![allow(dead_code, reason = "each test binary uses the helpers it needs")]

use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// The child's role; absent in the parent.
pub(crate) const ROLE: &str = "MY_CM_STATE_CHILD_ROLE";
/// The database's path.
pub(crate) const PATH: &str = "MY_CM_STATE_CHILD_PATH";
/// A folder the parent and the child share for signals and results.
pub(crate) const SHARED: &str = "MY_CM_STATE_CHILD_SHARED";
/// A value the role needs (a key, a number).
pub(crate) const VALUE: &str = "MY_CM_STATE_CHILD_VALUE";

/// The role this process plays, if it is a child.
pub(crate) fn role() -> Option<String> {
    std::env::var(ROLE).ok()
}

/// An environment variable the parent gave the child.
pub(crate) fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("the parent sets {name}"))
}

/// Starts `test` of this test binary in a child process playing `role`.
pub(crate) fn spawn(test: &str, role: &str, path: &Path, shared: &Path, value: &str) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--test-threads=1", "--quiet"])
        .env(ROLE, role)
        .env(PATH, path)
        .env(SHARED, shared)
        .env(VALUE, value)
        .spawn()
        .unwrap()
}

/// Runs `test` in a child playing `role` and expects it to pass.
pub(crate) fn run(test: &str, role: &str, path: &Path, shared: &Path, value: &str) {
    let status = spawn(test, role, path, shared, value).wait().unwrap();
    assert!(status.success(), "the child playing {role} failed");
}

/// Waits until `file` exists (a signal of the other process), at most 60 s.
pub(crate) fn wait_for(file: &Path) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !file.exists() {
        assert!(Instant::now() < deadline, "no {}", file.display());
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Signals the other process.
pub(crate) fn signal(file: &Path) {
    std::fs::write(file, b"").unwrap();
}
