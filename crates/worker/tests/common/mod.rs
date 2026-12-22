//! Shared helpers of the worker's integration tests: the real `my-cm-worker` binary, a session
//! manager with short timeouts, and readers of `/proc`.

// Each test binary uses some of these; failing loudly at the line that failed is the point.
#![allow(dead_code, unreachable_pub, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::Duration;

use my_cm_core::{SessionConfig, SessionEnded, SessionEvent, SessionManager, Timeouts};

/// The worker the application ships.
pub fn worker_program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_my-cm-worker"))
}

/// The test worker under a behaviour's name (`my-cm-test-worker` reads its behaviour from the name
/// it is started by): a link in a fresh folder inside the target folder, alive as long as the
/// returned folder.
pub fn test_worker(behaviour: &str) -> (tempfile::TempDir, PathBuf) {
    let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a folder for the link");
    let path = folder.path().join(behaviour);
    let program = env!("CARGO_BIN_EXE_my-cm-test-worker");
    if std::fs::hard_link(program, &path).is_err() {
        // Copied by `cp`, in a process of its own: a copy written here would hold a writable
        // descriptor that a child forked by another test thread inherits until its `exec`, and
        // starting the copy meanwhile fails with "Text file busy" (`ETXTBSY`).
        let status = std::process::Command::new("cp")
            .arg("--")
            .arg(program)
            .arg(&path)
            .status()
            .expect("cp starts");
        assert!(status.success(), "a copy of the test worker: {status}");
    }
    (folder, path)
}

/// A manager that starts `program` with `timeouts`.
pub fn manager_for(program: PathBuf, timeouts: Timeouts) -> SessionManager {
    let program = my_cm_sandbox::WorkerProgram::open(&program).expect("the worker program opens");
    SessionManager::new(
        program,
        SessionConfig {
            timeouts,
            ..SessionConfig::default()
        },
    )
    .expect("a valid configuration")
}

/// Timeouts short enough for tests, long enough for a loaded machine.
pub fn fast_timeouts() -> Timeouts {
    Timeouts {
        handshake: Duration::from_secs(5),
        ready: Duration::from_secs(5),
        ping_interval: Duration::from_millis(50),
        ping_timeout: Duration::from_secs(2),
        shutdown_grace: Duration::from_secs(2),
    }
}

/// A manager that starts the shipped worker.
pub fn manager(timeouts: Timeouts) -> SessionManager {
    manager_for(worker_program(), timeouts)
}

/// Waits for the session's end, at most `limit`.
pub async fn ended(session: &mut my_cm_core::Session, limit: Duration) -> SessionEnded {
    match tokio::time::timeout(limit, session.next_event()).await {
        Ok(Some(SessionEvent::Ended(ended))) => ended,
        Ok(Some(other)) => panic!("unexpected event {other:?}"),
        Ok(None) => panic!("the session's events ended without an end"),
        Err(_) => panic!("the session did not end within {limit:?}"),
    }
}

/// One `Key:\tvalue` line of `/proc/<pid>/status`.
pub fn status_field(pid: u32, key: &str) -> String {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_else(|error| panic!("reading /proc/{pid}/status: {error}"));
    status
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}:")))
        .map(|value| value.trim().to_owned())
        .unwrap_or_else(|| panic!("no {key} in /proc/{pid}/status"))
}

/// Whether process `pid` is gone (collected, not a zombie).
pub fn process_gone(pid: u32) -> bool {
    !std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// The children of this process, from every thread's `children` list.
pub fn children() -> Vec<u32> {
    let mut children = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").expect("reading /proc/self/task") {
        let path = task.expect("a task").path().join("children");
        let list = std::fs::read_to_string(path).unwrap_or_default();
        children.extend(
            list.split_whitespace()
                .filter_map(|pid| pid.parse::<u32>().ok()),
        );
    }
    children
}

/// The descriptors this process has open.
pub fn open_fds() -> Vec<String> {
    let mut fds: Vec<String> = std::fs::read_dir("/proc/self/fd")
        .expect("reading /proc/self/fd")
        .filter_map(|entry| entry.ok())
        .map(|entry| {
            let target = std::fs::read_link(entry.path())
                .map(|target| target.display().to_string())
                .unwrap_or_default();
            format!("{}->{target}", entry.file_name().to_string_lossy())
        })
        .collect();
    fds.sort();
    fds
}
