//! The core's start against workers that lie, break the protocol or fail before they are ready
//! (`my-cm-test-worker`): each ends in its own typed error, and the worker is always killed and
//! collected.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{children, ended, fast_timeouts, manager_for, test_worker};
use my_cm_core::{EndCause, SessionManager, StartError, Timeouts, WorkerExit};
use my_cm_ipc::{FatalKind, PROTOCOL_VERSION};
use my_cm_worker::exit_code;

const LIMIT: Duration = Duration::from_secs(10);

fn misbehaving(behaviour: &str, timeouts: Timeouts) -> (tempfile::TempDir, SessionManager) {
    let (folder, program) = test_worker(behaviour);
    (folder, manager_for(program, timeouts))
}

async fn start_error(behaviour: &str, timeouts: Timeouts) -> StartError {
    let (_folder, manager) = misbehaving(behaviour, timeouts);
    match manager.start().await {
        Ok(session) => panic!("{behaviour}: the session started: {session:?}"),
        Err(error) => error,
    }
}

#[tokio::test]
async fn a_worker_of_another_version_is_refused() {
    let error = start_error("wrong-version", fast_timeouts()).await;
    assert!(
        matches!(
            error,
            StartError::VersionMismatch { ours, theirs }
                if ours == PROTOCOL_VERSION && theirs == PROTOCOL_VERSION + 1
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_report_without_seccomp_is_refused() {
    let error = start_error("claims-no-seccomp", fast_timeouts()).await;
    assert!(matches!(error, StartError::NoSeccomp), "{error:?}");
}

#[tokio::test]
async fn reduced_isolation_is_refused_unless_allowed() {
    let error = start_error("claims-reduced", fast_timeouts()).await;
    let StartError::ReducedIsolationRefused { isolation } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(isolation.gaps().len(), 2, "{isolation:?}");
}

#[tokio::test]
async fn a_worker_that_claims_full_confinement_without_it_is_caught_and_collected() {
    let (_folder, manager) = misbehaving("claims-full", fast_timeouts());
    let before = children();
    let error = match manager.start().await {
        Ok(session) => panic!("the session started: {session:?}"),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            StartError::NotConfined {
                what: "no seccomp filter"
            }
        ),
        "{error:?}"
    );
    // The worker was killed and collected before the error was returned: no child of this
    // process is left that was not there before (other tests in this binary start their own).
    let left: Vec<u32> = children()
        .into_iter()
        .filter(|pid| !before.contains(pid) && is_claims_full(*pid))
        .collect();
    assert_eq!(left, Vec::<u32>::new());
}

/// Whether `pid` is the claims-full test worker, running or a zombie: its name (`comm`) is the
/// file name it was started by, and stays readable until it is collected.
fn is_claims_full(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .is_ok_and(|comm| comm.trim_end() == "claims-full")
}

#[tokio::test]
async fn a_worker_that_never_reports_ready_times_out() {
    let mut timeouts = fast_timeouts();
    timeouts.ready = Duration::from_millis(300);
    let error = start_error("silent-after-handshake", timeouts).await;
    assert!(matches!(error, StartError::ReadyTimeout), "{error:?}");
}

#[tokio::test]
async fn a_worker_that_exits_before_ready_is_reported_with_its_status() {
    let error = start_error("exit-before-ready", fast_timeouts()).await;
    assert!(
        matches!(
            error,
            StartError::WorkerEnded {
                exit: WorkerExit::Failed { status }
            } if status == i32::from(exit_code::FATAL)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_sandbox_failure_is_reported_as_one_and_shown_plain() {
    let error = start_error("fatal-sandbox-setup", fast_timeouts()).await;
    let StartError::SandboxSetup { report, exit } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(report.kind, FatalKind::SandboxSetup);
    assert_eq!(
        *exit,
        WorkerExit::Failed {
            status: i32::from(exit_code::FATAL)
        }
    );
    // The worker's text carries an escape sequence and a new line; the error shows neither.
    let text = error.to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(text.contains("test: no sandbox"), "{text:?}");
}

#[tokio::test]
async fn another_fatal_report_before_ready_is_a_worker_failure() {
    let error = start_error("fatal-internal", fast_timeouts()).await;
    assert!(
        matches!(&error, StartError::WorkerFailed { report, .. } if report.kind == FatalKind::Internal),
        "{error:?}"
    );
}

#[tokio::test]
async fn garbage_after_ready_kills_the_worker() {
    let (_folder, manager) = misbehaving("garbage-after-ready", fast_timeouts());
    let mut session = manager.start().await.expect("the worker starts");
    let end = ended(&mut session, LIMIT).await;
    assert!(
        matches!(end.cause, EndCause::ProtocolViolation(_)),
        "{end:?}"
    );
    assert_eq!(end.exit, WorkerExit::Killed);
}

#[tokio::test]
async fn an_unknown_test_name_never_speaks_on_the_channel() {
    // The test worker under a name that is no behaviour exits with the usage status at once.
    let error = start_error("no-such-behaviour", fast_timeouts()).await;
    assert!(
        matches!(
            error,
            StartError::WorkerEnded {
                exit: WorkerExit::Failed { status }
            } if status == i32::from(exit_code::USAGE)
        ),
        "{error:?}"
    );
}
