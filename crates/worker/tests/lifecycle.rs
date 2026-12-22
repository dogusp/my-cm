//! The session lifecycle through the main process's session manager: the shipped `my-cm-worker`
//! confined as seen from outside, liveness and shutdown; then `my-cm-test-worker` for each way a
//! running worker can end badly.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{ended, fast_timeouts, manager, manager_for, process_gone, status_field, test_worker};
use my_cm_core::{EndCause, IsolationLevel, SessionManager, StartError, Timeouts, WorkerExit};
use my_cm_ipc::{FatalKind, NamespaceStatus};
use my_cm_sandbox::UserNamespaceSupport;
use my_cm_worker::exit_code;

/// A manager for the test worker under `behaviour`; keep the folder while the session runs.
fn misbehaving(behaviour: &str, timeouts: Timeouts) -> (tempfile::TempDir, SessionManager) {
    let (folder, program) = test_worker(behaviour);
    (folder, manager_for(program, timeouts))
}

const LIMIT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn a_session_worker_runs_confined() {
    let manager = manager(fast_timeouts());
    let mut session = manager.start().await.expect("the worker starts");
    let pid = session.pid();

    // This machine and CI have Landlock ABI 4 or newer, or user namespaces.
    assert_eq!(session.isolation().level(), IsolationLevel::Full);

    // What the kernel says about the worker, read from this side.
    assert_eq!(status_field(pid, "NoNewPrivs"), "1");
    assert_eq!(status_field(pid, "Seccomp"), "2", "seccomp filter mode");
    assert_eq!(status_field(pid, "CapEff"), "0000000000000000");
    assert_eq!(status_field(pid, "CapPrm"), "0000000000000000");
    // One thread: the current-thread runtime.
    assert_eq!(status_field(pid, "Threads"), "1");
    // Not dumpable: the kernel gives its /proc files to root, so no other program of the user
    // can read its memory or attach to it. And no core dump, ever.
    let environ = std::fs::metadata(format!("/proc/{pid}/environ")).expect("the worker's environ");
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&environ), 0);
    let limits =
        std::fs::read_to_string(format!("/proc/{pid}/limits")).expect("the worker's limits");
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .expect("a core size limit");
    assert_eq!(
        core.split_whitespace().skip(4).take(2).collect::<Vec<_>>(),
        vec!["0", "0"],
        "{core}"
    );

    let namespaces_possible =
        my_cm_sandbox::probe().user_namespaces == UserNamespaceSupport::Available;
    assert_eq!(
        session.isolation().namespaces() == NamespaceStatus::Full,
        namespaces_possible,
        "{:?}",
        session.isolation()
    );
    assert!(session.isolation().gaps().is_empty());
    if namespaces_possible {
        assert_eq!(status_field(pid, "CapBnd"), "0000000000000000");
        // Its own user namespace: seen from here, it maps only this user's ID.
        let uid = rustix::process::getuid().as_raw();
        let theirs = std::fs::read_to_string(format!("/proc/{pid}/uid_map"))
            .expect("reading the worker's uid_map");
        let ours = std::fs::read_to_string("/proc/self/uid_map").expect("reading our uid_map");
        assert_ne!(theirs, ours);
        let fields: Vec<&str> = theirs.split_whitespace().collect();
        assert_eq!(
            fields,
            vec![uid.to_string(), uid.to_string(), "1".to_owned()]
        );
        // Its own network namespace: loopback, plus only the fallback tunnel devices the kernel
        // adds to every new network namespace while a tunnel module is loaded on the host
        // (`net.core.fb_tunnels_only_for_init_net` = 0); none of them has an address or route.
        let devices = std::fs::read_to_string(format!("/proc/{pid}/net/dev"))
            .expect("reading the worker's network devices");
        let interfaces: Vec<&str> = devices
            .lines()
            .skip(2)
            .filter_map(|line| line.split(':').next())
            .map(str::trim)
            .collect();
        assert!(interfaces.contains(&"lo"), "{interfaces:?}");
        assert!(
            interfaces
                .iter()
                .all(|name| *name == "lo" || FALLBACK_TUNNELS.contains(name)),
            "{interfaces:?}"
        );
        // No IPv4 route (the file is empty, or a header only once a table exists) and no IPv6
        // address: nothing can be reached.
        let routes = std::fs::read_to_string(format!("/proc/{pid}/net/route"))
            .expect("reading the worker's routes");
        assert!(routes.lines().count() <= 1, "{routes}");
        let addresses =
            std::fs::read_to_string(format!("/proc/{pid}/net/if_inet6")).unwrap_or_default();
        assert!(addresses.trim().is_empty(), "{addresses}");
    }

    session.close();
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Ended);
    assert!(process_gone(pid));
}

/// The devices the kernel creates in every new network namespace while the matching tunnel
/// module is loaded on the host (`ip_tunnel` fallback devices, Linux `net/ipv4` and `net/ipv6`).
const FALLBACK_TUNNELS: &[&str] = &[
    "tunl0", "sit0", "ip6tnl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "ip6gre0",
];

#[tokio::test]
async fn a_healthy_worker_answers_its_liveness_checks() {
    // Pings every 50 ms, each answered within 300 ms: a worker that missed one would be ended.
    let mut timeouts = fast_timeouts();
    timeouts.ping_timeout = Duration::from_millis(300);
    let manager = manager(timeouts);
    let mut session = manager.start().await.expect("the worker starts");
    let quiet = tokio::time::timeout(Duration::from_secs(1), session.next_event()).await;
    assert!(quiet.is_err(), "the session ended: {quiet:?}");
    session.close();
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Ended);
}

#[tokio::test]
async fn dropping_a_session_ends_its_worker() {
    let manager = manager(fast_timeouts());
    let session = manager.start().await.expect("the worker starts");
    let pid = session.pid();
    drop(session);
    let deadline = tokio::time::Instant::now() + LIMIT;
    while !process_gone(pid) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "worker {pid} still runs"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_forbidden_system_call_is_reported_as_stopped_by_the_sandbox() {
    let (_folder, manager) = misbehaving("forbidden-syscall-on-ping", fast_timeouts());
    let mut session = manager.start().await.expect("the worker starts");
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::WorkerEnded), "{end:?}");
    assert_eq!(end.exit, WorkerExit::StoppedBySandbox);
    assert!(end.stopped_by_sandbox());
    assert_eq!(
        end.exit.to_string(),
        "the session was stopped by its sandbox"
    );
}

#[tokio::test]
async fn a_panic_ends_the_worker_with_a_report_of_where_only() {
    let (_folder, manager) = misbehaving("panic-on-ping", fast_timeouts());
    let mut session = manager.start().await.expect("the worker starts");
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::WorkerFatal), "{end:?}");
    assert_eq!(
        end.exit,
        WorkerExit::Failed {
            status: i32::from(exit_code::PANIC)
        }
    );
    let report = end.fatal.expect("a fatal report");
    assert_eq!(report.kind, FatalKind::Internal);
    assert!(
        report
            .detail
            .starts_with("the worker panicked at src/test_worker/main.rs:"),
        "{}",
        report.detail.as_str()
    );
    // The panic's message never leaves the worker.
    assert!(!report.detail.contains("on purpose"));
}

#[tokio::test]
async fn a_crash_is_not_blamed_on_the_sandbox() {
    let (_folder, manager) = misbehaving("abort-on-ping", fast_timeouts());
    let mut session = manager.start().await.expect("the worker starts");
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::WorkerEnded), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Crashed { signal: 6 });
    assert!(!end.stopped_by_sandbox());
}

#[tokio::test]
async fn an_unresponsive_worker_is_killed() {
    let mut timeouts = fast_timeouts();
    timeouts.ping_timeout = Duration::from_millis(300);
    let (_folder, manager) = misbehaving("unresponsive", timeouts);
    let mut session = manager.start().await.expect("the worker starts");
    let pid = session.pid();
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Unresponsive), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Killed);
    assert!(process_gone(pid));
}

#[tokio::test]
async fn a_worker_that_ignores_shutdown_is_killed_after_the_grace_period() {
    let mut timeouts = fast_timeouts();
    // Long enough that only the close can end it.
    timeouts.ping_interval = Duration::from_secs(60);
    timeouts.shutdown_grace = Duration::from_millis(300);
    let (_folder, manager) = misbehaving("unresponsive", timeouts);
    let mut session = manager.start().await.expect("the worker starts");
    let started = tokio::time::Instant::now();
    session.close();
    let end = ended(&mut session, LIMIT).await;
    assert!(matches!(end.cause, EndCause::Closed), "{end:?}");
    assert_eq!(end.exit, WorkerExit::Killed);
    assert!(started.elapsed() >= Duration::from_millis(300));
}

#[tokio::test]
async fn a_worker_that_never_answers_the_handshake_is_killed_after_the_deadline() {
    let mut timeouts = fast_timeouts();
    timeouts.handshake = Duration::from_millis(300);
    let (_folder, manager) = misbehaving("no-handshake", timeouts);
    let started = tokio::time::Instant::now();
    let result = manager.start().await;
    assert!(
        matches!(result, Err(StartError::HandshakeTimeout)),
        "{result:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    // That it was also killed and collected is proven in the `no_leaks` test binary, which
    // owns all of its process's children.
}
