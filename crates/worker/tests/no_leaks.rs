//! Starting and ending sessions leaves no descriptor open and no process behind in the main
//! process, whichever way they end, a start dropped half-way included. One test in its own
//! binary, so nothing else opens descriptors or starts processes while it counts.

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{
    children, ended, fast_timeouts, manager, manager_for, open_fds, process_gone, test_worker,
};
use my_cm_core::{StartError, WorkerExit};

const LIMIT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn sessions_leave_no_descriptors_or_processes() {
    let mut timeouts = fast_timeouts();
    timeouts.handshake = Duration::from_millis(300);
    timeouts.ready = Duration::from_millis(300);
    timeouts.ping_timeout = Duration::from_millis(300);
    let shipped = manager(timeouts);
    let behaviours = [
        "forbidden-syscall-on-ping",
        "unresponsive",
        "no-handshake",
        "silent-after-handshake",
        "garbage-after-ready",
    ];
    let mut folders = Vec::new();
    let mut test = std::collections::HashMap::new();
    for behaviour in behaviours {
        let (folder, program) = test_worker(behaviour);
        folders.push(folder);
        test.insert(behaviour, manager_for(program, timeouts));
    }

    // One round first, so that what the runtime allocates once (its blocking pool) is in place.
    let mut warm = shipped.start().await.expect("the worker starts");
    warm.close();
    ended(&mut warm, LIMIT).await;
    drop(warm);

    let fds_before = open_fds();
    assert_eq!(children(), Vec::<u32>::new());
    let mut pids = Vec::new();

    for _ in 0..3 {
        // Closed.
        let mut session = shipped.start().await.expect("the worker starts");
        pids.push(session.pid());
        session.close();
        assert_eq!(ended(&mut session, LIMIT).await.exit, WorkerExit::Ended);

        // Dropped.
        let session = shipped.start().await.expect("the worker starts");
        pids.push(session.pid());
        drop(session);

        // Stopped by its sandbox.
        let mut session = test["forbidden-syscall-on-ping"]
            .start()
            .await
            .expect("the worker starts");
        pids.push(session.pid());
        assert!(ended(&mut session, LIMIT).await.stopped_by_sandbox());

        // Killed as unresponsive.
        let mut session = test["unresponsive"]
            .start()
            .await
            .expect("the worker starts");
        pids.push(session.pid());
        assert_eq!(ended(&mut session, LIMIT).await.exit, WorkerExit::Killed);

        // Killed for breaking the protocol.
        let mut session = test["garbage-after-ready"]
            .start()
            .await
            .expect("the worker starts");
        pids.push(session.pid());
        assert_eq!(ended(&mut session, LIMIT).await.exit, WorkerExit::Killed);

        // Killed at the handshake deadline, and at the ready deadline.
        let result = test["no-handshake"].start().await;
        assert!(
            matches!(result, Err(StartError::HandshakeTimeout)),
            "{result:?}"
        );
        let result = test["silent-after-handshake"].start().await;
        assert!(
            matches!(result, Err(StartError::ReadyTimeout)),
            "{result:?}"
        );

        // A start dropped half-way through the handshake.
        let dropped =
            tokio::time::timeout(Duration::from_millis(100), test["no-handshake"].start()).await;
        assert!(dropped.is_err(), "the start should still be waiting");
    }

    // Dropped sessions and starts end in the background: give them their grace period.
    let deadline = tokio::time::Instant::now() + LIMIT;
    while !(children().is_empty() && pids.iter().all(|pid| process_gone(*pid))) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "workers left behind: {:?}",
            children()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(open_fds(), fds_before);
}
