//! The worker's side of the contract, driven directly through the sandbox's spawner and the IPC
//! endpoint (no session manager): ping and pong, shutdown, the main side closing its channel,
//! a connected socket without a protocol, a bad command line (refused before the channel is
//! touched).

// Test helpers outside `#[test]` functions: failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::worker_program;
use my_cm_ipc::{AsyncMainEndpoint, Channel, FatalKind, SocketId, WorkerEvent};
use my_cm_sandbox::{Worker, WorkerCommand, WorkerExit};
use my_cm_worker::{CHANNEL_FD, exit_code};

const DEADLINE: Duration = Duration::from_secs(10);

/// Starts the worker with `args`; returns it and the main side's channel.
async fn spawn(args: &[&str]) -> (Worker, Channel) {
    let (main, worker_end) = Channel::pair().expect("a channel");
    let mut command = WorkerCommand::new(worker_program());
    for arg in args {
        command.arg(arg);
    }
    command.fd(CHANNEL_FD, worker_end.into_fd());
    let worker = tokio::task::spawn_blocking(move || command.spawn())
        .await
        .expect("the spawn task")
        .expect("the worker starts");
    (worker, main)
}

/// Waits for the worker to end, on the blocking pool, at most [`DEADLINE`].
async fn exit_of(mut worker: Worker) -> WorkerExit {
    let waited =
        tokio::time::timeout(DEADLINE, tokio::task::spawn_blocking(move || worker.wait())).await;
    waited
        .expect("the worker exits in time")
        .expect("the wait task")
        .expect("the wait")
}

async fn ready(channel: Channel) -> AsyncMainEndpoint {
    let mut endpoint = AsyncMainEndpoint::handshake(channel, DEADLINE)
        .await
        .expect("the handshake");
    match endpoint.recv().await.expect("the first event") {
        WorkerEvent::Ready(report) => assert!(report.seccomp),
        other => panic!("expected Ready, got {other:?}"),
    }
    endpoint
}

#[tokio::test]
async fn pings_are_answered_and_shutdown_exits_zero() {
    let (worker, channel) = spawn(&["session"]).await;
    let mut endpoint = ready(channel).await;
    for nonce in [1, 2, u64::MAX] {
        endpoint.ping(nonce).expect("ping");
        match endpoint.recv().await.expect("an answer") {
            WorkerEvent::Pong { nonce: answered } => assert_eq!(answered, nonce),
            other => panic!("expected Pong, got {other:?}"),
        }
    }
    endpoint.shutdown().expect("shutdown");
    assert!(matches!(
        endpoint.recv().await,
        Err(my_cm_ipc::Error::Closed)
    ));
    assert_eq!(exit_of(worker).await, WorkerExit::Exited(0));
}

#[tokio::test]
async fn closing_the_main_side_ends_the_worker() {
    let (worker, channel) = spawn(&["session"]).await;
    let endpoint = ready(channel).await;
    drop(endpoint);
    assert_eq!(exit_of(worker).await, WorkerExit::Exited(0));
}

#[tokio::test]
async fn closing_before_the_handshake_ends_the_worker() {
    let (worker, channel) = spawn(&["session"]).await;
    drop(channel);
    assert_eq!(exit_of(worker).await, WorkerExit::Exited(0));
}

#[tokio::test]
async fn a_connected_socket_is_refused_without_a_protocol() {
    let (worker, channel) = spawn(&["session"]).await;
    let mut endpoint = ready(channel).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let client = std::net::TcpStream::connect(listener.local_addr().expect("its address"))
        .expect("a TCP connection");
    endpoint
        .send_socket(SocketId(1), &client)
        .expect("the socket is sent");
    match endpoint.recv().await.expect("an answer") {
        WorkerEvent::Fatal(report) => {
            assert_eq!(report.kind, FatalKind::Protocol);
            assert!(
                report
                    .detail
                    .starts_with("no protocol for this session kind"),
                "{}",
                report.detail.as_str()
            );
        }
        other => panic!("expected Fatal, got {other:?}"),
    }
    assert_eq!(
        exit_of(worker).await,
        WorkerExit::Exited(i32::from(exit_code::FATAL))
    );
}

/// Runs the worker with `args` and its channel, expects the usage status, and checks it never
/// wrote on the channel: the main side reads the end of the stream, not a single packet.
///
/// The end of the stream comes when every copy of the worker's end is closed, not when the
/// worker is reaped: a worker another test starts at the same moment holds a copy from its
/// `clone3` until its `execve` (every descriptor is close-on-exec there). So the read waits, at
/// most [`DEADLINE`]; whatever the worker wrote is still read before the end.
async fn refused_without_a_word(args: &[&str]) {
    let (worker, channel) = spawn(args).await;
    assert_eq!(
        exit_of(worker).await,
        WorkerExit::Exited(i32::from(exit_code::USAGE)),
        "{args:?}"
    );
    let read = tokio::task::spawn_blocking(move || {
        rustix::net::sockopt::set_socket_timeout(
            &channel,
            rustix::net::sockopt::Timeout::Recv,
            Some(DEADLINE),
        )?;
        let mut buffer = [0u8; 64];
        rustix::net::recv(&channel, &mut buffer, rustix::net::RecvFlags::empty())
            .map(|(read, _)| read)
    })
    .await
    .expect("the read task")
    .expect("the worker's end is closed in time");
    assert_eq!(read, 0, "{args:?}: the worker wrote on the channel");
}

#[tokio::test]
async fn an_unknown_role_exits_without_speaking() {
    refused_without_a_word(&["helper"]).await;
    refused_without_a_word(&[]).await;
    refused_without_a_word(&["session", "--extra"]).await;
}

#[tokio::test]
async fn the_resolver_with_bad_arguments_exits_without_speaking() {
    refused_without_a_word(&["resolver", "--allow-reduced-isolation"]).await;
    refused_without_a_word(&["resolver", "localhost"]).await;
}

#[tokio::test]
async fn a_worker_without_its_channel_exits_with_a_usage_error() {
    let command = {
        let mut command = WorkerCommand::new(worker_program());
        command.arg("session");
        command
    };
    let worker = tokio::task::spawn_blocking(move || command.spawn())
        .await
        .expect("the spawn task")
        .expect("the worker starts");
    assert_eq!(
        exit_of(worker).await,
        WorkerExit::Exited(i32::from(exit_code::USAGE))
    );
}
