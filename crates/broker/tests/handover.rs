//! End to end: the broker resolves `localhost` in resolver helper processes and opens a
//! connection, the main process hands the socket to a real worker process through `my_cm_ipc`,
//! and the worker writes through it to the listener.
//!
//! This binary plays every part: it starts itself again as the resolver helper (through the
//! broker, `common`) and as the worker, passing the worker one end of the channel as an inherited
//! descriptor (as crates/ipc's `child_process` test does). That copy is made without
//! close-on-exec, so no other process may be started while it exists: the only other thread is
//! the runner's watchdog, which starts none, and the broker's helpers have all ended before the
//! copy is made.
//!
//! The worker also checks it inherited nothing but its channel: the broker's socket, open in the
//! parent when the worker was started, must not have leaked into it (close-on-exec).

#![allow(clippy::print_stderr, reason = "a harness-less test reports on stderr")]

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Child, Command, ExitCode};
use std::time::Duration;

use common::{TestResult, open_fds};
use my_cm_broker::{Broker, BrokerConfig, SessionId, Target};
use my_cm_ipc::{
    AsyncMainEndpoint, Channel, Error, LandlockStatus, MainCommand, NamespaceStatus, SandboxReport,
    SocketId, WorkerEndpoint, WorkerEvent,
};

const GREETING: &[u8] = b"written by the worker through the broker's socket";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(at) = args.iter().position(|a| a == "--child") {
        return match child(&args[at + 1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("worker: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Err(e) = keep_outside_descriptors_to_ourselves() {
        eprintln!("handover: {e}");
        return ExitCode::FAILURE;
    }
    common::main(
        "handover",
        &[("a_brokered_socket_reaches_a_worker_process", main_side)],
    )
}

/// Marks every descriptor this test process inherited from whoever started it (a CI runner can
/// leave a pipe open, as GitHub's did with fd 142) close-on-exec, so the child's check measures
/// what this test and the broker hand on, not the runner's leaks.
fn keep_outside_descriptors_to_ourselves() -> TestResult {
    let numbers: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|number| *number > 2)
        .collect();
    for number in numbers {
        // SAFETY: only the flags of a descriptor open in this process are changed; one that
        // was the directory listing above is already closed, and then fcntl fails with EBADF.
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(number) };
        if let Ok(flags) = rustix::io::fcntl_getfd(fd) {
            rustix::io::fcntl_setfd(fd, flags | rustix::io::FdFlags::CLOEXEC)?;
        }
    }
    Ok(())
}

/// A started worker, killed and reaped if the test ends early.
struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn main_side() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    // The first runtime with I/O sets up what Tokio keeps for the whole process (its signal
    // driver's Unix stream pair, whenever the `signal` feature is compiled in, as it is in any
    // build together with my-cm's interface): counted before, so that only what the broker and
    // the handover leave behind is measured.
    common::block_on(async {})?;
    let before = open_fds()?;
    common::block_on(async {
        let broker = Broker::new(BrokerConfig::default(), common::helper("honest")?)?;
        let target = Target::parse("localhost", port)?;
        let connection = broker.open(SessionId(42), &target).await?;
        if connection.peer() != listener.local_addr()? {
            return Err(format!("connected to {}", connection.peer()).into());
        }
        let local = std::net::SocketAddr::try_from(rustix::net::getsockname(connection.socket())?)?;

        // The resolver helpers have ended (the descriptor copy below must not reach them).
        let helpers = common::children_after_grace()?;
        if !helpers.is_empty() {
            return Err(format!("resolver helpers still running: {helpers:?}").into());
        }

        // Start the worker while the brokered socket is open in this process.
        let (main, worker_end) = Channel::pair()?;
        let inherited = rustix::io::dup(worker_end.as_fd())?;
        let child = Command::new(std::env::current_exe()?)
            .args(["--child", "--fd", &inherited.as_raw_fd().to_string()])
            .spawn()?;
        let mut worker = Worker(child);
        drop(inherited);
        drop(worker_end);

        let mut main = AsyncMainEndpoint::handshake(main, Duration::from_secs(10)).await?;
        match main.recv().await? {
            WorkerEvent::Ready(_) => {}
            other => return Err(format!("expected Ready, got {other:?}").into()),
        }
        main.send_socket(SocketId(7), connection.socket())?;
        // The main process keeps no copy of a socket it handed over.
        drop(connection);

        let (mut accepted, from) = listener.accept()?;
        if from != local {
            return Err(format!("accepted {from}, not the brokered socket {local}").into());
        }
        let mut received = Vec::new();
        accepted.read_to_end(&mut received)?;
        if received != GREETING {
            return Err(format!("received {:?}", String::from_utf8_lossy(&received)).into());
        }

        main.shutdown()?;
        if !matches!(main.recv().await, Err(Error::Closed)) {
            return Err("the channel did not close when the worker exited".into());
        }
        let status = worker.0.wait()?;
        if !status.success() {
            return Err(format!("worker exited with {status}").into());
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })??;
    let after = open_fds()?;
    if after != before {
        return Err(format!("descriptors leaked: {before} before, {after} after").into());
    }
    Ok(())
}

// --- The worker role -------------------------------------------------------------------------

fn child(args: &[String]) -> TestResult {
    let fd: RawFd = args
        .iter()
        .position(|a| a == "--fd")
        .and_then(|at| args.get(at + 1))
        .ok_or("no --fd")?
        .parse()?;
    // Nothing but stdin, stdout, stderr and the channel may be open (the directory listing's own
    // descriptor aside): the broker's socket and the listener are close-on-exec.
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let number: RawFd = entry.file_name().to_string_lossy().parse()?;
        if number <= 2 || number == fd {
            continue;
        }
        let link = std::fs::read_link(entry.path()).unwrap_or_default();
        if link.to_string_lossy().contains("/fd") {
            continue; // the directory being listed
        }
        return Err(format!("inherited descriptor {number} -> {}", link.display()).into());
    }
    rustix::io::fcntl_getfd(
        // SAFETY: only checks that the number is an open descriptor, borrowing it briefly.
        unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
    )?;
    // SAFETY: the parent duplicated the channel onto `fd` for this process alone and passed its
    // number; nothing else in this process owns it.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut worker = WorkerEndpoint::handshake(Channel::from_fd(owned)?)?;
    // An honest report: this test worker does not confine itself.
    worker.ready(SandboxReport {
        landlock: LandlockStatus::NotEnforced,
        seccomp: false,
        namespaces: NamespaceStatus::NotUsed,
    })?;
    let MainCommand::ConnectedSocket {
        id: SocketId(7),
        socket,
    } = worker.recv()?
    else {
        return Err("expected ConnectedSocket 7".into());
    };
    if !rustix::net::sockopt::tcp_nodelay(&socket)? {
        return Err("TCP_NODELAY did not survive the handover".into());
    }
    let mut stream = socket.into_tcp_stream();
    stream.set_nonblocking(false)?;
    stream.write_all(GREETING)?;
    drop(stream);
    match worker.recv()? {
        MainCommand::Shutdown => Ok(()),
        other => Err(format!("expected Shutdown, got {other:?}").into()),
    }
}
