//! The channel across a real process boundary: this binary runs as the main process and starts
//! itself again as a worker, handing it one end of a channel as an inherited descriptor, the way
//! the worker executable will be started.
//!
//! It has its own `main` (no libtest harness) so that the child role is not a test of its own, and
//! so that no other thread spawns a process while it duplicates descriptors for the child (the
//! only other thread is a watchdog that sleeps). The main side runs on a current-thread Tokio
//! runtime, so the descriptor count of `/proc/self/fd` is exact, which the leak checks rely on.
//!
//! Arguments follow libtest where they matter: words that are not flags filter the scenarios by
//! substring, `--skip <word>` leaves matching ones out, `--exact` matches whole names, `--list`
//! lists them on stdout, `--ignored` runs none (there are no ignored scenarios).

#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a harness-less test reports like libtest: results on stderr, --list on stdout"
)]

use std::io::{IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Child, Command, ExitCode};
use std::time::Duration;

use my_cm_ipc::{
    AsyncMainEndpoint, BufferGeometry, BufferId, Channel, Error, FdRejection, FromWorker,
    LandlockStatus, MAX_FDS_PER_PACKET, MAX_PACKET_BYTES, MainCommand, NamespaceStatus,
    PROTOCOL_VERSION, PixelFormat, SandboxReport, SocketId, WorkerEndpoint, WorkerEvent,
    WritableBuffer,
};
use rustix::fs::{MemfdFlags, SealFlags};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A hostile packet's name and the check that its refusal is the right one.
type Refusal = (&'static str, fn(&Error) -> bool);

/// A named scenario of the main process's side.
type Scenario = (&'static str, fn() -> TestResult);

const SCENARIOS: &[Scenario] = &[
    ("a_worker_process_round_trip", a_worker_process_round_trip),
    (
        "a_hostile_worker_process_is_refused_without_leaks",
        a_hostile_worker_process_is_refused_without_leaks,
    ),
];

const WIDTH: u32 = 64;
const HEIGHT: u32 = 32;
const DEADLINE: Duration = Duration::from_secs(30);

const REPORT: SandboxReport = SandboxReport {
    landlock: LandlockStatus::Enforced { abi: 6 },
    seccomp: true,
    namespaces: NamespaceStatus::Full,
};

/// libtest's options that take a value.
const VALUED: &[&str] = &[
    "--skip",
    "--test-threads",
    "--format",
    "--color",
    "--logfile",
    "--shuffle-seed",
    "-Z",
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(at) = args.iter().position(|a| a == "--child") {
        return child(&args[at + 1..]);
    }
    let mut filters = Vec::new();
    let mut skips = Vec::new();
    let (mut list, mut exact, mut ignored_only) = (false, false, false);
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        match arg.as_str() {
            "--list" => list = true,
            "--exact" => exact = true,
            "--ignored" => ignored_only = true,
            "--skip" => skips.extend(words.next()),
            flag if VALUED.contains(&flag) => {
                words.next();
            }
            flag if flag.starts_with('-') => {}
            word => filters.push(word.to_owned()),
        }
    }
    let matches = |name: &str, word: &str| {
        if exact {
            name == word
        } else {
            name.contains(word)
        }
    };
    let selected: Vec<&Scenario> = SCENARIOS
        .iter()
        .filter(|_| !ignored_only)
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| matches(name, f)))
        .filter(|(name, _)| !skips.iter().any(|s| matches(name, s)))
        .collect();
    if list {
        for (name, _) in &selected {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    // A hung peer must fail the run, not stall it.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(120));
        eprintln!("child_process: timed out after 120 s");
        std::process::exit(1);
    });
    let mut failed = 0;
    for (name, scenario) in &selected {
        match scenario() {
            Ok(()) => eprintln!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                eprintln!("test {name} ... FAILED: {e}");
            }
        }
    }
    eprintln!(
        "child_process: {} passed, {failed} failed",
        selected.len() - failed
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// A started worker, killed and reaped if the scenario ends early.
struct Worker(Child);

impl Worker {
    fn start(scenario: &str) -> Result<(Worker, Channel), Box<dyn std::error::Error>> {
        let (main, worker) = Channel::pair()?;
        // `dup` makes a copy without close-on-exec, the one the child inherits.
        let inherited = rustix::io::dup(worker.as_fd())?;
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--child",
                scenario,
                "--fd",
                &inherited.as_raw_fd().to_string(),
            ])
            .spawn()?;
        // The parent keeps no copy of the worker's end, so the worker's exit closes the channel.
        drop(inherited);
        drop(worker);
        Ok((Worker(child), main))
    }

    fn wait_success(mut self) -> TestResult {
        let status = self.0.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("worker exited with {status}").into())
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, std::io::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn open_fds() -> Result<usize, std::io::Error> {
    Ok(std::fs::read_dir("/proc/self/fd")?.count())
}

fn ensure(condition: bool, what: &str) -> TestResult {
    if condition { Ok(()) } else { Err(what.into()) }
}

fn pattern(index: usize) -> u8 {
    (index % 251) as u8
}

/// The main process's side of a well-behaved session.
fn a_worker_process_round_trip() -> TestResult {
    runtime()?.block_on(async {
        let before = open_fds()?;
        {
            let (worker, channel) = Worker::start("round_trip")?;
            let mut main = AsyncMainEndpoint::handshake(channel, DEADLINE).await?;
            match main.recv().await? {
                WorkerEvent::Ready(report) => {
                    ensure(report == REPORT, "sandbox report changed in transit")?
                }
                other => return Err(format!("expected Ready, got {other:?}").into()),
            }
            main.ping(0xfeed)?;
            ensure(
                matches!(main.recv().await?, WorkerEvent::Pong { nonce: 0xfeed }),
                "pong",
            )?;
            for _ in 0..2 {
                match main.recv().await? {
                    WorkerEvent::BufferAttached { geometry, .. } => ensure(
                        geometry.width() == WIDTH && geometry.height() == HEIGHT,
                        "geometry changed in transit",
                    )?,
                    other => return Err(format!("expected a buffer, got {other:?}").into()),
                }
            }
            let WorkerEvent::Frame(frame) = main.recv().await? else {
                return Err("expected a frame".into());
            };
            let geometry = frame.buffer().geometry();
            ensure(
                frame.rects() == [geometry.full_rect()],
                "first frame is the screen",
            )?;
            let mut pixels = vec![0u8; geometry.byte_len()];
            frame
                .buffer()
                .copy_rect(&geometry.full_rect(), &mut pixels)?;
            ensure(
                pixels.iter().enumerate().all(|(i, &b)| b == pattern(i)),
                "pixels differ from what the worker wrote",
            )?;
            main.release(frame)?;

            // The broker's part: a connected TCP socket, handed over; the worker writes to it.
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let client = TcpStream::connect(listener.local_addr()?)?;
            let (mut server, _) = listener.accept()?;
            main.send_socket(SocketId(1), &client)?;
            drop(client);
            let greeting = tokio::task::spawn_blocking(move || -> std::io::Result<String> {
                let mut greeting = String::new();
                server.read_to_string(&mut greeting)?;
                Ok(greeting)
            })
            .await??;
            ensure(greeting == "through the broker's socket", "socket data")?;

            main.shutdown()?;
            ensure(
                matches!(main.recv().await, Err(Error::Closed)),
                "channel closes on exit",
            )?;
            worker.wait_success()?;
        }
        ensure(
            open_fds()? == before,
            "descriptors leaked by a whole session",
        )
    })
}

/// The main process's side of a session whose worker breaks every rule.
fn a_hostile_worker_process_is_refused_without_leaks() -> TestResult {
    runtime()?.block_on(async {
        let before = open_fds()?;
        {
            let (worker, channel) = Worker::start("hostile")?;
            let mut main = AsyncMainEndpoint::handshake(channel, DEADLINE).await?;
            ensure(matches!(main.recv().await?, WorkerEvent::Ready(_)), "ready")?;
            let baseline = open_fds()?;
            let cases: [Refusal; 12] = [
                ("oversize packet", |e| matches!(e, Error::Truncated { .. })),
                ("empty packet", |e| matches!(e, Error::EmptyPacket)),
                ("unsealed memfd", |e| {
                    matches!(e, Error::FdRejected(FdRejection::MissingSeals { .. }))
                }),
                ("wrongly sized memfd", |e| {
                    matches!(e, Error::FdRejected(FdRejection::WrongSize { .. }))
                }),
                ("sparse memfd", |e| {
                    matches!(e, Error::FdRejected(FdRejection::Sparse { .. }))
                }),
                ("pipe as a buffer", |e| {
                    matches!(e, Error::FdRejected(FdRejection::NotARegularFile))
                }),
                ("two descriptors on a buffer", |e| {
                    matches!(
                        e,
                        Error::FdCount {
                            expected: 1,
                            actual: 2,
                            ..
                        }
                    )
                }),
                ("more descriptors than a packet holds", |e| {
                    matches!(e, Error::ControlTruncated)
                }),
                ("garbage", |e| matches!(e, Error::Decode(_))),
                ("a second hello", |e| matches!(e, Error::Unexpected { .. })),
                ("a second ready", |e| matches!(e, Error::Unexpected { .. })),
                ("a frame for no buffer", |e| matches!(e, Error::Frame(_))),
            ];
            for (what, ok) in cases {
                match main.recv().await {
                    Err(e) if ok(&e) => {}
                    Err(e) => return Err(format!("{what}: wrong error {e:?}").into()),
                    Ok(event) => return Err(format!("{what}: accepted {event:?}").into()),
                }
                ensure(
                    open_fds()? == baseline,
                    &format!("{what}: refused descriptors were not closed"),
                )?;
            }
            // After all that, a valid buffer still gets through: nothing was left half-read.
            ensure(
                matches!(main.recv().await?, WorkerEvent::BufferAttached { .. }),
                "final buffer",
            )?;
            ensure(
                matches!(main.recv().await, Err(Error::Closed)),
                "channel closes on exit",
            )?;
            worker.wait_success()?;
        }
        ensure(
            open_fds()? == before,
            "descriptors leaked by a hostile session",
        )
    })
}

// --- The worker role -------------------------------------------------------------------------

fn child(args: &[String]) -> ExitCode {
    let result = (|| -> TestResult {
        let scenario = args.first().ok_or("no scenario")?;
        let fd: RawFd = args
            .iter()
            .position(|a| a == "--fd")
            .and_then(|at| args.get(at + 1))
            .ok_or("no --fd")?
            .parse()?;
        // SAFETY: only checks that the number is an open descriptor, borrowing it briefly.
        rustix::io::fcntl_getfd(unsafe { BorrowedFd::borrow_raw(fd) })?;
        // SAFETY: the parent duplicated the channel onto `fd` for this process alone and passed
        // its number; nothing else in this process owns it.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let channel = Channel::from_fd(owned)?;
        match scenario.as_str() {
            "round_trip" => worker_round_trip(channel),
            "hostile" => worker_hostile(channel),
            other => Err(format!("unknown scenario {other}").into()),
        }
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("worker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn worker_round_trip(channel: Channel) -> TestResult {
    // The start of a worker: blocking handshake and report, then a runtime.
    let worker = WorkerEndpoint::handshake(channel)?;
    worker.ready(REPORT)?;
    runtime()?.block_on(async {
        let mut worker = worker.into_async()?;
        let MainCommand::Ping { nonce } = worker.recv().await? else {
            return Err("expected Ping".into());
        };
        worker.pong(nonce).await?;
        worker
            .resize(BufferGeometry::new(WIDTH, HEIGHT, PixelFormat::Xrgb8888)?)
            .await?;
        let sent = worker
            .present(|mut target| {
                for (i, byte) in target.pixels_mut().iter_mut().enumerate() {
                    *byte = pattern(i);
                }
            })
            .await?;
        ensure(sent, "the first frame was not sent")?;
        ensure(
            matches!(worker.recv().await?, MainCommand::BufferReleased { .. }),
            "expected BufferReleased",
        )?;
        let MainCommand::ConnectedSocket {
            id: SocketId(1),
            socket,
        } = worker.recv().await?
        else {
            return Err("expected ConnectedSocket".into());
        };
        let mut stream = socket.into_tcp_stream();
        stream.set_nonblocking(false)?;
        stream.write_all(b"through the broker's socket")?;
        drop(stream);
        ensure(
            matches!(worker.recv().await?, MainCommand::Shutdown),
            "expected Shutdown",
        )
    })
}

/// Sends one packet as it is, with descriptors, past every check of the crate.
fn raw_send(channel: &Channel, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> TestResult {
    let mut space =
        [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS_PER_PACKET + 1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() {
        ensure(
            control.push(SendAncillaryMessage::ScmRights(fds)),
            "control push",
        )?;
    }
    rustix::net::sendmsg(
        channel,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

fn worker_hostile(channel: Channel) -> TestResult {
    // Answer the hello by hand: this worker uses the raw socket to break the rules.
    let mut hello = [0u8; 64];
    rustix::net::recv(&channel, &mut hello, rustix::net::RecvFlags::empty())?;
    let ack = FromWorker::HelloAck {
        version: PROTOCOL_VERSION,
    }
    .encode()?;
    raw_send(&channel, &ack, &[])?;
    raw_send(
        &channel,
        &FromWorker::Ready { sandbox: REPORT }.encode()?,
        &[],
    )?;

    // A packet larger than any message may be, and an empty one.
    raw_send(&channel, &vec![0u8; MAX_PACKET_BYTES + 1], &[])?;
    raw_send(&channel, &[], &[])?;

    let geometry = BufferGeometry::new(WIDTH, HEIGHT, PixelFormat::Xrgb8888)?;
    let id = BufferId::new(0).ok_or("id")?;
    let buffer_message = FromWorker::Buffer { id, geometry }.encode()?;
    let len = geometry.byte_len() as u64;
    let all_seals = SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
    let memfd =
        || rustix::fs::memfd_create("hostile", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING);

    // A memfd of the right size that could still shrink under the main process's mapping.
    let unsealed = memfd()?;
    rustix::fs::ftruncate(&unsealed, len)?;
    raw_send(&channel, &buffer_message, &[unsealed.as_fd()])?;

    // Sealed, but smaller than its message says.
    let small = memfd()?;
    rustix::fs::ftruncate(&small, len / 2)?;
    rustix::fs::fcntl_add_seals(&small, all_seals)?;
    raw_send(&channel, &buffer_message, &[small.as_fd()])?;

    // Sealed and of the right size, but with no page allocated.
    let sparse = memfd()?;
    rustix::fs::ftruncate(&sparse, len)?;
    rustix::fs::fcntl_add_seals(&sparse, all_seals)?;
    raw_send(&channel, &buffer_message, &[sparse.as_fd()])?;

    // Not a file at all.
    let (pipe, _keep) = std::io::pipe()?;
    raw_send(&channel, &buffer_message, &[pipe.as_fd()])?;

    // A good buffer, twice.
    let good = WritableBuffer::new(geometry)?;
    raw_send(&channel, &buffer_message, &[good.fd(), good.fd()])?;

    // More descriptors than the receiver has room for.
    let pong = FromWorker::Pong { nonce: 0 }.encode()?;
    raw_send(&channel, &pong, &[pipe.as_fd(); MAX_FDS_PER_PACKET + 1])?;

    // Bytes that are no message, a second hello acknowledgement, a second ready.
    raw_send(&channel, &[0xff; 32], &[])?;
    raw_send(&channel, &ack, &[])?;
    raw_send(
        &channel,
        &FromWorker::Ready { sandbox: REPORT }.encode()?,
        &[],
    )?;
    // A frame for a buffer the main process never got.
    let rect = my_cm_ipc::DamageRect::new(0, 0, 1, 1).ok_or("rect")?;
    let damage = FromWorker::Damage {
        buffer: id,
        rects: my_cm_ipc::BoundedVec::new(vec![rect])?,
    };
    raw_send(&channel, &damage.encode()?, &[])?;
    // And one valid buffer to show the channel still works.
    raw_send(&channel, &buffer_message, &[good.fd()])?;
    Ok(())
}
