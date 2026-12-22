//! `my-cm-test-worker`: the worker with misbehaviour, for the tests only.
//!
//! It runs the very same flow as `my-cm-worker` (the shared `worker` folder) with hooks that
//! misbehave at one point each, so the tests can prove how the main process handles a worker
//! that does. It is built only with this package's `test-support` feature (the package's own
//! dev-dependencies turn it on), is never installed, and is not the program the main process
//! starts in the application: `my-cm-worker` contains none of this.
//!
//! The behaviour is the file name it is started by (`argv[0]`): the tests link this binary under
//! a behaviour's name and give that path to the session manager, which starts it exactly as it
//! starts the real worker (`session`, no environment, the channel on descriptor 3). An unknown
//! name exits with the usage status before anything else.

#[path = "../worker/mod.rs"]
mod worker;

use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use my_cm_ipc::{
    BoundedString, Channel, FatalKind, FatalReport, FromWorker, LandlockStatus, NamespaceStatus,
    PROTOCOL_VERSION, SandboxReport, WorkerEndpoint,
};
use my_cm_worker::{CHANNEL_FD, exit_code};
use rustix::net::{RecvFlags, SendFlags};

/// A marker that is in this binary and must never be in `my-cm-worker`: CI builds the release
/// worker and greps it for these bytes (and this binary, to know the check works), so a test
/// behaviour that leaked into the shipped binary is caught.
#[used]
static MARKER: [u8; 52] = *b"my-cm-test-worker: misbehaves on purpose; never ship";

/// How the test worker misbehaves, by the name it was started under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Never reads its channel: the handshake times out.
    NoHandshake,
    /// Answers the hello with the next protocol version.
    WrongVersion,
    /// Completes the handshake, then never reports `Ready`.
    SilentAfterHandshake,
    /// Exits with the fatal status after the handshake, without a report.
    ExitBeforeReady,
    /// Reports that its sandbox could not be set up.
    FatalSandboxSetup,
    /// Reports an internal error before `Ready`.
    FatalInternal,
    /// Reports `Ready` claiming no seccomp filter, without confining itself.
    ClaimsNoSeccomp,
    /// Reports `Ready` with no wall at all, without confining itself.
    ClaimsReduced,
    /// Reports `Ready` claiming full confinement (Landlock ABI 6, namespaces, seccomp) without
    /// confining itself: only the kernel's view of the process tells the lie.
    ClaimsFull,
    /// Confines itself, reports `Ready`, then sends bytes that are no message.
    GarbageAfterReady,
    /// Confines itself, reports `Ready`, then never reads its channel.
    Unresponsive,
    /// On its first liveness check, makes a system call its sandbox forbids (`socket`).
    ForbiddenSyscallOnPing,
    /// On its first liveness check, panics.
    PanicOnPing,
    /// On its first liveness check, aborts (`SIGABRT`).
    AbortOnPing,
}

impl Behaviour {
    const ALL: [(&'static str, Self); 14] = [
        ("no-handshake", Self::NoHandshake),
        ("wrong-version", Self::WrongVersion),
        ("silent-after-handshake", Self::SilentAfterHandshake),
        ("exit-before-ready", Self::ExitBeforeReady),
        ("fatal-sandbox-setup", Self::FatalSandboxSetup),
        ("fatal-internal", Self::FatalInternal),
        ("claims-no-seccomp", Self::ClaimsNoSeccomp),
        ("claims-reduced", Self::ClaimsReduced),
        ("claims-full", Self::ClaimsFull),
        ("garbage-after-ready", Self::GarbageAfterReady),
        ("unresponsive", Self::Unresponsive),
        ("forbidden-syscall-on-ping", Self::ForbiddenSyscallOnPing),
        ("panic-on-ping", Self::PanicOnPing),
        ("abort-on-ping", Self::AbortOnPing),
    ];

    fn from_program(program: &Path) -> Option<Self> {
        let name = program.file_name()?.to_str()?;
        Self::ALL
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, behaviour)| *behaviour)
    }
}

fn main() -> ExitCode {
    std::hint::black_box(&MARKER);
    let program = std::env::args_os().next().unwrap_or_default();
    let Some(behaviour) = Behaviour::from_program(Path::new(&program)) else {
        return ExitCode::from(exit_code::USAGE);
    };
    worker::run(&Misbehave(behaviour))
}

struct Misbehave(Behaviour);

/// Holds whatever it is given and never returns.
fn hang() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Sends raw bytes on the channel, outside the endpoint.
fn send_raw(bytes: &[u8]) {
    // SAFETY: CHANNEL_FD is the channel, open for the whole life of the worker (the endpoint
    // that owns it is alive in every caller).
    let channel = unsafe { BorrowedFd::borrow_raw(CHANNEL_FD) };
    let _ = rustix::net::send(channel, bytes, SendFlags::NOSIGNAL);
}

fn fatal(endpoint: &WorkerEndpoint, kind: FatalKind, detail: &str) -> ! {
    let _ = endpoint.fatal(FatalReport {
        kind,
        detail: BoundedString::truncating(detail),
    });
    std::process::exit(i32::from(exit_code::FATAL))
}

impl worker::Hooks for Misbehave {
    fn before_handshake(&self, channel: &Channel) {
        match self.0 {
            Behaviour::NoHandshake => hang(),
            Behaviour::WrongVersion => {
                let mut hello = [0u8; 64];
                let _ = rustix::net::recv(channel.as_fd(), &mut hello, RecvFlags::empty());
                let answer = FromWorker::HelloAck {
                    version: PROTOCOL_VERSION + 1,
                }
                .encode()
                .unwrap_or_default();
                let _ = rustix::net::send(channel.as_fd(), &answer, SendFlags::NOSIGNAL);
                hang()
            }
            _ => {}
        }
    }

    fn after_handshake(&self, endpoint: &WorkerEndpoint) {
        let unconfined = |seccomp: bool| SandboxReport {
            landlock: LandlockStatus::NotEnforced,
            seccomp,
            namespaces: NamespaceStatus::NotUsed,
        };
        match self.0 {
            Behaviour::SilentAfterHandshake => hang(),
            Behaviour::ExitBeforeReady => std::process::exit(i32::from(exit_code::FATAL)),
            Behaviour::FatalSandboxSetup => fatal(
                endpoint,
                FatalKind::SandboxSetup,
                "test: no sandbox\u{1b}[31m\nhere",
            ),
            Behaviour::FatalInternal => fatal(endpoint, FatalKind::Internal, "test: internal"),
            Behaviour::ClaimsNoSeccomp => {
                let _ = endpoint.ready(unconfined(false));
                hang()
            }
            Behaviour::ClaimsReduced => {
                let _ = endpoint.ready(unconfined(true));
                hang()
            }
            Behaviour::ClaimsFull => {
                let _ = endpoint.ready(SandboxReport {
                    landlock: LandlockStatus::Enforced { abi: 6 },
                    seccomp: true,
                    namespaces: NamespaceStatus::Full,
                });
                hang()
            }
            _ => {}
        }
    }

    fn after_ready(&self, _endpoint: &WorkerEndpoint) {
        match self.0 {
            Behaviour::GarbageAfterReady => {
                send_raw(&[0xff, 0xff, 0xff]);
                hang()
            }
            Behaviour::Unresponsive => hang(),
            _ => {}
        }
    }

    fn on_ping(&self) {
        match self.0 {
            Behaviour::ForbiddenSyscallOnPing => {
                // `socket` is not on the allow-list: seccomp kills the process with SIGSYS here.
                let _ = rustix::net::socket(
                    rustix::net::AddressFamily::INET,
                    rustix::net::SocketType::STREAM,
                    None,
                );
                // Still alive: the sandbox did not stop the call. Exiting with a status (not by a
                // signal) makes the test that expects SIGSYS fail.
                std::process::exit(i32::from(exit_code::FATAL));
            }
            Behaviour::PanicOnPing => panic_now(),
            Behaviour::AbortOnPing => std::process::abort(),
            _ => {}
        }
    }
}

#[allow(clippy::panic, reason = "the test behaviour exists to panic")]
fn panic_now() -> ! {
    panic!("a test worker panicked on purpose")
}
