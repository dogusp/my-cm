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
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use my_cm_ipc::vault::{
    FromVaultClient, ServerMessages, ServerProblem, ToVaultClient, VaultAnswer, VaultFailure,
};
use my_cm_ipc::{
    BoundedString, Channel, FatalKind, FatalReport, FromWorker, LandlockStatus, NamespaceStatus,
    PROTOCOL_VERSION, SandboxReport, WorkerEndpoint,
};
use my_cm_ipc::{BoundedVec, HelperMessage as _, SecretFd};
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
    /// A vault-client helper that reports full confinement without confining itself.
    VaultClaimsFull,
    /// A vault-client helper that, once confined and given its request, makes a system call it
    /// may not (`socket`).
    VaultForbiddenSyscall,
    /// A vault-client helper that, once confined and given its request, tries to open files:
    /// exits with
    /// [`ALL_OPENS_REFUSED`] when every one was refused with `EACCES`.
    VaultOpensFiles,
    /// A vault-client helper that sends bytes that are no message after `Ready`.
    VaultGarbage,
    /// A vault-client helper that reports `Ready` twice.
    VaultReadyTwice,
    /// A vault-client helper that takes the request and never answers.
    VaultSilent,
    /// A vault-client helper that answers with the bytes of the file `answer` next to it, in a
    /// sealed `memfd`, whatever was asked.
    VaultAnswerFile,
    /// A vault-client helper that answers in a `memfd` without seals.
    VaultUnsealedAnswer,
    /// A vault-client helper that answers in a sealed `memfd` larger than any answer.
    VaultOversizedAnswer,
    /// A vault-client helper that fails with server messages full of control characters.
    VaultHostileFailure,
    /// A vault-client helper that asks to open a sign-in page whatever was asked.
    VaultOpenUrlUnasked,
    /// A vault-client helper that asks to open a page that is not the sign-in's.
    VaultOpenUrlForeign,
    /// A vault-client helper that asks for a second connection at once.
    VaultNeedSocketEarly,
}

/// The status of [`Behaviour::VaultOpensFiles`] when every open was refused with `EACCES`.
const ALL_OPENS_REFUSED: i32 = 42;
/// The status when a file opened.
const A_FILE_OPENED: i32 = 43;
/// The status when an open failed otherwise.
const OPEN_FAILED_OTHERWISE: i32 = 44;

impl Behaviour {
    const ALL: [(&'static str, Self); 27] = [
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
        ("vault-claims-full", Self::VaultClaimsFull),
        ("vault-forbidden-syscall", Self::VaultForbiddenSyscall),
        ("vault-opens-files", Self::VaultOpensFiles),
        ("vault-garbage", Self::VaultGarbage),
        ("vault-ready-twice", Self::VaultReadyTwice),
        ("vault-silent", Self::VaultSilent),
        ("vault-answer-file", Self::VaultAnswerFile),
        ("vault-unsealed-answer", Self::VaultUnsealedAnswer),
        ("vault-oversized-answer", Self::VaultOversizedAnswer),
        ("vault-hostile-failure", Self::VaultHostileFailure),
        ("vault-open-url-unasked", Self::VaultOpenUrlUnasked),
        ("vault-open-url-foreign", Self::VaultOpenUrlForeign),
        ("vault-need-socket-early", Self::VaultNeedSocketEarly),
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
    worker::run(&Misbehave {
        behaviour,
        program: program.into(),
        answer: Mutex::new(None),
    })
}

struct Misbehave {
    behaviour: Behaviour,
    /// The path it was started by.
    program: std::path::PathBuf,
    /// [`Behaviour::VaultAnswerFile`]'s answer, read before confinement.
    answer: Mutex<Option<Vec<u8>>>,
}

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
        match self.behaviour {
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
        match self.behaviour {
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
        match self.behaviour {
            Behaviour::GarbageAfterReady => {
                send_raw(&[0xff, 0xff, 0xff]);
                hang()
            }
            Behaviour::Unresponsive => hang(),
            _ => {}
        }
    }

    fn on_ping(&self) {
        match self.behaviour {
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

    fn vault_after_handshake(&self, endpoint: &VaultEndpoint) {
        match self.behaviour {
            Behaviour::VaultClaimsFull => {
                let _ = endpoint.send(&FromVaultClient::Ready {
                    sandbox: full_claim(),
                });
                hang()
            }
            Behaviour::VaultAnswerFile => {
                // Before confinement: afterwards no file opens.
                let path = self.program.with_file_name("answer");
                let bytes = std::fs::read(path).unwrap_or_default();
                *self.answer.lock().unwrap_or_else(PoisonError::into_inner) = Some(bytes);
            }
            _ => {}
        }
    }

    fn vault_after_ready(&self, endpoint: &VaultEndpoint) {
        match self.behaviour {
            Behaviour::VaultForbiddenSyscall => {
                // After the request, so the main process has checked the kernel's view of the
                // helper first (a process that is gone has no seccomp state to show).
                take_request(endpoint);
                // `socket` is not on the allow-list: seccomp kills the process with SIGSYS here.
                let _ = rustix::net::socket(
                    rustix::net::AddressFamily::INET,
                    rustix::net::SocketType::STREAM,
                    None,
                );
                std::process::exit(i32::from(exit_code::FATAL));
            }
            Behaviour::VaultOpensFiles => {
                take_request(endpoint);
                std::process::exit(try_to_open_files())
            }
            Behaviour::VaultGarbage => {
                send_raw(&[0xff, 0xff, 0xff]);
                hang()
            }
            Behaviour::VaultReadyTwice => {
                let _ = endpoint.send(&FromVaultClient::Ready {
                    sandbox: full_claim(),
                });
                finish(endpoint)
            }
            Behaviour::VaultSilent => hang(),
            Behaviour::VaultAnswerFile => {
                take_request(endpoint);
                let answer = self
                    .answer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .unwrap_or_default();
                if let Ok(fd) = SecretFd::create(&answer) {
                    let _ = endpoint.send_with_fds(&FromVaultClient::Done, &[fd.as_fd()]);
                }
                finish(endpoint)
            }
            Behaviour::VaultUnsealedAnswer => {
                take_request(endpoint);
                if let Ok(answer) = VaultAnswer::Revoked.encode() {
                    let fd = memfd(&answer, false);
                    let _ = endpoint.send_with_fds(&FromVaultClient::Done, &[fd.as_fd()]);
                }
                finish(endpoint)
            }
            Behaviour::VaultOversizedAnswer => {
                take_request(endpoint);
                let fd = memfd(&[], true);
                let _ = endpoint.send_with_fds(&FromVaultClient::Done, &[fd.as_fd()]);
                finish(endpoint)
            }
            Behaviour::VaultHostileFailure => {
                take_request(endpoint);
                let message = BoundedString::truncating("denied\u{1b}[2J\u{202e}evil\nnext line");
                let _ = endpoint.send(&FromVaultClient::Failed {
                    failure: VaultFailure::Server {
                        kind: ServerProblem::PermissionDenied,
                        status: 403,
                        messages: ServerMessages {
                            messages: BoundedVec::new(vec![message]).unwrap_or_default(),
                            omitted: 0,
                        },
                    },
                });
                finish(endpoint)
            }
            Behaviour::VaultOpenUrlUnasked | Behaviour::VaultOpenUrlForeign => {
                take_request(endpoint);
                let url = if self.behaviour == Behaviour::VaultOpenUrlUnasked {
                    "https://idp.example/auth?state=s&redirect_uri=http%3A%2F%2F127.0.0.1%3A8250%2Foidc%2Fcallback"
                } else {
                    "https://phishing.example/login"
                };
                let _ = endpoint.send(&FromVaultClient::OpenUrl {
                    url: BoundedString::truncating(url),
                });
                finish(endpoint)
            }
            Behaviour::VaultNeedSocketEarly => {
                take_request(endpoint);
                let _ = endpoint.send(&FromVaultClient::NeedSocket);
                finish(endpoint)
            }
            _ => {}
        }
    }
}

type VaultEndpoint = worker::vault_client::Endpoint;

/// A report of full confinement (Landlock ABI 6, namespaces, seccomp).
fn full_claim() -> SandboxReport {
    SandboxReport {
        landlock: LandlockStatus::Enforced { abi: 6 },
        seccomp: true,
        namespaces: NamespaceStatus::Full,
    }
}

/// Takes the request and drops its descriptors.
fn take_request(endpoint: &VaultEndpoint) {
    match endpoint.recv_with_fds() {
        Ok((ToVaultClient::Request(_), _fds)) => {}
        Ok((other, _)) => {
            let _ = other.name();
            std::process::exit(i32::from(exit_code::FATAL));
        }
        Err(_) => std::process::exit(i32::from(exit_code::FATAL)),
    }
}

/// Reads the channel until it closes, then exits.
fn finish(endpoint: &VaultEndpoint) -> ! {
    while endpoint.recv_with_fds().is_ok() {}
    std::process::exit(0)
}

/// A `memfd` holding `bytes`, sealed or not; `oversized` makes it one byte larger than any
/// answer may be (its pages are never touched).
fn memfd(bytes: &[u8], oversized: bool) -> std::os::fd::OwnedFd {
    use rustix::fs::{MemfdFlags, SealFlags};
    let Ok(fd) = rustix::fs::memfd_create(
        "test-answer",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    ) else {
        std::process::exit(i32::from(exit_code::FATAL));
    };
    if oversized {
        let size = my_cm_ipc::vault::MAX_ANSWER_BYTES as u64 + 1;
        if rustix::fs::ftruncate(&fd, size).is_err() {
            std::process::exit(i32::from(exit_code::FATAL));
        }
    } else if rustix::io::pwrite(&fd, bytes, 0).ok() != Some(bytes.len()) {
        std::process::exit(i32::from(exit_code::FATAL));
    }
    if oversized
        && rustix::fs::fcntl_add_seals(&fd, SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL)
            .is_err()
    {
        std::process::exit(i32::from(exit_code::FATAL));
    }
    fd
}

/// Tries to open files a helper might want, and returns [`ALL_OPENS_REFUSED`] only when every
/// one was refused with `EACCES`.
fn try_to_open_files() -> i32 {
    use rustix::fs::{Mode, OFlags};
    let paths = [
        "/etc/passwd",
        "/etc/ssl/certs/ca-bundle.crt",
        "/proc/self/status",
        "/",
        ".",
        "/tmp",
    ];
    for path in paths {
        match rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
            Ok(_) => return A_FILE_OPENED,
            Err(rustix::io::Errno::ACCESS) => {}
            Err(_) => return OPEN_FAILED_OTHERWISE,
        }
    }
    // Creating one is refused too.
    match rustix::fs::open(
        "/tmp/my-cm-vault-test",
        OFlags::WRONLY | OFlags::CREATE | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    ) {
        Ok(_) => A_FILE_OPENED,
        Err(rustix::io::Errno::ACCESS) => ALL_OPENS_REFUSED,
        Err(_) => OPEN_FAILED_OTHERWISE,
    }
}

#[allow(clippy::panic, reason = "the test behaviour exists to panic")]
fn panic_now() -> ! {
    panic!("a test worker panicked on purpose")
}
