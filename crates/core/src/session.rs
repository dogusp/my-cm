//! The session manager: starting, supervising and ending session workers.
//!
//! # Lifecycle
//!
//! [`SessionManager::start`]:
//!
//! 1. unless the user allowed reduced isolation, asks the kernel whether full isolation is
//!    possible at all ([`my_cm_sandbox::probe`]) and starts nothing if not;
//! 2. creates the channel and starts the worker from the pinned program
//!    ([`my_cm_sandbox::WorkerCommand::with_program`], `execveat` on its descriptor): its
//!    command line from [`my_cm_worker::Invocation`], no environment, the channel on
//!    [`my_cm_worker::CHANNEL_FD`], standard input, output and error on `/dev/null`;
//! 3. does the version handshake within [`Timeouts::handshake`];
//! 4. waits within [`Timeouts::ready`] for the worker's confinement report and reads it into the
//!    session's [`Isolation`]; a reduced one is accepted only if the user allowed it;
//! 5. reads `/proc/<pid>/status` and ends the start if the kernel's view contradicts the report:
//!    seccomp filter mode 2, `NoNewPrivs` 1 and `TracerPid` 0, or [`StartError::NotConfined`];
//! 6. hands the session to a supervisor task and returns its [`Session`].
//!
//! Any failure kills and collects the worker before the error is returned; a start future that
//! is dropped half-way kills it too (the worker handle kills on drop). Every timeout is at most
//! [`Timeouts::MAX`], an hour, so no deadline computed from one can overflow.
//!
//! The supervisor checks liveness every [`Timeouts::ping_interval`] and ends a session whose
//! worker does not answer within [`Timeouts::ping_timeout`]. A close asks the worker to shut down
//! and gives it [`Timeouts::shutdown_grace`] before `SIGKILL`. A worker that breaks the protocol
//! is killed at once: it may be under a server's control. However it ends, the worker is
//! collected through its pidfd and the end is reported once, as [`SessionEvent::Ended`].

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use my_cm_ipc::{AsyncMainEndpoint, Channel, FatalKind, FatalReport, WorkerEvent};
use my_cm_sandbox::{ReducedIsolation, Worker, WorkerCommand, WorkerProgram};
use my_cm_worker::{CHANNEL_FD, Invocation, Role};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::error::{ConfigError, StartError};
use crate::exit::WorkerExit;
use crate::isolation::{Isolation, IsolationLevel};

/// How long to wait for a worker to be collected after `SIGKILL`.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// The timeouts of a session's lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// From the start of the worker to its answer to the handshake. Default 5 s.
    pub handshake: Duration,
    /// From the handshake to the worker's confinement report. Default 5 s.
    pub ready: Duration,
    /// Between liveness checks of a running session. Default 10 s.
    pub ping_interval: Duration,
    /// How long a liveness check may go unanswered before the session is ended. Default 10 s.
    pub ping_timeout: Duration,
    /// How long a worker asked to shut down (or that closed its channel or reported a fatal
    /// error) has to exit before it is killed. Default 2 s.
    pub shutdown_grace: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(5),
            ready: Duration::from_secs(5),
            ping_interval: Duration::from_secs(10),
            ping_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

impl Timeouts {
    /// The longest any of them may be: an hour. Bounded so that adding one to an instant can
    /// never overflow, and because a session that waits longer for its worker is broken anyway.
    pub const MAX: Duration = Duration::from_secs(3600);

    fn check(&self) -> Result<(), ConfigError> {
        for (which, duration) in [
            ("handshake", self.handshake),
            ("ready", self.ready),
            ("ping_interval", self.ping_interval),
            ("ping_timeout", self.ping_timeout),
            ("shutdown_grace", self.shutdown_grace),
        ] {
            if duration.is_zero() {
                return Err(ConfigError::ZeroDuration { which });
            }
            if duration > Self::MAX {
                return Err(ConfigError::TooLong { which });
            }
        }
        Ok(())
    }
}

/// How sessions are started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionConfig {
    /// The lifecycle's timeouts.
    pub timeouts: Timeouts,
    /// Whether sessions may run with reduced isolation (Settings → Security; refused by default,
    /// ARCHITECTURE 2.2).
    pub reduced_isolation: ReducedIsolation,
}

/// Names a session for the life of the manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

/// Starts session workers. One per application; share it behind an `Arc`.
#[derive(Debug)]
pub struct SessionManager {
    worker: WorkerProgram,
    config: SessionConfig,
    next_id: AtomicU64,
}

impl SessionManager {
    /// A manager that starts `worker`: the program [`crate::locate_worker`] found, opened and
    /// checked once with [`WorkerProgram::open`] at start-up. Every worker runs that very file
    /// (its descriptor, not its path), so an update installed while my-cm runs takes effect when
    /// my-cm restarts.
    pub fn new(worker: WorkerProgram, config: SessionConfig) -> Result<Self, ConfigError> {
        config.timeouts.check()?;
        Ok(Self {
            worker,
            config,
            next_id: AtomicU64::new(1),
        })
    }

    /// The worker program this manager starts.
    pub fn worker_program(&self) -> &Path {
        self.worker.path()
    }

    /// How the broker starts its resolver helper: the same executable as the session workers, in
    /// its resolver role (ARCHITECTURE 2.3).
    pub fn resolver_helper(&self) -> my_cm_broker::ResolverHelper {
        my_cm_broker::ResolverHelper::new(self.worker.clone(), Invocation::resolver().to_args())
    }

    /// The configuration sessions start with.
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Starts a session worker and returns once it is confined and ready. Must run inside a Tokio
    /// runtime with I/O and time enabled.
    pub async fn start(&self) -> Result<Session, StartError> {
        let id = SessionId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let timeouts = self.config.timeouts;
        let allow_reduced = self.config.reduced_isolation == ReducedIsolation::Allow;

        if !allow_reduced {
            let support = tokio::task::spawn_blocking(my_cm_sandbox::probe)
                .await
                .map_err(StartError::Interrupted)?;
            if !support.full_isolation_possible() {
                return Err(StartError::InsufficientIsolation { support });
            }
        }

        let (main_end, worker_end) = Channel::pair().map_err(StartError::Channel)?;
        let invocation = Invocation {
            role: Role::Session,
            allow_reduced_isolation: allow_reduced,
        };
        let mut command = WorkerCommand::with_program(&self.worker);
        for arg in invocation.to_args() {
            command.arg(arg);
        }
        command.fd(CHANNEL_FD, worker_end.into_fd());
        let worker = tokio::task::spawn_blocking(move || command.spawn())
            .await
            .map_err(StartError::Interrupted)?
            .map_err(StartError::Spawn)?;
        let mut process = Process::new(worker).map_err(StartError::Watch)?;
        debug!(session = id.0, pid = process.pid(), "worker started");

        let mut endpoint = match AsyncMainEndpoint::handshake(main_end, timeouts.handshake).await {
            Ok(endpoint) => endpoint,
            Err(my_cm_ipc::Error::Closed) => {
                let exit = process.end(Some(timeouts.shutdown_grace)).await;
                return Err(StartError::WorkerEnded { exit });
            }
            Err(error) => {
                process.end(None).await;
                return Err(match error {
                    my_cm_ipc::Error::Timeout => StartError::HandshakeTimeout,
                    my_cm_ipc::Error::VersionMismatch { ours, theirs } => {
                        StartError::VersionMismatch { ours, theirs }
                    }
                    other => StartError::Handshake(other),
                });
            }
        };

        let report = match tokio::time::timeout(timeouts.ready, endpoint.recv()).await {
            Ok(Ok(WorkerEvent::Ready(report))) => report,
            Ok(Ok(WorkerEvent::Fatal(report))) => {
                let exit = process.end(Some(timeouts.shutdown_grace)).await;
                return Err(if report.kind == FatalKind::SandboxSetup {
                    StartError::SandboxSetup { report, exit }
                } else {
                    StartError::WorkerFailed { report, exit }
                });
            }
            // The endpoint hands out nothing but Ready or Fatal first; refused all the same.
            Ok(Ok(other)) => {
                process.end(None).await;
                return Err(StartError::Protocol(my_cm_ipc::Error::Unexpected {
                    expected: "Ready or Fatal",
                    actual: event_name(&other),
                }));
            }
            Ok(Err(my_cm_ipc::Error::Closed)) => {
                let exit = process.end(Some(timeouts.shutdown_grace)).await;
                return Err(StartError::WorkerEnded { exit });
            }
            Ok(Err(error)) => {
                process.end(None).await;
                return Err(StartError::Protocol(error));
            }
            Err(_elapsed) => {
                process.end(None).await;
                return Err(StartError::ReadyTimeout);
            }
        };

        let Some(isolation) = Isolation::from_report(&report) else {
            process.end(None).await;
            return Err(StartError::NoSeccomp);
        };
        if isolation.level() == IsolationLevel::Reduced && !allow_reduced {
            process.end(None).await;
            return Err(StartError::ReducedIsolationRefused { isolation });
        }
        // The report is the worker's word; the kernel's view of the process must agree with it.
        let pid = process.pid();
        let checked = match process.exited.get_ref().try_clone() {
            Ok(pidfd) => tokio::task::spawn_blocking(move || kernel_view(pid, &pidfd))
                .await
                .map_err(StartError::Interrupted)?,
            Err(error) => Err(error),
        };
        let mismatch = match checked {
            Ok(mismatch) => mismatch,
            Err(error) => {
                process.end(None).await;
                return Err(StartError::Check(error));
            }
        };
        if let Some(what) = mismatch {
            process.end(None).await;
            return Err(StartError::NotConfined { what });
        }
        debug!(
            session = id.0,
            pid = process.pid(),
            isolation = ?isolation.level(),
            "worker confined"
        );

        let pid = process.pid();
        let (commands, command_rx) = mpsc::channel(4);
        let (event_tx, events) = mpsc::channel(4);
        let supervisor = Supervisor {
            id,
            endpoint,
            process,
            timeouts,
            commands: command_rx,
            events: event_tx,
        };
        tokio::spawn(supervisor.run());
        Ok(Session {
            id,
            pid,
            isolation,
            commands,
            events,
        })
    }
}

/// What the kernel says about the worker `pid`, whose pidfd is `pidfd`: what contradicts a
/// confined worker, if anything ([`confinement_mismatch`]). Blocking: a few `/proc` reads.
///
/// `/proc/<pid>/status` names a process by number, and a number is reused once its process is
/// collected. It is our worker's as long as the worker has not been collected yet, and only the
/// main process collects it: through the worker's handle (`waitid` on its pidfd), never with
/// `wait(-1)`, and SIGCHLD is never set to be ignored (which would make the kernel collect
/// children by itself). Nothing in my-cm may break that assumption. So the status is read first,
/// and then the pidfd must still reach the process (signal 0, which a zombie accepts and a
/// collected process refuses with `ESRCH`): it was not collected before the read, so the number
/// was still its own. The pidfd's own `Pid:` (`/proc/self/fdinfo`) must name the same number.
pub(crate) fn kernel_view(pid: u32, pidfd: &OwnedFd) -> std::io::Result<Option<&'static str>> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    // SAFETY: pidfd_send_signal with signal 0 only checks that the process the pidfd refers to
    // exists and may be signalled; it sends nothing. The pidfd is open for the whole call, and
    // the null `siginfo` and zero flags are what the call documents for "no information".
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if sent != 0 {
        let error = std::io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(Some("it was collected before it could be checked"))
        } else {
            Err(error)
        };
    }
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    if proc_field(&fdinfo, "Pid") != Some(pid.to_string().as_str()) {
        return Ok(Some("its pidfd names another process"));
    }
    Ok(confinement_mismatch(&status))
}

/// The value of `key` in a `/proc` file of `Key:\tvalue` lines.
fn proc_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(':'))
            .map(str::trim)
    })
}

/// What in a worker's `/proc/<pid>/status` contradicts a confined worker, if anything: it must
/// be under a seccomp filter (mode 2), unable to gain privileges, and not traced.
fn confinement_mismatch(status: &str) -> Option<&'static str> {
    let field = |key: &str| proc_field(status, key);
    if field("Seccomp") != Some("2") {
        Some("no seccomp filter")
    } else if field("NoNewPrivs") != Some("1") {
        Some("no_new_privs is not set")
    } else if field("TracerPid") != Some("0") {
        Some("it is being traced")
    } else {
        None
    }
}

fn event_name(event: &WorkerEvent) -> &'static str {
    match event {
        WorkerEvent::Ready(_) => "Ready",
        WorkerEvent::Pong { .. } => "Pong",
        WorkerEvent::Fatal(_) => "Fatal",
        WorkerEvent::BufferAttached { .. } => "Buffer",
        WorkerEvent::Frame(_) => "Damage",
    }
}

/// What the interface hears from a session.
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionEvent {
    /// The session ended and its worker was collected. The last event.
    Ended(SessionEnded),
}

/// Why a session ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum EndCause {
    /// my-cm ended it: [`Session::close`], or the [`Session`] was dropped.
    Closed,
    /// The worker closed its channel on its own (it exited or was killed; [`SessionEnded::exit`]
    /// says how).
    WorkerEnded,
    /// The worker reported a fatal error ([`SessionEnded::fatal`]).
    WorkerFatal,
    /// The worker did not answer a liveness check in time, or stopped reading its channel. It was
    /// killed.
    Unresponsive,
    /// The worker sent something the protocol does not allow. It was killed at once.
    ProtocolViolation(my_cm_ipc::Error),
}

/// How a session ended.
#[derive(Debug)]
pub struct SessionEnded {
    /// Why it ended.
    pub cause: EndCause,
    /// How its worker ended.
    pub exit: WorkerExit,
    /// The worker's fatal report, if it sent one. Written by the worker: show it as plain text.
    pub fatal: Option<FatalReport>,
}

impl SessionEnded {
    /// Whether the sandbox stopped the session ("the session was stopped by its sandbox").
    pub fn stopped_by_sandbox(&self) -> bool {
        self.exit.stopped_by_sandbox()
    }
}

/// What the interface asks of a running session.
#[derive(Debug)]
enum Command {
    Close,
}

/// A running session. Dropping it ends the session as [`close`](Self::close) does.
#[derive(Debug)]
pub struct Session {
    id: SessionId,
    pid: u32,
    isolation: Isolation,
    commands: mpsc::Sender<Command>,
    events: mpsc::Receiver<SessionEvent>,
}

impl Session {
    /// The session's id.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// The worker's process id, for logs (it is signalled only through its pidfd).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The isolation the worker achieved, for the session header.
    pub fn isolation(&self) -> &Isolation {
        &self.isolation
    }

    /// Asks the session to end: the worker is asked to shut down and killed if it has not exited
    /// within the grace period. [`SessionEvent::Ended`] follows. Asking again changes nothing.
    pub fn close(&self) {
        // Full: a close is already queued. Closed: the session already ended.
        let _ = self.commands.try_send(Command::Close);
    }

    /// The next event; `None` after [`SessionEvent::Ended`] was received.
    pub async fn next_event(&mut self) -> Option<SessionEvent> {
        self.events.recv().await
    }
}

/// A started worker, watched through its pidfd on the reactor.
pub(crate) struct Process {
    worker: Worker,
    exited: AsyncFd<OwnedFd>,
    killed: bool,
}

impl Process {
    pub(crate) fn new(worker: Worker) -> std::io::Result<Self> {
        let pidfd = worker.pidfd().try_clone_to_owned()?;
        // SAFETY: an `OwnedFd` is a valid open descriptor that stays open, and refers to the same
        // file description (the worker's pidfd), until it is dropped; its `as_raw_fd` always
        // returns that one descriptor.
        let exited = unsafe { AsyncFd::register_with_interest(pidfd, Interest::READABLE) }
            .map_err(|error| error.into_parts().1)?;
        Ok(Self {
            worker,
            exited,
            killed: false,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.worker.pid()
    }

    /// A copy of the worker's pidfd, for [`kernel_view`].
    pub(crate) fn pidfd(&self) -> std::io::Result<OwnedFd> {
        self.exited.get_ref().try_clone()
    }

    /// Kills the worker, unless it has already ended: a worker that exited by itself (and waits
    /// to be collected) is not counted as killed.
    fn kill(&mut self) {
        if let Ok(Some(_)) = self.worker.try_wait() {
            return;
        }
        match self.worker.kill() {
            Ok(()) => self.killed = true,
            Err(error) => warn!(pid = self.pid(), %error, "could not kill a worker"),
        }
    }

    /// Waits until the worker has ended and collects it.
    async fn wait(&mut self) -> std::io::Result<my_cm_sandbox::WorkerExit> {
        loop {
            let mut ready = self.exited.readable().await?;
            match self.worker.try_wait() {
                Ok(Some(exit)) => return Ok(exit),
                // A pidfd turns readable only once its process ended; look again on the next
                // readiness.
                Ok(None) => ready.clear_ready(),
                Err(error) => return Err(std::io::Error::other(error)),
            }
        }
    }

    /// Ends the worker: waits up to `grace` for it to exit by itself (`None`: not at all), then
    /// kills it and collects it.
    pub(crate) async fn end(&mut self, grace: Option<Duration>) -> WorkerExit {
        if let Some(grace) = grace
            && let Ok(Ok(exit)) = tokio::time::timeout(grace, self.wait()).await
        {
            return WorkerExit::classify(exit, self.killed);
        }
        self.kill();
        match tokio::time::timeout(KILL_WAIT, self.wait()).await {
            Ok(Ok(exit)) => WorkerExit::classify(exit, self.killed),
            // The worker handle collects it in the background when it is dropped.
            _ => WorkerExit::Unknown,
        }
    }
}

/// The task that owns a running session's channel and process.
struct Supervisor {
    id: SessionId,
    endpoint: AsyncMainEndpoint,
    process: Process,
    timeouts: Timeouts,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<SessionEvent>,
}

impl Supervisor {
    async fn run(mut self) {
        let ended = self.supervise().await;
        if ended.stopped_by_sandbox() {
            warn!(
                session = self.id.0,
                "the session was stopped by its sandbox"
            );
        } else {
            debug!(session = self.id.0, cause = ?ended.cause, exit = %ended.exit, "session ended");
        }
        // The receiver may be gone (the session was dropped); the end is logged either way.
        let _ = self.events.send(SessionEvent::Ended(ended)).await;
    }

    async fn supervise(&mut self) -> SessionEnded {
        let mut nonce: u64 = 0;
        let mut unanswered_since: Option<Instant> = None;
        let mut next_ping = Instant::now() + self.timeouts.ping_interval;
        loop {
            let deadline = match unanswered_since {
                Some(sent) => sent + self.timeouts.ping_timeout,
                None => next_ping,
            };
            tokio::select! {
                biased;
                // A close, or the session handle dropped.
                Some(Command::Close) | None = self.commands.recv() => {
                    // A failed send (closed, or not reading) leaves it to the grace period.
                    let _ = self.endpoint.shutdown();
                    return self.finish_gracefully().await;
                }
                event = self.endpoint.recv() => match event {
                    Ok(WorkerEvent::Pong { .. }) => {
                        unanswered_since = None;
                        next_ping = Instant::now() + self.timeouts.ping_interval;
                    }
                    Ok(WorkerEvent::Fatal(report)) => {
                        return self.ended_by_worker(EndCause::WorkerFatal, Some(report)).await;
                    }
                    // A session without a protocol has no screen: buffers and frames are not
                    // part of its protocol.
                    Ok(other) => {
                        let error = my_cm_ipc::Error::Unexpected {
                            expected: "Pong or Fatal",
                            actual: event_name(&other),
                        };
                        return self.kill(EndCause::ProtocolViolation(error)).await;
                    }
                    Err(my_cm_ipc::Error::Closed) => {
                        return self.ended_by_worker(EndCause::WorkerEnded, None).await;
                    }
                    Err(error) => return self.kill(EndCause::ProtocolViolation(error)).await,
                },
                () = tokio::time::sleep_until(deadline) => {
                    if unanswered_since.is_some() {
                        return self.kill(EndCause::Unresponsive).await;
                    }
                    nonce = nonce.wrapping_add(1);
                    match self.endpoint.ping(nonce) {
                        // Closed: the next receive reports the end; the ping timeout bounds it.
                        Ok(()) | Err(my_cm_ipc::Error::Closed) => {
                            unanswered_since = Some(Instant::now());
                        }
                        Err(my_cm_ipc::Error::PeerBacklogged) => {
                            return self.kill(EndCause::Unresponsive).await;
                        }
                        Err(error) => return self.kill(EndCause::ProtocolViolation(error)).await,
                    }
                }
            }
        }
    }

    /// The worker ended the session itself (a fatal report, or its channel closed): it has the
    /// grace period to exit.
    async fn ended_by_worker(
        &mut self,
        cause: EndCause,
        fatal: Option<FatalReport>,
    ) -> SessionEnded {
        let exit = self.process.end(Some(self.timeouts.shutdown_grace)).await;
        SessionEnded { cause, exit, fatal }
    }

    /// Kills the worker at once.
    async fn kill(&mut self, cause: EndCause) -> SessionEnded {
        warn!(session = self.id.0, ?cause, "ending the session's worker");
        let exit = self.process.end(None).await;
        SessionEnded {
            cause,
            exit,
            fatal: None,
        }
    }

    /// After a shutdown request: reads what the worker still sends (a fatal report counts) until
    /// its channel closes, then collects it; all within the grace period, then `SIGKILL`.
    async fn finish_gracefully(&mut self) -> SessionEnded {
        let deadline = Instant::now() + self.timeouts.shutdown_grace;
        let mut fatal = None;
        loop {
            match tokio::time::timeout_at(deadline, self.endpoint.recv()).await {
                Ok(Ok(WorkerEvent::Fatal(report))) => fatal = Some(report),
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let exit = self.process.end(Some(remaining)).await;
        SessionEnded {
            cause: EndCause::Closed,
            exit,
            fatal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real, checked program to build managers with (root's, in root's folders).
    fn program() -> WorkerProgram {
        WorkerProgram::open("/usr/bin/true").expect("/usr/bin/true opens")
    }

    #[test]
    fn the_configuration_is_checked() {
        let config = SessionConfig::default();
        let mut zero = config;
        zero.timeouts.ping_timeout = Duration::ZERO;
        assert!(matches!(
            SessionManager::new(program(), zero),
            Err(ConfigError::ZeroDuration {
                which: "ping_timeout"
            })
        ));
        let manager = SessionManager::new(program(), config);
        assert!(manager.is_ok_and(|m| m.worker_program() == Path::new("/usr/bin/true")));
    }

    #[test]
    fn the_resolver_helper_is_the_worker_in_its_resolver_role() {
        let manager = SessionManager::new(program(), SessionConfig::default())
            .expect("the configuration is valid");
        let helper = manager.resolver_helper();
        assert_eq!(helper.program_path(), Path::new("/usr/bin/true"));
        assert_eq!(helper.args(), [std::ffi::OsString::from("resolver")]);
    }

    #[test]
    fn timeouts_are_bounded_above() {
        let mut long = SessionConfig::default();
        long.timeouts.shutdown_grace = Timeouts::MAX + Duration::from_nanos(1);
        assert!(matches!(
            SessionManager::new(program(), long),
            Err(ConfigError::TooLong {
                which: "shutdown_grace"
            })
        ));
        let longest = SessionConfig {
            timeouts: Timeouts {
                handshake: Timeouts::MAX,
                ready: Timeouts::MAX,
                ping_interval: Timeouts::MAX,
                ping_timeout: Timeouts::MAX,
                shutdown_grace: Timeouts::MAX,
            },
            ..SessionConfig::default()
        };
        assert!(SessionManager::new(program(), longest).is_ok());
        // An instant plus the longest timeout, twice over, does not overflow.
        let _ = tokio::time::Instant::now() + Timeouts::MAX + Timeouts::MAX;
    }

    #[test]
    fn the_kernel_s_view_must_match_a_confined_worker() {
        let confined = "Name:\tmy-cm-worker\nTracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        assert_eq!(confinement_mismatch(confined), None);
        assert_eq!(
            confinement_mismatch(&confined.replace("Seccomp:\t2", "Seccomp:\t0")),
            Some("no seccomp filter")
        );
        assert_eq!(
            confinement_mismatch(&confined.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")),
            Some("no_new_privs is not set")
        );
        assert_eq!(
            confinement_mismatch(&confined.replace("TracerPid:\t0", "TracerPid:\t4242")),
            Some("it is being traced")
        );
        // Seccomp_filters is another field; a missing field never passes.
        assert_eq!(
            confinement_mismatch("Seccomp_filters:\t2\nNoNewPrivs:\t1\nTracerPid:\t0\n"),
            Some("no seccomp filter")
        );
        assert_eq!(confinement_mismatch(""), Some("no seccomp filter"));
    }

    #[test]
    fn proc_fields_are_read_by_their_exact_key() {
        let fdinfo = "pos:\t0\nflags:\t02000002\nPid:\t4242\nNSpid:\t4242\n";
        assert_eq!(proc_field(fdinfo, "Pid"), Some("4242"));
        assert_eq!(proc_field(fdinfo, "NSpid"), Some("4242"));
        assert_eq!(proc_field(fdinfo, "id"), None);
        assert_eq!(proc_field("", "Pid"), None);
    }

    #[test]
    fn the_kernel_s_view_of_a_child_is_checked_through_its_pidfd() {
        // A child that is not confined: the view says so, and the pidfd checks pass.
        let mut command = WorkerCommand::with_program(&program());
        command.arg("--never-read");
        let mut child = command.spawn().expect("a child starts");
        let pidfd = child.pidfd().try_clone_to_owned().expect("a pidfd copy");
        // `true` may have exited (a zombie): the pidfd still reaches it.
        assert_eq!(
            kernel_view(child.pid(), &pidfd).ok(),
            Some(Some("no seccomp filter"))
        );
        // A pidfd of another process than the number read: refused.
        assert_eq!(
            kernel_view(std::process::id(), &pidfd).ok(),
            Some(Some("its pidfd names another process"))
        );
        child.wait().expect("the child is collected");
        // Collected: its number may already be another process's. With a status that could
        // still be read (here this process's own), the pidfd says the child is gone.
        assert_eq!(
            kernel_view(std::process::id(), &pidfd).ok(),
            Some(Some("it was collected before it could be checked"))
        );
        // And the collected child's own number has no status any more, or another process's:
        // never a pass.
        assert!(!matches!(kernel_view(child.pid(), &pidfd), Ok(None)));
    }

    #[test]
    fn reduced_isolation_is_refused_by_default() {
        assert_eq!(
            SessionConfig::default().reduced_isolation,
            ReducedIsolation::Refuse
        );
    }

    #[tokio::test]
    async fn a_program_that_is_no_worker_ends_the_start() {
        // `true` ignores its arguments and the channel and exits 0: the handshake finds the
        // channel closed.
        let manager = SessionManager::new(
            program(),
            SessionConfig {
                reduced_isolation: ReducedIsolation::Allow,
                ..SessionConfig::default()
            },
        )
        .expect("the configuration is valid");
        let result = manager.start().await;
        assert!(
            matches!(
                result,
                Err(StartError::WorkerEnded {
                    exit: WorkerExit::Ended
                })
            ),
            "{result:?}"
        );
    }
}
