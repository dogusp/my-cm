//! The portal helper's side: [`run_portal_helper`], the `portal` role of `my-cm-worker`.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use my_cm_ipc::{
    AsyncHelperEndpoint, BoundedString, Channel, FatalKind, FatalReport, HelperEndpoint,
    LandlockStatus, MAX_FATAL_DETAIL_BYTES, NamespaceStatus, SandboxReport,
};
use tokio::task::{AbortHandle, JoinSet};
use zbus::address::transport::{Transport, UnixSocket};

use crate::appearance::{AppearanceError, AppearanceWatch};
use crate::bus::SessionBus;
use crate::portal::calls::{CALL_TIMEOUT, Portals, classify};
use crate::portal::protocol::{
    Answer, Call, CallId, FromHelper, PROTOCOL_VERSION, ToHelper, WireAnswer, WireAppearance,
    WireAppearanceStart, WireFailure,
};
use crate::portal::values::{PortalError, PortalFailure};
use crate::portal::{MAX_CALLS, exit_code};

/// How long the helper waits for the bus to accept it (authentication and `Hello`).
const BUS_TIMEOUT: Duration = Duration::from_secs(5);
/// How long it waits for the portal's registry to answer.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(5);
/// How long it waits for the Settings portal's first answer (the bus may have to start the
/// portal).
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest the helper takes from `Start` to its report, the three waits above together:
/// the main process waits longer ([`ClientTimeouts::ready`](crate::portal::ClientTimeouts)).
pub const HELPER_START_BUDGET: Duration = Duration::from_secs(15);

const _: () = assert!(
    BUS_TIMEOUT.as_secs() + REGISTER_TIMEOUT.as_secs() + SETTINGS_TIMEOUT.as_secs()
        <= HELPER_START_BUDGET.as_secs()
);

/// The most descriptors the helper may have open: standard input, output and error, its
/// channel, the bus socket, the runtime's epoll and eventfd, with room to spare.
const MAX_OPEN_FILES: u64 = 32;

type Endpoint = AsyncHelperEndpoint<ToHelper, FromHelper>;

/// Runs the portal helper on `channel` (its end of a `SOCK_SEQPACKET` pair from the main
/// process) and returns its exit status ([`exit_code`]).
///
/// Call it as soon as the executable knows it is the portal helper, from its only thread,
/// before anything else is read; the process must have been started with an empty environment
/// and only this descriptor besides standard input, output and error. The steps:
///
/// 1. the version handshake, then the session bus address from the main process
///    ([`ToHelper::Start`]): the helper reads no environment variable;
/// 2. while still unconfined: connect to the bus's Unix socket (`unix:path=` or
///    `unix:abstract=`; the first of a `;`-separated list that connects), and note whether
///    my-cm runs in Flatpak or Snap (`/.flatpak-info`, the process's cgroup);
/// 3. confine itself (`my_cm_sandbox::confine`) **staying dumpable**: no namespaces (the portal
///    must see the helper's real root to know whether it is a Flatpak); Landlock where the
///    kernel has it, with no file access and (from ABI 4) no network access; seccomp's base
///    allow-list (no `socket`, `connect`, `open`, `execve`…), which alone covers the network
///    below ABI 4 and, with the process hygiene below, is all there is on a kernel without
///    Landlock (reduced isolation is allowed for the helper); only the channel and the bus
///    socket kept, no core dumps, no file writes;
/// 4. authenticate on the bus, register with the portal as my-cm, read the appearance, and
///    report [`FromHelper::Ready`] with the confinement's facts;
/// 5. serve calls until the main process says to stop, closes the channel, or the bus goes away.
///
/// **No secret ever passes through it**, in either direction: what does is titles, notification
/// text my-cm composed, chosen paths and sign-in links. Being dumpable, it can be traced and its
/// memory read by the programs Yama allows: its ancestors with `ptrace_scope` 1 (the kernel's
/// default when Yama is built in), and **every program of the user** with `ptrace_scope` 0,
/// which some distributions ship. Its inputs are the main process, the portal, and any program
/// of the user on the session bus, which can call it and send it signals; and its bus
/// connection can do whatever the user's can. Its walls are defence in depth: everyone who can
/// reach or trace it is already an unconfined program of the same user (Flatpak applications
/// without full session-bus access, behind `xdg-dbus-proxy`, cannot), which is why
/// `my_cm_core` accepts reduced isolation for it.
pub fn run_portal_helper(channel: OwnedFd) -> ExitCode {
    let channel = match Channel::from_fd(channel) {
        Ok(channel) => channel,
        Err(_) => return ExitCode::from(exit_code::USAGE),
    };
    let endpoint =
        match HelperEndpoint::<ToHelper, FromHelper>::handshake(channel, PROTOCOL_VERSION) {
            Ok(endpoint) => endpoint,
            // The main process ended, or is another build: nothing to report to.
            Err(_) => return ExitCode::from(exit_code::FATAL),
        };
    let bus_address = match endpoint.recv() {
        Ok(ToHelper::Start { bus_address }) => bus_address,
        Ok(other) => {
            return fatal(
                &endpoint,
                FatalKind::Protocol,
                &format!("{} before Start", my_cm_ipc::HelperMessage::name(&other)),
            );
        }
        Err(_) => return ExitCode::from(exit_code::FATAL),
    };

    // Unconfined: the socket, and what the sandbox's view of this process is.
    let stream = match connect_bus(&bus_address) {
        Ok(stream) => stream,
        Err(failure) => return unavailable(&endpoint, failure),
    };
    let sandboxed = ashpd::is_sandboxed();
    // It writes no file; writing one is `SIGXFSZ`. Before confinement, whose seccomp filter
    // refuses `prlimit64`.
    if limit_file_size().is_err() {
        return fatal(
            &endpoint,
            FatalKind::SandboxSetup,
            "RLIMIT_FSIZE could not be set",
        );
    }

    let report = {
        let policy = my_cm_sandbox::Policy::new()
            .without_namespaces()
            .stay_dumpable()
            .allow_reduced_isolation()
            .keep_fd(endpoint.as_fd())
            .keep_fd(stream.as_fd())
            .max_open_files(MAX_OPEN_FILES);
        match my_cm_sandbox::confine(&policy) {
            Ok(report) => report,
            Err(error) => {
                return fatal(&endpoint, FatalKind::SandboxSetup, &error_chain(&error));
            }
        }
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fatal(&endpoint, FatalKind::Internal, &error_chain(&error)),
    };
    runtime.block_on(async move {
        let endpoint = match endpoint.into_async() {
            Ok(endpoint) => Arc::new(endpoint),
            Err(_) => return ExitCode::from(exit_code::FATAL),
        };
        serve(endpoint, stream, sandboxed, sandbox_report(&report)).await
    })
}

/// The confinement facts, as a worker reports them: no namespaces (the policy does without),
/// Landlock at the ABI enforced, seccomp always (confinement fails without it).
fn sandbox_report(report: &my_cm_sandbox::SandboxReport) -> SandboxReport {
    SandboxReport {
        landlock: match report.landlock.as_ref().map(|l| l.enforced_abi) {
            Some(abi) => LandlockStatus::Enforced {
                abi: u8::try_from(abi).unwrap_or(u8::MAX),
            },
            None => LandlockStatus::NotEnforced,
        },
        seccomp: true,
        namespaces: NamespaceStatus::NotUsed,
    }
}

fn limit_file_size() -> io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    setrlimit(
        Resource::Fsize,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}

/// Reports a fatal error and returns the exit status for it.
fn fatal(
    endpoint: &HelperEndpoint<ToHelper, FromHelper>,
    kind: FatalKind,
    detail: &str,
) -> ExitCode {
    let report = FatalReport {
        kind,
        detail: BoundedString::<MAX_FATAL_DETAIL_BYTES>::truncating(detail),
    };
    let _ = endpoint.send(&FromHelper::Fatal { report });
    ExitCode::from(exit_code::FATAL)
}

/// Reports that the bus cannot be reached and returns the exit status for it.
fn unavailable(endpoint: &HelperEndpoint<ToHelper, FromHelper>, failure: PortalError) -> ExitCode {
    let _ = endpoint.send(&FromHelper::Unavailable {
        failure: WireFailure::from(&failure),
    });
    ExitCode::from(exit_code::NO_BUS)
}

/// An error and its sources on one line, for a fatal report (they name steps and system errors).
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Connects to the first Unix socket of a D-Bus address list that accepts the connection.
fn connect_bus(address: &str) -> Result<UnixStream, PortalError> {
    let mut last = PortalError::new(PortalFailure::Missing);
    for one in address.split(';').filter(|one| !one.is_empty()) {
        let Ok(parsed) = one.parse::<zbus::Address>() else {
            last = PortalError::new(PortalFailure::InvalidAnswer);
            continue;
        };
        let Transport::Unix(unix) = parsed.transport() else {
            // TCP and the other transports are not for a session bus on Linux; the helper has
            // no network.
            continue;
        };
        let connected = match unix.path() {
            UnixSocket::File(path) => UnixStream::connect(path),
            UnixSocket::Abstract(name) => {
                use std::os::linux::net::SocketAddrExt;
                use std::os::unix::ffi::OsStrExt;
                std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                    .and_then(|address| UnixStream::connect_addr(&address))
            }
            // Listening addresses, for bus daemons.
            _ => continue,
        };
        match connected {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                last = PortalError::new(match error.kind() {
                    io::ErrorKind::PermissionDenied => PortalFailure::Denied,
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                        PortalFailure::Missing
                    }
                    _ => PortalFailure::Failed,
                });
            }
        }
    }
    Err(last)
}

/// The helper, confined: authenticate, register, read the appearance, report, serve.
async fn serve(
    endpoint: Arc<Endpoint>,
    stream: UnixStream,
    sandboxed: bool,
    sandbox: SandboxReport,
) -> ExitCode {
    let connection = match tokio::time::timeout(
        BUS_TIMEOUT,
        zbus::connection::Builder::unix_stream(stream)
            .method_timeout(CALL_TIMEOUT)
            .build(),
    )
    .await
    {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) => return unavailable_async(&endpoint, classify(&error)).await,
        Err(_elapsed) => {
            return unavailable_async(&endpoint, PortalFailure::TimedOut.into()).await;
        }
    };
    let portals = Arc::new(Portals::new(connection.clone()));
    // Registration comes first: the registry takes it only before any other portal call.
    let registration =
        match tokio::time::timeout(REGISTER_TIMEOUT, portals.register(sandboxed)).await {
            Ok(registration) => registration,
            Err(_elapsed) => Err(PortalFailure::TimedOut.into()),
        };
    let bus = SessionBus::from(connection.clone());
    let mut watch = None;
    let appearance = match AppearanceWatch::start(&bus, SETTINGS_TIMEOUT).await {
        Ok(started) => {
            let known = wire_appearance(&started);
            watch = Some(started);
            WireAppearanceStart::Known(known)
        }
        Err(error) => {
            WireAppearanceStart::Unavailable(WireFailure::from(&appearance_failure(&error)))
        }
    };
    let ready = FromHelper::Ready {
        sandbox,
        registration: registration.map_err(|e| WireFailure::from(&e)),
        appearance,
    };
    if endpoint.send(&ready).await.is_err() {
        return ExitCode::from(exit_code::FATAL);
    }

    // The bus going away ends the helper: this stream ends with the connection.
    let mut bus_gone = match zbus::fdo::DBusProxy::new(&connection).await {
        Ok(proxy) => match proxy
            .receive_name_owner_changed_with_args(&[(0, crate::portal::calls::PORTAL_NAME)])
            .await
        {
            Ok(stream) => stream,
            Err(_) => return ExitCode::from(exit_code::NO_BUS),
        },
        Err(_) => return ExitCode::from(exit_code::NO_BUS),
    };

    let mut calls = Calls::default();
    loop {
        tokio::select! {
            message = endpoint.recv() => {
                let message = match message {
                    Ok(message) => message,
                    // The main process closed its end: done.
                    Err(my_cm_ipc::Error::Closed) => return ExitCode::from(exit_code::SUCCESS),
                    Err(error) => {
                        return fatal_async(&endpoint, FatalKind::Protocol, &error_chain(&error)).await;
                    }
                };
                match message {
                    ToHelper::Ping { nonce } => {
                        if endpoint.send(&FromHelper::Pong { nonce }).await.is_err() {
                            return ExitCode::from(exit_code::FATAL);
                        }
                    }
                    ToHelper::Call { id, call } => {
                        if let Err(why) = calls.start(id, call, &portals) {
                            return fatal_async(&endpoint, FatalKind::Protocol, why).await;
                        }
                    }
                    ToHelper::Cancel { id } => calls.cancel(id),
                    ToHelper::Shutdown => return ExitCode::from(exit_code::SUCCESS),
                    ToHelper::Start { .. } => {
                        return fatal_async(&endpoint, FatalKind::Protocol, "a second Start").await;
                    }
                }
            }
            Some(finished) = calls.next(), if !calls.is_empty() => {
                let (id, answer) = finished;
                if endpoint.send(&FromHelper::Answer { id, answer }).await.is_err() {
                    return ExitCode::from(exit_code::FATAL);
                }
            }
            change = next_change(&mut watch) => {
                match change {
                    Some(appearance) => {
                        let message = FromHelper::AppearanceChanged { appearance };
                        if endpoint.send(&message).await.is_err() {
                            return ExitCode::from(exit_code::FATAL);
                        }
                    }
                    // The bus went away under the watch.
                    None => return ExitCode::from(exit_code::NO_BUS),
                }
            }
            owner = bus_gone.next() => {
                if owner.is_none() {
                    return ExitCode::from(exit_code::NO_BUS);
                }
                // The portal restarted or went away: calls in flight end themselves (they watch
                // the name too, `Portals::request`), and new ones go to its next owner.
            }
        }
    }
}

/// The next appearance change, or never when the appearance is not followed.
async fn next_change(watch: &mut Option<AppearanceWatch>) -> Option<WireAppearance> {
    match watch {
        Some(watch) => {
            watch.next_change().await?;
            Some(wire_appearance(watch))
        }
        None => std::future::pending().await,
    }
}

fn wire_appearance(watch: &AppearanceWatch) -> WireAppearance {
    let appearance = watch.current();
    WireAppearance {
        color_scheme: appearance.color_scheme,
        contrast: appearance.contrast,
        color_scheme_offered: watch.color_scheme_offered(),
        contrast_offered: watch.contrast_offered(),
    }
}

fn appearance_failure(error: &AppearanceError) -> PortalError {
    let failure = match error {
        AppearanceError::PortalMissing { .. } => PortalFailure::Missing,
        AppearanceError::PortalNotStarted { .. } => PortalFailure::NotStarted,
        AppearanceError::TimedOut { .. } => PortalFailure::TimedOut,
        _ => PortalFailure::Failed,
    };
    PortalError::new(failure)
}

async fn fatal_async(endpoint: &Endpoint, kind: FatalKind, detail: &str) -> ExitCode {
    let report = FatalReport {
        kind,
        detail: BoundedString::<MAX_FATAL_DETAIL_BYTES>::truncating(detail),
    };
    let _ = endpoint.send(&FromHelper::Fatal { report }).await;
    ExitCode::from(exit_code::FATAL)
}

async fn unavailable_async(endpoint: &Endpoint, failure: PortalError) -> ExitCode {
    let _ = endpoint
        .send(&FromHelper::Unavailable {
            failure: WireFailure::from(&failure),
        })
        .await;
    ExitCode::from(exit_code::NO_BUS)
}

/// The calls in progress, each a task of its own so that a dialog never holds up the others.
#[derive(Default)]
struct Calls {
    tasks: JoinSet<(CallId, Result<Answer, PortalError>)>,
    /// The call of each task, and the task of each call.
    by_task: HashMap<tokio::task::Id, (CallId, Option<crate::portal::ChooserKind>)>,
    by_call: HashMap<CallId, AbortHandle>,
}

impl Calls {
    fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Starts a call; refuses one the main process could not have sent.
    fn start(
        &mut self,
        id: CallId,
        call: crate::portal::protocol::WireCall,
        portals: &Arc<Portals>,
    ) -> Result<(), &'static str> {
        if self.by_call.contains_key(&id) {
            return Err("a call id that is in use");
        }
        if self.by_call.len() >= MAX_CALLS {
            return Err("more calls than allowed at once");
        }
        let call = Call::from_wire(call).map_err(|_| "a call that does not pass its checks")?;
        let kind = call.expects_files();
        let portals = Arc::clone(portals);
        let handle = self.tasks.spawn(async move {
            let result = match &call {
                Call::ChooseFiles(request) => {
                    portals.choose_files(request).await.map(Answer::Files)
                }
                Call::Notify(notification) => {
                    portals.notify(notification).await.map(|()| Answer::Done)
                }
                Call::Withdraw(key) => portals.withdraw(key).await.map(|()| Answer::Done),
                Call::OpenLink(request) => portals.open_link(request).await.map(|()| Answer::Done),
            };
            (id, result)
        });
        self.by_task.insert(handle.id(), (id, kind));
        self.by_call.insert(id, handle);
        Ok(())
    }

    /// Stops a call; it is answered as cancelled when its task has ended. A call that already
    /// ended is answered already (the cancel crossed the answer).
    fn cancel(&mut self, id: CallId) {
        if let Some(handle) = self.by_call.get(&id) {
            handle.abort();
        }
    }

    /// The next call that ended, and its answer.
    async fn next(&mut self) -> Option<(CallId, WireAnswer)> {
        let finished = self.tasks.join_next_with_id().await?;
        let (task, result) = match finished {
            Ok((task, (_, result))) => (task, result),
            // Aborted (cancelled), or the call's task panicked: no answer of the portal's.
            Err(error) => (
                error.id(),
                Err(PortalError::new(if error.is_cancelled() {
                    PortalFailure::Cancelled
                } else {
                    PortalFailure::Failed
                })),
            ),
        };
        let (id, kind) = self.by_task.remove(&task)?;
        self.by_call.remove(&id);
        // A cancelled file chooser is a dismissed one.
        let result = match (result, kind) {
            (Err(error), Some(_)) if error.failure == PortalFailure::Cancelled => {
                Ok(Answer::Files(None))
            }
            (result, _) => result,
        };
        Some((id, WireAnswer::from_result(&result)))
    }
}
