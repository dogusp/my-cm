//! The worker's life, shared by `my-cm-worker` and the test-only `my-cm-test-worker` (each
//! includes this folder with `#[path]`; it is not part of the library the main process links).
//!
//! The flow is written once. `my-cm-worker` runs it with hooks that are all empty, so
//! the shipped binary contains no misbehaviour at all; `my-cm-test-worker` passes hooks that
//! misbehave at the named points, so the tests prove how the main process handles each.

pub(crate) mod channel;
pub(crate) mod panic;
pub(crate) mod report;
pub(crate) mod session;
pub(crate) mod vault_client;

use std::ffi::OsString;
use std::os::fd::BorrowedFd;
use std::process::ExitCode;

use my_cm_ipc::{Channel, FatalKind, FatalReport, WorkerEndpoint};
use my_cm_sandbox::Policy;
use my_cm_worker::{CHANNEL_FD, Invocation, Role, exit_code};
use rustix::process::{DumpableBehavior, Resource, Rlimit};

/// The points where a test worker misbehaves. Every method does nothing by default.
pub(crate) trait Hooks {
    /// With the channel, before the handshake.
    fn before_handshake(&self, _channel: &Channel) {}
    /// After the handshake, before confinement.
    fn after_handshake(&self, _endpoint: &WorkerEndpoint) {}
    /// After `Ready`, before the runtime starts.
    fn after_ready(&self, _endpoint: &WorkerEndpoint) {}
    /// On each liveness check, before the answer.
    fn on_ping(&self) {}
    /// The vault-client helper: after the handshake, before confinement.
    fn vault_after_handshake(&self, _endpoint: &vault_client::Endpoint) {}
    /// The vault-client helper: after `Ready`, before the runtime starts.
    fn vault_after_ready(&self, _endpoint: &vault_client::Endpoint) {}
}

/// Makes the process non-dumpable with no core dumps: the first thing a worker does, in every
/// role but the portal helper's, before it holds anything (`confine` repeats it and also
/// refuses a traced process).
fn no_dumps() -> rustix::io::Result<()> {
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    no_core_dumps()
}

/// No core dumps (a hard `RLIMIT_CORE` of 0), for the portal helper, which stays dumpable.
fn no_core_dumps() -> rustix::io::Result<()> {
    rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
}

/// The worker's `main`: hygiene first, then the role from the command line, then its life.
pub(crate) fn run(hooks: &impl Hooks) -> ExitCode {
    // The map writer `my_cm_sandbox::confine` starts from this executable for the namespace
    // wall: a fresh program that holds nothing of the worker's and must stay dumpable to write
    // its own ID maps, so it comes before everything else.
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(my_cm_sandbox::MAP_WRITER_ROLE))
    {
        return ExitCode::from(my_cm_sandbox::run_map_writer());
    }
    // The role is read before anything is held: it decides whether the process may stay
    // dumpable. Reading the command line holds nothing; a command line that is not the
    // contract's ends the worker before it touches its channel or speaks on it.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let invocation = Invocation::parse(args);
    // The portal helper must stay dumpable for the portal to accept its calls (it holds no
    // secret, `my_cm_platform::portal`); it only gets no core dumps. Every other role is made
    // non-dumpable.
    let hygiene = match &invocation {
        Ok(Invocation {
            role: Role::Portal, ..
        }) => no_core_dumps(),
        _ => no_dumps(),
    };
    if hygiene.is_err() {
        return ExitCode::from(exit_code::FATAL);
    }
    panic::install();
    let Ok(invocation) = invocation else {
        return ExitCode::from(exit_code::USAGE);
    };
    let Ok(channel) = channel::take() else {
        // Without a channel there is nobody to report to.
        return ExitCode::from(exit_code::USAGE);
    };
    match invocation.role {
        // The broker's resolver helper: its own hardening, request and answer
        // (`my_cm_broker::helper`), on the same descriptor.
        Role::Resolver => my_cm_broker::run_resolver_helper(channel.into_fd()),
        // The portal helper: its own handshake, confinement and protocol
        // (`my_cm_platform::portal`), on the same descriptor.
        Role::Portal => my_cm_platform::portal::run_portal_helper(channel.into_fd()),
        Role::Session => ExitCode::from(session_worker(hooks, invocation, channel)),
        // The vault-client helper: one request to a Vault or OpenBao server
        // (`my_cm_ipc::vault`), confined as a session is.
        Role::VaultClient => ExitCode::from(vault_client::run(hooks, invocation, channel)),
    }
}

/// A session worker's life: handshake, confinement, `Ready`, then the session loop.
fn session_worker(hooks: &impl Hooks, invocation: Invocation, channel: Channel) -> u8 {
    hooks.before_handshake(&channel);
    let endpoint = match WorkerEndpoint::handshake(channel) {
        Ok(endpoint) => endpoint,
        // The main process went away before the handshake ended (it cancelled the start).
        Err(my_cm_ipc::Error::Closed) => return exit_code::SUCCESS,
        // A version mismatch was already answered with this worker's version; anything else
        // cannot be reported on a channel that never came up.
        Err(_) => return exit_code::FATAL,
    };
    panic::report_to(CHANNEL_FD);
    hooks.after_handshake(&endpoint);

    let confined = {
        // SAFETY: descriptor CHANNEL_FD is the channel `endpoint` owns (`channel::take` took
        // that number and `Channel::from_fd` keeps it); the endpoint outlives this borrow and
        // `policy`, both dropped at the end of this block.
        let channel_fd = unsafe { BorrowedFd::borrow_raw(CHANNEL_FD) };
        let mut policy = Policy::new().keep_fd(channel_fd);
        if invocation.allow_reduced_isolation {
            policy = policy.allow_reduced_isolation();
        }
        my_cm_sandbox::confine(&policy)
    };
    let report = match confined {
        Ok(report) => report,
        Err(error) => {
            return report_fatal(&endpoint, FatalKind::SandboxSetup, &error, exit_code::FATAL);
        }
    };
    if let Err(error) = endpoint.ready(report::to_ipc(&report)) {
        panic::stop_reporting();
        return session::exit_after_send_error(&error);
    }
    hooks.after_ready(&endpoint);

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return report_fatal(&endpoint, FatalKind::Internal, &error, exit_code::FATAL);
        }
    };
    runtime.block_on(session::serve(endpoint, hooks))
}

/// Reports a fatal error on the blocking endpoint and returns the exit status to end with.
fn report_fatal(
    endpoint: &WorkerEndpoint,
    kind: FatalKind,
    error: &dyn std::error::Error,
    code: u8,
) -> u8 {
    // Whether the report arrives or not, the worker ends: the main process sees the channel
    // close and the exit status.
    let _ = endpoint.fatal(FatalReport {
        kind,
        detail: report::detail(error),
    });
    panic::stop_reporting();
    code
}
