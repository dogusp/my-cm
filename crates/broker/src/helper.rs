//! Name resolution outside the main process: the resolver helper.
//!
//! The main process parses nothing a server wrote (ARCHITECTURE section 2.1), and a DNS answer is
//! written by a server. `getaddrinfo(3)` parses DNS answers in glibc's resolver (which has had
//! remote code execution bugs, such as CVE-2015-7547 in its `AAAA` handling) and loads the NSS
//! modules `/etc/nsswitch.conf` names into the calling process. So every lookup runs in a
//! short-lived helper process of its own, started from the same executable as the session
//! workers (`my-cm-worker`, its resolver role), which calls [`run_resolver_helper`].
//!
//! # One lookup
//!
//! 1. The main side takes one of [`MAX_CONCURRENT_LOOKUPS`] permits, so a burst of connects
//!    cannot start an unbounded number of processes.
//! 2. It creates a `SOCK_SEQPACKET` socket pair and starts the helper with
//!    `my_cm_sandbox::WorkerCommand`: an absolute program path, a cleared environment (so
//!    `RES_OPTIONS`, `LOCALDOMAIN` and `HOSTALIASES` of the main process never reach it), no
//!    descriptors but `/dev/null` on 0 to 2 and its end of the pair on [`RESOLVER_HELPER_FD`].
//!    It gets no namespaces (its sandbox policy creates none): it needs the host's network to
//!    reach the name server and the local resolver sockets.
//! 3. The main side sends one request (the address family and the validated name); the helper
//!    confines itself as below, reads it, calls `getaddrinfo` for that one family, answers with at
//!    most [`MAX_ADDRESSES_PER_FAMILY`] addresses or an error
//!    code, and exits.
//! 4. The main side decodes the answer with fixed sizes and exact lengths and checks it (the
//!    family asked for, a scope only on link-local addresses); anything else is
//!    [`ResolveFailure::HelperInvalidAnswer`].
//! 5. After the answer the helper gets 100 ms to exit by itself and is reaped; one that does not
//!    exit is killed. Cancelling the lookup (dropping the connect, or its resolve timeout) kills
//!    the helper with `SIGKILL` through its pidfd at once and reaps it in the background: no
//!    lookup outlives the connect that asked for it. Its permit is released only once it is
//!    reaped, so the number of helper processes never exceeds the number of permits.
//!
//! # The wire format
//!
//! Request: one byte, `4` or `6`, then the name's ASCII bytes (1 to 254). Answer: `0`, a count
//! `n` from 1 to 16, then `n` records of 21 bytes (a kind byte `4` or `6`, 16 address bytes, an
//! IPv4 address in the first 4 with the rest zero, and a little-endian `u32` scope id); or `1`
//! (no address of that family); or `2`, a failure code and a little-endian `i32` (`errno` or the
//! `EAI_*` code). Every length is exact. Simple fixed records rather than a serde encoding: two
//! messages, one direction each, nothing to version.
//!
//! # Confinement
//!
//! The helper is a separate address space with nothing worth stealing in it: no vault, no keys,
//! no other session. It starts with a cleared environment and only its channel, and before it
//! reads its request it makes itself non-dumpable (`PR_SET_DUMPABLE` 0, first of all), sets
//! `no_new_privs`, and lowers its limits: no core file (`RLIMIT_CORE` 0), no file written
//! (`RLIMIT_FSIZE` 0), 10 s of CPU time (`RLIMIT_CPU`) and 64 descriptors (`RLIMIT_NOFILE`),
//! or less where the hard limit is already lower. Then it confines itself with
//! `my_cm_sandbox::confine` and the sandbox's name-resolution policy
//! (`Policy::for_name_resolution`, whose documentation lists what it allows), keeping only its
//! channel:
//!
//! - the NSS modules the `hosts:` line of `/etc/nsswitch.conf` names are loaded first, since
//!   mapping new code is forbidden afterwards;
//! - no namespaces (it needs the host's network);
//! - Landlock: the resolver configuration files read-only, the Unix sockets of
//!   systemd-resolved, nscd and Avahi, TCP and UDP to port 53, nothing else;
//! - seccomp: the sockets, socket options and calls glibc's, systemd's and `nss-mdns`'s lookup
//!   paths make, and no `execve`, no new processes, no executable memory.
//!
//! If the kernel cannot wall off the file system and the network (Landlock ABI 4), the helper
//! refuses to run and the lookup fails as [`ResolveFailure::HelperFailed`]: names do not resolve,
//! literal addresses still connect. The executable calls [`run_resolver_helper`] as soon as it
//! knows its role, before it reads anything else.

use std::ffi::OsString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use my_cm_sandbox::{Worker, WorkerExit, WorkerProgram};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::{Family, ResolveFailure};
use crate::resolve::{LookupError, MAX_ADDRESSES_PER_FAMILY, Resolve, getaddrinfo};
use crate::target::{HostName, MAX_NAME_LEN, is_link_scoped};

/// The descriptor number the helper finds its channel on.
pub const RESOLVER_HELPER_FD: RawFd = 3;

/// The most resolver helpers running at once; further lookups wait for one to end (the wait
/// counts against their resolve timeout).
pub const MAX_CONCURRENT_LOOKUPS: usize = 16;

/// How to start the resolver helper: the worker executable, opened and checked once
/// ([`my_cm_sandbox::WorkerProgram`]), and the arguments that select its resolver role. Every
/// helper runs that very file (`execveat` on its descriptor), whatever is at its path later. The
/// executable calls [`run_resolver_helper`] for that role.
#[derive(Debug, Clone)]
pub struct ResolverHelper {
    program: WorkerProgram,
    args: Vec<OsString>,
}

impl ResolverHelper {
    /// The helper is `program`, started with `args` (never a secret: other programs of the user
    /// can read a process's arguments).
    pub fn new<I>(program: WorkerProgram, args: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<OsString>,
    {
        Self {
            program,
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    /// The path the program was opened by (its `argv[0]`).
    pub fn program_path(&self) -> &Path {
        self.program.path()
    }

    /// The arguments it is started with.
    pub fn args(&self) -> &[OsString] {
        &self.args
    }
}

// --- The wire format -------------------------------------------------------------------------

const KIND_V4: u8 = 4;
const KIND_V6: u8 = 6;
const ANSWER_ADDRESSES: u8 = 0;
const ANSWER_NOT_FOUND: u8 = 1;
const ANSWER_FAILED: u8 = 2;
const RECORD_LEN: usize = 21;
/// The longest request: the kind byte and a name with its final dot.
const MAX_REQUEST_LEN: usize = 1 + MAX_NAME_LEN + 1;
/// The longest answer.
const MAX_ANSWER_LEN: usize = 2 + RECORD_LEN * MAX_ADDRESSES_PER_FAMILY;

fn kind(family: Family) -> u8 {
    match family {
        Family::Ipv4 => KIND_V4,
        Family::Ipv6 => KIND_V6,
    }
}

fn encode_request(name: &HostName, family: Family) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + name.as_str().len());
    bytes.push(kind(family));
    bytes.extend_from_slice(name.as_str().as_bytes());
    bytes
}

fn decode_request(bytes: &[u8]) -> Option<(HostName, Family)> {
    let (&first, name) = bytes.split_first()?;
    let family = match first {
        KIND_V4 => Family::Ipv4,
        KIND_V6 => Family::Ipv6,
        _ => return None,
    };
    let name = std::str::from_utf8(name).ok()?;
    Some((HostName::new(name).ok()?, family))
}

fn failure_code(failure: ResolveFailure) -> (u8, i32) {
    match failure {
        ResolveFailure::Temporary => (1, 0),
        ResolveFailure::ServerFailed => (2, 0),
        ResolveFailure::OutOfMemory => (3, 0),
        ResolveFailure::System { errno } => (4, errno),
        ResolveFailure::Other { code } => (5, code),
        // Not produced by `getaddrinfo`; sent as what they are for completeness.
        ResolveFailure::Interrupted
        | ResolveFailure::HelperUnavailable
        | ResolveFailure::HelperFailed
        | ResolveFailure::HelperInvalidAnswer => (6, 0),
    }
}

/// The failure a code and value name; the value must be 0 for the codes that carry none, so an
/// answer has exactly one encoding.
fn failure_from_code(code: u8, value: i32) -> Option<ResolveFailure> {
    Some(match (code, value) {
        (1, 0) => ResolveFailure::Temporary,
        (2, 0) => ResolveFailure::ServerFailed,
        (3, 0) => ResolveFailure::OutOfMemory,
        (4, errno) => ResolveFailure::System { errno },
        (5, code) => ResolveFailure::Other { code },
        (6, 0) => ResolveFailure::HelperFailed,
        _ => return None,
    })
}

pub(crate) fn encode_answer(answer: &Result<Vec<SocketAddr>, LookupError>) -> Vec<u8> {
    match answer {
        Ok(addresses) if !addresses.is_empty() => {
            let addresses = &addresses[..addresses.len().min(MAX_ADDRESSES_PER_FAMILY)];
            let mut bytes = Vec::with_capacity(2 + RECORD_LEN * addresses.len());
            bytes.push(ANSWER_ADDRESSES);
            // At most 16: fits in a byte.
            bytes.push(u8::try_from(addresses.len()).unwrap_or(u8::MAX));
            for address in addresses {
                let (kind, octets, scope) = match address {
                    SocketAddr::V4(v4) => {
                        let mut octets = [0u8; 16];
                        octets[..4].copy_from_slice(&v4.ip().octets());
                        (KIND_V4, octets, 0)
                    }
                    SocketAddr::V6(v6) => (KIND_V6, v6.ip().octets(), v6.scope_id()),
                };
                bytes.push(kind);
                bytes.extend_from_slice(&octets);
                bytes.extend_from_slice(&scope.to_le_bytes());
            }
            bytes
        }
        Ok(_) | Err(LookupError::NotFound) => vec![ANSWER_NOT_FOUND],
        Err(LookupError::Failed(failure)) => {
            let (code, value) = failure_code(*failure);
            let mut bytes = vec![ANSWER_FAILED, code];
            bytes.extend_from_slice(&value.to_le_bytes());
            bytes
        }
    }
}

/// Decodes and checks an answer to a request for `family`; `None` if it is not a valid one.
pub(crate) fn decode_answer(
    bytes: &[u8],
    family: Family,
) -> Option<Result<Vec<SocketAddr>, LookupError>> {
    match bytes {
        [ANSWER_NOT_FOUND] => Some(Err(LookupError::NotFound)),
        [ANSWER_FAILED, code, value @ ..] => {
            let value = i32::from_le_bytes(value.try_into().ok()?);
            Some(Err(LookupError::Failed(failure_from_code(*code, value)?)))
        }
        [ANSWER_ADDRESSES, count, records @ ..] => {
            let count = usize::from(*count);
            if count == 0 || count > MAX_ADDRESSES_PER_FAMILY || records.len() != count * RECORD_LEN
            {
                return None;
            }
            let (records, rest) = records.as_chunks::<RECORD_LEN>();
            if !rest.is_empty() {
                return None;
            }
            records
                .iter()
                .map(|record| decode_record(record, family))
                .collect::<Option<Vec<_>>>()
                .map(Ok)
        }
        _ => None,
    }
}

fn decode_record(record: &[u8; RECORD_LEN], family: Family) -> Option<SocketAddr> {
    let (&record_kind, rest) = record.split_first()?;
    let (octets, scope) = rest.split_at_checked(16)?;
    let octets: [u8; 16] = octets.try_into().ok()?;
    let scope = u32::from_le_bytes(scope.try_into().ok()?);
    if record_kind != kind(family) {
        return None;
    }
    match family {
        Family::Ipv4 => {
            let (ip, zero) = octets.split_at(4);
            if scope != 0 || zero.iter().any(|&b| b != 0) {
                return None;
            }
            let ip = Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, 0)))
        }
        Family::Ipv6 => {
            let ip = Ipv6Addr::from(octets);
            if scope != 0 && !is_link_scoped(ip) {
                return None;
            }
            Some(SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, scope)))
        }
    }
}

// --- The main side ---------------------------------------------------------------------------

/// Resolves through helper processes.
#[derive(Debug, Clone)]
pub(crate) struct HelperResolver {
    helper: Arc<ResolverHelper>,
    permits: Arc<Semaphore>,
}

impl HelperResolver {
    pub(crate) fn new(helper: ResolverHelper) -> Self {
        Self {
            helper: Arc::new(helper),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }
}

impl Resolve for HelperResolver {
    fn lookup(
        &self,
        name: &HostName,
        family: Family,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, LookupError>> + Send + 'static {
        let helper = Arc::clone(&self.helper);
        let permits = Arc::clone(&self.permits);
        let request = encode_request(name, family);
        async move {
            let permit = permits
                .acquire_owned()
                .await
                .map_err(|_| LookupError::Failed(ResolveFailure::Interrupted))?;
            lookup_in_helper(&helper, permit, &request, family)
                .await
                .unwrap_or_else(|failure| Err(LookupError::Failed(failure)))
        }
    }
}

/// How long a helper that has answered (or failed) gets to exit on its own before it is killed.
/// An honest helper exits right after it sends its answer.
const EXIT_GRACE: Duration = Duration::from_millis(100);

/// A running helper with the permit it was started under. The permit is released only once the
/// process is reaped, never before, so at most [`MAX_CONCURRENT_LOOKUPS`] helper processes exist
/// at any moment, the dying and the not yet reaped included.
///
/// [`finish`](Self::finish) ends it after its answer. Dropping it instead (a cancelled lookup)
/// kills the helper with `SIGKILL` and leaves the reaping, and then the permit, to a task on the
/// runtime that waits for the pidfd; where no runtime is left, to a thread.
#[derive(Debug)]
struct Running {
    worker: Option<Worker>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Running {
    fn new(worker: Worker, permit: OwnedSemaphorePermit) -> Self {
        Self {
            worker: Some(worker),
            permit: Some(permit),
        }
    }

    /// Ends the helper after its answer: waits up to [`EXIT_GRACE`] for it to exit and reaps it;
    /// one still running then is killed and reaped later. The exit, when it was reaped here.
    async fn finish(mut self) -> Option<WorkerExit> {
        let mut worker = self.worker.take()?;
        let permit = self.permit.take();
        match tokio::time::timeout(EXIT_GRACE, exited(&mut worker)).await {
            Ok(Ok(exit)) => {
                // Reaped: dropping the handle does nothing more.
                drop(worker);
                drop(permit);
                Some(exit)
            }
            Ok(Err(_)) | Err(_) => {
                kill_and_reap_later(worker, permit);
                None
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            kill_and_reap_later(worker, self.permit.take());
        }
    }
}

/// Waits for the helper to end (its pidfd becomes readable) and reaps it.
async fn exited(worker: &mut Worker) -> io::Result<WorkerExit> {
    if let Some(exit) = worker.try_wait().map_err(io::Error::other)? {
        return Ok(exit);
    }
    let pidfd = worker.pidfd().try_clone_to_owned()?;
    // SAFETY: an `OwnedFd` is a valid open descriptor that stays open, and refers to the same
    // file description, until the `AsyncFd` is dropped; its `as_raw_fd` always returns it.
    let pidfd = unsafe { AsyncFd::register_with_interest(pidfd, Interest::READABLE) }
        .map_err(io::Error::from)?;
    loop {
        let mut ready = pidfd.readable().await?;
        if let Some(exit) = worker.try_wait().map_err(io::Error::other)? {
            return Ok(exit);
        }
        ready.clear_ready();
    }
}

/// Kills the helper and reaps it without blocking the caller, releasing the permit after it.
fn kill_and_reap_later(mut worker: Worker, permit: Option<OwnedSemaphorePermit>) {
    // Killing a helper that already ended is not an error. If the signal cannot be sent at all,
    // the reaping below still waits for the helper to end, holding the permit until it does.
    let _ = worker.kill();
    if let Ok(Some(_)) = worker.try_wait() {
        return;
    }
    let reap_blocking = move |mut worker: Worker, permit: Option<OwnedSemaphorePermit>| {
        let _ = worker.wait();
        drop(permit);
    };
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            // If the runtime is shutting down, the task is dropped unrun and the handle's own
            // drop reaps the process on a thread.
            drop(runtime.spawn(async move {
                if exited(&mut worker).await.is_err() {
                    // The pidfd could not be watched: wait on a blocking thread instead.
                    drop(tokio::task::spawn_blocking(move || {
                        reap_blocking(worker, permit);
                    }));
                } else {
                    drop(permit);
                }
            }));
        }
        Err(_) => {
            // No runtime here (it is gone): a thread of its own waits. If none can be started,
            // the closure is dropped and the handle's own drop does what it can.
            let _ = std::thread::Builder::new()
                .name("my-cm-reap".to_owned())
                .spawn(move || reap_blocking(worker, permit));
        }
    }
}

/// One lookup in one helper. The outer error is the helper's failure; the inner result is the
/// resolver's answer.
async fn lookup_in_helper(
    helper: &ResolverHelper,
    permit: OwnedSemaphorePermit,
    request: &[u8],
    family: Family,
) -> Result<Result<Vec<SocketAddr>, LookupError>, ResolveFailure> {
    let (ours, theirs) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| ResolveFailure::HelperUnavailable)?;
    // The helper reads blocking; the flag belongs to its end's open file description only.
    rustix::io::ioctl_fionbio(&theirs, false).map_err(|_| ResolveFailure::HelperUnavailable)?;

    let mut command = my_cm_sandbox::WorkerCommand::with_program(&helper.program);
    for arg in &helper.args {
        command.arg(arg);
    }
    // Namespaces are a worker's own doing (`my_cm_sandbox::confine`); the helper does not
    // confine itself that way, so it keeps the host's network, which it needs.
    command.fd(RESOLVER_HELPER_FD, theirs);
    // Spawning blocks for as long as starting a process takes, so it runs on a blocking thread,
    // and the permit goes with it: if this future is dropped meanwhile, the `Running` the thread
    // returns is dropped there, which kills the helper and keeps the permit until it is reaped.
    let running = tokio::task::spawn_blocking(move || {
        command.spawn().map(|worker| Running::new(worker, permit))
    })
    .await
    .map_err(|_| ResolveFailure::Interrupted)?
    .map_err(|error| {
        tracing::warn!(%error, "could not start the name resolver helper");
        ResolveFailure::HelperUnavailable
    })?;

    let answer = exchange(ours, request).await;
    // The helper's work is done either way: give it a moment to exit, kill it if it does not.
    let exit = running.finish().await;
    let (buffer, len) = match answer {
        Ok((buffer, len)) if len > 0 => (buffer, len),
        // It closed its end (or sent an empty packet), or the channel failed. How it ended says
        // why (a confinement it could not apply is exit code 3; `None`: it did not end within
        // its grace and was killed). Never the name: logs stay free of what the user connects to.
        failed => {
            tracing::warn!(exit = ?exit, "the name resolver helper ended without an answer");
            return Err(failed.err().unwrap_or(ResolveFailure::HelperFailed));
        }
    };
    let answer = buffer
        .get(..len)
        .ok_or(ResolveFailure::HelperInvalidAnswer)?;
    decode_answer(answer, family).ok_or(ResolveFailure::HelperInvalidAnswer)
}

/// Sends the request and receives one packet of the answer: its first [`MAX_ANSWER_LEN`] bytes
/// and its whole length (`MSG_TRUNC`), so a longer one is told apart and refused. Descriptors
/// the helper may attach are not accepted (no control buffer: the kernel closes them).
async fn exchange(
    ours: OwnedFd,
    request: &[u8],
) -> Result<([u8; MAX_ANSWER_LEN], usize), ResolveFailure> {
    rustix::net::send(&ours, request, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)
        .map_err(|_| ResolveFailure::HelperFailed)?;
    // SAFETY: an `OwnedFd` is a valid open descriptor that stays open, and refers to the same
    // file description, until the `AsyncFd` is dropped; its `as_raw_fd` always returns it.
    let channel =
        unsafe { AsyncFd::register(ours) }.map_err(|_| ResolveFailure::HelperUnavailable)?;
    let mut buffer = [0u8; MAX_ANSWER_LEN];
    loop {
        let mut ready = channel
            .readable()
            .await
            .map_err(|_| ResolveFailure::HelperFailed)?;
        match ready.try_io(|fd| {
            rustix::net::recv(fd.get_ref(), &mut buffer[..], RecvFlags::TRUNC)
                .map(|(_, len)| len)
                .map_err(io::Error::from)
        }) {
            Ok(result) => {
                let len = result.map_err(|_| ResolveFailure::HelperFailed)?;
                return Ok((buffer, len));
            }
            Err(_would_block) => continue,
        }
    }
}

// --- The helper side -------------------------------------------------------------------------

/// The resolver helper's whole life: hardens and confines the process, reads one request from `channel`,
/// resolves it with `getaddrinfo`, answers and returns the exit code. The executable's resolver
/// role calls it with the descriptor [`RESOLVER_HELPER_FD`] and exits with what it returns.
pub fn run_resolver_helper(channel: OwnedFd) -> ExitCode {
    if harden().is_err() || confine(channel.as_fd()).is_err() {
        return ExitCode::from(3);
    }
    let mut request = [0u8; MAX_REQUEST_LEN];
    let len = match rustix::net::recv(&channel, &mut request[..], RecvFlags::TRUNC) {
        Ok((_, len)) => len,
        Err(_) => return ExitCode::from(4),
    };
    let Some((name, family)) = request.get(..len).and_then(decode_request) else {
        return ExitCode::from(2);
    };
    let answer = getaddrinfo(&name, family);
    match rustix::net::send(
        channel.as_fd(),
        &encode_answer(&answer),
        SendFlags::NOSIGNAL,
    ) {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(4),
    }
}

/// The most CPU time a helper may use, in seconds (`RLIMIT_CPU`): a lookup takes milliseconds,
/// a helper made to spin is killed by the kernel (`SIGKILL` at the hard limit).
const HELPER_CPU_SECONDS: u64 = 10;

/// The most descriptors a helper may have open (`RLIMIT_NOFILE`).
const HELPER_MAX_OPEN_FILES: u64 = 64;

/// The hardening the helper can do on its own (module documentation, Confinement). Making the
/// process non-dumpable comes first, before anything else is read or set: from then on no other
/// process of the user can `ptrace` it or read its memory, and it never writes a core file.
fn harden() -> io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, set_dumpable_behavior};
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    rustix::thread::set_no_new_privs(true)?;
    lower_limit(Resource::Core, 0)?;
    // It writes no file; writing one is `SIGXFSZ`.
    lower_limit(Resource::Fsize, 0)?;
    lower_limit(Resource::Cpu, HELPER_CPU_SECONDS)?;
    lower_limit(Resource::Nofile, HELPER_MAX_OPEN_FILES)?;
    Ok(())
}

/// Sets both limits of `resource` to at most `limit`, keeping a hard limit already lower (an
/// unprivileged process may lower its hard limit, never raise it).
fn lower_limit(resource: rustix::process::Resource, limit: u64) -> io::Result<()> {
    use rustix::process::{Rlimit, getrlimit, setrlimit};
    let maximum = getrlimit(resource)
        .maximum
        .map_or(limit, |hard| hard.min(limit));
    setrlimit(
        resource,
        Rlimit {
            current: Some(maximum),
            maximum: Some(maximum),
        },
    )?;
    Ok(())
}

/// Confines the helper with the sandbox's name-resolution policy (module documentation,
/// Confinement), keeping only its channel.
fn confine(channel: std::os::fd::BorrowedFd<'_>) -> Result<(), my_cm_sandbox::Error> {
    let policy = my_cm_sandbox::Policy::new()
        .for_name_resolution()
        .keep_fd(channel)
        .max_open_files(HELPER_MAX_OPEN_FILES);
    my_cm_sandbox::confine(&policy).map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use proptest::prelude::*;

    use super::*;

    fn v6(s: &str) -> SocketAddr {
        SocketAddr::new(s.parse().unwrap(), 0)
    }

    #[test]
    fn requests_round_trip() {
        let name = HostName::new("Server.Example.").unwrap();
        let bytes = encode_request(&name, Family::Ipv6);
        let (decoded, family) = decode_request(&bytes).unwrap();
        assert_eq!(decoded.as_str(), "Server.Example.");
        assert_eq!(family, Family::Ipv6);
        assert!(bytes.len() <= MAX_REQUEST_LEN);
        assert!(decode_request(&[]).is_none());
        assert!(decode_request(&[5, b'a']).is_none());
        assert!(decode_request(&[4]).is_none());
        assert!(decode_request(b"\x04bad name").is_none());
    }

    #[test]
    fn answers_round_trip() {
        let v4: Vec<SocketAddr> = (1..=16)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)), 0))
            .collect();
        let bytes = encode_answer(&Ok(v4.clone()));
        assert_eq!(bytes.len(), MAX_ANSWER_LEN);
        assert_eq!(decode_answer(&bytes, Family::Ipv4), Some(Ok(v4)));

        let link_local = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 0, 0, 2));
        let answer = Ok(vec![v6("2001:db8::1"), link_local]);
        assert_eq!(
            decode_answer(&encode_answer(&answer), Family::Ipv6),
            Some(answer)
        );
        for answer in [
            Err(LookupError::NotFound),
            Err(LookupError::Failed(ResolveFailure::Temporary)),
            Err(LookupError::Failed(ResolveFailure::System { errno: 24 })),
            Err(LookupError::Failed(ResolveFailure::Other { code: -12 })),
        ] {
            assert_eq!(
                decode_answer(&encode_answer(&answer), Family::Ipv4),
                Some(answer)
            );
        }
        // An empty list is sent as "not found".
        assert_eq!(
            decode_answer(&encode_answer(&Ok(vec![])), Family::Ipv4),
            Some(Err(LookupError::NotFound))
        );
    }

    #[test]
    fn answers_that_break_the_rules_are_refused() {
        let v4 = encode_answer(&Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            0,
        )]));
        // The wrong family for the request.
        assert_eq!(decode_answer(&v4, Family::Ipv6), None);
        // A trailing byte, a missing byte, a count that does not match.
        let mut longer = v4.clone();
        longer.push(0);
        assert_eq!(decode_answer(&longer, Family::Ipv4), None);
        assert_eq!(decode_answer(&v4[..v4.len() - 1], Family::Ipv4), None);
        let mut miscounted = v4.clone();
        miscounted[1] = 2;
        assert_eq!(decode_answer(&miscounted, Family::Ipv4), None);
        // Bytes after an IPv4 address, or a scope on it.
        let mut dirty = v4.clone();
        dirty[2 + 1 + 4] = 1;
        assert_eq!(decode_answer(&dirty, Family::Ipv4), None);
        let mut scoped = v4.clone();
        scoped[2 + 17] = 1;
        assert_eq!(decode_answer(&scoped, Family::Ipv4), None);
        // A scope on a global IPv6 address.
        let global = SocketAddr::V6(SocketAddrV6::new("2001:db8::1".parse().unwrap(), 0, 0, 3));
        assert_eq!(
            decode_answer(&encode_answer(&Ok(vec![global])), Family::Ipv6),
            None
        );
        // Zero or 17 records, unknown tags and codes.
        assert_eq!(decode_answer(&[ANSWER_ADDRESSES, 0], Family::Ipv4), None);
        let mut seventeen = vec![ANSWER_ADDRESSES, 17];
        seventeen.extend(std::iter::repeat_n(0, 17 * RECORD_LEN));
        assert_eq!(decode_answer(&seventeen, Family::Ipv4), None);
        assert_eq!(decode_answer(&[9], Family::Ipv4), None);
        assert_eq!(
            decode_answer(&[ANSWER_FAILED, 99, 0, 0, 0, 0], Family::Ipv4),
            None
        );
        assert_eq!(
            decode_answer(&[ANSWER_FAILED, 1, 0, 0, 0], Family::Ipv4),
            None
        );
        // A value on a failure that carries none.
        assert_eq!(
            decode_answer(&[ANSWER_FAILED, 1, 5, 0, 0, 0], Family::Ipv4),
            None
        );
        assert_eq!(decode_answer(&[], Family::Ipv4), None);
    }

    fn start(program: &str, args: &[&str]) -> Worker {
        let mut command = my_cm_sandbox::WorkerCommand::new(program);
        for arg in args {
            command.arg(arg);
        }
        command.spawn().unwrap()
    }

    /// Whether the process `pid` still exists, as a zombie too.
    fn exists(pid: u32) -> bool {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }

    async fn released(permits: &Semaphore) -> bool {
        for _ in 0..200 {
            if permits.available_permits() == 1 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_helper_that_exits_is_reaped_before_its_permit_is_released() {
        let permits = Arc::new(Semaphore::new(1));
        let worker = start("/usr/bin/true", &[]);
        let pid = worker.pid();
        let running = Running::new(worker, Arc::clone(&permits).acquire_owned().await.unwrap());
        assert_eq!(running.finish().await, Some(WorkerExit::Exited(0)));
        // Reaped by `finish` itself: nothing left for a reaper thread.
        assert!(!exists(pid));
        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn a_helper_that_stays_after_its_answer_is_killed_then_reaped() {
        let permits = Arc::new(Semaphore::new(1));
        let worker = start("/usr/bin/sleep", &["60"]);
        let pid = worker.pid();
        let running = Running::new(worker, Arc::clone(&permits).acquire_owned().await.unwrap());
        let started = std::time::Instant::now();
        assert_eq!(running.finish().await, None);
        assert!(started.elapsed() >= EXIT_GRACE);
        assert!(released(&permits).await);
        assert!(!exists(pid));
    }

    #[tokio::test]
    async fn a_cancelled_helper_keeps_its_permit_until_it_is_reaped() {
        let permits = Arc::new(Semaphore::new(1));
        let worker = start("/usr/bin/sleep", &["60"]);
        let pid = worker.pid();
        drop(Running::new(
            worker,
            Arc::clone(&permits).acquire_owned().await.unwrap(),
        ));
        // Killed now, reaped by a task on this runtime, and only then the permit is back.
        assert!(released(&permits).await);
        assert!(!exists(pid));
    }

    #[test]
    fn a_helper_dropped_without_a_runtime_is_reaped_on_a_thread() {
        let permits = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&permits).try_acquire_owned().unwrap();
        let worker = start("/usr/bin/sleep", &["60"]);
        let pid = worker.pid();
        drop(Running::new(worker, permit));
        let mut waited = 0;
        while permits.available_permits() == 0 && waited < 200 {
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        assert_eq!(permits.available_permits(), 1);
        assert!(!exists(pid));
    }

    /// One recorded event: its level and its fields as text.
    type Recorded = (tracing::Level, Vec<(String, String)>);

    /// Records every event.
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<Recorded>>>);

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(Vec<(String, String)>);
            impl tracing::field::Visit for Fields {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push((field.name().to_owned(), format!("{value:?}")));
                }
            }
            let mut fields = Fields(Vec::new());
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), fields.0));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn a_helper_that_ends_without_an_answer_is_logged_with_its_exit() {
        // `true` exits at once without reading or answering.
        let program = WorkerProgram::open("/usr/bin/true").unwrap();
        let resolver = HelperResolver::new(ResolverHelper::new(program, ["--resolver"]));
        let name = HostName::new("private-host.example").unwrap();
        let capture = Capture::default();
        let result = tracing::subscriber::with_default(capture.clone(), || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(resolver.lookup(&name, Family::Ipv4))
        });
        assert_eq!(
            result,
            Err(LookupError::Failed(ResolveFailure::HelperFailed))
        );
        let events = capture.0.lock().unwrap();
        let warnings: Vec<&Vec<(String, String)>> = events
            .iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .map(|(_, fields)| fields)
            .collect();
        assert_eq!(
            warnings,
            vec![&vec![
                (
                    "message".to_owned(),
                    "the name resolver helper ended without an answer".to_owned()
                ),
                ("exit".to_owned(), "Some(Exited(0))".to_owned()),
            ]]
        );
        // No event names what was looked up.
        assert!(
            events
                .iter()
                .flat_map(|(_, fields)| fields)
                .all(|(_, value)| !value.contains("private-host")),
            "{events:?}"
        );
    }

    #[test]
    fn the_helper_keeps_its_program_and_arguments() {
        let program = WorkerProgram::open("/usr/bin/true").unwrap();
        let helper = ResolverHelper::new(program, ["--resolver", "x"]);
        assert_eq!(helper.program_path(), Path::new("/usr/bin/true"));
        assert_eq!(helper.args(), ["--resolver", "x"].map(OsString::from));
    }

    /// Set in the child that `the_helper_hardens_itself` starts.
    const HARDEN_CHILD: &str = "MY_CM_BROKER_TEST_HARDEN_CHILD";

    #[test]
    fn the_helper_hardens_itself() {
        // `harden` changes the whole process, so it runs in a child: this test binary again,
        // running only `harden_in_a_child`. Started with `WorkerCommand` like the helpers, not
        // `std::process::Command`: glibc's `posix_spawn` holds its abort lock while it clones,
        // and a `clone3` child copied in that moment by another test would inherit it held.
        use std::io::Read;
        let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let mut command = my_cm_sandbox::WorkerCommand::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg("helper::tests::harden_in_a_child")
            .arg("--test-threads=1")
            .arg("--nocapture")
            .env(HARDEN_CHILD, "1")
            .fd(1, write.try_clone().unwrap())
            .fd(2, write);
        let mut worker = command.spawn().unwrap();
        let mut output = String::new();
        std::fs::File::from(read)
            .read_to_string(&mut output)
            .unwrap();
        assert_eq!(worker.wait().unwrap(), WorkerExit::Exited(0), "{output}");
        assert!(output.contains("1 passed"), "{output}");
    }

    #[test]
    fn harden_in_a_child() {
        use rustix::process::{DumpableBehavior, Resource, getrlimit};
        if std::env::var_os(HARDEN_CHILD).is_none() {
            return;
        }
        let hard_nofile = getrlimit(Resource::Nofile).maximum;
        harden().unwrap();
        // PR_GET_DUMPABLE: 0 once it is not dumpable.
        // SAFETY: prctl(PR_GET_DUMPABLE) takes no pointer and only returns a value.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) };
        assert_eq!(dumpable, DumpableBehavior::NotDumpable as i32);
        assert_eq!(rustix::thread::no_new_privs(), Ok(true));
        for (resource, limit) in [
            (Resource::Core, 0),
            (Resource::Fsize, 0),
            (Resource::Cpu, HELPER_CPU_SECONDS),
        ] {
            let now = getrlimit(resource);
            assert_eq!((now.current, now.maximum), (Some(limit), Some(limit)));
        }
        let expected = hard_nofile.map_or(HELPER_MAX_OPEN_FILES, |h| h.min(HELPER_MAX_OPEN_FILES));
        let nofile = getrlimit(Resource::Nofile);
        assert_eq!(
            (nofile.current, nofile.maximum),
            (Some(expected), Some(expected))
        );
        // Lowering again below a hard limit already lower keeps the lower one.
        lower_limit(Resource::Nofile, 1000).unwrap();
        assert_eq!(getrlimit(Resource::Nofile).maximum, Some(expected));
    }

    proptest! {
        #[test]
        fn decoding_never_panics_and_bounds_what_it_accepts(
            bytes in proptest::collection::vec(any::<u8>(), 0..400),
            ipv6 in any::<bool>(),
        ) {
            let family = if ipv6 { Family::Ipv6 } else { Family::Ipv4 };
            let decoded = decode_answer(&bytes, family);
            // Every accepted answer has exactly one encoding.
            if let Some(answer) = &decoded {
                prop_assert_eq!(&encode_answer(answer), &bytes);
            }
            if let Some(Ok(addresses)) = decoded {
                prop_assert!(!addresses.is_empty());
                prop_assert!(addresses.len() <= MAX_ADDRESSES_PER_FAMILY);
                for address in addresses {
                    prop_assert_eq!(Family::of(&address), family);
                    prop_assert_eq!(address.port(), 0);
                }
            }
            let _ = decode_request(&bytes);
        }
    }
}
