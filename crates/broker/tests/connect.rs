//! The broker against real sockets and real resolver helper processes on this computer:
//! listeners on the loopback addresses, a port nothing listens on, a listener that never
//! completes a handshake, `localhost` through the system resolver (the one name looked up for
//! real: /etc/hosts or nss-myhostname answer it, RFC 6761 section 6.3), and scripted and hostile
//! resolver helpers. Nothing here leaves the machine or asks a name server.
//!
//! Harness-less: the binary is also the resolver helper the broker starts (`common`).

#![allow(clippy::print_stderr, reason = "a harness-less test reports on stderr")]

mod common;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use common::{TestResult, block_on, children_after_grace, helper};
use my_cm_broker::{
    AttemptFailure, Broker, BrokerConfig, ConnectError, Connection, GaveUp, Host, Port,
    ResolveFailure, SessionId, Target,
};
use rustix::fs::OFlags;
use rustix::io::FdFlags;
use rustix::net::sockopt;

const SCENARIOS: &[common::Scenario] = &[
    ("connects_to_an_ipv4_literal", connects_to_an_ipv4_literal),
    (
        "connects_to_an_ipv6_literal_bracketed_and_zoned",
        connects_to_an_ipv6_literal_bracketed_and_zoned,
    ),
    (
        "a_zone_naming_a_missing_interface_is_a_typed_error",
        a_zone_naming_a_missing_interface_is_a_typed_error,
    ),
    (
        "localhost_by_name_through_the_helper_falls_back_across_families",
        localhost_by_name_through_the_helper_falls_back_across_families,
    ),
    (
        "a_port_with_nothing_listening_is_refused",
        a_port_with_nothing_listening_is_refused,
    ),
    (
        "a_host_that_never_answers_ends_with_its_attempt_timeout",
        a_host_that_never_answers_ends_with_its_attempt_timeout,
    ),
    (
        "a_host_that_never_answers_ends_with_the_connect_timeout",
        a_host_that_never_answers_ends_with_the_connect_timeout,
    ),
    (
        "a_name_the_resolver_does_not_know_is_not_found",
        a_name_the_resolver_does_not_know_is_not_found,
    ),
    (
        "dropping_the_open_future_closes_the_pending_socket",
        dropping_the_open_future_closes_the_pending_socket,
    ),
    (
        "a_helper_that_cannot_start_is_a_typed_error",
        a_helper_that_cannot_start_is_a_typed_error,
    ),
    (
        "the_helper_program_is_pinned_when_opened",
        the_helper_program_is_pinned_when_opened,
    ),
    (
        "hostile_helper_answers_are_refused",
        hostile_helper_answers_are_refused,
    ),
    (
        "a_helper_that_never_answers_is_killed_at_the_resolve_timeout",
        a_helper_that_never_answers_is_killed_at_the_resolve_timeout,
    ),
    (
        "hostile_helper_deliveries_are_survived",
        hostile_helper_deliveries_are_survived,
    ),
    (
        "helper_processes_never_exceed_the_permits",
        helper_processes_never_exceed_the_permits,
    ),
    (
        "honest_lookups_are_reaped_without_reaper_threads",
        honest_lookups_are_reaped_without_reaper_threads,
    ),
    (
        "a_literal_is_checked_whatever_it_came_from",
        a_literal_is_checked_whatever_it_came_from,
    ),
    (
        "ports_and_hosts_are_validated_before_connecting",
        ports_and_hosts_are_validated_before_connecting,
    ),
    (
        "fixed_addresses_connect_without_any_lookup",
        fixed_addresses_connect_without_any_lookup,
    ),
    ("resolver_helper_cost", resolver_helper_cost),
];

fn main() -> ExitCode {
    common::main("connect", SCENARIOS)
}

fn ensure(condition: bool, what: impl std::fmt::Display) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(what.to_string().into())
    }
}

fn broker() -> Result<Broker, Box<dyn std::error::Error>> {
    Ok(Broker::new(BrokerConfig::default(), helper("honest")?)?)
}

fn broker_with(
    role: &str,
    edit: impl FnOnce(&mut BrokerConfig),
) -> Result<Broker, Box<dyn std::error::Error>> {
    let mut config = BrokerConfig::default();
    edit(&mut config);
    Ok(Broker::new(config, helper(role)?)?)
}

fn unreachable(
    result: Result<Connection, ConnectError>,
) -> Result<my_cm_broker::Unreachable, Box<dyn std::error::Error>> {
    match result {
        Err(ConnectError::Unreachable(u)) => Ok(*u),
        other => Err(format!("expected Unreachable, got {other:?}").into()),
    }
}

/// A port on `ip` where nothing listens: bound, then closed.
fn closed_port(ip: IpAddr) -> std::io::Result<u16> {
    let listener = TcpListener::bind((ip, 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

/// Checks everything the broker promises about the socket it hands out, and that it really is
/// connected to `listener`.
fn check_handed_out_socket(connection: Connection, listener: &TcpListener) -> TestResult {
    let socket = connection.socket();
    let fd = socket.as_fd();
    ensure(
        rustix::io::fcntl_getfd(fd)?.contains(FdFlags::CLOEXEC),
        "close-on-exec",
    )?;
    ensure(
        !rustix::fs::fcntl_getfl(fd)?.contains(OFlags::NONBLOCK),
        "blocking",
    )?;
    ensure(sockopt::tcp_nodelay(fd)?, "TCP_NODELAY")?;
    ensure(sockopt::socket_keepalive(fd)?, "SO_KEEPALIVE")?;
    ensure(
        sockopt::tcp_keepidle(fd)? == Duration::from_secs(60),
        "TCP_KEEPIDLE",
    )?;
    ensure(
        sockopt::tcp_keepintvl(fd)? == Duration::from_secs(15),
        "TCP_KEEPINTVL",
    )?;
    ensure(sockopt::tcp_keepcnt(fd)? == 4, "TCP_KEEPCNT")?;
    ensure(
        sockopt::tcp_user_timeout(fd)? == 120_000,
        "TCP_USER_TIMEOUT",
    )?;
    ensure(!sockopt::socket_acceptconn(fd)?, "not listening")?;
    if connection.peer().is_ipv6() {
        ensure(sockopt::ipv6_v6only(fd)?, "IPV6_V6ONLY")?;
    }
    // Address and port: the kernel keeps a scope id only for link-local addresses, so `::1%lo`
    // reads back as `::1`.
    let kernel_peer = rustix::net::getpeername(fd)?
        .map(SocketAddr::try_from)
        .transpose()?
        .ok_or("no peer")?;
    ensure(
        (kernel_peer.ip(), kernel_peer.port())
            == (connection.peer().ip(), connection.peer().port()),
        format!("peer {kernel_peer} != {}", connection.peer()),
    )?;
    // Data flows: the listener's side writes, a copy of the descriptor (as the worker would
    // hold it) reads.
    let (mut accepted, _) = listener.accept()?;
    accepted.write_all(b"hello")?;
    let mut stream = TcpStream::from(rustix::io::dup(fd)?);
    drop(connection);
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf)?;
    ensure(&buf == b"hello", "data")
}

fn connects_to_an_ipv4_literal() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("127.0.0.1", port)?;
    let connection = block_on(broker()?.open(SessionId(1), &target))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        "peer",
    )?;
    ensure(
        connection.failed_attempts().is_empty(),
        "no failed attempts",
    )?;
    ensure(connection.resolved_after().is_none(), "no resolution")?;
    check_handed_out_socket(connection, &listener)
}

fn connects_to_an_ipv6_literal_bracketed_and_zoned() -> TestResult {
    let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("[::1]", port)?;
    let connection = block_on(broker()?.open(SessionId(2), &target))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        "peer",
    )?;
    check_handed_out_socket(connection, &listener)?;

    // A zone naming the loopback interface is looked up and accepted.
    let target = Target::parse("::1%lo", port)?;
    let connection = block_on(broker()?.open(SessionId(2), &target))??;
    check_handed_out_socket(connection, &listener)
}

fn a_zone_naming_a_missing_interface_is_a_typed_error() -> TestResult {
    let target = Target::parse("fe80::1%nosuchif0", 22)?;
    match block_on(broker()?.open(SessionId(3), &target))? {
        Err(ConnectError::UnknownInterface { name }) => {
            ensure(name.as_str() == "nosuchif0", "name")
        }
        other => Err(format!("{other:?}").into()),
    }
}

fn localhost_by_name_through_the_helper_falls_back_across_families() -> TestResult {
    // Only IPv4 listens. If localhost also resolves to ::1 (it does on most systems), that
    // attempt is refused and IPv4 is tried. Both lookups ran in resolver helpers.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("localhost", port)?;
    let connection = block_on(broker()?.open(SessionId(4), &target))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        "peer",
    )?;
    ensure(connection.resolved_after().is_some(), "resolved")?;
    for attempt in connection.failed_attempts() {
        ensure(
            attempt.address.ip() == IpAddr::V6(Ipv6Addr::LOCALHOST)
                && attempt.failure == AttemptFailure::Refused,
            format!("{attempt:?}"),
        )?;
    }
    check_handed_out_socket(connection, &listener)?;
    let left = children_after_grace()?;
    ensure(
        left.is_empty(),
        format!("resolver helpers left running: {left:?}"),
    )
}

fn a_port_with_nothing_listening_is_refused() -> TestResult {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let port = closed_port(ip)?;
        let target = Target::new(Host::from_ip(ip)?, Port::new(port)?);
        let u = unreachable(block_on(broker()?.open(SessionId(5), &target))?)?;
        ensure(u.gave_up == GaveUp::AllFailed, "all failed")?;
        ensure(
            u.common_failure() == Some(AttemptFailure::Refused),
            format!("{u}"),
        )?;
        ensure(u.attempts.len() == 1, "one attempt")?;
        ensure(
            u.attempts[0].address == SocketAddr::new(ip, port),
            "address",
        )?;
    }
    Ok(())
}

/// A listener whose accept queue is full: Linux drops further SYNs without an answer
/// (`tcp_conn_request`, `sk_acceptq_is_full`), so a connect to it hangs as to a black hole,
/// deterministically and without leaving the machine.
fn black_hole()
-> Result<(SocketAddr, Vec<TcpStream>, std::os::fd::OwnedFd), Box<dyn std::error::Error>> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let listener = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::bind(&listener, &SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    rustix::net::listen(&listener, 0)?;
    let addr = SocketAddr::try_from(rustix::net::getsockname(&listener)?)?;
    // Fill the queue: connects complete until it is full; the first that does not is the proof.
    let mut fillers = Vec::new();
    for _ in 0..16 {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(stream) => fillers.push(stream),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                return Ok((addr, fillers, listener));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err("the accept queue never filled".into())
}

fn a_host_that_never_answers_ends_with_its_attempt_timeout() -> TestResult {
    let (addr, _fillers, _listener) = black_hole()?;
    let broker = broker_with("honest", |c| {
        c.timeouts.connect = Duration::from_secs(30);
        c.timeouts.attempt = Duration::from_millis(400);
    })?;
    let target = Target::parse("127.0.0.1", addr.port())?;
    let u = unreachable(block_on(broker.open(SessionId(6), &target))?)?;
    ensure(
        u.common_failure() == Some(AttemptFailure::TimedOut),
        format!("{u}"),
    )?;
    ensure(u.attempts.len() == 1, "one attempt")?;
    ensure(u.attempts[0].lasted >= Duration::from_millis(400), "lasted")?;
    // Ended by the attempt's own timeout, long before the 30 s of the connect.
    ensure(
        u.gave_up == GaveUp::AllFailed,
        "the attempt timeout ended it",
    )?;
    ensure(
        u.elapsed < Duration::from_secs(20),
        format!("{:?}", u.elapsed),
    )
}

fn a_host_that_never_answers_ends_with_the_connect_timeout() -> TestResult {
    let (addr, _fillers, _listener) = black_hole()?;
    let broker = broker_with("honest", |c| {
        c.timeouts.connect = Duration::from_millis(500);
        c.timeouts.attempt = Duration::from_millis(500);
    })?;
    let target = Target::parse("127.0.0.1", addr.port())?;
    let u = unreachable(block_on(broker.open(SessionId(7), &target))?)?;
    ensure(
        u.common_failure() == Some(AttemptFailure::TimedOut),
        format!("{u}"),
    )?;
    ensure(
        u.elapsed >= Duration::from_millis(500),
        format!("{:?}", u.elapsed),
    )?;
    // A wide margin: on a loaded machine timers fire late, never early.
    ensure(
        u.elapsed < Duration::from_secs(10),
        format!("{:?}", u.elapsed),
    )
}

fn a_name_the_resolver_does_not_know_is_not_found() -> TestResult {
    // The helper answers "no address" for both families, as for a name server's NXDOMAIN.
    let target = Target::parse("no-such-host.invalid.", 22)?;
    match block_on(broker_with("not-found", |_| {})?.open(SessionId(9), &target))? {
        Err(ConnectError::NameNotFound { host, .. }) => {
            ensure(host.as_str() == "no-such-host.invalid.", "host")
        }
        other => Err(format!("{other:?}").into()),
    }
}

/// How many IPv4 sockets of this machine are connecting (`SYN_SENT`) to `port` on any address.
fn syn_sent_to(port: u16) -> std::io::Result<usize> {
    let suffix = format!(":{port:04X}");
    Ok(std::fs::read_to_string("/proc/net/tcp")?
        .lines()
        .skip(1)
        .filter(|line| {
            let mut fields = line.split_whitespace();
            let remote = fields.nth(2).unwrap_or("");
            let state = fields.next().unwrap_or("");
            remote.ends_with(&suffix) && state == "02"
        })
        .count())
}

fn dropping_the_open_future_closes_the_pending_socket() -> TestResult {
    let (addr, _fillers, _listener) = black_hole()?;
    let target = Target::parse("127.0.0.1", addr.port())?;
    let broker = broker()?;
    block_on(async {
        let mut open = Box::pin(broker.open(SessionId(10), &target));
        // While the future lives, its attempt is in the kernel's table as SYN_SENT; after the
        // drop it is gone.
        ensure(
            tokio::time::timeout(Duration::from_millis(300), &mut open)
                .await
                .is_err(),
            "still connecting",
        )?;
        ensure(syn_sent_to(addr.port())? == 1, "the attempt is connecting")?;
        drop(open);
        ensure(
            syn_sent_to(addr.port())? == 0,
            "a SYN_SENT socket to the black hole survived the drop",
        )
    })?
}

/// A private folder of this test run for programs it writes, inside Cargo's target folder (whose
/// folders the worker program checks accept: not writable by group or others).
fn private_folder(name: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    use std::os::unix::fs::DirBuilderExt;
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("broker-{name}-{}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&folder)?;
    Ok(folder)
}

/// Writes `bytes` as the file `path` with `mode`.
fn write_file(path: &std::path::Path, bytes: &[u8], mode: u32) -> TestResult {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?
        .write_all(bytes)?;
    Ok(())
}

/// `localhost` of a Vault address: both loopback addresses, raced, with no lookup. The broker's
/// resolver helper cannot even start, so any lookup would fail the connect.
fn fixed_addresses_connect_without_any_lookup() -> TestResult {
    let folder = private_folder("fixed-addresses")?;
    let program = folder.join("not-a-program");
    write_file(&program, b"not a program", 0o600)?;
    let broker = Broker::new(
        BrokerConfig::default(),
        common::helper_from(&program, "honest")?,
    )?;
    std::fs::remove_dir_all(&folder)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("localhost", port)?;
    let addresses = [
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
    ];
    let connection = block_on(broker.open_addresses(SessionId(30), &target, &addresses))??;
    ensure(connection.peer() == addresses[0], "peer")?;
    ensure(connection.resolved_after().is_none(), "no resolution")?;
    // ::1 is tried first (RFC 8305) and refused, as nothing listens there.
    for attempt in connection.failed_attempts() {
        ensure(
            attempt.address == addresses[1] && attempt.failure == AttemptFailure::Refused,
            format!("{attempt:?}"),
        )?;
    }
    check_handed_out_socket(connection, &listener)?;

    // Every address is checked as a resolved one is: an address that is not a host's is never
    // tried, and an empty list connects nowhere.
    let unreachable_list = unreachable(block_on(broker.open_addresses(
        SessionId(30),
        &target,
        &[SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))],
    ))?)?;
    ensure(
        unreachable_list.common_failure() == Some(AttemptFailure::NotAHostAddress),
        "unspecified address refused",
    )?;
    let empty = unreachable(block_on(broker.open_addresses(
        SessionId(30),
        &target,
        &[],
    ))?)?;
    ensure(empty.tried().next().is_none(), "nothing tried")
}

fn a_helper_that_cannot_start_is_a_typed_error() -> TestResult {
    // A file the checks accept but the kernel will not execute (no execute permission).
    let folder = private_folder("unstartable")?;
    let program = folder.join("not-a-program");
    write_file(&program, b"not a program", 0o600)?;
    let broker = Broker::new(
        BrokerConfig::default(),
        common::helper_from(&program, "honest")?,
    )?;
    let target = Target::parse("localhost", 22)?;
    let result = block_on(broker.open(SessionId(11), &target));
    std::fs::remove_dir_all(&folder)?;
    match result? {
        Err(ConnectError::ResolverFailed {
            failure: ResolveFailure::HelperUnavailable,
            ..
        }) => Ok(()),
        other => Err(format!("{other:?}").into()),
    }
}

/// The helper runs the file that was opened and checked, not whatever is at its path later: a
/// copy of this binary is opened, then replaced at its path by a file that cannot run, and the
/// lookups still run the copy (its `not-found` role answers).
fn the_helper_program_is_pinned_when_opened() -> TestResult {
    let folder = private_folder("pinned")?;
    let program = folder.join("helper");
    // Copied by `cp`, in a process of its own: a copy written here would hold a writable
    // descriptor that a child forked by another test inherits until its `exec`, and starting
    // the copy meanwhile fails with "Text file busy" (`ETXTBSY`).
    let status = std::process::Command::new("cp")
        .arg("--")
        .arg(std::env::current_exe()?)
        .arg(&program)
        .status()?;
    ensure(status.success(), format!("copying the helper: {status}"))?;
    let helper = common::helper_from(&program, "not-found")?;
    ensure(helper.program_path() == program, "program path")?;
    ensure(
        helper.args() == ["--resolver-helper", "not-found"].map(std::ffi::OsString::from),
        format!("{:?}", helper.args()),
    )?;
    std::fs::remove_file(&program)?;
    write_file(&program, b"not a program", 0o600)?;
    let broker = Broker::new(BrokerConfig::default(), helper)?;
    let target = Target::parse("server.example", 22)?;
    let result = block_on(broker.open(SessionId(17), &target));
    std::fs::remove_dir_all(&folder)?;
    match result? {
        Err(ConnectError::NameNotFound { .. }) => Ok(()),
        other => Err(format!("{other:?}").into()),
    }
}

fn hostile_helper_answers_are_refused() -> TestResult {
    let target = Target::parse("server.example", 22)?;
    for (role, expected) in [
        ("garbage", ResolveFailure::HelperInvalidAnswer),
        ("wrong-family", ResolveFailure::HelperInvalidAnswer),
        ("silent-exit", ResolveFailure::HelperFailed),
    ] {
        match block_on(broker_with(role, |_| {})?.open(SessionId(12), &target))? {
            Err(ConnectError::ResolverFailed { failure, .. }) if failure == expected => {}
            other => return Err(format!("{role}: {other:?}").into()),
        }
    }
    let left = children_after_grace()?;
    ensure(
        left.is_empty(),
        format!("hostile helpers left running: {left:?}"),
    )
}

fn a_helper_that_never_answers_is_killed_at_the_resolve_timeout() -> TestResult {
    let broker = broker_with("hang", |c| {
        c.timeouts.resolve = Duration::from_millis(500);
        c.timeouts.resolution_delay = Duration::from_millis(50);
    })?;
    let target = Target::parse("server.example", 22)?;
    let started = Instant::now();
    match block_on(broker.open(SessionId(13), &target))? {
        Err(ConnectError::ResolveTimedOut { waited, .. }) => {
            ensure(waited >= Duration::from_millis(500), format!("{waited:?}"))?;
        }
        other => return Err(format!("{other:?}").into()),
    }
    ensure(
        started.elapsed() < Duration::from_secs(10),
        "returned in time",
    )?;
    // Both helpers were killed with the lookup.
    let left = children_after_grace()?;
    ensure(left.is_empty(), format!("helpers still running: {left:?}"))
}

/// Helpers that deliver their answer in hostile ways: the main side reads one packet of a fixed
/// size, accepts no descriptor, and kills what stays.
fn hostile_helper_deliveries_are_survived() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("server.example", port)?;
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    for (role, expected) in [
        // The first answer, 127.0.0.1; the second (127.0.0.2) is never read.
        ("twice", Ok(loopback)),
        ("answer-then-hang", Ok(loopback)),
        ("fdpass", Ok(loopback)),
        ("huge", Err(ResolveFailure::HelperInvalidAnswer)),
        ("empty", Err(ResolveFailure::HelperFailed)),
        ("flood", Err(ResolveFailure::HelperInvalidAnswer)),
    ] {
        let fds_before = common::open_fds()?;
        let broker = broker_with(role, |c| c.timeouts.resolve = Duration::from_secs(5))?;
        let started = Instant::now();
        let result = block_on(broker.open(SessionId(14), &target))?;
        let elapsed = started.elapsed();
        match (&result, expected) {
            (Ok(connection), Ok(peer)) => {
                ensure(
                    connection.peer() == peer,
                    format!("{role}: {}", connection.peer()),
                )?;
            }
            // The A lookup failed this way; the AAAA one too, or it answered "no address".
            (Err(ConnectError::ResolverFailed { failure, .. }), Err(expected)) => {
                ensure(*failure == expected, format!("{role}: {failure:?}"))?;
            }
            (other, _) => return Err(format!("{role}: {other:?}").into()),
        }
        drop(result);
        drop(broker);
        while listener.accept().is_ok() {}
        // A helper that stays is given its grace, not the resolve timeout.
        ensure(
            elapsed < Duration::from_secs(2),
            format!("{role}: took {elapsed:?}"),
        )?;
        let left = children_after_grace()?;
        ensure(left.is_empty(), format!("{role}: helpers left: {left:?}"))?;
        let fds_after = common::open_fds()?;
        ensure(
            fds_after <= fds_before,
            format!("{role}: {fds_before} descriptors before, {fds_after} after"),
        )?;
    }
    Ok(())
}

/// Many opens at once, started a little apart, with helpers that never answer: as resolve
/// timeouts end and new lookups take the permits, the helper processes alive at any moment
/// (killed but not yet reaped included) never exceed the permits.
fn helper_processes_never_exceed_the_permits() -> TestResult {
    let broker = broker_with("hang", |c| {
        c.timeouts.resolve = Duration::from_millis(600);
        c.timeouts.resolution_delay = Duration::from_millis(50);
    })?;
    let target = Target::parse("server.example", 22)?;
    let most = block_on(async {
        let mut opens = tokio::task::JoinSet::new();
        for i in 0..40u64 {
            let broker = broker.clone();
            let target = target.clone();
            opens.spawn(async move {
                tokio::time::sleep(Duration::from_millis(i * 25)).await;
                broker.open(SessionId(100 + i), &target).await.is_err()
            });
        }
        let mut most = 0;
        while !opens.is_empty() {
            most = most.max(common::children()?.len());
            tokio::time::sleep(Duration::from_millis(2)).await;
            while let Some(done) = opens.try_join_next() {
                ensure(done?, "an open with a silent helper failed")?;
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(most)
    })??;
    eprintln!("helper_processes_never_exceed_the_permits: at most {most} helpers at once");
    ensure(
        most <= my_cm_broker::MAX_CONCURRENT_LOOKUPS,
        format!("{most} helper processes at once"),
    )?;
    // The permits were all in use, or the bound was never tested.
    ensure(
        most == my_cm_broker::MAX_CONCURRENT_LOOKUPS,
        format!("only {most} helpers at once"),
    )?;
    let left = children_after_grace()?;
    ensure(left.is_empty(), format!("helpers left: {left:?}"))
}

/// The names of this process's threads, now.
fn thread_names() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .map(|tasks| {
            tasks
                .filter_map(Result::ok)
                .filter_map(|task| std::fs::read_to_string(task.path().join("comm")).ok())
                .map(|name| name.trim_end().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// A helper that answers and exits is reaped by the lookup itself: no thread is started to
/// collect it (`my-cm-reap`, the sandbox's fallback for a process that does not end in time).
fn honest_lookups_are_reaped_without_reaper_threads() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let target = Target::parse("localhost", listener.local_addr()?.port())?;
    let broker = broker()?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let stop = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut samples = 0u64;
            let mut seen = 0u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                samples += 1;
                if thread_names().iter().any(|name| name == "my-cm-reap") {
                    seen += 1;
                }
            }
            (samples, seen)
        })
    };
    let opens = 50;
    let outcome = block_on(async {
        for _ in 0..opens {
            broker.open(SessionId(15), &target).await?;
            while listener.accept().is_ok() {}
        }
        // A lookup the race no longer needed was cancelled and is reaped by a task; let those
        // finish before the runtime goes.
        for _ in 0..100 {
            if common::children()?.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (samples, seen) = sampler.join().map_err(|_| "the sampler panicked")?;
    outcome?;
    eprintln!(
        "honest_lookups_are_reaped_without_reaper_threads: {opens} opens, {samples} samples of the thread list"
    );
    ensure(
        seen == 0,
        format!("a reaper thread in {seen} of {samples} samples"),
    )?;
    ensure(samples > 0, "the thread list was never sampled")?;
    let left = children_after_grace()?;
    ensure(left.is_empty(), format!("helpers left: {left:?}"))
}

/// Addresses that are not a single host cannot become a `Host`, from text or from an address.
fn a_literal_is_checked_whatever_it_came_from() -> TestResult {
    for ip in [
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "::ffff:0.0.0.0",
        "ff02::1",
    ] {
        let ip: IpAddr = ip.parse()?;
        ensure(Host::from_ip(ip).is_err(), format!("{ip} became a host"))?;
        ensure(
            Target::parse(&ip.to_string(), 22).is_err(),
            format!("{ip} parsed"),
        )?;
    }
    // `::ffff:127.0.0.1` is 127.0.0.1, and connects as IPv4.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let host = Host::from_ip("::ffff:127.0.0.1".parse()?)?;
    let connection =
        block_on(broker()?.open(SessionId(16), &Target::new(host, Port::new(port)?)))??;
    ensure(
        connection.peer() == SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        format!("{}", connection.peer()),
    )
}

fn ports_and_hosts_are_validated_before_connecting() -> TestResult {
    ensure(Target::parse("server.example", 0).is_err(), "port 0")?;
    ensure(Target::parse("0.0.0.0", 22).is_err(), "unspecified")?;
    ensure(
        Target::parse("::ffff:0.0.0.0%lo", 22).is_err(),
        "mapped unspecified",
    )?;
    ensure(Target::parse("127.1", 22).is_err(), "inet_aton shorthand")?;
    ensure(Target::parse("bad host", 22).is_err(), "space")
}

/// Not a check but a measurement: what a lookup in helper processes costs, end to end (two
/// helpers in parallel for `localhost`, and the loopback connect).
fn resolver_helper_cost() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let target = Target::parse("localhost", port)?;
    let broker = broker()?;
    let runs = 20u32;
    let mut resolve = Duration::ZERO;
    let mut total = Duration::ZERO;
    block_on(async {
        for _ in 0..runs {
            let connection = broker.open(SessionId(14), &target).await?;
            resolve += connection.resolved_after().unwrap_or_default();
            total += connection.elapsed();
            drop(connection);
            let _ = listener.accept()?;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })??;
    eprintln!(
        "resolver helper cost over {runs} opens of localhost: resolution {:.2} ms, whole open \
         {:.2} ms on average",
        resolve.as_secs_f64() * 1000.0 / f64::from(runs),
        total.as_secs_f64() * 1000.0 / f64::from(runs)
    );
    Ok(())
}
