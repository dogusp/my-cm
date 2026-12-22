//! The broker: the one place in the main process that opens connections for session workers.

use std::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};

use crate::config::{BrokerConfig, ConfigError};
use crate::error::{ConnectError, FailedAttempt};
use crate::eyeballs::race;
use crate::helper::{HelperResolver, ResolverHelper};
use crate::socket::{BrokeredSocket, TcpConnector};
use crate::target::{HostKind, InterfaceName, Target, Zone};

/// Names the session a connection is opened for. The core assigns it; the broker writes it into
/// its log lines so a session's log (Show log) can be told apart from the others'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An open connection and the facts the interface shows about it.
#[derive(Debug)]
pub struct Connection {
    socket: BrokeredSocket,
    failed_attempts: Vec<FailedAttempt>,
    elapsed: Duration,
    resolved_after: Option<Duration>,
}

impl Connection {
    /// The address the connection reached (the DESIGN's "Found host, 192.0.2.60").
    pub fn peer(&self) -> SocketAddr {
        self.socket.peer()
    }

    /// The attempts that failed before this one succeeded (other addresses of the same name), in
    /// the order they started, for the session's log.
    pub fn failed_attempts(&self) -> &[FailedAttempt] {
        &self.failed_attempts
    }

    /// The time from the start of [`Broker::open`] until connected.
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// When the first addresses were known and connecting began; `None` for an address literal.
    pub fn resolved_after(&self) -> Option<Duration> {
        self.resolved_after
    }

    /// The socket, to hand to the worker with `my_cm_ipc::AsyncMainEndpoint::send_socket` (it
    /// implements `AsFd`), then drop.
    pub fn socket(&self) -> &BrokeredSocket {
        &self.socket
    }

    /// The socket, taken out (to keep it while the rest of the facts are dropped).
    pub fn into_socket(self) -> BrokeredSocket {
        self.socket
    }
}

/// Opens TCP connections for session workers (ARCHITECTURE section 2.2).
///
/// It connects only to a [`Target`] the core gives it, which the core takes from the
/// connection's configuration; a worker has no message that names a destination.
#[derive(Debug, Clone)]
pub struct Broker {
    config: BrokerConfig,
    resolver: HelperResolver,
    connector: TcpConnector,
}

impl Broker {
    /// A broker with `config`, checked, that looks names up through `resolver`, the resolver
    /// helper program (module `helper`; address literals need none).
    pub fn new(config: BrokerConfig, resolver: ResolverHelper) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            resolver: HelperResolver::new(resolver),
            connector: TcpConnector {
                keepalive: config.keepalive,
            },
        })
    }

    /// Its settings.
    pub fn config(&self) -> &BrokerConfig {
        &self.config
    }

    /// Opens a connection to `target` for `session`: looks the name up in resolver helper
    /// processes (one per address family), races the addresses (Happy Eyeballs, RFC 8305) within the configured timeouts,
    /// and returns the first connection made, set up as [`BrokeredSocket`] describes.
    ///
    /// Cancel it by dropping the future: the resolver helpers are killed and every socket still
    /// connecting is closed at once.
    ///
    /// # Panics
    ///
    /// When it is not polled on a Tokio runtime with I/O and time enabled, as every Tokio socket
    /// and timer.
    pub async fn open(
        &self,
        session: SessionId,
        target: &Target,
    ) -> Result<Connection, ConnectError> {
        let port = target.port().get();
        let (name, literal) = match target.host().kind() {
            HostKind::Name(name) => (Some(name), None),
            HostKind::Ipv4(v4) => (None, Some(SocketAddr::new(IpAddr::V4(v4), port))),
            HostKind::Ipv6 { addr, zone } => {
                let scope = match zone {
                    None => 0,
                    Some(Zone::Index(index)) => index.get(),
                    Some(Zone::Interface(name)) => interface_index(name)?,
                };
                (
                    None,
                    Some(SocketAddr::V6(SocketAddrV6::new(addr, port, 0, scope))),
                )
            }
        };
        let literals: Vec<SocketAddr> = literal.into_iter().collect();
        finish(
            session,
            target,
            race(
                &self.resolver,
                &self.connector,
                &self.config.timeouts,
                target,
                name,
                &literals,
            )
            .await,
        )
    }

    /// Opens a connection for `session` to exactly `addresses`, raced as resolved addresses are
    /// (Happy Eyeballs, RFC 8305 sections 4 and 5) without any lookup: for a destination whose
    /// addresses are fixed by a rule of its own, such as `localhost` in a Vault address, which
    /// is `127.0.0.1` and `::1` and is never handed to the system resolver (RFC 6761 section
    /// 6.3; `my_cm_hashivault::VaultAddress::connect_target`). `target` names the destination
    /// in errors and logs; its host is not resolved. Every address is checked as a resolved one
    /// is, and must carry `target`'s port.
    ///
    /// # Errors
    ///
    /// [`ConnectError::Unreachable`] when no address connects, or `addresses` is empty.
    ///
    /// # Panics
    ///
    /// As [`open`](Self::open).
    pub async fn open_addresses(
        &self,
        session: SessionId,
        target: &Target,
        addresses: &[SocketAddr],
    ) -> Result<Connection, ConnectError> {
        let result = race(
            &self.resolver,
            &self.connector,
            &self.config.timeouts,
            target,
            None,
            addresses,
        )
        .await;
        finish(session, target, result)
    }
}

/// Logs a race's end and makes its connection.
fn finish(
    session: SessionId,
    target: &Target,
    result: Result<crate::eyeballs::Established<crate::socket::BrokeredSocket>, ConnectError>,
) -> Result<Connection, ConnectError> {
    match result {
        Ok(done) => {
            tracing::debug!(
                %session,
                %target,
                peer = %done.peer,
                failed_attempts = done.failed.len(),
                elapsed_ms = done.elapsed.as_millis(),
                "connected"
            );
            Ok(Connection {
                socket: done.stream,
                failed_attempts: done.failed,
                elapsed: done.elapsed,
                resolved_after: done.resolved_after,
            })
        }
        Err(error) => {
            tracing::debug!(%session, %target, %error, "connect failed");
            Err(error)
        }
    }
}

/// The index of the interface an IPv6 zone names (`SIOCGIFINDEX`, which any socket can ask;
/// a datagram socket that is never connected sends nothing).
fn interface_index(name: &InterfaceName) -> Result<u32, ConnectError> {
    let failed = |errno: Errno| match errno {
        Errno::NODEV => ConnectError::UnknownInterface { name: name.clone() },
        errno => ConnectError::InterfaceLookupFailed {
            name: name.clone(),
            errno: errno.raw_os_error(),
        },
    };
    let probe = rustix::net::socket_with(
        AddressFamily::INET6,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .or_else(|_| {
        rustix::net::socket_with(
            AddressFamily::INET,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
    })
    .map_err(failed)?;
    rustix::net::netdevice::name_to_index(&probe, name.as_str()).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper() -> ResolverHelper {
        let program = my_cm_sandbox::WorkerProgram::open("/usr/bin/true").unwrap();
        ResolverHelper::new(program, ["--resolver"])
    }

    #[test]
    fn an_invalid_config_is_refused() {
        let mut config = BrokerConfig::default();
        config.keepalive.count = 0;
        assert_eq!(
            Broker::new(config, helper()).err(),
            Some(ConfigError::KeepAliveCount)
        );
    }

    #[test]
    fn the_loopback_interface_has_an_index_and_a_missing_one_does_not() {
        let lo = InterfaceName::new("lo").unwrap();
        assert!(interface_index(&lo).unwrap() > 0);
        let missing = InterfaceName::new("nosuchif0").unwrap();
        assert_eq!(
            interface_index(&missing),
            Err(ConnectError::UnknownInterface { name: missing })
        );
    }

    fn assert_send<T: Send>(_: &T) {}

    #[test]
    fn open_is_send_so_the_core_can_spawn_it() {
        let broker = Broker::new(BrokerConfig::default(), helper()).unwrap();
        let target = Target::parse("192.0.2.1", 22).unwrap();
        let future = broker.open(SessionId(1), &target);
        assert_send(&future);
    }
}
