//! Listening sockets on this computer's loopback address, for a browser to come back to: the
//! redirect URI of an OIDC sign-in (`http://localhost:<port>/oidc/callback`, RFC 8252 section
//! 7.3), which the vault-client helper serves but may not open itself (its seccomp filter
//! forbids `socket`, `bind` and `listen`).
//!
//! - For `localhost` both loopback addresses are bound, `127.0.0.1` and `::1`: a browser may
//!   resolve `localhost` to either (RFC 6761 section 6.3), and an address left unbound could be
//!   taken by another program on this computer, which would then receive the sign-in's code.
//!   `::1` is left out only when this computer has no IPv6 loopback at all (`EAFNOSUPPORT`, or
//!   `EADDRNOTAVAIL` with IPv6 switched off); when another program already holds it, opening
//!   fails ([`ListenError::InUse`]).
//! - For `127.0.0.1`, only that address.
//! - The sockets are close-on-exec, blocking (the helper sets the mode it needs), with
//!   `SO_REUSEADDR` so a port in `TIME_WAIT` from the last sign-in can be bound again, which on
//!   Linux never lets two sockets listen on one port; never `SO_REUSEPORT`, which would. The IPv6
//!   one is `IPV6_V6ONLY`.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType, ipproto, sockopt};

/// The most connections waiting to be accepted on one listener.
const BACKLOG: i32 = 16;

/// The host a redirect URI names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackHost {
    /// `localhost`: `127.0.0.1`, and `::1` where this computer has it.
    Localhost,
    /// `127.0.0.1` only.
    Ipv4,
}

/// Why the listeners could not be opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListenError {
    /// The port is 0: a redirect URI names a fixed port, which the server must allow.
    #[error("the sign-in's port must be from 1 to 65535")]
    NoPort,
    /// Another program already listens there, and would receive the browser's return.
    #[error(
        "another program on this computer already uses {address}; close it, or use another port"
    )]
    InUse {
        /// The address.
        address: SocketAddr,
    },
    /// The kernel refused for another reason.
    #[error("{address} could not be opened for the sign-in (error {errno})")]
    Failed {
        /// The address.
        address: SocketAddr,
        /// The `errno`.
        errno: i32,
    },
}

/// The listeners of one sign-in: `127.0.0.1` first, then `::1` if it was opened.
pub struct LoopbackListeners {
    listeners: Vec<(SocketAddr, OwnedFd)>,
}

impl LoopbackListeners {
    /// The listening sockets, to hand to the helper.
    pub fn fds(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.listeners.iter().map(|(_, fd)| fd.as_fd())
    }

    /// The addresses listened on.
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.listeners.iter().map(|(address, _)| *address)
    }

    /// How many there are: one or two.
    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    /// Never true: there is always the IPv4 one.
    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }
}

impl fmt::Debug for LoopbackListeners {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.listeners.iter().map(|(address, _)| address))
            .finish()
    }
}

/// Opens the listeners for a redirect URI on `host` and `port`.
///
/// # Errors
///
/// [`ListenError::NoPort`] for port 0; [`ListenError::InUse`] when another program listens on
/// one of the addresses; [`ListenError::Failed`] otherwise.
pub fn listen_loopback(host: LoopbackHost, port: u16) -> Result<LoopbackListeners, ListenError> {
    if port == 0 {
        return Err(ListenError::NoPort);
    }
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut listeners = vec![(v4, listen(v4)?)];
    if host == LoopbackHost::Localhost {
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        match listen(v6) {
            Ok(fd) => listeners.push((v6, fd)),
            Err(ListenError::Failed { errno, .. })
                if errno == Errno::AFNOSUPPORT.raw_os_error()
                    || errno == Errno::ADDRNOTAVAIL.raw_os_error() =>
            {
                tracing::debug!(port, "no IPv6 loopback: listening on 127.0.0.1 only");
            }
            Err(error) => return Err(error),
        }
    }
    Ok(LoopbackListeners { listeners })
}

/// One listening socket on `address`.
fn listen(address: SocketAddr) -> Result<OwnedFd, ListenError> {
    let failed = |errno: Errno| {
        if errno == Errno::ADDRINUSE {
            ListenError::InUse { address }
        } else {
            ListenError::Failed {
                address,
                errno: errno.raw_os_error(),
            }
        }
    };
    let family = match address {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = rustix::net::socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        Some(ipproto::TCP),
    )
    .map_err(failed)?;
    if family == AddressFamily::INET6 {
        sockopt::set_ipv6_v6only(&fd, true).map_err(failed)?;
    }
    sockopt::set_socket_reuseaddr(&fd, true).map_err(failed)?;
    rustix::net::bind(&fd, &address).map_err(failed)?;
    rustix::net::listen(&fd, BACKLOG).map_err(failed)?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    use super::*;

    /// A port free now (bound and closed again).
    fn free_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap_or(0)
    }

    fn has_ipv6_loopback() -> bool {
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
    }

    #[test]
    fn localhost_listens_on_both_loopback_addresses() {
        let port = free_port();
        let listeners = listen_loopback(LoopbackHost::Localhost, port).unwrap();
        let mut expected = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
        if has_ipv6_loopback() {
            expected.push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
        }
        assert_eq!(listeners.addresses().collect::<Vec<_>>(), expected);
        assert_eq!(listeners.len(), expected.len());
        // Each accepts a browser's connection.
        for (address, fd) in &listeners.listeners {
            let server = TcpListener::from(fd.try_clone().unwrap());
            let mut client = TcpStream::connect(address).unwrap();
            client.write_all(b"x").unwrap();
            let (mut accepted, _) = server.accept().unwrap();
            let mut byte = [0u8; 1];
            accepted.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"x");
            let flags = rustix::io::fcntl_getfd(fd).unwrap();
            assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        }
    }

    #[test]
    fn ipv4_loopback_listens_on_one_address() {
        let port = free_port();
        let listeners = listen_loopback(LoopbackHost::Ipv4, port).unwrap();
        assert_eq!(
            listeners.addresses().collect::<Vec<_>>(),
            [SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
        );
    }

    #[test]
    fn a_port_held_by_another_program_is_refused_not_shared() {
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = other.local_addr().unwrap().port();
        assert_eq!(
            listen_loopback(LoopbackHost::Localhost, port).err(),
            Some(ListenError::InUse {
                address: SocketAddr::from((Ipv4Addr::LOCALHOST, port))
            })
        );
        // The same for `::1` alone: the browser may go there.
        if has_ipv6_loopback() {
            let other = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
            let port = other.local_addr().unwrap().port();
            if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
                assert_eq!(
                    listen_loopback(LoopbackHost::Localhost, port).err(),
                    Some(ListenError::InUse {
                        address: SocketAddr::from((Ipv6Addr::LOCALHOST, port))
                    })
                );
            }
        }
        // Our own listeners hold the port too: a second sign-in on it fails.
        let port = free_port();
        let first = listen_loopback(LoopbackHost::Ipv4, port).unwrap();
        assert!(matches!(
            listen_loopback(LoopbackHost::Ipv4, port),
            Err(ListenError::InUse { .. })
        ));
        drop(first);
        assert!(listen_loopback(LoopbackHost::Ipv4, port).is_ok());
        assert_eq!(
            listen_loopback(LoopbackHost::Ipv4, 0).err(),
            Some(ListenError::NoPort)
        );
    }
}
