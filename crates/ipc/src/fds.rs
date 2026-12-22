//! Checks on file descriptors that arrive with a message: a descriptor is taken for what its
//! message says only after its kind has been verified (ARCHITECTURE section 2.4).

use std::net::TcpStream;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::FileType;
use rustix::net::{AddressFamily, SocketType};

use crate::error::{Error, FdRejection};

/// Checks that `fd` is a socket of `family` and `kind`.
pub(crate) fn check_socket(
    fd: BorrowedFd<'_>,
    families: &[AddressFamily],
    kind: SocketType,
) -> Result<(), Error> {
    let stat = rustix::fs::fstat(fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Socket {
        return Err(FdRejection::NotASocket.into());
    }
    let family = rustix::net::sockopt::socket_domain(fd)?;
    if !families.contains(&family) {
        return Err(FdRejection::WrongSocketFamily.into());
    }
    if rustix::net::sockopt::socket_type(fd)? != kind {
        return Err(FdRejection::WrongSocketType.into());
    }
    Ok(())
}

/// A connected TCP socket the broker handed to a worker ([`crate::ToWorker::ConnectedSocket`]),
/// checked on arrival: a socket, IPv4 or IPv6, a stream, TCP, not listening, with a peer.
///
/// The socket's file status flags, `O_NONBLOCK` among them, belong to the open file description
/// it shares with the broker's copy: whatever mode the broker left it in, the worker sets the
/// mode it needs explicitly (`set_nonblocking`) before using it.
#[derive(Debug)]
pub struct ConnectedSocket(OwnedFd);

impl ConnectedSocket {
    /// Checks `fd` and takes it.
    pub fn from_fd(fd: OwnedFd) -> Result<Self, Error> {
        check_socket(
            fd.as_fd(),
            &[AddressFamily::INET, AddressFamily::INET6],
            SocketType::STREAM,
        )?;
        if rustix::net::sockopt::socket_protocol(&fd)? != Some(rustix::net::ipproto::TCP) {
            return Err(FdRejection::WrongSocketProtocol.into());
        }
        if rustix::net::sockopt::socket_acceptconn(&fd)? {
            return Err(FdRejection::ListeningSocket.into());
        }
        match rustix::net::getpeername(&fd) {
            Ok(Some(_)) => Ok(Self(fd)),
            Ok(None) | Err(rustix::io::Errno::NOTCONN) => Err(FdRejection::NotConnected.into()),
            Err(errno) => Err(errno.into()),
        }
    }

    /// The socket as a standard TCP stream. Set its blocking mode before use (see the type's
    /// documentation); for Tokio, `set_nonblocking(true)` then `tokio::net::TcpStream::from_std`.
    pub fn into_tcp_stream(self) -> TcpStream {
        TcpStream::from(self.0)
    }

    /// The descriptor, unwrapped.
    pub fn into_fd(self) -> OwnedFd {
        self.0
    }
}

impl AsFd for ConnectedSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// A listening TCP socket on this computer's loopback address that the broker opened for a
/// helper (the OIDC sign-in's callback, ARCHITECTURE section 4.5), checked on arrival: a
/// socket, IPv4 or IPv6, a stream, TCP, listening, bound to `127.0.0.1` or `::1`.
///
/// As with [`ConnectedSocket`], its blocking mode belongs to the open file description it shares
/// with the broker's copy: the receiver sets the mode it needs before use.
#[derive(Debug)]
pub struct ListeningSocket(OwnedFd);

impl ListeningSocket {
    /// Checks `fd` and takes it.
    ///
    /// # Errors
    ///
    /// [`Error::FdRejected`] naming what is wrong; [`Error::Io`] when a check cannot be made.
    pub fn from_fd(fd: OwnedFd) -> Result<Self, Error> {
        check_socket(
            fd.as_fd(),
            &[AddressFamily::INET, AddressFamily::INET6],
            SocketType::STREAM,
        )?;
        if rustix::net::sockopt::socket_protocol(&fd)? != Some(rustix::net::ipproto::TCP) {
            return Err(FdRejection::WrongSocketProtocol.into());
        }
        if !rustix::net::sockopt::socket_acceptconn(&fd)? {
            return Err(FdRejection::NotListening.into());
        }
        // Exactly the two addresses a redirect URI's host names (RFC 8252 section 7.3): not
        // another address of 127.0.0.0/8, not every address.
        let loopback = match std::net::SocketAddr::try_from(rustix::net::getsockname(&fd)?) {
            Ok(std::net::SocketAddr::V4(v4)) => *v4.ip() == std::net::Ipv4Addr::LOCALHOST,
            Ok(std::net::SocketAddr::V6(v6)) => *v6.ip() == std::net::Ipv6Addr::LOCALHOST,
            Err(_) => false,
        };
        if !loopback {
            return Err(FdRejection::NotLoopback.into());
        }
        Ok(Self(fd))
    }

    /// The socket as a standard TCP listener. Set its blocking mode before use; for Tokio,
    /// `set_nonblocking(true)` then `tokio::net::TcpListener::from_std`.
    pub fn into_tcp_listener(self) -> std::net::TcpListener {
        std::net::TcpListener::from(self.0)
    }
}

impl AsFd for ListeningSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    #[test]
    fn a_connected_tcp_socket_is_accepted() -> Result<(), Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let socket = ConnectedSocket::from_fd(client.into())?;
        assert!(socket.into_tcp_stream().peer_addr().is_ok());
        Ok(())
    }

    #[test]
    fn a_listening_socket_is_refused() -> Result<(), Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        assert!(matches!(
            ConnectedSocket::from_fd(listener.into()),
            Err(Error::FdRejected(FdRejection::ListeningSocket))
        ));
        Ok(())
    }

    #[test]
    fn other_sockets_and_files_are_refused() -> Result<(), Error> {
        let (unix, _peer) = std::os::unix::net::UnixStream::pair()?;
        assert!(matches!(
            ConnectedSocket::from_fd(unix.into()),
            Err(Error::FdRejected(FdRejection::WrongSocketFamily))
        ));
        let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        assert!(matches!(
            ConnectedSocket::from_fd(udp.into()),
            Err(Error::FdRejected(FdRejection::WrongSocketType))
        ));
        let (read, _write) = std::io::pipe()?;
        assert!(matches!(
            ConnectedSocket::from_fd(read.into()),
            Err(Error::FdRejected(FdRejection::NotASocket))
        ));
        Ok(())
    }

    #[test]
    fn a_stream_socket_that_is_not_tcp_is_refused() -> Result<(), Error> {
        // MPTCP: an IPv4 stream socket of another protocol.
        let Ok(socket) = rustix::net::socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            Some(rustix::net::ipproto::MPTCP),
        ) else {
            // This kernel has no MPTCP (or it is switched off), so no such socket can arrive.
            return Ok(());
        };
        assert!(matches!(
            ConnectedSocket::from_fd(socket),
            Err(Error::FdRejected(FdRejection::WrongSocketProtocol))
        ));
        Ok(())
    }

    #[test]
    fn a_loopback_listener_is_accepted_and_others_are_refused() -> Result<(), Error> {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = v4.local_addr()?.port();
        let listener = ListeningSocket::from_fd(v4.into())?.into_tcp_listener();
        assert_eq!(listener.local_addr()?.port(), port);
        if let Ok(v6) = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)) {
            assert!(ListeningSocket::from_fd(v6.into()).is_ok());
        }
        // Another loopback address than the one the redirect URI names, and every address.
        for address in [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::UNSPECIFIED] {
            if let Ok(other) = TcpListener::bind((address, 0)) {
                assert!(matches!(
                    ListeningSocket::from_fd(other.into()),
                    Err(Error::FdRejected(FdRejection::NotLoopback))
                ));
            }
        }
        // A connected socket is not a listener.
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect(server.local_addr()?)?;
        assert!(matches!(
            ListeningSocket::from_fd(client.into()),
            Err(Error::FdRejected(FdRejection::NotListening))
        ));
        // A bound socket that does not listen.
        let bound = rustix::net::socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )?;
        rustix::net::bind(
            &bound,
            &std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )?;
        assert!(matches!(
            ListeningSocket::from_fd(bound),
            Err(Error::FdRejected(FdRejection::NotListening))
        ));
        let (unix, _peer) = std::os::unix::net::UnixStream::pair()?;
        assert!(matches!(
            ListeningSocket::from_fd(unix.into()),
            Err(Error::FdRejected(FdRejection::WrongSocketFamily))
        ));
        Ok(())
    }

    #[test]
    fn an_unconnected_tcp_socket_is_refused() -> Result<(), Error> {
        let socket = rustix::net::socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )?;
        assert!(matches!(
            ConnectedSocket::from_fd(socket),
            Err(Error::FdRejected(FdRejection::NotConnected))
        ));
        Ok(())
    }
}
