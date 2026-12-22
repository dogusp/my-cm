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
