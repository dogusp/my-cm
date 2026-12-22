//! Opening one TCP connection to one address, and the socket that comes out of it.

use std::fmt;
use std::future::Future;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use tokio::net::TcpSocket;

use crate::config::KeepAlive;
use crate::error::{AttemptFailure, Family};

/// A connected TCP socket the broker opened, ready to be handed to a worker
/// (`my_cm_ipc::MainEndpoint::send_socket`).
///
/// What it is:
///
/// - **close-on-exec** (`SOCK_CLOEXEC`), so no other process the main process starts inherits it;
/// - **blocking** (`O_NONBLOCK` clear), the mode a descriptor has by default: a worker does its
///   first steps blocking, before it starts a runtime. The flag belongs to the open file
///   description the worker's copy shares, so the worker still sets the mode it needs itself
///   (`my_cm_ipc::ConnectedSocket` says so); the broker never changes it after the handover;
/// - **`TCP_NODELAY`** on: interactive sessions send small writes (a key press, a mouse move)
///   that must leave at once, not wait for an acknowledgement under Nagle's algorithm (RFC 896);
///   SSH and RDP frame and batch their own data, and OpenSSH and FreeRDP set it too;
/// - **TCP keep-alive** and **`TCP_USER_TIMEOUT`** from [`KeepAlive`], so a peer that vanished
///   ends the session in about two minutes instead of hours.
///
/// - an IPv6 socket is **`IPV6_V6ONLY`**, so it can never reach an IPv4 host through a mapped
///   address (`::ffff:a.b.c.d`) that slipped past the checks.
///
/// It offers no way to read, write or take out its descriptor: the main process parses nothing a
/// server wrote (ARCHITECTURE section 2.1). Its only use is to be handed over (it implements
/// `AsFd` for `send_socket`), then dropped: the descriptor the worker receives shares this one's
/// open file description, so the main process keeps no copy once the worker has it.
pub struct BrokeredSocket {
    fd: OwnedFd,
    peer: SocketAddr,
}

impl BrokeredSocket {
    /// The address the connection reached.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
}

impl AsFd for BrokeredSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl fmt::Debug for BrokeredSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokeredSocket")
            .field("fd", &self.fd)
            .field("peer", &self.peer)
            .finish()
    }
}

/// Makes one connection attempt to one address.
pub(crate) trait Connect {
    /// What a successful attempt yields.
    type Stream: Send + 'static;

    /// Starts the attempt. The future owns everything it needs; dropping it abandons the attempt
    /// and closes its socket.
    fn connect(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<Self::Stream, AttemptFailure>> + Send + 'static;
}

/// Connects real TCP sockets on the Tokio reactor.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TcpConnector {
    pub(crate) keepalive: KeepAlive,
}

impl Connect for TcpConnector {
    type Stream = BrokeredSocket;

    fn connect(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<BrokeredSocket, AttemptFailure>> + Send + 'static {
        let keepalive = self.keepalive;
        async move {
            let family = Family::of(&addr);
            let fail = |e: std::io::Error| AttemptFailure::from_io(&e, &addr);
            // Tokio creates it with SOCK_CLOEXEC and SOCK_NONBLOCK, connects without blocking
            // and reads the result from SO_ERROR.
            let socket = match family {
                Family::Ipv4 => TcpSocket::new_v4(),
                Family::Ipv6 => TcpSocket::new_v6(),
            }
            .map_err(fail)?;
            if family == Family::Ipv6 {
                rustix::net::sockopt::set_ipv6_v6only(&socket, true).map_err(|e| fail(e.into()))?;
            }
            let stream = socket.connect(addr).await.map_err(fail)?;
            let stream = stream.into_std().map_err(fail)?;
            stream.set_nonblocking(false).map_err(fail)?;
            configure(&stream, &keepalive).map_err(fail)?;
            Ok(BrokeredSocket {
                fd: stream.into(),
                peer: addr,
            })
        }
    }
}

/// Sets the options of an interactive session's socket (see [`BrokeredSocket`]). Set after the
/// connection is established, so `TCP_USER_TIMEOUT` does not shorten the SYN retries the attempt
/// timeout already bounds.
fn configure(stream: &TcpStream, keepalive: &KeepAlive) -> std::io::Result<()> {
    use rustix::net::sockopt;
    sockopt::set_tcp_nodelay(stream, true)?;
    sockopt::set_socket_keepalive(stream, true)?;
    sockopt::set_tcp_keepidle(stream, keepalive.idle)?;
    sockopt::set_tcp_keepintvl(stream, keepalive.interval)?;
    sockopt::set_tcp_keepcnt(stream, keepalive.count)?;
    // `BrokerConfig::validate` bounds the sum well below u32::MAX milliseconds.
    let user_timeout = u32::try_from(keepalive.user_timeout().as_millis()).unwrap_or(u32::MAX);
    sockopt::set_tcp_user_timeout(stream, user_timeout)?;
    Ok(())
}
