//! The packet layer: a `SOCK_SEQPACKET` Unix socket pair, one message per packet, descriptors
//! passed with `SCM_RIGHTS`.
//!
//! The kernel keeps packet boundaries on a sequenced-packet socket, so a message can never be
//! split, merged or forged by a misbehaving peer: what a `recvmsg` returns is exactly what one
//! `sendmsg` sent, or the call reports that it had to cut it (`MSG_TRUNC`, `MSG_CTRUNC`), which
//! is refused here.
//!
//! The packet code is written once ([`send_once`], [`recv_once`]); the blocking [`Channel`]
//! calls it and waits in the kernel, the async [`AsyncChannel`] calls it with `MSG_DONTWAIT` and
//! waits for readiness through Tokio, or does not wait at all ([`AsyncChannel::try_send_packet`],
//! for the main process, which never waits on a worker).
//!
//! The packet methods are crate-internal: outside this crate a channel is only made, passed to a
//! worker and turned into an endpoint, which sends and receives typed messages.

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use tokio::io::unix::AsyncFd;

use crate::MAX_PACKET_BYTES;
use crate::error::Error;
use crate::fds::check_socket;

/// The most file descriptors one packet may carry. No message carries more than one today; the
/// receive buffer has room for this many so that a peer sending a few too many is reported
/// precisely ([`Error::FdCount`]), and the kernel cuts anything beyond ([`Error::ControlTruncated`],
/// closing what did not fit).
pub const MAX_FDS_PER_PACKET: usize = 4;

/// The send buffer of each end. Above the largest packet with room to spare, so that a full-size
/// message always fits, and small enough that a worker that stops reading is noticed early. The
/// kernel caps the request at `net.core.wmem_max` and doubles it for its bookkeeping.
const SEND_BUFFER_BYTES: usize = 4 * MAX_PACKET_BYTES;

/// The size of the send-side control buffer for [`MAX_FDS_PER_PACKET`] descriptors (with room
/// for rustix to align it).
const CONTROL_SPACE: usize = rustix::cmsg_space!(ScmRights(MAX_FDS_PER_PACKET));

/// Linux aligns control messages to `sizeof(long)` (`CMSG_ALIGN`).
const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// `CMSG_SPACE` for exactly [`MAX_FDS_PER_PACKET`] descriptors: the aligned `struct cmsghdr`
/// (`size_t cmsg_len; int cmsg_level; int cmsg_type;`) followed by the aligned descriptors.
///
/// The receive buffer must be exactly this large, not larger: the kernel installs as many
/// descriptors as fit in the buffer it is given, so any slack would silently raise the limit.
const RECV_CONTROL_LEN: usize = cmsg_align(size_of::<usize>() + 2 * size_of::<i32>())
    + cmsg_align(MAX_FDS_PER_PACKET * size_of::<i32>());

/// The receive control buffer, aligned for `struct cmsghdr` so that rustix uses all of it from
/// its first byte.
#[repr(C, align(8))]
struct RecvControl([MaybeUninit<u8>; RECV_CONTROL_LEN]);

// `struct cmsghdr` is aligned like `size_t`; checked when compiling.
const _: () = assert!(align_of::<RecvControl>() >= align_of::<usize>());

/// One received packet: its bytes and the descriptors that came with it, already owned (and so
/// closed when dropped) and close-on-exec.
#[derive(Debug)]
pub(crate) struct Packet {
    /// The packet's bytes, 1 to [`MAX_PACKET_BYTES`] long.
    pub(crate) bytes: Vec<u8>,
    /// The descriptors, at most [`MAX_FDS_PER_PACKET`].
    pub(crate) fds: Vec<OwnedFd>,
}

/// Sends one packet. `Err(errno)` only for the system call's own failures, so the callers can
/// retry on `EINTR` and wait on `EAGAIN`.
fn send_once(
    fd: BorrowedFd<'_>,
    bytes: &[u8],
    fds: &[BorrowedFd<'_>],
    flags: SendFlags,
) -> Result<(), Errno> {
    let mut space = [MaybeUninit::<u8>::uninit(); CONTROL_SPACE];
    let mut control = SendAncillaryBuffer::new(&mut space);
    // `check_send` limited `fds` to MAX_FDS_PER_PACKET, which CONTROL_SPACE holds, so the push
    // succeeds; if it ever did not, sending without the descriptors would be wrong, so refuse.
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(Errno::NOBUFS);
    }
    let sent = rustix::net::sendmsg(
        fd,
        &[IoSlice::new(bytes)],
        &mut control,
        flags | SendFlags::NOSIGNAL,
    )?;
    // A sequenced packet is sent whole or not at all; anything else is a kernel contract broken.
    if sent != bytes.len() {
        return Err(Errno::MSGSIZE);
    }
    Ok(())
}

/// Receives one packet. The outer `Err` is the system call's own failure (for `EINTR` and
/// `EAGAIN` handling); the inner result is the packet or why it was refused.
fn recv_once(fd: BorrowedFd<'_>, flags: RecvFlags) -> Result<Result<Packet, Error>, Errno> {
    let mut bytes = vec![0u8; MAX_PACKET_BYTES];
    let mut space = RecvControl([MaybeUninit::uninit(); RECV_CONTROL_LEN]);
    let mut control = RecvAncillaryBuffer::new(&mut space.0);
    let received = rustix::net::recvmsg(
        fd,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut control,
        flags | RecvFlags::CMSG_CLOEXEC,
    )?;
    // Own every descriptor first, so that each return below closes them. Anything left in the
    // control buffer (another kind of control message) is dropped with it; rustix closes
    // descriptors it did not hand out.
    let mut fds = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received_fds) = message {
            fds.extend(received_fds);
        }
    }
    if received.flags.contains(ReturnFlags::CTRUNC) {
        return Ok(Err(Error::ControlTruncated));
    }
    if received.flags.contains(ReturnFlags::TRUNC) {
        return Ok(Err(Error::Truncated {
            max: MAX_PACKET_BYTES,
        }));
    }
    // An empty read is how the kernel reports that the other end closed, but a peer can also
    // send an empty packet. It is the end only if the other end has shut down (`POLLRDHUP`) and
    // no bytes are left queued (`FIONREAD` sums the queued packets of a sequenced-packet socket):
    // otherwise packets the peer sent before closing would be lost. No message of the protocol
    // is empty, so an empty packet is a protocol error. Descriptors on it are closed with it.
    if received.bytes == 0 {
        let end = peer_hung_up(fd)? && rustix::io::ioctl_fionread(fd)? == 0;
        return Ok(Err(if end {
            Error::Closed
        } else {
            Error::EmptyPacket
        }));
    }
    bytes.truncate(received.bytes);
    // Keep only what arrived: a packet may wait in a queue, and most are a few bytes.
    bytes.shrink_to_fit();
    Ok(Ok(Packet { bytes, fds }))
}

/// Whether the other end has shut down, asked without waiting.
fn peer_hung_up(fd: BorrowedFd<'_>) -> Result<bool, Errno> {
    let mut fds = [PollFd::new(&fd, PollFlags::RDHUP)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        match rustix::event::poll(&mut fds, Some(&now)) {
            Ok(_) => {
                return Ok(fds[0]
                    .revents()
                    .intersects(PollFlags::RDHUP | PollFlags::HUP));
            }
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno),
        }
    }
}

/// Refuses a packet that must not be sent.
fn check_send(bytes: &[u8], fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_PACKET_BYTES {
        return Err(Error::PacketSize {
            len: bytes.len(),
            max: MAX_PACKET_BYTES,
        });
    }
    if fds.len() > MAX_FDS_PER_PACKET {
        return Err(Error::TooManyFds {
            count: fds.len(),
            max: MAX_FDS_PER_PACKET,
        });
    }
    Ok(())
}

/// Turns a failed send into the crate's error: a vanished peer is [`Error::Closed`].
fn send_error(errno: Errno) -> Error {
    match errno {
        Errno::PIPE | Errno::CONNRESET => Error::Closed,
        other => other.into(),
    }
}

/// Whether a failed receive is to be retried at once. `EINTR`, and `ECONNRESET`: when a peer
/// closes its end with packets of ours still unread, the kernel reports `ECONNRESET` once, on
/// the next receive, before the packets that peer sent and that are still queued here. Those are
/// read first; the end of the stream comes after them as an empty read.
fn retry_recv(errno: Errno) -> bool {
    matches!(errno, Errno::INTR | Errno::CONNRESET)
}

/// One end of a channel: made in the main process ([`pair`](Self::pair)), handed to a worker
/// ([`into_fd`](Self::into_fd), [`from_fd`](Self::from_fd)) and turned into an endpoint, which
/// does the sending and receiving. Its own crate-internal packet methods block in the kernel.
#[derive(Debug)]
pub struct Channel {
    fd: OwnedFd,
}

impl Channel {
    /// Creates a connected pair (`socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC)`): one end for
    /// the main process, one for the worker.
    ///
    /// Both ends are close-on-exec. To give one to a worker, the spawner duplicates it onto the
    /// worker's descriptor slot (`posix_spawn_file_actions_adddup2`, which clears close-on-exec on
    /// the copy) and closes its own copy after the spawn; the worker takes it with
    /// [`from_fd`](Self::from_fd).
    pub fn pair() -> Result<(Channel, Channel), Error> {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        for end in [&a, &b] {
            rustix::net::sockopt::set_socket_send_buffer_size(end, SEND_BUFFER_BYTES)?;
        }
        Ok((Channel { fd: a }, Channel { fd: b }))
    }

    /// Takes an inherited descriptor as a channel, after checking that it is a Unix
    /// sequenced-packet socket (so a wrongly wired descriptor fails here, not on first use).
    pub fn from_fd(fd: OwnedFd) -> Result<Channel, Error> {
        check_socket(fd.as_fd(), &[AddressFamily::UNIX], SocketType::SEQPACKET)?;
        Ok(Channel { fd })
    }

    /// Sends one packet of 1 to [`MAX_PACKET_BYTES`] bytes with up to [`MAX_FDS_PER_PACKET`]
    /// descriptors, waiting while the peer's queue is full.
    pub(crate) fn send_packet(&self, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        check_send(bytes, fds)?;
        loop {
            match send_once(self.fd.as_fd(), bytes, fds, SendFlags::empty()) {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(errno) => return Err(send_error(errno)),
            }
        }
    }

    /// Receives one packet, waiting for it. [`Error::Closed`] once the peer has closed its end
    /// and everything it sent has been received.
    pub(crate) fn recv_packet(&self) -> Result<Packet, Error> {
        loop {
            match recv_once(self.fd.as_fd(), RecvFlags::empty()) {
                Ok(result) => return result,
                Err(errno) if retry_recv(errno) => continue,
                Err(errno) => return Err(errno.into()),
            }
        }
    }

    /// Turns this end into an async one. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// [`Error::NoRuntime`] outside a runtime.
    ///
    /// # Panics
    ///
    /// Tokio panics if the runtime was built without I/O (`enable_io`); my-cm's runtimes always
    /// enable it.
    pub(crate) fn into_async(self) -> Result<AsyncChannel, Error> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(Error::NoRuntime);
        }
        // SAFETY: an `OwnedFd` is a valid open descriptor that stays open, and refers to the same
        // file description, until the `OwnedFd` is dropped or returned from `into_inner`; its
        // `as_raw_fd` always returns that one descriptor.
        let fd = unsafe { AsyncFd::register(self.fd) }.map_err(|e| Error::Io(e.into_parts().1))?;
        Ok(AsyncChannel { fd })
    }

    /// The descriptor, unwrapped (to hand the worker's end to the spawner).
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// One end of a channel, async on Tokio: sends and receives wait for readiness without blocking
/// a runtime thread. Sending and receiving take `&self`, so one task may receive while others
/// send; each packet is sent whole by one system call, so sends never interleave.
#[derive(Debug)]
pub(crate) struct AsyncChannel {
    fd: AsyncFd<OwnedFd>,
}

impl AsyncChannel {
    /// Sends one packet without waiting: [`Error::PeerBacklogged`] if the peer's queue is full.
    pub(crate) fn try_send_packet(
        &self,
        bytes: &[u8],
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), Error> {
        check_send(bytes, fds)?;
        loop {
            match send_once(self.fd.get_ref().as_fd(), bytes, fds, SendFlags::DONTWAIT) {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => return Err(Error::PeerBacklogged),
                Err(errno) => return Err(send_error(errno)),
            }
        }
    }

    /// Sends one packet (as [`Channel::send_packet`]), waiting while the peer's queue is full.
    pub(crate) async fn send_packet(
        &self,
        bytes: &[u8],
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), Error> {
        check_send(bytes, fds)?;
        loop {
            let mut guard = self.fd.writable().await?;
            match send_once(guard.get_inner().as_fd(), bytes, fds, SendFlags::DONTWAIT) {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => guard.clear_ready(),
                Err(errno) => return Err(send_error(errno)),
            }
        }
    }

    /// Receives one packet (as [`Channel::recv_packet`]).
    ///
    /// Cancel safe: if the future is dropped before it completes, no packet was taken from the
    /// socket.
    pub(crate) async fn recv_packet(&self) -> Result<Packet, Error> {
        loop {
            let mut guard = self.fd.readable().await?;
            match recv_once(guard.get_inner().as_fd(), RecvFlags::DONTWAIT) {
                Ok(result) => return result,
                Err(Errno::AGAIN) => guard.clear_ready(),
                Err(errno) if retry_recv(errno) => continue,
                Err(errno) => return Err(errno.into()),
            }
        }
    }
}

impl AsFd for AsyncChannel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.get_ref().as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_keep_their_boundaries() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        a.send_packet(b"one", &[])?;
        a.send_packet(b"two!", &[])?;
        assert_eq!(b.recv_packet()?.bytes, b"one");
        assert_eq!(b.recv_packet()?.bytes, b"two!");
        Ok(())
    }

    #[test]
    fn sizes_are_limited_on_send() -> Result<(), Error> {
        let (a, _b) = Channel::pair()?;
        assert!(matches!(
            a.send_packet(&[], &[]),
            Err(Error::PacketSize { len: 0, .. })
        ));
        let big = vec![0u8; MAX_PACKET_BYTES + 1];
        assert!(matches!(
            a.send_packet(&big, &[]),
            Err(Error::PacketSize { .. })
        ));
        let fd = a.as_fd();
        let many = [fd; MAX_FDS_PER_PACKET + 1];
        assert!(matches!(
            a.send_packet(b"x", &many),
            Err(Error::TooManyFds { .. })
        ));
        Ok(())
    }

    #[test]
    fn the_largest_packet_passes() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        let big = vec![0x5au8; MAX_PACKET_BYTES];
        a.send_packet(&big, &[])?;
        assert_eq!(b.recv_packet()?.bytes, big);
        Ok(())
    }

    #[test]
    fn a_closed_peer_is_reported() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        drop(b);
        assert!(matches!(a.recv_packet(), Err(Error::Closed)));
        assert!(matches!(a.send_packet(b"x", &[]), Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn from_fd_checks_the_socket_kind() -> Result<(), Error> {
        let (a, _b) = Channel::pair()?;
        assert!(Channel::from_fd(a.into_fd()).is_ok());
        let (stream, _peer) = std::os::unix::net::UnixStream::pair()?;
        assert!(matches!(
            Channel::from_fd(stream.into()),
            Err(Error::FdRejected(crate::FdRejection::WrongSocketType))
        ));
        Ok(())
    }

    #[test]
    fn descriptors_up_to_the_limit_arrive_and_more_are_cut() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        let (pipe, _write) = std::io::pipe()?;
        let fds = [pipe.as_fd(); MAX_FDS_PER_PACKET + 1];
        a.send_packet(b"x", &fds[..MAX_FDS_PER_PACKET])?;
        assert_eq!(b.recv_packet()?.fds.len(), MAX_FDS_PER_PACKET);
        // One more than the limit, sent past `send_packet`'s own check.
        let mut space =
            [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS_PER_PACKET + 1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        rustix::net::sendmsg(&a, &[IoSlice::new(b"x")], &mut control, SendFlags::empty())?;
        assert!(matches!(b.recv_packet(), Err(Error::ControlTruncated)));
        // The channel goes on.
        a.send_packet(b"y", &[])?;
        assert_eq!(b.recv_packet()?.bytes, b"y");
        Ok(())
    }

    #[test]
    fn received_descriptors_are_close_on_exec() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        let (pipe, _write) = std::io::pipe()?;
        a.send_packet(b"x", &[pipe.as_fd()])?;
        let packet = b.recv_packet()?;
        let flags = rustix::io::fcntl_getfd(&packet.fds[0])?;
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        Ok(())
    }

    #[test]
    fn both_ends_have_room_for_the_largest_packet() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        for end in [&a, &b] {
            // The kernel doubles the request (or its cap, `net.core.wmem_max`).
            assert!(rustix::net::sockopt::socket_send_buffer_size(end)? >= 2 * MAX_PACKET_BYTES);
        }
        let big = vec![0xa5u8; MAX_PACKET_BYTES];
        b.send_packet(&big, &[])?;
        b.send_packet(&big, &[])?;
        assert_eq!(a.recv_packet()?.bytes, big);
        assert_eq!(a.recv_packet()?.bytes, big);
        Ok(())
    }

    #[test]
    fn a_received_packet_keeps_only_its_bytes() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        a.send_packet(b"tiny", &[])?;
        assert!(b.recv_packet()?.bytes.capacity() < 64);
        Ok(())
    }

    #[test]
    fn queued_packets_come_before_the_reset_and_the_end() -> Result<(), Error> {
        let (main, worker) = Channel::pair()?;
        main.send_packet(b"unread by the worker", &[])?;
        worker.send_packet(b"last words", &[])?;
        // The worker closes with our packet still unread: the kernel resets our end.
        drop(worker);
        assert_eq!(main.recv_packet()?.bytes, b"last words");
        assert!(matches!(main.recv_packet(), Err(Error::Closed)));
        Ok(())
    }

    #[tokio::test]
    async fn queued_packets_come_before_the_reset_and_the_end_async() -> Result<(), Error> {
        let (main, worker) = Channel::pair()?;
        let main = main.into_async()?;
        main.try_send_packet(b"unread by the worker", &[])?;
        worker.send_packet(b"last words", &[])?;
        drop(worker);
        assert_eq!(main.recv_packet().await?.bytes, b"last words");
        assert!(matches!(main.recv_packet().await, Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn an_empty_packet_from_an_open_peer_is_not_the_end() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        rustix::net::send(&a, &[], SendFlags::empty())?;
        a.send_packet(b"after", &[])?;
        assert!(matches!(b.recv_packet(), Err(Error::EmptyPacket)));
        assert_eq!(b.recv_packet()?.bytes, b"after");
        drop(a);
        assert!(matches!(b.recv_packet(), Err(Error::Closed)));
        Ok(())
    }

    #[test]
    fn an_empty_packet_from_a_peer_that_closed_is_not_the_end_either() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        rustix::net::send(&a, &[], SendFlags::empty())?;
        a.send_packet(b"after", &[])?;
        drop(a);
        assert!(matches!(b.recv_packet(), Err(Error::EmptyPacket)));
        assert_eq!(b.recv_packet()?.bytes, b"after");
        assert!(matches!(b.recv_packet(), Err(Error::Closed)));
        Ok(())
    }

    #[tokio::test]
    async fn a_full_queue_makes_the_async_send_wait_and_try_send_refuse() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        let a = std::sync::Arc::new(a.into_async()?);
        let big = vec![1u8; MAX_PACKET_BYTES];
        // Fill the queue until the kernel says it would have to wait.
        let mut queued = 0usize;
        loop {
            match a.try_send_packet(&big, &[]) {
                Ok(()) => queued += 1,
                Err(Error::PeerBacklogged) => break,
                Err(e) => return Err(e),
            }
            assert!(queued < 1000, "the send buffer never filled");
        }
        // The async send must now wait (EAGAIN, then readiness), and finish once the peer reads.
        let sender = std::sync::Arc::clone(&a);
        let waiting = tokio::spawn(async move {
            let last = vec![2u8; MAX_PACKET_BYTES];
            sender.send_packet(&last, &[]).await
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        let reader = tokio::task::spawn_blocking(move || -> Result<usize, Error> {
            let mut last = 0;
            for _ in 0..=queued {
                last = usize::from(b.recv_packet()?.bytes[0]);
            }
            Ok(last)
        });
        waiting.await.map_err(|_| Error::Closed)??;
        assert_eq!(reader.await.map_err(|_| Error::Closed)??, 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_receive_takes_no_packet() -> Result<(), Error> {
        let (a, b) = Channel::pair()?;
        let b = b.into_async()?;
        tokio::select! {
            _ = b.recv_packet() => return Err(Error::Unexpected { expected: "nothing", actual: "a packet" }),
            () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
        }
        a.send_packet(b"kept", &[])?;
        assert_eq!(b.recv_packet().await?.bytes, b"kept");
        Ok(())
    }

    #[test]
    fn into_async_outside_a_runtime_is_an_error() -> Result<(), Error> {
        let (a, _b) = Channel::pair()?;
        assert!(matches!(a.into_async(), Err(Error::NoRuntime)));
        Ok(())
    }
}
