//! The typed errors of the IPC crate.
//!
//! Every error a peer can cause is a value here, never a panic. A protocol violation is not
//! recovered from: the main process ends the session of a worker whose channel reports one.

use std::io;

/// Everything that can go wrong on a channel, in a message or with a shared buffer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The other side closed its end: every packet it sent has been received (nothing is left
    /// queued) and the kernel reports the end of the stream (`POLLRDHUP`), or a send found the
    /// other end gone.
    #[error("the other side closed the channel")]
    Closed,

    /// An empty packet arrived (from an open peer, or followed by more packets). No message is
    /// empty; only a misbehaving peer sends one.
    #[error("an empty packet arrived")]
    EmptyPacket,

    /// The worker is not reading its messages: the main process's send would have had to wait.
    /// The main process sends only small, rare messages and never waits on a worker, so this ends
    /// the session.
    #[error("the worker is not reading its messages")]
    PeerBacklogged,

    /// The other side did not answer in time (the handshake's deadline).
    #[error("the other side did not answer in time")]
    Timeout,

    /// A system call on the channel or on a descriptor failed.
    #[error("system call failed")]
    Io(#[from] io::Error),

    /// A packet to send is empty or larger than [`crate::MAX_PACKET_BYTES`].
    #[error("a packet of {len} bytes cannot be sent (1 to {max} bytes)")]
    PacketSize {
        /// The size of the packet.
        len: usize,
        /// The largest packet allowed.
        max: usize,
    },

    /// A received packet was larger than [`crate::MAX_PACKET_BYTES`] and the kernel cut it
    /// (`MSG_TRUNC`).
    #[error("a received packet was larger than {max} bytes")]
    Truncated {
        /// The largest packet allowed.
        max: usize,
    },

    /// A received packet carried more descriptors than [`crate::MAX_FDS_PER_PACKET`], so the
    /// kernel cut its control data (`MSG_CTRUNC`). The descriptors that did arrive were closed.
    #[error("a received packet carried more file descriptors than allowed")]
    ControlTruncated,

    /// More descriptors were given to send than one packet may carry.
    #[error("{count} file descriptors cannot be sent in one packet (at most {max})")]
    TooManyFds {
        /// The number of descriptors given.
        count: usize,
        /// The most one packet may carry.
        max: usize,
    },

    /// A message arrived with, or was to be sent with, a different number of descriptors than its
    /// type carries. Received descriptors were closed.
    #[error("message {message} carries {expected} file descriptors, not {actual}")]
    FdCount {
        /// The message's variant name.
        message: &'static str,
        /// What the message type carries.
        expected: usize,
        /// What came with it.
        actual: usize,
    },

    /// The bytes of a received packet are not a valid message.
    #[error("malformed message")]
    Decode(#[source] CodecError),

    /// A message could not be encoded within [`crate::MAX_PACKET_BYTES`].
    #[error("message could not be encoded")]
    Encode(#[source] CodecError),

    /// A received packet holds a valid message followed by bytes that belong to none.
    #[error("{extra} bytes after the end of the message")]
    TrailingBytes {
        /// How many bytes were left over.
        extra: usize,
    },

    /// The other side speaks a different protocol version: one of the two executables was
    /// replaced (for example by a package update) while the other was running.
    #[error("protocol version mismatch: this side speaks {ours}, the other side {theirs}")]
    VersionMismatch {
        /// [`crate::PROTOCOL_VERSION`] of this side.
        ours: u32,
        /// The version the other side sent.
        theirs: u32,
    },

    /// A valid message arrived at a moment the protocol does not allow it (a second hello, or
    /// anything but a hello first).
    #[error("unexpected message {actual}, expected {expected}")]
    Unexpected {
        /// What the protocol allowed here.
        expected: &'static str,
        /// The variant that arrived.
        actual: &'static str,
    },

    /// A received file descriptor is not what its message says it is.
    #[error("file descriptor refused")]
    FdRejected(#[from] FdRejection),

    /// The main process tried to send something that needs a running session (a socket, a
    /// released buffer) before the worker reported it is ready, or after it stopped.
    #[error("cannot send {message} while the worker is not running its session")]
    NotRunning {
        /// The message that was not sent.
        message: &'static str,
    },

    /// The async types need a Tokio runtime with I/O and time enabled, and none is running on
    /// this thread.
    #[error("no Tokio runtime is running on this thread")]
    NoRuntime,

    /// A buffer geometry is outside the limits.
    #[error("invalid buffer geometry")]
    Geometry(#[from] GeometryError),

    /// A framebuffer message breaks the buffer hand-over protocol.
    #[error("framebuffer protocol violated")]
    Frame(#[from] FrameError),

    /// A value is longer than its bounded type allows.
    #[error("value too long")]
    TooLong(#[from] LengthError),
}

impl From<rustix::io::Errno> for Error {
    fn from(errno: rustix::io::Errno) -> Self {
        Error::Io(errno.into())
    }
}

/// The reason a `postcard` encoding or decoding failed. Opaque so that the codec stays an
/// implementation detail; its text names the failure.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CodecError(pub(crate) postcard::Error);

/// Why a received file descriptor was refused. The descriptor itself is closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FdRejection {
    /// A socket was expected and this is another kind of file.
    #[error("not a socket")]
    NotASocket,
    /// The socket is of the wrong address family.
    #[error("wrong socket address family")]
    WrongSocketFamily,
    /// The socket is of the wrong type (stream, datagram, sequenced packets).
    #[error("wrong socket type")]
    WrongSocketType,
    /// The socket is not TCP (for example SCTP or MPTCP over a stream socket).
    #[error("socket is not TCP")]
    WrongSocketProtocol,
    /// A connected socket was expected and this one is listening.
    #[error("socket is listening, not connected")]
    ListeningSocket,
    /// A connected socket was expected and this one has no peer.
    #[error("socket is not connected")]
    NotConnected,
    /// The descriptor is not open for reading.
    #[error("descriptor is not open for reading")]
    NotReadable,
    /// A shared buffer was expected and this is not a regular file.
    #[error("not a regular file")]
    NotARegularFile,
    /// A shared buffer was expected and this file does not live in shared memory (`memfd`). Huge
    /// page memfds are refused too: reading them can raise `SIGBUS` when huge pages run out.
    #[error("not a shared-memory file")]
    NotSharedMemory,
    /// The buffer is not sealed against shrinking, growing and further sealing.
    #[error("buffer is missing seals (has {present:#x})")]
    MissingSeals {
        /// The seals the file has (`F_GET_SEALS`).
        present: u32,
    },
    /// The buffer has fewer allocated bytes than its size, so it has holes. Reading a hole makes
    /// the kernel allocate a page at that moment, which can fail (`SIGBUS` under strict
    /// overcommit); the worker allocates every page before it sends a buffer. The count alone
    /// cannot prove there is no hole (blocks past the end count too); the worker's sandbox,
    /// which allows `fallocate` only with mode 0, closes that gap.
    #[error("buffer has {allocated} of {expected} bytes allocated")]
    Sparse {
        /// The bytes the buffer needs.
        expected: u64,
        /// The bytes allocated (`st_blocks` × 512).
        allocated: u64,
    },
    /// The buffer's size differs from the size its message states.
    #[error("buffer is {actual} bytes, its message says {expected}")]
    WrongSize {
        /// The size the geometry gives.
        expected: u64,
        /// The size of the file.
        actual: u64,
    },
    /// A secret's file is larger than its message allows.
    #[error("secret file is {actual} bytes, at most {max} allowed")]
    TooLarge {
        /// The most the receiver takes.
        max: u64,
        /// The size of the file.
        actual: u64,
    },
    /// A listening socket was expected and this one is not listening.
    #[error("socket is not listening")]
    NotListening,
    /// A listening socket was expected on this computer's loopback address and this one is
    /// bound elsewhere.
    #[error("socket is not bound to the loopback address")]
    NotLoopback,
}

/// Why a buffer geometry was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GeometryError {
    /// Width or height is zero or above [`crate::MAX_DIMENSION`].
    #[error("{width}x{height} is outside 1..={max} pixels per side")]
    Dimensions {
        /// The width given.
        width: u32,
        /// The height given.
        height: u32,
        /// The largest side allowed.
        max: u32,
    },
    /// The buffer would be larger than [`crate::MAX_BUFFER_BYTES`].
    #[error("buffer would be larger than {max} bytes")]
    TooLarge {
        /// The largest buffer allowed.
        max: usize,
    },
}

/// Why a framebuffer message breaks the hand-over protocol of ARCHITECTURE section 2.4.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Damage names a buffer the worker never sent.
    #[error("buffer {0} is unknown")]
    UnknownBuffer(u8),
    /// The worker replaced or damaged a buffer the main process still holds.
    #[error("buffer {0} is held by the main process")]
    BufferHeld(u8),
    /// The main process released a buffer it does not hold.
    #[error("buffer {0} is not held by the main process")]
    BufferNotHeld(u8),
    /// A damage message without rectangles.
    #[error("damage without rectangles")]
    EmptyDamage,
    /// A rectangle that is empty or reaches outside its buffer.
    #[error("rectangle {x},{y} {width}x{height} lies outside the buffer")]
    RectOutOfBounds {
        /// Left edge.
        x: u32,
        /// Top edge.
        y: u32,
        /// Width.
        width: u32,
        /// Height.
        height: u32,
    },
    /// The worker has no framebuffers yet (no geometry was set).
    #[error("no framebuffers yet")]
    NoBuffers,
    /// The destination of a rectangle copy has the wrong length.
    #[error("destination holds {actual} bytes, the rectangle needs {expected}")]
    Destination {
        /// The bytes the rectangle needs.
        expected: usize,
        /// The bytes the destination has.
        actual: usize,
    },
}

/// A value longer than its bounded type allows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{len} is more than the {max} allowed")]
pub struct LengthError {
    /// The length given (bytes for strings, elements for vectors).
    pub len: usize,
    /// The maximum of the type.
    pub max: usize,
}
