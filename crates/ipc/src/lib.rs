//! Messages, file descriptors and shared buffers between the my-cm main process and its session
//! workers (ARCHITECTURE section 2.4).
//!
//! The main process treats everything a worker sends as hostile: a worker runs a protocol against
//! a remote server and may have been taken over by it. This crate is the wall between the two:
//!
//! - [`Channel`]: one `socketpair(AF_UNIX, SOCK_SEQPACKET)` per worker, one message per packet
//!   of at most [`MAX_PACKET_BYTES`], file descriptors passed with `SCM_RIGHTS`; truncated
//!   packets, truncated control data, empty packets and surplus descriptors are refused, and every
//!   received descriptor is owned (and so closed) from the moment it arrives.
//! - [`ToWorker`] and [`FromWorker`]: one `enum` per direction, encoded with `postcard`; every
//!   variable-length field is a [`BoundedString`] or [`BoundedVec`] whose maximum is enforced while
//!   decoding, so a hostile peer cannot make the decoder allocate more than the bounds allow.
//! - [`AsyncMainEndpoint`], [`WorkerEndpoint`] and [`AsyncWorkerEndpoint`]: the typed ends. They
//!   exist only after the version handshake succeeded, send only their own direction, check every
//!   attached descriptor on arrival ([`ReadOnlyBuffer::from_fd`], [`ConnectedSocket::from_fd`]),
//!   and on the main side keep the session's message order. The main process never waits on a
//!   worker: its sends are tried once and its handshake has a deadline.
//! - [`WritableBuffer`], [`ReadOnlyBuffer`], [`HeldFrame`]: sealed, fully allocated `memfd`
//!   framebuffers, the damage rectangles that say what changed in them, and the release that hands
//!   them back; the endpoints own the buffers and enforce the hand-over.
//!
//! # Blocking and async
//!
//! The packet code is written once, against a borrowed descriptor and a flag that says whether to
//! wait. The worker does its handshake and sandbox setup with the blocking [`WorkerEndpoint`],
//! before it starts a runtime, then turns it into an [`AsyncWorkerEndpoint`]
//! ([`WorkerEndpoint::into_async`]). The main process uses [`AsyncMainEndpoint`] only.
//!
//! # Helpers
//!
//! Helper processes that are not session workers (the portal helper, the vault-client helper)
//! speak their own message pair over the same channel, with the same packets, bounds and frozen
//! hello: [`HelperMessage`], [`AsyncHelperClient`] on the main side, [`HelperEndpoint`] and
//! [`AsyncHelperEndpoint`] on the helper's. A message carries exactly the descriptors its type
//! states ([`HelperMessage::fd_count`]); the portal helper's carry none.
//!
//! The vault-client helper's messages are in [`vault`]. A secret it is handed or hands back
//! travels in a one-shot sealed `memfd` ([`SecretFd`]), never in a message; a loopback listener
//! the broker opened for it is checked on arrival ([`ListeningSocket`]); a secret decoded from an
//! answer is [`WipedText`].

mod bounded;
mod channel;
mod endpoint;
mod error;
mod fds;
mod frames;
mod helper;
mod message;
mod secret_fd;
mod shm;
pub mod vault;
mod wiped;

pub use bounded::{BoundedString, BoundedVec};
pub use channel::{Channel, MAX_FDS_PER_PACKET};
pub use endpoint::{
    AsyncMainEndpoint, AsyncWorkerEndpoint, MainCommand, WorkerEndpoint, WorkerEvent,
};
pub use error::{CodecError, Error, FdRejection, FrameError, GeometryError, LengthError};
pub use fds::{ConnectedSocket, ListeningSocket};
pub use frames::{FrameTarget, HeldFrame};
pub use helper::{AsyncHelperClient, AsyncHelperEndpoint, HelperEndpoint, HelperMessage};
pub use message::{
    BufferId, DamageRect, FatalKind, FatalReport, FromWorker, LandlockStatus, MAX_BUFFERS,
    MAX_DAMAGE_RECTS, MAX_FATAL_DETAIL_BYTES, NamespaceStatus, SandboxReport, SocketId, ToWorker,
};
pub use secret_fd::{MAX_SECRET_FD_BYTES, SecretFd};
pub use shm::{
    BufferGeometry, MAX_BUFFER_BYTES, MAX_DIMENSION, PixelFormat, ReadOnlyBuffer, WritableBuffer,
};
pub use wiped::WipedText;

/// The version of the message protocol. Both sides send it in their first message and stop on a
/// mismatch ([`Error::VersionMismatch`]); it changes whenever an encoded message changes.
///
/// 2 (2026-12-22): [`SandboxReport`] carries the namespace facts ([`NamespaceStatus`]) instead of
/// one flag.
pub const PROTOCOL_VERSION: u32 = 2;

/// The largest packet either side sends or accepts, in bytes. Bulk data never travels in
/// messages: framebuffers go through shared memory.
pub const MAX_PACKET_BYTES: usize = 64 * 1024;
