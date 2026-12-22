//! Taking the worker's end of its IPC channel from the descriptor the main process placed it on.

use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd};

use my_cm_ipc::Channel;
use my_cm_worker::CHANNEL_FD;
use rustix::io::FdFlags;

/// Why the channel could not be taken.
#[derive(Debug)]
pub(crate) enum TakeError {
    /// Descriptor [`CHANNEL_FD`] is not open.
    NotOpen,
    /// It is open but not a Unix sequenced-packet socket.
    NotAChannel,
}

/// Takes descriptor [`CHANNEL_FD`] as the channel, once, at the start of `main`.
pub(crate) fn take() -> Result<Channel, TakeError> {
    // `BorrowedFd` may only be made for an open descriptor, so the number is checked with the raw
    // call first. `rustix` has no `fcntl` on a bare number, so `libc` is used.
    // SAFETY: F_GETFD only reads the flags of a descriptor number; on a number that is not open
    // it fails with EBADF and touches nothing.
    if unsafe { libc::fcntl(CHANNEL_FD, libc::F_GETFD) } < 0 {
        return Err(TakeError::NotOpen);
    }
    // SAFETY: CHANNEL_FD is open (checked just above, and nothing in this single-threaded process
    // closes descriptors in between); the borrow ends before the descriptor is taken below.
    let borrowed = unsafe { BorrowedFd::borrow_raw(CHANNEL_FD) };
    let flags = rustix::io::fcntl_getfd(borrowed).map_err(|_| TakeError::NotOpen)?;
    // The worker starts no program (and its sandbox forbids `execve`); close-on-exec anyway, so
    // the channel could never leak into one.
    rustix::io::fcntl_setfd(borrowed, flags | FdFlags::CLOEXEC).map_err(|_| TakeError::NotOpen)?;
    // SAFETY: the descriptor is open (checked above) and nothing else in this process owns it:
    // the main process placed it on CHANNEL_FD for the worker, the standard library opens only
    // descriptors 0 to 2 before `main` (and only when they are closed), and this function is
    // called once, before anything else in the worker opens a descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(CHANNEL_FD) };
    Channel::from_fd(owned).map_err(|_| TakeError::NotAChannel)
}
