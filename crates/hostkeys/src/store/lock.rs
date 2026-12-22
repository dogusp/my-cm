//! The writers' lock of my-cm's own known_hosts file: who may run a read-change-rename of it,
//! in this process and across processes, within one deadline and in a fair order.
//!
//! Two layers, both needed:
//!
//! - **A turn among the threads of this process** ([`Queue`]): a first-come, first-served
//!   queue on a mutex and a condition variable. `std::sync::Mutex` alone is not fair (a
//!   thread that releases it can take it again before a woken waiter runs), and on NFS
//!   `flock(2)` is emulated with POSIX record locks, which belong to the process: they do not
//!   exclude its threads, and closing *any* descriptor of the lock file drops the process's
//!   lock. So only the thread holding the turn ever opens, locks or closes the lock files.
//! - **`flock(2)` across processes**, taken blocking (the kernel wakes a waiter the moment the
//!   lock is released, instead of a 10 ms poll that keeps losing to a process re-locking at
//!   once) and in two steps, the "gate" protocol: take the gate file, then the lock file, then
//!   let the gate go. Linux does not hand a released `flock` to the waiter queued longest: it
//!   wakes the waiters and the first to run wins, so a process that releases and re-locks in
//!   a tight loop would usually win again. With the gate, at most one process at a time waits
//!   for the lock file and every other one waits at the gate; a process that has just
//!   released the lock must queue at the gate behind the one already waiting, which then takes
//!   the lock without a rival. Measured with a small C program of the three ways on Linux 7.3
//!   (24 cores, load 90 to 130, 2026-12-22): a waiter against four processes re-locking at
//!   once with 2 ms holds waited 0.70 s on average (2.2 s at worst) with a 10 ms poll, 50 ms
//!   (170 ms) with a blocking `flock`, and 9 ms (42 ms) with the gate. Waiters at the gate
//!   still race when it opens, so the order across processes is fair in practice, not
//!   strictly first-come.
//!
//! A blocking `flock` cannot be given a timeout without signals, which a library must not
//! use. So a waiter thread takes the two files while the caller waits on a channel until the
//! deadline. A caller that gives up returns [`Failure::Busy`] and leaves the turn with the
//! waiter thread: once that thread has the gate it lets it go without taking the lock, or, if
//! it already waits for the lock file, it closes it the moment it gets it; then it ends and
//! the turn passes on. Nothing is leaked, the process never has more than one waiter thread
//! (it is started only by the holder of the turn, and the turn comes back only when it has
//! ended or handed the lock over), and it waits no longer than the writers of other
//! processes ahead of it keep the lock.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustix::fs::FlockOperation;

/// How long a writer waits for the others, threads and processes together, before giving up
/// with [`Failure::Busy`].
pub(super) const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Why the lock was not taken.
#[derive(Debug)]
pub(super) enum Failure {
    /// Another writer held it until the deadline. Nothing was done; trying again is safe.
    Busy,
    /// A lock file could not be opened or locked.
    Io(io::Error),
}

/// A first-come, first-served queue for one turn among the threads of this process.
pub(super) struct Queue {
    state: Mutex<QueueState>,
    changed: Condvar,
}

struct QueueState {
    /// The next ticket to hand out.
    next: u64,
    /// The tickets waiting, oldest first.
    waiting: VecDeque<u64>,
    /// Whether a [`Turn`] is out.
    held: bool,
}

impl Queue {
    /// An empty queue.
    pub(super) const fn new() -> Self {
        Self {
            state: Mutex::new(QueueState {
                next: 0,
                waiting: VecDeque::new(),
                held: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, QueueState> {
        // No code panics while holding this mutex (it only moves integers), so a poisoned one
        // still guards a consistent state.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until every thread queued before this one has had its turn and the turn is free,
    /// or until `deadline`.
    fn take(&'static self, deadline: Instant) -> Result<Turn, Failure> {
        let mut state = self.state();
        let ticket = state.next;
        state.next = state.next.wrapping_add(1);
        state.waiting.push_back(ticket);
        loop {
            if !state.held && state.waiting.front() == Some(&ticket) {
                state.waiting.pop_front();
                state.held = true;
                return Ok(Turn { queue: self });
            }
            let now = Instant::now();
            if now >= deadline {
                state.waiting.retain(|&waiting| waiting != ticket);
                drop(state);
                // This ticket may have been the first: the next one may go now.
                self.changed.notify_all();
                return Err(Failure::Busy);
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// How many threads wait for a turn (for tests).
    #[cfg(test)]
    fn waiting(&self) -> usize {
        self.state().waiting.len()
    }
}

/// A thread's turn; the next thread in the queue gets it when this is dropped.
struct Turn {
    queue: &'static Queue,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.queue.state().held = false;
        self.queue.changed.notify_all();
    }
}

/// The writers' lock, held: the lock file locked, and this process's turn. Dropping it closes
/// the lock file (which releases the `flock`) and only then passes the turn on.
pub(super) struct WritersLock {
    // Field order is drop order: the file must be closed before another thread of this
    // process may open it (on NFS that close would drop the other thread's lock).
    _lock: File,
    _turn: Turn,
}

/// What the waiter thread owns until it has the lock or gives up. Fields are dropped in this
/// order: both files are closed before the turn passes on.
struct Waiting {
    gate: File,
    lock: File,
    turn: Turn,
}

impl WritersLock {
    /// Takes the lock: a turn in `queue` among this process's threads, then `gate` and `lock`
    /// with `flock(2)`, all before `deadline`. Both files are created if missing (mode 0600,
    /// never through a symbolic link).
    pub(super) fn acquire(
        queue: &'static Queue,
        gate: &Path,
        lock: &Path,
        deadline: Instant,
    ) -> Result<Self, Failure> {
        let turn = queue.take(deadline)?;
        if Instant::now() >= deadline {
            // The turn came just too late: no files opened, no thread for a zero wait.
            drop(turn);
            return Err(Failure::Busy);
        }
        // The files are opened under the turn and closed before it is given back.
        let gate = match open_lock_file(gate) {
            Ok(file) => file,
            Err(error) => {
                drop(turn);
                return Err(Failure::Io(error));
            }
        };
        let lock = match open_lock_file(lock) {
            Ok(file) => file,
            Err(error) => {
                drop((gate, turn));
                return Err(Failure::Io(error));
            }
        };
        let waiting = Waiting { gate, lock, turn };
        let (sender, receiver) = mpsc::sync_channel(1);
        let abandoned = Arc::new(AtomicBool::new(false));
        let waiter_abandoned = Arc::clone(&abandoned);
        std::thread::Builder::new()
            .name("my-cm known_hosts lock".to_owned())
            .spawn(move || {
                let outcome = wait_for_files(waiting, &waiter_abandoned);
                if let Some(outcome) = outcome {
                    // Fails only when the caller gave up meanwhile: the lock it carries is
                    // dropped with the error, released at once.
                    drop(sender.send(outcome));
                }
            })
            .map_err(Failure::Io)?;
        match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(outcome) => outcome.map_err(Failure::Io),
            Err(RecvTimeoutError::Timeout) => {
                abandoned.store(true, Ordering::Release);
                // Dropping the receiver drops a lock sent after the timeout, releasing it.
                drop(receiver);
                Err(Failure::Busy)
            }
            Err(RecvTimeoutError::Disconnected) => Err(Failure::Io(io::Error::other(
                "the known hosts lock waiter stopped",
            ))),
        }
    }
}

/// Runs in the waiter thread: the gate, then the lock, then the gate let go. `None` when the
/// caller gave up meanwhile; everything taken has been released then.
///
/// `waiting` stays whole until the lock is handed over, so that whatever ends this function,
/// an unwinding panic included, drops it in its field order: both files closed before the
/// turn passes on (on NFS, a close after another thread of this process took the lock would
/// drop that thread's lock).
fn wait_for_files(
    waiting: Waiting,
    abandoned: &AtomicBool,
) -> Option<Result<WritersLock, io::Error>> {
    if let Err(error) = flock_blocking(&waiting.gate) {
        drop(waiting);
        return Some(Err(error));
    }
    if abandoned.load(Ordering::Acquire) {
        drop(waiting);
        return None;
    }
    if let Err(error) = flock_blocking(&waiting.lock) {
        drop(waiting);
        return Some(Err(error));
    }
    if abandoned.load(Ordering::Acquire) {
        drop(waiting);
        return None;
    }
    // Closing the gate releases it: the next process may queue for the lock file. Moving the
    // fields out is the last step and cannot panic.
    let Waiting { gate, lock, turn } = waiting;
    drop(gate);
    Some(Ok(WritersLock {
        _lock: lock,
        _turn: turn,
    }))
}

/// An exclusive `flock`, waiting as long as it takes (retried when a signal interrupts it).
fn flock_blocking(file: &File) -> io::Result<()> {
    loop {
        match rustix::fs::flock(file, FlockOperation::LockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
}

/// Opens (creating it if missing, mode 0600) a lock file, never through a symbolic link, and
/// checks it is a regular file.
fn open_lock_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the lock file is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod tests;
