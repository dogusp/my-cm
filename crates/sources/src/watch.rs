//! Noticing changes made to a source by others: inotify where the file system reports them, a
//! timer where it does not.
//!
//! inotify only sees changes made through the local kernel. On a network file system (NFS, SMB,
//! Ceph…) a colleague's save on another computer produces no event, and FUSE file systems
//! (sshfs, rclone, gvfs) deliver them only for some backends; so the kind of file system is read
//! with `fstatfs` ([`FsKind`]) and those are checked on a timer instead (every 10 seconds,
//! ARCHITECTURE section 3.1; the caller also refreshes when the window gains focus). Either way
//! the [`Watcher`] only says *when* to call [`crate::Source::refresh`]; the refresh finds *what*
//! changed, cheaply, by each file's size, inode and times.
//!
//! Each folder is watched through a descriptor opened the way a refresh opens it, one name at a
//! time without following symbolic links, and handed to inotify as `/proc/self/fd/<n>`: a folder
//! swapped for a link to somewhere else is never watched (a path given to inotify would be
//! followed through every link on the way).
//!
//! Events come in bursts (an editor writes a temporary file, renames it, changes its mode), so a
//! notice is sent once the folder has been quiet for 200 ms, or after one second of continuous
//! changes at most.

use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::error::WatchError;
use crate::fsops::{open_path, open_root};
use crate::names::ItemPath;

/// How often a source that cannot be watched is checked.
pub const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How long the folder must be quiet before a notice.
const QUIET: Duration = Duration::from_millis(200);
/// The longest a burst of changes delays a notice.
const MAX_DELAY: Duration = Duration::from_secs(1);
/// Room for many events per read; an event with the longest name needs 16 + 256 bytes.
const EVENT_BUFFER: usize = 64 * 1024;

/// The kind of file system a source is on, from the `f_type` of `statfs(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsKind {
    /// A local file system (ext4, XFS, Btrfs, tmpfs, ZFS…): inotify sees every change.
    Local,
    /// NFS.
    Nfs,
    /// SMB / CIFS.
    Smb,
    /// A FUSE file system (sshfs, rclone, gvfs, virtiofs, ntfs-3g…).
    Fuse,
    /// Another network or cluster file system, by name.
    Network(&'static str),
}

impl FsKind {
    /// The kind of the file system with this `statfs` magic number. Magic numbers not known to
    /// be remote are taken as local.
    pub fn from_magic(magic: u64) -> Self {
        match magic {
            0x6969 => Self::Nfs,
            0x517B | 0xFF53_4D42 | 0xFE53_4D42 => Self::Smb,
            0x6573_5546 => Self::Fuse,
            0x0102_1997 => Self::Network("9p"),
            0x00C3_6400 => Self::Network("Ceph"),
            0x5346_414F | 0x6B41_4653 => Self::Network("AFS"),
            0x7375_7245 => Self::Network("Coda"),
            0x0116_1970 => Self::Network("GFS2"),
            0x7461_636F => Self::Network("OCFS2"),
            0x0BD0_0BD0 => Self::Network("Lustre"),
            0x4750_4653 => Self::Network("GPFS"),
            0x786F_4256 => Self::Network("VirtualBox shared folder"),
            0x2003_0528 => Self::Network("OrangeFS"),
            0x564C => Self::Network("NCP"),
            _ => Self::Local,
        }
    }

    /// How a source on this file system is watched.
    pub fn watch_method(self) -> WatchMethod {
        match self {
            Self::Local => WatchMethod::Inotify,
            _ => WatchMethod::Poll(POLL_INTERVAL),
        }
    }

    /// Words for the settings screen ("NFS share").
    pub fn describe(self) -> &'static str {
        match self {
            Self::Local => "Local folder",
            Self::Nfs => "NFS share",
            Self::Smb => "SMB share",
            Self::Fuse => "Mounted folder",
            Self::Network(_) => "Network folder",
        }
    }
}

/// How a source is watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchMethod {
    /// inotify events.
    Inotify,
    /// A refresh at this interval.
    Poll(Duration),
}

/// Why the watcher says to refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// Something in a watched folder changed.
    Changed,
    /// More changes than the kernel could queue: some were lost, so refresh everything.
    Overflow,
    /// The timer of a polled source, or of a watched source whose folder went away.
    Tick,
}

/// Says when a source should be refreshed. Must be made and used inside a Tokio runtime with
/// I/O and time enabled (making one outside a runtime is refused).
#[derive(Debug)]
pub struct Watcher {
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Inotify(Box<Inotify>),
    Poll(Interval, Duration),
}

#[derive(Debug)]
struct Inotify {
    fd: AsyncFd<OwnedFd>,
    root: PathBuf,
    by_path: HashMap<ItemPath, i32>,
    by_wd: HashMap<i32, ItemPath>,
    /// Ticks while the source's own folder is not watched (it went away), so the caller
    /// refreshes and sees it come back.
    retry: Interval,
    buffer: Vec<MaybeUninit<u8>>,
    /// Events already read whose notice is not given yet (the burst is not over), and when it
    /// is given at the latest. Kept here, not in [`Inotify::changed`]'s locals, so a caller that
    /// stops waiting (a `select!` taking another branch) loses nothing: the next call goes on.
    burst: Option<(Notice, Instant)>,
}

fn interval(period: Duration) -> Interval {
    let mut interval = tokio::time::interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

impl Watcher {
    /// A watcher for the source at `root`. With [`WatchMethod::Inotify`] it watches nothing until
    /// [`Watcher::watch`] is given the source's folders; if inotify cannot be set up, the error
    /// says so and the caller uses [`WatchMethod::Poll`]. It must be made inside a Tokio
    /// runtime ([`WatchError::NoRuntime`] otherwise), and a polling period must not be zero.
    pub fn new(root: &Path, method: WatchMethod) -> Result<Self, WatchError> {
        // Timers and the reactor panic outside a runtime; refuse instead.
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(WatchError::NoRuntime);
        }
        let kind = match method {
            WatchMethod::Poll(period) if period.is_zero() => return Err(WatchError::ZeroPeriod),
            WatchMethod::Poll(period) => Kind::Poll(interval(period), period),
            WatchMethod::Inotify => {
                let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)
                    .map_err(|errno| WatchError::Inotify(errno.into()))?;
                // SAFETY: an `OwnedFd` is a valid open descriptor that stays open, and refers to
                // the same file description, until it is dropped or taken back with
                // `into_inner`; its `as_raw_fd` always returns that one descriptor.
                let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }
                    .map_err(|error| WatchError::Inotify(error.into_parts().1))?;
                Kind::Inotify(Box::new(Inotify {
                    fd,
                    root: root.to_path_buf(),
                    by_path: HashMap::new(),
                    by_wd: HashMap::new(),
                    retry: interval(POLL_INTERVAL),
                    buffer: vec![MaybeUninit::uninit(); EVENT_BUFFER],
                    burst: None,
                }))
            }
        };
        Ok(Self { kind })
    }

    /// How this watcher works.
    pub fn method(&self) -> WatchMethod {
        match &self.kind {
            Kind::Inotify(_) => WatchMethod::Inotify,
            Kind::Poll(_, period) => WatchMethod::Poll(*period),
        }
    }

    /// Watches exactly these folders of the source ([`crate::Source::directories`] after a
    /// refresh). Returns whether a folder was added: the caller then refreshes once more, since
    /// something may have been written into it before its watch existed. A folder that cannot be
    /// watched any more (it was removed, or replaced by a link) is skipped; running out of
    /// watches is an error, and the caller then polls instead.
    pub fn watch(&mut self, dirs: &[ItemPath]) -> Result<bool, WatchError> {
        let Kind::Inotify(state) = &mut self.kind else {
            return Ok(false);
        };
        let wanted: std::collections::HashSet<&ItemPath> = dirs.iter().collect();
        let gone: Vec<ItemPath> = state
            .by_path
            .keys()
            .filter(|p| !wanted.contains(p))
            .cloned()
            .collect();
        for path in gone {
            if let Some(wd) = state.by_path.remove(&path) {
                state.by_wd.remove(&wd);
                // Fails when the kernel already dropped it (the folder is gone); nothing to do.
                let _ = inotify::remove_watch(state.fd.get_ref(), wd);
            }
        }
        let flags = WatchFlags::CREATE
            | WatchFlags::DELETE
            | WatchFlags::MODIFY
            | WatchFlags::CLOSE_WRITE
            | WatchFlags::MOVED_FROM
            | WatchFlags::MOVED_TO
            | WatchFlags::ATTRIB
            | WatchFlags::DELETE_SELF
            | WatchFlags::MOVE_SELF
            | WatchFlags::ONLYDIR
            | WatchFlags::EXCL_UNLINK;
        // `DONT_FOLLOW` is not set: `/proc/self/fd/<n>` is a link to the folder already opened.
        let mut added = false;
        let Ok(root) = open_root(&state.root) else {
            // Not reachable now; the retry timer brings the caller back.
            return Ok(false);
        };
        for path in dirs {
            if state.by_path.contains_key(path) {
                continue;
            }
            let dir = match open_path(root.as_fd(), path) {
                Ok(dir) => dir,
                // Removed, or replaced by a link or a file, since the refresh.
                Err(error)
                    if matches!(
                        error.raw_os_error().map(Errno::from_raw_os_error),
                        Some(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS)
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(WatchError::Inotify(error)),
            };
            let by_fd = format!("/proc/self/fd/{}", dir.as_raw_fd());
            match inotify::add_watch(state.fd.get_ref(), by_fd.as_str(), flags) {
                Ok(wd) => {
                    state.by_path.insert(path.clone(), wd);
                    state.by_wd.insert(wd, path.clone());
                    added = true;
                }
                Err(Errno::ACCESS) => {}
                // No `/proc`: folders cannot be watched safely, so they are polled.
                Err(errno) => return Err(WatchError::Inotify(errno.into())),
            }
        }
        Ok(added)
    }

    /// Waits until the source should be refreshed.
    ///
    /// Cancel-safe: dropping the future before it is ready (a `tokio::select!` that takes
    /// another branch) loses no change; events already read are kept, and the next call gives
    /// their notice.
    pub async fn changed(&mut self) -> Result<Notice, WatchError> {
        match &mut self.kind {
            Kind::Poll(interval, _) => {
                interval.tick().await;
                Ok(Notice::Tick)
            }
            Kind::Inotify(state) => state.changed().await,
        }
    }
}

impl Inotify {
    async fn changed(&mut self) -> Result<Notice, WatchError> {
        // Every `.await` below is a point where the caller may stop waiting; whatever was read
        // before it is already in `self.burst`.
        loop {
            if let Some((notice, deadline)) = self.burst {
                // Wait for the burst to end: no event for `QUIET`, or `MAX_DELAY` in all.
                let wait = QUIET.min(deadline.saturating_duration_since(Instant::now()));
                if wait.is_zero() {
                    self.burst = None;
                    return Ok(notice);
                }
                let Ok(result) = tokio::time::timeout(wait, self.fd.readable_mut()).await else {
                    self.burst = None;
                    return Ok(notice);
                };
                let mut guard = result?;
                let found = drain(
                    guard.get_inner(),
                    &mut self.buffer,
                    &mut self.by_wd,
                    &mut self.by_path,
                )?;
                guard.clear_ready();
                if found == Some(Notice::Overflow) {
                    self.burst = Some((Notice::Overflow, deadline));
                }
                continue;
            }
            let root_watched = self.by_path.contains_key(&ItemPath::root());
            tokio::select! {
                result = self.fd.readable_mut() => {
                    let mut guard = result?;
                    let found = drain(guard.get_inner(), &mut self.buffer, &mut self.by_wd, &mut self.by_path)?;
                    guard.clear_ready();
                    if let Some(notice) = found {
                        self.burst = Some((notice, Instant::now() + MAX_DELAY));
                    }
                }
                _ = self.retry.tick(), if !root_watched => return Ok(Notice::Tick),
            }
        }
    }
}

/// Reads every queued event. Returns the notice they add up to, if any is relevant: events about
/// hidden names (my-cm's own temporary files) are not, since the rename that ends a write is.
fn drain(
    fd: &OwnedFd,
    buffer: &mut [MaybeUninit<u8>],
    by_wd: &mut HashMap<i32, ItemPath>,
    by_path: &mut HashMap<ItemPath, i32>,
) -> Result<Option<Notice>, WatchError> {
    let mut notice = None;
    let mut reader = inotify::Reader::new(fd, buffer);
    loop {
        let event = match reader.next() {
            Ok(event) => event,
            Err(Errno::AGAIN) => break,
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(WatchError::Io(errno.into())),
        };
        let flags = event.events();
        if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
            notice = Some(Notice::Overflow);
            continue;
        }
        if flags.contains(ReadFlags::IGNORED) {
            // The watch is gone (its folder was removed or moved away, or the file system was
            // unmounted).
            if let Some(path) = by_wd.remove(&event.wd()) {
                by_path.remove(&path);
            }
            notice.get_or_insert(Notice::Changed);
            continue;
        }
        let hidden = event
            .file_name()
            .is_some_and(|name| name.to_bytes().starts_with(b"."));
        if !hidden {
            notice.get_or_insert(Notice::Changed);
        }
    }
    Ok(notice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_file_systems_are_polled() {
        assert_eq!(FsKind::from_magic(0xEF53), FsKind::Local); // ext4
        assert_eq!(FsKind::from_magic(0x0102_1994), FsKind::Local); // tmpfs
        assert_eq!(FsKind::from_magic(0x9123_683E), FsKind::Local); // Btrfs
        assert_eq!(FsKind::from_magic(0x6969), FsKind::Nfs);
        assert_eq!(FsKind::from_magic(0xFF53_4D42), FsKind::Smb);
        assert_eq!(FsKind::from_magic(0xFE53_4D42), FsKind::Smb);
        assert_eq!(FsKind::from_magic(0x6573_5546), FsKind::Fuse);
        assert_eq!(FsKind::from_magic(0x00C3_6400), FsKind::Network("Ceph"));
        assert_eq!(FsKind::Local.watch_method(), WatchMethod::Inotify);
        for kind in [
            FsKind::Nfs,
            FsKind::Smb,
            FsKind::Fuse,
            FsKind::Network("9p"),
        ] {
            assert_eq!(kind.watch_method(), WatchMethod::Poll(POLL_INTERVAL));
        }
    }
}
