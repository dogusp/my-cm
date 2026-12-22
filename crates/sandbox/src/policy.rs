//! The confinement policy: what a confined process may still do.
//!
//! A policy names folders by open directory descriptors (the broker opens them and hands them
//! over; paths mean nothing inside an empty root), the descriptors the process keeps, the extra
//! groups of system calls its session kind needs, and whether reduced isolation is acceptable.

use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

/// How a confined process may use an allowed folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirAccess {
    /// List the folder and read files in it, below it too.
    ReadOnly,
    /// Also create, write, truncate, rename and remove regular files and folders. Never
    /// executables, symbolic links, device nodes, named pipes or sockets.
    ReadWrite,
}

/// Groups of system calls a session kind can add to the base allow-list.
///
/// The base allow-list (always present) is what a Tokio worker needs to compute and talk over
/// the descriptors it was given: memory, threads, futexes, epoll, eventfd, timers, reading and
/// writing, `sendmsg`/`recvmsg` with `SCM_RIGHTS`, sealed `memfd`s and their mappings. A worker
/// crate adds a group for what one session kind needs beyond that; nothing is added by editing
/// a list of numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SyscallGroup {
    /// Work with files below the allowed folders: create folders, remove, rename, list, sync,
    /// set times and modes, lock. Added on its own when the policy allows a folder;
    /// Landlock decides which paths these calls reach.
    FolderFiles,
    /// `accept4` on listening sockets the broker passed in (SSH local tunnels).
    AcceptConnections,
    /// `setsockopt` on sockets the process holds (`TCP_NODELAY`, keep-alive).
    SocketOptions,
}

impl SyscallGroup {
    /// Every group, for tests and for documentation.
    pub const ALL: [Self; 3] = [
        Self::FolderFiles,
        Self::AcceptConnections,
        Self::SocketOptions,
    ];
}

/// Whether a process may run with seccomp and hygiene alone when the kernel offers neither
/// Landlock ABI 4 nor user namespaces (ARCHITECTURE 2.2: the user allows it explicitly, and every
/// session then says so in its header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReducedIsolation {
    /// Refuse to run: [`confine`](crate::confine) returns
    /// [`Error::InsufficientIsolation`](crate::Error::InsufficientIsolation).
    #[default]
    Refuse,
    /// Run with what is available and say so in the report.
    Allow,
}

/// The default limit on a confined process's open descriptors (`RLIMIT_NOFILE`, soft and hard).
///
/// A worker needs about twenty: standard input, output and error, the IPC socket, its server
/// connection, epoll and eventfd, two framebuffers, a folder or two. The limit also caps the
/// descriptors it can keep in flight in `SCM_RIGHTS` messages, which the kernel counts per user
/// and checks against the sender's limit; a low limit stops a compromised worker from hoarding
/// them until the main process's own sends fail with `ETOOMANYREFS`. 128 rather than 64 because
/// the in-flight count is shared by every process of the user (the desktop's other programs
/// included), so a lower limit would make a healthy worker's sends fail by chance.
///
/// It must stay at 128 or below. Every worker holds a Unix stream pair (Tokio's signal driver),
/// so it can send descriptors to itself and keep them in flight as long as it lives, and build
/// reference cycles for the kernel's Unix garbage collector (CVE-2021-0920, CVE-2024-26923).
/// Seccomp cannot refuse that (Chrome's renderer accepts the same exposure); this limit is what
/// keeps the in-flight count of all workers together below the limits of the user's other
/// programs (ARCHITECTURE 10.5). A session kind that holds many connections (SSH tunnels)
/// raises it with [`Policy::max_open_files`].
pub const DEFAULT_MAX_OPEN_FILES: u64 = 128;

// The bound above, checked when building: descriptors in flight are not filtered (its rustdoc).
const _: () = assert!(DEFAULT_MAX_OPEN_FILES <= 128);

/// A folder the confined process may use, by its open directory descriptor.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AllowedDir<'fd> {
    pub(crate) fd: BorrowedFd<'fd>,
    pub(crate) access: DirAccess,
}

/// What a confined process may still do. Built by the worker from what the main process told it,
/// then given to [`confine`](crate::confine).
///
/// ```
/// # use std::os::fd::AsFd;
/// # let dir = std::fs::File::open(std::env::temp_dir()).unwrap();
/// # let ipc = std::fs::File::open("/dev/null").unwrap();
/// use my_cm_sandbox::{DirAccess, Policy, SyscallGroup};
///
/// let policy = Policy::new()
///     .keep_fd(ipc.as_fd())
///     .allow_dir(dir.as_fd(), DirAccess::ReadWrite)
///     .allow_syscalls(SyscallGroup::SocketOptions);
/// ```
#[derive(Debug, Clone)]
pub struct Policy<'fd> {
    pub(crate) dirs: Vec<AllowedDir<'fd>>,
    pub(crate) keep: Vec<BorrowedFd<'fd>>,
    pub(crate) groups: BTreeSet<SyscallGroup>,
    pub(crate) reduced: ReducedIsolation,
    pub(crate) max_open_files: u64,
    pub(crate) namespaces: bool,
    pub(crate) landlock: bool,
    pub(crate) name_resolution: bool,
    pub(crate) report_denied_calls: bool,
    pub(crate) dumpable: bool,
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self {
            dirs: Vec::new(),
            keep: Vec::new(),
            groups: BTreeSet::new(),
            reduced: ReducedIsolation::Refuse,
            max_open_files: DEFAULT_MAX_OPEN_FILES,
            namespaces: true,
            landlock: true,
            name_resolution: false,
            report_denied_calls: false,
            dumpable: false,
        }
    }
}

impl<'fd> Policy<'fd> {
    /// A policy that allows nothing beyond the base allow-list: no folders, no descriptors but
    /// standard input, output and error, at most [`DEFAULT_MAX_OPEN_FILES`] open descriptors.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the limit on open descriptors (soft and hard `RLIMIT_NOFILE`; default
    /// [`DEFAULT_MAX_OPEN_FILES`]). It must be above every kept descriptor's number. A higher
    /// limit also lets the process keep more descriptors in flight (see the default's rustdoc).
    #[must_use]
    pub fn max_open_files(mut self, limit: u64) -> Self {
        self.max_open_files = limit;
        self
    }

    /// Keeps a descriptor open (the IPC socket, a one-shot credential `memfd`). Every descriptor
    /// not kept is closed by [`confine`](crate::confine); standard input, output and error are
    /// always kept, so a later `open` can never land on them.
    #[must_use]
    pub fn keep_fd(mut self, fd: BorrowedFd<'fd>) -> Self {
        self.keep.push(fd);
        self
    }

    /// Allows a folder, below which the process may work as `access` says. The descriptor is kept
    /// open; the process reaches the files with `openat` relative to it.
    #[must_use]
    pub fn allow_dir(mut self, fd: BorrowedFd<'fd>, access: DirAccess) -> Self {
        self.dirs.push(AllowedDir { fd, access });
        self
    }

    /// Adds a group of system calls the session kind needs.
    #[must_use]
    pub fn allow_syscalls(mut self, group: SyscallGroup) -> Self {
        self.groups.insert(group);
        self
    }

    /// Accepts reduced isolation (seccomp and hygiene alone) on a kernel that offers neither
    /// Landlock ABI 4 nor user namespaces. Only after the user allowed it explicitly.
    #[must_use]
    pub fn allow_reduced_isolation(mut self) -> Self {
        self.reduced = ReducedIsolation::Allow;
        self
    }

    /// Leaves the process in the namespaces it runs in, without the namespace wall (no private
    /// network, no empty root). Landlock ABI 4 or newer is then the only wall, and without it
    /// [`confine`](crate::confine) refuses (or reports reduced isolation, if accepted).
    #[must_use]
    pub fn without_namespaces(mut self) -> Self {
        self.namespaces = false;
        self
    }

    /// Leaves the process dumpable (`PR_SET_DUMPABLE` stays as it is; core dumps are still off,
    /// `RLIMIT_CORE` 0). For my-cm's portal helper only: `xdg-desktop-portal` tells host,
    /// Flatpak and Snap programs apart by opening the caller's `/proc/<pid>/root`, which the
    /// kernel refuses for a process that is not dumpable, so every portal call of one fails.
    ///
    /// **What this gives away**: the user's processes that Yama lets trace this one (its
    /// ancestors with `ptrace_scope` 1, the kernel's default when Yama is built in; every process
    /// of the user with `ptrace_scope` 0, which some distributions ship) can attach to it and
    /// read its memory, and its `/proc/<pid>` files belong to the user. Only a process that holds
    /// no secret may use it.
    /// The seccomp filter still refuses `ptrace` and `PR_SET_DUMPABLE` to the process itself.
    ///
    /// Only with [`without_namespaces`](Self::without_namespaces), and never for a name
    /// resolver ([`confine`](crate::confine) refuses with
    /// [`Error::DumpableWithNamespaces`](crate::Error::DumpableWithNamespaces)).
    #[must_use]
    pub fn stay_dumpable(mut self) -> Self {
        self.dumpable = true;
        self
    }

    /// Makes this the policy of a name-resolver process (the broker's resolver helper), which
    /// calls `getaddrinfo(3)` and so must reach the system's resolvers. On top of the base
    /// allow-list:
    ///
    /// - before confining, [`confine`](crate::confine) loads the NSS modules the `hosts:` line of
    ///   `/etc/nsswitch.conf` names, since no new code can be mapped afterwards (`dlopen` searches
    ///   the program's `RUNPATH`, so the program that confines itself must have none; my-cm's
    ///   worker is tested for that, and its environment is empty, so no `LD_LIBRARY_PATH`);
    /// - a file wall, always: Landlock (any ABI) reading `/etc/hosts`, `/etc/nsswitch.conf`,
    ///   `/etc/resolv.conf` (and the file it links to), `/etc/host.conf`, `/etc/gai.conf`,
    ///   `/etc/mdns.allow` and `/proc/sys/net/ipv6/conf/all/disable_ipv6`, nothing else; or,
    ///   without Landlock, an empty read-only root holding only those files, in user and mount
    ///   namespaces of its own (no network namespace: it needs the host's network). Reduced
    ///   isolation is never accepted ([`Error::ReducedNameResolution`](crate::Error));
    /// - Landlock, as far as the kernel can: connecting to the Unix sockets of systemd-resolved,
    ///   nscd and Avahi only (ABI 9); TCP to port 53 only (ABI 4); UDP to port 53, and port 0 for
    ///   the source-address probes of RFC 6724 sorting (ABI 10);
    /// - seccomp: `socket` for TCP and UDP over IPv4 and IPv6, Unix stream and datagram sockets
    ///   and `NETLINK_ROUTE`; `connect`, `bind`, `sendto`, `sendmmsg`, `recvmmsg`; the socket
    ///   options the resolvers set; `ioctl` `SIOCGIFINDEX`; `access`. Unix sockets are refused
    ///   (`EAFNOSUPPORT`, so glibc falls back to DNS through `resolv.conf`) unless Landlock
    ///   ABI 9 restricts which ones can be reached; extended attributes answer `ENOTSUP`.
    ///
    /// **What an exploited resolver can still do**, while it lives (one lookup): read the files
    /// above (the host table, the resolver configuration); list the computer's interface
    /// addresses, routes and neighbours through `NETLINK_ROUTE`; send TCP and UDP to port 53, and
    /// UDP to port 0, of any host (Landlock rules name ports, never addresses), and below
    /// Landlock ABI 4 (TCP) or 10 (UDP) to any port of any host; bind abstract Unix socket names;
    /// and learn whether any path exists (`access`, `stat`). It cannot read any other file, start
    /// a program, map new code, or reach the user's other sockets.
    #[must_use]
    pub fn for_name_resolution(mut self) -> Self {
        // `confine` decides on namespaces for a resolver itself: only without Landlock.
        self.name_resolution = true;
        self.namespaces = false;
        self
    }

    /// Skips Landlock, so the tests can prove that the namespace wall holds on its own. The
    /// report says Landlock was not applied, and the verdict is taken without it. Exists only
    /// with the `test-switches` feature, which nothing but this crate's own tests turns on.
    #[cfg(feature = "test-switches")]
    #[doc(hidden)]
    #[must_use]
    pub fn without_landlock_for_tests(mut self) -> Self {
        self.landlock = false;
        self
    }

    /// A call the filter does not allow ends the process with exit status 159 (128 + `SIGSYS`)
    /// after writing `seccomp denied system call <number>` to standard error, instead of the
    /// silent `SIGSYS` kill: `SECCOMP_RET_TRAP` and a `SIGSYS` handler, so a test that fails on
    /// a machine nobody can log in to (CI) names the call. Weaker than the kill (a handler of
    /// the process's own could ignore the signal), so it exists only with the `test-switches`
    /// feature, which nothing but this crate's own tests turns on.
    #[cfg(feature = "test-switches")]
    #[doc(hidden)]
    #[must_use]
    pub fn report_denied_calls_for_tests(mut self) -> Self {
        self.report_denied_calls = true;
        self
    }

    /// The descriptors that stay open, sorted and unique: 0, 1, 2, the kept ones and the folders.
    pub(crate) fn kept_fds(&self) -> Vec<RawFd> {
        let mut fds: Vec<RawFd> = [0, 1, 2]
            .into_iter()
            .chain(self.keep.iter().map(AsRawFd::as_raw_fd))
            .chain(self.dirs.iter().map(|dir| dir.fd.as_raw_fd()))
            .collect();
        fds.sort_unstable();
        fds.dedup();
        fds
    }

    /// The system-call groups in force: the ones asked for, plus [`SyscallGroup::FolderFiles`]
    /// when a folder is allowed.
    pub(crate) fn syscall_groups(&self) -> BTreeSet<SyscallGroup> {
        let mut groups = self.groups.clone();
        if !self.dirs.is_empty() {
            groups.insert(SyscallGroup::FolderFiles);
        }
        groups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn kept_fds_always_include_stdio_and_are_sorted_and_unique() {
        let a = std::fs::File::open("/dev/null").unwrap();
        let b = std::fs::File::open(std::env::temp_dir()).unwrap();
        let policy = Policy::new()
            .keep_fd(a.as_fd())
            .keep_fd(a.as_fd())
            .allow_dir(b.as_fd(), DirAccess::ReadOnly);
        let fds = policy.kept_fds();
        let mut expected = vec![0, 1, 2, a.as_raw_fd(), b.as_raw_fd()];
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(fds, expected);
        assert_eq!(Policy::new().kept_fds(), vec![0, 1, 2]);
    }

    #[test]
    fn a_folder_brings_the_folder_files_group() {
        assert!(Policy::new().syscall_groups().is_empty());
        let dir = std::fs::File::open(std::env::temp_dir()).unwrap();
        let groups = Policy::new()
            .allow_dir(dir.as_fd(), DirAccess::ReadOnly)
            .syscall_groups();
        assert_eq!(
            groups.into_iter().collect::<Vec<_>>(),
            vec![SyscallGroup::FolderFiles]
        );
    }

    #[test]
    fn the_descriptor_limit_defaults_low_and_can_be_raised() {
        assert_eq!(Policy::new().max_open_files, DEFAULT_MAX_OPEN_FILES);
        assert_eq!(Policy::new().max_open_files(1024).max_open_files, 1024);
    }

    #[test]
    fn reduced_isolation_is_refused_unless_asked_for() {
        assert_eq!(Policy::new().reduced, ReducedIsolation::Refuse);
        assert_eq!(
            Policy::new().allow_reduced_isolation().reduced,
            ReducedIsolation::Allow
        );
    }
}
