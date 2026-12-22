//! The seccomp-bpf wall: an allow-list whose default action kills the whole process
//! (`SECCOMP_RET_KILL_PROCESS`), with argument filters where a call is safe only in one form.
//!
//! Two kinds of filter are stacked; the kernel runs every filter and takes the strictest answer
//! (kill before errno before allow):
//!
//! 1. **Compatibility answers** (default allow): calls that libraries probe and fall back from get
//!    a polite error instead of a kill. `clone3` answers `ENOSYS` because its flags live in memory
//!    the filter cannot read, so glibc falls back to `clone`, whose flags it can; `openat2`
//!    answers `ENOSYS` too. With no allowed folder, `openat` (and `open` on x86_64) answers
//!    `EACCES`: the process can
//!    open nothing, even on a kernel without Landlock, and a library that looks for a file (for
//!    example the standard library reading cgroup limits) gets an error rather than a kill.
//! 2. **The allow-list** (default kill), installed last because it does not allow `seccomp`.
//!
//! Not allowed, so killed: `socket`, `socketpair` (but for the one form below), `connect`,
//! `bind`, `listen`, `ptrace`, `process_vm_*`, `execve`, `execveat`, `fork`/`vfork` and every `clone` that is not a thread,
//! `mount` and the new mount API, `pivot_root`, `unshare`, `setns`, `bpf`, `userfaultfd`,
//! `io_uring_*`, `add_key`/`request_key`/`keyctl`, `perf_event_open`, `kill`/`tkill`, pidfd calls,
//! `capset`, `set*id`, `personality`, `seccomp`, Landlock calls, module and `kexec` calls.
//!
//! Argument filters:
//!
//! | Call | Allowed only when |
//! | --- | --- |
//! | `clone` | the flags are exactly glibc's (or musl's) thread flags: a thread, never a process or a namespace |
//! | `mmap`, `mprotect` | `PROT_EXEC` is not asked for: no new executable memory after confinement (all code is mapped before; workers load no libraries and run no JIT) |
//! | `openat` (and `open` on x86_64) | without `O_CREAT` or `O_TMPFILE`, or with a mode that has no execute, set-user-ID, set-group-ID or sticky bit: never a new executable |
//! | `fchmod` | a mode without execute, set-user-ID, set-group-ID or sticky bits |
//! | `memfd_create` | without `MFD_EXEC` or `MFD_HUGETLB` |
//! | `socketpair` | `AF_UNIX`, `SOCK_STREAM` (with `SOCK_NONBLOCK` and `SOCK_CLOEXEC` only), protocol 0: Tokio's signal driver creates one such pair per process when its runtime starts, whenever tokio's `signal` or `process` feature is compiled in, which Cargo does for every crate built together with one that asks for either (my-cm's interface asks for `signal`; zbus's `tokio` feature, used by crates/platform, asks for `process`). A pair is connected only to itself: it reaches nothing outside the process |
//! | `futex` | `FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_WAIT_BITSET`, `FUTEX_WAKE_BITSET` (private or shared, either clock): never the priority-inheritance or requeue operations, the kernel's most error-prone futex code |
//! | `fallocate` | with mode 0 (preallocation): never `FALLOC_FL_PUNCH_HOLE` or other modes that free or move data |
//! | `madvise` | any advice but `MADV_REMOVE`, which frees a shared file's pages |
//! | `fcntl` | descriptor flags, status flags, `F_DUPFD_CLOEXEC`, seals; file locks with [`FolderFiles`](crate::SyscallGroup::FolderFiles) |
//! | `ioctl` | `FIONBIO`, `FIOCLEX`, `FIONCLEX`, `FIONREAD`, `TCGETS`, `TIOCGWINSZ` (never `TIOCSTI` and friends) |
//! | `prctl` | `PR_SET_NAME`, `PR_GET_NAME`, `PR_GET_DUMPABLE`, `PR_SET_VMA` (naming anonymous memory) |
//! | `tgkill` | to the process itself (`abort`, `pthread_kill`) |
//! | `prlimit64` | reading this process's limits, never setting them |
//! | `sendto` | without a destination address, and without `MSG_OOB` |
//! | `sendmsg`, `recvmsg`, `recvfrom` (and a name resolver's `sendmmsg`, `recvmmsg`) | without `MSG_OOB`: out-of-band data on a Unix stream is the kernel code behind CVE-2025-38236, exploited from Chrome's renderer sandbox (Chrome's fix is this rule); on TCP it is urgent data, which nothing of ours (Tokio, mio, the standard library, glibc's resolver, the broker's handover) sends or reads |
//! | `getsockopt` | a listed (level, option) pair: `SOL_SOCKET` with `SO_KEEPALIVE`, `SO_SNDBUF`, `SO_RCVBUF`, `SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`, `SO_ACCEPTCONN`, `SO_ERROR`; `IPPROTO_TCP` with `TCP_NODELAY`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `TCP_USER_TIMEOUT` |
//! | `setsockopt` | with [`SocketOptions`](crate::SyscallGroup::SocketOptions) only, and only the settable pairs above: `SO_KEEPALIVE`, `SO_SNDBUF`, `SO_RCVBUF` and the TCP options |
//!
//! `sendmsg` is allowed to any destination (its destination sits in memory the filter cannot
//! read), so a worker can address datagrams on any datagram socket it holds. The rule that keeps
//! this harmless lives in the main process: the broker never passes a worker a UDP socket unless
//! Landlock ABI 10, which denies UDP sends to any address, is enforced in that worker. The
//! sockets a worker gets are its IPC socket pair and connected TCP streams.
//!
//! Residual: `newfstatat` and `statx` take a path, and Landlock (up to ABI 11) does not restrict
//! reading metadata, so a worker without the empty root can learn whether a path exists and its
//! size, owner and times (never its contents). ARCHITECTURE section 10.5 records this.
//!
//! Arguments are compared as 32-bit values where the kernel reads them as 32 bits or fewer
//! (`ioctl` and `fcntl` commands, `clone` flags, `futex` operations, socket levels and options,
//! open flags and modes), so high bits cannot smuggle a different value past the filter.

use std::collections::{BTreeMap, BTreeSet};

use seccompiler::{
    BackendError, BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op,
    SeccompCondition, SeccompFilter, SeccompRule, TargetArch,
};

use crate::error::Error;
use crate::policy::SyscallGroup;

#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("my-cm's sandbox supports x86_64 and aarch64");

/// The `clone` flags glibc's `pthread_create` uses (`sysdeps/unix/sysv/linux/createthread.c`).
const GLIBC_THREAD_FLAGS: u64 = (libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_FILES
    | libc::CLONE_SIGHAND
    | libc::CLONE_THREAD
    | libc::CLONE_SYSVSEM
    | libc::CLONE_SETTLS
    | libc::CLONE_PARENT_SETTID
    | libc::CLONE_CHILD_CLEARTID) as u64;

/// musl adds `CLONE_DETACHED`, which the kernel ignores.
const MUSL_THREAD_FLAGS: u64 = GLIBC_THREAD_FLAGS | libc::CLONE_DETACHED as u64;

/// `renameat` on aarch64 (`asm-generic/unistd.h`, kept by arm64's `__ARCH_WANT_RENAMEAT`);
/// glibc and `rustix` use it there, and the `libc` crate does not name it for glibc.
#[cfg(target_arch = "aarch64")]
const SYS_RENAMEAT: libc::c_long = 38;
#[cfg(target_arch = "x86_64")]
const SYS_RENAMEAT: libc::c_long = libc::SYS_renameat;

/// The mode bits a worker may never set on a file: execute for anyone, set-user-ID,
/// set-group-ID and sticky.
const EXEC_MODE_BITS: u64 = 0o7111;

/// The `open` flags that create a file: `O_CREAT`, and `__O_TMPFILE` (`O_TMPFILE` without its
/// `O_DIRECTORY` part, which on its own creates nothing).
const CREATE_FLAGS: u64 = (libc::O_CREAT | (libc::O_TMPFILE & !libc::O_DIRECTORY)) as u64;

/// The `getsockopt` pairs a worker may read: what the IPC crate checks on a received
/// descriptor, and the state of a TCP connection.
const READABLE_SOCKET_OPTIONS: [(i32, i32); 13] = [
    (libc::SOL_SOCKET, libc::SO_KEEPALIVE),
    (libc::SOL_SOCKET, libc::SO_SNDBUF),
    (libc::SOL_SOCKET, libc::SO_RCVBUF),
    (libc::SOL_SOCKET, libc::SO_TYPE),
    (libc::SOL_SOCKET, libc::SO_DOMAIN),
    (libc::SOL_SOCKET, libc::SO_PROTOCOL),
    (libc::SOL_SOCKET, libc::SO_ACCEPTCONN),
    (libc::SOL_SOCKET, libc::SO_ERROR),
    (libc::IPPROTO_TCP, libc::TCP_NODELAY),
    (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
    (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
    (libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
    (libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT),
];

/// The `setsockopt` pairs of [`SyscallGroup::SocketOptions`]: buffer sizes, keep-alive and TCP
/// timing. Never anything that binds, filters (`SO_ATTACH_FILTER`), marks or redirects.
const SETTABLE_SOCKET_OPTIONS: [(i32, i32); 8] = [
    (libc::SOL_SOCKET, libc::SO_KEEPALIVE),
    (libc::SOL_SOCKET, libc::SO_SNDBUF),
    (libc::SOL_SOCKET, libc::SO_RCVBUF),
    (libc::IPPROTO_TCP, libc::TCP_NODELAY),
    (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
    (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
    (libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
    (libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT),
];

/// What the filters are built from.
#[derive(Debug, Clone)]
pub(crate) struct FilterSpec {
    /// The groups added to the base allow-list.
    pub(crate) groups: BTreeSet<SyscallGroup>,
    /// Answer every `openat` with `EACCES`.
    pub(crate) refuse_opens: bool,
    /// The process's own ID, for `tgkill`.
    pub(crate) own_pid: i32,
    /// The calls of a name-resolution policy, `None` for other policies.
    pub(crate) resolver: Option<ResolverSpec>,
    /// A denied call traps (`SIGSYS` to the process's handler) instead of killing: the tests'
    /// diagnostic ([`Policy::report_denied_calls_for_tests`](crate::Policy)).
    pub(crate) trap_denied: bool,
}

/// How a name-resolution policy's filter is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolverSpec {
    /// Unix sockets may be created (Landlock restricts which ones can be reached); otherwise
    /// `socket(AF_UNIX, …)` answers `EAFNOSUPPORT`.
    pub(crate) unix_sockets: bool,
}

/// `SOCK_CLOEXEC` and `SOCK_NONBLOCK` may accompany a socket type.
const SOCKET_TYPE_MASK: u64 =
    u32::MAX as u64 & !((libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64);

/// `SOL_NETLINK` and the netlink options (`linux/netlink.h`) the resolvers use.
const SOL_NETLINK: i32 = 270;
const NETLINK_PKTINFO: i32 = 3;
const NETLINK_LIST_MEMBERSHIPS: i32 = 9;
const NETLINK_EXT_ACK: i32 = 11;
const NETLINK_GET_STRICT_CHK: i32 = 12;

/// The sockets a name resolver may create: (family, type, protocols).
const RESOLVER_SOCKETS: [(i32, i32, &[i32]); 6] = [
    (libc::AF_INET, libc::SOCK_STREAM, &[0, libc::IPPROTO_TCP]),
    (libc::AF_INET, libc::SOCK_DGRAM, &[0, libc::IPPROTO_UDP]),
    (libc::AF_INET6, libc::SOCK_STREAM, &[0, libc::IPPROTO_TCP]),
    (libc::AF_INET6, libc::SOCK_DGRAM, &[0, libc::IPPROTO_UDP]),
    (libc::AF_UNIX, libc::SOCK_STREAM, &[0]),
    (libc::AF_UNIX, libc::SOCK_DGRAM, &[0]),
];

/// Netlink sockets of a name resolver: `NETLINK_ROUTE` (0) only, raw or datagram (the same).
const RESOLVER_NETLINK_TYPES: [i32; 2] = [libc::SOCK_RAW, libc::SOCK_DGRAM];

/// The socket options a name resolver sets beyond the session groups' settable ones: ICMP error
/// reporting on DNS sockets (glibc, `nss-mdns`) and the netlink options of systemd's modules.
const RESOLVER_SETTABLE_OPTIONS: [(i32, i32); 5] = [
    (libc::IPPROTO_IP, libc::IP_RECVERR),
    (libc::IPPROTO_IPV6, libc::IPV6_RECVERR),
    (SOL_NETLINK, NETLINK_PKTINFO),
    (SOL_NETLINK, NETLINK_EXT_ACK),
    (SOL_NETLINK, NETLINK_GET_STRICT_CHK),
];

type Rules = BTreeMap<i64, Vec<SeccompRule>>;

/// An allow-list under construction. A call allowed without conditions stays unconditional.
#[derive(Default)]
struct AllowList {
    rules: Rules,
}

impl AllowList {
    fn allow(&mut self, calls: &[libc::c_long]) {
        for &call in calls {
            self.rules.insert(call, Vec::new());
        }
    }

    fn allow_when(&mut self, call: libc::c_long, mut rules: Vec<SeccompRule>) {
        match self.rules.get_mut(&call) {
            // Already allowed without conditions: nothing to narrow.
            Some(existing) if existing.is_empty() => {}
            Some(existing) => existing.append(&mut rules),
            None => {
                self.rules.insert(call, rules);
            }
        }
    }
}

/// An `ioctl` request number as the filter compares it. Its type differs between C libraries
/// (`c_ulong` in glibc, `c_int` in musl); every request listed here is positive and below 2^32.
#[allow(clippy::unnecessary_cast)]
fn request(request: libc::Ioctl) -> u64 {
    request as u64
}

fn condition(arg: u8, len: Len, op: Op, value: u64) -> Result<SeccompCondition, BackendError> {
    SeccompCondition::new(arg, len, op, value)
}

/// One rule per value: argument `arg` (32-bit) equals one of `values`.
fn any_of(arg: u8, values: &[u64]) -> Result<Vec<SeccompRule>, BackendError> {
    values
        .iter()
        .map(|&value| SeccompRule::new(vec![condition(arg, Len::Dword, Op::Eq, value)?]))
        .collect()
}

/// Argument `arg` (64-bit) has none of the bits in `mask`.
fn without_bits(arg: u8, mask: u64) -> Result<Vec<SeccompRule>, BackendError> {
    Ok(vec![SeccompRule::new(vec![condition(
        arg,
        Len::Qword,
        Op::MaskedEq(mask),
        0,
    )?])?])
}

/// Argument `arg` (32-bit) has none of the bits in `mask`.
fn without_bits32(arg: u8, mask: u64) -> Result<SeccompCondition, BackendError> {
    condition(arg, Len::Dword, Op::MaskedEq(mask), 0)
}

/// A rule for a send or receive call: its flags (argument `arg`, an `int`) without `MSG_OOB`.
fn without_oob(arg: u8) -> Result<SeccompRule, BackendError> {
    SeccompRule::new(vec![without_bits32(arg, libc::MSG_OOB as u64)?])
}

/// One rule per (level, option) pair, both compared as 32-bit values (`int` in the kernel).
fn socket_options(pairs: &[(i32, i32)]) -> Result<Vec<SeccompRule>, BackendError> {
    pairs
        .iter()
        .map(|&(level, option)| {
            SeccompRule::new(vec![
                condition(1, Len::Dword, Op::Eq, u64::from(level.unsigned_abs()))?,
                condition(2, Len::Dword, Op::Eq, u64::from(option.unsigned_abs()))?,
            ])
        })
        .collect()
}

/// An open that creates nothing, or creates a file that is not executable: the flags (argument
/// `flags`) without the creating bits, or the mode (argument `mode`) without execute bits.
fn no_executable_created(flags: u8, mode: u8) -> Result<Vec<SeccompRule>, BackendError> {
    Ok(vec![
        SeccompRule::new(vec![without_bits32(flags, CREATE_FLAGS)?])?,
        SeccompRule::new(vec![without_bits32(mode, EXEC_MODE_BITS)?])?,
    ])
}

fn base(list: &mut AllowList, spec: &FilterSpec) -> Result<(), BackendError> {
    use libc::*;

    list.allow(&[
        // Reading and writing the descriptors the process holds.
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_pread64,
        SYS_pwrite64,
        SYS_lseek,
        SYS_close,
        SYS_close_range,
        SYS_dup,
        SYS_dup3,
        SYS_fstat,
        SYS_fstatfs,
        SYS_newfstatat,
        SYS_statx,
        SYS_ftruncate,
        // Answered ENOSYS by the compatibility filter; listed so the allow-list does not kill.
        SYS_openat2,
        SYS_clone3,
        // Event loop.
        SYS_epoll_create1,
        SYS_epoll_ctl,
        SYS_epoll_pwait,
        SYS_epoll_pwait2,
        SYS_ppoll,
        SYS_eventfd2,
        SYS_pipe2,
        // Sockets: those the broker passed in, and the one Unix stream pair below. Sending and
        // receiving are allowed further down, without MSG_OOB.
        SYS_shutdown,
        SYS_getsockname,
        SYS_getpeername,
        // Memory.
        SYS_brk,
        SYS_munmap,
        SYS_mremap,
        // Threads and synchronisation.
        SYS_set_robust_list,
        SYS_rseq,
        SYS_set_tid_address,
        SYS_sched_yield,
        SYS_sched_getaffinity,
        // Time.
        SYS_nanosleep,
        SYS_clock_nanosleep,
        SYS_clock_gettime,
        SYS_clock_getres,
        SYS_gettimeofday,
        // Signals within the process.
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        // Identity and randomness.
        SYS_getpid,
        SYS_gettid,
        SYS_getuid,
        SYS_geteuid,
        SYS_getgid,
        SYS_getegid,
        SYS_getrandom,
        SYS_uname,
        // Ending.
        SYS_exit,
        SYS_exit_group,
        SYS_restart_syscall,
    ]);
    // x86_64 keeps the older forms; `open` is `openat` relative to the working directory (and
    // `rustix` uses it), so it is treated exactly like `openat`.
    #[cfg(target_arch = "x86_64")]
    list.allow(&[SYS_dup2, SYS_epoll_wait, SYS_poll]);

    // Opening: Landlock decides where (the compatibility filter refuses every open when there is
    // no folder); this filter decides that nothing executable is ever created.
    list.allow_when(SYS_openat, no_executable_created(2, 3)?);
    #[cfg(target_arch = "x86_64")]
    list.allow_when(SYS_open, no_executable_created(1, 2)?);
    list.allow_when(SYS_getsockopt, socket_options(&READABLE_SOCKET_OPTIONS)?);
    // The operation is an `int`: its low bits name it, the private and clock flags may be set.
    let futex_op_mask = u64::from(u32::MAX) & !((FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME) as u64);
    list.allow_when(
        SYS_futex,
        [
            FUTEX_WAIT as u64,
            FUTEX_WAKE as u64,
            FUTEX_WAIT_BITSET as u64,
            FUTEX_WAKE_BITSET as u64,
        ]
        .into_iter()
        .map(|op| {
            SeccompRule::new(vec![condition(
                1,
                Len::Dword,
                Op::MaskedEq(futex_op_mask),
                op,
            )?])
        })
        .collect::<Result<_, _>>()?,
    );

    list.allow_when(
        SYS_clone,
        any_of(0, &[GLIBC_THREAD_FLAGS, MUSL_THREAD_FLAGS])?,
    );
    // Tokio's signal driver: `UnixStream::pair()` at the first runtime start whenever tokio's
    // `signal` or `process` feature is compiled in, as in any build together with my-cm's
    // interface (`signal`) or with zbus's `tokio` feature (`process`; module documentation).
    // Only that form: a pair connected to itself.
    list.allow_when(SYS_socketpair, vec![socket_rule(AF_UNIX, SOCK_STREAM, 0)?]);
    list.allow_when(SYS_mmap, without_bits(2, PROT_EXEC as u64)?);
    list.allow_when(SYS_mprotect, without_bits(2, PROT_EXEC as u64)?);
    // No executable memfd, and none backed by huge pages (a worker's buffers are small; huge
    // pages are a scarce system-wide pool).
    list.allow_when(
        SYS_memfd_create,
        without_bits(1, (MFD_EXEC | MFD_HUGETLB) as u64)?,
    );
    // Neither may punch holes into a memfd: a worker could otherwise empty the pages of a sealed
    // buffer the main process maps (sealing against shrinking does not stop hole punching).
    // `fallocate` only with mode 0, which preallocates; `madvise` with any advice but
    // MADV_REMOVE (the advice is an `int`).
    list.allow_when(
        SYS_fallocate,
        vec![SeccompRule::new(vec![condition(
            1,
            Len::Dword,
            Op::Eq,
            0,
        )?])?],
    );
    list.allow_when(
        SYS_madvise,
        vec![SeccompRule::new(vec![condition(
            2,
            Len::Dword,
            Op::Ne,
            MADV_REMOVE as u64,
        )?])?],
    );
    list.allow_when(
        SYS_fcntl,
        any_of(
            1,
            &[
                F_GETFD as u64,
                F_SETFD as u64,
                F_GETFL as u64,
                F_SETFL as u64,
                F_DUPFD_CLOEXEC as u64,
                F_ADD_SEALS as u64,
                F_GET_SEALS as u64,
            ],
        )?,
    );
    list.allow_when(
        SYS_ioctl,
        any_of(
            1,
            &[
                request(FIONBIO),
                request(FIOCLEX),
                request(FIONCLEX),
                request(FIONREAD),
                request(TCGETS),
                request(TIOCGWINSZ),
            ],
        )?,
    );
    list.allow_when(
        SYS_prctl,
        any_of(
            0,
            &[
                PR_SET_NAME as u64,
                PR_GET_NAME as u64,
                PR_GET_DUMPABLE as u64,
                PR_SET_VMA as u64,
            ],
        )?,
    );
    // The process's own ID is positive, so the cast keeps its value.
    list.allow_when(SYS_tgkill, any_of(0, &[spec.own_pid as u64])?);
    list.allow_when(
        SYS_prlimit64,
        vec![SeccompRule::new(vec![
            condition(0, Len::Qword, Op::Eq, 0)?,
            condition(2, Len::Qword, Op::Eq, 0)?,
        ])?],
    );
    // Sending and receiving, never with MSG_OOB: out-of-band data on a Unix stream is the
    // kernel code behind CVE-2025-38236 (exploited from Chrome's renderer sandbox, whose fix is
    // the same seccomp rule), and on TCP it is urgent data, which nothing of ours sends or
    // reads. The flags are an `int`.
    list.allow_when(SYS_sendmsg, vec![without_oob(2)?]);
    list.allow_when(SYS_recvmsg, vec![without_oob(2)?]);
    list.allow_when(SYS_recvfrom, vec![without_oob(3)?]);
    list.allow_when(
        SYS_sendto,
        vec![SeccompRule::new(vec![
            condition(4, Len::Qword, Op::Eq, 0)?,
            without_bits32(3, MSG_OOB as u64)?,
        ])?],
    );
    Ok(())
}

fn group(list: &mut AllowList, group: SyscallGroup) -> Result<(), BackendError> {
    use libc::*;

    match group {
        SyscallGroup::FolderFiles => {
            list.allow(&[
                SYS_mkdirat,
                SYS_unlinkat,
                SYS_renameat2,
                SYS_RENAMEAT,
                SYS_getdents64,
                SYS_fsync,
                SYS_fdatasync,
                SYS_utimensat,
                SYS_flock,
            ]);
            list.allow_when(
                SYS_fchmod,
                vec![SeccompRule::new(vec![without_bits32(1, EXEC_MODE_BITS)?])?],
            );
            list.allow_when(
                SYS_fcntl,
                any_of(
                    1,
                    &[
                        F_GETLK as u64,
                        F_SETLK as u64,
                        F_SETLKW as u64,
                        F_OFD_GETLK as u64,
                        F_OFD_SETLK as u64,
                        F_OFD_SETLKW as u64,
                    ],
                )?,
            );
        }
        SyscallGroup::AcceptConnections => list.allow(&[SYS_accept4]),
        SyscallGroup::SocketOptions => {
            list.allow_when(SYS_setsockopt, socket_options(&SETTABLE_SOCKET_OPTIONS)?);
        }
    }
    Ok(())
}

/// One `socket` rule: the family, the type (with `SOCK_CLOEXEC` and `SOCK_NONBLOCK` allowed) and
/// the protocol, each compared as 32 bits.
fn socket_rule(family: i32, kind: i32, protocol: i32) -> Result<SeccompRule, BackendError> {
    SeccompRule::new(vec![
        condition(0, Len::Dword, Op::Eq, u64::from(family.unsigned_abs()))?,
        condition(
            1,
            Len::Dword,
            Op::MaskedEq(SOCKET_TYPE_MASK),
            u64::from(kind.unsigned_abs()),
        )?,
        condition(2, Len::Dword, Op::Eq, u64::from(protocol.unsigned_abs()))?,
    ])
}

/// The calls of a name-resolution policy (`Policy::for_name_resolution`), traced from glibc's,
/// systemd's and `nss-mdns`'s `getaddrinfo` paths (`crate::resolver`).
fn resolver(list: &mut AllowList) -> Result<(), BackendError> {
    let mut sockets = Vec::new();
    for (family, kind, protocols) in RESOLVER_SOCKETS {
        for &protocol in protocols {
            sockets.push(socket_rule(family, kind, protocol)?);
        }
    }
    for kind in RESOLVER_NETLINK_TYPES {
        sockets.push(socket_rule(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE)?);
    }
    list.allow_when(libc::SYS_socket, sockets);
    // Where they connect, bind and send to is Landlock's to decide (TCP and UDP ports, Unix
    // socket paths); netlink addresses name the kernel.
    list.allow(&[
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        // Answered ENOTSUP by the compatibility filter (systemd probes socket attributes).
        libc::SYS_fgetxattr,
        libc::SYS_fsetxattr,
    ]);
    // To any address, never with MSG_OOB (as in the base list).
    list.allow_when(libc::SYS_sendto, vec![without_oob(3)?]);
    list.allow_when(libc::SYS_sendmmsg, vec![without_oob(3)?]);
    list.allow_when(libc::SYS_recvmmsg, vec![without_oob(3)?]);
    #[cfg(target_arch = "x86_64")]
    list.allow(&[libc::SYS_access]);
    let mut settable = SETTABLE_SOCKET_OPTIONS.to_vec();
    settable.extend(RESOLVER_SETTABLE_OPTIONS);
    list.allow_when(libc::SYS_setsockopt, socket_options(&settable)?);
    list.allow_when(
        libc::SYS_getsockopt,
        socket_options(&[(SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS)])?,
    );
    list.allow_when(libc::SYS_ioctl, any_of(1, &[request(libc::SIOCGIFINDEX)])?);
    Ok(())
}

/// The allow-list for `spec`, as a map from system-call number to the rules that allow it (an
/// empty list allows it without conditions).
pub(crate) fn allow_list(spec: &FilterSpec) -> Result<Rules, BackendError> {
    let mut list = AllowList::default();
    base(&mut list, spec)?;
    for &extra in &spec.groups {
        group(&mut list, extra)?;
    }
    if spec.resolver.is_some() {
        resolver(&mut list)?;
    }
    Ok(list.rules)
}

/// The compatibility answers for `spec`: each errno with the calls (and the forms of them) it
/// answers.
pub(crate) fn compatibility_answers(spec: &FilterSpec) -> Result<Vec<(u32, Rules)>, BackendError> {
    let unconditional = |calls: &[libc::c_long]| -> Rules {
        calls.iter().map(|&call| (call, Vec::new())).collect()
    };
    let mut answers = vec![(
        libc::ENOSYS as u32,
        unconditional(&[libc::SYS_clone3, libc::SYS_openat2]),
    )];
    if spec.refuse_opens {
        #[cfg(target_arch = "x86_64")]
        let opens = unconditional(&[libc::SYS_openat, libc::SYS_open]);
        #[cfg(not(target_arch = "x86_64"))]
        let opens = unconditional(&[libc::SYS_openat]);
        answers.push((libc::EACCES as u32, opens));
    }
    if let Some(resolver) = spec.resolver {
        // systemd's modules probe extended attributes on their sockets and do without them.
        answers.push((
            libc::ENOTSUP as u32,
            unconditional(&[libc::SYS_fgetxattr, libc::SYS_fsetxattr]),
        ));
        if !resolver.unix_sockets {
            // Without Landlock's Unix socket rules any socket the user can reach would be open
            // (a session bus among them): refused, so `nss-resolve` reports itself unavailable
            // and glibc asks DNS through `resolv.conf`.
            let mut unix = Rules::new();
            unix.insert(
                libc::SYS_socket,
                vec![SeccompRule::new(vec![condition(
                    0,
                    Len::Dword,
                    Op::Eq,
                    u64::from(libc::AF_UNIX.unsigned_abs()),
                )?])?],
            );
            answers.push((libc::EAFNOSUPPORT as u32, unix));
        }
    }
    Ok(answers)
}

/// The BPF programs to install, in order: the compatibility answers first, the allow-list last.
pub(crate) fn programs(spec: &FilterSpec) -> Result<Vec<BpfProgram>, BackendError> {
    let mut programs = Vec::new();
    for (errno, rules) in compatibility_answers(spec)? {
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(errno),
            ARCH,
        )?;
        programs.push(BpfProgram::try_from(filter)?);
    }
    let denied = if spec.trap_denied {
        SeccompAction::Trap
    } else {
        SeccompAction::KillProcess
    };
    let filter = SeccompFilter::new(allow_list(spec)?, denied, SeccompAction::Allow, ARCH)?;
    programs.push(BpfProgram::try_from(filter)?);
    Ok(programs)
}

/// Installs the `SIGSYS` handler of [`FilterSpec::trap_denied`]: it writes
/// `seccomp denied system call <number>` to standard error and ends the process with status 159
/// (128 + `SIGSYS`). Tests only (`Policy::report_denied_calls_for_tests`).
pub(crate) fn report_denied_calls() -> Result<(), Error> {
    // SAFETY: a zeroed `sigaction` is a valid value; the fields set below are the handler, its
    // flags and an empty mask, and `sigaction` reads it once. `confine` runs single-threaded.
    let installed = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = denied_call as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGSYS, &action, std::ptr::null_mut())
    };
    if installed != 0 {
        return Err(crate::error::step("sigaction SIGSYS")(
            rustix::io::Errno::from_raw_os_error(
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
            ),
        ));
    }
    Ok(())
}

/// The start of the line [`denied_call`] writes.
const DENIED_PREFIX: &[u8] = b"seccomp denied system call ";

/// The longest line: the prefix, a sign and ten digits (`i32::MIN`), the newline.
const DENIED_LINE_LEN: usize = DENIED_PREFIX.len() + 11 + 1;

/// Writes `seccomp denied system call <number>\n` into `line` without allocating (it runs in a
/// signal handler) and returns its length.
fn denied_call_line(number: i32, line: &mut [u8; DENIED_LINE_LEN]) -> usize {
    line[..DENIED_PREFIX.len()].copy_from_slice(DENIED_PREFIX);
    let mut end = DENIED_PREFIX.len();
    if number < 0 {
        line[end] = b'-';
        end += 1;
    }
    // At most ten digits (`u32::MAX` has ten), least significant first.
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut rest = number.unsigned_abs();
    loop {
        digits[count] = b'0' + u8::try_from(rest % 10).unwrap_or(0);
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    for digit in digits[..count].iter().rev() {
        line[end] = *digit;
        end += 1;
    }
    // 27 + 1 + 10 = 38 bytes at most so far: the newline is the 39th, the buffer's last.
    line[end] = b'\n';
    end + 1
}

/// The `SIGSYS` handler of [`report_denied_calls`]: async-signal-safe (two system calls on a
/// buffer on the stack).
extern "C" fn denied_call(
    _signal: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    // `siginfo_t` for `SIGSYS` (`_sigsys`): the call's address at byte 16, the call's number
    // (an `int`) at byte 24, on every 64-bit Linux architecture.
    // SAFETY: the kernel passes a valid `siginfo_t` (128 bytes) to an `SA_SIGINFO` handler.
    let number = unsafe { info.cast::<u8>().add(24).cast::<i32>().read_unaligned() };
    let mut line = [0u8; DENIED_LINE_LEN];
    let length = denied_call_line(number, &mut line);
    // SAFETY: a write of a stack buffer to standard error, then the end of the process.
    unsafe {
        libc::write(2, line.as_ptr().cast(), length);
        libc::_exit(128 + libc::SIGSYS)
    }
}

/// Builds and installs the filters on every thread of the process (`SECCOMP_FILTER_FLAG_TSYNC`;
/// `confine` runs single-threaded, so this is the calling thread).
pub(crate) fn install(spec: &FilterSpec) -> Result<(), Error> {
    let programs = programs(spec).map_err(Error::SeccompBuild)?;
    for program in &programs {
        seccompiler::apply_filter_all_threads(program).map_err(Error::SeccompApply)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn the_denied_call_line_fits_every_number() {
        let line = |number: i32| {
            let mut buffer = [0u8; DENIED_LINE_LEN];
            let length = denied_call_line(number, &mut buffer);
            String::from_utf8(buffer[..length].to_vec()).unwrap()
        };
        assert_eq!(line(0), "seccomp denied system call 0\n");
        assert_eq!(line(53), "seccomp denied system call 53\n");
        assert_eq!(line(i32::MAX), "seccomp denied system call 2147483647\n");
        assert_eq!(line(i32::MIN), "seccomp denied system call -2147483648\n");
        assert_eq!(line(i32::MIN).len(), DENIED_LINE_LEN);
        assert_eq!(line(-1), "seccomp denied system call -1\n");
    }

    /// Calls that must never be in the allow-list, whatever the groups.
    fn forbidden() -> Vec<libc::c_long> {
        use libc::*;
        // `socketpair` is allowed in one form only (Tokio's signal driver), checked on its own.
        let mut calls = vec![
            SYS_socket,
            SYS_connect,
            SYS_bind,
            SYS_listen,
            SYS_ptrace,
            SYS_process_vm_readv,
            SYS_process_vm_writev,
            SYS_execve,
            SYS_execveat,
            SYS_mount,
            SYS_umount2,
            SYS_pivot_root,
            SYS_open_tree,
            SYS_move_mount,
            SYS_fsopen,
            SYS_fsmount,
            SYS_fspick,
            SYS_mount_setattr,
            SYS_unshare,
            SYS_setns,
            SYS_bpf,
            SYS_userfaultfd,
            SYS_io_uring_setup,
            SYS_io_uring_enter,
            SYS_io_uring_register,
            SYS_add_key,
            SYS_request_key,
            SYS_keyctl,
            SYS_perf_event_open,
            SYS_kill,
            SYS_tkill,
            SYS_pidfd_open,
            SYS_pidfd_getfd,
            SYS_pidfd_send_signal,
            SYS_capset,
            SYS_setuid,
            SYS_setgid,
            SYS_setresuid,
            SYS_setresgid,
            SYS_setgroups,
            SYS_personality,
            SYS_seccomp,
            SYS_landlock_create_ruleset,
            SYS_landlock_add_rule,
            SYS_landlock_restrict_self,
            SYS_chroot,
            SYS_kexec_load,
            SYS_init_module,
            SYS_finit_module,
            SYS_delete_module,
            SYS_pkey_mprotect,
            SYS_process_madvise,
            SYS_wait4,
            SYS_waitid,
            SYS_sched_setaffinity,
            SYS_setpriority,
            SYS_symlinkat,
            SYS_mknodat,
            SYS_linkat,
            SYS_memfd_secret,
        ];
        calls.extend(arch_forbidden());
        calls
    }

    #[cfg(target_arch = "x86_64")]
    fn arch_forbidden() -> Vec<libc::c_long> {
        use libc::*;
        vec![
            SYS_fork,
            SYS_vfork,
            SYS_iopl,
            SYS_ioperm,
            SYS_modify_ldt,
            SYS_uselib,
        ]
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn arch_forbidden() -> Vec<libc::c_long> {
        Vec::new()
    }

    fn spec(groups: BTreeSet<SyscallGroup>, refuse_opens: bool) -> FilterSpec {
        FilterSpec {
            groups,
            refuse_opens,
            own_pid: 1234,
            resolver: None,
            trap_denied: false,
        }
    }

    fn resolver_spec(unix_sockets: bool) -> FilterSpec {
        FilterSpec {
            resolver: Some(ResolverSpec { unix_sockets }),
            ..spec(BTreeSet::new(), false)
        }
    }

    fn any_groups() -> impl Strategy<Value = BTreeSet<SyscallGroup>> {
        proptest::sample::subsequence(SyscallGroup::ALL.to_vec(), 0..=SyscallGroup::ALL.len())
            .prop_map(|groups| groups.into_iter().collect())
    }

    proptest! {
        #[test]
        fn no_group_combination_allows_a_forbidden_call(
            groups in any_groups(),
            refuse_opens in any::<bool>(),
            resolver in proptest::option::of(any::<bool>()),
        ) {
            let spec = FilterSpec {
                resolver: resolver.map(|unix_sockets| ResolverSpec { unix_sockets }),
                ..spec(groups, refuse_opens)
            };
            let rules = allow_list(&spec).unwrap();
            // A name resolver opens sockets (only conditionally: checked below), connects and
            // binds them; nothing else of the list.
            let resolver_calls = [libc::SYS_socket, libc::SYS_connect, libc::SYS_bind];
            for call in forbidden() {
                if spec.resolver.is_some() && resolver_calls.contains(&call) {
                    continue;
                }
                prop_assert!(!rules.contains_key(&call), "system call {call} is allowed");
            }
            if spec.resolver.is_some() {
                prop_assert!(!rules[&libc::SYS_socket].is_empty());
            }
            // A Unix stream pair and nothing else: no datagram or sequenced-packet pair, no
            // other family.
            prop_assert_eq!(
                &rules[&libc::SYS_socketpair],
                &vec![socket_rule(libc::AF_UNIX, libc::SOCK_STREAM, 0).unwrap()]
            );
            // Every rule of every send and receive call refuses MSG_OOB on its flags.
            for (call, flags) in [
                (libc::SYS_sendmsg, 2),
                (libc::SYS_recvmsg, 2),
                (libc::SYS_sendto, 3),
                (libc::SYS_recvfrom, 3),
                (libc::SYS_sendmmsg, 3),
                (libc::SYS_recvmmsg, 3),
            ] {
                let Some(call_rules) = rules.get(&call) else {
                    continue;
                };
                prop_assert!(!call_rules.is_empty(), "system call {call} has no condition");
                let no_oob = format!("{:?}", without_bits32(flags, libc::MSG_OOB as u64).unwrap());
                for rule in call_rules {
                    prop_assert!(
                        format!("{rule:?}").contains(&no_oob),
                        "system call {call} allows MSG_OOB: {rule:?}"
                    );
                }
            }
        }

        #[test]
        fn every_group_combination_compiles(
            groups in any_groups(),
            refuse_opens in any::<bool>(),
            resolver in proptest::option::of(any::<bool>()),
        ) {
            let spec = FilterSpec {
                resolver: resolver.map(|unix_sockets| ResolverSpec { unix_sockets }),
                ..spec(groups, refuse_opens)
            };
            let expected = 2
                + usize::from(refuse_opens)
                + match resolver {
                    None => 0,
                    Some(true) => 1,
                    Some(false) => 2,
                };
            let programs = programs(&spec).unwrap();
            prop_assert_eq!(programs.len(), expected);
            for program in programs {
                // The kernel's limit is 4096 instructions per program.
                prop_assert!(!program.is_empty() && program.len() < 4096);
            }
        }
    }

    #[test]
    fn calls_with_dangerous_forms_are_only_allowed_with_conditions() {
        let rules = allow_list(&spec(SyscallGroup::ALL.into_iter().collect(), false)).unwrap();
        for call in [
            libc::SYS_clone,
            libc::SYS_mmap,
            libc::SYS_mprotect,
            libc::SYS_memfd_create,
            libc::SYS_fcntl,
            libc::SYS_ioctl,
            libc::SYS_prctl,
            libc::SYS_tgkill,
            libc::SYS_prlimit64,
            libc::SYS_sendto,
            libc::SYS_fallocate,
            libc::SYS_madvise,
            libc::SYS_openat,
            libc::SYS_futex,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
            libc::SYS_fchmod,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_open,
        ] {
            let chain = rules.get(&call).unwrap();
            assert!(
                !chain.is_empty(),
                "system call {call} is allowed unconditionally"
            );
        }
    }

    #[test]
    fn thread_flags_never_include_namespaces_or_a_new_process() {
        let namespaces = (libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWNET
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWCGROUP) as u64;
        for flags in [GLIBC_THREAD_FLAGS, MUSL_THREAD_FLAGS] {
            assert_eq!(flags & namespaces, 0);
            assert_ne!(flags & libc::CLONE_THREAD as u64, 0);
        }
    }

    #[test]
    fn folder_files_are_only_in_their_group() {
        let without = allow_list(&spec(BTreeSet::new(), true)).unwrap();
        let with = allow_list(&spec([SyscallGroup::FolderFiles].into(), false)).unwrap();
        for call in [
            libc::SYS_mkdirat,
            libc::SYS_unlinkat,
            libc::SYS_renameat2,
            SYS_RENAMEAT,
            libc::SYS_fchmod,
        ] {
            assert!(!without.contains_key(&call));
            assert!(with.contains_key(&call));
        }
        assert!(!without.contains_key(&libc::SYS_accept4));
        assert!(!without.contains_key(&libc::SYS_setsockopt));
    }

    #[test]
    fn opens_are_refused_only_without_folders() {
        let refused = compatibility_answers(&spec(BTreeSet::new(), true)).unwrap();
        assert!(
            refused
                .iter()
                .any(|(errno, calls)| *errno == libc::EACCES as u32
                    && calls.contains_key(&libc::SYS_openat))
        );
        let allowed = compatibility_answers(&spec(BTreeSet::new(), false)).unwrap();
        assert!(
            allowed
                .iter()
                .all(|(_, calls)| !calls.contains_key(&libc::SYS_openat))
        );
    }

    /// Names for the calls the filters mention, so the golden rendering is the same text on
    /// every architecture (the numbers differ).
    fn call_name(call: libc::c_long) -> String {
        use libc::*;
        let names: Vec<(c_long, &str)> = vec![
            (SYS_read, "read"),
            (SYS_write, "write"),
            (SYS_readv, "readv"),
            (SYS_writev, "writev"),
            (SYS_pread64, "pread64"),
            (SYS_pwrite64, "pwrite64"),
            (SYS_lseek, "lseek"),
            (SYS_close, "close"),
            (SYS_close_range, "close_range"),
            (SYS_dup, "dup"),
            (SYS_dup3, "dup3"),
            (SYS_fstat, "fstat"),
            (SYS_fstatfs, "fstatfs"),
            (SYS_newfstatat, "newfstatat"),
            (SYS_statx, "statx"),
            (SYS_ftruncate, "ftruncate"),
            (SYS_openat, "openat"),
            (SYS_openat2, "openat2"),
            (SYS_clone, "clone"),
            (SYS_clone3, "clone3"),
            (SYS_epoll_create1, "epoll_create1"),
            (SYS_epoll_ctl, "epoll_ctl"),
            (SYS_epoll_pwait, "epoll_pwait"),
            (SYS_epoll_pwait2, "epoll_pwait2"),
            (SYS_ppoll, "ppoll"),
            (SYS_eventfd2, "eventfd2"),
            (SYS_pipe2, "pipe2"),
            (SYS_recvmsg, "recvmsg"),
            (SYS_sendmsg, "sendmsg"),
            (SYS_recvfrom, "recvfrom"),
            (SYS_sendto, "sendto"),
            (SYS_shutdown, "shutdown"),
            (SYS_getsockname, "getsockname"),
            (SYS_getpeername, "getpeername"),
            (SYS_getsockopt, "getsockopt"),
            (SYS_setsockopt, "setsockopt"),
            (SYS_brk, "brk"),
            (SYS_mmap, "mmap"),
            (SYS_mprotect, "mprotect"),
            (SYS_munmap, "munmap"),
            (SYS_mremap, "mremap"),
            (SYS_madvise, "madvise"),
            (SYS_memfd_create, "memfd_create"),
            (SYS_fallocate, "fallocate"),
            (SYS_fcntl, "fcntl"),
            (SYS_ioctl, "ioctl"),
            (SYS_prctl, "prctl"),
            (SYS_futex, "futex"),
            (SYS_set_robust_list, "set_robust_list"),
            (SYS_rseq, "rseq"),
            (SYS_set_tid_address, "set_tid_address"),
            (SYS_sched_yield, "sched_yield"),
            (SYS_sched_getaffinity, "sched_getaffinity"),
            (SYS_nanosleep, "nanosleep"),
            (SYS_clock_nanosleep, "clock_nanosleep"),
            (SYS_clock_gettime, "clock_gettime"),
            (SYS_clock_getres, "clock_getres"),
            (SYS_gettimeofday, "gettimeofday"),
            (SYS_rt_sigaction, "rt_sigaction"),
            (SYS_rt_sigprocmask, "rt_sigprocmask"),
            (SYS_rt_sigreturn, "rt_sigreturn"),
            (SYS_sigaltstack, "sigaltstack"),
            (SYS_tgkill, "tgkill"),
            (SYS_getpid, "getpid"),
            (SYS_gettid, "gettid"),
            (SYS_getuid, "getuid"),
            (SYS_geteuid, "geteuid"),
            (SYS_getgid, "getgid"),
            (SYS_getegid, "getegid"),
            (SYS_getrandom, "getrandom"),
            (SYS_uname, "uname"),
            (SYS_prlimit64, "prlimit64"),
            (SYS_exit, "exit"),
            (SYS_exit_group, "exit_group"),
            (SYS_restart_syscall, "restart_syscall"),
            (SYS_mkdirat, "mkdirat"),
            (SYS_unlinkat, "unlinkat"),
            (SYS_renameat2, "renameat2"),
            (SYS_RENAMEAT, "renameat"),
            (SYS_getdents64, "getdents64"),
            (SYS_fsync, "fsync"),
            (SYS_fdatasync, "fdatasync"),
            (SYS_fchmod, "fchmod"),
            (SYS_utimensat, "utimensat"),
            (SYS_flock, "flock"),
            (SYS_accept4, "accept4"),
            (SYS_socket, "socket"),
            (SYS_socketpair, "socketpair"),
            (SYS_connect, "connect"),
            (SYS_bind, "bind"),
            (SYS_sendmmsg, "sendmmsg"),
            (SYS_recvmmsg, "recvmmsg"),
            (SYS_faccessat, "faccessat"),
            (SYS_faccessat2, "faccessat2"),
            (SYS_fgetxattr, "fgetxattr"),
            (SYS_fsetxattr, "fsetxattr"),
        ];
        names
            .into_iter()
            .chain(x86_64_only_names())
            .find(|&(number, _)| number == call)
            .map_or_else(|| format!("unknown_{call}"), |(_, name)| name.to_owned())
    }

    #[cfg(target_arch = "x86_64")]
    fn x86_64_only_names() -> Vec<(libc::c_long, &'static str)> {
        use libc::*;
        vec![
            (SYS_dup2, "dup2"),
            (SYS_epoll_wait, "epoll_wait"),
            (SYS_poll, "poll"),
            (SYS_open, "open"),
            (SYS_access, "access"),
        ]
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn x86_64_only_names() -> Vec<(libc::c_long, &'static str)> {
        Vec::new()
    }

    /// The calls that exist only on x86_64; their lines carry `x86_64: ` in the golden file.
    const X86_64_ONLY: [&str; 5] = ["dup2", "epoll_wait", "poll", "open", "access"];

    /// One line per unconditional call, one per rule of a conditional one.
    fn render(rules: &Rules) -> BTreeSet<String> {
        let mut lines = BTreeSet::new();
        for (&call, chain) in rules {
            let name = call_name(call);
            if chain.is_empty() {
                lines.insert(name);
                continue;
            }
            for rule in chain {
                let text = format!("{rule:?}")
                    .replace("SeccompRule { conditions: [", "")
                    .replace("] }", "")
                    .replace("SeccompCondition ", "");
                lines.insert(format!("{name} {text}"));
            }
        }
        lines
    }

    /// Everything one specification installs: the allow-list, then each compatibility answer.
    fn render_spec(spec: &FilterSpec) -> BTreeSet<String> {
        let mut lines = render(&allow_list(spec).unwrap());
        for (errno, rules) in compatibility_answers(spec).unwrap() {
            for line in render(&rules) {
                lines.insert(format!("errno {errno}: {line}"));
            }
        }
        lines
    }

    /// Marks a line of a call that exists only on x86_64.
    fn arch_line(line: &str) -> String {
        let rest = line
            .strip_prefix("+ ")
            .or_else(|| line.strip_prefix("- "))
            .unwrap_or(line);
        let rest = match rest.strip_prefix("errno ") {
            Some(answer) => answer.split_once(": ").map_or(answer, |(_, call)| call),
            None => rest,
        };
        let name = rest.split(' ').next().unwrap_or_default();
        if X86_64_ONLY.contains(&name) {
            format!("x86_64: {line}")
        } else {
            line.to_owned()
        }
    }

    /// The specifications the golden file pins: the base, each group alone, and a name resolver
    /// with and without Unix sockets.
    fn golden_specs() -> Vec<(String, FilterSpec)> {
        let mut specs = vec![
            ("base".to_owned(), spec(BTreeSet::new(), false)),
            ("no folders".to_owned(), spec(BTreeSet::new(), true)),
        ];
        for group in SyscallGroup::ALL {
            specs.push((format!("{group:?}"), spec([group].into(), false)));
        }
        specs.push(("resolver".to_owned(), resolver_spec(true)));
        specs.push((
            "resolver without unix sockets".to_owned(),
            resolver_spec(false),
        ));
        specs
    }

    /// The golden rendering: the base in full, every other specification as the lines it adds
    /// (`+`) and removes (`-`).
    fn golden_text() -> String {
        let specs = golden_specs();
        let base = render_spec(&specs[0].1);
        let mut text = String::from("[base]\n");
        for line in &base {
            text.push_str(&arch_line(line));
            text.push('\n');
        }
        for (name, spec) in &specs[1..] {
            let lines = render_spec(spec);
            text.push_str(&format!("[{name}]\n"));
            for line in lines.difference(&base) {
                text.push_str(&arch_line(&format!("+ {line}")));
                text.push('\n');
            }
            for line in base.difference(&lines) {
                text.push_str(&arch_line(&format!("- {line}")));
                text.push('\n');
            }
        }
        text
    }

    /// The golden file as this architecture reads it.
    fn expected_golden() -> String {
        include_str!("../golden/seccomp.txt")
            .lines()
            .filter_map(|line| match line.strip_prefix("x86_64: ") {
                Some(rest) if cfg!(target_arch = "x86_64") => Some(rest.to_owned()),
                Some(_) => None,
                None => Some(line.to_owned()),
            })
            .map(|line| line + "\n")
            .collect()
    }

    /// Every call, every condition, every compatibility answer, pinned in `golden/seccomp.txt`
    /// (the same file for x86_64 and aarch64): a change to the filters must change that file, so
    /// nothing is allowed or loses a condition by accident. On a mismatch the test prints the new
    /// rendering, to be reviewed and copied in.
    #[test]
    fn the_filters_match_the_golden_file() {
        let actual: String = golden_text()
            .lines()
            .map(|line| line.strip_prefix("x86_64: ").unwrap_or(line).to_owned() + "\n")
            .collect();
        let expected = expected_golden();
        if actual != expected {
            panic!(
                "the seccomp filters changed; new golden file:\n{}",
                golden_text()
            );
        }
    }

    /// Any combination of groups is exactly the base with each member's additions and removals,
    /// so pinning each group alone pins them all.
    #[test]
    fn every_combination_is_the_sum_of_its_groups() {
        let base = render_spec(&spec(BTreeSet::new(), false));
        let alone = |group: SyscallGroup| render_spec(&spec([group].into(), false));
        for mask in 0..(1u32 << SyscallGroup::ALL.len()) {
            let groups: BTreeSet<SyscallGroup> = SyscallGroup::ALL
                .into_iter()
                .enumerate()
                .filter(|(index, _)| mask & (1 << index) != 0)
                .map(|(_, group)| group)
                .collect();
            let mut expected = base.clone();
            for &group in &groups {
                let lines = alone(group);
                expected.extend(lines.difference(&base).cloned());
                for removed in base.difference(&lines) {
                    expected.remove(removed);
                }
            }
            for resolver in [None, Some(true), Some(false)] {
                let mut spec = spec(groups.clone(), false);
                spec.resolver = resolver.map(|unix_sockets| ResolverSpec { unix_sockets });
                let mut expected = expected.clone();
                if let Some(unix_sockets) = resolver {
                    let lines = render_spec(&resolver_spec(unix_sockets));
                    expected.extend(lines.difference(&base).cloned());
                    for removed in base.difference(&lines) {
                        expected.remove(removed);
                    }
                }
                assert_eq!(render_spec(&spec), expected, "{groups:?} {resolver:?}");
            }
        }
    }

    #[test]
    fn creating_flags_cover_o_creat_and_o_tmpfile_but_not_o_directory() {
        assert_ne!(CREATE_FLAGS & libc::O_CREAT as u64, 0);
        assert_ne!(CREATE_FLAGS & libc::O_TMPFILE as u64, 0);
        assert_eq!(CREATE_FLAGS & libc::O_DIRECTORY as u64, 0);
    }

    #[test]
    fn settable_socket_options_are_readable_too() {
        for pair in SETTABLE_SOCKET_OPTIONS {
            assert!(READABLE_SOCKET_OPTIONS.contains(&pair), "{pair:?}");
        }
    }
}
