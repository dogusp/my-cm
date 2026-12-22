//! The namespace wall, built by the worker itself inside [`confine`](crate::confine).
//!
//! The worker enters new user, mount, IPC, network (no interface up: no route anywhere and
//! abstract Unix sockets of its own), UTS and cgroup namespaces after `execve`, never before: the
//! user namespace in force at `execve` becomes the owner of the program's memory
//! (`mm->user_ns`), and a namespace the user owns gives every other process of the user
//! `CAP_SYS_PTRACE` over the worker. Joined after `execve`, it leaves the memory owned by the
//! initial namespace. A name resolver without Landlock enters the same namespaces but the
//! network one (it must reach the host's resolvers).
//!
//! The worker is made non-dumpable before anything else and never becomes dumpable again: while
//! a process is dumpable and its credentials belong to a user namespace the user owns, Yama lets
//! any process of the user attach to it, and an attachment or an open `/proc/<pid>/mem` made
//! then outlives `PR_SET_DUMPABLE` 0.
//!
//! Writing a user namespace's ID maps without privilege can only be done by a process inside it
//! that still holds the capabilities `unshare` gave it (they are lost on `execve`), and the
//! `/proc` map files of a non-dumpable process belong to root. So the namespace is made by
//! **the map writer**, a separate program: the worker forks, and the child, which inherits the
//! worker's non-dumpable state and holds a copy of its memory only until then, at once executes
//! the worker's own executable (`/proc/self/exe`, by descriptor) as [`MAP_WRITER_ROLE`], with
//! standard input, output and error on `/dev/null` and nothing but a socket on descriptor 3.
//! That fresh program ([`run_map_writer`]) enters a new user namespace, maps its own user and
//! group IDs (`setgroups` denied) and sends the namespace's descriptor back. The worker accepts
//! it only if it is a namespace file (`nsfs`, checked before any `ioctl`, which on a file of a
//! FUSE server would go to that server) of a user namespace owned by the user whose parent is
//! the worker's own; joins it with `setns` (which gives it every capability there); checks that
//! each ID map is exactly the one line `id id 1` of its own ID and that `setgroups` is denied;
//! and kills and collects the writer. Answer and collection share one deadline
//! (`MAP_WRITER_TIMEOUT_MS`), counted once, so signals do not extend it.
//!
//! The map writer is dumpable and, once in its namespace, open to any process of the user; it
//! holds nothing of the worker's. **Residual:** such a process can stop it, attach to it, or
//! write the namespace's maps before it does (with `newuidmap`, even maps with more IDs than
//! the user's own); the worker then gets no answer or sees other maps, the namespace wall fails,
//! and the report names the step (Landlock, if present, still holds). It cannot make the worker
//! join a namespace with any map but the worker's own ID to itself. A writer a tracer attached
//! to is a zombie only that tracer can collect: the worker waits for it until the deadline, or
//! less once it has ended, and goes on without collecting it (a dead child of a confined worker
//! holds nothing and costs one process table entry until the worker exits).
//!
//! No PID namespace: it needs a `fork` to take effect (`unshare` moves only future children),
//! PID 1 ignores signals it has no handler for (so `abort` and `SIGTERM` would stop working), and
//! the worker can neither see (`/proc` is gone) nor signal (seccomp, Landlock scopes) any other
//! process anyway.
//!
//! With its own user and group IDs mapped to themselves, the worker holds every capability of its
//! user namespace for a few steps and uses them to: hide the host name; bind each allowed folder
//! (and, for a name resolver, each resolver file at its own path) into a new, empty, read-only
//! root (so `..` from a folder stops at that root, as it would not from a descriptor into the old
//! tree); and detach the old root. `confine` then drops every capability.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::fs::{Mode, OFlags};
use rustix::mount::{
    MountFlags, MountPropagationFlags, MoveMountFlags, OpenTreeFlags, UnmountFlags,
};
use rustix::thread::UnshareFlags;

use crate::policy::{AllowedDir, DirAccess};
use crate::raw;
use crate::report::{NamespaceFailure, NamespaceReport};

/// The namespaces a worker enters once it is in its user namespace.
pub(crate) const WORKER_NAMESPACES: UnshareFlags = UnshareFlags::NEWNS
    .union(UnshareFlags::NEWIPC)
    .union(UnshareFlags::NEWNET)
    .union(UnshareFlags::NEWUTS)
    .union(UnshareFlags::NEWCGROUP);

/// The namespaces a name resolver enters when Landlock is missing: no network namespace, since
/// it must reach the host's resolvers.
pub(crate) const RESOLVER_NAMESPACES: UnshareFlags = UnshareFlags::NEWNS
    .union(UnshareFlags::NEWIPC)
    .union(UnshareFlags::NEWUTS)
    .union(UnshareFlags::NEWCGROUP);

/// The host name a worker sees.
const HOSTNAME: &[u8] = b"my-cm";

/// Where the new root is built before it becomes `/`. `/tmp` exists on every distribution (FHS);
/// in the private mount namespace the mount over it is seen by nobody else.
const NEW_ROOT: &str = "/tmp";

fn failure(step: &'static str) -> impl FnOnce(rustix::io::Errno) -> NamespaceFailure {
    move |errno| NamespaceFailure {
        step,
        errno: errno.raw_os_error(),
    }
}

/// Every step a [`NamespaceFailure`] can name, in a fixed order: a worker reports a failed step
/// to the main process by its index here (the worker crate's `namespace_step`; both are one
/// build). The test below fails when a step's name is not in this list or an entry is unused.
pub const NAMESPACE_STEPS: [&str; 33] = [
    "finding the worker program",
    "creating the map writer's socket",
    "starting the map writer",
    "the map writer did not answer",
    WRITER_STEPS[0],
    WRITER_STEPS[1],
    WRITER_STEPS[2],
    WRITER_STEPS[3],
    WRITER_STEPS[4],
    "collecting the map writer",
    "checking the new user namespace",
    "joining the new user namespace",
    "checking the ID maps",
    "entering the other namespaces",
    "sethostname",
    "making mounts private",
    "finding a folder's path",
    "cloning a folder's mount",
    "checking a folder's identity",
    "restricting a folder's mount",
    "mounting the new root",
    "making a folder's mount point",
    "binding a folder",
    "entering the new root",
    "pivot_root",
    "detaching the old root",
    "making the new root read-only",
    "opening a bound folder",
    "replacing a folder's descriptor",
    "cloning a resolver file's mount",
    "making a resolver file's mount point",
    "binding a resolver file",
    "restricting a resolver file's mount",
];

/// `NSFS_MAGIC` (`linux/magic.h`): the file system of `/proc/<pid>/ns/*` files.
const NSFS_MAGIC: std::ffi::c_long = 0x6e73_6673;

/// One ID map line, `id id 1\n`, formatted without allocating.
struct MapLine {
    bytes: [u8; 32],
    len: usize,
}

impl MapLine {
    fn new(id: u32) -> Self {
        let mut digits = [0u8; 10];
        let mut count = 0;
        let mut rest = id;
        loop {
            // A decimal digit: below 10, so the cast keeps its value.
            digits[count] = b'0' + (rest % 10) as u8;
            count += 1;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        let mut line = Self {
            bytes: [0; 32],
            len: 0,
        };
        for _ in 0..2 {
            for index in (0..count).rev() {
                line.push(digits[index]);
            }
            line.push(b' ');
        }
        line.push(b'1');
        line.push(b'\n');
        line
    }

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Writes `contents` to a `/proc` file in one write, as the ID map files require.
fn write_whole(path: &std::ffi::CStr, contents: &[u8]) -> Result<(), rustix::io::Errno> {
    let file = rustix::fs::open(path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
    if rustix::io::write(&file, contents)? != contents.len() {
        return Err(rustix::io::Errno::IO);
    }
    Ok(())
}

/// The first argument that makes a program run [`run_map_writer`] (module documentation).
pub const MAP_WRITER_ROLE: &str = "__my-cm-map-writer";

/// [`MAP_WRITER_ROLE`] as the map writer's `argv[1]`.
const MAP_WRITER_ROLE_C: &std::ffi::CStr = c"__my-cm-map-writer";

/// The descriptor the map writer's socket arrives on.
const MAP_WRITER_FD: RawFd = 3;

/// How long the worker waits for the map writer's answer, in milliseconds.
const MAP_WRITER_TIMEOUT_MS: i32 = 5000;

/// The map writer's steps, by their code in its answer (the position here, from 1; 0 is
/// success).
const WRITER_STEPS: [&str; 5] = [
    "the map writer entering a new user namespace",
    "writing setgroups",
    "writing the user ID map",
    "writing the group ID map",
    "opening the new user namespace",
];

/// `ioctl` requests on namespace descriptors (`linux/nsfs.h`), which `libc` does not define.
const NS_GET_PARENT: libc::c_ulong = 0xb702;
const NS_GET_NSTYPE: libc::c_ulong = 0xb703;
const NS_GET_OWNER_UID: libc::c_ulong = 0xb704;

/// The map writer: run by a program that confines itself with namespaces, as the first thing in
/// its `main`, when its first argument is [`MAP_WRITER_ROLE`]; it returns the exit code.
///
/// It is a fresh program image (the worker's own executable, started by
/// [`confine`](crate::confine)), so it holds no copy of the worker's memory. It enters a new user
/// namespace, maps its own user and group IDs (`setgroups` denied), and sends the namespace's
/// descriptor to the worker on its socket (descriptor 3); on failure, which step failed and the
/// `errno`. Standard input, output and error are `/dev/null`.
pub fn run_map_writer() -> u8 {
    // SAFETY: only borrowed for the calls below; the worker placed a socket on this number.
    let socket = unsafe { BorrowedFd::borrow_raw(MAP_WRITER_FD) };
    if rustix::net::sockopt::socket_type(socket) != Ok(rustix::net::SocketType::SEQPACKET) {
        return 2;
    }
    let (code, errno, namespace) = match create_namespace() {
        Ok(namespace) => (0u32, 0i32, Some(namespace)),
        Err((step, errno)) => (step + 1, errno, None),
    };
    let mut message = [0u8; 8];
    let (code_bytes, errno_bytes) = message.split_at_mut(4);
    code_bytes.copy_from_slice(&code.to_ne_bytes());
    errno_bytes.copy_from_slice(&errno.to_ne_bytes());
    let fds = namespace.as_ref().map(AsFd::as_fd);
    let fds: &[BorrowedFd<'_>] = fds.as_slice();
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(rustix::net::SendAncillaryMessage::ScmRights(fds)) {
        return 3;
    }
    match rustix::net::sendmsg(
        socket,
        &[std::io::IoSlice::new(&message)],
        &mut control,
        rustix::net::SendFlags::NOSIGNAL,
    ) {
        Ok(_) if code == 0 => 0,
        Ok(_) => 1,
        Err(_) => 3,
    }
}

/// The map writer's work: its own user namespace with its own IDs mapped, as a descriptor; or
/// the index of the failed step and the `errno`.
fn create_namespace() -> Result<OwnedFd, (u32, i32)> {
    let step = |index: u32| move |errno: rustix::io::Errno| (index, errno.raw_os_error());
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    // SAFETY: the map writer is a program started for this alone and has not started a thread;
    // the kernel refuses a user namespace to a multithreaded process anyway.
    unsafe { rustix::thread::unshare_unsafe(UnshareFlags::NEWUSER) }.map_err(step(0))?;
    write_whole(c"/proc/self/setgroups", b"deny").map_err(step(1))?;
    write_whole(c"/proc/self/uid_map", MapLine::new(uid).as_bytes()).map_err(step(2))?;
    write_whole(c"/proc/self/gid_map", MapLine::new(gid).as_bytes()).map_err(step(3))?;
    rustix::fs::open(
        c"/proc/self/ns/user",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(step(4))
}

/// In the forked child: places the socket on 3, `/dev/null` on 0 to 2 and the program on 4
/// (close-on-exec), closes everything else and executes the map writer.
///
/// # Safety
///
/// Only in the child of [`map_writer_namespace`]'s `fork`, with the descriptors open and `argv`
/// and `envp` NULL-terminated arrays of NUL-terminated strings.
unsafe fn launch_map_writer(
    socket: RawFd,
    program: RawFd,
    null: RawFd,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
) -> ! {
    // SAFETY: every `raw` call runs in the new process, with these descriptors open.
    unsafe {
        let parked = (
            raw::park(socket, 10),
            raw::park(program, 10),
            raw::park(null, 10),
        );
        let (Ok(socket), Ok(program), Ok(null)) = parked else {
            raw::exit(127)
        };
        let placed = [
            raw::place(socket, MAP_WRITER_FD),
            raw::place_close_on_exec(program, 4),
            raw::place(null, 0),
            raw::place(null, 1),
            raw::place(null, 2),
            raw::close_from(5),
            raw::unblock_signals(),
        ];
        if placed.iter().any(Result::is_err) {
            raw::exit(127)
        }
        raw::exec(4, c"", argv.as_ptr(), envp.as_ptr());
        raw::exit(127)
    }
}

/// Starts the map writer and returns the user namespace it made. The child of the `fork` holds
/// a copy of the worker only until `execveat`, and is not dumpable until then (it inherits that
/// from the worker); the program it becomes holds nothing of the worker's.
fn map_writer_namespace() -> Result<OwnedFd, NamespaceFailure> {
    let program = rustix::fs::open(
        c"/proc/self/exe",
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(failure("finding the worker program"))?;
    let (ours, theirs) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(failure("creating the map writer's socket"))?;
    let null = rustix::fs::open(c"/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
        .map_err(failure("starting the map writer"))?;
    let argv = [
        c"my-cm-map-writer".as_ptr(),
        MAP_WRITER_ROLE_C.as_ptr(),
        std::ptr::null(),
    ];
    let envp = [std::ptr::null()];

    // One deadline for the answer and the collection, counted from here.
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_millis(MAP_WRITER_TIMEOUT_MS.unsigned_abs().into());
    // `rustix` offers fork only in its unstable `runtime` module, so `libc` is used.
    // SAFETY: the process is single-threaded (checked by `confine`), so the child is a complete
    // copy with no lock held by another thread; it runs only `launch_map_writer`, raw system
    // calls on data prepared above, ending in `execveat` or `exit`.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: the child of the fork above, with the descriptors and arrays prepared there.
        unsafe {
            launch_map_writer(
                theirs.as_raw_fd(),
                program.as_raw_fd(),
                null.as_raw_fd(),
                &argv,
                &envp,
            )
        }
    }
    if child < 0 {
        return Err(NamespaceFailure {
            step: "starting the map writer",
            errno: last_errno(),
        });
    }
    drop((theirs, program, null));
    // Our child, not collected yet, so the PID is still its own.
    let pidfd = rustix::process::Pid::from_raw(child)
        .ok_or(rustix::io::Errno::SRCH)
        .and_then(|pid| rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()));
    let answer = receive_namespace(&ours, deadline);
    // Its work is done (or it failed, or someone stopped it): end it and collect it.
    match pidfd {
        Ok(pidfd) => {
            let _ = rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL);
            collect(&pidfd, deadline);
        }
        Err(errno) => {
            // SAFETY: a signal to our own child, which is not collected yet, so its PID is
            // still its.
            unsafe { libc::kill(child, libc::SIGKILL) };
            // Without a pidfd (only if the descriptor limit was reached) there is no bounded
            // wait for it; refuse rather than wait without limit.
            return Err(failure("collecting the map writer")(errno));
        }
    }
    answer
}

/// The time left until `deadline`, in milliseconds for `poll`.
fn remaining_ms(deadline: std::time::Instant) -> i32 {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    i32::try_from(left.as_millis()).unwrap_or(i32::MAX)
}

/// Collects the killed map writer, waiting at most until `deadline`. A writer a tracer attached
/// to is a zombie only the tracer can collect: once it has ended (its pidfd is readable) and is
/// still not ours to collect, or at the deadline, the worker goes on without it (module
/// documentation).
fn collect(pidfd: &OwnedFd, deadline: std::time::Instant) {
    let mut ended = false;
    loop {
        match rustix::process::waitid(
            rustix::process::WaitId::PidFd(pidfd.as_fd()),
            rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOHANG,
        ) {
            Ok(Some(_)) => return,
            Ok(None) if ended => return,
            Ok(None) | Err(rustix::io::Errno::INTR) => {}
            Err(_) => return,
        }
        let mut ready = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        match unsafe { libc::poll(&mut ready, 1, remaining_ms(deadline)) } {
            0 => return,
            n if n > 0 => ended = true,
            _ if last_errno() == libc::EINTR => {}
            _ => return,
        }
    }
}

/// Reads the map writer's answer: the namespace's descriptor, or the step it failed at.
fn receive_namespace(
    socket: &OwnedFd,
    deadline: std::time::Instant,
) -> Result<OwnedFd, NamespaceFailure> {
    let no_answer = |errno| NamespaceFailure {
        step: "the map writer did not answer",
        errno,
    };
    let mut ready = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: one valid pollfd.
        match unsafe { libc::poll(&mut ready, 1, remaining_ms(deadline)) } {
            0 => return Err(no_answer(libc::ETIMEDOUT)),
            n if n > 0 => break,
            _ if last_errno() == libc::EINTR => continue,
            _ => return Err(no_answer(last_errno())),
        }
    }
    let mut message = [0u8; 8];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
    let received = rustix::net::recvmsg(
        socket,
        &mut [std::io::IoSliceMut::new(&mut message)],
        &mut control,
        rustix::net::RecvFlags::CMSG_CLOEXEC | rustix::net::RecvFlags::DONTWAIT,
    )
    .map_err(|errno| no_answer(errno.raw_os_error()))?;
    let mut namespace = None;
    for item in control.drain() {
        if let rustix::net::RecvAncillaryMessage::ScmRights(fds) = item {
            for fd in fds {
                // The first one; any other is closed when dropped.
                namespace.get_or_insert(fd);
            }
        }
    }
    match received.bytes {
        0 => return Err(no_answer(libc::ECHILD)),
        8 => {}
        _ => return Err(no_answer(libc::EPROTO)),
    }
    let [a, b, c, d, e, f, g, h] = message;
    let code = u32::from_ne_bytes([a, b, c, d]);
    let errno = i32::from_ne_bytes([e, f, g, h]);
    if code != 0 {
        let step = usize::try_from(code - 1)
            .ok()
            .and_then(|index| WRITER_STEPS.get(index))
            .copied()
            .unwrap_or("the map writer did not answer");
        return Err(NamespaceFailure { step, errno });
    }
    namespace.ok_or(no_answer(libc::EPROTO))
}

/// Accepts the map writer's namespace only if it is a user namespace owned by this user whose
/// parent is this process's user namespace: whoever answered, the worker joins nothing else.
fn check_namespace(namespace: &OwnedFd, uid: u32) -> Result<(), NamespaceFailure> {
    let refused = |errno| NamespaceFailure {
        step: "checking the new user namespace",
        errno,
    };
    // Only then are the `ioctl`s below the kernel's: on a file of a FUSE server they would be
    // answered by that server.
    let file_system =
        rustix::fs::fstatfs(namespace).map_err(|errno| refused(errno.raw_os_error()))?;
    if file_system.f_type != NSFS_MAGIC {
        return Err(refused(libc::EINVAL));
    }
    let fd = namespace.as_raw_fd();
    // SAFETY: an ioctl without argument on a descriptor we own.
    if unsafe { libc::ioctl(fd, NS_GET_NSTYPE as _) } != libc::CLONE_NEWUSER {
        return Err(refused(libc::EINVAL));
    }
    let mut owner: libc::uid_t = u32::MAX;
    // SAFETY: NS_GET_OWNER_UID writes one uid_t to the pointer given.
    if unsafe { libc::ioctl(fd, NS_GET_OWNER_UID as _, &mut owner) } != 0 || owner != uid {
        return Err(refused(libc::EPERM));
    }
    // SAFETY: NS_GET_PARENT returns a new descriptor or -1.
    let parent = unsafe { libc::ioctl(fd, NS_GET_PARENT as _) };
    if parent < 0 {
        return Err(refused(last_errno()));
    }
    // SAFETY: a new descriptor the kernel just returned, owned here.
    let parent = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(parent) };
    let own = rustix::fs::open(
        c"/proc/self/ns/user",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| refused(errno.raw_os_error()))?;
    if !same_directory(parent.as_fd(), own.as_fd()) {
        return Err(refused(libc::EINVAL));
    }
    Ok(())
}

/// Enters the namespaces and maps the user's own IDs: a new user namespace made by the map
/// writer, joined, then `others`. Must run single-threaded (`setns` and `unshare` require it,
/// and the `fork` is safe only then) and after the process was made non-dumpable (module
/// documentation).
pub(crate) fn enter(others: UnshareFlags) -> Result<(), EnterFailure> {
    let mut user_namespace = false;
    enter_steps(&mut user_namespace, others).map_err(|failure| EnterFailure {
        failure,
        user_namespace,
    })
}

/// Why [`enter`] stopped, and whether the user namespace had been entered by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnterFailure {
    pub(crate) failure: NamespaceFailure,
    pub(crate) user_namespace: bool,
}

fn enter_steps(user_namespace: &mut bool, others: UnshareFlags) -> Result<(), NamespaceFailure> {
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    let namespace = map_writer_namespace()?;
    check_namespace(&namespace, uid)?;
    // `rustix`'s setns wrapper takes a namespace type it reads from the descriptor; `libc` is
    // plain.
    // SAFETY: a user namespace descriptor we own; `confine` checked that the process has one
    // thread, which `setns` into a user namespace requires.
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWUSER) } != 0 {
        return Err(NamespaceFailure {
            step: "joining the new user namespace",
            errno: last_errno(),
        });
    }
    *user_namespace = true;
    drop(namespace);
    // The maps took: each holds exactly the process's own ID mapped to itself (no other ID of
    // the user's subordinate ranges, which `newuidmap` could have added), the process sees its
    // own IDs again, and cannot set its groups.
    let read = |path: &str| std::fs::read(path).unwrap_or_default();
    if !is_own_id_map(&read("/proc/self/uid_map"), uid)
        || !is_own_id_map(&read("/proc/self/gid_map"), gid)
        || rustix::process::getuid().as_raw() != uid
        || rustix::process::getgid().as_raw() != gid
        || read("/proc/self/setgroups").trim_ascii() != b"deny"
    {
        return Err(NamespaceFailure {
            step: "checking the ID maps",
            errno: libc::EINVAL,
        });
    }
    // SAFETY: the flags do not unshare the descriptor table, and the process has one thread.
    unsafe { rustix::thread::unshare_unsafe(others) }
        .map_err(failure("entering the other namespaces"))
}

/// Whether an ID map file (`/proc/<pid>/uid_map` or `gid_map`, read from inside its namespace)
/// is exactly one line mapping `id` to itself, one ID long.
fn is_own_id_map(text: &[u8], id: u32) -> bool {
    let Ok(text) = std::str::from_utf8(text) else {
        return false;
    };
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return false;
    };
    let fields: Vec<&str> = line.split_ascii_whitespace().collect();
    let id = id.to_string();
    fields == [id.as_str(), id.as_str(), "1"]
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EINVAL)
}

/// `struct mount_attr` (Linux 5.12); `libc` does not define it.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MOUNT_ATTR_NOEXEC: u64 = 0x8;

/// Makes a detached mount and every mount below it read-only (for a read-only folder), and never
/// set-user-ID, device or executable. `rustix` has no `mount_setattr`, so it is made through
/// `libc`.
fn restrict_mount(tree: &OwnedFd, access: DirAccess) -> Result<(), rustix::io::Errno> {
    let mut set = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
    if access == DirAccess::ReadOnly {
        set |= MOUNT_ATTR_RDONLY;
    }
    let attr = MountAttr {
        attr_set: set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: `attr` is a valid `struct mount_attr` of the size passed; the path is an empty
    // NUL-terminated string used with AT_EMPTY_PATH on a descriptor we own.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
            std::ptr::addr_of!(attr),
            std::mem::size_of::<MountAttr>(),
        )
    };
    if rc != 0 {
        return Err(rustix::io::Errno::from_raw_os_error(last_errno()));
    }
    Ok(())
}

fn same_directory(a: BorrowedFd<'_>, b: BorrowedFd<'_>) -> bool {
    match (rustix::fs::fstat(a), rustix::fs::fstat(b)) {
        (Ok(a), Ok(b)) => a.st_dev == b.st_dev && a.st_ino == b.st_ino,
        _ => false,
    }
}

/// A detached copy of the mount at an allowed folder, with the mounts below it, in this mount
/// namespace (recursive: the mounts below a folder are part of it, as they are for Landlock, and
/// a non-recursive copy of a mount with locked mounts below it is refused).
///
/// The folder's descriptor was opened in the main process's mount namespace, whose mounts
/// `open_tree` may not clone from here (`EINVAL`; that is what Linux 7.3 answers); the folder is
/// then found again by the path its descriptor names, in the copy of that tree this namespace
/// holds, without following a symbolic link at the end, and accepted only if it is the very same
/// directory (device and inode), so a rename in between cannot swap in another one.
fn clone_folder(dir: &AllowedDir<'_>) -> Result<OwnedFd, NamespaceFailure> {
    let flags = OpenTreeFlags::OPEN_TREE_CLONE
        | OpenTreeFlags::OPEN_TREE_CLOEXEC
        | OpenTreeFlags::AT_RECURSIVE;
    match rustix::mount::open_tree(dir.fd, "", flags | OpenTreeFlags::AT_EMPTY_PATH) {
        Ok(tree) => return Ok(tree),
        Err(rustix::io::Errno::INVAL) => {}
        Err(errno) => return Err(failure("cloning a folder's mount")(errno)),
    }
    let path = rustix::fs::readlink(format!("/proc/self/fd/{}", dir.fd.as_raw_fd()), Vec::new())
        .map_err(failure("finding a folder's path"))?;
    let tree = rustix::mount::open_tree(
        rustix::fs::CWD,
        path.as_c_str(),
        flags | OpenTreeFlags::AT_SYMLINK_NOFOLLOW,
    )
    .map_err(failure("cloning a folder's mount"))?;
    if !same_directory(tree.as_fd(), dir.fd) {
        return Err(NamespaceFailure {
            step: "checking a folder's identity",
            errno: libc::ESTALE,
        });
    }
    Ok(tree)
}

/// A read-only copy of the mount of one resolver file, found by its path (a link is followed:
/// `/etc/resolv.conf` is often one); `None` if it does not exist.
fn clone_file(path: &str) -> Result<Option<OwnedFd>, NamespaceFailure> {
    match rustix::mount::open_tree(
        rustix::fs::CWD,
        path,
        OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC,
    ) {
        Ok(tree) => {
            restrict_mount(&tree, DirAccess::ReadOnly)
                .map_err(failure("restricting a resolver file's mount"))?;
            Ok(Some(tree))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(errno) => Err(failure("cloning a resolver file's mount")(errno)),
    }
}

/// Makes an empty file at `path` below the new root, with the folders above it, for a resolver
/// file to be bound onto.
fn file_mount_point(path: &str) -> Result<(), NamespaceFailure> {
    let mut folder = String::from(NEW_ROOT);
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let Some((file, folders)) = parts.split_last() else {
        return Err(NamespaceFailure {
            step: "making a resolver file's mount point",
            errno: libc::EINVAL,
        });
    };
    for part in folders {
        folder.push('/');
        folder.push_str(part);
        match rustix::fs::mkdir(folder.as_str(), Mode::from_bits_truncate(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(errno) => return Err(failure("making a resolver file's mount point")(errno)),
        }
    }
    rustix::fs::open(
        format!("{folder}/{file}").as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o644),
    )
    .map_err(failure("making a resolver file's mount point"))?;
    Ok(())
}

/// Builds the empty read-only root with the folders bound in at `/0`, `/1`, …, and the files
/// bound read-only at their own paths, and detaches the old root. Afterwards each folder's
/// descriptor number refers to its copy in the new root.
fn empty_root(dirs: &[AllowedDir<'_>], files: &[&str]) -> Result<(), NamespaceFailure> {
    rustix::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(failure("making mounts private"))?;
    // Cloned first, while the old `/tmp` is still visible to the path fallback.
    let mut trees = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let tree = clone_folder(dir)?;
        restrict_mount(&tree, dir.access).map_err(failure("restricting a folder's mount"))?;
        trees.push(tree);
    }
    let mut file_trees = Vec::new();
    for &path in files {
        if let Some(tree) = clone_file(path)? {
            file_trees.push((path, tree));
        }
    }
    rustix::mount::mount(
        "tmpfs",
        NEW_ROOT,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        c"mode=0755,size=16k,nr_inodes=64",
    )
    .map_err(failure("mounting the new root"))?;
    for (index, tree) in trees.iter().enumerate() {
        let target = format!("{NEW_ROOT}/{index}");
        rustix::fs::mkdir(target.as_str(), Mode::from_bits_truncate(0o755))
            .map_err(failure("making a folder's mount point"))?;
        rustix::mount::move_mount(
            tree,
            "",
            rustix::fs::CWD,
            target.as_str(),
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(failure("binding a folder"))?;
    }
    drop(trees);
    for (path, tree) in file_trees {
        file_mount_point(path)?;
        rustix::mount::move_mount(
            &tree,
            "",
            rustix::fs::CWD,
            format!("{NEW_ROOT}{path}").as_str(),
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(failure("binding a resolver file"))?;
    }
    rustix::process::chdir(NEW_ROOT).map_err(failure("entering the new root"))?;
    // pivot_root(".", "."): the documented way to swap roots without a directory for the old one;
    // the old root ends up on top of "." and is then detached.
    rustix::process::pivot_root(".", ".").map_err(failure("pivot_root"))?;
    rustix::mount::unmount(".", UnmountFlags::DETACH).map_err(failure("detaching the old root"))?;
    rustix::process::chdir("/").map_err(failure("entering the new root"))?;
    rustix::mount::mount_remount(
        "/",
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        "",
    )
    .map_err(failure("making the new root read-only"))?;
    for (index, dir) in dirs.iter().enumerate() {
        let reopened = rustix::fs::open(
            format!("/{index}").as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(failure("opening a bound folder"))?;
        // Put the bound folder under the caller's descriptor number, so the descriptor it holds
        // no longer leads into the old tree. `rustix`'s dup3 wants an `OwnedFd` target, and this
        // one is the caller's, so `libc` is used.
        // SAFETY: both are open descriptors of this process; the caller's keeps its number and
        // now refers to the bound copy of the same directory.
        if unsafe { libc::dup3(reopened.as_raw_fd(), dir.fd.as_raw_fd(), libc::O_CLOEXEC) } < 0 {
            return Err(NamespaceFailure {
                step: "replacing a folder's descriptor",
                errno: std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
            });
        }
    }
    Ok(())
}

/// Sets up the inside of the namespaces entered by [`enter`]: the host name, then the root. A
/// failure is recorded, not returned: `confine` decides whether the other walls are enough.
pub(crate) fn set_up(dirs: &[AllowedDir<'_>], files: &[&str]) -> NamespaceReport {
    let mut report = NamespaceReport {
        created: true,
        user_namespace: true,
        empty_root: false,
        folders_bound: false,
        hostname_hidden: false,
        failure: None,
    };
    match rustix::system::sethostname(HOSTNAME) {
        Ok(()) => report.hostname_hidden = true,
        Err(errno) => report.failure = Some(failure("sethostname")(errno)),
    }
    match empty_root(dirs, files) {
        Ok(()) => {
            report.empty_root = true;
            report.folders_bound = true;
        }
        Err(failed) => {
            report.failure.get_or_insert(failed);
        }
    }
    report
}

/// The report when the namespaces could not all be entered.
pub(crate) fn not_entered(failed: EnterFailure) -> NamespaceReport {
    NamespaceReport {
        created: false,
        user_namespace: failed.user_namespace,
        empty_root: false,
        folders_bound: false,
        hostname_hidden: false,
        failure: Some(failed.failure),
    }
}

#[cfg(test)]
mod id_map_tests {
    use super::is_own_id_map;

    #[test]
    fn only_the_own_id_to_itself_is_accepted() {
        // The kernel's own format (`%10u %10u %10u\n`).
        assert!(is_own_id_map(b"      1000       1000          1\n", 1000));
        assert!(is_own_id_map(b"1000 1000 1", 1000));
        // Another ID, another target, a longer range, more lines, an empty map, garbage.
        assert!(!is_own_id_map(b"         0       1000          1\n", 1000));
        assert!(!is_own_id_map(b"      1000          0          1\n", 1000));
        assert!(!is_own_id_map(b"      1000       1000          2\n", 1000));
        assert!(!is_own_id_map(
            b"      1000       1000          1\n         0     100000      65536\n",
            1000
        ));
        assert!(!is_own_id_map(b"", 1000));
        assert!(!is_own_id_map(b"1000 1000 1 1\n", 1000));
        assert!(!is_own_id_map(b"1000 1000\n", 1000));
        assert!(!is_own_id_map(b"1000 1000 01\n", 1000));
        assert!(!is_own_id_map(b"\xff\xfe", 1000));
    }

    proptest::proptest! {
        /// The kernel's line for the own ID is accepted, any other single line is refused, and
        /// a second mapping makes any map refused.
        #[test]
        fn exactly_one_identity_line(
            id in proptest::num::u32::ANY,
            inside in proptest::num::u32::ANY,
            outside in proptest::num::u32::ANY,
            count in 1u32..,
        ) {
            let own = format!("{id:>10} {id:>10} {:>10}\n", 1);
            proptest::prop_assert!(is_own_id_map(own.as_bytes(), id));
            let line = format!("{inside:>10} {outside:>10} {count:>10}\n");
            proptest::prop_assert_eq!(
                is_own_id_map(line.as_bytes(), id),
                (inside, outside, count) == (id, id, 1)
            );
            // `prop_assert!` quotes its condition as a format string: no braces in it.
            let after = format!("{own}{line}");
            let before = format!("{line}{own}");
            proptest::prop_assert!(!is_own_id_map(after.as_bytes(), id));
            proptest::prop_assert!(!is_own_id_map(before.as_bytes(), id));
        }
    }
}

#[cfg(test)]
mod step_list_tests {
    use super::NAMESPACE_STEPS;

    /// The step names this file passes to `failure(…)`, writes as `step: "…"`, or falls back to
    /// with `unwrap_or("…")`: every one must be in [`NAMESPACE_STEPS`], and every entry there
    /// must be used.
    #[test]
    fn the_step_list_is_exactly_the_steps_of_this_file() {
        let source = include_str!("namespaces.rs");
        let code = &source[..source
            .find("#[cfg(test)]\nmod step_list_tests")
            .unwrap_or(source.len())];
        let mut used = Vec::new();
        for marker in ["failure(\"", "step: \"", "unwrap_or(\""] {
            for (at, _) in code.match_indices(marker) {
                let rest = &code[at + marker.len()..];
                let end = rest.find('"').expect("a closing quote");
                used.push(&rest[..end]);
            }
        }
        let map_steps = code
            .split("const WRITER_STEPS")
            .nth(1)
            .and_then(|rest| rest.split("];").next())
            .expect("the map writer's steps");
        for line in map_steps.lines().skip(1) {
            if let Some(name) = line
                .trim()
                .strip_prefix('"')
                .and_then(|l| l.strip_suffix("\","))
            {
                used.push(name);
            }
        }
        for step in &used {
            assert!(
                NAMESPACE_STEPS.contains(step),
                "{step:?} is not in NAMESPACE_STEPS"
            );
        }
        for step in NAMESPACE_STEPS {
            assert!(
                used.contains(&step),
                "{step:?} is in NAMESPACE_STEPS but never used"
            );
        }
        let mut unique = NAMESPACE_STEPS.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            NAMESPACE_STEPS.len(),
            "a step is listed twice"
        );
    }
}
