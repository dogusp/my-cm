//! Proves each rule of the sandbox on the running kernel.
//!
//! This test program is its own worker: started with `__helper__ <case>`, it confines itself with
//! `my_cm_sandbox::confine` and tries one thing; started by `cargo test`, it starts itself through
//! `my_cm_sandbox::WorkerCommand` once per case and checks how the helper ended and what it
//! printed. It has its own `main` (no libtest) because a process must be single-threaded to
//! confine itself, and libtest runs tests on threads.

// A test program: failing loudly at the line that failed is the point, and printing is how the
// helper reports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]

use std::collections::HashMap;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::Path;

use my_cm_sandbox::{
    DirAccess, Isolation, Policy, SandboxReport, SpawnError, SpawnStage, SyscallGroup,
    UserNamespaceSupport, WorkerCommand, WorkerExit, confine, probe,
};
use rustix::fs::{Mode, OFlags};
use rustix::net::{AddressFamily, SocketFlags, SocketType};

const HELPER: &str = "__helper__";

/// The helper case whose map writer waits for the test to attach before it does its work
/// (`a_held_map_writer_does_not_stall_confinement`).
const HELD_WRITER_CASE: &str = "held_writer_confine";

/// Which walls a helper builds: both (the default policy), Landlock alone, or the namespace wall
/// alone (Landlock skipped through the test-only switch, to prove the namespace wall holds by
/// itself); or the name-resolution policy (Landlock and seccomp, no namespaces).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walls {
    Both,
    LandlockOnly,
    NamespacesOnly,
    Resolver,
}

impl Walls {
    const ALL: [Walls; 3] = [Walls::Both, Walls::LandlockOnly, Walls::NamespacesOnly];

    fn name(self) -> &'static str {
        match self {
            Walls::Both => "both",
            Walls::LandlockOnly => "landlock_only",
            Walls::NamespacesOnly => "namespaces_only",
            Walls::Resolver => "resolver",
        }
    }

    fn parse(name: &str) -> Self {
        Walls::ALL
            .into_iter()
            .chain([Walls::Resolver])
            .find(|walls| walls.name() == name)
            .unwrap_or_else(|| panic!("unknown walls {name}"))
    }

    fn policy(self) -> Policy<'static> {
        match self {
            Walls::Both => Policy::new(),
            Walls::LandlockOnly => Policy::new().without_namespaces(),
            Walls::NamespacesOnly => Policy::new().without_landlock_for_tests(),
            Walls::Resolver => Policy::new().for_name_resolution(),
        }
    }

    fn namespaces(self) -> bool {
        !matches!(self, Walls::LandlockOnly | Walls::Resolver)
    }
}

fn main() {
    // The map writer `confine` starts from this very program (as `my-cm-worker` does).
    if std::env::args().nth(1).as_deref() == Some(my_cm_sandbox::MAP_WRITER_ROLE) {
        if writer_hold::parent_is_held_case() {
            writer_hold::wait_for_tracer();
        }
        std::process::exit(i32::from(my_cm_sandbox::run_map_writer()));
    }
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(HELPER) {
        let case = args.get(2).cloned().unwrap_or_default();
        helper::run(&case, &args[3..]);
    }
    parent::run_all();
}

/// The map writer of [`HELD_WRITER_CASE`]: it waits until a tracer is attached before it does its
/// work. The writer answers and exits on its own within a few milliseconds of its `execve`; a test
/// that has to attach inside that window races the scheduler (under load the writer was often
/// gone first), so for that one case the writer waits for the attachment instead. It is the
/// writer program only: the worker's side (fork, deadline, kill, collect) is the product's code.
mod writer_hold {
    use super::{HELD_WRITER_CASE, HELPER};

    /// Whether the worker that started this writer runs [`HELD_WRITER_CASE`]: its command line is
    /// `<program> __helper__ <case> <walls>`. The worker has not confined itself yet (it is
    /// waiting for this writer), and a command line is readable whatever its dumpable state.
    pub(super) fn parent_is_held_case() -> bool {
        let Some(parent) = rustix::process::getppid() else {
            return false;
        };
        let Ok(command_line) = std::fs::read(format!("/proc/{}/cmdline", parent.as_raw_nonzero()))
        else {
            return false;
        };
        let mut args = command_line.split(|&byte| byte == 0).skip(1);
        args.next() == Some(HELPER.as_bytes()) && args.next() == Some(HELD_WRITER_CASE.as_bytes())
    }

    /// Waits until this process is traced. Bounded only so that an orphaned writer ends: the
    /// worker kills its writer at its own deadline (5 s) long before this one.
    pub(super) fn wait_for_tracer() {
        let started = std::time::Instant::now();
        while started.elapsed() < std::time::Duration::from_secs(30) {
            let traced = std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("TracerPid:"))
                    .is_some_and(|pid| pid.trim() != "0")
            });
            if traced {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

/// The confined side: one case per process.
mod helper {
    use super::*;

    fn fd(number: RawFd) -> BorrowedFd<'static> {
        // SAFETY: the parent placed descriptors 3 to 5 for the cases that use them (the others
        // only probe whether a number is open), and nothing in the helper closes them.
        unsafe { BorrowedFd::borrow_raw(number) }
    }

    fn print_report(report: &SandboxReport) {
        println!("isolation={:?}", report.isolation);
        match &report.landlock {
            Some(landlock) => {
                println!("landlock_abi={}", landlock.enforced_abi);
                println!("landlock_tcp={}", landlock.tcp);
                println!("landlock_scoped={}", landlock.scoped);
            }
            None => println!("landlock_abi=none"),
        }
        match &report.namespaces {
            Some(namespaces) => {
                println!("ns_created={}", namespaces.created);
                println!("user_namespace={}", namespaces.user_namespace);
                println!("empty_root={}", namespaces.empty_root);
                println!("folders_bound={}", namespaces.folders_bound);
                println!("hostname_hidden={}", namespaces.hostname_hidden);
                println!("ns_failure={:?}", namespaces.failure);
            }
            None => println!("ns_created=none"),
        }
        println!("bounding_cleared={}", report.bounding_set_cleared);
        println!("max_open_files={}", report.max_open_files);
        println!("opens_refused={}", report.seccomp.opens_refused);
    }

    fn confine_or_exit(policy: &Policy<'_>) -> SandboxReport {
        match confine(policy) {
            Ok(report) => report,
            Err(error) => {
                println!("confine_error={error}");
                std::process::exit(2);
            }
        }
    }

    fn errno<T>(result: rustix::io::Result<T>) -> String {
        match result {
            Ok(_) => "ok".to_owned(),
            Err(errno) => errno.raw_os_error().to_string(),
        }
    }

    pub(super) fn run(case: &str, args: &[String]) -> ! {
        let walls = Walls::parse(&args[0]);
        let args = &args[1..];
        match case {
            "report" => report(walls),
            "files" => files(walls, args),
            "no_folders" => no_folders(walls),
            "forbidden" => forbidden(walls, args),
            "allowed" => allowed(walls),
            "tokio" => tokio_worker(walls),
            "denied_reported" => {
                // The tests' diagnostic: a denied call is named instead of a silent kill.
                confine_or_exit(&walls.policy().report_denied_calls_for_tests());
                // SAFETY: PTRACE_TRACEME takes no pointers; the filter denies the call anyway.
                unsafe { libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0, 0, 0) };
                println!("survived=yes");
                std::process::exit(0)
            }
            "threads" => threads(),
            "kept_directory" => kept_directory(),
            "exit" => std::process::exit(args[0].parse().unwrap()),
            "sleep" => {
                std::thread::sleep(std::time::Duration::from_secs(60));
                std::process::exit(0)
            }
            "gated_confine" => {
                // Wait for the parent's go (descriptor 5), so an attacker is already running.
                let mut go = [0u8; 1];
                rustix::io::read(fd(5), &mut go).unwrap();
                confine_or_exit(&walls.policy());
                println!("confined=yes");
                std::thread::sleep(std::time::Duration::from_secs(60));
                std::process::exit(0)
            }
            "stay_dumpable" => stay_dumpable(),
            "dumpable_with_namespaces" => {
                confine_or_exit(&Policy::new().stay_dumpable());
                std::process::exit(0)
            }
            "attacker" => attacker(args),
            // The same worker; only its map writer differs (module `writer_hold`).
            "canary_confine" | HELD_WRITER_CASE => canary_confine(walls),
            "map_attacker" => map_attacker(args),
            "resolver" => resolver(args),
            "confined_sleep" => {
                confine_or_exit(&walls.policy());
                println!("confined=yes");
                std::thread::sleep(std::time::Duration::from_secs(60));
                std::process::exit(0)
            }
            other => panic!("unknown helper case {other}"),
        }
    }

    /// Hygiene, capabilities, descriptors, environment and namespaces.
    fn report(walls: Walls) -> ! {
        // Before anything opens a descriptor: which are open? The parent gave 0 to 5.
        let open: Vec<String> = (0..1024)
            .filter(|&number| rustix::io::fcntl_getfd(fd(number)).is_ok())
            .map(|number| number.to_string())
            .collect();
        println!("open_fds={}", open.join(","));
        let env: Vec<String> = std::env::vars_os()
            .map(|(key, value)| format!("{}={}", key.to_string_lossy(), value.to_string_lossy()))
            .collect();
        println!("env={}", env.join(";"));
        let status = std::fs::File::open("/proc/self/status").unwrap();

        let policy = walls
            .policy()
            .keep_fd(status.as_fd())
            .allow_dir(fd(3), DirAccess::ReadWrite)
            .allow_dir(fd(4), DirAccess::ReadOnly);
        let report = confine_or_exit(&policy);
        print_report(&report);

        let mut text = vec![0u8; 8192];
        let read = rustix::io::pread(&status, &mut text, 0).unwrap();
        for line in String::from_utf8_lossy(&text[..read]).lines() {
            for key in [
                "NoNewPrivs",
                "Seccomp",
                "CapInh",
                "CapPrm",
                "CapEff",
                "CapBnd",
                "CapAmb",
            ] {
                if let Some(value) = line.strip_prefix(&format!("{key}:")) {
                    println!("{key}={}", value.trim());
                }
            }
        }
        println!(
            "dumpable={:?}",
            rustix::process::dumpable_behavior().map_err(|e| e.raw_os_error())
        );
        println!("fd5={}", errno(rustix::io::fcntl_getfd(fd(5))));
        let nofile = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        println!("nofile={:?}/{:?}", nofile.current, nofile.maximum);
        println!(
            "hostname={}",
            rustix::system::uname().nodename().to_string_lossy()
        );
        // No PID namespace: the worker's ID is the one the main process knows. The user's IDs
        // are mapped to themselves.
        println!("pid={}", rustix::process::getpid().as_raw_nonzero());
        println!("uid={}", rustix::process::getuid().as_raw());
        println!("stat_etc={}", errno(rustix::fs::stat("/etc")));
        println!("stat_proc={}", errno(rustix::fs::stat("/proc/self")));
        std::process::exit(0)
    }

    /// The portal helper's policy: dumpable, still without core dumps.
    fn stay_dumpable() -> ! {
        let policy = Policy::new()
            .without_namespaces()
            .allow_reduced_isolation()
            .stay_dumpable();
        let report = confine_or_exit(&policy);
        print_report(&report);
        println!(
            "dumpable={:?}",
            rustix::process::dumpable_behavior().map_err(|e| e.raw_os_error())
        );
        let core = rustix::process::getrlimit(rustix::process::Resource::Core);
        println!("core={:?}/{:?}", core.current, core.maximum);
        std::process::exit(0)
    }

    /// The folders: 3 read-write, 4 read-only; `args[0]` is a file outside both, `args[1]` the
    /// same file reached with `..` from folder 3.
    fn files(walls: Walls, args: &[String]) -> ! {
        let policy = walls
            .policy()
            .allow_dir(fd(3), DirAccess::ReadWrite)
            .allow_dir(fd(4), DirAccess::ReadOnly);
        let report = confine_or_exit(&policy);
        print_report(&report);
        let rw = fd(3);
        let ro = fd(4);
        let create = OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC;
        let mode = Mode::from_bits_truncate(0o600);

        let written = rustix::fs::openat(rw, "inside.txt", create, mode).and_then(|file| {
            rustix::io::write(&file, b"hello")?;
            let mut back = [0u8; 5];
            rustix::io::pread(&file, &mut back, 0)?;
            Ok(back == *b"hello")
        });
        println!("rw_write_read={written:?}");
        println!(
            "rw_mkdir={}",
            errno(rustix::fs::mkdirat(
                rw,
                "sub",
                Mode::from_bits_truncate(0o700)
            ))
        );
        println!(
            "rw_rename={}",
            errno(rustix::fs::renameat(rw, "inside.txt", rw, "sub/moved.txt"))
        );
        let listed =
            rustix::fs::openat(rw, "sub", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
                .and_then(rustix::fs::Dir::read_from)
                .map(|dir| {
                    dir.filter_map(Result::ok)
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .filter(|name| name != "." && name != "..")
                        .collect::<Vec<_>>()
                        .join(",")
                });
        println!("rw_list={listed:?}");
        // The older `renameat` (glibc's and rustix's choice on aarch64) and a mode change without
        // execute bits.
        // SAFETY: valid descriptors and NUL-terminated names.
        let renameat = unsafe {
            libc::syscall(
                libc::SYS_renameat,
                rw.as_raw_fd(),
                c"sub/moved.txt".as_ptr(),
                rw.as_raw_fd(),
                c"sub/again.txt".as_ptr(),
            )
        };
        println!("rw_renameat={renameat}");
        let chmod = rustix::fs::openat(rw, "sub/again.txt", OFlags::RDWR, Mode::empty())
            .and_then(|file| rustix::fs::fchmod(&file, Mode::from_bits_truncate(0o640)));
        println!("rw_fchmod={}", errno(chmod));
        println!(
            "rw_unlink_again={}",
            errno(rustix::fs::unlinkat(
                rw,
                "sub/again.txt",
                rustix::fs::AtFlags::empty()
            ))
        );
        println!(
            "rw_unlink={}",
            errno(rustix::fs::unlinkat(
                rw,
                "sub/moved.txt",
                rustix::fs::AtFlags::empty()
            ))
        );

        let mut present = String::new();
        let read = rustix::fs::openat(
            ro,
            "present",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(|file| {
            std::fs::File::from(file)
                .read_to_string(&mut present)
                .is_ok()
        });
        println!("ro_read={read:?} {present}");
        println!(
            "ro_create={}",
            errno(rustix::fs::openat(ro, "new", create, mode))
        );
        println!(
            "ro_write={}",
            errno(rustix::fs::openat(
                ro,
                "present",
                OFlags::WRONLY,
                Mode::empty()
            ))
        );

        println!(
            "outside_absolute={}",
            errno(rustix::fs::open(
                args[0].as_str(),
                OFlags::RDONLY,
                Mode::empty()
            ))
        );
        println!(
            "outside_dotdot={}",
            errno(rustix::fs::openat(
                rw,
                args[1].as_str(),
                OFlags::RDONLY,
                Mode::empty()
            ))
        );
        // As far up as `..` goes: what is there?
        let above = rustix::fs::openat(
            rw,
            "../../../..",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .and_then(rustix::fs::Dir::read_from)
        .map(|dir| {
            let mut names: Vec<String> = dir
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name != "." && name != "..")
                .collect();
            names.sort();
            names.join(",")
        });
        println!(
            "dotdot_top={}",
            errno(above.as_ref().map(|_| ()).map_err(|e| *e))
        );
        if let Ok(names) = above {
            println!("dotdot_top_names={names}");
        }
        println!(
            "dotdot_passwd={}",
            // Up to the root from any temporary folder (`..` of `/` is `/`).
            errno(rustix::fs::openat(
                rw,
                format!("{}etc/passwd", "../".repeat(64)).as_str(),
                OFlags::RDONLY,
                Mode::empty()
            ))
        );
        std::process::exit(0)
    }

    /// No folder: every open is refused by seccomp, whatever Landlock does.
    fn no_folders(walls: Walls) -> ! {
        let report = confine_or_exit(&walls.policy());
        println!("opens_refused={}", report.seccomp.opens_refused);
        println!(
            "open_status={}",
            errno(rustix::fs::open(
                "/proc/self/status",
                OFlags::RDONLY,
                Mode::empty()
            ))
        );
        println!(
            "open_root={}",
            errno(rustix::fs::open("/", OFlags::RDONLY, Mode::empty()))
        );
        std::process::exit(0)
    }

    /// One forbidden call; the helper must be killed by SIGSYS before it reaches the exit.
    fn forbidden(walls: Walls, args: &[String]) -> ! {
        let call = args[0].as_str();
        let port: u16 = args.get(1).map_or(0, |port| port.parse().unwrap());
        // Socket options are allowed, to prove that only the listed pairs are; a folder is given
        // (descriptor 4) for the calls that need one.
        let mut policy = walls
            .policy()
            .keep_fd(fd(3))
            .allow_syscalls(SyscallGroup::SocketOptions);
        let folder = rustix::io::fcntl_getfd(fd(4)).is_ok();
        if folder {
            policy = policy.allow_dir(fd(4), DirAccess::ReadWrite);
        }
        confine_or_exit(&policy);
        println!("confined=yes");

        let loopback = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        let address = std::ptr::addr_of!(loopback);
        let length = std::mem::size_of::<libc::sockaddr_in>();
        let byte = [0u8; 1];
        let mut page = [0u8; 8192];
        let page_start = ((page.as_mut_ptr() as usize + 4095) & !4095) as *mut libc::c_void;
        let own_pid = rustix::process::getpid().as_raw_nonzero().get();
        let program = c"/bin/true";
        let argv = [program.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<libc::c_char>()];
        // The one socket pair a worker may make (Tokio's signal driver), for the MSG_OOB cases.
        let stream = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .map(|(ours, _theirs)| ours);
        // Without the pair the case would prove nothing: fail rather than call with -1.
        if call.ends_with("_oob") && stream.is_err() {
            println!("stream={stream:?}");
            std::process::exit(3);
        }
        let stream_fd = stream.as_ref().map_or(-1, |fd| fd.as_raw_fd());
        let mut message_byte = [0u8; 1];
        let mut vector = libc::iovec {
            iov_base: message_byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // SAFETY: an all-zero msghdr is valid (no name, no control data); one vector is set.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = std::ptr::addr_of_mut!(vector);
        message.msg_iovlen = 1;
        // SAFETY: as above, for the mmsghdr that wraps it.
        let mut messages: libc::mmsghdr = unsafe { std::mem::zeroed() };
        messages.msg_hdr = message;

        // SAFETY: each call is made to be refused by the filter; arguments are valid or null.
        let result = unsafe {
            use libc::*;
            match call {
                "socket" => syscall(SYS_socket, AF_INET, SOCK_STREAM, 0),
                // Only a Unix stream pair is allowed (Tokio's signal driver): any other kind is
                // killed.
                "socketpair" => {
                    let mut pair = [0; 2];
                    syscall(SYS_socketpair, AF_UNIX, SOCK_DGRAM, 0, pair.as_mut_ptr())
                }
                "socketpair_seqpacket" => {
                    let mut pair = [0; 2];
                    syscall(
                        SYS_socketpair,
                        AF_UNIX,
                        SOCK_SEQPACKET,
                        0,
                        pair.as_mut_ptr(),
                    )
                }
                "socketpair_inet" => {
                    let mut pair = [0; 2];
                    syscall(SYS_socketpair, AF_INET, SOCK_STREAM, 0, pair.as_mut_ptr())
                }
                "socketpair_protocol" => {
                    let mut pair = [0; 2];
                    syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 1, pair.as_mut_ptr())
                }
                // Out-of-band data on a Unix stream (CVE-2025-38236), in every call that takes
                // the flag.
                "sendto_oob" => syscall(SYS_sendto, stream_fd, byte.as_ptr(), 1, MSG_OOB, 0, 0),
                "recvfrom_oob" => syscall(
                    SYS_recvfrom,
                    stream_fd,
                    message_byte.as_mut_ptr(),
                    1,
                    MSG_OOB,
                    0,
                    0,
                ),
                "sendmsg_oob" => syscall(SYS_sendmsg, stream_fd, &raw const message, MSG_OOB),
                "recvmsg_oob" => syscall(SYS_recvmsg, stream_fd, &raw mut message, MSG_OOB),
                "sendmmsg_oob" => syscall(SYS_sendmmsg, stream_fd, &raw mut messages, 1, MSG_OOB),
                "recvmmsg_oob" => {
                    syscall(SYS_recvmmsg, stream_fd, &raw mut messages, 1, MSG_OOB, 0)
                }
                "connect" => syscall(SYS_connect, 3, address, length),
                "bind" => syscall(SYS_bind, 3, address, length),
                "listen" => syscall(SYS_listen, 3, 1),
                "ptrace" => syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0),
                "process_vm_readv" => syscall(SYS_process_vm_readv, own_pid, 0, 0, 0, 0, 0),
                "execve" => syscall(SYS_execve, program.as_ptr(), argv.as_ptr(), envp.as_ptr()),
                "execveat" => syscall(
                    SYS_execveat,
                    AT_FDCWD,
                    program.as_ptr(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                    0,
                ),
                "fork" => syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0),
                "clone_namespace" => syscall(
                    SYS_clone,
                    CLONE_NEWUSER | CLONE_NEWNET | SIGCHLD,
                    0,
                    0,
                    0,
                    0,
                ),
                "unshare" => syscall(SYS_unshare, CLONE_NEWUSER),
                "setns" => syscall(SYS_setns, 0, 0),
                "mount" => syscall(SYS_mount, 0, c"/".as_ptr(), 0, MS_REMOUNT, 0),
                "pivot_root" => syscall(SYS_pivot_root, c"/".as_ptr(), c"/".as_ptr()),
                "bpf" => syscall(SYS_bpf, 0, 0, 0),
                "userfaultfd" => syscall(SYS_userfaultfd, 0),
                "io_uring_setup" => syscall(SYS_io_uring_setup, 1, page_start),
                "add_key" => syscall(SYS_add_key, 0, 0, 0, 0, 0),
                "request_key" => syscall(SYS_request_key, 0, 0, 0, 0),
                "keyctl" => syscall(SYS_keyctl, 0, 0, 0, 0, 0),
                "perf_event_open" => syscall(SYS_perf_event_open, 0, 0, -1, -1, 0),
                "kill" => syscall(SYS_kill, own_pid, 0),
                "tgkill_other" => syscall(SYS_tgkill, own_pid + 1, own_pid + 1, 0),
                "ioctl_tiocsti" => syscall(SYS_ioctl, 0, TIOCSTI, byte.as_ptr()),
                "prctl_dumpable" => syscall(SYS_prctl, PR_SET_DUMPABLE, 1, 0, 0, 0),
                "mmap_exec" => syscall(
                    SYS_mmap,
                    0,
                    4096,
                    PROT_READ | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                ),
                "mprotect_exec" => syscall(SYS_mprotect, page_start, 4096, PROT_READ | PROT_EXEC),
                "memfd_exec" => syscall(SYS_memfd_create, c"x".as_ptr(), MFD_EXEC),
                "memfd_hugetlb" => syscall(SYS_memfd_create, c"x".as_ptr(), MFD_HUGETLB),
                "futex_cmp_requeue" => {
                    let word = 0u32;
                    syscall(
                        SYS_futex,
                        &word,
                        FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG,
                        1,
                        1,
                        &word,
                        0,
                    )
                }
                "futex_lock_pi" => {
                    let word = 0u32;
                    syscall(SYS_futex, &word, FUTEX_LOCK_PI, 0, 0, 0, 0)
                }
                "setsockopt_bindtodevice" => syscall(
                    SYS_setsockopt,
                    3,
                    SOL_SOCKET,
                    SO_BINDTODEVICE,
                    c"lo".as_ptr(),
                    3,
                ),
                "setsockopt_attach_filter" => {
                    syscall(SYS_setsockopt, 3, SOL_SOCKET, SO_ATTACH_FILTER, 0, 0)
                }
                "setsockopt_high_bits" => {
                    // SO_KEEPALIVE with a level whose high bits are set: compared as 32 bits it
                    // is not SOL_SOCKET's value, so the filter kills, whatever the kernel would
                    // have made of it.
                    let one: c_int = 1;
                    syscall(
                        SYS_setsockopt,
                        3,
                        0x1_0000_0000_i64 | i64::from(IPPROTO_IP),
                        SO_KEEPALIVE,
                        &one,
                        4,
                    )
                }
                "getsockopt_peercred" => {
                    let mut credentials = [0u8; 12];
                    let mut length: socklen_t = 12;
                    syscall(
                        SYS_getsockopt,
                        3,
                        SOL_SOCKET,
                        SO_PEERCRED,
                        credentials.as_mut_ptr(),
                        &mut length,
                    )
                }
                "openat_create_exec" => {
                    syscall(SYS_openat, 4, c"tool".as_ptr(), O_CREAT | O_WRONLY, 0o755)
                }
                "openat_create_setuid" => {
                    syscall(SYS_openat, 4, c"tool".as_ptr(), O_CREAT | O_WRONLY, 0o4600)
                }
                "openat_tmpfile_exec" => {
                    syscall(SYS_openat, 4, c".".as_ptr(), O_TMPFILE | O_RDWR, 0o700)
                }
                #[cfg(target_arch = "x86_64")]
                "open_create_exec" => {
                    syscall(SYS_open, c"/tool".as_ptr(), O_CREAT | O_WRONLY, 0o711)
                }
                "fchmod_exec" => syscall(SYS_fchmod, 4, 0o755),
                "prlimit_set" => {
                    let limit = rlimit {
                        rlim_cur: 1,
                        rlim_max: 1,
                    };
                    syscall(SYS_prlimit64, 0, RLIMIT_CORE, &limit, 0)
                }
                "sendto_address" => syscall(SYS_sendto, 3, byte.as_ptr(), 1, 0, address, length),
                "fcntl_setown" => syscall(SYS_fcntl, 0, F_SETOWN, 1),
                "seccomp" => syscall(SYS_seccomp, SECCOMP_SET_MODE_STRICT, 0, 0),
                "landlock" => syscall(SYS_landlock_create_ruleset, 0, 0, 1),
                "capset" => syscall(SYS_capset, 0, 0),
                "setuid" => syscall(SYS_setuid, 0),
                "personality" => syscall(SYS_personality, 0xffff_ffff_u32),
                "fallocate_punch_hole" => {
                    let memfd =
                        rustix::fs::memfd_create("frame", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
                    rustix::fs::ftruncate(&memfd, 65536).unwrap();
                    syscall(
                        SYS_fallocate,
                        memfd.as_raw_fd(),
                        FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        0,
                        4096,
                    )
                }
                "madvise_remove" => {
                    let memfd =
                        rustix::fs::memfd_create("frame", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
                    rustix::fs::ftruncate(&memfd, 65536).unwrap();
                    let map = rustix::mm::mmap(
                        std::ptr::null_mut(),
                        65536,
                        rustix::mm::ProtFlags::READ | rustix::mm::ProtFlags::WRITE,
                        rustix::mm::MapFlags::SHARED,
                        &memfd,
                        0,
                    )
                    .unwrap();
                    syscall(SYS_madvise, map, 4096, MADV_REMOVE)
                }
                "symlinkat" => syscall(
                    SYS_symlinkat,
                    c"/etc/passwd".as_ptr(),
                    AT_FDCWD,
                    c"x".as_ptr(),
                ),
                "mknodat" => syscall(SYS_mknodat, AT_FDCWD, c"x".as_ptr(), S_IFIFO | 0o600, 0),
                "linkat" => syscall(
                    SYS_linkat,
                    AT_FDCWD,
                    c"a".as_ptr(),
                    AT_FDCWD,
                    c"b".as_ptr(),
                    0,
                ),
                #[cfg(target_arch = "x86_64")]
                "vfork" => syscall(SYS_vfork),
                "socket_raw" => syscall(SYS_socket, AF_INET, SOCK_RAW, IPPROTO_ICMP),
                "socket_packet" => syscall(SYS_socket, AF_PACKET, SOCK_RAW, 0),
                "socket_sctp" => syscall(SYS_socket, AF_INET, SOCK_STREAM, IPPROTO_SCTP),
                "socket_unix_seqpacket" => syscall(SYS_socket, AF_UNIX, SOCK_SEQPACKET, 0),
                "socket_netlink_audit" => syscall(SYS_socket, AF_NETLINK, SOCK_RAW, NETLINK_AUDIT),
                "ioctl_siocsifflags" => syscall(SYS_ioctl, 3, SIOCSIFFLAGS, page_start),
                other => panic!("unknown call {other}"),
            }
        };
        println!("survived={result}");
        std::process::exit(0)
    }

    /// What a worker needs must still work after confinement.
    fn allowed(walls: Walls) -> ! {
        confine_or_exit(&walls.policy());
        // clone3 answers ENOSYS (glibc then uses clone, whose flags the filter checks).
        // SAFETY: a null argument with size 0 is refused before anything is read.
        let clone3 = unsafe { libc::syscall(libc::SYS_clone3, 0, 0) };
        println!(
            "clone3={clone3} {}",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        );
        // openat2 answers ENOSYS as well.
        // SAFETY: as above.
        let openat2 =
            unsafe { libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, c"/".as_ptr(), 0, 0) };
        println!(
            "openat2={openat2} {}",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        );
        let joined = std::thread::spawn(|| 6 * 7).join().unwrap();
        println!("thread={joined}");
        // The Unix stream pair of Tokio's signal driver, with the flags it asks for.
        println!(
            "socketpair_stream={}",
            errno(rustix::net::socketpair(
                rustix::net::AddressFamily::UNIX,
                rustix::net::SocketType::STREAM,
                rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
                None,
            ))
        );
        println!(
            "core_limit={:?}",
            rustix::process::getrlimit(rustix::process::Resource::Core).maximum
        );
        let mut random = [0u8; 16];
        println!(
            "getrandom={}",
            errno(rustix::rand::getrandom(
                &mut random,
                rustix::rand::GetRandomFlags::empty()
            ))
        );
        // A signal to itself (abort and pthread_kill do this).
        // SAFETY: signal 0 only checks that the thread exists.
        let tgkill = unsafe {
            libc::syscall(
                libc::SYS_tgkill,
                rustix::process::getpid().as_raw_nonzero().get(),
                rustix::thread::gettid().as_raw_nonzero().get(),
                0,
            )
        };
        println!("tgkill_self={tgkill}");
        // The futex operations threads use: a wait whose value does not match returns EAGAIN at
        // once, a wake with nobody waiting wakes nobody.
        let word = 1u32;
        let wait = std::ptr::addr_of!(word);
        // SAFETY: `word` lives across the calls; no timeout, no second address.
        let (waited, wait_errno, woken) = unsafe {
            let waited = libc::syscall(
                libc::SYS_futex,
                wait,
                libc::FUTEX_WAIT_BITSET | libc::FUTEX_PRIVATE_FLAG | libc::FUTEX_CLOCK_REALTIME,
                0,
                0,
                0,
                libc::FUTEX_BITSET_MATCH_ANY,
            );
            let wait_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let woken = libc::syscall(libc::SYS_futex, wait, libc::FUTEX_WAKE, 1, 0, 0, 0);
            (waited, wait_errno, woken)
        };
        println!("futex_wait={waited} {wait_errno}");
        println!("futex_wake={woken}");
        // fallocate with mode 0 preallocates a framebuffer memfd.
        let memfd = rustix::fs::memfd_create("prealloc", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
        println!(
            "fallocate={}",
            errno(rustix::fs::fallocate(
                &memfd,
                rustix::fs::FallocateFlags::empty(),
                0,
                65536
            ))
        );
        // No descriptor past the limit: duplicates stop with EMFILE.
        let mut copies = Vec::new();
        let stopped = loop {
            match rustix::io::fcntl_dupfd_cloexec(&memfd, 0) {
                Ok(copy) => copies.push(copy),
                Err(errno) => break errno.raw_os_error(),
            }
        };
        let highest = copies
            .iter()
            .map(|copy| copy.as_raw_fd())
            .max()
            .unwrap_or(0);
        println!("dup_stopped={stopped} highest={highest}");
        std::process::exit(0)
    }

    /// A process with a second thread must be refused.
    fn threads() -> ! {
        let _sleeper =
            std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_secs(60)));
        match confine(&Policy::new()) {
            Err(my_cm_sandbox::Error::NotSingleThreaded { threads }) => {
                println!("threads={threads}");
                std::process::exit(3)
            }
            other => {
                println!("unexpected={other:?}");
                std::process::exit(1)
            }
        }
    }

    /// Another process of the user, not an ancestor of the worker: tries without pause to attach
    /// to the worker (`args[0]`) and to open its memory, until descriptor 3 (the parent's stop
    /// pipe) becomes readable or closes. Prints how often it tried and how often it got in.
    fn attacker(args: &[String]) -> ! {
        let pid: libc::pid_t = args[0].parse().unwrap();
        let mem = std::ffi::CString::new(format!("/proc/{pid}/mem")).unwrap();
        let (mut attempts, mut seized, mut opened) = (0u64, 0u64, 0u64);
        let mut stop = libc::pollfd {
            fd: 3,
            events: libc::POLLIN,
            revents: 0,
        };
        println!("ready=yes");
        loop {
            attempts += 1;
            // SAFETY: PTRACE_SEIZE takes no memory; open gets a valid path.
            unsafe {
                if libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) == 0 {
                    // Got in. Stop here: a tracer that stays would leave the worker stopped at
                    // its next signal, and exiting detaches it and lets it run on.
                    seized += 1;
                    break;
                }
                let file = libc::open(mem.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if file >= 0 {
                    opened += 1;
                    libc::close(file);
                }
            }
            // SAFETY: one valid pollfd, no timeout.
            if attempts % 16 == 0 && unsafe { libc::poll(&mut stop, 1, 0) } != 0 {
                break;
            }
        }
        println!("attempts={attempts}");
        println!("seized={seized}");
        println!("opened={opened}");
        std::process::exit(0)
    }

    /// A worker with a secret in its memory: prints where it is and what it says, waits for the
    /// parent's go (descriptor 5), confines itself and says whether the namespaces it reports
    /// really carry its own IDs.
    fn canary_confine(walls: Walls) -> ! {
        let mut random = [0u8; 8];
        rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty()).unwrap();
        let canary = format!("MYCM-CANARY-{:016x}", u64::from_ne_bytes(random)).into_bytes();
        println!("addr={:x}", canary.as_ptr() as usize);
        println!("canary={}", String::from_utf8_lossy(&canary));
        let uid = rustix::process::getuid().as_raw();
        let mut go = [0u8; 1];
        rustix::io::read(fd(5), &mut go).unwrap();
        let started = std::time::Instant::now();
        let confined = confine(&walls.policy());
        println!("confine_ms={}", started.elapsed().as_millis());
        match confined {
            Ok(report) => {
                let created = report.namespaces.as_ref().is_some_and(|ns| ns.created);
                println!("confined=yes");
                println!("ns_created={created}");
                println!("uid_ok={}", rustix::process::getuid().as_raw() == uid);
            }
            Err(error) => println!("confine_error={error}"),
        }
        // Keep the canary alive until here.
        std::hint::black_box(&canary);
        std::process::exit(0)
    }

    fn proc_stat(pid: i32) -> Option<(char, i32)> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = &text[text.rfind(')')? + 2..];
        let mut fields = rest.split(' ');
        let state = fields.next()?.chars().next()?;
        let parent = fields.next()?.parse().ok()?;
        Some((state, parent))
    }

    fn proc_owner(pid: i32) -> Option<u32> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(format!("/proc/{pid}"))
            .ok()
            .map(|m| m.uid())
    }

    /// Waits until `pid` is stopped; false if it ended.
    fn wait_stopped(pid: i32) -> bool {
        loop {
            match proc_stat(pid) {
                Some(('T' | 't', _)) => return true,
                Some(('Z' | 'X', _)) | None => return false,
                Some(_) => std::hint::spin_loop(),
            }
        }
    }

    /// A process of the user, not the worker's ancestor, that goes after the worker's map
    /// writer (the security review's attack): it freezes the worker's child with `SIGSTOP`, steps
    /// it until its `/proc` entry is the user's (it became dumpable), then attaches, reads the
    /// worker's secret at its address, and writes the namespace's user ID map first. Arguments:
    /// the worker's PID, the secret's address (hex) and the secret.
    fn map_attacker(args: &[String]) -> ! {
        let worker: i32 = args[0].parse().unwrap();
        let address = u64::from_str_radix(&args[1], 16).unwrap();
        let canary = args[2].as_bytes();
        let uid = rustix::process::getuid().as_raw();
        let base: i32 = std::fs::read_to_string("/proc/sys/kernel/ns_last_pid")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        println!("ready=yes");
        let report = |found: bool, seized: bool, leaked: bool, map_written: bool| -> ! {
            println!("found={}", u8::from(found));
            println!("seized={}", u8::from(seized));
            println!("leaked={}", u8::from(leaked));
            println!("map_written={}", u8::from(map_written));
            std::process::exit(0)
        };
        let started = std::time::Instant::now();
        // The worker's child: only a process whose parent is the worker is ever stopped.
        let child = loop {
            let found = (base + 1..base + 32)
                .find(|&pid| proc_stat(pid).is_some_and(|(_, parent)| parent == worker));
            if let Some(child) = found {
                // SAFETY: a signal to the worker's own child.
                unsafe { libc::kill(child, libc::SIGSTOP) };
                break child;
            }
            if started.elapsed() > std::time::Duration::from_secs(3) {
                report(false, false, false, false);
            }
        };
        // Step it until it is dumpable (its /proc entry belongs to the user).
        loop {
            if !wait_stopped(child) {
                report(true, false, false, false);
            }
            if proc_owner(child) == Some(uid) {
                break;
            }
            // SAFETY: signals to the worker's own child.
            unsafe {
                libc::kill(child, libc::SIGCONT);
                libc::kill(child, libc::SIGSTOP);
            }
        }
        // SAFETY: PTRACE_SEIZE takes no memory.
        let mut seized = unsafe { libc::ptrace(libc::PTRACE_SEIZE, child, 0, 0) } == 0;
        let mut tries = 0;
        while !seized && tries < 200 {
            tries += 1;
            // SAFETY: as above.
            unsafe {
                libc::kill(child, libc::SIGCONT);
                libc::kill(child, libc::SIGSTOP);
            }
            if !wait_stopped(child) {
                report(true, false, false, false);
            }
            // SAFETY: as above.
            seized = unsafe { libc::ptrace(libc::PTRACE_SEIZE, child, 0, 0) } == 0;
        }
        let mut leaked = false;
        if seized && let Ok(memory) = std::fs::File::open(format!("/proc/{child}/mem")) {
            use std::os::unix::fs::FileExt;
            let mut bytes = vec![0u8; canary.len()];
            leaked = memory.read_exact_at(&mut bytes, address).is_ok() && bytes == canary;
        }
        let map_written = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/{child}/uid_map"))
            .and_then(|mut file| {
                use std::io::Write;
                file.write_all(format!("0 {uid} 1\n").as_bytes())
            })
            .is_ok();
        // SAFETY: as above.
        unsafe {
            if seized {
                libc::ptrace(libc::PTRACE_DETACH, child, 0, 0);
            }
            libc::kill(child, libc::SIGCONT);
        }
        report(true, seized, leaked, map_written)
    }

    /// A directory kept as a plain descriptor would lead past every file system wall.
    fn kept_directory() -> ! {
        match confine(&Policy::new().keep_fd(fd(3))) {
            Err(my_cm_sandbox::Error::KeptDirectory { fd: 3 }) => std::process::exit(4),
            other => {
                println!("unexpected={other:?}");
                std::process::exit(1)
            }
        }
    }

    /// The worker's real workload: a Tokio runtime with threads and timers, a SEQPACKET socket
    /// with SCM_RIGHTS both ways, sealed memfds and their mappings, and the checks the IPC crate
    /// makes on received descriptors (fstat, fstatfs, getsockopt on a TCP socket).
    /// The name-resolution policy: what a resolver needs works, the rest is refused. Arguments:
    /// `landlock`, `no_landlock` (the test switch: the empty-root fallback) or `reduced` (asks
    /// for reduced isolation, which must be refused), a TCP and a UDP port the parent listens
    /// on, a Unix socket path and an abstract name it listens on, and a file that is not the
    /// resolver's.
    fn resolver(args: &[String]) -> ! {
        let mut policy = Policy::new().for_name_resolution();
        match args[0].as_str() {
            "no_landlock" => policy = policy.without_landlock_for_tests(),
            "reduced" => policy = policy.allow_reduced_isolation(),
            _ => {}
        }
        let tcp_port: u16 = args[1].parse().unwrap();
        let udp_port: u16 = args[2].parse().unwrap();
        let unix_path = std::ffi::CString::new(args[3].as_str()).unwrap();
        let abstract_name = args[4].as_bytes().to_vec();
        let other_file = std::ffi::CString::new(args[5].as_str()).unwrap();

        let report = confine_or_exit(&policy);
        print_report(&report);
        let resolution = report.name_resolution.as_ref().unwrap();
        println!("modules={}", resolution.modules.join(","));
        println!("unix_sockets={}", resolution.unix_sockets);
        println!("file_wall={:?}", resolution.file_wall);
        println!("tcp_limited={}", resolution.tcp_limited);
        println!("udp_limited={}", resolution.udp_limited);
        println!(
            "resolver_root={}",
            resolution
                .namespaces
                .as_ref()
                .is_some_and(|namespaces| namespaces.walls_file_system())
        );

        println!("localhost={}", lookup(c"localhost"));
        println!("read_hosts={}", open_errno(c"/etc/hosts"));
        println!("read_resolv_conf={}", open_errno(c"/etc/resolv.conf"));
        println!("read_passwd={}", open_errno(c"/etc/passwd"));
        println!("read_other={}", open_errno(&other_file));
        println!("tcp_other={}", inet_errno(libc::SOCK_STREAM, tcp_port));
        println!("tcp_dns={}", inet_errno(libc::SOCK_STREAM, 53));
        println!("udp_other={}", inet_errno(libc::SOCK_DGRAM, udp_port));
        println!("udp_dns={}", inet_errno(libc::SOCK_DGRAM, 53));
        println!("unix_path={}", unix_errno(unix_path.as_bytes()));
        let mut abstract_address = vec![0u8];
        abstract_address.extend_from_slice(&abstract_name);
        println!("unix_abstract={}", unix_errno(&abstract_address));
        // SAFETY: plain socket creation and close.
        let netlink = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        println!(
            "netlink_route={}",
            if netlink >= 0 { "ok" } else { "failed" }
        );
        std::process::exit(0)
    }

    /// `getaddrinfo` for `name`: `ok` with at least one address, or its error code.
    fn lookup(name: &std::ffi::CStr) -> String {
        let mut result = std::ptr::null_mut();
        // SAFETY: a valid name, no hints, and a result pointer that is freed below.
        let code = unsafe {
            libc::getaddrinfo(
                name.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                &mut result,
            )
        };
        if code != 0 {
            return format!("error {code}");
        }
        // SAFETY: getaddrinfo succeeded, so `result` is a list it allocated.
        unsafe { libc::freeaddrinfo(result) };
        "ok".to_owned()
    }

    /// Opening `path` for reading: `ok` or the errno.
    fn open_errno(path: &std::ffi::CStr) -> String {
        errno(rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        ))
    }

    /// A TCP connect or a UDP send to 127.0.0.1:`port`: `ok`, or the errno of the step that
    /// failed (a refused TCP connection is `111`, which means the sandbox let it through).
    fn inet_errno(kind: i32, port: u16) -> String {
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        let length = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: a socket this function owns and closes, and a valid address of `length` bytes.
        unsafe {
            let socket = libc::socket(libc::AF_INET, kind | libc::SOCK_CLOEXEC, 0);
            if socket < 0 {
                return std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap()
                    .to_string();
            }
            let address = std::ptr::addr_of!(address).cast::<libc::sockaddr>();
            let result = if kind == libc::SOCK_STREAM {
                libc::connect(socket, address, length) as isize
            } else {
                libc::sendto(socket, b"x".as_ptr().cast(), 1, 0, address, length)
            };
            let outcome = if result < 0 {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap()
                    .to_string()
            } else {
                "ok".to_owned()
            };
            libc::close(socket);
            outcome
        }
    }

    /// Connecting a Unix stream socket to `path` (a leading zero byte names an abstract
    /// address): `ok` or the errno of the step that failed.
    fn unix_errno(path: &[u8]) -> String {
        // SAFETY: an all-zero sockaddr_un is valid; the path fits (checked).
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        assert!(path.len() < address.sun_path.len());
        for (slot, &byte) in address.sun_path.iter_mut().zip(path) {
            *slot = byte as libc::c_char;
        }
        let length = (std::mem::size_of::<libc::sa_family_t>()
            + path.len()
            + usize::from(path.first() != Some(&0))) as libc::socklen_t;
        // SAFETY: a socket this function owns and closes, and a valid address of `length` bytes.
        unsafe {
            let socket = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if socket < 0 {
                return std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap()
                    .to_string();
            }
            let result = libc::connect(socket, std::ptr::addr_of!(address).cast(), length);
            let outcome = if result < 0 {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap()
                    .to_string()
            } else {
                "ok".to_owned()
            };
            libc::close(socket);
            outcome
        }
    }

    fn tokio_worker(walls: Walls) -> ! {
        // A call the filter denies is named on standard error (the runtime's threads make the
        // most varied calls, and CI is where an unexpected one shows up).
        let policy = walls
            .policy()
            .keep_fd(fd(3))
            .keep_fd(fd(4))
            .allow_syscalls(SyscallGroup::SocketOptions)
            .report_denied_calls_for_tests();
        confine_or_exit(&policy);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let outcome = runtime.block_on(async {
            let mut tasks = Vec::new();
            for index in 0..8u64 {
                tasks.push(tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(5 * index)).await;
                    tokio::task::spawn_blocking(move || index * 2)
                        .await
                        .unwrap()
                }));
            }
            let mut sum = 0;
            for task in tasks {
                sum += task.await.unwrap();
            }
            assert_eq!(sum, 56);
            super::exchange::worker_side(fd(3), fd(4)).await
        });
        drop(runtime);
        println!("tokio={outcome}");
        std::process::exit(0)
    }
}

/// The descriptor exchange of the Tokio case, both sides.
mod exchange {
    use super::*;
    use rustix::fs::{MemfdFlags, SealFlags};
    use rustix::mm::{MapFlags, ProtFlags};
    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags,
    };
    use std::mem::MaybeUninit;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    pub(super) const SIZE: usize = 64 * 1024;

    pub(super) fn sealed_memfd(fill: u8) -> OwnedFd {
        let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
        // MFD_NOEXEC_SEAL (Linux 6.3) with the fallback the IPC crate uses.
        let memfd = match rustix::fs::memfd_create("frame", flags | MemfdFlags::NOEXEC_SEAL) {
            Ok(memfd) => memfd,
            Err(rustix::io::Errno::INVAL) => rustix::fs::memfd_create("frame", flags).unwrap(),
            Err(errno) => panic!("memfd_create: {errno}"),
        };
        rustix::fs::ftruncate(&memfd, SIZE as u64).unwrap();
        // SAFETY: a fresh shared mapping of a memfd we own, unmapped below.
        unsafe {
            let map = rustix::mm::mmap(
                std::ptr::null_mut(),
                SIZE,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &memfd,
                0,
            )
            .unwrap();
            std::ptr::write_bytes(map.cast::<u8>(), fill, SIZE);
            rustix::mm::munmap(map, SIZE).unwrap();
        }
        rustix::fs::fcntl_add_seals(
            &memfd,
            SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
        )
        .unwrap();
        memfd
    }

    /// Checks a received memfd: sealed, the right size, filled with `fill`.
    pub(super) fn check_memfd(memfd: &OwnedFd, fill: u8) -> Result<(), String> {
        let seals = rustix::fs::fcntl_get_seals(memfd).map_err(|e| e.to_string())?;
        if !seals.contains(SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL) {
            return Err(format!("seals {seals:?}"));
        }
        let stat = rustix::fs::fstat(memfd).map_err(|e| e.to_string())?;
        if stat.st_size != SIZE as i64 {
            return Err(format!("size {}", stat.st_size));
        }
        rustix::fs::fstatfs(memfd).map_err(|e| e.to_string())?;
        // SAFETY: a read-only shared mapping of a sealed memfd (it cannot shrink under us).
        unsafe {
            let map = rustix::mm::mmap(
                std::ptr::null_mut(),
                SIZE,
                ProtFlags::READ,
                MapFlags::SHARED,
                memfd,
                0,
            )
            .map_err(|e| e.to_string())?;
            let bytes = std::slice::from_raw_parts(map.cast::<u8>(), SIZE);
            let good = bytes.iter().all(|&byte| byte == fill);
            rustix::mm::munmap(map, SIZE).map_err(|e| e.to_string())?;
            if !good {
                return Err("contents".to_owned());
            }
        }
        Ok(())
    }

    pub(super) fn send_fd(
        socket: BorrowedFd<'_>,
        payload: &[u8],
        fd: BorrowedFd<'_>,
    ) -> rustix::io::Result<usize> {
        let fds = [fd];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        control.push(SendAncillaryMessage::ScmRights(&fds));
        rustix::net::sendmsg(
            socket,
            &[std::io::IoSlice::new(payload)],
            &mut control,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )
    }

    pub(super) fn recv_fd(
        socket: BorrowedFd<'_>,
        payload: &mut [u8],
        flags: RecvFlags,
    ) -> rustix::io::Result<(usize, Option<OwnedFd>)> {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let message = rustix::net::recvmsg(
            socket,
            &mut [std::io::IoSliceMut::new(payload)],
            &mut control,
            flags | RecvFlags::CMSG_CLOEXEC,
        )?;
        let mut received = None;
        for item in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = item {
                received = fds.into_iter().next();
            }
        }
        Ok((message.bytes, received))
    }

    /// The worker: send a sealed memfd, receive one back, check it; check the TCP socket.
    pub(super) async fn worker_side(
        socket: BorrowedFd<'static>,
        tcp: BorrowedFd<'static>,
    ) -> String {
        // A duplicate of descriptor 3 that this function owns (descriptor 3 itself stays open).
        let owned = rustix::io::fcntl_dupfd_cloexec(socket, 10).unwrap();
        rustix::io::ioctl_fionbio(&owned, true).unwrap();
        // SAFETY: `owned` is an open descriptor this function owns; it is neither closed nor
        // replaced while the `AsyncFd` holds it.
        let socket = unsafe {
            AsyncFd::register_with_interest(owned, Interest::READABLE | Interest::WRITABLE)
        }
        .unwrap();

        let memfd = sealed_memfd(0xA5);
        loop {
            let mut guard = socket.writable().await.unwrap();
            match guard.try_io(|inner| {
                send_fd(inner.get_ref().as_fd(), b"frame", memfd.as_fd()).map_err(Into::into)
            }) {
                Ok(result) => {
                    result.unwrap();
                    break;
                }
                Err(_would_block) => continue,
            }
        }
        let received = loop {
            let mut guard = socket.readable().await.unwrap();
            let mut payload = [0u8; 16];
            match guard.try_io(|inner| {
                recv_fd(inner.get_ref().as_fd(), &mut payload, RecvFlags::DONTWAIT)
                    .map_err(Into::into)
            }) {
                Ok(result) => break result.unwrap(),
                Err(_would_block) => continue,
            }
        };
        let Some(memfd_back) = received.1 else {
            return "no descriptor received".to_owned();
        };
        let cloexec = rustix::io::fcntl_getfd(&memfd_back).unwrap();
        if !cloexec.contains(rustix::io::FdFlags::CLOEXEC) {
            return "received descriptor without close-on-exec".to_owned();
        }
        if let Err(error) = check_memfd(&memfd_back, 0x5A) {
            return format!("received memfd: {error}");
        }

        let kind = rustix::net::sockopt::socket_type(tcp).unwrap();
        let domain = rustix::net::sockopt::socket_domain(tcp).unwrap();
        let listening = rustix::net::sockopt::socket_acceptconn(tcp).unwrap();
        let protocol = rustix::net::sockopt::socket_protocol(tcp).unwrap();
        let pending = rustix::net::sockopt::socket_error(tcp).unwrap();
        let peer = rustix::net::getpeername(tcp).unwrap();
        // What the broker sets (with SocketOptions, a worker may set them too).
        rustix::net::sockopt::set_tcp_nodelay(tcp, true).unwrap();
        rustix::net::sockopt::set_socket_keepalive(tcp, true).unwrap();
        rustix::net::sockopt::set_tcp_keepidle(tcp, std::time::Duration::from_secs(30)).unwrap();
        rustix::net::sockopt::set_tcp_keepintvl(tcp, std::time::Duration::from_secs(10)).unwrap();
        rustix::net::sockopt::set_tcp_keepcnt(tcp, 3).unwrap();
        rustix::net::sockopt::set_tcp_user_timeout(tcp, 30_000).unwrap();
        rustix::net::sockopt::set_socket_send_buffer_size(tcp, 65536).unwrap();
        let nodelay = rustix::net::sockopt::tcp_nodelay(tcp).unwrap();
        let keepalive = rustix::net::sockopt::socket_keepalive(tcp).unwrap();
        if kind != SocketType::STREAM
            || domain != AddressFamily::INET
            || listening
            || protocol != Some(rustix::net::ipproto::TCP)
            || pending.is_err()
            || peer.is_none()
            || !nodelay
            || !keepalive
        {
            return format!(
                "tcp socket {kind:?} {domain:?} {listening} {protocol:?} {pending:?} {nodelay} {keepalive}"
            );
        }
        "ok".to_owned()
    }
}

/// The checking side: starts the helper once per case.
mod parent {
    use super::*;
    use rustix::net::RecvFlags;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct Run {
        exit: WorkerExit,
        pid: u32,
        output: String,
        values: HashMap<String, String>,
    }

    impl Run {
        fn get(&self, key: &str) -> &str {
            self.values
                .get(key)
                .map(String::as_str)
                .unwrap_or_else(|| panic!("the helper printed no {key}:\n{}", self.output))
        }
    }

    fn command(case: &str, walls: Walls, args: &[String]) -> (WorkerCommand, OwnedFd) {
        let exe = std::env::current_exe().unwrap();
        let mut command = WorkerCommand::new(exe);
        command.arg(HELPER).arg(case).arg(walls.name());
        for arg in args {
            command.arg(arg);
        }
        let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        command.fd(1, write);
        command.fd(2, std::io::stderr().as_fd().try_clone_to_owned().unwrap());
        (command, read)
    }

    fn finish(worker: my_cm_sandbox::Worker, output: OwnedFd) -> Run {
        let mut worker = worker;
        let mut text = String::new();
        std::fs::File::from(output)
            .read_to_string(&mut text)
            .unwrap();
        let exit = worker.wait().unwrap();
        let values = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        Run {
            exit,
            pid: worker.pid(),
            output: text,
            values,
        }
    }

    fn run(case: &str, walls: Walls, args: &[String], fds: Vec<(RawFd, OwnedFd)>) -> Run {
        let (mut command, output) = command(case, walls, args);
        for (target, fd) in fds {
            command.fd(target, fd);
        }
        let worker = command.spawn().unwrap();
        finish(worker, output)
    }

    fn namespaces_available() -> bool {
        probe().user_namespaces == UserNamespaceSupport::Available
    }

    /// `Policy::report_denied_calls_for_tests`: the denied call's number on standard error and
    /// exit status 159, instead of the silent `SIGSYS` kill.
    fn a_denied_call_is_named_with_the_test_switch() {
        let walls = Walls::LandlockOnly;
        let mut command = WorkerCommand::new(std::env::current_exe().unwrap());
        command.arg(HELPER).arg("denied_reported").arg(walls.name());
        let (out_read, out_write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let (err_read, err_write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        command.fd(1, out_write).fd(2, err_write);
        let mut worker = command.spawn().unwrap();
        let mut output = String::new();
        std::fs::File::from(out_read)
            .read_to_string(&mut output)
            .unwrap();
        let mut errors = String::new();
        std::fs::File::from(err_read)
            .read_to_string(&mut errors)
            .unwrap();
        let exit = worker.wait().unwrap();
        assert_eq!(exit, WorkerExit::Exited(159), "{output}{errors}");
        assert!(!output.contains("survived"), "{output}");
        assert_eq!(
            errors,
            format!("seccomp denied system call {}\n", libc::SYS_ptrace),
            "{output}"
        );
    }

    /// Whether `walls` can be built here; the namespace wall alone cannot without user
    /// namespaces, and then `confine` must refuse (checked by `refused_without_namespaces`).
    fn possible(walls: Walls) -> bool {
        walls != Walls::NamespacesOnly || namespaces_available()
    }

    /// Without user namespaces, the namespace wall alone is not enough: `confine` refuses.
    fn refused_without_namespaces(run: &Run) {
        assert_eq!(run.exit, WorkerExit::Exited(2), "{}", run.output);
        assert!(
            run.get("confine_error")
                .contains("cannot both be walled off"),
            "{}",
            run.output
        );
    }

    fn open_dir(path: &Path) -> OwnedFd {
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    /// A policy that stays dumpable is dumpable once confined, without core dumps, and still
    /// under seccomp; with namespaces it is refused.
    fn stay_dumpable() {
        let dumpable = run("stay_dumpable", Walls::LandlockOnly, &[], Vec::new());
        assert_eq!(dumpable.exit, WorkerExit::Exited(0), "{}", dumpable.output);
        assert_eq!(dumpable.get("dumpable"), "Ok(Dumpable)");
        assert_eq!(dumpable.get("core"), "Some(0)/Some(0)");
        assert_eq!(dumpable.get("ns_created"), "none");
        let refused = run("dumpable_with_namespaces", Walls::Both, &[], Vec::new());
        assert_eq!(refused.exit, WorkerExit::Exited(2), "{}", refused.output);
        assert!(
            refused.get("confine_error").contains("dumpable"),
            "{}",
            refused.output
        );
    }

    fn report(walls: Walls) {
        let rw = tempfile::tempdir().unwrap();
        let ro = tempfile::tempdir().unwrap();
        // A descriptor the main process has open without close-on-exec must not reach a worker.
        let leaked = rustix::fs::open("/dev/null", OFlags::RDONLY, Mode::empty()).unwrap();
        let not_kept =
            rustix::fs::open("/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let (mut command, output) = command("report", walls, &[]);
        command
            .env("MY_CM_TEST", "1")
            .fd(3, open_dir(rw.path()))
            .fd(4, open_dir(ro.path()))
            .fd(5, not_kept);
        let run = finish(command.spawn().unwrap(), output);
        drop(leaked);
        if !possible(walls) {
            return refused_without_namespaces(&run);
        }
        assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);

        assert_eq!(
            run.get("open_fds"),
            "0,1,2,3,4,5",
            "only the given descriptors"
        );
        assert_eq!(run.get("env"), "MY_CM_TEST=1", "only the given environment");
        assert_eq!(run.get("NoNewPrivs"), "1");
        assert_eq!(run.get("Seccomp"), "2");
        for key in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert_eq!(run.get(key), "0000000000000000", "{key}");
        }
        assert_eq!(run.get("dumpable"), "Ok(NotDumpable)");
        assert_eq!(
            run.get("fd5"),
            libc::EBADF.to_string(),
            "a descriptor not kept is closed"
        );
        let limit = my_cm_sandbox::DEFAULT_MAX_OPEN_FILES;
        assert_eq!(run.get("nofile"), format!("Some({limit})/Some({limit})"));
        assert_eq!(run.get("max_open_files"), limit.to_string());
        assert_eq!(run.get("isolation"), format!("{:?}", Isolation::Full));
        assert_eq!(run.get("opens_refused"), "false");
        // No PID namespace; the user's own IDs.
        assert_eq!(run.get("pid"), run.pid.to_string());
        assert_eq!(
            run.get("uid"),
            rustix::process::getuid().as_raw().to_string()
        );
        if walls == Walls::NamespacesOnly {
            assert_eq!(run.get("landlock_abi"), "none");
        } else {
            assert!(run.get("landlock_abi").parse::<u32>().unwrap() >= 4);
            assert_eq!(run.get("landlock_tcp"), "true");
        }

        let own_hostname = rustix::system::uname()
            .nodename()
            .to_string_lossy()
            .into_owned();
        if walls.namespaces() && namespaces_available() {
            // They were all entered; the host name and the empty root show it took.
            assert_eq!(run.get("ns_created"), "true");
            assert_eq!(run.get("user_namespace"), "true");
            assert_eq!(run.get("ns_failure"), "None");
            assert_eq!(run.get("empty_root"), "true");
            assert_eq!(run.get("folders_bound"), "true");
            assert_eq!(run.get("hostname_hidden"), "true");
            assert_eq!(run.get("hostname"), "my-cm");
            // Only possible with CAP_SETPCAP in a user namespace of its own.
            assert_eq!(run.get("bounding_cleared"), "true");
            assert_eq!(run.get("CapBnd"), "0000000000000000");
            assert_eq!(
                run.get("stat_etc"),
                libc::ENOENT.to_string(),
                "the root is empty"
            );
            assert_eq!(run.get("stat_proc"), libc::ENOENT.to_string());
        } else if walls.namespaces() {
            assert_ne!(run.get("ns_created"), "none");
            assert_eq!(run.get("hostname"), own_hostname);
        } else {
            assert_eq!(run.get("ns_created"), "none");
            assert_eq!(run.get("hostname"), own_hostname);
            // Without its own user namespace a process cannot clear its bounding set; nothing
            // can use it (no_new_privs, no execve).
            assert_eq!(run.get("bounding_cleared"), "false");
        }
    }

    fn files(walls: Walls) {
        let rw = tempfile::tempdir().unwrap();
        let ro = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(ro.path().join("present"), "data").unwrap();
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "not for workers").unwrap();
        let dotdot = format!(
            "../{}/secret",
            outside.path().file_name().unwrap().to_string_lossy()
        );
        let run = run(
            "files",
            walls,
            &[secret.display().to_string(), dotdot],
            vec![(3, open_dir(rw.path())), (4, open_dir(ro.path()))],
        );
        if !possible(walls) {
            return refused_without_namespaces(&run);
        }
        assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);
        assert_eq!(run.get("isolation"), format!("{:?}", Isolation::Full));
        assert_eq!(run.get("rw_write_read"), "Ok(true)");
        assert_eq!(run.get("rw_mkdir"), "ok");
        assert_eq!(run.get("rw_rename"), "ok");
        assert_eq!(run.get("rw_list"), "Ok(\"moved.txt\")");
        assert_eq!(run.get("rw_renameat"), "0");
        assert_eq!(run.get("rw_fchmod"), "ok");
        assert_eq!(run.get("rw_unlink_again"), "ok");
        assert_eq!(run.get("ro_read"), "Ok(true) data");
        assert!(rw.path().join("sub").is_dir());

        let walled_root = walls.namespaces() && namespaces_available();
        if walled_root {
            // The folder is bound read-only: the mount refuses before Landlock is asked.
            assert_eq!(run.get("ro_create"), libc::EROFS.to_string());
            assert_eq!(run.get("ro_write"), libc::EROFS.to_string());
            // Nothing outside exists, by path or by `..`: above the folders is the empty root,
            // holding only their mount points.
            assert_eq!(run.get("outside_absolute"), libc::ENOENT.to_string());
            assert_eq!(run.get("outside_dotdot"), libc::ENOENT.to_string());
            assert_eq!(run.get("dotdot_passwd"), libc::ENOENT.to_string());
            if walls == Walls::NamespacesOnly {
                assert_eq!(run.get("dotdot_top"), "ok");
                assert_eq!(run.get("dotdot_top_names"), "0,1");
            } else {
                // Landlock refuses reading the empty root as well.
                assert_eq!(run.get("dotdot_top"), libc::EACCES.to_string());
            }
        } else {
            // Landlock alone: the paths exist and are refused.
            assert_eq!(run.get("ro_create"), libc::EACCES.to_string());
            assert_eq!(run.get("ro_write"), libc::EACCES.to_string());
            assert_eq!(run.get("outside_absolute"), libc::EACCES.to_string());
            assert_eq!(run.get("outside_dotdot"), libc::EACCES.to_string());
            assert_eq!(run.get("dotdot_passwd"), libc::EACCES.to_string());
            assert_eq!(run.get("dotdot_top"), libc::EACCES.to_string());
        }
    }

    fn no_folders(walls: Walls) {
        let run = run("no_folders", walls, &[], Vec::new());
        if !possible(walls) {
            return refused_without_namespaces(&run);
        }
        assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);
        assert_eq!(run.get("opens_refused"), "true");
        assert_eq!(run.get("open_status"), libc::EACCES.to_string());
        assert_eq!(run.get("open_root"), libc::EACCES.to_string());
    }

    /// The calls that are given a folder (descriptor 4) to act in.
    const FOLDER_CALLS: &[&str] = &[
        "openat_create_exec",
        "openat_create_setuid",
        "openat_tmpfile_exec",
        "open_create_exec",
        "fchmod_exec",
    ];

    fn forbidden(call: &str, walls: Walls) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let socket = rustix::net::socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let folder = tempfile::tempdir().unwrap();
        let mut fds = vec![(3, socket)];
        if FOLDER_CALLS.contains(&call) {
            fds.push((4, open_dir(folder.path())));
        }
        let run = run(
            "forbidden",
            walls,
            &[call.to_owned(), port.to_string()],
            fds,
        );
        assert_eq!(
            run.get("confined"),
            "yes",
            "{call}: confinement itself failed"
        );
        assert!(
            run.exit.stopped_by_sandbox(),
            "{call} was not stopped: {:?}\n{}",
            run.exit,
            run.output
        );
        listener.set_nonblocking(true).unwrap();
        assert!(
            listener.accept().is_err(),
            "{call}: a connection got through"
        );
        assert!(
            std::fs::read_dir(folder.path()).unwrap().next().is_none(),
            "{call}: a file was created"
        );
    }

    fn allowed(walls: Walls) {
        let run = run("allowed", walls, &[], Vec::new());
        if !possible(walls) {
            return refused_without_namespaces(&run);
        }
        assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);
        assert_eq!(run.get("clone3"), format!("-1 {}", libc::ENOSYS));
        assert_eq!(run.get("openat2"), format!("-1 {}", libc::ENOSYS));
        assert_eq!(run.get("thread"), "42");
        assert_eq!(run.get("socketpair_stream"), "ok");
        assert_eq!(run.get("core_limit"), "Some(0)");
        assert_eq!(run.get("getrandom"), "ok");
        assert_eq!(run.get("tgkill_self"), "0");
        assert_eq!(run.get("futex_wait"), format!("-1 {}", libc::EAGAIN));
        assert_eq!(run.get("futex_wake"), "0");
        assert_eq!(run.get("fallocate"), "ok");
        let highest = my_cm_sandbox::DEFAULT_MAX_OPEN_FILES - 1;
        assert_eq!(
            run.get("dup_stopped"),
            format!("{} highest={highest}", libc::EMFILE)
        );
    }

    fn threads() {
        let run = run("threads", Walls::Both, &[], Vec::new());
        assert_eq!(run.exit, WorkerExit::Exited(3), "{}", run.output);
        assert_eq!(run.get("threads"), "2");
    }

    fn kept_directory() {
        let folder = tempfile::tempdir().unwrap();
        let run = run(
            "kept_directory",
            Walls::Both,
            &[],
            vec![(3, open_dir(folder.path()))],
        );
        assert_eq!(run.exit, WorkerExit::Exited(4), "{}", run.output);
    }

    fn tokio_workload(walls: Walls) {
        let (main_end, worker_end) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let (mut command, output) = command("tokio", walls, &[]);
        command.fd(3, worker_end).fd(4, OwnedFd::from(tcp));
        let worker = command.spawn().unwrap();

        let main_side = std::thread::spawn(move || -> Result<(), String> {
            let mut payload = [0u8; 16];
            let (bytes, memfd) =
                exchange::recv_fd(main_end.as_fd(), &mut payload, RecvFlags::empty())
                    .map_err(|e| e.to_string())?;
            if &payload[..bytes] != b"frame" {
                return Err("payload".to_owned());
            }
            let memfd = memfd.ok_or("no memfd from the worker")?;
            exchange::check_memfd(&memfd, 0xA5)?;
            let reply = exchange::sealed_memfd(0x5A);
            exchange::send_fd(main_end.as_fd(), b"back", reply.as_fd())
                .map_err(|e| e.to_string())?;
            Ok(())
        });
        let run = finish(worker, output);
        if !possible(walls) {
            // The worker never reached the exchange; unblock the main side.
            drop(main_side);
            return refused_without_namespaces(&run);
        }
        let main_result = main_side.join().unwrap();
        assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);
        assert_eq!(run.get("tokio"), "ok");
        main_result.unwrap();
    }

    /// `PTRACE_SEIZE` of a process, then a detach if it was seized; returns the errno (0 when
    /// seized). The test process is the worker's parent, which Yama's `ptrace_scope` 1 allows,
    /// so only the worker's own protection can refuse.
    fn seize(pid: u32) -> i32 {
        let pid = libc::pid_t::try_from(pid).unwrap();
        // SAFETY: PTRACE_SEIZE and PTRACE_DETACH take no memory arguments.
        unsafe {
            if libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) == 0 {
                libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0);
                0
            } else {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
            }
        }
    }

    fn read_line(output: &OwnedFd) -> String {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while rustix::io::read(output, &mut byte).unwrap() == 1 && byte[0] != b'\n' {
            line.push(byte[0]);
        }
        String::from_utf8(line).unwrap()
    }

    /// No other process of the user, the main process included, can attach to a confined worker
    /// or read its memory. Its user namespace is created after `execve`, so its memory stays
    /// owned by the initial namespace, where nobody holds `CAP_SYS_PTRACE`.
    fn cannot_be_traced(walls: Walls) {
        // The control: the same program, not confined, can be traced by its parent, so a refusal
        // below is the confinement's doing.
        let (sleeper, _output) = command("sleep", walls, &[]);
        let mut plain = sleeper.spawn().unwrap();
        assert_eq!(seize(plain.pid()), 0, "the control could not be traced");
        plain.kill().unwrap();
        plain.wait().unwrap();

        let (sleeper, output) = command("confined_sleep", walls, &[]);
        let mut worker = sleeper.spawn().unwrap();
        let line = read_line(&output);
        if !possible(walls) {
            assert!(line.starts_with("confine_error="), "{line}");
            worker.wait().unwrap();
            return;
        }
        assert_eq!(line, "confined=yes");
        assert_eq!(seize(worker.pid()), libc::EPERM);
        let memory = std::fs::File::open(format!("/proc/{}/mem", worker.pid()));
        assert_eq!(
            memory.map(|_| ()).map_err(|e| e.raw_os_error()),
            Err(Some(libc::EACCES)),
            "the worker's memory is readable"
        );
        worker.kill().unwrap();
        assert_eq!(worker.wait().unwrap(), WorkerExit::Signaled(libc::SIGKILL));
    }

    /// Yama's `ptrace_scope`, or 0 without Yama (the classic rules: same user, dumpable).
    fn ptrace_scope() -> u32 {
        std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .map_or(0, |text| text.trim().parse().unwrap())
    }

    /// Starts a worker that confines itself when the returned pipe end gets a byte; its output
    /// and its gate.
    fn gated_worker(walls: Walls) -> (my_cm_sandbox::Worker, OwnedFd, OwnedFd) {
        let (gate_read, gate_write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let (mut command, output) = command("gated_confine", walls, &[]);
        command.fd(5, gate_read);
        (command.spawn().unwrap(), output, gate_write)
    }

    /// A process of the user that is not the worker's ancestor races the worker's confinement:
    /// from before it starts until it is confined, it tries to attach and to open the worker's
    /// memory. Under Yama (`ptrace_scope` 1 or more) it must never get in: before `confine` the
    /// worker is protected by Yama, and from `PR_SET_DUMPABLE` 0 on, which comes before the
    /// worker's user namespace, by the kernel. (Under `ptrace_scope` 0 every process of the user
    /// may attach to every other, the main process included; there, a tracer that attached
    /// before `confine` is refused, which `a_traced_worker_is_refused` proves.)
    fn cannot_be_seized_while_confining(walls: Walls) {
        let scope = ptrace_scope();
        for round in 0..10 {
            let (mut worker, output, gate) = gated_worker(walls);
            let (stop_read, stop_write) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            let (mut command, attacker_output) =
                command("attacker", Walls::Both, &[worker.pid().to_string()]);
            command.fd(3, stop_read);
            let mut attacker = command.spawn().unwrap();
            assert_eq!(read_line(&attacker_output), "ready=yes");
            rustix::io::write(&gate, b"g").unwrap();
            let line = read_line(&output);
            // A little longer, past the end of `confine`.
            std::thread::sleep(std::time::Duration::from_millis(5));
            drop(stop_write);
            let mut text = String::new();
            std::fs::File::from(attacker_output)
                .read_to_string(&mut text)
                .unwrap();
            assert_eq!(attacker.wait().unwrap(), WorkerExit::Exited(0), "{text}");
            worker.kill().unwrap();
            worker.wait().unwrap();
            let values: HashMap<&str, &str> = text
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            let attempts: u64 = values["attempts"].parse().unwrap();
            assert!(attempts > 0, "the attacker never ran");
            if !possible(walls) {
                assert!(line.starts_with("confine_error="), "{line}");
                continue;
            }
            if scope >= 1 {
                assert_eq!(line, "confined=yes", "round {round}");
                assert_eq!(
                    (values["seized"], values["opened"]),
                    ("0", "0"),
                    "round {round}: the attacker got in ({attempts} attempts)"
                );
            } else {
                // Under ptrace_scope 0 the attacker may attach before `confine`, which must then
                // refuse; it may not attach after.
                assert!(
                    line == "confined=yes" && values["seized"] == "0"
                        || line.contains("traced by process"),
                    "round {round}: {line} / {text}"
                );
            }
        }
    }

    /// The security review's attack on the map writer: a process of the user, not the worker's
    /// ancestor, freezes the worker's child, waits until it is dumpable, attaches, reads the
    /// worker's secret at its address, and writes the namespace's user ID map first. The child
    /// must never hold a copy of the worker by then (it executes a fresh program first); a map
    /// written by the attacker may make the namespace wall fail (the documented residual), but
    /// never a namespace whose IDs are not the worker's own.
    fn cannot_be_read_through_its_map_writer(walls: Walls) {
        let rounds: usize = std::env::var("MY_CM_SANDBOX_ROUNDS")
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(20);
        let (mut found, mut seized, mut written, mut leaked) = (0, 0, 0, 0);
        for round in 0..rounds {
            let (gate_read, gate_write) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            let (mut worker_command, output) = command("canary_confine", walls, &[]);
            worker_command.fd(5, gate_read);
            let worker = worker_command.spawn().unwrap();
            let address = read_line(&output);
            let canary = read_line(&output);
            let address = address.strip_prefix("addr=").unwrap().to_owned();
            let canary = canary.strip_prefix("canary=").unwrap().to_owned();
            let (attacker_command, attacker_output) = command(
                "map_attacker",
                Walls::Both,
                &[worker.pid().to_string(), address, canary],
            );
            let mut attacker = attacker_command.spawn().unwrap();
            assert_eq!(read_line(&attacker_output), "ready=yes");
            rustix::io::write(&gate_write, b"g").unwrap();
            let run = finish(worker, output);
            let mut text = String::new();
            std::fs::File::from(attacker_output)
                .read_to_string(&mut text)
                .unwrap();
            assert_eq!(attacker.wait().unwrap(), WorkerExit::Exited(0), "{text}");
            let values: HashMap<&str, &str> = text
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            found += usize::from(values["found"] == "1");
            seized += usize::from(values["seized"] == "1");
            written += usize::from(values["map_written"] == "1");
            leaked += usize::from(values["leaked"] == "1");
            assert_eq!(
                values["leaked"], "0",
                "round {round}: the attacker read the worker's secret through its child\n{text}"
            );
            assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);
            match run.values.get("confined").map(String::as_str) {
                Some("yes") => assert_eq!(
                    run.get("uid_ok"),
                    "true",
                    "round {round}: a namespace with foreign IDs\n{text}"
                ),
                _ => {
                    // The namespace wall failed; only the attacker's own map may cause that, and
                    // without a wall of its own the worker must refuse.
                    let error = run.get("confine_error");
                    assert!(
                        !possible(walls) || values["map_written"] == "1",
                        "round {round}: {error}\n{text}"
                    );
                }
            }
        }
        println!(
            "  ({rounds} rounds: child found {found}, attached {seized}, map written first \
             {written}, secret read {leaked})"
        );
    }

    /// The map writer's ancestor (this test process, which Yama's mode 1 lets attach) attaches
    /// to the writer and never collects it: the writer's zombie is then the tracer's alone.
    /// Confinement must still end within the writer's deadline instead of waiting for the tracer
    /// to go away, and succeed (the held writer answered).
    ///
    /// The writer of [`HELD_WRITER_CASE`] waits until it is traced before it does its work
    /// (module `writer_hold`), so the attachment always comes before its answer and its exit,
    /// whatever the scheduler does; it once came too late under load, and the case failed
    /// without having tested anything.
    fn a_held_map_writer_does_not_stall_confinement(walls: Walls) {
        if ptrace_scope() >= 2 || !namespaces_available() {
            // Nobody but a privileged process may attach, or there is no map writer.
            return;
        }
        let (gate_read, gate_write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let (mut worker_command, output) = command(HELD_WRITER_CASE, walls, &[]);
        worker_command.fd(5, gate_read);
        let worker = worker_command.spawn().unwrap();
        let pid = i32::try_from(worker.pid()).unwrap();
        read_line(&output);
        read_line(&output);
        rustix::io::write(&gate_write, b"g").unwrap();
        // Attach to the worker's child once it is dumpable (after its `execve`; until then it is
        // not, and `PTRACE_SEIZE` is refused). The writer waits for this; the worker gives it up
        // at its own deadline and then ends, which ends the search too.
        let children = format!("/proc/{pid}/task/{pid}/children");
        let started = std::time::Instant::now();
        let mut held = None;
        while held.is_none() && started.elapsed() < std::time::Duration::from_secs(15) {
            let Ok(text) = std::fs::read_to_string(&children) else {
                break;
            };
            for child in text.split_ascii_whitespace() {
                let child: i32 = child.parse().unwrap();
                // SAFETY: PTRACE_SEIZE with no data; it only attaches.
                if unsafe { libc::ptrace(libc::PTRACE_SEIZE, child, 0, 0) } == 0 {
                    held = Some(child);
                }
            }
            if held.is_none() && wait_with_limit(pid, std::time::Duration::from_millis(1)) {
                break;
            }
        }
        let held = held.expect("the map writer was never attached to");
        // The worker must end by itself, the writer still held; a stalled one is released by
        // collecting the writer, so the test does not hang.
        let ended = wait_with_limit(pid, std::time::Duration::from_secs(15));
        // The writer, killed by the worker, is a zombie the worker could not collect: the
        // situation this case is about really happened.
        let writer_state = std::fs::read_to_string(format!("/proc/{held}/stat"))
            .ok()
            .and_then(|stat| {
                let rest = &stat[stat.rfind(')')? + 2..];
                rest.chars().next()
            });
        // SAFETY: collects the traced writer (released to its parent if still there).
        unsafe { libc::waitpid(held, std::ptr::null_mut(), libc::__WALL | libc::WNOHANG) };
        let run = finish(worker, output);
        assert!(
            ended,
            "confinement waited for the writer's tracer\n{}",
            run.output
        );
        assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);
        assert_eq!(
            writer_state,
            Some('Z'),
            "the map writer was not left to its tracer\n{}",
            run.output
        );
        assert_eq!(run.get("confined"), "yes", "{}", run.output);
        assert_eq!(run.get("ns_created"), "true", "{}", run.output);
        let took: u64 = run.get("confine_ms").parse().unwrap();
        assert!(took < 7000, "confinement took {took} ms\n{}", run.output);
        println!("  (writer {held} held by the test; confinement took {took} ms)");
    }

    /// Waits up to `limit` for `pid` (a child of this process) to end, without collecting it.
    fn wait_with_limit(pid: i32, limit: std::time::Duration) -> bool {
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(pid).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let mut ready = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&pidfd),
            events: libc::POLLIN,
            revents: 0,
        };
        let limit = i32::try_from(limit.as_millis()).unwrap();
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut ready, 1, limit) == 1 }
    }

    /// A tracer that attached before `confine` is found, and the worker refuses to confine
    /// itself (it would read and change the worker's memory whatever the sandbox does).
    fn a_traced_worker_is_refused() {
        let (mut worker, output, gate) = gated_worker(Walls::Both);
        let seized = seize_and_keep(worker.pid());
        if ptrace_scope() >= 2 {
            // Only a privileged process may attach at all; this test process may not.
            assert_eq!(seized, libc::EPERM);
            worker.kill().unwrap();
            worker.wait().unwrap();
            return;
        }
        assert_eq!(seized, 0, "the parent could not attach to its child");
        rustix::io::write(&gate, b"g").unwrap();
        let line = read_line(&output);
        assert!(line.contains("traced by process"), "{line}");
        assert_eq!(worker.wait().unwrap(), WorkerExit::Exited(2));
    }

    /// `PTRACE_SEIZE`, staying attached; 0 or the errno.
    fn seize_and_keep(pid: u32) -> i32 {
        let pid = libc::pid_t::try_from(pid).unwrap();
        // SAFETY: PTRACE_SEIZE takes no memory arguments.
        if unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) } == 0 {
            0
        } else {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        }
    }

    fn spawn_errors() {
        assert!(matches!(
            WorkerCommand::new("relative/worker").spawn(),
            Err(SpawnError::RelativeProgram)
        ));
        match WorkerCommand::new("/nonexistent/my-cm-worker").spawn() {
            Err(SpawnError::Child {
                stage: SpawnStage::Exec,
                source,
            }) => assert_eq!(source.raw_os_error(), Some(libc::ENOENT)),
            other => panic!("expected an exec failure, got {other:?}"),
        }
        let mut command = WorkerCommand::new("/nonexistent/my-cm-worker");
        command.fd(
            -1,
            rustix::fs::open("/dev/null", OFlags::RDONLY, Mode::empty()).unwrap(),
        );
        assert!(matches!(
            command.spawn(),
            Err(SpawnError::InvalidTarget { fd: -1 })
        ));
        let mut command = WorkerCommand::new("/nonexistent/my-cm-worker");
        command.env("A=B", "c");
        assert!(matches!(command.spawn(), Err(SpawnError::InvalidEnvName)));
        let mut command = WorkerCommand::new("/nonexistent/my-cm-worker");
        command.arg("a\0b");
        assert!(matches!(command.spawn(), Err(SpawnError::NulByte { .. })));
    }

    fn exit_and_kill() {
        let run = run("exit", Walls::Both, &["42".to_owned()], Vec::new());
        assert_eq!(run.exit, WorkerExit::Exited(42));

        let (sleeper, _output) = command("sleep", Walls::Both, &[]);
        let mut worker = sleeper.spawn().unwrap();
        assert_eq!(worker.try_wait().unwrap(), None);
        worker.kill().unwrap();
        assert_eq!(worker.wait().unwrap(), WorkerExit::Signaled(libc::SIGKILL));
        worker.kill().unwrap();

        // Dropping a worker kills it and collects it: no process, no zombie remains.
        let (sleeper, _output) = command("sleep", Walls::Both, &[]);
        let worker = sleeper.spawn().unwrap();
        let pid = worker.pid();
        drop(worker);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while Path::new(&format!("/proc/{pid}")).exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "worker {pid} still exists"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    const FORBIDDEN: &[&str] = &[
        "socket",
        "socketpair",
        "socketpair_seqpacket",
        "socketpair_inet",
        "socketpair_protocol",
        "sendto_oob",
        "recvfrom_oob",
        "sendmsg_oob",
        "recvmsg_oob",
        "sendmmsg_oob",
        "recvmmsg_oob",
        "connect",
        "bind",
        "listen",
        "ptrace",
        "process_vm_readv",
        "execve",
        "execveat",
        "fork",
        "clone_namespace",
        "unshare",
        "setns",
        "mount",
        "pivot_root",
        "bpf",
        "userfaultfd",
        "io_uring_setup",
        "add_key",
        "request_key",
        "keyctl",
        "perf_event_open",
        "kill",
        "tgkill_other",
        "ioctl_tiocsti",
        "prctl_dumpable",
        "mmap_exec",
        "mprotect_exec",
        "memfd_exec",
        "memfd_hugetlb",
        "futex_cmp_requeue",
        "futex_lock_pi",
        "setsockopt_bindtodevice",
        "setsockopt_attach_filter",
        "setsockopt_high_bits",
        "getsockopt_peercred",
        "openat_create_exec",
        "openat_create_setuid",
        "openat_tmpfile_exec",
        #[cfg(target_arch = "x86_64")]
        "open_create_exec",
        "fchmod_exec",
        "prlimit_set",
        "sendto_address",
        "fcntl_setown",
        "seccomp",
        "landlock",
        "capset",
        "setuid",
        "personality",
        "fallocate_punch_hole",
        "madvise_remove",
        "symlinkat",
        "mknodat",
        "linkat",
        #[cfg(target_arch = "x86_64")]
        "vfork",
        "socket_raw",
        "socket_packet",
        "socket_sctp",
        "socket_unix_seqpacket",
        "socket_netlink_audit",
        "ioctl_siocsifflags",
    ];

    /// Which resolver setup `resolver_policy` checks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ResolverWalls {
        Landlock,
        WithoutLandlock,
        Reduced,
    }

    /// The name-resolution policy: `localhost` resolves; the resolver's files can be read and
    /// nothing else; TCP reaches port 53 only, UDP port 53 only (Landlock ABI 10); Unix sockets
    /// reach only the resolvers' (ABI 9) or cannot be created at all (without Landlock).
    fn resolver_policy(walls: ResolverWalls) {
        let landlock_abi = probe().landlock_abi.unwrap_or(0);
        if walls == ResolverWalls::Landlock && landlock_abi < 4 {
            println!("(Landlock ABI {landlock_abi}: the resolver policy needs 4, not checked)");
            return;
        }
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let folder = tempfile::tempdir().unwrap();
        let unix_path = folder.path().join("listener");
        let unix = std::os::unix::net::UnixListener::bind(&unix_path).unwrap();
        let abstract_name = format!("my-cm-sandbox-test-{}", std::process::id());
        let abstract_address =
            <std::os::unix::net::SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(
                abstract_name.as_bytes(),
            )
            .unwrap();
        let abstract_listener =
            std::os::unix::net::UnixListener::bind_addr(&abstract_address).unwrap();
        let other_file = std::env::current_exe().unwrap();
        let mode = match walls {
            ResolverWalls::Landlock => "landlock",
            ResolverWalls::WithoutLandlock => "no_landlock",
            ResolverWalls::Reduced => "reduced",
        };
        let run = run(
            "resolver",
            Walls::Resolver,
            &[
                mode.to_owned(),
                tcp.local_addr().unwrap().port().to_string(),
                udp.local_addr().unwrap().port().to_string(),
                unix_path.to_str().unwrap().to_owned(),
                abstract_name,
                other_file.to_str().unwrap().to_owned(),
            ],
            Vec::new(),
        );
        if walls == ResolverWalls::Reduced {
            assert_eq!(run.exit, WorkerExit::Exited(2), "{}", run.output);
            assert!(
                run.get("confine_error")
                    .contains("cannot accept reduced isolation"),
                "{}",
                run.output
            );
            return;
        }
        if walls == ResolverWalls::WithoutLandlock && !namespaces_available() {
            // No file wall at all: refused.
            assert_eq!(run.exit, WorkerExit::Exited(2), "{}", run.output);
            assert!(
                run.get("confine_error").contains("cannot be walled off"),
                "{}",
                run.output
            );
            return;
        }
        assert_eq!(run.exit, WorkerExit::Exited(0), "{}", run.output);
        let eacces = libc::EACCES.to_string();
        assert_eq!(run.get("ns_created"), "none", "{}", run.output);
        assert_eq!(run.get("opens_refused"), "false", "{}", run.output);
        assert_eq!(run.get("localhost"), "ok", "{}", run.output);
        assert_eq!(run.get("netlink_route"), "ok", "{}", run.output);
        assert_ne!(run.get("tcp_dns"), eacces, "{}", run.output);
        assert_eq!(run.get("udp_dns"), "ok", "{}", run.output);
        match walls {
            ResolverWalls::Landlock => {
                assert_eq!(run.get("isolation"), "Full", "{}", run.output);
                assert_eq!(run.get("file_wall"), "Landlock", "{}", run.output);
                assert_eq!(run.get("tcp_limited"), "true", "{}", run.output);
                assert_eq!(
                    run.get("udp_limited"),
                    (landlock_abi >= 10).to_string(),
                    "{}",
                    run.output
                );
                assert_eq!(run.get("read_hosts"), "ok", "{}", run.output);
                assert_eq!(run.get("read_resolv_conf"), "ok", "{}", run.output);
                assert_eq!(run.get("read_passwd"), eacces, "{}", run.output);
                assert_eq!(run.get("read_other"), eacces, "{}", run.output);
                assert_eq!(run.get("tcp_other"), eacces, "{}", run.output);
                let udp_other = if landlock_abi >= 10 {
                    eacces.as_str()
                } else {
                    "ok"
                };
                assert_eq!(run.get("udp_other"), udp_other, "{}", run.output);
                let unix_sockets = landlock_abi >= 9;
                assert_eq!(
                    run.get("unix_sockets"),
                    unix_sockets.to_string(),
                    "{}",
                    run.output
                );
                let (unix_path, unix_abstract) = if unix_sockets {
                    (eacces.clone(), libc::EPERM.to_string())
                } else {
                    let refused = libc::EAFNOSUPPORT.to_string();
                    (refused.clone(), refused)
                };
                assert_eq!(run.get("unix_path"), unix_path, "{}", run.output);
                assert_eq!(run.get("unix_abstract"), unix_abstract, "{}", run.output);
            }
            ResolverWalls::WithoutLandlock => {
                // The empty root holding only the resolver's files, the host's network (the
                // documented residual: any port of any host), no Unix sockets at all; glibc
                // still resolves.
                assert_eq!(run.get("landlock_abi"), "none", "{}", run.output);
                assert_eq!(run.get("isolation"), "Full", "{}", run.output);
                assert_eq!(run.get("file_wall"), "EmptyRoot", "{}", run.output);
                assert_eq!(run.get("resolver_root"), "true", "{}", run.output);
                assert_eq!(run.get("unix_sockets"), "false", "{}", run.output);
                assert_eq!(run.get("read_hosts"), "ok", "{}", run.output);
                assert_eq!(run.get("read_resolv_conf"), "ok", "{}", run.output);
                let missing = libc::ENOENT.to_string();
                assert_eq!(run.get("read_passwd"), missing, "{}", run.output);
                assert_eq!(run.get("read_other"), missing, "{}", run.output);
                assert_eq!(run.get("tcp_limited"), "false", "{}", run.output);
                assert_eq!(run.get("udp_limited"), "false", "{}", run.output);
                assert_eq!(run.get("tcp_other"), "ok", "{}", run.output);
                let refused = libc::EAFNOSUPPORT.to_string();
                assert_eq!(run.get("unix_path"), refused, "{}", run.output);
                assert_eq!(run.get("unix_abstract"), refused, "{}", run.output);
            }
            ResolverWalls::Reduced => unreachable!("returned above"),
        }
        // Nothing got through to the listeners (TCP and the Unix path only with Landlock: seccomp
        // alone cannot tell ports apart, which is the reduced isolation this case accepted).
        tcp.set_nonblocking(true).unwrap();
        unix.set_nonblocking(true).unwrap();
        if walls == ResolverWalls::Landlock {
            assert!(tcp.accept().is_err(), "a TCP connection got through");
            assert!(unix.accept().is_err(), "a Unix connection got through");
        }
        abstract_listener.set_nonblocking(true).unwrap();
        assert!(
            abstract_listener.accept().is_err(),
            "an abstract Unix connection got through"
        );
    }

    pub(super) fn run_all() -> ! {
        let mut cases: Vec<(String, Box<dyn FnOnce()>)> = vec![
            ("spawn_errors".into(), Box::new(spawn_errors)),
            ("exit_and_kill".into(), Box::new(exit_and_kill)),
            ("threads_are_refused".into(), Box::new(threads)),
            (
                "a_denied_call_is_named_with_the_test_switch".into(),
                Box::new(a_denied_call_is_named_with_the_test_switch),
            ),
            ("a_policy_can_stay_dumpable".into(), Box::new(stay_dumpable)),
            (
                "a_kept_directory_is_refused".into(),
                Box::new(kept_directory),
            ),
            (
                "a_traced_worker_is_refused".into(),
                Box::new(a_traced_worker_is_refused),
            ),
        ];
        for walls in Walls::ALL {
            let name = walls.name();
            cases.push((format!("report_{name}"), Box::new(move || report(walls))));
            cases.push((format!("files_{name}"), Box::new(move || files(walls))));
            cases.push((
                format!("no_folders_{name}"),
                Box::new(move || no_folders(walls)),
            ));
            cases.push((
                format!("allowed_calls_work_{name}"),
                Box::new(move || allowed(walls)),
            ));
            cases.push((
                format!("tokio_worker_{name}"),
                Box::new(move || tokio_workload(walls)),
            ));
            cases.push((
                format!("cannot_be_traced_{name}"),
                Box::new(move || cannot_be_traced(walls)),
            ));
            cases.push((
                format!("cannot_be_seized_while_confining_{name}"),
                Box::new(move || cannot_be_seized_while_confining(walls)),
            ));
            if walls.namespaces() {
                cases.push((
                    format!("cannot_be_read_through_its_map_writer_{name}"),
                    Box::new(move || cannot_be_read_through_its_map_writer(walls)),
                ));
                cases.push((
                    format!("a_held_map_writer_does_not_stall_confinement_{name}"),
                    Box::new(move || a_held_map_writer_does_not_stall_confinement(walls)),
                ));
            }
        }
        for &call in FORBIDDEN {
            cases.push((
                format!("forbidden_{call}_kills"),
                Box::new(move || forbidden(call, Walls::Both)),
            ));
        }
        cases.push((
            "resolver_policy".into(),
            Box::new(|| resolver_policy(ResolverWalls::Landlock)),
        ));
        cases.push((
            "resolver_policy_without_landlock".into(),
            Box::new(|| resolver_policy(ResolverWalls::WithoutLandlock)),
        ));
        cases.push((
            "resolver_policy_refuses_reduced_isolation".into(),
            Box::new(|| resolver_policy(ResolverWalls::Reduced)),
        ));
        for &call in FORBIDDEN {
            // What a resolver must do: open sockets, connect, bind and send (Landlock decides
            // where to, checked by `resolver_policy`).
            if ["socket", "connect", "bind", "sendto_address"].contains(&call) {
                continue;
            }
            cases.push((
                format!("resolver_forbidden_{call}_kills"),
                Box::new(move || forbidden(call, Walls::Resolver)),
            ));
        }

        // Like libtest: the first argument that is not an option keeps the cases whose name
        // contains it (`cargo test --test confinement -- resolver`).
        if let Some(filter) = std::env::args().skip(1).find(|arg| !arg.starts_with('-')) {
            cases.retain(|(name, _)| name.contains(&filter));
        }
        let support = probe();
        println!(
            "\nrunning {} confinement cases (Landlock ABI {:?}, user namespaces {:?})",
            cases.len(),
            support.landlock_abi,
            support.user_namespaces
        );
        let mut failed = Vec::new();
        for (name, case) in cases {
            match catch_unwind(AssertUnwindSafe(case)) {
                Ok(()) => println!("test {name} ... ok"),
                Err(_) => {
                    println!("test {name} ... FAILED");
                    failed.push(name);
                }
            }
        }
        if failed.is_empty() {
            println!("\ntest result: ok.");
            std::process::exit(0);
        }
        println!("\nfailures: {}", failed.join(", "));
        std::process::exit(1)
    }
}
