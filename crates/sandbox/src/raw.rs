//! Raw system calls for a process copied from a multithreaded one, between the copy and
//! `execve`: the new worker in [`spawn`](crate::spawn) and the map writer's launch in
//! [`namespaces`](crate::namespaces).
//!
//! Between `clone3` and `execve` the new process is a copy of a main process that may have many
//! threads, and any lock one of them held at the moment of the copy stays held in the copy for
//! ever. glibc's wrappers may take such locks: in glibc 2.44 `sigaction` takes the lock `abort`
//! uses (`__abort_lock_wrlock`), which `fork` and `posix_spawn` hold in the parent while they
//! clone, so a copy made while another thread was starting a program (`std::process::Command`,
//! `QProcess`, a browser) blocked for ever. So the new process calls no C library function but
//! `syscall` itself (a stub that only traps into the kernel and stores `errno` in thread-local
//! memory) and makes no call through `rustix` either, whose backend could be the C library.

use libc::{c_long, c_void};

/// The kernel's `struct sigaction` on x86_64 and aarch64 (both define `SA_RESTORER`).
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

/// The kernel's signal set size, in bytes (`_NSIG / 8`).
const SIGSET_SIZE: usize = 8;

/// The last signal number (`_NSIG`).
pub(crate) const LAST_SIGNAL: i32 = 64;

/// The result of a system call: its value, or the `errno` it failed with.
fn result(value: c_long) -> Result<c_long, i32> {
    if value < 0 {
        // SAFETY: `__errno_location` returns this thread's errno slot (a thread-local
        // address, no lock); `syscall` just stored the error there.
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(value)
    }
}

/// Resets `signal` to its default disposition (`rt_sigaction`).
///
/// # Safety
///
/// Only in the new process (module documentation).
pub(crate) unsafe fn reset_signal(signal: i32) -> Result<c_long, i32> {
    let action = KernelSigaction {
        handler: libc::SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    // SAFETY: a valid kernel sigaction and no old one asked for.
    result(unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            signal,
            std::ptr::addr_of!(action),
            std::ptr::null_mut::<c_void>(),
            SIGSET_SIZE,
        )
    })
}

/// Unblocks every signal (`rt_sigprocmask`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn unblock_signals() -> Result<c_long, i32> {
    let none: u64 = 0;
    // SAFETY: a valid signal set of SIGSET_SIZE bytes and no old one asked for.
    result(unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_SETMASK,
            std::ptr::addr_of!(none),
            std::ptr::null_mut::<c_void>(),
            SIGSET_SIZE,
        )
    })
}

/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn setsid() -> Result<c_long, i32> {
    // SAFETY: no arguments.
    result(unsafe { libc::syscall(libc::SYS_setsid) })
}

/// # Safety
///
/// Only in the new process, with a NUL-terminated `path`.
pub(crate) unsafe fn chdir(path: &std::ffi::CStr) -> Result<c_long, i32> {
    // SAFETY: a NUL-terminated path.
    result(unsafe { libc::syscall(libc::SYS_chdir, path.as_ptr()) })
}

/// A close-on-exec copy of `fd` numbered `lowest` or above (`fcntl(F_DUPFD_CLOEXEC)`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn park(fd: i32, lowest: i32) -> Result<i32, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_fcntl, fd, libc::F_DUPFD_CLOEXEC, lowest) })
        .map(|fd| fd as i32)
}

/// Marks every descriptor close-on-exec (`close_range`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn all_close_on_exec() -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            0u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    })
}

/// Places `fd` as `target`, without close-on-exec (`dup3`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn place(fd: i32, target: i32) -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_dup3, fd, target, 0) })
}

/// Places `fd` as `target`, close-on-exec (`dup3`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn place_close_on_exec(fd: i32, target: i32) -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_dup3, fd, target, libc::O_CLOEXEC) })
}

/// Closes every descriptor from `first` on (`close_range`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn close_from(first: u32) -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, 0u32) })
}

/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn no_new_privs() -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })
}

/// Executes `fd` (`execveat` with `AT_EMPTY_PATH`) if it is not -1, `path` otherwise; returns
/// only the `errno` of a failure.
///
/// # Safety
///
/// Only in the new process, with NULL-terminated `argv` and `envp` of NUL-terminated
/// strings, and `fd` open or -1.
pub(crate) unsafe fn exec(
    fd: i32,
    path: &std::ffi::CStr,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> i32 {
    // SAFETY: as the caller promised.
    let value = unsafe {
        if fd >= 0 {
            libc::syscall(
                libc::SYS_execveat,
                fd,
                c"".as_ptr(),
                argv,
                envp,
                libc::AT_EMPTY_PATH,
            )
        } else {
            libc::syscall(libc::SYS_execve, path.as_ptr(), argv, envp)
        }
    };
    result(value).err().unwrap_or(libc::EINVAL)
}

/// Writes `bytes` to `fd` once (`write`), ignoring the outcome.
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn write(fd: i32, bytes: &[u8]) {
    // SAFETY: a valid buffer of that length.
    let _ = unsafe { libc::syscall(libc::SYS_write, fd, bytes.as_ptr(), bytes.len()) };
}

/// Ends the process (`exit_group`), running nothing of the main process's.
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn exit(code: i32) -> ! {
    loop {
        // SAFETY: integers only; the call does not return.
        unsafe { libc::syscall(libc::SYS_exit_group, code) };
    }
}
