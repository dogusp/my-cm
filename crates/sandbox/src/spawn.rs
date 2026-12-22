//! Starting a worker from the main process: a separate executable, a cleared environment and
//! only the descriptors given.
//!
//! The process is created with `clone3` (Linux 5.3; `CLONE_PIDFD` hands back a pidfd, so waiting
//! and killing can never hit a recycled PID) and executes the worker program at once. Between the
//! two, the new process is a copy of the main process, so it may make **only raw system calls**
//! (`syscall(2)`, the `raw` module) on data prepared before `clone3`: no C library function (a
//! lock another thread of the main process held at the copy stays held for ever; glibc's
//! `sigaction` is one such, see `raw`), no `rustix` call (its backend could be the C library), no
//! allocation, no destructors, nothing a signal handler of the main process could interrupt
//! (signals stay blocked and handlers are reset by `CLONE_CLEAR_SIGHAND`).
//!
//! The worker's namespaces are **not** created here but by the worker itself in
//! [`confine`](crate::confine), with `unshare` after `execve`: a user namespace created before
//! `execve` becomes the owner of the new program's memory (`mm->user_ns`), and since the user
//! owns that namespace, every other process of the user would hold `CAP_SYS_PTRACE` over the
//! worker whatever its dumpable flag says.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use rustix::io::FdFlags;
use rustix::process::{Pid, Signal, WaitIdOptions, WaitIdStatus};

use crate::error::{ProcessError, SpawnError, SpawnStage};
use crate::program::WorkerProgram;
use crate::raw;

/// How a worker ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// It exited with this status.
    Exited(i32),
    /// It was killed by this signal.
    Signaled(i32),
}

impl WorkerExit {
    /// Whether the worker's sandbox stopped it: seccomp kills a process that makes a forbidden
    /// system call with `SIGSYS`. The main process then reports "the session was stopped by its
    /// sandbox".
    pub fn stopped_by_sandbox(&self) -> bool {
        *self == Self::Signaled(libc::SIGSYS)
    }
}

/// How to start a worker; [`spawn`](Self::spawn) starts it.
///
/// ```no_run
/// # use std::os::fd::OwnedFd;
/// # fn ipc_end() -> OwnedFd { unimplemented!() }
/// use my_cm_sandbox::WorkerCommand;
///
/// let mut command = WorkerCommand::new("/usr/libexec/my-cm/my-cm-worker");
/// command.arg("--ssh").fd(3, ipc_end());
/// let worker = command.spawn()?;
/// # Ok::<(), my_cm_sandbox::SpawnError>(())
/// ```
#[derive(Debug)]
pub struct WorkerCommand {
    program: PathBuf,
    /// The pinned program, when started [from a `WorkerProgram`](Self::with_program).
    program_fd: Option<Arc<OwnedFd>>,
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    fds: BTreeMap<RawFd, OwnedFd>,
    invalid_target: Option<RawFd>,
    cloexec_failure: Option<rustix::io::Errno>,
}

impl WorkerCommand {
    /// A worker running `program`, which must be an absolute path (no `PATH` lookup). Its
    /// `argv[0]` is the path; it gets no environment variables and no descriptors but standard
    /// input, output and error, which are `/dev/null` unless given with [`fd`](Self::fd).
    ///
    /// The path is resolved when the worker starts, so whatever is at that path then runs; the
    /// main process starts its workers [from a `WorkerProgram`](Self::with_program) instead.
    pub fn new(program: impl AsRef<Path>) -> Self {
        Self {
            program: program.as_ref().to_path_buf(),
            program_fd: None,
            args: Vec::new(),
            env: Vec::new(),
            fds: BTreeMap::new(),
            invalid_target: None,
            cloexec_failure: None,
        }
    }

    /// A worker running `program`, the very file [`WorkerProgram::open`] opened and checked
    /// (`execveat` on its descriptor), whatever is at its path now; `argv[0]` is its path.
    /// Otherwise as [`new`](Self::new). The program must be a binary: a script cannot be started
    /// this way (its interpreter would need the descriptor, which closes on exec).
    pub fn with_program(program: &WorkerProgram) -> Self {
        let mut command = Self::new(program.path());
        command.program_fd = Some(program.shared_fd());
        command
    }

    /// Adds an argument. Never a secret: `/proc/<pid>/cmdline` is readable by the user's other
    /// programs.
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Sets an environment variable; nothing else of the main process's environment reaches the
    /// worker. Never a secret, for the same reason as arguments.
    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        self.env
            .push((key.as_ref().to_os_string(), value.as_ref().to_os_string()));
        self
    }

    /// Gives the worker `fd` as descriptor number `target` (0, 1 and 2 replace `/dev/null`). The
    /// descriptor is marked close-on-exec at once, so a program the main process starts in the
    /// meantime cannot inherit it; the worker's copy is placed without that flag. The main
    /// process's copy is closed once the worker has started.
    pub fn fd(&mut self, target: RawFd, fd: OwnedFd) -> &mut Self {
        if let Err(errno) = rustix::io::fcntl_setfd(&fd, FdFlags::CLOEXEC) {
            self.cloexec_failure.get_or_insert(errno);
        }
        if target < 0 || self.fds.contains_key(&target) {
            self.invalid_target.get_or_insert(target);
        } else {
            self.fds.insert(target, fd);
        }
        self
    }

    /// Starts the worker and returns once it executed the program (or failed to).
    ///
    /// It blocks for as long as creating a process and executing a program takes: call it from a
    /// blocking context (`spawn_blocking`), not on an async runtime thread.
    pub fn spawn(self) -> Result<Worker, SpawnError> {
        let mut plan = Plan::new(self)?;
        let started = start(&mut plan)?;
        Ok(Worker {
            pid: started.pid,
            pidfd: started.pidfd,
            exit: None,
        })
    }
}

/// Everything the new process needs, prepared before `clone3` so it allocates nothing.
struct Plan {
    program: CString,
    /// The pinned program's descriptor (kept open by `_program_fd`), or -1 to execute by path.
    program_fd: RawFd,
    _program_fd: Option<Arc<OwnedFd>>,
    // The strings `argv` and `envp` point into; a `CString`'s bytes stay where they are when the
    // vector holding it moves.
    _args: Vec<CString>,
    argv: Vec<*const libc::c_char>,
    _env: Vec<CString>,
    envp: Vec<*const libc::c_char>,
    // Owned so the descriptors stay open until the worker started; closed when the plan drops.
    _fds: Vec<OwnedFd>,
    sources: Vec<RawFd>,
    targets: Vec<RawFd>,
    /// Scratch for the new process: where it parks each source above every target.
    parked: Vec<RawFd>,
    /// The lowest descriptor number above every target.
    base: RawFd,
}

fn c_string(bytes: &[u8], what: &'static str) -> Result<CString, SpawnError> {
    CString::new(bytes).map_err(|_| SpawnError::NulByte { what })
}

impl Plan {
    fn new(command: WorkerCommand) -> Result<Self, SpawnError> {
        if let Some(fd) = command.invalid_target {
            return Err(SpawnError::InvalidTarget { fd });
        }
        if let Some(errno) = command.cloexec_failure {
            return Err(SpawnError::Prepare {
                what: "marking a descriptor close-on-exec",
                source: errno.into(),
            });
        }
        if !command.program.is_absolute() {
            return Err(SpawnError::RelativeProgram);
        }
        let program = c_string(command.program.as_os_str().as_bytes(), "the program path")?;
        let mut args = vec![program.clone()];
        for arg in &command.args {
            args.push(c_string(arg.as_bytes(), "an argument")?);
        }
        let mut env = Vec::new();
        for (key, value) in &command.env {
            if key.is_empty() || key.as_bytes().contains(&b'=') {
                return Err(SpawnError::InvalidEnvName);
            }
            let mut entry = key.as_bytes().to_vec();
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            env.push(c_string(&entry, "an environment variable")?);
        }
        let argv = args
            .iter()
            .map(|arg| arg.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        let envp = env
            .iter()
            .map(|entry| entry.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();

        let mut fds = Vec::new();
        let mut sources = Vec::new();
        let mut targets = Vec::new();
        let given: Vec<RawFd> = command.fds.keys().copied().collect();
        for (target, fd) in command.fds {
            sources.push(fd.as_raw_fd());
            targets.push(target);
            fds.push(fd);
        }
        for target in 0..=2 {
            if !given.contains(&target) {
                let null =
                    rustix::fs::open("/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
                        .map_err(|errno| SpawnError::Prepare {
                            what: "opening /dev/null",
                            source: errno.into(),
                        })?;
                sources.push(null.as_raw_fd());
                targets.push(target);
                fds.push(null);
            }
        }
        let base = targets
            .iter()
            .copied()
            .max()
            .unwrap_or(2)
            .saturating_add(1)
            .max(3);
        let program_fd = command.program_fd.as_ref().map_or(-1, |fd| fd.as_raw_fd());
        Ok(Self {
            program,
            program_fd,
            _program_fd: command.program_fd,
            _args: args,
            argv,
            _env: env,
            envp,
            parked: vec![-1; sources.len()],
            _fds: fds,
            sources,
            targets,
            base,
        })
    }
}

struct Started {
    pid: Pid,
    pidfd: OwnedFd,
}

/// Blocks every signal on the calling thread until dropped, so no signal handler of the main
/// process runs in the new process before `CLONE_CLEAR_SIGHAND` takes effect.
struct SignalsBlocked {
    previous: libc::sigset_t,
}

impl SignalsBlocked {
    fn new() -> Result<Self, SpawnError> {
        // `rustix` offers signal masks only in its unstable `runtime` module, so `libc` is used.
        // SAFETY: sigset_t is plain data; sigfillset initialises `all`, pthread_sigmask writes
        // `previous`.
        unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            let mut previous: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut all);
            let rc = libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut previous);
            if rc != 0 {
                return Err(SpawnError::Prepare {
                    what: "blocking signals",
                    source: std::io::Error::from_raw_os_error(rc),
                });
            }
            Ok(Self { previous })
        }
    }
}

impl Drop for SignalsBlocked {
    fn drop(&mut self) {
        // SAFETY: restores the mask saved in `new`.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut());
        }
    }
}

/// `CLONE_CLEAR_SIGHAND` (Linux 5.5): the new process starts with default handlers.
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;

fn start(plan: &mut Plan) -> Result<Started, SpawnError> {
    let (status_read, status_write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
        .map_err(|errno| SpawnError::Prepare {
            what: "creating the status pipe",
            source: errno.into(),
        })?;

    let mut pidfd: libc::c_int = -1;
    // SAFETY: clone_args is a plain struct of integers; all-zero is its documented default.
    let mut args: libc::clone_args = unsafe { std::mem::zeroed() };
    args.flags = libc::CLONE_PIDFD as u64 | CLONE_CLEAR_SIGHAND;
    args.pidfd = std::ptr::addr_of_mut!(pidfd) as u64;
    args.exit_signal = libc::SIGCHLD as u64;

    let blocked = SignalsBlocked::new()?;
    // `rustix` has no clone3 (it cannot be wrapped safely), so it is made through `libc`.
    // SAFETY: `args` is valid for the size passed. Without CLONE_VM the child gets a copy of the
    // address space and continues here on a copy of this stack; it runs only `child`, which
    // makes system calls on the prepared plan and ends in execve or _exit.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            std::ptr::addr_of_mut!(args),
            std::mem::size_of::<libc::clone_args>(),
        )
    };
    if pid == 0 {
        // SAFETY: we are the new process, single-threaded, between clone3 and execve.
        unsafe { child(plan, status_write.as_raw_fd()) }
    }
    drop(blocked);
    if pid < 0 {
        return Err(SpawnError::Clone(std::io::Error::last_os_error()));
    }
    // SAFETY: clone3 succeeded with CLONE_PIDFD, so `pidfd` is a new descriptor we own.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    let pid = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(SpawnError::Protocol)?;
    drop(status_write);

    let mut status = [0u8; 8];
    let mut filled = 0;
    while filled < status.len() {
        match rustix::io::read(&status_read, &mut status[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(rustix::io::Errno::INTR) => continue,
            Err(errno) => {
                reap_failed(&pidfd);
                return Err(SpawnError::Prepare {
                    what: "reading the start status",
                    source: errno.into(),
                });
            }
        }
    }
    match filled {
        0 => Ok(Started { pid, pidfd }),
        8 => {
            reap_failed(&pidfd);
            let [a, b, c, d, e, f, g, h] = status;
            let code = u32::from_ne_bytes([a, b, c, d]);
            let errno = i32::from_ne_bytes([e, f, g, h]);
            let stage = SpawnStage::from_code(code).ok_or(SpawnError::Protocol)?;
            Err(SpawnError::Child {
                stage,
                source: std::io::Error::from_raw_os_error(errno),
            })
        }
        _ => {
            reap_failed(&pidfd);
            Err(SpawnError::Protocol)
        }
    }
}

/// Collects a child that reported a failure (it exits at once) or that we give up on.
fn reap_failed(pidfd: &OwnedFd) {
    // A child that reported a failure has called or is calling _exit; one we give up on is killed
    // first. Either way the wait below ends promptly.
    let _ = rustix::process::pidfd_send_signal(pidfd, Signal::KILL);
    let _ = rustix::process::waitid(
        rustix::process::WaitId::PidFd(pidfd.as_fd()),
        WaitIdOptions::EXITED,
    );
}

/// Reports `stage` and `errno` on the status pipe and exits; runs in the new process.
fn fail(status: RawFd, stage: SpawnStage, errno: i32) -> ! {
    let mut message = [0u8; 8];
    let (code, number) = message.split_at_mut(4);
    code.copy_from_slice(&stage.code().to_ne_bytes());
    number.copy_from_slice(&errno.to_ne_bytes());
    // SAFETY: this runs only in the new process; `status` is the open write end of the status
    // pipe (moved, never closed, before execve). Eight bytes to a pipe are written at once.
    unsafe {
        raw::write(status, &message);
        raw::exit(127)
    }
}

/// The new process, between `clone3` and `execve`: only raw system calls ([`raw`]) on data
/// prepared before `clone3`; no C library function, no allocation, no lock.
///
/// # Safety
///
/// Must be called only in the process `clone3` just created, which is single-threaded and must
/// not return to the caller's code.
unsafe fn child(plan: &mut Plan, status: RawFd) -> ! {
    let mut status = status;

    // Signals the main process ignores stay ignored across execve: reset them. (Handled ones
    // were reset by CLONE_CLEAR_SIGHAND.) SIGKILL and SIGSTOP cannot be changed and need not be;
    // their errors are expected.
    for signal in 1..=raw::LAST_SIGNAL {
        // SAFETY: this is the new process.
        let _ = unsafe { raw::reset_signal(signal) };
    }

    // SAFETY: the new process, with open descriptors (see above).
    if let Err(errno) = unsafe { raw::setsid() } {
        fail(status, SpawnStage::NewSession, errno);
    }
    // SAFETY: the new process, with open descriptors (see above).
    if let Err(errno) = unsafe { raw::chdir(c"/") } {
        fail(status, SpawnStage::ChangeDirectory, errno);
    }

    // Park the status pipe, the program and every source above all targets, so placing one
    // cannot overwrite another.
    // SAFETY: the new process, with open descriptors (see above).
    match unsafe { raw::park(status, plan.base) } {
        Ok(moved) => status = moved,
        Err(errno) => fail(status, SpawnStage::FileDescriptors, errno),
    }
    if plan.program_fd >= 0 {
        // SAFETY: the new process, with open descriptors (see above).
        match unsafe { raw::park(plan.program_fd, plan.base) } {
            Ok(moved) => plan.program_fd = moved,
            Err(errno) => fail(status, SpawnStage::FileDescriptors, errno),
        }
    }
    for (index, &source) in plan.sources.iter().enumerate() {
        // SAFETY: the new process, with open descriptors (see above).
        match unsafe { raw::park(source, plan.base) } {
            Ok(parked) => {
                if let Some(slot) = plan.parked.get_mut(index) {
                    *slot = parked;
                }
            }
            Err(errno) => fail(status, SpawnStage::FileDescriptors, errno),
        }
    }
    // Every descriptor of the copy, inherited from the main process, closes on execve.
    // SAFETY: the new process, with open descriptors (see above).
    if let Err(errno) = unsafe { raw::all_close_on_exec() } {
        fail(status, SpawnStage::CloseOthers, errno);
    }
    // dup3 with no flags places each descriptor without close-on-exec.
    for (&parked, &target) in plan.parked.iter().zip(&plan.targets) {
        // SAFETY: the new process, with open descriptors (see above).
        if let Err(errno) = unsafe { raw::place(parked, target) } {
            fail(status, SpawnStage::FileDescriptors, errno);
        }
    }

    // SAFETY: the new process, with open descriptors (see above).
    if let Err(errno) = unsafe { raw::no_new_privs() } {
        fail(status, SpawnStage::NoNewPrivs, errno);
    }

    // The program starts with no signal blocked. argv and envp are NULL-terminated arrays of
    // pointers to NUL-terminated strings that live in `plan`; the program's descriptor (parked
    // above every target, close-on-exec) is open.
    // SAFETY: the new process, with open descriptors (see above).
    if let Err(errno) = unsafe { raw::unblock_signals() } {
        fail(status, SpawnStage::Exec, errno);
    }
    // SAFETY: the new process, with open descriptors (see above).
    let errno = unsafe {
        raw::exec(
            plan.program_fd,
            &plan.program,
            plan.argv.as_ptr(),
            plan.envp.as_ptr(),
        )
    };
    fail(status, SpawnStage::Exec, errno)
}

/// A started worker. Dropping it kills the worker (`SIGKILL`) and collects it.
#[derive(Debug)]
pub struct Worker {
    pid: Pid,
    pidfd: OwnedFd,
    exit: Option<WorkerExit>,
}

fn to_exit(status: WaitIdStatus) -> Option<WorkerExit> {
    if let Some(code) = status.exit_status() {
        Some(WorkerExit::Exited(code))
    } else {
        status.terminating_signal().map(WorkerExit::Signaled)
    }
}

impl Worker {
    /// The worker's process ID, as the main process sees it (for logs; signal it through
    /// [`kill`](Self::kill), which cannot hit a recycled ID).
    pub fn pid(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    /// The worker's pidfd: it becomes readable when the worker ends, so an async runtime can
    /// wait for it (`AsyncFd`) and then call [`try_wait`](Self::try_wait).
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// Kills the worker with `SIGKILL`. Killing a worker that already ended is not an error.
    pub fn kill(&self) -> Result<(), ProcessError> {
        if self.exit.is_some() {
            return Ok(());
        }
        match rustix::process::pidfd_send_signal(&self.pidfd, Signal::KILL) {
            // ESRCH: it ended and is waiting to be collected.
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(errno) => Err(ProcessError::Signal(errno.into())),
        }
    }

    /// Collects the worker if it ended, without waiting.
    pub fn try_wait(&mut self) -> Result<Option<WorkerExit>, ProcessError> {
        self.wait_with(WaitIdOptions::EXITED | WaitIdOptions::NOHANG)
    }

    /// Waits for the worker to end. It blocks: call it from a blocking context
    /// (`spawn_blocking`), or wait for [`pidfd`](Self::pidfd) to be readable and call
    /// [`try_wait`](Self::try_wait).
    pub fn wait(&mut self) -> Result<WorkerExit, ProcessError> {
        loop {
            if let Some(exit) = self.wait_with(WaitIdOptions::EXITED)? {
                return Ok(exit);
            }
        }
    }

    fn wait_with(&mut self, options: WaitIdOptions) -> Result<Option<WorkerExit>, ProcessError> {
        if self.exit.is_some() {
            return Ok(self.exit);
        }
        loop {
            match rustix::process::waitid(
                rustix::process::WaitId::PidFd(self.pidfd.as_fd()),
                options,
            ) {
                Ok(status) => {
                    self.exit = status.and_then(to_exit);
                    return Ok(self.exit);
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(errno) => return Err(ProcessError::Wait(errno.into())),
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.exit.is_some() {
            return;
        }
        let _ = self.kill();
        if let Ok(Some(_)) = self.try_wait() {
            return;
        }
        // Not gone yet (dying, or stuck in an uninterruptible wait on a network file system):
        // collect it on a thread of its own rather than block the caller, which may be an async
        // runtime thread. If no thread can be started, the process stays a zombie until my-cm
        // exits; there is nothing better to do.
        let Ok(pidfd) = self.pidfd.try_clone() else {
            return;
        };
        let _ = std::thread::Builder::new()
            .name("my-cm-reap".to_owned())
            .spawn(move || {
                let _ = rustix::process::waitid(
                    rustix::process::WaitId::PidFd(pidfd.as_fd()),
                    WaitIdOptions::EXITED,
                );
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    /// Starts `/usr/bin/true` with glibc's `posix_spawn` and collects it.
    fn posix_spawn_true() {
        let argv = [c"/usr/bin/true".as_ptr().cast_mut(), std::ptr::null_mut()];
        let envp = [std::ptr::null_mut()];
        let mut pid: libc::pid_t = 0;
        // SAFETY: valid NULL-terminated argv and envp, no file actions or attributes.
        let rc = unsafe {
            libc::posix_spawn(
                &mut pid,
                c"/usr/bin/true".as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                argv.as_ptr(),
                envp.as_ptr(),
            )
        };
        assert_eq!(rc, 0);
        let mut status = 0;
        // SAFETY: our own child.
        unsafe { libc::waitpid(pid, &mut status, 0) };
    }

    /// Kills this process's children (the stuck copies of a failed run, so the test ends).
    fn kill_children() {
        let me = std::process::id().to_string();
        for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
                continue;
            };
            let parent = status
                .lines()
                .find_map(|line| line.strip_prefix("PPid:"))
                .map(str::trim);
            if parent == Some(me.as_str())
                && let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>()
            {
                // SAFETY: plain kill of our own child.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }

    /// A worker started while other threads start programs (`std::process::Command`, glibc's
    /// `posix_spawn`) must not inherit a C library lock they hold: the new process makes raw
    /// system calls only. With glibc's `sigaction` in the new process this hung within a few
    /// hundred starts.
    #[test]
    fn spawning_while_other_threads_start_programs_never_hangs() {
        const WORKERS: usize = 400;
        let stop = Arc::new(AtomicBool::new(false));
        let mut busy = Vec::new();
        for kind in 0..3 {
            let stop = Arc::clone(&stop);
            busy.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if kind == 2 {
                        posix_spawn_true();
                    } else {
                        let _ = std::process::Command::new("/usr/bin/true").status();
                    }
                }
            }));
        }
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..WORKERS {
                let exit = match WorkerCommand::new("/usr/bin/true").spawn() {
                    Ok(mut worker) => worker.wait().map_err(|error| error.to_string()),
                    Err(error) => Err(error.to_string()),
                };
                if done.send(exit).is_err() {
                    return;
                }
            }
        });
        let mut started = 0;
        let outcome = loop {
            match finished.recv_timeout(Duration::from_secs(20)) {
                Ok(Ok(exit)) => {
                    assert_eq!(exit, WorkerExit::Exited(0));
                    started += 1;
                    if started == WORKERS {
                        break Ok(());
                    }
                }
                Ok(Err(error)) => break Err(format!("a start failed: {error}")),
                Err(_) => break Err(format!("a start hung after {started} workers")),
            }
        };
        stop.store(true, Ordering::Relaxed);
        if outcome.is_err() {
            kill_children();
        }
        for thread in busy {
            thread.join().unwrap();
        }
        if let Err(error) = outcome {
            panic!("{error}");
        }
    }

    #[test]
    fn a_given_descriptor_is_marked_close_on_exec_at_once() {
        let inheritable = rustix::fs::open("/dev/null", OFlags::RDONLY, Mode::empty()).unwrap();
        assert!(
            !rustix::io::fcntl_getfd(&inheritable)
                .unwrap()
                .contains(FdFlags::CLOEXEC)
        );
        let number = inheritable.as_raw_fd();
        let mut command = WorkerCommand::new("/nonexistent/my-cm-worker");
        command.fd(3, inheritable);
        // SAFETY: the command owns the descriptor and keeps it open until it is dropped below.
        let flags = rustix::io::fcntl_getfd(unsafe { BorrowedFd::borrow_raw(number) }).unwrap();
        assert!(flags.contains(FdFlags::CLOEXEC));
        drop(command);
    }

    #[test]
    fn spawn_stages_round_trip_through_their_codes() {
        for stage in [
            SpawnStage::NewSession,
            SpawnStage::ChangeDirectory,
            SpawnStage::FileDescriptors,
            SpawnStage::CloseOthers,
            SpawnStage::NoNewPrivs,
            SpawnStage::Exec,
        ] {
            assert_eq!(SpawnStage::from_code(stage.code()), Some(stage));
        }
        assert_eq!(SpawnStage::from_code(0), None);
    }
}
