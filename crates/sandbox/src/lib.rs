//! Confinement of my-cm's session workers and helpers (ARCHITECTURE sections 2.2 and 2.3).
//!
//! This crate owns the two halves of the sandbox:
//!
//! - **Starting a worker**, in the main process: [`WorkerCommand`] executes a separate program
//!   (never a `fork` of the main process that keeps running its code) with a cleared environment
//!   and only the file descriptors it was given.
//! - **Confining itself**, in the worker: [`confine`] applies, in this order and before the worker
//!   reads anything a server wrote: every file descriptor not on the keep list closed; where the
//!   kernel allows unprivileged user namespaces, new user, mount, IPC, network, UTS and cgroup
//!   namespaces entered by the worker itself, with an empty read-only root into which only the
//!   allowed folders are bound; process hygiene (no core dumps, not dumpable, `no_new_privs`, a
//!   low limit on open descriptors); the drop of every capability; Landlock (no file system
//!   access but the folders the [`Policy`] names, no TCP or UDP, abstract Unix sockets and
//!   signals scoped); and a seccomp-bpf allow-list whose default action kills the process.
//!
//! [`probe`] tells the main process what the running kernel offers, for Settings → Security.
//!
//! Requirements on the kernel: Linux 5.11 or newer (`clone3` with `CLONE_PIDFD`, waiting on a
//! pidfd, `close_range` with `CLOSE_RANGE_CLOEXEC`); the namespace wall needs Linux 5.12
//! (`mount_setattr`). Full isolation needs Landlock ABI 4 (Linux 6.7) or unprivileged user
//! namespaces; with neither, [`confine`] refuses unless the policy explicitly accepts reduced
//! isolation.

mod confine;
mod error;
mod hygiene;
mod namespaces;
mod policy;
mod probe;
mod program;
mod raw;
mod report;
mod resolver;
mod ruleset;
mod spawn;
mod syscalls;

pub use confine::confine;
pub use error::{Error, ProcessError, SpawnError, SpawnStage};
pub use namespaces::{MAP_WRITER_ROLE, NAMESPACE_STEPS, run_map_writer};
pub use policy::{DEFAULT_MAX_OPEN_FILES, DirAccess, Policy, ReducedIsolation, SyscallGroup};
pub use probe::{KernelSupport, UserNamespaceSupport, probe};
pub use program::{ProgramError, WorkerProgram};
pub use report::{
    Isolation, LandlockReport, NameResolutionReport, NamespaceFacts, NamespaceFailure,
    NamespaceReport, ResolverFileWall, SandboxReport, SeccompReport, Walls,
};
pub use spawn::{Worker, WorkerCommand, WorkerExit};

/// The lowest Landlock ABI that counts as a wall on its own: ABI 4 is the first that restricts
/// TCP as well as the file system (Linux 6.7).
pub const MIN_LANDLOCK_ABI: u32 = 4;
