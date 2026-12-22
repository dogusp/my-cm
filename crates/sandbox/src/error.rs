//! The typed errors of confining a process, spawning a worker and supervising it.

use std::io;

/// Why [`confine`](crate::confine) did not confine the process.
///
/// Every variant means the process is **not** confined as asked and must not go on to read
/// anything from the network; the worker reports the error to the main process and exits.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The process has more than one thread. Landlock, `unshare` and the capability calls act on
    /// the calling thread only, so confinement must happen before any thread is started.
    #[error("the process has {threads} threads; it must confine itself while it has only one")]
    NotSingleThreaded {
        /// The number of threads found in `/proc/self/status`.
        threads: u64,
    },

    /// The thread count could not be read from `/proc/self/status`.
    #[error("could not read the thread count from /proc/self/status")]
    ThreadCount(#[source] io::Error),

    /// A folder named by the policy is not an open directory.
    #[error("file descriptor {fd} named as an allowed folder is not a directory")]
    NotADirectory {
        /// The file descriptor the policy named.
        fd: i32,
    },

    /// The policy's limit on open descriptors is not above every kept descriptor's number.
    #[error("the limit of {limit} open descriptors does not cover kept descriptor {fd}")]
    FileLimitTooLow {
        /// The limit the policy asked for.
        limit: u64,
        /// The highest kept descriptor.
        fd: i32,
    },

    /// The file system or the network is not walled off (by Landlock, or by the namespace wall),
    /// and the policy did not accept reduced isolation.
    #[error(
        "the file system and the network cannot both be walled off: Landlock {landlock} (ABI \
         {min} walls both, ABI 1 the file system), namespaces {namespaces}; reduced isolation was \
         not allowed",
        min = crate::MIN_LANDLOCK_ABI,
        landlock = landlock_abi.map_or_else(|| "not in use".to_owned(), |abi| format!("ABI {abi}")),
        namespaces = describe_namespaces(*namespaces, namespace_failure.as_ref()),
    )]
    InsufficientIsolation {
        /// The Landlock ABI in use, `None` without Landlock.
        landlock_abi: Option<u32>,
        /// Whether the process entered its own namespaces (which wall off the network).
        namespaces: bool,
        /// The namespace step that failed, if one did.
        namespace_failure: Option<crate::report::NamespaceFailure>,
    },

    /// A name-resolution policy was told to accept reduced isolation; a resolver always walls
    /// off the file system.
    #[error(
        "a name-resolution policy cannot accept reduced isolation: a resolver always walls off \
         the file system"
    )]
    ReducedNameResolution,

    /// A policy that [stays dumpable](crate::Policy::stay_dumpable) must do without namespaces
    /// ([`Policy::without_namespaces`](crate::Policy::without_namespaces)) and cannot be a name
    /// resolver's: the namespace wall relies on the process being non-dumpable.
    #[error("a process that stays dumpable cannot use the namespace wall")]
    DumpableWithNamespaces,

    /// A name resolver's file system cannot be walled off: no Landlock, and the empty root of
    /// its namespaces could not be built.
    #[error(
        "a name resolver's file system cannot be walled off: Landlock is {landlock}, and the \
         namespaces {namespaces}",
        landlock = landlock_abi.map_or_else(|| "not in use".to_owned(), |abi| format!("ABI {abi}")),
        namespaces = describe_namespaces(false, namespace_failure.as_ref()),
    )]
    NoResolverFileWall {
        /// The Landlock ABI in use, `None` without Landlock.
        landlock_abi: Option<u32>,
        /// The namespace step that failed, if one did.
        namespace_failure: Option<crate::report::NamespaceFailure>,
    },

    /// Another process was already tracing this one when it made itself non-dumpable: it could
    /// read and change the worker's memory whatever the sandbox does.
    #[error("the process is traced by process {tracer}; it will not confine itself under a tracer")]
    Traced {
        /// The tracer's process ID, as `/proc/self/status` names it.
        tracer: u64,
    },

    /// A kept descriptor is a directory but not an allowed folder: it would lead past every
    /// file system wall.
    #[error("kept file descriptor {fd} is a directory; allow it as a folder instead")]
    KeptDirectory {
        /// The descriptor.
        fd: i32,
    },

    /// A step of process hygiene or capability dropping failed.
    #[error("sandbox step failed: {step}")]
    Step {
        /// What was being done.
        step: &'static str,
        /// The error the kernel returned.
        #[source]
        source: io::Error,
    },

    /// Building or applying the Landlock ruleset failed.
    #[error("could not apply the Landlock ruleset")]
    Landlock(#[source] landlock::RulesetError),

    /// The kernel accepted the Landlock ruleset but enforced none of it.
    #[error("the kernel did not enforce the Landlock ruleset")]
    LandlockNotEnforced,

    /// The seccomp filter could not be built (a bug in the allow-list, caught by the tests).
    #[error("could not build the seccomp filter")]
    SeccompBuild(#[source] seccompiler::BackendError),

    /// The kernel refused the seccomp filter.
    #[error("could not install the seccomp filter")]
    SeccompApply(#[source] seccompiler::Error),
}

/// Where in starting a worker something failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpawnStage {
    /// Starting a new session (`setsid`).
    NewSession,
    /// Changing to the root directory.
    ChangeDirectory,
    /// Moving the given file descriptors to their places.
    FileDescriptors,
    /// Marking every other file descriptor close-on-exec (`close_range`, Linux 5.11).
    CloseOthers,
    /// Setting `no_new_privs`.
    NoNewPrivs,
    /// Executing the program.
    Exec,
}

impl SpawnStage {
    pub(crate) fn code(self) -> u32 {
        match self {
            Self::NewSession => 1,
            Self::ChangeDirectory => 2,
            Self::FileDescriptors => 3,
            Self::CloseOthers => 4,
            Self::NoNewPrivs => 5,
            Self::Exec => 6,
        }
    }

    pub(crate) fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            1 => Self::NewSession,
            2 => Self::ChangeDirectory,
            3 => Self::FileDescriptors,
            4 => Self::CloseOthers,
            5 => Self::NoNewPrivs,
            6 => Self::Exec,
            _ => return None,
        })
    }
}

impl std::fmt::Display for SpawnStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NewSession => "starting a new session",
            Self::ChangeDirectory => "changing to the root directory",
            Self::FileDescriptors => "placing the file descriptors",
            Self::CloseOthers => "closing the other file descriptors",
            Self::NoNewPrivs => "setting no_new_privs",
            Self::Exec => "executing the program",
        })
    }
}

/// Why a worker could not be started.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SpawnError {
    /// The program path is not absolute; workers are never looked up in `PATH`.
    #[error("the worker program must be given by an absolute path")]
    RelativeProgram,

    /// An argument, an environment entry or the program path contains a NUL byte.
    #[error("{what} contains a NUL byte")]
    NulByte {
        /// Which input.
        what: &'static str,
    },

    /// An environment variable name is empty or contains `=`.
    #[error("invalid environment variable name")]
    InvalidEnvName,

    /// A target file descriptor number is negative or given twice.
    #[error("invalid or repeated target file descriptor {fd}")]
    InvalidTarget {
        /// The target number.
        fd: i32,
    },

    /// Preparing to start the worker failed (opening `/dev/null`, the status pipe).
    #[error("could not prepare the worker start: {what}")]
    Prepare {
        /// What was being prepared.
        what: &'static str,
        /// The error the kernel returned.
        #[source]
        source: io::Error,
    },

    /// `clone3` failed.
    #[error("could not create the worker process")]
    Clone(#[source] io::Error),

    /// The new process failed before it executed the program.
    #[error("the worker failed while {stage}")]
    Child {
        /// The step that failed.
        stage: SpawnStage,
        /// The error the kernel returned.
        #[source]
        source: io::Error,
    },

    /// The status pipe returned something the child never writes.
    #[error("the worker sent an unreadable start status")]
    Protocol,

    /// Waiting for a child that failed to start failed.
    #[error("could not collect the worker that failed to start")]
    Reap(#[source] io::Error),
}

/// Why waiting for or signalling a worker failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProcessError {
    /// `waitid` on the worker's pidfd failed.
    #[error("could not wait for the worker")]
    Wait(#[source] io::Error),

    /// `pidfd_send_signal` failed.
    #[error("could not signal the worker")]
    Signal(#[source] io::Error),
}

pub(crate) fn step(step: &'static str) -> impl FnOnce(rustix::io::Errno) -> Error {
    move |errno| Error::Step {
        step,
        source: errno.into(),
    }
}

fn describe_namespaces(created: bool, failure: Option<&crate::report::NamespaceFailure>) -> String {
    match (created, failure) {
        (false, None) => "not in use".to_owned(),
        (false, Some(failed)) => format!(
            "unavailable ({} failed: {})",
            failed.step,
            std::io::Error::from_raw_os_error(failed.errno)
        ),
        (true, Some(failed)) => format!(
            "entered without an empty root ({} failed: {})",
            failed.step,
            std::io::Error::from_raw_os_error(failed.errno)
        ),
        (true, None) => "entered".to_owned(),
    }
}
