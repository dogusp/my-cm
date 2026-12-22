//! How a session's worker ended, classified for the interface.

use std::fmt;

/// How a session's worker ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// It exited with status 0: the session ended as asked, or after its channel closed.
    Ended,
    /// It exited with another status (`my_cm_worker::exit_code`): it reported a fatal error, could
    /// not start, or panicked.
    Failed {
        /// The exit status.
        status: i32,
    },
    /// Its sandbox killed it (`SIGSYS`, seccomp's answer to a forbidden system call): the
    /// session's code tried something a worker may never do, which may mean the server attacked
    /// it.
    StoppedBySandbox,
    /// A signal my-cm did not send ended it (a crash such as `SIGSEGV` or `SIGABRT`, or the
    /// kernel's out-of-memory killer).
    Crashed {
        /// The signal number.
        signal: i32,
    },
    /// my-cm killed it: it did not answer in time, broke the protocol, or did not exit within its
    /// grace period.
    Killed,
    /// It could not be collected in time after `SIGKILL` (it is collected later, in the
    /// background).
    Unknown,
}

impl WorkerExit {
    /// Classifies what the kernel reported; `killed` says whether my-cm sent `SIGKILL`.
    pub(crate) fn classify(exit: my_cm_sandbox::WorkerExit, killed: bool) -> Self {
        match exit {
            my_cm_sandbox::WorkerExit::Exited(0) => Self::Ended,
            my_cm_sandbox::WorkerExit::Exited(status) => Self::Failed { status },
            // Before the kill check: a worker that died of SIGSYS before my-cm's SIGKILL landed
            // was stopped by its sandbox, whatever my-cm did next.
            signaled if signaled.stopped_by_sandbox() => Self::StoppedBySandbox,
            my_cm_sandbox::WorkerExit::Signaled(SIGKILL) if killed => Self::Killed,
            my_cm_sandbox::WorkerExit::Signaled(signal) => Self::Crashed { signal },
        }
    }

    /// Whether the sandbox stopped the worker (the DESIGN's "the session was stopped by its
    /// sandbox").
    pub fn stopped_by_sandbox(&self) -> bool {
        *self == Self::StoppedBySandbox
    }
}

/// `SIGKILL`, the same number on every Linux architecture.
const SIGKILL: i32 = 9;

impl fmt::Display for WorkerExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ended => f.write_str("the session ended"),
            Self::Failed { status } => {
                write!(f, "the session's worker failed (exit status {status})")
            }
            Self::StoppedBySandbox => f.write_str("the session was stopped by its sandbox"),
            Self::Crashed { signal } => {
                write!(f, "the session's worker crashed (signal {signal})")
            }
            Self::Killed => f.write_str("the session's worker was stopped by my-cm"),
            Self::Unknown => f.write_str("the session's worker did not end in time"),
        }
    }
}

#[cfg(test)]
mod tests {
    use my_cm_sandbox::WorkerExit as Raw;

    use super::*;

    const SIGSYS: i32 = 31;
    const SIGSEGV: i32 = 11;

    #[test]
    fn exits_are_classified() {
        assert_eq!(
            WorkerExit::classify(Raw::Exited(0), false),
            WorkerExit::Ended
        );
        assert_eq!(
            WorkerExit::classify(Raw::Exited(0), true),
            WorkerExit::Ended
        );
        assert_eq!(
            WorkerExit::classify(Raw::Exited(70), false),
            WorkerExit::Failed { status: 70 }
        );
        assert_eq!(
            WorkerExit::classify(Raw::Signaled(SIGSYS), false),
            WorkerExit::StoppedBySandbox
        );
        assert_eq!(
            WorkerExit::classify(Raw::Signaled(SIGSYS), true),
            WorkerExit::StoppedBySandbox
        );
        assert_eq!(
            WorkerExit::classify(Raw::Signaled(SIGKILL), true),
            WorkerExit::Killed
        );
        // The out-of-memory killer, not my-cm.
        assert_eq!(
            WorkerExit::classify(Raw::Signaled(SIGKILL), false),
            WorkerExit::Crashed { signal: SIGKILL }
        );
        assert_eq!(
            WorkerExit::classify(Raw::Signaled(SIGSEGV), true),
            WorkerExit::Crashed { signal: SIGSEGV }
        );
    }

    #[test]
    fn the_sandbox_sentence_is_the_design_s() {
        assert!(WorkerExit::StoppedBySandbox.stopped_by_sandbox());
        assert!(!WorkerExit::Killed.stopped_by_sandbox());
        assert_eq!(
            WorkerExit::StoppedBySandbox.to_string(),
            "the session was stopped by its sandbox"
        );
    }
}
