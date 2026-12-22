//! The typed errors of the core. The interface turns each into the sentence the DESIGN asks for,
//! with the chain behind Show log.

use std::io;
use std::path::PathBuf;

use my_cm_ipc::FatalReport;
use my_cm_sandbox::KernelSupport;

use crate::exit::WorkerExit;
use crate::isolation::Isolation;

/// Why the worker executable was not found.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LocateError {
    /// The path of the running program could not be read (`/proc/self/exe`).
    #[error("could not find where my-cm itself is installed")]
    OwnPath(#[source] io::Error),
    /// The running program's path is not absolute.
    #[error("the path of my-cm itself is not absolute")]
    NotAbsolute,
    /// No candidate is an executable file: the installation is incomplete.
    #[error("my-cm-worker is not installed next to my-cm (looked at {})", display_paths(.tried))]
    NotFound {
        /// The places looked at, in order.
        tried: Vec<PathBuf>,
    },
}

fn display_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Why a session configuration was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A timeout or interval is zero.
    #[error("the session timeout {which} must be longer than zero")]
    ZeroDuration {
        /// Which one.
        which: &'static str,
    },
    /// A timeout or interval is longer than [`crate::Timeouts::MAX`].
    #[error("the session timeout {which} must not be longer than an hour")]
    TooLong {
        /// Which one.
        which: &'static str,
    },
}

/// Why a session did not start. Any worker started for it has been killed and collected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The kernel offers neither Landlock ABI 4 nor user namespaces, and the user has not allowed
    /// reduced isolation (Settings → Security). No worker was started.
    #[error(
        "this computer cannot isolate sessions fully (no Landlock ABI {min} and no user \
         namespaces), and reduced isolation is not allowed",
        min = my_cm_sandbox::MIN_LANDLOCK_ABI
    )]
    InsufficientIsolation {
        /// What the kernel offers.
        support: KernelSupport,
    },
    /// The worker's channel could not be created.
    #[error("could not create the session's channel")]
    Channel(#[source] my_cm_ipc::Error),
    /// The worker process could not be started.
    #[error("could not start the session's worker")]
    Spawn(#[source] my_cm_sandbox::SpawnError),
    /// The worker process could not be watched (its pidfd on the reactor).
    #[error("could not watch the session's worker")]
    Watch(#[source] io::Error),
    /// A blocking step (the kernel probe, the spawn) did not finish: the runtime is shutting down.
    #[error("the session start was interrupted")]
    Interrupted(#[source] tokio::task::JoinError),
    /// The worker did not answer the handshake in time.
    #[error("the session's worker did not answer in time")]
    HandshakeTimeout,
    /// The worker is from another build of my-cm.
    #[error(
        "my-cm was updated while it was running; restart it (this side speaks protocol \
         {ours}, the worker {theirs})"
    )]
    VersionMismatch {
        /// This build's protocol version.
        ours: u32,
        /// The worker's.
        theirs: u32,
    },
    /// The handshake failed otherwise.
    #[error("the session's worker failed its handshake")]
    Handshake(#[source] my_cm_ipc::Error),
    /// The worker did not report its confinement in time.
    #[error("the session's worker did not report its sandbox in time")]
    ReadyTimeout,
    /// The worker could not confine itself.
    #[error("the session's sandbox could not be set up: {}", plain(.report.detail.as_str()))]
    SandboxSetup {
        /// The worker's report.
        report: FatalReport,
        /// How it ended.
        exit: WorkerExit,
    },
    /// The worker reported another fatal error before it was ready.
    #[error("the session's worker failed: {}", plain(.report.detail.as_str()))]
    WorkerFailed {
        /// The worker's report.
        report: FatalReport,
        /// How it ended.
        exit: WorkerExit,
    },
    /// The worker ended before it was ready, without a report.
    #[error("{exit} before it started")]
    WorkerEnded {
        /// How it ended.
        exit: WorkerExit,
    },
    /// The worker sent something the protocol does not allow before it was ready.
    #[error("the session's worker broke the protocol")]
    Protocol(#[source] my_cm_ipc::Error),
    /// The worker claimed no seccomp filter, which no worker that confined itself can.
    #[error("the session's worker reported no system call filter")]
    NoSeccomp,
    /// What the kernel says about the worker (`/proc/<pid>/status`) contradicts its report: it
    /// is not filtered by seccomp, can gain privileges, or is being traced. It was killed.
    #[error("the session's worker is not confined as it reported ({what})")]
    NotConfined {
        /// What did not match.
        what: &'static str,
    },
    /// The kernel's view of the worker could not be read.
    #[error("could not check the session's worker")]
    Check(#[source] io::Error),
    /// The worker's isolation is reduced and the user has not allowed reduced isolation.
    #[error("the session's isolation is reduced, and reduced isolation is not allowed")]
    ReducedIsolationRefused {
        /// What the worker achieved.
        isolation: Isolation,
    },
}

/// Text a worker wrote, made safe to show as plain text: every character a one-line text field
/// of my-cm refuses (`my_cm_model::is_plain_line`: control characters, line and paragraph
/// separators, direction controls, format and other invisible characters) is written as an
/// escape (`\u{…}`); everything else stays as it is. Characters are judged one at a time, so
/// the few that writing needs between neighbours (a joiner inside an emoji) are escaped too:
/// for an error message, too much escaping is harmless and too little is not.
pub(crate) fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut one = [0u8; 4];
    for c in text.chars() {
        if my_cm_model::is_plain_line(c.encode_utf8(&mut one)) {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_text_is_shown_plain() {
        assert_eq!(plain("ok text: é, 漢字, ü"), "ok text: é, 漢字, ü");
        assert_eq!(plain("a\u{1b}[31mb\nc"), "a\\u{1b}[31mb\\u{a}c");
        assert_eq!(plain("x\u{202e}y"), "x\\u{202e}y");
    }

    #[test]
    fn every_hidden_or_reordering_character_is_escaped() {
        let hidden = [
            '\u{0}',
            '\u{7}',
            '\u{9}',
            '\u{a}',
            '\u{d}',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{9b}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{206f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffa}',
            '\u{fffb}',
            '\u{110bd}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{fe0f}',
            '\u{e0100}',
        ];
        for c in hidden {
            let shown = plain(&c.to_string());
            assert_eq!(
                shown,
                c.escape_unicode().to_string(),
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn a_report_s_control_characters_are_escaped_in_the_error() {
        let error = StartError::SandboxSetup {
            report: FatalReport {
                kind: my_cm_ipc::FatalKind::SandboxSetup,
                detail: my_cm_ipc::BoundedString::truncating("bad\u{1b}]0;title\u{7}"),
            },
            exit: WorkerExit::Failed { status: 70 },
        };
        let text = error.to_string();
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.ends_with("bad\\u{1b}]0;title\\u{7}"), "{text:?}");
    }
}
