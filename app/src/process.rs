//! The process's own protection, set first thing in `main`: before anything secret is read
//! and before any thread exists, so nothing that runs later can undo or race it.

use rustix::process::{
    DumpableBehavior, Resource, Rlimit, getrlimit, set_dumpable_behavior, setrlimit,
};

/// Why the process could not protect itself.
#[derive(Debug, thiserror::Error)]
pub enum HardenError {
    /// `prctl(PR_SET_DUMPABLE, 0)` failed.
    #[error("my-cm could not stop other programs from reading its memory: {0}")]
    NotDumpable(#[source] rustix::io::Errno),
    /// `setrlimit(RLIMIT_CORE, 0)` failed.
    #[error("my-cm could not turn its core dumps off: {0}")]
    NoCoreDumps(#[source] rustix::io::Errno),
}

/// Keeps the main process's memory, which holds the opened vault, to itself:
///
/// - not dumpable: other processes of the same user cannot attach to it with `ptrace` or read
///   `/proc/<pid>/mem`, and `/proc/<pid>` belongs to root (ARCHITECTURE section 2). Set before
///   any thread starts, because an attach made while the process was still dumpable survives
///   the change;
/// - no core dumps (`RLIMIT_CORE` 0, soft and hard): a crash writes no copy of the memory to
///   disk, and the limit cannot be raised again.
///
/// Neither is ever turned back on.
///
/// # Errors
///
/// [`HardenError`] when the kernel refuses either; my-cm then does not start.
pub fn harden() -> Result<(), HardenError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(HardenError::NotDumpable)?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(HardenError::NoCoreDumps)
}

/// Raises the soft limit of open files to the hard limit, as far as the kernel allows: every
/// watched source holds directory descriptors, and the default soft limit (1024 on most
/// distributions) is a number from the days of `select`, which my-cm does not use. Returns the
/// limit now in force.
///
/// # Errors
///
/// The kernel's error when it refuses; the old limit then stays.
pub fn raise_open_files_limit() -> rustix::io::Result<Option<u64>> {
    let limit = getrlimit(Resource::Nofile);
    if limit.current == limit.maximum {
        return Ok(limit.current);
    }
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: limit.maximum,
            maximum: limit.maximum,
        },
    )?;
    Ok(limit.maximum)
}
