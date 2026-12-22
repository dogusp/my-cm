//! Process hygiene: one thread, no core dumps, not dumpable, `no_new_privs`, only the kept file
//! descriptors, and no capabilities.

use std::io::Read;
use std::os::fd::RawFd;

use rustix::process::{DumpableBehavior, Resource, Rlimit};
use rustix::thread::CapabilitySet;

use crate::error::{Error, step};

/// The number of threads of this process, from `/proc/self/status`.
pub(crate) fn thread_count() -> Result<u64, Error> {
    let mut status = String::new();
    std::fs::File::open("/proc/self/status")
        .and_then(|mut file| file.read_to_string(&mut status))
        .map_err(Error::ThreadCount)?;
    parse_threads(&status).ok_or_else(|| {
        Error::ThreadCount(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no Threads line",
        ))
    })
}

fn parse_threads(status: &str) -> Option<u64> {
    status_field(status, "Threads:")
}

fn status_field(status: &str, name: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|value| value.trim().parse().ok())
}

/// The process ID of the process tracing this one (`TracerPid` in `/proc/self/status`), 0 when
/// none is.
pub(crate) fn tracer() -> Result<u64, Error> {
    let mut status = String::new();
    std::fs::File::open("/proc/self/status")
        .and_then(|mut file| file.read_to_string(&mut status))
        .map_err(|source| Error::Step {
            step: "reading /proc/self/status",
            source,
        })?;
    status_field(&status, "TracerPid:").ok_or_else(|| Error::Step {
        step: "reading TracerPid",
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, "no TracerPid line"),
    })
}

/// No core dumps, by either road: not dumpable (also refuses ptrace attachment by the user's
/// other processes and makes `/proc/<pid>` files root-owned) and a hard core limit of 0 (honoured
/// by `systemd-coredump` when `core_pattern` is a pipe, where dumpability alone is not with
/// `fs.suid_dumpable = 2`).
pub(crate) fn no_dumps() -> Result<(), Error> {
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(step("PR_SET_DUMPABLE 0"))?;
    no_core_dumps()
}

/// No core dumps, by the core limit alone (a hard `RLIMIT_CORE` of 0): for a process that must
/// stay dumpable ([`crate::Policy::stay_dumpable`]).
pub(crate) fn no_core_dumps() -> Result<(), Error> {
    rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(step("RLIMIT_CORE 0"))
}

/// Limits open descriptors to `limit` (soft and hard `RLIMIT_NOFILE`), which must be above
/// every kept descriptor's number (`kept` is sorted).
pub(crate) fn limit_open_files(limit: u64, kept: &[RawFd]) -> Result<(), Error> {
    if let Some(&highest) = kept.last()
        && u64::try_from(highest).map_or(true, |highest| highest >= limit)
    {
        return Err(Error::FileLimitTooLow { limit, fd: highest });
    }
    rustix::process::setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(limit),
            maximum: Some(limit),
        },
    )
    .map_err(step("RLIMIT_NOFILE"))
}

/// `no_new_privs`: no `execve` can ever grant privileges again (set-user-ID bits and file
/// capabilities are ignored); Landlock and seccomp require it of an unprivileged process.
pub(crate) fn no_new_privs() -> Result<(), Error> {
    rustix::thread::set_no_new_privs(true).map_err(step("PR_SET_NO_NEW_PRIVS"))
}

/// The ranges `[first, last]` between the kept descriptors (sorted, unique), up to the largest
/// descriptor number.
pub(crate) fn gaps(kept: &[RawFd]) -> Vec<(u32, u32)> {
    let mut gaps = Vec::new();
    let mut next: u32 = 0;
    for &fd in kept {
        let Ok(fd) = u32::try_from(fd) else { continue };
        if fd > next {
            gaps.push((next, fd - 1));
        }
        next = fd.saturating_add(1);
    }
    // A descriptor number is at most `i32::MAX`, so `next` never passes it and the last range is
    // never empty.
    gaps.push((next, u32::MAX));
    gaps
}

/// Closes every file descriptor not in `kept` (sorted, unique) with `close_range` (Linux 5.9).
///
/// `rustix` has no `close_range`, so the system call is made through `libc`.
pub(crate) fn close_other_fds(kept: &[RawFd]) -> Result<(), Error> {
    for (first, last) in gaps(kept) {
        // SAFETY: close_range takes plain integers. Closing descriptors that Rust objects still
        // own would be unsound only if those objects were used afterwards: `confine` runs before
        // the worker created anything it uses later, and the descriptors it does use are the
        // kept ones.
        let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) };
        if rc != 0 {
            return Err(Error::Step {
                step: "close_range",
                source: std::io::Error::last_os_error(),
            });
        }
    }
    Ok(())
}

/// Drops every capability: the bounding set when the process may (it needs `CAP_SETPCAP`, which
/// it has only as root of its own user namespace), then the ambient, inheritable, permitted and
/// effective sets. Returns whether the bounding set is empty afterwards.
pub(crate) fn drop_capabilities() -> Result<bool, Error> {
    let mut bounding_cleared = true;
    for bit in 0..64u32 {
        let cap = CapabilitySet::from_bits_retain(1 << bit);
        match rustix::thread::capability_is_in_bounding_set(cap) {
            Ok(false) => continue,
            Ok(true) => {}
            // EINVAL: past the last capability the kernel knows.
            Err(rustix::io::Errno::INVAL) => break,
            Err(errno) => return Err(step("PR_CAPBSET_READ")(errno)),
        }
        match rustix::thread::remove_capability_from_bounding_set(cap) {
            Ok(()) => {}
            Err(rustix::io::Errno::PERM) => {
                bounding_cleared = false;
                break;
            }
            Err(errno) => return Err(step("PR_CAPBSET_DROP")(errno)),
        }
    }
    rustix::thread::clear_ambient_capability_set().map_err(step("PR_CAP_AMBIENT_CLEAR_ALL"))?;
    rustix::thread::set_capabilities(
        None,
        rustix::thread::CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(step("capset"))?;
    Ok(bounding_cleared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_cover_everything_but_the_kept_descriptors() {
        assert_eq!(gaps(&[0, 1, 2]), vec![(3, u32::MAX)]);
        assert_eq!(gaps(&[0, 1, 2, 5, 9]), vec![(3, 4), (6, 8), (10, u32::MAX)]);
        assert_eq!(gaps(&[1]), vec![(0, 0), (2, u32::MAX)]);
        assert_eq!(gaps(&[]), vec![(0, u32::MAX)]);
        assert_eq!(gaps(&[0, 1, 2, 3, 4]), vec![(5, u32::MAX)]);
    }

    #[test]
    fn the_file_limit_must_cover_every_kept_descriptor() {
        // Only the refusal is tested here: the success path would lower this test process's own
        // limit (the confinement tests check it in a worker).
        assert!(matches!(
            limit_open_files(5, &[0, 1, 2, 5]),
            Err(Error::FileLimitTooLow { limit: 5, fd: 5 })
        ));
        assert!(matches!(
            limit_open_files(3, &[0, 1, 2, 40]),
            Err(Error::FileLimitTooLow { limit: 3, fd: 40 })
        ));
    }

    #[test]
    fn the_thread_count_is_parsed_from_status() {
        let status = "Name:\tx\nTgid:\t7\nThreads:\t12\nSigQ:\t0/1\n";
        assert_eq!(parse_threads(status), Some(12));
        assert_eq!(parse_threads("Name:\tx\n"), None);
        assert_eq!(parse_threads("Threads:\tmany\n"), None);
    }

    #[test]
    fn this_test_process_has_threads() {
        // libtest runs each test on its own thread, so there are at least two.
        assert!(thread_count().unwrap() >= 2);
    }
}
