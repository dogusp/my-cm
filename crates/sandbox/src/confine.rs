//! [`confine`]: the worker's side of the sandbox, every wall in the right order.

use std::os::fd::{AsRawFd, BorrowedFd};

use rustix::fs::FileType;

use crate::error::Error;
use crate::policy::{Policy, ReducedIsolation};
use crate::report::{
    Isolation, NameResolutionReport, NamespaceFacts, NamespaceReport, ResolverFileWall,
    SandboxReport, SeccompReport, Walls,
};
use crate::syscalls::{FilterSpec, ResolverSpec};
use crate::{MIN_LANDLOCK_ABI, hygiene, namespaces, resolver, ruleset, syscalls};

/// Confines the calling process for good, as `policy` says, and reports what was enforced.
///
/// Call it first thing in a worker's `main`, before any thread is started (the Tokio runtime
/// included) and before anything is read from a socket. A program that confines itself with
/// namespaces must also run [`run_map_writer`](crate::run_map_writer) when its first argument is
/// [`MAP_WRITER_ROLE`](crate::MAP_WRITER_ROLE), before anything else. The order:
///
/// 1. no core dumps and not dumpable (`PR_SET_DUMPABLE` 0, `RLIMIT_CORE` 0; a policy that
///    [stays dumpable](Policy::stay_dumpable) only the core limit), first of all: from
///    then on no other process of the user can attach to the worker or open its memory;
/// 2. check the policy (a name resolver never accepts reduced isolation);
/// 3. for a [name-resolution policy](Policy::for_name_resolution) only: load the NSS modules of
///    the `hosts:` line of `/etc/nsswitch.conf`, since no code can be mapped after step 11;
/// 4. check that the process has one thread (Landlock, `setns`, `unshare` and the capability
///    calls act on one thread only), that every folder is a directory and that no other kept
///    descriptor is one; refuse a process another one already traces ([`Error::Traced`]);
/// 5. close every descriptor but standard input, output, error, the kept ones and the folders;
/// 6. unless the policy does without (a name resolver uses them only without Landlock): join a
///    new user namespace made by the map writer (module `namespaces`; after `execve`, so the
///    program's memory stays owned by the initial user namespace), enter new mount, IPC, UTS,
///    cgroup and (except a name resolver) network namespaces, hide the host name, bind each
///    folder (or each resolver file) into a new empty read-only root and detach the old one; a
///    failed step is recorded, not fatal;
/// 7. `no_new_privs`, and the limit on open descriptors (`RLIMIT_NOFILE`, which also caps those
///    in flight in `SCM_RIGHTS` messages);
/// 8. decide: the file system must be walled off (Landlock, or the empty root with the folders
///    bound) and the network too (Landlock ABI 4, or the empty network namespace), unless the
///    policy accepts reduced isolation ([`Error::InsufficientIsolation`] otherwise); a name
///    resolver needs the file wall only ([`Error::NoResolverFileWall`]), its network is limited
///    as far as Landlock can;
/// 9. drop every capability (those of step 6 exist only in the worker's own user namespace);
/// 10. Landlock: only the policy's folders, no TCP or UDP, abstract Unix sockets and signals
///     scoped (a name-resolution policy adds its files, Unix sockets and the DNS port);
/// 11. seccomp: the allow-list, installed last because it forbids what the steps above use.
///
/// On error the process is not confined as asked and must exit without reading anything.
pub fn confine(policy: &Policy<'_>) -> Result<SandboxReport, Error> {
    // Not dumpable before anything else: from here on no process of the user can attach or open
    // the worker's memory, and one that already had is found below. A policy that must stay
    // dumpable (the portal helper, which holds no secret) only turns core dumps off.
    if policy.dumpable {
        hygiene::no_core_dumps()?;
    } else {
        hygiene::no_dumps()?;
    }
    check_policy(policy)?;
    // Before the thread check, which then also covers a module's constructor starting a thread.
    let modules = policy.name_resolution.then(resolver::preload_hosts_modules);
    let threads = hygiene::thread_count()?;
    if threads != 1 {
        return Err(Error::NotSingleThreaded { threads });
    }
    for dir in &policy.dirs {
        if !is_directory(dir.fd)? {
            return Err(Error::NotADirectory {
                fd: dir.fd.as_raw_fd(),
            });
        }
    }
    for fd in &policy.keep {
        let folder = policy
            .dirs
            .iter()
            .any(|dir| dir.fd.as_raw_fd() == fd.as_raw_fd());
        if !folder && is_directory(*fd)? {
            return Err(Error::KeptDirectory { fd: fd.as_raw_fd() });
        }
    }
    let tracer = hygiene::tracer()?;
    if tracer != 0 {
        return Err(Error::Traced { tracer });
    }
    let kept = policy.kept_fds();
    hygiene::close_other_fds(&kept)?;

    let landlock_abi = if policy.landlock {
        ruleset::kernel_abi()
    } else {
        None
    };
    let namespaces = if policy.name_resolution {
        // Without Landlock, the file wall is an empty root holding the resolver's files.
        landlock_abi.is_none().then(
            || match namespaces::enter(namespaces::RESOLVER_NAMESPACES) {
                Ok(()) => namespaces::set_up(&[], resolver::READABLE_FILES),
                Err(failed) => namespaces::not_entered(failed),
            },
        )
    } else {
        policy
            .namespaces
            .then(|| match namespaces::enter(namespaces::WORKER_NAMESPACES) {
                Ok(()) => namespaces::set_up(&policy.dirs, &[]),
                Err(failed) => namespaces::not_entered(failed),
            })
    };

    hygiene::no_new_privs()?;
    hygiene::limit_open_files(policy.max_open_files, &kept)?;

    let isolation = if policy.name_resolution {
        decide_name_resolution(landlock_abi, namespaces.as_ref())?
    } else {
        decide(landlock_abi, namespaces.as_ref(), policy.reduced)?
    };

    let bounding_set_cleared = hygiene::drop_capabilities()?;
    let landlock = landlock_abi
        .map(|abi| ruleset::restrict(&policy.dirs, abi, policy.name_resolution))
        .transpose()?;

    let groups = policy.syscall_groups();
    // Unix sockets only where Landlock says which ones may be reached.
    let unix_sockets = landlock
        .as_ref()
        .is_some_and(|landlock| landlock.enforced_abi >= ruleset::RESOLVE_UNIX_ABI);
    let spec = FilterSpec {
        groups: groups.clone(),
        refuse_opens: policy.dirs.is_empty() && !policy.name_resolution,
        own_pid: rustix::process::getpid().as_raw_nonzero().get(),
        resolver: policy
            .name_resolution
            .then_some(ResolverSpec { unix_sockets }),
        trap_denied: policy.report_denied_calls,
    };
    if spec.trap_denied {
        syscalls::report_denied_calls()?;
    }
    syscalls::install(&spec)?;

    let enforced_abi = landlock
        .as_ref()
        .map_or(0, |landlock| landlock.enforced_abi);
    let (namespaces, name_resolution) = match modules {
        Some(modules) => (
            None,
            Some(NameResolutionReport {
                modules,
                unix_sockets,
                file_wall: if landlock.is_some() {
                    ResolverFileWall::Landlock
                } else {
                    ResolverFileWall::EmptyRoot
                },
                namespaces,
                tcp_limited: enforced_abi >= MIN_LANDLOCK_ABI,
                udp_limited: enforced_abi >= ruleset::UDP_ABI,
            }),
        ),
        None => (namespaces, None),
    };
    Ok(SandboxReport {
        isolation,
        landlock,
        namespaces,
        seccomp: SeccompReport {
            groups: groups.into_iter().collect(),
            opens_refused: spec.refuse_opens,
        },
        bounding_set_cleared,
        max_open_files: policy.max_open_files,
        name_resolution,
    })
}

/// Refuses a policy that contradicts itself: a name resolver always walls off the file system.
fn check_policy(policy: &Policy<'_>) -> Result<(), Error> {
    if policy.name_resolution && policy.reduced == ReducedIsolation::Allow {
        return Err(Error::ReducedNameResolution);
    }
    // A dumpable process in namespaces of its own: its map writer and its new user namespace
    // are built on the worker being non-dumpable (module `namespaces`).
    if policy.dumpable && (policy.namespaces || policy.name_resolution) {
        return Err(Error::DumpableWithNamespaces);
    }
    Ok(())
}

/// A name resolver needs its file wall: Landlock (any ABI) or the empty root holding only its
/// files. Its network cannot be an empty namespace (it must reach the resolvers); Landlock limits
/// it where it can (ABI 4 for TCP, 10 for UDP), and nothing does below.
fn decide_name_resolution(
    landlock_abi: Option<u32>,
    namespaces: Option<&NamespaceReport>,
) -> Result<Isolation, Error> {
    if landlock_abi.is_some_and(|abi| abi >= 1)
        || namespaces.is_some_and(NamespaceReport::walls_file_system)
    {
        Ok(Isolation::Full)
    } else {
        Err(Error::NoResolverFileWall {
            landlock_abi,
            namespace_failure: namespaces.and_then(|report| report.failure),
        })
    }
}

fn is_directory(fd: BorrowedFd<'_>) -> Result<bool, Error> {
    let stat = rustix::fs::fstat(fd).map_err(crate::error::step("fstat"))?;
    Ok(FileType::from_raw_mode(stat.st_mode) == FileType::Directory)
}

/// Full isolation needs both walls ([`Walls::from_facts`]): the file system walled off by
/// Landlock (any ABI) or by the namespaces' empty root with every folder bound into it, and the
/// network walled off by Landlock ABI 4 or by the empty network namespace. An empty root whose
/// folders could not be bound walls nothing off: a folder's descriptor would still lead, by `..`,
/// into the whole old tree. Without both walls, only an explicit acceptance of reduced isolation
/// lets the process run.
fn decide(
    landlock_abi: Option<u32>,
    namespaces: Option<&NamespaceReport>,
    reduced: ReducedIsolation,
) -> Result<Isolation, Error> {
    let facts = namespaces.map_or(NamespaceFacts::NotUsed, NamespaceReport::facts);
    match Walls::from_facts(landlock_abi, facts).isolation() {
        Isolation::Full => Ok(Isolation::Full),
        Isolation::Reduced if reduced == ReducedIsolation::Allow => Ok(Isolation::Reduced),
        Isolation::Reduced => Err(Error::InsufficientIsolation {
            landlock_abi,
            namespaces: namespaces.is_some_and(|report| report.created),
            namespace_failure: namespaces.and_then(|report| report.failure),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walls(empty_root: bool, folders_bound: bool) -> NamespaceReport {
        NamespaceReport {
            created: true,
            user_namespace: true,
            empty_root,
            folders_bound,
            hostname_hidden: true,
            failure: None,
        }
    }

    #[test]
    fn either_wall_is_enough() {
        use ReducedIsolation::Refuse;
        let complete = walls(true, true);
        for (abi, namespaces) in [
            (Some(4), None),
            (Some(11), None),
            (None, Some(&complete)),
            (Some(3), Some(&complete)),
            // Landlock walls the file system, the empty network namespace the network.
            (Some(1), Some(&walls(false, false))),
        ] {
            assert!(
                matches!(decide(abi, namespaces, Refuse), Ok(Isolation::Full)),
                "{abi:?} {namespaces:?}"
            );
        }
    }

    #[test]
    fn an_empty_root_with_unbound_folders_is_not_a_wall() {
        // The folder descriptors still lead into the old tree by `..`.
        let unbound = walls(true, false);
        assert_eq!(unbound.facts(), NamespaceFacts::NetworkOnly);
        assert!(matches!(
            decide(None, Some(&unbound), ReducedIsolation::Refuse),
            Err(Error::InsufficientIsolation {
                landlock_abi: None,
                namespaces: true,
                ..
            })
        ));
        assert!(matches!(
            decide(None, Some(&unbound), ReducedIsolation::Allow),
            Ok(Isolation::Reduced)
        ));
    }

    #[test]
    fn without_a_wall_reduced_isolation_must_be_accepted() {
        use ReducedIsolation::{Allow, Refuse};
        let no_root = walls(false, false);
        let cases: [(Option<u32>, Option<&NamespaceReport>); 4] = [
            (None, None),
            (Some(3), None),
            (None, Some(&no_root)),
            (Some(1), None),
        ];
        for (abi, namespaces) in cases {
            assert!(matches!(
                decide(abi, namespaces, Refuse),
                Err(Error::InsufficientIsolation { landlock_abi, .. }) if landlock_abi == abi
            ));
            assert!(matches!(
                decide(abi, namespaces, Allow),
                Ok(Isolation::Reduced)
            ));
        }
    }

    /// The rule, every case: the file system needs Landlock or the full namespace wall, the
    /// network Landlock ABI 4 or entered namespaces.
    #[test]
    fn the_wall_rule_over_every_fact() {
        use NamespaceFacts::{Full, NetworkOnly, NotEntered, NotUsed};
        for abi in [None, Some(0), Some(1), Some(3), Some(4), Some(6), Some(11)] {
            let landlock = abi.unwrap_or(0);
            for facts in [NotUsed, NotEntered, NetworkOnly, Full] {
                let walls = Walls::from_facts(abi, facts);
                assert_eq!(walls.file_system, landlock >= 1 || facts == Full);
                assert_eq!(
                    walls.network,
                    landlock >= 4 || matches!(facts, NetworkOnly | Full)
                );
                let full = walls.file_system && walls.network;
                assert_eq!(
                    walls.isolation() == Isolation::Full,
                    full,
                    "{abi:?} {facts:?}"
                );
            }
        }
    }

    #[test]
    fn a_report_gives_its_facts() {
        assert_eq!(walls(true, true).facts(), NamespaceFacts::Full);
        assert_eq!(walls(false, false).facts(), NamespaceFacts::NetworkOnly);
        let not_entered = NamespaceReport {
            created: false,
            ..walls(false, false)
        };
        assert_eq!(not_entered.facts(), NamespaceFacts::NotEntered);
    }

    #[test]
    fn the_refusal_says_what_is_missing() {
        let text = decide(Some(3), None, ReducedIsolation::Refuse)
            .unwrap_err()
            .to_string();
        assert!(text.contains("ABI 4"), "{text}");
        assert!(text.contains("ABI 3"), "{text}");
        assert!(text.contains("not in use"), "{text}");
        let failed = NamespaceReport {
            created: true,
            user_namespace: true,
            empty_root: false,
            folders_bound: false,
            hostname_hidden: false,
            failure: Some(crate::NamespaceFailure {
                step: "pivot_root",
                errno: libc::EPERM,
            }),
        };
        let text = decide(None, Some(&failed), ReducedIsolation::Refuse)
            .unwrap_err()
            .to_string();
        assert!(text.contains("pivot_root failed"), "{text}");
    }

    #[test]
    fn a_multithreaded_process_is_refused() {
        // libtest runs this on a thread of its own, so the process has several.
        assert!(matches!(
            confine(&Policy::new()),
            Err(Error::NotSingleThreaded { threads }) if threads >= 2
        ));
    }
}
