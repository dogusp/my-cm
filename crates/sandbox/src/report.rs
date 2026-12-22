//! What [`confine`](crate::confine) enforced, for the session header and Settings → Security.

use crate::policy::SyscallGroup;

/// How strongly a confined process is isolated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// The file system and the network are both walled off, on top of seccomp and hygiene: the
    /// file system by Landlock (any ABI) or by an empty root with the folders bound into it, the
    /// network by Landlock ABI 4 or by an empty network namespace.
    Full,
    /// Seccomp and hygiene only: the policy accepted it on a kernel with neither wall. The
    /// process cannot open sockets or start programs, but the file system is not walled off when
    /// the policy allows a folder (with no folder, seccomp refuses every `open`).
    Reduced,
}

/// What Landlock enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LandlockReport {
    /// The Landlock ABI of the running kernel.
    pub kernel_abi: u32,
    /// The ABI the ruleset was built for: the kernel's, or the newest this build knows if the
    /// kernel is newer.
    pub enforced_abi: u32,
    /// The file system is restricted (ABI 1).
    pub filesystem: bool,
    /// TCP bind and connect are denied (ABI 4).
    pub tcp: bool,
    /// UDP bind and send are denied (ABI 10).
    pub udp: bool,
    /// Abstract Unix sockets and signals are scoped to the sandbox (ABI 6).
    pub scoped: bool,
}

/// One step of the namespace set-up that failed, by the kernel's error number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceFailure {
    /// What was being done.
    pub step: &'static str,
    /// The `errno` the kernel returned.
    pub errno: i32,
}

/// The namespace wall [`confine`](crate::confine) built: new user, mount, IPC, network, UTS and
/// cgroup namespaces, entered by the worker itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NamespaceReport {
    /// The namespaces were entered: the process has no network (an empty network namespace) and
    /// its own abstract Unix socket names and System V IPC.
    pub created: bool,
    /// A new user namespace was entered. True with `created`; true without it when a later step
    /// failed (writing the ID maps, entering the other namespaces): the process then runs on in
    /// that user namespace, with its own IDs only if the maps were written, and holds no
    /// capability outside it.
    pub user_namespace: bool,
    /// The root is an empty read-only file system; the old one is detached.
    pub empty_root: bool,
    /// Every allowed folder is bound into that root, and the folder descriptors refer to the
    /// bound copies, so `..` from a folder stops at the empty root.
    pub folders_bound: bool,
    /// The host name seen by the process is `my-cm`, not the computer's.
    pub hostname_hidden: bool,
    /// The first step that failed, if one did (for example a security module that lets a user
    /// own a namespace but not mount in it).
    pub failure: Option<NamespaceFailure>,
}

impl NamespaceReport {
    /// The namespaces wall off the file system on their own: an empty root with every allowed
    /// folder bound into it.
    pub fn walls_file_system(&self) -> bool {
        self.created && self.empty_root && self.folders_bound
    }

    /// The facts [`Walls::from_facts`] decides on.
    pub fn facts(&self) -> NamespaceFacts {
        if !self.created {
            NamespaceFacts::NotEntered
        } else if self.walls_file_system() {
            NamespaceFacts::Full
        } else {
            NamespaceFacts::NetworkOnly
        }
    }
}

/// What the namespace wall achieved, as far as the isolation rule is concerned. Which step
/// failed and why is in [`NamespaceReport::failure`]; the rule does not depend on it, so these
/// facts are plain values a worker can report to the main process over IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NamespaceFacts {
    /// The policy uses no namespaces.
    NotUsed,
    /// They could not all be entered: no wall.
    NotEntered,
    /// Entered (an empty network namespace walls off the network), but the root could not be
    /// emptied or a folder could not be bound into it: the file system is not walled off.
    NetworkOnly,
    /// Entered, with an empty root holding every allowed folder: both walls.
    Full,
}

/// The two walls a worker needs, and which of them stand. The one rule of the sandbox: the file
/// system is walled off by Landlock (any ABI) or by the namespaces' empty root, and the network
/// by Landlock ABI 4 or by the empty network namespace. [`confine`](crate::confine) applies it to
/// what it built; the main process can apply it to what a worker reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Walls {
    /// The file system is walled off.
    pub file_system: bool,
    /// The network is walled off.
    pub network: bool,
}

impl Walls {
    /// The walls that stand, given the Landlock ABI enforced (`None` without Landlock) and what
    /// the namespaces achieved.
    pub fn from_facts(landlock_abi: Option<u32>, namespaces: NamespaceFacts) -> Self {
        let landlock = landlock_abi.unwrap_or(0);
        Self {
            file_system: landlock >= 1 || namespaces == NamespaceFacts::Full,
            network: landlock >= crate::MIN_LANDLOCK_ABI
                || matches!(
                    namespaces,
                    NamespaceFacts::NetworkOnly | NamespaceFacts::Full
                ),
        }
    }

    /// [`Isolation::Full`] with both walls, [`Isolation::Reduced`] otherwise (which only a
    /// policy that accepts reduced isolation runs with).
    pub fn isolation(self) -> Isolation {
        if self.file_system && self.network {
            Isolation::Full
        } else {
            Isolation::Reduced
        }
    }
}

/// What walls off a name resolver's file system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolverFileWall {
    /// Landlock: only the resolver's files can be read.
    Landlock,
    /// Without Landlock: an empty read-only root holding only the resolver's files, in its own
    /// user and mount namespaces (no network namespace: it must reach the resolvers).
    EmptyRoot,
}

/// What a [name-resolution policy](crate::Policy::for_name_resolution) prepared and enforced. A
/// name resolver always has its file wall; its network is limited only as far as Landlock can.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NameResolutionReport {
    /// The NSS modules of the `hosts:` database that were loaded before confinement.
    pub modules: Vec<String>,
    /// Local resolvers' Unix sockets can be reached (Landlock ABI 9 restricts which); otherwise
    /// Unix sockets are refused and glibc uses DNS through `resolv.conf`.
    pub unix_sockets: bool,
    /// What walls off the file system.
    pub file_wall: ResolverFileWall,
    /// The namespaces of the [`ResolverFileWall::EmptyRoot`] wall (`created` means user, mount,
    /// IPC, UTS and cgroup namespaces: never a network one); `None` with Landlock.
    pub namespaces: Option<NamespaceReport>,
    /// TCP reaches port 53 only (Landlock ABI 4); otherwise any port of any host.
    pub tcp_limited: bool,
    /// UDP reaches ports 53 and 0 only (Landlock ABI 10); otherwise any port of any host.
    pub udp_limited: bool,
}

/// What the seccomp filter allows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SeccompReport {
    /// The groups added to the base allow-list.
    pub groups: Vec<SyscallGroup>,
    /// Every `open` of a path fails with `EACCES` (no folder was allowed).
    pub opens_refused: bool,
}

/// What [`confine`](crate::confine) enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SandboxReport {
    /// The overall verdict.
    pub isolation: Isolation,
    /// Landlock, or `None` on a kernel without it (or when a test skipped it).
    pub landlock: Option<LandlockReport>,
    /// The namespace wall, or `None` when the policy did without it.
    pub namespaces: Option<NamespaceReport>,
    /// The seccomp allow-list.
    pub seccomp: SeccompReport,
    /// The capability bounding set is empty. Clearing it needs `CAP_SETPCAP`, which a worker has
    /// only in its own user namespace; without one, `no_new_privs` and the seccomp ban on
    /// `execve` make the bounding set unreachable anyway.
    pub bounding_set_cleared: bool,
    /// The limit on open descriptors (`RLIMIT_NOFILE`, soft and hard).
    pub max_open_files: u64,
    /// What a name-resolution policy prepared, `None` for other policies.
    pub name_resolution: Option<NameResolutionReport>,
}
