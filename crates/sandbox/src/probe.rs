//! What the running kernel offers the sandbox, for Settings → Security in the main process.
//!
//! It is a **forecast**, read from the documented switches before any worker runs, for showing
//! what to expect; it never decides anything. The authoritative answer is what
//! [`confine`](crate::confine) got in a worker (the [`SandboxReport`](crate::SandboxReport):
//! the Landlock ABI enforced and the [`NamespaceReport`](crate::NamespaceReport), which tries and
//! records what failed), and the main process applies the isolation rule to those facts with
//! [`Walls::from_facts`](crate::Walls::from_facts).

use std::path::Path;

use crate::ruleset;

/// Whether unprivileged user namespaces look available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserNamespaceSupport {
    /// No switch forbids them; [`confine`](crate::confine) will try.
    Available,
    /// my-cm runs inside Flatpak, whose own sandbox forbids creating user namespaces.
    InsideFlatpak,
    /// `user.max_user_namespaces` is 0.
    DisabledBySysctl,
    /// `kernel.unprivileged_userns_clone` is 0 (Debian's and older Ubuntu's switch).
    DisabledForUsers,
    /// `kernel.apparmor_restrict_unprivileged_userns` is 1 (Ubuntu 23.10 and later): a namespace
    /// can be created but nothing can be mounted in it, so a worker's root cannot be emptied.
    RestrictedByAppArmor,
}

/// What the running kernel offers the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KernelSupport {
    /// The Landlock ABI, or `None` without Landlock.
    pub landlock_abi: Option<u32>,
    /// Unprivileged user namespaces.
    pub user_namespaces: UserNamespaceSupport,
}

impl KernelSupport {
    /// Whether a worker can be fully isolated: Landlock ABI 4 or user namespaces.
    pub fn full_isolation_possible(&self) -> bool {
        self.landlock_abi
            .is_some_and(|abi| abi >= crate::MIN_LANDLOCK_ABI)
            || self.user_namespaces == UserNamespaceSupport::Available
    }
}

fn read_number(path: &str) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn user_namespaces(
    flatpak: bool,
    max_user_namespaces: Option<u64>,
    unprivileged_userns_clone: Option<u64>,
    apparmor_restrict: Option<u64>,
) -> UserNamespaceSupport {
    if flatpak {
        UserNamespaceSupport::InsideFlatpak
    } else if max_user_namespaces == Some(0) {
        UserNamespaceSupport::DisabledBySysctl
    } else if unprivileged_userns_clone == Some(0) {
        UserNamespaceSupport::DisabledForUsers
    } else if apparmor_restrict == Some(1) {
        UserNamespaceSupport::RestrictedByAppArmor
    } else {
        UserNamespaceSupport::Available
    }
}

/// Forecasts what the kernel offers (module documentation: a worker's report is the
/// authoritative answer). It reads three small files under `/proc/sys`; call it from a blocking
/// context (`spawn_blocking`), not on an async runtime thread.
pub fn probe() -> KernelSupport {
    KernelSupport {
        landlock_abi: ruleset::kernel_abi(),
        user_namespaces: user_namespaces(
            Path::new("/.flatpak-info").exists(),
            read_number("/proc/sys/user/max_user_namespaces"),
            read_number("/proc/sys/kernel/unprivileged_userns_clone"),
            read_number("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_switch_is_recognised() {
        use UserNamespaceSupport as U;
        assert_eq!(user_namespaces(false, Some(1000), None, None), U::Available);
        assert_eq!(user_namespaces(false, None, None, None), U::Available);
        assert_eq!(
            user_namespaces(true, Some(1000), None, None),
            U::InsideFlatpak
        );
        assert_eq!(
            user_namespaces(false, Some(0), None, None),
            U::DisabledBySysctl
        );
        assert_eq!(
            user_namespaces(false, Some(10), Some(0), None),
            U::DisabledForUsers
        );
        assert_eq!(
            user_namespaces(false, Some(10), Some(1), Some(1)),
            U::RestrictedByAppArmor
        );
        assert_eq!(
            user_namespaces(false, Some(10), Some(1), Some(0)),
            U::Available
        );
    }

    #[test]
    fn full_isolation_needs_landlock_4_or_user_namespaces() {
        let support = |landlock_abi, user_namespaces| KernelSupport {
            landlock_abi,
            user_namespaces,
        };
        let none = UserNamespaceSupport::DisabledBySysctl;
        let available = UserNamespaceSupport::Available;
        assert!(support(Some(4), none).full_isolation_possible());
        assert!(support(Some(11), none).full_isolation_possible());
        assert!(!support(Some(3), none).full_isolation_possible());
        assert!(!support(None, none).full_isolation_possible());
        assert!(support(None, available).full_isolation_possible());
    }

    #[test]
    fn this_machine_is_probed() {
        // The development machine and CI both have Landlock.
        assert!(probe().landlock_abi.is_some());
    }
}
