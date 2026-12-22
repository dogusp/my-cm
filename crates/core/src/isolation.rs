//! A session's isolation, worked out from the facts its worker reported before it read anything
//! from a server.
//!
//! The rule is the sandbox's own, [`Walls::from_facts`], applied to the facts the worker reported
//! (ARCHITECTURE 2.2): a worker is fully isolated when two walls stand, on top of seccomp and
//! process hygiene:
//!
//! - the **file system** wall: Landlock (any ABI), or the namespace wall's empty read-only root;
//! - the **network** wall: Landlock ABI 4 or newer (TCP), or the worker's own empty network
//!   namespace.
//!
//! With a wall missing, isolation is reduced, and such a session starts only if the user allowed
//! reduced isolation; its header then says which wall is missing and why. A report without
//! seccomp is never accepted: `confine` cannot succeed without installing it, so such a report is
//! not a worker's.

use std::fmt;

use my_cm_ipc::{LandlockStatus, NamespaceStatus, SandboxReport};
use my_cm_sandbox::{MIN_LANDLOCK_ABI, NamespaceFacts, Walls};
use my_cm_worker::namespace_step;

/// How strongly a session is isolated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationLevel {
    /// Both walls stand.
    Full,
    /// A wall is missing; allowed by the user.
    Reduced,
}

/// A wall a session's worker runs without, with the facts that say why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationGap {
    /// The worker can reach the file system: no Landlock, and no empty root.
    NoFileSystemWall {
        /// Landlock's state.
        landlock: LandlockStatus,
        /// The namespaces' state.
        namespaces: NamespaceStatus,
    },
    /// The worker can reach the network: Landlock older than ABI 4 (or none), and no network
    /// namespace of its own.
    NoNetworkWall {
        /// Landlock's state.
        landlock: LandlockStatus,
        /// The namespaces' state.
        namespaces: NamespaceStatus,
    },
}

fn landlock_text(landlock: LandlockStatus) -> String {
    match landlock {
        LandlockStatus::NotEnforced => "the kernel has no Landlock".to_owned(),
        LandlockStatus::Enforced { abi } => format!("Landlock is at ABI {abi}"),
    }
}

fn namespaces_text(namespaces: NamespaceStatus) -> String {
    match namespaces {
        NamespaceStatus::NotUsed => "namespaces are not used".to_owned(),
        NamespaceStatus::NotEntered { step, errno } => format!(
            "user namespaces are not available ({} failed with error {errno})",
            namespace_step::name(step)
        ),
        NamespaceStatus::NetworkOnly { step, errno } => format!(
            "the empty root could not be made ({} failed with error {errno})",
            namespace_step::name(step)
        ),
        NamespaceStatus::Full => "the namespaces are complete".to_owned(),
    }
}

impl fmt::Display for IsolationGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFileSystemWall {
                landlock,
                namespaces,
            } => write!(
                f,
                "the file system is not walled off: {}, and {}",
                landlock_text(*landlock),
                namespaces_text(*namespaces)
            ),
            Self::NoNetworkWall {
                landlock,
                namespaces,
            } => write!(
                f,
                "the network is not walled off: {} (ABI {MIN_LANDLOCK_ABI} is needed), and {}",
                landlock_text(*landlock),
                namespaces_text(*namespaces)
            ),
        }
    }
}

/// A session's isolation, read from its worker's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Isolation {
    landlock: LandlockStatus,
    namespaces: NamespaceStatus,
    file_system: bool,
    network: bool,
}

impl Isolation {
    /// Works the walls out from a worker's report; `None` if it claims no seccomp filter (never
    /// a real worker's).
    pub(crate) fn from_report(report: &SandboxReport) -> Option<Self> {
        if !report.seccomp {
            return None;
        }
        let landlock_abi = match report.landlock {
            LandlockStatus::Enforced { abi } => Some(u32::from(abi)),
            LandlockStatus::NotEnforced => None,
        };
        let facts = match report.namespaces {
            NamespaceStatus::NotUsed => NamespaceFacts::NotUsed,
            NamespaceStatus::NotEntered { .. } => NamespaceFacts::NotEntered,
            NamespaceStatus::NetworkOnly { .. } => NamespaceFacts::NetworkOnly,
            NamespaceStatus::Full => NamespaceFacts::Full,
        };
        let walls = Walls::from_facts(landlock_abi, facts);
        Some(Self {
            landlock: report.landlock,
            namespaces: report.namespaces,
            file_system: walls.file_system,
            network: walls.network,
        })
    }

    /// Full or reduced.
    pub fn level(&self) -> IsolationLevel {
        if self.file_system && self.network {
            IsolationLevel::Full
        } else {
            IsolationLevel::Reduced
        }
    }

    /// Landlock's state in the worker.
    pub fn landlock(&self) -> LandlockStatus {
        self.landlock
    }

    /// The worker's namespaces.
    pub fn namespaces(&self) -> NamespaceStatus {
        self.namespaces
    }

    /// The walls that are missing, each with its reason; empty when isolation is full.
    pub fn gaps(&self) -> Vec<IsolationGap> {
        let mut gaps = Vec::new();
        if !self.file_system {
            gaps.push(IsolationGap::NoFileSystemWall {
                landlock: self.landlock,
                namespaces: self.namespaces,
            });
        }
        if !self.network {
            gaps.push(IsolationGap::NoNetworkWall {
                landlock: self.landlock,
                namespaces: self.namespaces,
            });
        }
        gaps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a worker reports where user namespaces are not available: its map writer could not
    /// enter one (EPERM). The step's code comes from the shared table, so a new step cannot
    /// make this test describe another failure.
    fn no_userns() -> NamespaceStatus {
        NamespaceStatus::NotEntered {
            step: namespace_step::code("the map writer entering a new user namespace"),
            errno: 1,
        }
    }
    const NO_ROOT: NamespaceStatus = NamespaceStatus::NetworkOnly { step: 18, errno: 1 };

    fn isolation(
        landlock: Option<u8>,
        seccomp: bool,
        namespaces: NamespaceStatus,
    ) -> Option<Isolation> {
        Isolation::from_report(&SandboxReport {
            landlock: landlock.map_or(LandlockStatus::NotEnforced, |abi| {
                LandlockStatus::Enforced { abi }
            }),
            seccomp,
            namespaces,
        })
    }

    fn level_and_gaps(isolation: Option<Isolation>) -> Option<(IsolationLevel, usize, usize)> {
        isolation.map(|i| {
            let gaps = i.gaps();
            let fs = gaps
                .iter()
                .filter(|g| matches!(g, IsolationGap::NoFileSystemWall { .. }))
                .count();
            (i.level(), fs, gaps.len() - fs)
        })
    }

    #[test]
    fn the_walls_follow_the_sandbox_rule() {
        use IsolationLevel::{Full, Reduced};
        let cases = [
            // (landlock, namespaces) → (level, file-system gaps, network gaps)
            (Some(6), NamespaceStatus::Full, (Full, 0, 0)),
            (Some(4), NamespaceStatus::NotUsed, (Full, 0, 0)),
            (Some(4), no_userns(), (Full, 0, 0)),
            (None, NamespaceStatus::Full, (Full, 0, 0)),
            // Landlock 1 to 3 walls off files; namespaces entered wall off the network.
            (Some(3), NO_ROOT, (Full, 0, 0)),
            (Some(3), NamespaceStatus::Full, (Full, 0, 0)),
            (Some(3), no_userns(), (Reduced, 0, 1)),
            (None, NO_ROOT, (Reduced, 1, 0)),
            (None, no_userns(), (Reduced, 1, 1)),
            (None, NamespaceStatus::NotUsed, (Reduced, 1, 1)),
        ];
        for (landlock, namespaces, expected) in cases {
            assert_eq!(
                level_and_gaps(isolation(landlock, true, namespaces)),
                Some(expected),
                "{landlock:?} {namespaces:?}"
            );
        }
    }

    #[test]
    fn a_report_without_seccomp_is_refused() {
        assert_eq!(isolation(Some(6), false, NamespaceStatus::Full), None);
    }

    #[test]
    fn gaps_say_which_wall_and_why() {
        let gaps = isolation(None, true, no_userns())
            .map(|i| i.gaps())
            .unwrap_or_default();
        let texts: Vec<String> = gaps.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            vec![
                "the file system is not walled off: the kernel has no Landlock, and user \
                 namespaces are not available (the map writer entering a new user namespace \
                 failed with error 1)"
                    .to_owned(),
                "the network is not walled off: the kernel has no Landlock (ABI 4 is needed), \
                 and user namespaces are not available (the map writer entering a new user \
                 namespace failed with error 1)"
                    .to_owned(),
            ]
        );
    }
}
