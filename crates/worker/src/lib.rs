//! How the main process starts `my-cm-worker`: the launch contract both sides compile against
//! (ARCHITECTURE sections 2.2 and 2.3).
//!
//! This library owns only the contract, so the main process links none of the worker's code:
//!
//! - the executable's name ([`EXECUTABLE_NAME`]), which the main process looks for next to
//!   itself, never in `PATH`;
//! - the descriptor its channel arrives on ([`CHANNEL_FD`]), for both roles;
//! - the command line ([`Invocation`]): the worker's [`Role`] and whether the user allowed
//!   reduced isolation. Nothing secret ever goes on it (`/proc/<pid>/cmdline` is readable by
//!   the user's other programs), and the worker gets no environment variables;
//! - the exit statuses ([`exit_code`]) the main process classifies;
//! - the numbers that name a failed namespace step in a confinement report
//!   ([`namespace_step`]).
//!
//! The worker itself is the `my-cm-worker` binary of this package: a session worker, or the
//! broker's resolver helper ([`Role::Resolver`]), the portal helper ([`Role::Portal`]) or the
//! vault-client helper ([`Role::VaultClient`]), so a package ships one helper program, not four.
//!
//! # Tests
//!
//! There are no test roles here and none in `my-cm-worker`. Misbehaving workers for the tests are
//! a separate binary of this package, `my-cm-test-worker`, built only with the `test-support`
//! feature (which only this package's own dev-dependencies turn on) and never installed.

use std::ffi::{OsStr, OsString};
use std::os::fd::RawFd;

/// The worker executable's file name.
pub const EXECUTABLE_NAME: &str = "my-cm-worker";

/// The descriptor number of the worker's end of its channel: a `SOCK_SEQPACKET` socket, the IPC
/// channel of a session worker or the resolver helper's request socket. Standard input, output
/// and error are `/dev/null`; 3 is the first free number.
pub const CHANNEL_FD: RawFd = 3;

/// The worker's exit statuses. A worker killed by a signal has none: the main process reads the
/// signal instead (`SIGSYS`: its sandbox stopped it).
pub mod exit_code {
    /// The session ended: the main process asked for it, or closed the channel.
    pub const SUCCESS: u8 = 0;
    /// The command line or the channel descriptor was not what the contract says
    /// (`EX_USAGE` of `sysexits.h`). The worker exits with it before it speaks on the channel.
    pub const USAGE: u8 = 64;
    /// The worker reported a fatal error on its channel, or could not
    /// (`EX_SOFTWARE` of `sysexits.h`).
    pub const FATAL: u8 = 70;
    /// The worker panicked; it reported where on its channel if it could. 101 is the status Rust
    /// gives a panicking program.
    pub const PANIC: u8 = 101;
}

/// The numbers that name the namespace set-up step that failed, in a confinement report
/// (`my_cm_ipc::NamespaceStatus`), so that no text crosses the channel.
///
/// The table is the sandbox's own list, [`my_cm_sandbox::NAMESPACE_STEPS`] (a sandbox test keeps
/// it equal to the steps it can fail at); a step's code is its position there, from 1. The
/// worker and the main process are one build of one package, so they share the list. 0 is a
/// step the list does not hold, shown as "another step".
pub mod namespace_step {
    use my_cm_sandbox::NAMESPACE_STEPS as STEPS;

    /// The code of a step, 0 if the table does not know it.
    pub fn code(step: &str) -> u8 {
        STEPS
            .iter()
            .position(|known| *known == step)
            .and_then(|index| u8::try_from(index + 1).ok())
            .unwrap_or(0)
    }

    /// The name of a step, for Show log.
    pub fn name(code: u8) -> &'static str {
        usize::from(code)
            .checked_sub(1)
            .and_then(|index| STEPS.get(index))
            .copied()
            .unwrap_or("another step")
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn every_step_has_one_code_and_back() {
            for (index, step) in STEPS.iter().enumerate() {
                let code = code(step);
                assert_eq!(usize::from(code), index + 1);
                assert_eq!(name(code), *step);
            }
            // Every code fits in the report's byte.
            assert!(STEPS.len() < usize::from(u8::MAX));
            assert_eq!(code("something new"), 0);
            assert_eq!(name(0), "another step");
            assert_eq!(name(u8::MAX), "another step");
        }
    }
}

/// The command-line word for [`Role::Session`].
const SESSION: &str = "session";
/// The command-line word for [`Role::Resolver`].
const RESOLVER: &str = "resolver";
/// The command-line word for [`Role::Portal`].
const PORTAL: &str = "portal";
/// The command-line word for [`Role::VaultClient`].
const VAULT_CLIENT: &str = "vault-client";
/// The command-line flag that accepts reduced isolation.
const ALLOW_REDUCED: &str = "--allow-reduced-isolation";

/// What a worker process is started to do: the first argument after `argv[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// A session worker: one remote session (SSH, RDP, VNC from M3 on). Until a protocol
    /// arrives it serves the session's lifecycle only: it confines itself, reports, answers
    /// liveness checks and ends when asked or when the channel closes.
    Session,
    /// The broker's resolver helper (`my_cm_broker::run_resolver_helper`): one `getaddrinfo`
    /// lookup outside the main process, answered in its own wire format on [`CHANNEL_FD`]. It
    /// takes no flags.
    Resolver,
    /// The portal helper (`my_cm_platform::portal::run_portal_helper`, ARCHITECTURE 6): the
    /// long-lived process that makes my-cm's portal calls, because the portal refuses a caller
    /// that is not dumpable and the main process is not. It stays dumpable (with no core dumps)
    /// and holds no secret; it gets the session bus address on its channel, not on the command
    /// line. It takes no flags.
    Portal,
    /// The vault-client helper (ARCHITECTURE 4.5): one request to a HashiCorp Vault or OpenBao
    /// server (a KV read, an SSH certificate, a sign-in, a token's renewal or revocation) on a
    /// socket the broker connected, with the token handed over in a sealed `memfd`, answered in
    /// `my_cm_ipc::vault`'s messages on [`CHANNEL_FD`]. It parses what the server sends, so it
    /// is confined as a session worker is, without files; it takes
    /// `--allow-reduced-isolation` as a session does, by the user's same choice.
    VaultClient,
}

impl Role {
    /// The role an argument names, if any.
    pub fn from_arg(arg: &OsStr) -> Option<Self> {
        if arg == SESSION {
            Some(Self::Session)
        } else if arg == RESOLVER {
            Some(Self::Resolver)
        } else if arg == PORTAL {
            Some(Self::Portal)
        } else if arg == VAULT_CLIENT {
            Some(Self::VaultClient)
        } else {
            None
        }
    }

    /// The argument that names this role.
    pub fn as_arg(self) -> &'static str {
        match self {
            Self::Session => SESSION,
            Self::Resolver => RESOLVER,
            Self::Portal => PORTAL,
            Self::VaultClient => VAULT_CLIENT,
        }
    }
}

/// A worker's command line, after `argv[0]`: `session [--allow-reduced-isolation]`, `resolver`,
/// `portal` or `vault-client [--allow-reduced-isolation]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Invocation {
    /// What the worker does.
    pub role: Role,
    /// Whether the worker may run with a wall missing: only when the user allowed reduced
    /// isolation (ARCHITECTURE 2.2). Always false for the resolver and the portal helper.
    pub allow_reduced_isolation: bool,
}

/// Why a command line is not a worker's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum UsageError {
    /// No role was given.
    #[error("no worker role was given")]
    MissingRole,
    /// The first argument names no role this build knows.
    #[error("unknown worker role")]
    UnknownRole,
    /// An argument after the role is not one this build knows, is repeated, or does not apply
    /// to the role.
    #[error("unknown or repeated worker argument")]
    UnknownArgument,
}

impl Invocation {
    /// A session worker that refuses reduced isolation.
    pub fn session() -> Self {
        Self {
            role: Role::Session,
            allow_reduced_isolation: false,
        }
    }

    /// The resolver helper.
    pub fn resolver() -> Self {
        Self {
            role: Role::Resolver,
            allow_reduced_isolation: false,
        }
    }

    /// The portal helper.
    pub fn portal() -> Self {
        Self {
            role: Role::Portal,
            allow_reduced_isolation: false,
        }
    }

    /// The vault-client helper, refusing reduced isolation unless `allow_reduced_isolation`
    /// (the user's choice for sessions).
    pub fn vault_client(allow_reduced_isolation: bool) -> Self {
        Self {
            role: Role::VaultClient,
            allow_reduced_isolation,
        }
    }

    /// Whether the role takes `--allow-reduced-isolation`.
    fn takes_reduced_isolation(role: Role) -> bool {
        matches!(role, Role::Session | Role::VaultClient)
    }

    /// The arguments to start the worker with, after `argv[0]`.
    pub fn to_args(&self) -> Vec<&'static str> {
        let mut args = vec![self.role.as_arg()];
        if self.allow_reduced_isolation && Self::takes_reduced_isolation(self.role) {
            args.push(ALLOW_REDUCED);
        }
        args
    }

    /// Reads a worker's arguments, after `argv[0]`: the role from the first, then its flags.
    /// Strict: anything unknown, repeated or not meant for the role is refused, so a main process
    /// and a worker of different builds fail clearly.
    pub fn parse<I>(args: I) -> Result<Self, UsageError>
    where
        I: IntoIterator,
        I::Item: Into<OsString>,
    {
        let mut args = args.into_iter().map(Into::into);
        let first = args.next().ok_or(UsageError::MissingRole)?;
        let role = Role::from_arg(&first).ok_or(UsageError::UnknownRole)?;
        let mut allow_reduced_isolation = false;
        for arg in args {
            if Self::takes_reduced_isolation(role)
                && arg == ALLOW_REDUCED
                && !allow_reduced_isolation
            {
                allow_reduced_isolation = true;
            } else {
                return Err(UsageError::UnknownArgument);
            }
        }
        Ok(Self {
            role,
            allow_reduced_isolation,
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn every_invocation_round_trips() {
        let all = [
            Invocation::session(),
            Invocation {
                allow_reduced_isolation: true,
                ..Invocation::session()
            },
            Invocation::resolver(),
            Invocation::portal(),
            Invocation::vault_client(false),
            Invocation::vault_client(true),
        ];
        for invocation in all {
            assert_eq!(Invocation::parse(invocation.to_args()), Ok(invocation));
        }
    }

    #[test]
    fn the_command_lines_are_stable() {
        assert_eq!(Invocation::session().to_args(), vec!["session"]);
        assert_eq!(Invocation::resolver().to_args(), vec!["resolver"]);
        assert_eq!(Invocation::portal().to_args(), vec!["portal"]);
        assert_eq!(
            Invocation::vault_client(false).to_args(),
            vec!["vault-client"]
        );
        assert_eq!(
            Invocation::vault_client(true).to_args(),
            vec!["vault-client", "--allow-reduced-isolation"]
        );
        let reduced = Invocation {
            allow_reduced_isolation: true,
            ..Invocation::session()
        };
        assert_eq!(
            reduced.to_args(),
            vec!["session", "--allow-reduced-isolation"]
        );
        // The flag is never written for the resolver.
        let resolver = Invocation {
            allow_reduced_isolation: true,
            ..Invocation::resolver()
        };
        assert_eq!(resolver.to_args(), vec!["resolver"]);
    }

    #[test]
    fn bad_command_lines_are_refused() {
        let none: [&str; 0] = [];
        assert_eq!(Invocation::parse(none), Err(UsageError::MissingRole));
        for role in ["helper", "test", "--allow-reduced-isolation", ""] {
            assert_eq!(Invocation::parse([role]), Err(UsageError::UnknownRole));
        }
        for args in [
            &[
                "session",
                "--allow-reduced-isolation",
                "--allow-reduced-isolation",
            ][..],
            &["session", "extra"],
            &["resolver", "--allow-reduced-isolation"],
            &["resolver", "session"],
            &["portal", "--allow-reduced-isolation"],
            &["portal", "unix:path=/run/user/1000/bus"],
            &["vault-client", "https://vault.example"],
            &[
                "vault-client",
                "--allow-reduced-isolation",
                "--allow-reduced-isolation",
            ],
        ] {
            assert_eq!(
                Invocation::parse(args.iter().copied()),
                Err(UsageError::UnknownArgument)
            );
        }
    }

    proptest! {
        #[test]
        fn arbitrary_command_lines_never_panic_and_round_trip_when_accepted(
            args in proptest::collection::vec(
                prop_oneof![
                    Just("session".to_owned()),
                    Just("resolver".to_owned()),
                    Just("portal".to_owned()),
                    Just("vault-client".to_owned()),
                    Just("--allow-reduced-isolation".to_owned()),
                    ".{0,12}",
                ],
                0..5,
            )
        ) {
            if let Ok(invocation) = Invocation::parse(args.iter().map(OsString::from)) {
                prop_assert_eq!(Invocation::parse(invocation.to_args()), Ok(invocation));
                prop_assert_eq!(Role::from_arg(OsStr::new(&args[0])), Some(invocation.role));
            }
        }
    }
}
