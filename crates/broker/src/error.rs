//! What can go wrong when the broker connects, typed so the interface can say what happened and
//! what to do (DESIGN, the "unreachable" screen): which addresses were tried, what each one
//! answered, and how long it waited.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use rustix::io::Errno;
use thiserror::Error;

use crate::target::{HostName, InterfaceName, Target};

/// An IP address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// IPv4 (`A` records).
    Ipv4,
    /// IPv6 (`AAAA` records).
    Ipv6,
}

impl Family {
    /// The family of `addr`.
    pub fn of(addr: &SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(_) => Family::Ipv4,
            SocketAddr::V6(_) => Family::Ipv6,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Family::Ipv4 => "IPv4",
            Family::Ipv6 => "IPv6",
        })
    }
}

/// Why the system resolver could not answer (other than "no such name", which is
/// [`ConnectError::NameNotFound`]). From `getaddrinfo(3)`'s `EAI_*` codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ResolveFailure {
    /// `EAI_AGAIN`: the name server could not be reached or answered with a temporary failure;
    /// trying again later may work.
    #[error("the name server could not be reached or had a temporary failure")]
    Temporary,
    /// `EAI_FAIL`: the name server answered with a permanent failure.
    #[error("the name server failed to answer")]
    ServerFailed,
    /// `EAI_MEMORY`: the resolver ran out of memory.
    #[error("the system resolver ran out of memory")]
    OutOfMemory,
    /// `EAI_SYSTEM`: a system call inside the resolver failed with this `errno`.
    #[error("the system resolver failed: {}", io::Error::from_raw_os_error(*.errno))]
    System {
        /// The `errno`.
        errno: i32,
    },
    /// Another `EAI_*` code.
    #[error("the system resolver failed with code {code}")]
    Other {
        /// The `getaddrinfo` return value.
        code: i32,
    },
    /// The lookup was interrupted (the runtime is shutting down).
    #[error("the lookup was interrupted")]
    Interrupted,
    /// The resolver helper process could not be started.
    #[error("the name resolver process could not be started")]
    HelperUnavailable,
    /// The resolver helper process ended without an answer (it crashed, or its sandbox stopped
    /// it).
    #[error("the name resolver process stopped without an answer")]
    HelperFailed,
    /// The resolver helper process answered with something that is not a valid answer.
    #[error("the name resolver process gave an invalid answer")]
    HelperInvalidAnswer,
}

/// What one connection attempt to one address ended with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AttemptFailure {
    /// `ECONNREFUSED`: the host answered, but nothing listens on that port (or a firewall
    /// rejected the connection with a reset).
    #[error("refused")]
    Refused,
    /// No answer within the attempt's time, or `ETIMEDOUT` from the kernel.
    #[error("timed out")]
    TimedOut,
    /// `ENETUNREACH`: this computer has no route to that network.
    #[error("no route to the network")]
    NetworkUnreachable,
    /// `EHOSTUNREACH` or `EHOSTDOWN`: a router or this computer said the host cannot be reached.
    #[error("no route to the host")]
    HostUnreachable,
    /// `EACCES` or `EPERM`: a local firewall or security policy did not allow the connection.
    #[error("blocked by a firewall or policy on this computer")]
    Blocked,
    /// `EINVAL` for a link-local IPv6 address without a zone (a name resolved to one): it names
    /// no interface to leave by.
    #[error("a link-local address without its network interface")]
    MissingZone,
    /// `EADDRNOTAVAIL`: this computer has no address that can reach it.
    #[error("no local address can reach it")]
    NoLocalAddress,
    /// `EAFNOSUPPORT`: the address family is turned off on this computer (IPv6 disabled).
    #[error("{0} is not available on this computer")]
    FamilyUnavailable(Family),
    /// `ECONNRESET`: the connection was reset while it was being set up.
    #[error("reset while connecting")]
    Reset,
    /// `EMFILE`, `ENFILE`, `ENOBUFS` or `ENOMEM`: this computer ran out of sockets or memory.
    #[error("out of resources on this computer")]
    LocalResources,
    /// The name resolved to an address that is not a single host (`0.0.0.0`, multicast,
    /// broadcast), as DNS blockers answer for names they block. Not tried.
    #[error("not the address of a single host, not tried")]
    NotAHostAddress,
    /// Any other `errno`.
    #[error("{}", io::Error::from_raw_os_error(*.errno))]
    Other {
        /// The `errno`.
        errno: i32,
    },
}

impl AttemptFailure {
    /// Classifies an error from creating, connecting or setting up a socket for `addr`.
    pub(crate) fn from_io(error: &io::Error, addr: &SocketAddr) -> Self {
        let family = Family::of(addr);
        let Some(errno) = error.raw_os_error() else {
            return if error.kind() == io::ErrorKind::TimedOut {
                AttemptFailure::TimedOut
            } else {
                AttemptFailure::Other {
                    errno: Errno::IO.raw_os_error(),
                }
            };
        };
        match Errno::from_raw_os_error(errno) {
            Errno::CONNREFUSED => AttemptFailure::Refused,
            Errno::TIMEDOUT => AttemptFailure::TimedOut,
            Errno::NETUNREACH => AttemptFailure::NetworkUnreachable,
            Errno::HOSTUNREACH | Errno::HOSTDOWN => AttemptFailure::HostUnreachable,
            Errno::ACCESS | Errno::PERM => AttemptFailure::Blocked,
            Errno::ADDRNOTAVAIL => AttemptFailure::NoLocalAddress,
            Errno::AFNOSUPPORT => AttemptFailure::FamilyUnavailable(family),
            Errno::CONNRESET => AttemptFailure::Reset,
            Errno::INVAL
                if matches!(addr, SocketAddr::V6(v6)
                    if v6.ip().is_unicast_link_local() && v6.scope_id() == 0) =>
            {
                AttemptFailure::MissingZone
            }
            Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM => {
                AttemptFailure::LocalResources
            }
            _ => AttemptFailure::Other { errno },
        }
    }
}

/// One address that was tried (or skipped) and what came of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedAttempt {
    /// The address and port.
    pub address: SocketAddr,
    /// What it ended with.
    pub failure: AttemptFailure,
    /// When the attempt started, counted from the start of the connect.
    pub started_after: Duration,
    /// How long it ran until it failed.
    pub lasted: Duration,
}

/// Why connecting stopped without a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GaveUp {
    /// Every address was tried and every attempt failed.
    AllFailed,
    /// The connect timeout ([`crate::Timeouts::connect`]) ended while attempts were still running
    /// or addresses were still waiting their turn.
    TimedOut,
}

/// The connection could not be made: the facts of the DESIGN's "unreachable" screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreachable {
    /// What was asked for.
    pub target: Target,
    /// Every address tried, in the order the attempts started, with its outcome; addresses the
    /// name resolved to that are not a host ([`AttemptFailure::NotAHostAddress`]) are listed too.
    pub attempts: Vec<FailedAttempt>,
    /// Addresses the name resolved to that were never tried because time ran out.
    pub not_tried: Vec<SocketAddr>,
    /// Lookups that failed while the other family's addresses were tried: why fewer addresses
    /// than expected may have been tried.
    pub lookup_failures: Vec<(Family, ResolveFailure)>,
    /// Why it stopped.
    pub gave_up: GaveUp,
    /// The time from the start of the connect (name resolution included) to giving up.
    pub elapsed: Duration,
}

impl Unreachable {
    /// The addresses really tried: every attempt but the skipped ones
    /// ([`AttemptFailure::NotAHostAddress`]).
    pub fn tried(&self) -> impl Iterator<Item = &FailedAttempt> {
        self.attempts
            .iter()
            .filter(|a| a.failure != AttemptFailure::NotAHostAddress)
    }

    /// How many addresses were skipped as not a single host.
    pub fn skipped(&self) -> usize {
        self.attempts.len() - self.tried().count()
    }

    /// Whether every address tried ended the same way (for a headline such as "refused"), and
    /// how; [`AttemptFailure::NotAHostAddress`] when nothing was tried because every address
    /// was skipped.
    pub fn common_failure(&self) -> Option<AttemptFailure> {
        let mut tried = self.tried().peekable();
        let Some(first) = tried.peek().map(|a| a.failure) else {
            return (!self.attempts.is_empty()).then_some(AttemptFailure::NotAHostAddress);
        };
        tried.all(|a| a.failure == first).then_some(first)
    }
}

/// Writes `; the IPv6 lookup failed: …` for each failed lookup.
struct LookupFailures<'a>(&'a [(Family, ResolveFailure)]);

impl fmt::Display for LookupFailures<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (family, failure) in self.0 {
            write!(f, "; the {family} lookup failed: {failure}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Unreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tried = self.tried().count();
        write!(f, "could not reach {}: ", self.target)?;
        match (self.gave_up, self.common_failure()) {
            (GaveUp::TimedOut, _) => write!(
                f,
                "nothing answered within {:.1} s",
                self.elapsed.as_secs_f64()
            )?,
            (GaveUp::AllFailed, Some(failure)) => write!(f, "{failure}")?,
            (GaveUp::AllFailed, None) => f.write_str("every address failed")?,
        }
        write!(f, " ({tried} address")?;
        if tried != 1 {
            f.write_str("es")?;
        }
        f.write_str(" tried")?;
        let skipped = self.skipped();
        if skipped > 0 {
            write!(f, ", {skipped} skipped as not a host address")?;
        }
        if !self.not_tried.is_empty() {
            write!(f, ", {} not tried", self.not_tried.len())?;
        }
        f.write_str(")")?;
        LookupFailures(&self.lookup_failures).fmt(f)
    }
}

/// Why [`crate::Broker::open`] returned no connection.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectError {
    /// The resolver says the name does not exist (`EAI_NONAME`, `EAI_NODATA`) for both address
    /// families.
    #[error("{host} was not found")]
    NameNotFound {
        /// The name.
        host: HostName,
        /// How long the lookup took.
        elapsed: Duration,
    },
    /// The resolver could not answer.
    #[error("could not look up {host}: {failure}")]
    ResolverFailed {
        /// The name.
        host: HostName,
        /// What went wrong.
        failure: ResolveFailure,
        /// How long the lookup took.
        elapsed: Duration,
    },
    /// No address came back within [`crate::Timeouts::resolve`].
    #[error(
        "looking up {host} took longer than {:.1} s{}",
        .waited.as_secs_f64(),
        LookupFailures(.lookup_failures)
    )]
    ResolveTimedOut {
        /// The name.
        host: HostName,
        /// How long it waited.
        waited: Duration,
        /// The lookup of the other family, when it failed rather than timed out (the IPv6 lookup
        /// failed, the IPv4 one never answered).
        lookup_failures: Vec<(Family, ResolveFailure)>,
    },
    /// The zone of an IPv6 literal names an interface this computer does not have.
    #[error("this computer has no network interface named {name}")]
    UnknownInterface {
        /// The interface name.
        name: InterfaceName,
    },
    /// The interface named by an IPv6 zone could not be looked up.
    #[error("could not look up the network interface {name}: {}", io::Error::from_raw_os_error(*.errno))]
    InterfaceLookupFailed {
        /// The interface name.
        name: InterfaceName,
        /// The `errno`.
        errno: i32,
    },
    /// Addresses were found but none could be connected to (boxed: it carries every attempt).
    #[error("{0}")]
    Unreachable(Box<Unreachable>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Target;

    fn io(errno: Errno) -> io::Error {
        io::Error::from_raw_os_error(errno.raw_os_error())
    }

    #[test]
    fn errno_classification() {
        let v6: SocketAddr = "[2001:db8::1]:22".parse().unwrap();
        let f = |e| AttemptFailure::from_io(&io(e), &v6);
        assert_eq!(f(Errno::CONNREFUSED), AttemptFailure::Refused);
        assert_eq!(f(Errno::TIMEDOUT), AttemptFailure::TimedOut);
        assert_eq!(f(Errno::NETUNREACH), AttemptFailure::NetworkUnreachable);
        assert_eq!(f(Errno::HOSTUNREACH), AttemptFailure::HostUnreachable);
        assert_eq!(f(Errno::HOSTDOWN), AttemptFailure::HostUnreachable);
        assert_eq!(f(Errno::PERM), AttemptFailure::Blocked);
        assert_eq!(f(Errno::ACCESS), AttemptFailure::Blocked);
        assert_eq!(f(Errno::ADDRNOTAVAIL), AttemptFailure::NoLocalAddress);
        assert_eq!(
            f(Errno::AFNOSUPPORT),
            AttemptFailure::FamilyUnavailable(Family::Ipv6)
        );
        assert_eq!(f(Errno::CONNRESET), AttemptFailure::Reset);
        assert_eq!(f(Errno::MFILE), AttemptFailure::LocalResources);
        assert_eq!(
            f(Errno::PROTO),
            AttemptFailure::Other {
                errno: Errno::PROTO.raw_os_error()
            }
        );
        let v4: SocketAddr = "192.0.2.1:22".parse().unwrap();
        assert_eq!(
            AttemptFailure::from_io(&io::ErrorKind::TimedOut.into(), &v4),
            AttemptFailure::TimedOut
        );
        // EINVAL means a missing zone only for a link-local address without one.
        let ll: SocketAddr = "[fe80::1]:22".parse().unwrap();
        assert_eq!(
            AttemptFailure::from_io(&io(Errno::INVAL), &ll),
            AttemptFailure::MissingZone
        );
        assert_eq!(
            AttemptFailure::from_io(&io(Errno::INVAL), &v4),
            AttemptFailure::Other {
                errno: Errno::INVAL.raw_os_error()
            }
        );
    }

    #[test]
    fn unreachable_reads_as_a_sentence() {
        let target = Target::parse("host.example", 3389).unwrap();
        let attempt = |addr: &str, failure| FailedAttempt {
            address: addr.parse().unwrap(),
            failure,
            started_after: Duration::ZERO,
            lasted: Duration::from_secs(15),
        };
        let timed_out = Unreachable {
            target: target.clone(),
            attempts: vec![attempt("192.0.2.60:3389", AttemptFailure::TimedOut)],
            not_tried: vec![],
            lookup_failures: vec![],
            gave_up: GaveUp::TimedOut,
            elapsed: Duration::from_secs(15),
        };
        assert_eq!(
            timed_out.to_string(),
            "could not reach host.example:3389: nothing answered within 15.0 s (1 address tried)"
        );
        let refused = Unreachable {
            target,
            attempts: vec![
                attempt("[2001:db8::1]:3389", AttemptFailure::Refused),
                attempt("192.0.2.60:3389", AttemptFailure::Refused),
            ],
            not_tried: vec!["192.0.2.61:3389".parse().unwrap()],
            lookup_failures: vec![],
            gave_up: GaveUp::AllFailed,
            elapsed: Duration::from_millis(3),
        };
        assert_eq!(refused.common_failure(), Some(AttemptFailure::Refused));
        assert_eq!(
            refused.to_string(),
            "could not reach host.example:3389: refused (2 addresses tried, 1 not tried)"
        );

        // A skipped address does not spoil the headline, and is counted apart; a failed lookup
        // of the other family is said.
        let mut mixed = refused.clone();
        mixed
            .attempts
            .push(attempt("0.0.0.0:3389", AttemptFailure::NotAHostAddress));
        mixed.not_tried.clear();
        mixed.lookup_failures = vec![(Family::Ipv6, ResolveFailure::Temporary)];
        assert_eq!(mixed.common_failure(), Some(AttemptFailure::Refused));
        assert_eq!(mixed.tried().count(), 2);
        assert_eq!(mixed.skipped(), 1);
        assert_eq!(
            mixed.to_string(),
            "could not reach host.example:3389: refused (2 addresses tried, 1 skipped as not a \
             host address); the IPv6 lookup failed: the name server could not be reached or had \
             a temporary failure"
        );

        // Only skipped addresses: that is the headline.
        let mut blocked = mixed;
        blocked
            .attempts
            .retain(|a| a.failure == AttemptFailure::NotAHostAddress);
        blocked.lookup_failures.clear();
        assert_eq!(
            blocked.common_failure(),
            Some(AttemptFailure::NotAHostAddress)
        );
    }
}
