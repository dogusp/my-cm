//! The broker of my-cm's main process: it resolves host names and opens the TCP connections that
//! session workers are handed (ARCHITECTURE section 2.2).
//!
//! A worker is confined before it reads a byte from the network and may not create or connect a
//! socket of its own (its seccomp filter and Landlock rules forbid it). The core decides from a
//! connection's configuration where to connect, asks the broker with [`Broker::open`], and hands
//! the connected socket to the session's worker with `my_cm_ipc`'s `send_socket`:
//!
//! ```no_run
//! # async fn example(endpoint: &mut my_cm_ipc::AsyncMainEndpoint) -> Result<(), Box<dyn std::error::Error>> {
//! use my_cm_broker::{Broker, BrokerConfig, ResolverHelper, SessionId, Target};
//!
//! // Opened and checked once at start-up; every helper runs this very file.
//! let worker = my_cm_sandbox::WorkerProgram::open("/usr/libexec/my-cm/my-cm-worker")?;
//! let resolver = ResolverHelper::new(worker, ["--resolver"]);
//! let broker = Broker::new(BrokerConfig::default(), resolver)?;
//! let target = Target::parse("server.example", 22)?;
//! let connection = broker.open(SessionId(1), &target).await?;
//! // Show `connection.peer()` in the connecting screen, then hand the socket over and drop it.
//! endpoint.send_socket(my_cm_ipc::SocketId(1), connection.socket())?;
//! # Ok(()) }
//! ```
//!
//! # What it does
//!
//! - **Targets** ([`Target`], [`Host`], [`Port`]) are validated before anything touches the
//!   network: IPv4 and IPv6 literals (bracketed, with zone ids), host names within RFC 1035's
//!   limits, ports 1 to 65535; see [`target`](Host::parse) for the rules. A [`Host`] is built only
//!   through these checks, so it never holds an address that is not a single host, and the
//!   connect checks every address again (literal or resolved) before it is tried.
//! - **Names** are looked up through the system resolver (`getaddrinfo(3)`, so nsswitch,
//!   `/etc/hosts` and systemd-resolved apply), each address family separately, with a timeout,
//!   and never in the main process: each lookup runs in a short-lived resolver helper process
//!   ([`helper`] has its design and confinement), killed when the connect is cancelled or
//!   times out.
//! - **Happy Eyeballs v2** (RFC 8305): IPv6 and IPv4 addresses interleaved, attempts started
//!   250 ms apart (or at once when the previous one failed), a 50 ms Resolution Delay, a timeout
//!   per attempt and one for the whole connect; the first connection made wins and the others are
//!   closed.
//! - **Errors** ([`ConnectError`]) say what happened in the terms of the DESIGN's "unreachable"
//!   screen: the name was not found, the resolver failed, or every address with its outcome
//!   (refused, timed out, no route…) and how long it all took.
//! - **Fixed addresses** ([`Broker::open_addresses`]): a destination whose addresses a rule of
//!   its own fixes, such as `localhost` in a Vault address (`127.0.0.1` and `::1`, RFC 6761
//!   section 6.3), is raced the same way without any lookup.
//! - **Loopback listeners** ([`listen_loopback`]) for a browser to come back to at the end of an
//!   OIDC sign-in, which the vault-client helper serves but may not open itself.
//! - **The socket** ([`BrokeredSocket`]) is close-on-exec, blocking, with `TCP_NODELAY` and
//!   keep-alive set for interactive sessions, and offers no way to read or write: the main
//!   process parses nothing a server wrote.
//!
//! # Not in M1
//!
//! - **Proxies** (HTTP `CONNECT`, SOCKS5) and the **RD Gateway**: ARCHITECTURE section 2.2 puts
//!   them in the broker; they come with the milestones that need them, as their own connect
//!   paths. Nothing here pretends to support them.
//! - **Tunnels (M4)**. Local tunnels need listening sockets, which the broker will open and pass
//!   in. A remote tunnel needs connections on this computer that the *worker* asks for; that
//!   request will name a tunnel of the connection's configuration (by its index), never an
//!   address: the core looks the tunnel's target up in the configuration it holds and calls
//!   [`Broker::open`] itself, so a compromised worker still cannot reach anything the user did
//!   not configure for that connection. The broker will not gain a "connect where the worker
//!   says" call.
//! - Internationalised host names are refused until written in their `xn--` form.

mod broker;
mod config;
mod error;
mod eyeballs;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
pub mod helper;
mod listen;
mod resolve;
mod socket;
mod target;

pub use broker::{Broker, Connection, SessionId};
pub use config::{
    BrokerConfig, ConfigError, KeepAlive, MAX_ATTEMPT_DELAY, MAX_TIMEOUT, MIN_ATTEMPT_DELAY,
    Timeouts,
};
pub use error::{
    AttemptFailure, ConnectError, FailedAttempt, Family, GaveUp, ResolveFailure, Unreachable,
};
pub use helper::{MAX_CONCURRENT_LOOKUPS, RESOLVER_HELPER_FD, ResolverHelper, run_resolver_helper};
pub use listen::{ListenError, LoopbackHost, LoopbackListeners, listen_loopback};
pub use resolve::MAX_ADDRESSES_PER_FAMILY;
pub use socket::BrokeredSocket;
pub use target::{
    Host, HostKind, HostName, InterfaceName, MAX_INTERFACE_NAME_LEN, MAX_LABEL_LEN, MAX_NAME_LEN,
    Port, Target, TargetError, Zone,
};
