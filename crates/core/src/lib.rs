//! The core of my-cm's main process, without the interface toolkit (ARCHITECTURE section 8).
//!
//! It owns the application's state and the sessions; the interface draws what it reports and
//! hands it the user's input. So far it holds the **session manager** (ARCHITECTURE 2.2):
//!
//! - [`locate_worker`] finds the `my-cm-worker` executable where the package put it (never in
//!   `PATH`), and the caller opens it once with `my_cm_sandbox::WorkerProgram::open`, which
//!   checks it and pins the file every worker then runs;
//! - [`SessionManager::start`] starts one confined worker per session, with a cleared
//!   environment and only its IPC channel, does the version handshake with a deadline, and reads
//!   the facts of the worker's confinement report into the session's [`Isolation`] with the
//!   sandbox's own rule: full, or reduced with the walls that are missing and why; then checks
//!   the kernel's view of the worker agrees (seccomp, `no_new_privs`, no tracer). A session
//!   whose isolation is reduced starts only if the user allowed reduced isolation
//!   ([`SessionConfig::reduced_isolation`]);
//! - a running [`Session`] is supervised by a task of its own: liveness checks with a timeout, a
//!   shutdown with a grace period and then `SIGKILL` through the worker's pidfd, the exit collected
//!   and classified ([`WorkerExit`]: ended, failed, stopped by its sandbox, crashed, killed), all
//!   reported as typed [`SessionEvent`]s.
//!
//! - [`PortalHelper`] keeps the portal helper running (ARCHITECTURE 6): the `portal` role of the
//!   same executable, which makes the portal calls the main process cannot make itself (the
//!   portal refuses a caller that is not dumpable), started again with a growing pause when it
//!   ends, given up only when there is no session bus.
//! - [`VaultClient`] makes requests to HashiCorp Vault and OpenBao servers (ARCHITECTURE 4.5),
//!   each in a confined vault-client helper started for it, with sockets and listeners from the
//!   broker and the token in a sealed one-shot `memfd`; it checks again what the helper returns.
//!   [`VaultAccount`] keeps a server's token in the Secret Service ([`SecretServiceStore`]),
//!   renews it while in use and revokes it at sign-out.
//!
//! Everything a worker sends is treated as hostile: the IPC endpoint checks each message, and a
//! worker that breaks the protocol is killed at once.

mod error;
mod exit;
mod isolation;
mod locate;
mod portal;
mod session;
mod vault;

pub use error::{ConfigError, LocateError, StartError};
pub use exit::WorkerExit;
pub use isolation::{Isolation, IsolationGap, IsolationLevel};
pub use locate::{locate_worker, worker_candidates};
pub use portal::{PortalHelper, PortalHelperConfig, PortalHelperError, PortalHelperEvent};
pub use session::{
    EndCause, Session, SessionConfig, SessionEnded, SessionEvent, SessionId, SessionManager,
    Timeouts,
};
pub use vault::{
    AccountEvent, OpenLinkFailed, RETRY_EVERY as VAULT_RENEWAL_RETRY, SecretServiceStore,
    ServerTrust, TokenStatus, TokenStore, TokenStoreError, UrlOpener, VaultAccount,
    VaultAccountError, VaultClient, VaultClientConfig, VaultClientError, VaultServer,
    VaultTimeouts,
};
