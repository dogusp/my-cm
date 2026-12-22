//! HashiCorp Vault and OpenBao from the main process (ARCHITECTURE section 4.5): every request
//! runs in a vault-client helper, a confined process of the worker executable started for that
//! one request, so the main process parses nothing a server sent.
//!
//! [`VaultClient`] makes one request:
//!
//! 1. the broker connects to exactly [`VaultAddress::connect_target`]: an IP literal, or for
//!    `localhost` the two loopback addresses, never handed to the system resolver (RFC 6761
//!    section 6.3); any other name through the resolver helper (it is always `https`, so TLS
//!    verifies the server whatever the lookup returned);
//! 2. for an OIDC sign-in the broker opens the loopback listeners of the redirect URI
//!    (`127.0.0.1`, and `::1` for `localhost`);
//! 3. the helper is started (`vault-client`, no environment, the channel on descriptor 3), and
//!    must confine itself and say so; its report is read into an [`Isolation`] and the kernel's
//!    view of it is checked, as for a session worker;
//! 4. the request goes with its descriptors: the socket, the listeners, the token or password in
//!    a sealed one-shot `memfd` (the caller's copy is never in a message), the CA file the user
//!    chose. The main process closes its copies at once;
//! 5. during an OIDC sign-in, the helper may ask once to open the provider's page: the URL must
//!    pass the library's own check for **this** sign-in's redirect URI and be a link the
//!    portal opens, then it goes to the [`UrlOpener`] (the portal helper); and once to have a
//!    second connection, made exactly as the first;
//! 6. the answer comes in a sealed `memfd` of bounded size, read into wiped memory, decoded with
//!    bounds, checked to be the answer of this operation, and turned into the library's types:
//!    a signed certificate is decoded and checked again here (signature, key, principals,
//!    validity, extensions, CA), and its fields must equal the helper's; text is made plain;
//! 7. the helper exits by itself; whatever happens, it is collected, and killed if it is still
//!    there at the end of the request's deadline.
//!
//! The account's side (the token in the Secret Service, renewal, sign-out) is [`VaultAccount`].

mod account;

use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use my_cm_broker::{
    Broker, BrokeredSocket, ConnectError, ListenError, LoopbackHost, LoopbackListeners, Target,
    TargetError, listen_loopback,
};
use my_cm_hashivault::oidc::{CallbackHost, RedirectUri, check_auth_url};
use my_cm_hashivault::{
    ConnectTarget, KvEntry, KvMetadata, KvSecret, MAX_CALLBACK_TIMEOUT, MountPath, Name, Namespace,
    Renewed, SecretPath, SecretText, SecretValue, SignRequest, SignedIn, Timeouts, TokenLease,
    TokenType, UserCertificate, VaultAddress, VaultToken, VersionMetadata,
};
use my_cm_hostkeys::PublicKey;
use my_cm_ipc::vault::{
    CallbackHostKind, CallbackPort, CertificateInfo, FromVaultClient, KvMetadataInfo,
    ListenerCount, MAX_ANSWER_BYTES, OidcProblem, OidcSignIn, OidcWait, Operation,
    PROTOCOL_VERSION, PasswordMethod, RequestTimeouts, ServerMessages, SignExtensions, SshSign,
    ToVaultClient, TokenKind, TrustSource, VaultAnswer, VaultFailure, VaultRequest, VersionInfo,
};
use my_cm_ipc::{AsyncHelperClient, BoundedString, BoundedVec, Channel, FatalReport, SecretFd};
use my_cm_platform::portal::WebLink;
use my_cm_sandbox::{ReducedIsolation, WorkerCommand, WorkerProgram};
use my_cm_worker::{CHANNEL_FD, Invocation};
use tracing::debug;

use crate::error::{ConfigError, plain};
use crate::exit::WorkerExit;
use crate::isolation::{Isolation, IsolationLevel};
use crate::session::{Process, kernel_view};

pub use account::{
    AccountEvent, RETRY_EVERY, SecretServiceStore, TokenStore, TokenStoreError, VaultAccount,
    VaultAccountError,
};

/// The main process's end of the helper's channel.
type HelperClient = AsyncHelperClient<ToVaultClient, FromVaultClient>;

/// Which server, and whom its certificate must chain to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultServer {
    /// The address, as `VAULT_ADDR` writes it.
    pub address: VaultAddress,
    /// The namespace (Vault Enterprise, OpenBao), if any.
    pub namespace: Option<Namespace>,
    /// Whom the server's certificate must chain to.
    pub trust: ServerTrust,
}

/// Whom a server's certificate must chain to.
#[derive(Clone, PartialEq, Eq)]
pub enum ServerTrust {
    /// The system's CA store, which the helper reads from its fixed paths.
    System,
    /// Only the CAs of a file the user chose: its PEM bytes, read by the main process (at most
    /// [`my_cm_ipc::vault::MAX_CA_FILE_BYTES`]).
    CaFile(Vec<u8>),
}

impl std::fmt::Debug for ServerTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::System => f.write_str("System"),
            Self::CaFile(pem) => write!(f, "CaFile({} bytes)", pem.len()),
        }
    }
}

/// How long the steps of a request may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultTimeouts {
    /// The helper's handshake and its confinement report. Default 10 s.
    pub start: Duration,
    /// The server: the TLS handshake and each request with its answer (defaults 15 s and 30 s).
    pub server: Timeouts,
    /// How long a helper that answered has to exit before it is killed. Default 2 s.
    pub shutdown_grace: Duration,
}

impl Default for VaultTimeouts {
    fn default() -> Self {
        Self {
            start: Duration::from_secs(10),
            server: Timeouts::default(),
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

/// How requests are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultClientConfig {
    /// The timeouts.
    pub timeouts: VaultTimeouts,
    /// Whether the helper may run with a wall missing: the user's choice for sessions.
    pub reduced_isolation: ReducedIsolation,
}

impl Default for VaultClientConfig {
    fn default() -> Self {
        Self {
            timeouts: VaultTimeouts::default(),
            reduced_isolation: ReducedIsolation::Refuse,
        }
    }
}

/// The longest timeout accepted.
const MAX_TIMEOUT: Duration = Duration::from_secs(3600);
/// Added to a request's own timeouts for its deadline: the helper's start and exit, the
/// broker's second connection.
const DEADLINE_SLACK: Duration = Duration::from_secs(10);

impl VaultClientConfig {
    /// Checks every duration: longer than zero, at most an hour.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first that is not.
    pub fn check(&self) -> Result<(), ConfigError> {
        let t = &self.timeouts;
        for (which, duration) in [
            ("vault start", t.start),
            ("vault server handshake", t.server.handshake),
            ("vault server request", t.server.request),
            ("vault shutdown_grace", t.shutdown_grace),
        ] {
            if duration.is_zero() {
                return Err(ConfigError::ZeroDuration { which });
            }
            if duration > MAX_TIMEOUT {
                return Err(ConfigError::TooLong { which });
            }
        }
        Ok(())
    }
}

/// Why opening a link failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the browser could not be opened")]
pub struct OpenLinkFailed;

/// Opens a sign-in page in the user's browser: in my-cm the portal helper
/// ([`crate::PortalHelper`]).
pub trait UrlOpener: Send + Sync {
    /// Opens `link`.
    fn open(
        &self,
        link: WebLink,
    ) -> Pin<Box<dyn Future<Output = Result<(), OpenLinkFailed>> + Send + '_>>;
}

impl UrlOpener for crate::PortalHelper {
    fn open(
        &self,
        link: WebLink,
    ) -> Pin<Box<dyn Future<Output = Result<(), OpenLinkFailed>> + Send + '_>> {
        let client = self.client();
        Box::pin(async move {
            let client = client.ok_or(OpenLinkFailed)?;
            client
                .open_link(my_cm_platform::portal::OpenLinkRequest::new(link))
                .await
                .map_err(|_| OpenLinkFailed)
        })
    }
}

/// Why a request to a Vault or OpenBao server failed. Any helper started for it has been
/// collected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultClientError {
    /// The server refused, or could not be reached, read or trusted: what the helper reported,
    /// its text made plain.
    #[error("{0}")]
    Vault(VaultFailure),
    /// The broker could not connect to the server.
    #[error(transparent)]
    Connect(#[from] ConnectError),
    /// The server's address does not make a connect target.
    #[error("the server's address cannot be connected to: {0}")]
    Target(#[from] TargetError),
    /// The sign-in's listeners could not be opened.
    #[error(transparent)]
    Listen(#[from] ListenError),
    /// The browser could not be opened for the sign-in.
    #[error("the browser could not be opened for the sign-in")]
    BrowserNotOpened,
    /// The kernel offers neither Landlock ABI 4 nor user namespaces, and reduced isolation is
    /// not allowed.
    #[error(
        "this computer cannot isolate the Vault client fully, and reduced isolation is not allowed"
    )]
    InsufficientIsolation {
        /// What the kernel offers.
        support: my_cm_sandbox::KernelSupport,
    },
    /// The helper could not be started or watched.
    #[error("the Vault client could not be started: {0}")]
    Start(String),
    /// The helper did not finish its handshake or report its confinement in time.
    #[error("the Vault client did not start in time")]
    StartTimeout,
    /// The helper is another build of my-cm.
    #[error("the Vault client is another version of my-cm")]
    VersionMismatch,
    /// The helper could not confine itself, or failed.
    #[error("the Vault client failed: {}", plain(.report.detail.as_str()))]
    HelperFailed {
        /// Its report.
        report: FatalReport,
        /// How it ended.
        exit: WorkerExit,
    },
    /// The helper ended without an answer.
    #[error("the Vault client {exit} without an answer")]
    HelperEnded {
        /// How it ended.
        exit: WorkerExit,
    },
    /// The helper reported no system call filter, or the kernel contradicts its report.
    #[error("the Vault client is not confined as it must be ({what})")]
    NotConfined {
        /// What is missing.
        what: &'static str,
    },
    /// The helper's isolation is reduced, and reduced isolation is not allowed.
    #[error("the Vault client's isolation is reduced, and reduced isolation is not allowed")]
    ReducedIsolationRefused {
        /// What it achieved.
        isolation: Isolation,
    },
    /// The helper sent what the protocol does not allow: treated as taken over.
    #[error("the Vault client broke the protocol ({what})")]
    Protocol {
        /// What it did, in the main process's words.
        what: String,
    },
    /// The request did not end within its deadline; the helper was killed.
    #[error("the request to the server did not end within {} s", .after.as_secs())]
    TimedOut {
        /// The deadline.
        after: Duration,
    },
    /// A credential could not be handed over (the kernel refused the `memfd`).
    #[error("the credential could not be handed to the Vault client")]
    Handover(#[source] my_cm_ipc::Error),
    /// A value is outside what the protocol to the helper carries (longer than its bound).
    #[error("the {what} cannot be sent to the Vault client: it is out of bounds")]
    OutOfBounds {
        /// Which value.
        what: &'static str,
    },
    /// The runtime ended a blocking step.
    #[error("the request was interrupted")]
    Interrupted,
}

fn protocol(what: impl Into<String>) -> VaultClientError {
    VaultClientError::Protocol { what: what.into() }
}

/// What a request carries besides its operation.
struct Extras<'a> {
    credential: Option<&'a [u8]>,
    oidc: Option<OidcContext<'a>>,
}

/// The descriptors a request hands over, closed in the main process once sent.
struct Handover {
    socket: BrokeredSocket,
    listeners: Option<LoopbackListeners>,
    credential: Option<SecretFd>,
    ca_file: Option<SecretFd>,
}

/// An OIDC sign-in's part of a request.
struct OidcContext<'a> {
    redirect: RedirectUri,
    opener: &'a dyn UrlOpener,
    /// The broker's listeners for the redirect URI, opened before the helper starts.
    listeners: LoopbackListeners,
}

/// Makes requests to Vault and OpenBao servers, each in its own confined helper.
#[derive(Debug)]
pub struct VaultClient {
    worker: WorkerProgram,
    broker: Broker,
    config: VaultClientConfig,
    next_id: AtomicU64,
}

/// The ids the broker logs requests under, apart from sessions'.
const FIRST_REQUEST_ID: u64 = 1 << 62;

impl VaultClient {
    /// A client that starts the helper from `worker` and connects through `broker`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a timeout that is zero or longer than an hour.
    pub fn new(
        worker: WorkerProgram,
        broker: Broker,
        config: VaultClientConfig,
    ) -> Result<Self, ConfigError> {
        config.check()?;
        Ok(Self {
            worker,
            broker,
            config,
            next_id: AtomicU64::new(FIRST_REQUEST_ID),
        })
    }

    /// Reads a KV version 2 secret: the newest version, or `version`.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn kv_read(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
        version: Option<u64>,
    ) -> Result<KvSecret, VaultClientError> {
        let operation = Operation::KvRead {
            mount: text(mount, "mount path")?,
            path: text(path, "secret path")?,
            version,
        };
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::KvSecret { fields, version } => kv_secret(fields, &version),
            _ => Err(protocol("another answer")),
        }
    }

    /// A secret's metadata.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn kv_metadata(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
    ) -> Result<KvMetadata, VaultClientError> {
        let operation = Operation::KvMetadata {
            mount: text(mount, "mount path")?,
            path: text(path, "secret path")?,
        };
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::KvMetadata(info) => kv_metadata(info),
            _ => Err(protocol("another answer")),
        }
    }

    /// A folder's secrets and folders.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn kv_list(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
    ) -> Result<Vec<KvEntry>, VaultClientError> {
        let operation = Operation::KvList {
            mount: text(mount, "mount path")?,
            path: text(path, "secret path")?,
        };
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::KvList { entries } => {
                let mut seen = std::collections::BTreeSet::new();
                entries
                    .into_inner()
                    .into_iter()
                    .map(|entry| {
                        let name = plain(&entry.name);
                        if !seen.insert((name.clone(), entry.folder)) {
                            return Err(protocol("a name listed twice"));
                        }
                        Ok(if entry.folder {
                            KvEntry::Folder(name)
                        } else {
                            KvEntry::Secret(name)
                        })
                    })
                    .collect()
            }
            _ => Err(protocol("another answer")),
        }
    }

    /// Signs `request`'s public key with the SSH engine's `role`, and checks the certificate
    /// here again (ARCHITECTURE 4.5) against `request` and `expected_ca`.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`]; [`VaultClientError::Protocol`] when the helper returned a
    /// certificate that fails the checks here or whose fields it misstated.
    pub async fn ssh_sign(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        role: &Name,
        request: &SignRequest,
        expected_ca: Option<&PublicKey>,
    ) -> Result<UserCertificate, VaultClientError> {
        let operation = Operation::SshSign(sign_message(mount, role, request, expected_ca)?);
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::Certificate(info) => {
                checked_certificate(&info, request, expected_ca, SystemTime::now())
            }
            _ => Err(protocol("another answer")),
        }
    }

    /// The SSH engine's CA key (no token needed).
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn ssh_ca_public_key(
        &self,
        server: &VaultServer,
        mount: &MountPath,
    ) -> Result<PublicKey, VaultClientError> {
        let operation = Operation::SshCaPublicKey {
            mount: text(mount, "mount path")?,
        };
        let extras = Extras {
            credential: None,
            oidc: None,
        };
        match self.run(server, operation, extras).await? {
            VaultAnswer::CaPublicKey { key } => {
                PublicKey::from_wire(&key).map_err(|_| protocol("a CA key that cannot be read"))
            }
            _ => Err(protocol("another answer")),
        }
    }

    /// Signs in with a user name and password (`userpass` or `ldap`).
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn sign_in_password(
        &self,
        server: &VaultServer,
        method: PasswordMethod,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
    ) -> Result<SignedIn, VaultClientError> {
        let operation = Operation::SignInPassword {
            method,
            mount: text(mount, "mount path")?,
            username: text(username.as_str(), "user name")?,
        };
        let extras = Extras {
            credential: Some(password.expose_secret().as_bytes()),
            oidc: None,
        };
        let answer = self.run(server, operation, extras).await?;
        signed_in(answer)
    }

    /// Signs in through OIDC in the browser: `opener` opens the provider's page, the browser
    /// comes back to `redirect` on this computer, waited for at most `wait` (shortened to
    /// [`MAX_CALLBACK_TIMEOUT`]).
    ///
    /// # Errors
    ///
    /// [`VaultClientError`]; [`VaultClientError::Listen`] when the redirect URI's port is taken;
    /// [`VaultClientError::BrowserNotOpened`].
    pub async fn sign_in_oidc(
        &self,
        server: &VaultServer,
        mount: &MountPath,
        role: Option<&Name>,
        redirect: RedirectUri,
        wait: Duration,
        opener: &dyn UrlOpener,
    ) -> Result<SignedIn, VaultClientError> {
        let wait = wait.min(MAX_CALLBACK_TIMEOUT).as_secs().max(1);
        let (listen_on, callback_host) = match redirect.host() {
            CallbackHost::Localhost => (LoopbackHost::Localhost, CallbackHostKind::Localhost),
            CallbackHost::Ipv4Loopback => (LoopbackHost::Ipv4, CallbackHostKind::Ipv4Loopback),
        };
        // The port is the user's: taken by another program, the sign-in cannot start.
        let listeners = listen_loopback(listen_on, redirect.port())?;
        let operation = Operation::SignInOidc(OidcSignIn {
            mount: text(mount, "mount path")?,
            role: role.map(|role| text(role.as_str(), "role")).transpose()?,
            callback_host,
            callback_port: CallbackPort::new(redirect.port()).ok_or(
                VaultClientError::OutOfBounds {
                    what: "callback port",
                },
            )?,
            listeners: u8::try_from(listeners.len())
                .ok()
                .and_then(ListenerCount::new)
                .ok_or(VaultClientError::OutOfBounds {
                    what: "listener count",
                })?,
            wait_secs: u32::try_from(wait).ok().and_then(OidcWait::new).ok_or(
                VaultClientError::OutOfBounds {
                    what: "sign-in wait",
                },
            )?,
        });
        let extras = Extras {
            credential: None,
            oidc: Some(OidcContext {
                redirect,
                opener,
                listeners,
            }),
        };
        let answer = self.run(server, operation, extras).await?;
        signed_in(answer)
    }

    /// Looks `token` up: how a token the user gives is checked, and how long it still lives.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn lookup_self(
        &self,
        server: &VaultServer,
        token: &VaultToken,
    ) -> Result<TokenStatus, VaultClientError> {
        match self
            .run(server, Operation::LookupSelf, token_extras(token))
            .await?
        {
            VaultAnswer::TokenInfo {
                lease,
                token_type,
                display_name,
            } => Ok(TokenStatus {
                lease: token_lease(lease),
                token_type: token_type_of(token_type),
                display_name: plain_messages(&display_name),
            }),
            _ => Err(protocol("another answer")),
        }
    }

    /// Renews `token` by `increment` (its own period when `None`).
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn renew_self(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        increment: Option<Duration>,
    ) -> Result<Renewed, VaultClientError> {
        let increment_secs =
            increment.map(|i| u32::try_from(i.as_secs().max(1)).unwrap_or(u32::MAX));
        match self
            .run(
                server,
                Operation::RenewSelf { increment_secs },
                token_extras(token),
            )
            .await?
        {
            VaultAnswer::Renewed { lease, capped } => Ok(Renewed {
                lease: token_lease(lease),
                capped,
            }),
            _ => Err(protocol("another answer")),
        }
    }

    /// Revokes `token`.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn revoke_self(
        &self,
        server: &VaultServer,
        token: &VaultToken,
    ) -> Result<(), VaultClientError> {
        match self
            .run(server, Operation::RevokeSelf, token_extras(token))
            .await?
        {
            VaultAnswer::Revoked => Ok(()),
            _ => Err(protocol("another answer")),
        }
    }

    /// The deadline of a whole request, from its sending to its answer.
    fn deadline(&self, oidc: Option<Duration>) -> Duration {
        let server = self.config.timeouts.server;
        let one = server.handshake + server.request;
        match oidc {
            Some(wait) => one * 2 + wait + DEADLINE_SLACK,
            None => one + DEADLINE_SLACK,
        }
    }

    /// Connects to the server's address, as [`VaultAddress::connect_target`] says.
    async fn connect(
        &self,
        id: u64,
        address: &VaultAddress,
    ) -> Result<BrokeredSocket, VaultClientError> {
        let session = my_cm_broker::SessionId(id);
        let connection = match address.connect_target() {
            ConnectTarget::Addresses(addresses) => {
                let target = Target::parse(&address.host().to_string(), address.port())?;
                self.broker
                    .open_addresses(session, &target, &addresses)
                    .await?
            }
            ConnectTarget::Name { host, port } => {
                self.broker
                    .open(session, &Target::parse(&host, port)?)
                    .await?
            }
        };
        Ok(connection.into_socket())
    }

    /// Runs one request in a new helper.
    async fn run(
        &self,
        server: &VaultServer,
        operation: Operation,
        extras: Extras<'_>,
    ) -> Result<VaultAnswer, VaultClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let ServerTrust::CaFile(pem) = &server.trust
            && pem.len() > my_cm_ipc::vault::MAX_CA_FILE_BYTES
        {
            return Err(VaultClientError::OutOfBounds { what: "CA file" });
        }
        let allow_reduced = self.config.reduced_isolation == ReducedIsolation::Allow;
        if !allow_reduced {
            let support = tokio::task::spawn_blocking(my_cm_sandbox::probe)
                .await
                .map_err(|_| VaultClientError::Interrupted)?;
            if !support.full_isolation_possible() {
                return Err(VaultClientError::InsufficientIsolation { support });
            }
        }

        // What the request carries, before the helper exists.
        let socket = self.connect(id, &server.address).await?;
        let credential = extras
            .credential
            .map(SecretFd::create)
            .transpose()
            .map_err(VaultClientError::Handover)?;
        let (trust, ca_file) = match &server.trust {
            ServerTrust::System => (TrustSource::System, None),
            ServerTrust::CaFile(pem) => (
                TrustSource::CaFile,
                Some(SecretFd::create(pem).map_err(VaultClientError::Handover)?),
            ),
        };
        let wait = match &operation {
            Operation::SignInOidc(sign_in) => Some(sign_in.wait_secs.get()),
            _ => None,
        };
        let timeouts = self.config.timeouts.server;
        let request = VaultRequest {
            address: text(&server.address, "server address")?,
            namespace: server
                .namespace
                .as_ref()
                .map(|n| text(n.as_str(), "namespace"))
                .transpose()?,
            trust,
            timeouts: RequestTimeouts::new(timeouts.handshake, timeouts.request)
                .ok_or(VaultClientError::OutOfBounds { what: "timeouts" })?,
            operation,
        };
        let Extras { oidc, .. } = extras;
        let (oidc, listeners) = match oidc {
            Some(OidcContext {
                redirect,
                opener,
                listeners,
            }) => (Some((redirect, opener)), Some(listeners)),
            None => (None, None),
        };
        let handover = Handover {
            socket,
            listeners,
            credential,
            ca_file,
        };

        let (mut process, client) = self.start(allow_reduced).await?;
        let deadline = self.deadline(wait);
        let outcome = tokio::time::timeout(
            deadline,
            self.exchange(id, server, &client, &request, handover, oidc),
        )
        .await;
        let grace = self.config.timeouts.shutdown_grace;
        match outcome {
            Ok(Ok(answer)) => {
                drop(client);
                let exit = process.end(Some(grace)).await;
                debug!(request = id, %exit, answer = answer.name(), "vault request done");
                Ok(answer)
            }
            Ok(Err(Ended::Closed)) => {
                let exit = process.end(Some(grace)).await;
                Err(VaultClientError::HelperEnded { exit })
            }
            Ok(Err(Ended::Fatal(report))) => {
                let exit = process.end(Some(grace)).await;
                Err(VaultClientError::HelperFailed { report, exit })
            }
            Ok(Err(Ended::Failed(failure))) => {
                drop(client);
                process.end(Some(grace)).await;
                Err(VaultClientError::Vault(failure))
            }
            Ok(Err(Ended::Error(error))) => {
                process.end(None).await;
                Err(error)
            }
            Err(_elapsed) => {
                process.end(None).await;
                Err(VaultClientError::TimedOut { after: deadline })
            }
        }
    }

    /// Starts the helper and checks its confinement.
    async fn start(
        &self,
        allow_reduced: bool,
    ) -> Result<(Process, HelperClient), VaultClientError> {
        let (main_end, helper_end) =
            Channel::pair().map_err(|e| VaultClientError::Start(e.to_string()))?;
        let mut command = WorkerCommand::with_program(&self.worker);
        for arg in Invocation::vault_client(allow_reduced).to_args() {
            command.arg(arg);
        }
        command.fd(CHANNEL_FD, helper_end.into_fd());
        let worker = tokio::task::spawn_blocking(move || command.spawn())
            .await
            .map_err(|_| VaultClientError::Interrupted)?
            .map_err(|e| VaultClientError::Start(e.to_string()))?;
        let mut process =
            Process::new(worker).map_err(|e| VaultClientError::Start(e.to_string()))?;
        let start = self.config.timeouts.start;
        let started = tokio::time::timeout(start, async {
            let client = HelperClient::handshake(main_end, PROTOCOL_VERSION, start).await?;
            let first = client.recv().await?;
            Ok::<_, my_cm_ipc::Error>((client, first))
        })
        .await;
        let (client, first) = match started {
            Ok(Ok(pair)) => pair,
            Ok(Err(my_cm_ipc::Error::Closed)) => {
                let exit = process.end(Some(self.config.timeouts.shutdown_grace)).await;
                return Err(VaultClientError::HelperEnded { exit });
            }
            Ok(Err(my_cm_ipc::Error::VersionMismatch { .. })) => {
                process.end(None).await;
                return Err(VaultClientError::VersionMismatch);
            }
            Ok(Err(my_cm_ipc::Error::Timeout)) | Err(_) => {
                process.end(None).await;
                return Err(VaultClientError::StartTimeout);
            }
            Ok(Err(error)) => {
                process.end(None).await;
                return Err(protocol(error.to_string()));
            }
        };
        let report = match first {
            FromVaultClient::Ready { sandbox } => sandbox,
            FromVaultClient::Fatal { report } => {
                let exit = process.end(Some(self.config.timeouts.shutdown_grace)).await;
                return Err(VaultClientError::HelperFailed { report, exit });
            }
            other => {
                process.end(None).await;
                return Err(protocol(format!(
                    "{} before Ready",
                    my_cm_ipc::HelperMessage::name(&other)
                )));
            }
        };
        let Some(isolation) = Isolation::from_report(&report) else {
            process.end(None).await;
            return Err(VaultClientError::NotConfined {
                what: "no seccomp filter reported",
            });
        };
        if isolation.level() == IsolationLevel::Reduced && !allow_reduced {
            process.end(None).await;
            return Err(VaultClientError::ReducedIsolationRefused { isolation });
        }
        let pid = process.pid();
        let checked = match process.pidfd() {
            Ok(pidfd) => tokio::task::spawn_blocking(move || kernel_view(pid, &pidfd))
                .await
                .map_err(|_| VaultClientError::Interrupted)?,
            Err(error) => Err(error),
        };
        match checked {
            Ok(None) => Ok((process, client)),
            Ok(Some(what)) => {
                process.end(None).await;
                Err(VaultClientError::NotConfined { what })
            }
            Err(error) => {
                process.end(None).await;
                Err(VaultClientError::Start(error.to_string()))
            }
        }
    }

    /// Sends the request and follows the helper until its answer.
    async fn exchange(
        &self,
        id: u64,
        server: &VaultServer,
        client: &HelperClient,
        request: &VaultRequest,
        handover: Handover,
        oidc: Option<(RedirectUri, &dyn UrlOpener)>,
    ) -> Result<VaultAnswer, Ended> {
        let message = ToVaultClient::Request(Box::new(request.clone()));
        {
            // In the order of `VaultRequest::fd_layout`.
            let mut fds: Vec<BorrowedFd<'_>> = vec![handover.socket.as_fd()];
            if let Some(listeners) = &handover.listeners {
                fds.extend(listeners.fds());
            }
            fds.extend(handover.credential.as_ref().map(AsFd::as_fd));
            fds.extend(handover.ca_file.as_ref().map(AsFd::as_fd));
            client
                .send_with_fds(&message, &fds)
                .map_err(channel_error)?;
        }
        // Sent: the main process's copies close now, the listeners above all, which only the
        // helper may accept on.
        drop(handover);
        let mut opened = false;
        let mut second_socket = false;
        loop {
            let (message, mut received) = client.recv_with_fds().await.map_err(channel_error)?;
            match message {
                FromVaultClient::Done => {
                    let fd = received
                        .pop()
                        .ok_or_else(|| Ended::Error(protocol("no answer")))?;
                    let bytes = SecretFd::from_fd(fd, MAX_ANSWER_BYTES)
                        .and_then(SecretFd::read_and_wipe)
                        .map_err(|e| Ended::Error(protocol(format!("the answer: {e}"))))?;
                    let answer = VaultAnswer::decode(&bytes)
                        .map_err(|e| Ended::Error(protocol(format!("the answer: {e}"))))?;
                    if !answer.answers(&request.operation) {
                        return Err(Ended::Error(protocol(format!(
                            "{} answering {}",
                            answer.name(),
                            request.operation.name()
                        ))));
                    }
                    return Ok(answer);
                }
                FromVaultClient::Failed { failure } => {
                    return Err(Ended::Failed(plain_failure(failure)));
                }
                FromVaultClient::Fatal { report } => return Err(Ended::Fatal(report)),
                FromVaultClient::OpenUrl { url } => {
                    let (redirect, opener) = oidc
                        .as_ref()
                        .filter(|_| !opened)
                        .ok_or_else(|| Ended::Error(protocol("OpenUrl outside a sign-in")))?;
                    opened = true;
                    // The library's own check, for this sign-in's redirect URI: the helper
                    // cannot make the main process open any other page.
                    check_auth_url(&url, redirect)
                        .map_err(|_| Ended::Error(protocol("a sign-in URL that is not one")))?;
                    let link = WebLink::new(url.as_str()).map_err(|_| {
                        Ended::Error(VaultClientError::Vault(VaultFailure::Oidc(
                            OidcProblem::BadAuthUrl,
                        )))
                    })?;
                    opener
                        .open(link)
                        .await
                        .map_err(|_| Ended::Error(VaultClientError::BrowserNotOpened))?;
                }
                FromVaultClient::NeedSocket => {
                    if oidc.is_none() || !opened || second_socket {
                        return Err(Ended::Error(protocol("NeedSocket out of turn")));
                    }
                    second_socket = true;
                    let socket = self
                        .connect(id, &server.address)
                        .await
                        .map_err(Ended::Error)?;
                    client
                        .send_with_fds(&ToVaultClient::Socket, &[socket.as_fd()])
                        .map_err(channel_error)?;
                }
                FromVaultClient::Ready { .. } => {
                    return Err(Ended::Error(protocol("Ready twice")));
                }
            }
        }
    }
}

/// How the exchange with a helper ended without an answer.
enum Ended {
    /// The channel closed.
    Closed,
    /// The helper reported a fatal error.
    Fatal(FatalReport),
    /// The request failed, as the helper reported (its text made plain).
    Failed(VaultFailure),
    /// Anything else.
    Error(VaultClientError),
}

fn channel_error(error: my_cm_ipc::Error) -> Ended {
    match error {
        my_cm_ipc::Error::Closed => Ended::Closed,
        other => Ended::Error(protocol(other.to_string())),
    }
}

fn token_extras(token: &VaultToken) -> Extras<'_> {
    Extras {
        credential: Some(token.expose_secret().as_bytes()),
        oidc: None,
    }
}

/// A value as bounded text for the protocol.
fn text<const MAX: usize>(
    value: &(impl ToString + ?Sized),
    what: &'static str,
) -> Result<BoundedString<MAX>, VaultClientError> {
    BoundedString::new(value.to_string()).map_err(|_| VaultClientError::OutOfBounds { what })
}

/// What Vault says about a token, its name made plain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenStatus {
    /// How long it still lives.
    pub lease: TokenLease,
    /// Its kind.
    pub token_type: TokenType,
    /// The name Vault shows for it, plain text.
    pub display_name: String,
}

fn token_lease(lease: my_cm_ipc::vault::Lease) -> TokenLease {
    TokenLease::new(
        Duration::from_secs(lease.ttl_secs()),
        lease.renewable(),
        Instant::now(),
    )
}

fn token_type_of(kind: TokenKind) -> TokenType {
    match kind {
        TokenKind::Service => TokenType::Service,
        TokenKind::Batch => TokenType::Batch,
        TokenKind::Unknown => TokenType::Unknown,
    }
}

fn signed_in(answer: VaultAnswer) -> Result<SignedIn, VaultClientError> {
    match answer {
        VaultAnswer::SignedIn {
            token,
            lease,
            token_type,
        } => Ok(SignedIn {
            token: VaultToken::new(SecretText::copy_from(token.expose_secret()))
                .map_err(|_| protocol("a token Vault would not take"))?,
            lease: token_lease(lease),
            token_type: token_type_of(token_type),
        }),
        _ => Err(protocol("another answer")),
    }
}

/// The helper's messages, each made plain, joined as one line.
fn plain_messages(messages: &ServerMessages) -> String {
    plain(&messages.to_string())
}

/// The helper's messages made plain again, whatever it sent.
fn plain_server_messages(messages: ServerMessages) -> ServerMessages {
    ServerMessages {
        messages: BoundedVec::new(
            messages
                .messages
                .into_inner()
                .into_iter()
                .map(|m| BoundedString::truncating(&plain(&m)))
                .collect(),
        )
        .unwrap_or_default(),
        omitted: messages.omitted,
    }
}

/// A failure with every text in it made plain.
fn plain_failure(failure: VaultFailure) -> VaultFailure {
    use my_cm_ipc::vault::OidcProblem as O;
    match failure {
        VaultFailure::Server {
            kind,
            status,
            messages,
        } => VaultFailure::Server {
            kind,
            status,
            messages: plain_server_messages(messages),
        },
        VaultFailure::RedirectedElsewhere { target } => VaultFailure::RedirectedElsewhere {
            target: plain_server_messages(target),
        },
        VaultFailure::Malformed { what } => VaultFailure::Malformed {
            what: BoundedString::truncating(&plain(&what)),
        },
        VaultFailure::Oidc(O::Provider { error, description }) => VaultFailure::Oidc(O::Provider {
            error: plain_server_messages(error),
            description: plain_server_messages(description),
        }),
        other => other,
    }
}

fn version_metadata(info: &VersionInfo) -> Result<VersionMetadata, VaultClientError> {
    Ok(VersionMetadata {
        version: info.version,
        created_time: plain(&info.created_time),
        deletion_time: plain(&info.deletion_time),
        destroyed: info.destroyed,
        custom_metadata: plain_map(&info.custom_metadata)?,
    })
}

/// Pairs of names and values made plain; two names that become one are refused.
fn plain_map<const N: usize, const V: usize, const M: usize>(
    pairs: &BoundedVec<(BoundedString<N>, BoundedString<V>), M>,
) -> Result<BTreeMap<String, String>, VaultClientError> {
    let mut map = BTreeMap::new();
    for (name, value) in pairs.iter() {
        if map.insert(plain(name), plain(value)).is_some() {
            return Err(protocol("a name given twice"));
        }
    }
    Ok(map)
}

fn kv_secret(
    fields: BoundedVec<my_cm_ipc::vault::KvField, { my_cm_ipc::vault::MAX_FIELDS }>,
    version: &VersionInfo,
) -> Result<KvSecret, VaultClientError> {
    let mut map = BTreeMap::new();
    for field in fields.into_inner() {
        let secret = SecretText::copy_from(field.value.expose_secret());
        let value = if field.json {
            SecretValue::Json(secret)
        } else {
            SecretValue::Text(secret)
        };
        if map.insert(plain(&field.name), value).is_some() {
            return Err(protocol("a field given twice"));
        }
    }
    Ok(KvSecret {
        fields: map,
        version: version_metadata(version)?,
    })
}

fn kv_metadata(info: KvMetadataInfo) -> Result<KvMetadata, VaultClientError> {
    let mut versions = BTreeMap::new();
    for version in info.versions.iter() {
        if versions
            .insert(version.version, version_metadata(version)?)
            .is_some()
        {
            return Err(protocol("a version given twice"));
        }
    }
    Ok(KvMetadata {
        current_version: info.current_version,
        oldest_version: info.oldest_version,
        max_versions: info.max_versions,
        created_time: plain(&info.created_time),
        updated_time: plain(&info.updated_time),
        custom_metadata: plain_map(&info.custom_metadata)?,
        versions,
    })
}

/// The signing request as the protocol's message.
fn sign_message(
    mount: &MountPath,
    role: &Name,
    request: &SignRequest,
    expected_ca: Option<&PublicKey>,
) -> Result<SshSign, VaultClientError> {
    let too_many = || {
        VaultClientError::Vault(VaultFailure::Certificate(
            my_cm_ipc::vault::CertificateProblem::TooMany,
        ))
    };
    let bad_key = || {
        VaultClientError::Vault(VaultFailure::Certificate(
            my_cm_ipc::vault::CertificateProblem::BadPublicKey,
        ))
    };
    let key_bytes = |key: &PublicKey| -> Result<my_cm_ipc::vault::KeyBytes, VaultClientError> {
        BoundedVec::new(key.to_wire().map_err(|_| bad_key())?).map_err(|_| bad_key())
    };
    let bad_extension = || {
        VaultClientError::Vault(VaultFailure::Certificate(
            my_cm_ipc::vault::CertificateProblem::BadExtension,
        ))
    };
    let extensions = match &request.extensions {
        my_cm_hashivault::Extensions::RoleDefault { accepted } => SignExtensions::RoleDefault {
            accepted: BoundedVec::new(
                accepted
                    .iter()
                    .map(|name| BoundedString::new(name.as_str()).map_err(|_| bad_extension()))
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .map_err(|_| too_many())?,
        },
        my_cm_hashivault::Extensions::Exactly(pairs) => SignExtensions::Exactly(
            BoundedVec::new(
                pairs
                    .iter()
                    .map(|(name, value)| {
                        Ok((
                            BoundedString::new(name.as_str()).map_err(|_| bad_extension())?,
                            BoundedString::new(value.as_str()).map_err(|_| bad_extension())?,
                        ))
                    })
                    .collect::<Result<Vec<_>, VaultClientError>>()?,
            )
            .map_err(|_| too_many())?,
        ),
    };
    Ok(SshSign {
        mount: text(mount, "mount path")?,
        role: text(role.as_str(), "role")?,
        public_key: key_bytes(&request.public_key)?,
        principals: BoundedVec::new(
            request
                .valid_principals
                .iter()
                .map(|p| {
                    BoundedString::new(p.as_str()).map_err(|_| {
                        VaultClientError::Vault(VaultFailure::Certificate(
                            my_cm_ipc::vault::CertificateProblem::BadPrincipal,
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        )
        .map_err(|_| too_many())?,
        ttl_secs: request
            .ttl
            .map(|ttl| u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX)),
        extensions,
        expected_ca: expected_ca.map(key_bytes).transpose()?,
    })
}

/// The certificate the helper returned, decoded and checked here, its fields compared with the
/// helper's.
fn checked_certificate(
    info: &CertificateInfo,
    request: &SignRequest,
    expected_ca: Option<&PublicKey>,
    now: SystemTime,
) -> Result<UserCertificate, VaultClientError> {
    let certificate = UserCertificate::from_wire(&info.wire)
        .map_err(|_| protocol("a certificate that cannot be read"))?;
    certificate
        .check(request, expected_ca, now)
        .map_err(|error| protocol(format!("a certificate that fails a check ({error})")))?;
    let pairs = |map: &BTreeMap<String, String>| -> Vec<(String, String)> {
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    let helper_pairs = |list: &my_cm_ipc::vault::CertificateOptions| -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.as_str().to_owned()))
            .collect()
    };
    let agrees = certificate.serial() == info.serial
        && certificate.key_id() == info.key_id.as_str()
        && certificate
            .principals()
            .iter()
            .map(String::as_str)
            .eq(info.principals.iter().map(|p| p.as_str()))
        && certificate.valid_after() == info.valid_after
        && certificate.valid_before() == info.valid_before
        && pairs(certificate.extensions()) == helper_pairs(&info.extensions)
        && pairs(certificate.critical_options()) == helper_pairs(&info.critical_options);
    if !agrees {
        return Err(protocol("a certificate whose fields it misstated"));
    }
    Ok(certificate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_are_made_plain_whatever_the_helper_sent() {
        let hostile = BoundedString::truncating("denied\u{1b}[31m\u{202e}red");
        let failure = plain_failure(VaultFailure::Server {
            kind: my_cm_ipc::vault::ServerProblem::PermissionDenied,
            status: 403,
            messages: ServerMessages {
                messages: BoundedVec::new(vec![hostile]).unwrap_or_default(),
                omitted: 0,
            },
        });
        let shown = failure.to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{202e}'),
            "{shown}"
        );
        assert!(shown.starts_with("permission denied (HTTP 403): denied"));
    }

    #[test]
    fn the_configuration_is_checked() {
        assert_eq!(VaultClientConfig::default().check(), Ok(()));
        let mut zero = VaultClientConfig::default();
        zero.timeouts.start = Duration::ZERO;
        assert!(zero.check().is_err());
        let mut long = VaultClientConfig::default();
        long.timeouts.server.request = Duration::from_secs(3601);
        assert!(long.check().is_err());
    }
}
