//! The vault-client helper (ARCHITECTURE 4.5): one request to a HashiCorp Vault or OpenBao
//! server, made with `my-cm-hashivault` inside a confined process, so that what the server sends
//! (HTTP, TLS, JSON, a signed certificate) is parsed outside the main process.
//!
//! Its life:
//!
//! 1. the handshake of `my_cm_ipc::vault` on [`CHANNEL_FD`];
//! 2. the system's CA store is read ([`Trust::system`]), the only files it ever reads, and kept
//!    whether or not the request will want it; a failure is kept too and reported only to a
//!    request that needs that store;
//! 3. confinement: seccomp (no `socket`, `connect`, `bind`, `listen`; `accept4` for an OIDC
//!    sign-in's listeners the broker opened), Landlock with no folder at all, the namespace
//!    walls (it needs no file and no network of its own: every socket comes from the broker,
//!    and a socket keeps working across namespaces), non-dumpable, no core dumps; reduced
//!    isolation only when the user allowed it for sessions;
//! 4. `Ready` with the facts of the confinement, then a current-thread runtime;
//! 5. the one request with its descriptors, each checked on arrival (`my_cm_ipc`'s
//!    [`ConnectedSocket`], [`ListeningSocket`], [`SecretFd`]); the token or password is read
//!    from its `memfd` into wiped memory once, and wiped from the `memfd`;
//! 6. the answer in a sealed `memfd` (`Done`), or `Failed` with the library's error kinds, then
//!    it exits. A channel that closes ends it at once, whatever it was doing.
//!
//! An OIDC sign-in asks the main process to open the provider's page (`OpenUrl`), waits for the
//! browser on the broker's listeners, then asks for a second connection (`NeedSocket`) to
//! complete on, since the browser may take minutes and the first connection may have closed.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use my_cm_hashivault::oidc::{CallbackHost, OidcPending, RedirectUri};
use my_cm_hashivault::{
    AddressError, Client, ClientConfig, Error as VaultError, Extensions, KvEntry, MountPath, Name,
    Namespace, OidcError, SecretPath, SecretText, SecretValue, ServerErrorKind, ServerText,
    SignRequest, Stage, Timeouts, TlsError, TokenLease, TokenType, Trust, VaultAddress, VaultToken,
};
use my_cm_hostkeys::PublicKey;
use my_cm_ipc::vault::{
    AddressProblem, CallbackHostKind, CertificateInfo, CertificateProblem, ConnectionProblem,
    FromVaultClient, KvField, KvListEntry, KvMetadataInfo, Lease, MAX_CA_FILE_BYTES,
    MAX_CREDENTIAL_BYTES, MAX_SERVER_MESSAGES, Metadata, OidcProblem, OidcSignIn, Operation,
    PROTOCOL_VERSION, PasswordMethod, ServerMessages, ServerProblem, SignExtensions, SshSign,
    TimeoutStage, TlsProblem, ToVaultClient, TokenKind, TrustSource, VaultAnswer, VaultFailure,
    VaultRequest, VersionInfo,
};
use my_cm_ipc::{
    AsyncHelperEndpoint, BoundedString, BoundedVec, Channel, ConnectedSocket, FatalKind,
    FatalReport, HelperEndpoint, HelperMessage as _, ListeningSocket, SecretFd, WipedText,
};
use my_cm_sandbox::{Policy, SyscallGroup};
use my_cm_worker::{CHANNEL_FD, Invocation, exit_code};
use zeroize::Zeroizing;

use super::{Hooks, panic, report};

/// The helper's end of its channel.
pub(crate) type Endpoint = HelperEndpoint<ToVaultClient, FromVaultClient>;
/// The same, on the runtime.
type AsyncEndpoint = AsyncHelperEndpoint<ToVaultClient, FromVaultClient>;

/// The helper's life; returns the exit status.
pub(crate) fn run(hooks: &impl Hooks, invocation: Invocation, channel: Channel) -> u8 {
    let endpoint = match Endpoint::handshake(channel, PROTOCOL_VERSION) {
        Ok(endpoint) => endpoint,
        Err(my_cm_ipc::Error::Closed) => return exit_code::SUCCESS,
        Err(_) => return exit_code::FATAL,
    };
    panic::fatal_variant(panic::VAULT_CLIENT_FATAL);
    panic::report_to(CHANNEL_FD);
    hooks.vault_after_handshake(&endpoint);

    // The only files it reads, before confinement; whether it worked is decided per request.
    let system_trust = Trust::system();

    let confined = {
        // SAFETY: descriptor CHANNEL_FD is the channel `endpoint` owns (`channel::take` took
        // that number and `Channel::from_fd` keeps it); the endpoint outlives this borrow and
        // `policy`, both dropped at the end of this block.
        let channel_fd = unsafe { BorrowedFd::borrow_raw(CHANNEL_FD) };
        let mut policy = Policy::new()
            .keep_fd(channel_fd)
            .allow_syscalls(SyscallGroup::AcceptConnections);
        if invocation.allow_reduced_isolation {
            policy = policy.allow_reduced_isolation();
        }
        my_cm_sandbox::confine(&policy)
    };
    let report = match confined {
        Ok(report) => report,
        Err(error) => return fatal(&endpoint, FatalKind::SandboxSetup, &error),
    };
    if let Err(error) = endpoint.send(&FromVaultClient::Ready {
        sandbox: report::to_ipc(&report),
    }) {
        panic::stop_reporting();
        return super::session::exit_after_send_error(&error);
    }
    hooks.vault_after_ready(&endpoint);

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fatal(&endpoint, FatalKind::Internal, &error),
    };
    runtime.block_on(serve(endpoint, system_trust))
}

/// Reports a fatal error on the blocking endpoint and returns the fatal exit status.
fn fatal(endpoint: &Endpoint, kind: FatalKind, error: &dyn std::error::Error) -> u8 {
    let _ = endpoint.send(&FromVaultClient::Fatal {
        report: FatalReport {
            kind,
            detail: report::detail(error),
        },
    });
    panic::stop_reporting();
    exit_code::FATAL
}

/// Why the request ended without an answer.
enum Stop {
    /// The request failed: reported as `Failed`.
    Failed(VaultFailure),
    /// The main process broke the protocol: reported as `Fatal`.
    Protocol(String),
    /// The channel closed: the main process gave up on the request.
    Closed,
    /// The channel failed: nothing can be reported.
    Channel,
}

impl From<VaultFailure> for Stop {
    fn from(failure: VaultFailure) -> Self {
        Self::Failed(failure)
    }
}

impl From<VaultError> for Stop {
    fn from(error: VaultError) -> Self {
        Self::Failed(failure(&error))
    }
}

/// Serves the one request.
async fn serve(endpoint: Endpoint, system_trust: Result<Trust, TlsError>) -> u8 {
    // `into_async` closes the channel if it fails, so the panic hook lets go of it first.
    panic::stop_reporting();
    let Ok(endpoint) = endpoint.into_async() else {
        return exit_code::FATAL;
    };
    panic::report_to(CHANNEL_FD);
    let outcome = match endpoint.recv_with_fds().await {
        Ok((ToVaultClient::Request(request), fds)) => {
            handle(&endpoint, &request, fds, system_trust).await
        }
        Ok((other, _)) => Err(Stop::Protocol(format!("{} before Request", other.name()))),
        Err(my_cm_ipc::Error::Closed) => Err(Stop::Closed),
        Err(error) => Err(Stop::Protocol(format!("the request was refused: {error}"))),
    };
    let sent = match outcome {
        Ok(answer) => send_answer(&endpoint, &answer).await,
        Err(Stop::Failed(failure)) => endpoint.send(&FromVaultClient::Failed { failure }).await,
        Err(Stop::Protocol(detail)) => {
            let _ = endpoint
                .send(&FromVaultClient::Fatal {
                    report: FatalReport {
                        kind: FatalKind::Protocol,
                        detail: BoundedString::truncating(&detail),
                    },
                })
                .await;
            panic::stop_reporting();
            return exit_code::FATAL;
        }
        Err(Stop::Closed) => {
            panic::stop_reporting();
            return exit_code::SUCCESS;
        }
        Err(Stop::Channel) => {
            panic::stop_reporting();
            return exit_code::FATAL;
        }
    };
    panic::stop_reporting();
    match sent {
        Ok(()) | Err(my_cm_ipc::Error::Closed) => exit_code::SUCCESS,
        Err(_) => exit_code::FATAL,
    }
}

/// Encodes the answer into wiped memory, seals it into a `memfd` and sends it. An answer above
/// the protocol's limit is reported as such instead.
async fn send_answer(
    endpoint: &AsyncEndpoint,
    answer: &VaultAnswer,
) -> Result<(), my_cm_ipc::Error> {
    match answer.encode().and_then(|bytes| SecretFd::create(&bytes)) {
        Ok(fd) => {
            endpoint
                .send_with_fds(&FromVaultClient::Done, &[fd.as_fd()])
                .await
        }
        Err(_) => {
            endpoint
                .send(&FromVaultClient::Failed {
                    failure: VaultFailure::AnswerTooLarge,
                })
                .await
        }
    }
}

/// The request's descriptors, checked.
struct Handed {
    socket: tokio::net::TcpStream,
    listeners: Vec<tokio::net::TcpListener>,
    credential: Option<Zeroizing<Vec<u8>>>,
    trust: Trust,
}

/// Checks the descriptors in the order of `request`'s layout and takes them.
fn take_fds(
    request: &VaultRequest,
    fds: Vec<OwnedFd>,
    system_trust: Result<Trust, TlsError>,
) -> Result<Handed, Stop> {
    let refused = |what: &str, error: my_cm_ipc::Error| {
        Stop::Protocol(format!("the {what} was refused: {error}"))
    };
    let layout = request.fd_layout();
    let mut fds = fds.into_iter();
    let mut next = || {
        fds.next()
            .ok_or_else(|| Stop::Protocol("a descriptor is missing".to_owned()))
    };
    let socket = ConnectedSocket::from_fd(next()?).map_err(|e| refused("socket", e))?;
    let socket = tokio_stream(socket.into_tcp_stream())?;
    let mut listeners = Vec::with_capacity(layout.listeners.len());
    for _ in layout.listeners.clone() {
        let listener = ListeningSocket::from_fd(next()?)
            .map_err(|e| refused("listener", e))?
            .into_tcp_listener();
        let listener = listener
            .set_nonblocking(true)
            .and_then(|()| tokio::net::TcpListener::from_std(listener))
            .map_err(|error| Stop::Protocol(format!("a listener cannot be used: {error}")))?;
        listeners.push(listener);
    }
    let credential = match layout.credential {
        Some(_) => Some(
            SecretFd::from_fd(next()?, MAX_CREDENTIAL_BYTES)
                .and_then(SecretFd::read_and_wipe)
                .map_err(|e| refused("credential", e))?,
        ),
        None => None,
    };
    let trust = match request.trust {
        TrustSource::CaFile => {
            let pem = SecretFd::from_fd(next()?, MAX_CA_FILE_BYTES)
                .and_then(SecretFd::read_and_wipe)
                .map_err(|e| refused("CA file", e))?;
            Trust::from_pem(&pem).map_err(|error| Stop::Failed(tls_failure(&error)))?
        }
        TrustSource::System => system_trust.map_err(|error| Stop::Failed(tls_failure(&error)))?,
    };
    Ok(Handed {
        socket,
        listeners,
        credential,
        trust,
    })
}

/// A checked socket on the runtime.
fn tokio_stream(stream: std::net::TcpStream) -> Result<tokio::net::TcpStream, Stop> {
    stream
        .set_nonblocking(true)
        .and_then(|()| tokio::net::TcpStream::from_std(stream))
        .map_err(|error| Stop::Protocol(format!("the socket cannot be used: {error}")))
}

/// The credential as text, read once from wiped memory into the library's wiped type.
fn credential_text(credential: Option<&Zeroizing<Vec<u8>>>) -> Result<SecretText, Stop> {
    let bytes = credential.ok_or_else(|| Stop::Protocol("no credential came".to_owned()))?;
    let text = std::str::from_utf8(bytes).map_err(|_| VaultFailure::CredentialRefused)?;
    Ok(SecretText::copy_from(text))
}

/// The credential as a Vault token.
fn credential_token(credential: Option<&Zeroizing<Vec<u8>>>) -> Result<VaultToken, Stop> {
    VaultToken::new(credential_text(credential)?)
        .map_err(|_| Stop::Failed(VaultFailure::CredentialRefused))
}

/// Runs the request.
async fn handle(
    endpoint: &AsyncEndpoint,
    request: &VaultRequest,
    fds: Vec<OwnedFd>,
    system_trust: Result<Trust, TlsError>,
) -> Result<VaultAnswer, Stop> {
    let handed = take_fds(request, fds, system_trust)?;
    let config = ClientConfig {
        address: VaultAddress::parse(&request.address).map_err(address_failure)?,
        namespace: request
            .namespace
            .as_deref()
            .map(Namespace::parse)
            .transpose()
            .map_err(address_failure)?,
        trust: handed.trust,
        timeouts: Timeouts {
            handshake: request.timeouts.handshake(),
            request: request.timeouts.request(),
        },
    };
    let credential = handed.credential.as_ref();
    let mut client =
        with_channel(endpoint, Client::connect(config.clone(), handed.socket)).await??;
    match &request.operation {
        Operation::KvRead {
            mount,
            path,
            version,
        } => {
            let (token, mount, path) = (
                credential_token(credential)?,
                mount_path(mount)?,
                secret_path(path)?,
            );
            let secret =
                with_channel(endpoint, client.kv_read(&token, &mount, &path, *version)).await??;
            let mut fields = Vec::with_capacity(secret.fields.len());
            for (name, value) in &secret.fields {
                fields.push(KvField {
                    name: bounded(name)?,
                    value: WipedText::copy_from(value.expose_secret())
                        .map_err(|_| VaultFailure::AnswerTooLarge)?,
                    json: matches!(value, SecretValue::Json(_)),
                });
            }
            Ok(VaultAnswer::KvSecret {
                fields: bounded_vec(fields)?,
                version: version_info(&secret.version)?,
            })
        }
        Operation::KvMetadata { mount, path } => {
            let (token, mount, path) = (
                credential_token(credential)?,
                mount_path(mount)?,
                secret_path(path)?,
            );
            let metadata =
                with_channel(endpoint, client.kv_metadata(&token, &mount, &path)).await??;
            let versions = metadata
                .versions
                .values()
                .map(version_info)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(VaultAnswer::KvMetadata(KvMetadataInfo {
                current_version: metadata.current_version,
                oldest_version: metadata.oldest_version,
                max_versions: metadata.max_versions,
                created_time: bounded(&metadata.created_time)?,
                updated_time: bounded(&metadata.updated_time)?,
                custom_metadata: metadata_entries(&metadata.custom_metadata)?,
                versions: bounded_vec(versions)?,
            }))
        }
        Operation::KvList { mount, path } => {
            let (token, mount, path) = (
                credential_token(credential)?,
                mount_path(mount)?,
                secret_path(path)?,
            );
            let entries = with_channel(endpoint, client.kv_list(&token, &mount, &path)).await??;
            let entries = entries
                .iter()
                .map(|entry| {
                    let (name, folder) = match entry {
                        KvEntry::Secret(name) => (name, false),
                        KvEntry::Folder(name) => (name, true),
                    };
                    Ok(KvListEntry {
                        name: bounded(name)?,
                        folder,
                    })
                })
                .collect::<Result<Vec<_>, Stop>>()?;
            Ok(VaultAnswer::KvList {
                entries: bounded_vec(entries)?,
            })
        }
        Operation::SshSign(sign) => {
            let (sign_request, expected_ca) = sign_request(sign)?;
            let (token, mount, role) = (
                credential_token(credential)?,
                mount_path(&sign.mount)?,
                name(&sign.role)?,
            );
            let certificate = with_channel(
                endpoint,
                client.ssh_sign(&token, &mount, &role, &sign_request, expected_ca.as_ref()),
            )
            .await??;
            certificate_answer(&certificate)
        }
        Operation::SshCaPublicKey { mount } => {
            let mount = mount_path(mount)?;
            let key = with_channel(endpoint, client.ssh_ca_public_key(&mount)).await??;
            let wire = key
                .to_wire()
                .map_err(|_| VaultFailure::Certificate(CertificateProblem::Unreadable))?;
            Ok(VaultAnswer::CaPublicKey {
                key: bounded_vec(wire)?,
            })
        }
        Operation::SignInPassword {
            method,
            mount,
            username,
        } => {
            let (password, mount, username) = (
                credential_text(credential)?,
                mount_path(mount)?,
                name(username)?,
            );
            let signed_in = match method {
                PasswordMethod::Userpass => {
                    with_channel(
                        endpoint,
                        client.sign_in_userpass(&mount, &username, &password),
                    )
                    .await??
                }
                PasswordMethod::Ldap => {
                    with_channel(endpoint, client.sign_in_ldap(&mount, &username, &password))
                        .await??
                }
            };
            signed_in_answer(&signed_in.token, &signed_in.lease, signed_in.token_type)
        }
        Operation::SignInOidc(oidc) => {
            sign_in_oidc(endpoint, client, &config, oidc, &handed.listeners).await
        }
        Operation::LookupSelf => {
            let token = credential_token(credential)?;
            let info = with_channel(endpoint, client.lookup_self(&token)).await??;
            Ok(VaultAnswer::TokenInfo {
                lease: lease(&info.lease),
                token_type: token_kind(info.token_type),
                display_name: server_messages(&info.display_name),
            })
        }
        Operation::RenewSelf { increment_secs } => {
            let token = credential_token(credential)?;
            let increment = increment_secs.map(|secs| Duration::from_secs(u64::from(secs)));
            let renewed = with_channel(endpoint, client.renew_self(&token, increment)).await??;
            Ok(VaultAnswer::Renewed {
                lease: lease(&renewed.lease),
                capped: renewed.capped,
            })
        }
        Operation::RevokeSelf => {
            let token = credential_token(credential)?;
            with_channel(endpoint, client.revoke_self(&token)).await??;
            Ok(VaultAnswer::Revoked)
        }
    }
}

/// Runs `work` while watching the channel: the main process sends nothing while a request runs,
/// so anything it sends is a protocol error, and a channel that closes ends the request at once.
async fn with_channel<T>(
    endpoint: &AsyncEndpoint,
    work: impl Future<Output = T>,
) -> Result<T, Stop> {
    tokio::select! {
        done = work => Ok(done),
        message = endpoint.recv_with_fds() => Err(match message {
            Ok((message, _)) => Stop::Protocol(format!("{} during a request", message.name())),
            Err(my_cm_ipc::Error::Closed) => Stop::Closed,
            Err(_) => Stop::Channel,
        }),
    }
}

/// An OIDC sign-in: begin, `OpenUrl`, the browser's return, `NeedSocket`, complete.
async fn sign_in_oidc(
    endpoint: &AsyncEndpoint,
    mut client: Client,
    config: &ClientConfig,
    oidc: &OidcSignIn,
    listeners: &[tokio::net::TcpListener],
) -> Result<VaultAnswer, Stop> {
    let host = match oidc.callback_host {
        CallbackHostKind::Localhost => CallbackHost::Localhost,
        CallbackHostKind::Ipv4Loopback => CallbackHost::Ipv4Loopback,
    };
    let redirect = RedirectUri::new(host, oidc.callback_port.get())
        .map_err(|error| failure(&VaultError::Oidc(error)))?;
    let mount = mount_path(&oidc.mount)?;
    let role = oidc.role.as_ref().map(|role| name(role)).transpose()?;
    let pending: OidcPending = with_channel(
        endpoint,
        client.oidc_begin(&mount, role.as_ref(), &redirect),
    )
    .await??;
    drop(client);
    let url = BoundedString::new(pending.auth_url())
        .map_err(|_| failure(&VaultError::Oidc(OidcError::BadAuthUrl)))?;
    send(endpoint, &FromVaultClient::OpenUrl { url }).await?;
    let callback = with_channel(
        endpoint,
        my_cm_hashivault::wait_for_callback(&pending, listeners, oidc.wait_secs.get()),
    )
    .await??;
    send(endpoint, &FromVaultClient::NeedSocket).await?;
    let socket = match endpoint.recv_with_fds().await {
        Ok((ToVaultClient::Socket, mut fds)) => fds
            .pop()
            .ok_or_else(|| Stop::Protocol("a descriptor is missing".to_owned()))?,
        Ok((other, _)) => {
            return Err(Stop::Protocol(format!(
                "{} instead of Socket",
                other.name()
            )));
        }
        Err(my_cm_ipc::Error::Closed) => return Err(Stop::Closed),
        Err(error) => return Err(Stop::Protocol(format!("the socket was refused: {error}"))),
    };
    let socket = ConnectedSocket::from_fd(socket)
        .map_err(|error| Stop::Protocol(format!("the socket was refused: {error}")))?;
    let stream = tokio_stream(socket.into_tcp_stream())?;
    let mut client = with_channel(endpoint, Client::connect(config.clone(), stream)).await??;
    let signed_in = with_channel(endpoint, client.oidc_complete(&pending, callback)).await??;
    signed_in_answer(&signed_in.token, &signed_in.lease, signed_in.token_type)
}

/// Sends a message, mapping the channel's errors.
async fn send(endpoint: &AsyncEndpoint, message: &FromVaultClient) -> Result<(), Stop> {
    endpoint.send(message).await.map_err(|error| match error {
        my_cm_ipc::Error::Closed => Stop::Closed,
        _ => Stop::Channel,
    })
}

/// A sign-in's answer.
fn signed_in_answer(
    token: &VaultToken,
    token_lease: &TokenLease,
    token_type: TokenType,
) -> Result<VaultAnswer, Stop> {
    Ok(VaultAnswer::SignedIn {
        token: WipedText::copy_from(token.expose_secret())
            .map_err(|_| VaultFailure::AnswerTooLarge)?,
        lease: lease(token_lease),
        token_type: token_kind(token_type),
    })
}

/// A signed certificate's answer: its wire bytes and the fields the library read.
fn certificate_answer(
    certificate: &my_cm_hashivault::UserCertificate,
) -> Result<VaultAnswer, Stop> {
    let text_pairs = |map: &BTreeMap<String, String>| {
        bounded_vec(
            map.iter()
                .map(|(name, value)| Ok((bounded(name)?, bounded(value)?)))
                .collect::<Result<Vec<_>, Stop>>()?,
        )
    };
    Ok(VaultAnswer::Certificate(CertificateInfo {
        wire: bounded_vec(certificate.to_wire().to_vec())?,
        serial: certificate.serial(),
        key_id: bounded(certificate.key_id())?,
        principals: bounded_vec(
            certificate
                .principals()
                .iter()
                .map(|p| bounded(p))
                .collect::<Result<Vec<_>, _>>()?,
        )?,
        valid_after: certificate.valid_after(),
        valid_before: certificate.valid_before(),
        extensions: text_pairs(certificate.extensions())?,
        critical_options: text_pairs(certificate.critical_options())?,
    }))
}

/// The signing request and the CA to expect, from the message.
fn sign_request(sign: &SshSign) -> Result<(SignRequest, Option<PublicKey>), Stop> {
    let bad_key = || Stop::Failed(VaultFailure::Certificate(CertificateProblem::BadPublicKey));
    let public_key = PublicKey::from_wire(&sign.public_key).map_err(|_| bad_key())?;
    let expected_ca = sign
        .expected_ca
        .as_ref()
        .map(|key| PublicKey::from_wire(key).map_err(|_| bad_key()))
        .transpose()?;
    let extensions = match &sign.extensions {
        SignExtensions::RoleDefault { accepted } => Extensions::RoleDefault {
            accepted: accepted
                .iter()
                .map(|name| name.as_str().to_owned())
                .collect::<BTreeSet<_>>(),
        },
        SignExtensions::Exactly(pairs) => Extensions::Exactly(
            pairs
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_str().to_owned()))
                .collect(),
        ),
    };
    let request = SignRequest {
        public_key,
        valid_principals: sign
            .principals
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        ttl: sign
            .ttl_secs
            .map(|secs| Duration::from_secs(u64::from(secs))),
        extensions,
    };
    Ok((request, expected_ca))
}

fn mount_path(text: &str) -> Result<MountPath, Stop> {
    MountPath::parse(text).map_err(address_failure)
}

fn secret_path(text: &str) -> Result<SecretPath, Stop> {
    SecretPath::parse(text).map_err(address_failure)
}

fn name(text: &str) -> Result<Name, Stop> {
    Name::parse(text).map_err(address_failure)
}

/// A server's text, within the answer's bound: above it, the answer is too large (never cut,
/// which could make two names one).
fn bounded<const MAX: usize>(text: &str) -> Result<BoundedString<MAX>, Stop> {
    BoundedString::new(text).map_err(|_| Stop::Failed(VaultFailure::AnswerTooLarge))
}

fn bounded_vec<T, const MAX: usize>(items: Vec<T>) -> Result<BoundedVec<T, MAX>, Stop> {
    BoundedVec::new(items).map_err(|_| Stop::Failed(VaultFailure::AnswerTooLarge))
}

fn metadata_entries(map: &BTreeMap<String, String>) -> Result<Metadata, Stop> {
    bounded_vec(
        map.iter()
            .map(|(key, value)| Ok((bounded(key)?, bounded(value)?)))
            .collect::<Result<Vec<_>, Stop>>()?,
    )
}

fn version_info(version: &my_cm_hashivault::VersionMetadata) -> Result<VersionInfo, Stop> {
    Ok(VersionInfo {
        version: version.version,
        created_time: bounded(&version.created_time)?,
        deletion_time: bounded(&version.deletion_time)?,
        destroyed: version.destroyed,
        custom_metadata: metadata_entries(&version.custom_metadata)?,
    })
}

fn lease(lease: &TokenLease) -> Lease {
    Lease::new(lease.ttl().as_secs(), lease.renewable())
}

fn token_kind(token_type: TokenType) -> TokenKind {
    match token_type {
        TokenType::Service => TokenKind::Service,
        TokenType::Batch => TokenKind::Batch,
        _ => TokenKind::Unknown,
    }
}

fn server_messages(text: &ServerText) -> ServerMessages {
    ServerMessages {
        messages: BoundedVec::new(
            text.messages()
                .iter()
                .take(MAX_SERVER_MESSAGES)
                .map(|message| BoundedString::truncating(message))
                .collect(),
        )
        .unwrap_or_default(),
        omitted: u32::try_from(text.omitted()).unwrap_or(u32::MAX),
    }
}

fn address_failure(error: AddressError) -> Stop {
    Stop::Failed(VaultFailure::Address(address_problem(&error)))
}

fn address_problem(error: &AddressError) -> AddressProblem {
    match error {
        AddressError::Scheme => AddressProblem::Scheme,
        AddressError::PlainHttpToRemoteHost => AddressProblem::PlainHttpToRemoteHost,
        AddressError::UserInfo => AddressProblem::UserInfo,
        AddressError::QueryOrFragment => AddressProblem::QueryOrFragment,
        AddressError::Host => AddressProblem::Host,
        AddressError::Port => AddressProblem::Port,
        AddressError::Segment => AddressProblem::Segment,
        AddressError::TooLong => AddressProblem::TooLong,
        AddressError::Namespace => AddressProblem::Namespace,
        _ => AddressProblem::Other,
    }
}

fn tls_failure(error: &TlsError) -> VaultFailure {
    VaultFailure::Tls(match error {
        TlsError::UnknownIssuer => TlsProblem::UnknownIssuer,
        TlsError::WrongName => TlsProblem::WrongName,
        TlsError::Expired => TlsProblem::Expired,
        TlsError::NotValidYet => TlsProblem::NotValidYet,
        TlsError::Revoked => TlsProblem::Revoked,
        TlsError::BadCertificate => TlsProblem::BadCertificate,
        TlsError::Handshake => TlsProblem::Handshake,
        TlsError::CaFile => TlsProblem::CaFile,
        TlsError::NoSystemRoots => TlsProblem::NoSystemRoots,
        _ => TlsProblem::Other,
    })
}

fn connection_problem(kind: std::io::ErrorKind) -> ConnectionProblem {
    use std::io::ErrorKind as K;
    match kind {
        K::ConnectionReset => ConnectionProblem::Reset,
        K::ConnectionAborted => ConnectionProblem::Aborted,
        K::UnexpectedEof => ConnectionProblem::UnexpectedEof,
        K::BrokenPipe => ConnectionProblem::BrokenPipe,
        K::TimedOut => ConnectionProblem::TimedOut,
        K::ConnectionRefused => ConnectionProblem::Refused,
        _ => ConnectionProblem::Other,
    }
}

/// The library's error as the protocol's failure: kinds, and Vault's messages already escaped.
fn failure(error: &VaultError) -> VaultFailure {
    match error {
        VaultError::Address(error) => VaultFailure::Address(address_problem(error)),
        VaultError::Tls(error) => tls_failure(error),
        VaultError::Connection { kind } => VaultFailure::Connection(connection_problem(*kind)),
        VaultError::Http => VaultFailure::Http,
        VaultError::Timeout { stage, after } => VaultFailure::Timeout {
            stage: match stage {
                Stage::Handshake => TimeoutStage::Handshake,
                Stage::Request => TimeoutStage::Request,
                Stage::OidcCallback => TimeoutStage::OidcCallback,
                _ => TimeoutStage::Other,
            },
            after_secs: u32::try_from(after.as_secs()).unwrap_or(u32::MAX),
        },
        VaultError::ResponseTooLarge { limit } => VaultFailure::ResponseTooLarge {
            limit: u32::try_from(*limit).unwrap_or(u32::MAX),
        },
        VaultError::TooDeep => VaultFailure::TooDeep,
        VaultError::Malformed(malformed) => VaultFailure::Malformed {
            what: BoundedString::truncating(malformed.what),
        },
        VaultError::RedirectedElsewhere { target } => VaultFailure::RedirectedElsewhere {
            target: server_messages(target),
        },
        VaultError::BadRedirect => VaultFailure::BadRedirect,
        VaultError::Server {
            kind,
            status,
            messages,
        } => VaultFailure::Server {
            kind: match kind {
                ServerErrorKind::BadRequest => ServerProblem::BadRequest,
                ServerErrorKind::PermissionDenied => ServerProblem::PermissionDenied,
                ServerErrorKind::NotFound => ServerProblem::NotFound,
                ServerErrorKind::UnsupportedOperation => ServerProblem::UnsupportedOperation,
                ServerErrorKind::RateLimited => ServerProblem::RateLimited,
                ServerErrorKind::Internal => ServerProblem::Internal,
                ServerErrorKind::BadGateway => ServerProblem::BadGateway,
                ServerErrorKind::Unavailable => ServerProblem::Unavailable,
                ServerErrorKind::Inconsistent => ServerProblem::Inconsistent,
                _ => ServerProblem::Other,
            },
            status: *status,
            messages: server_messages(messages),
        },
        VaultError::VersionDeleted => VaultFailure::VersionDeleted,
        VaultError::VersionDestroyed => VaultFailure::VersionDestroyed,
        VaultError::MfaRequired => VaultFailure::MfaRequired,
        VaultError::RandomUnavailable => VaultFailure::RandomUnavailable,
        VaultError::Certificate(error) => VaultFailure::Certificate(certificate_problem(error)),
        VaultError::Oidc(error) => VaultFailure::Oidc(oidc_problem(error)),
        _ => VaultFailure::Other,
    }
}

fn certificate_problem(error: &my_cm_hashivault::CertificateCheckError) -> CertificateProblem {
    use my_cm_hashivault::CertificateCheckError as E;
    match error {
        E::BadPrincipal => CertificateProblem::BadPrincipal,
        E::TooMany => CertificateProblem::TooMany,
        E::BadExtension => CertificateProblem::BadExtension,
        E::WrongExtensions => CertificateProblem::WrongExtensions,
        E::ZeroTtl => CertificateProblem::ZeroTtl,
        E::Unreadable => CertificateProblem::Unreadable,
        E::BadSignature => CertificateProblem::BadSignature,
        E::NotAUserCertificate => CertificateProblem::NotAUserCertificate,
        E::WrongKey => CertificateProblem::WrongKey,
        E::WrongPrincipals => CertificateProblem::WrongPrincipals,
        E::NoPrincipals => CertificateProblem::NoPrincipals,
        E::NotYetValid => CertificateProblem::NotYetValid,
        E::Expired => CertificateProblem::Expired,
        E::LongerThanAsked => CertificateProblem::LongerThanAsked,
        E::WrongAuthority => CertificateProblem::WrongAuthority,
        E::SerialMismatch => CertificateProblem::SerialMismatch,
        _ => CertificateProblem::Other,
    }
}

fn oidc_problem(error: &OidcError) -> OidcProblem {
    match error {
        OidcError::NoAuthUrl => OidcProblem::NoAuthUrl,
        OidcError::BadAuthUrl => OidcProblem::BadAuthUrl,
        OidcError::BadListener => OidcProblem::BadListener,
        OidcError::Listener(kind) => OidcProblem::Listener(connection_problem(*kind)),
        OidcError::Provider { error, description } => OidcProblem::Provider {
            error: server_messages(error),
            description: server_messages(description),
        },
        OidcError::NoCode => OidcProblem::NoCode,
        OidcError::BrowserNotOpened => OidcProblem::BrowserNotOpened,
        _ => OidcProblem::Other,
    }
}
