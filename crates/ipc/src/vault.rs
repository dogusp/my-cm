//! The messages between the main process and the vault-client helper (ARCHITECTURE sections 2.3
//! and 4.5), on a typed helper channel ([`crate::AsyncHelperClient`],
//! [`crate::HelperEndpoint`]): the handshake, packets and bounds are the helper channel's.
//!
//! The helper is started for one request and ends after it. The order:
//!
//! 1. the helper confines itself and sends [`FromVaultClient::Ready`] with the facts of its
//!    confinement (or [`FromVaultClient::Fatal`]); nothing is sent to it before;
//! 2. the main process sends [`ToVaultClient::Request`], with its descriptors in this order
//!    ([`VaultRequest::fd_count`]): the socket the broker connected to the server's address
//!    (always); for an OIDC sign-in, the one or two loopback listeners the broker opened for the
//!    browser's return; the credential the operation needs (the Vault token, or the password of a
//!    `userpass` or `ldap` sign-in) as a one-shot sealed `memfd` ([`crate::SecretFd`]), never in
//!    the message; and the CA file the user chose, as a sealed `memfd` too;
//! 3. during an OIDC sign-in only, the helper asks the main process to open the provider's
//!    page ([`FromVaultClient::OpenUrl`], once), then, when the browser came back, for a new
//!    connection to complete the sign-in on ([`FromVaultClient::NeedSocket`], once), which the
//!    main process sends as [`ToVaultClient::Socket`];
//! 4. the helper answers once: [`FromVaultClient::Done`] with the answer in a sealed `memfd`
//!    ([`VaultAnswer`], decoded from it with the bounds below; a KV secret's values and a
//!    sign-in's token are wiped text, [`WipedText`]), or [`FromVaultClient::Failed`] with the
//!    library's error kinds and Vault's messages, escaped by the helper ([`VaultFailure`]).
//!
//! Every variable-length field is bounded while it is decoded; numbers that have a range are
//! checked while decoded too. The main process treats all of it as written by someone else: the
//! helper parses what a server sent, and may have been taken over by it. The bounds are chosen
//! so the largest request fits one packet (a test proves it) and the largest answer fits
//! [`MAX_ANSWER_BYTES`]; a value beyond them is an error of its own, never cut.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::bounded::{BoundedString, BoundedVec};
use crate::error::{CodecError, Error, LengthError};
use crate::helper::HelperMessage;
use crate::message::{FatalReport, SandboxReport};
use crate::wiped::WipedText;

/// The version of the vault-client helper's protocol, checked in the handshake. It changes
/// whenever an encoded message or answer changes.
pub const PROTOCOL_VERSION: u32 = 1;

/// The longest server address, in bytes (`my_cm_hashivault::MAX_ADDRESS_LEN`).
pub const MAX_ADDRESS_LEN: usize = 2048;
/// The longest namespace, mount or secret path, in bytes (`my_cm_hashivault::MAX_PATH_LEN`).
pub const MAX_PATH_LEN: usize = 4096;
/// The longest role or user name, in bytes (`my_cm_hashivault::MAX_SEGMENT_LEN`).
pub const MAX_NAME_LEN: usize = 512;
/// The longest public key, in its wire encoding (an RSA key of 16,384 bits is about 2 KiB).
pub const MAX_KEY_BYTES: usize = 8 * 1024;
/// The most principals a signing request names. Fewer than the library's 256, so the largest
/// request fits one packet.
pub const MAX_PRINCIPALS: usize = 64;
/// The longest principal, in bytes (the library's limit).
pub const MAX_PRINCIPAL_LEN: usize = 255;
/// The most extensions a signing request names. Fewer than the library's 64, for the packet.
pub const MAX_EXTENSIONS: usize = 16;
/// The longest extension name, in bytes (the library's limit).
pub const MAX_EXTENSION_NAME: usize = 128;
/// The longest extension value a request names, in bytes. Shorter than the library's 1,024, for
/// the packet; OpenSSH's own extensions have empty values.
pub const MAX_EXTENSION_VALUE: usize = 256;
/// The longest authorisation URL, in bytes (`my_cm_hashivault::oidc::MAX_AUTH_URL`).
pub const MAX_AUTH_URL_LEN: usize = 16 * 1024;
/// The longest credential handed to the helper (a token or a password), in bytes.
pub const MAX_CREDENTIAL_BYTES: usize = 4096;
/// The largest CA file handed to the helper, in bytes (`my_cm_hashivault::MAX_CA_FILE`).
pub const MAX_CA_FILE_BYTES: usize = 1 << 20;
/// The largest answer, in bytes: a KV answer is at most 1 MiB from the server, its field names
/// escaped.
pub const MAX_ANSWER_BYTES: usize = crate::secret_fd::MAX_SECRET_FD_BYTES;
/// The most messages of Vault's kept in a failure (`my_cm_hashivault::MAX_SERVER_MESSAGES`).
pub const MAX_SERVER_MESSAGES: usize = 4;
/// The longest message of Vault's kept, in bytes: 256 characters, each escaped as at most
/// `\u{feff}`, and the `…` of a cut one.
pub const MAX_SERVER_MESSAGE_BYTES: usize = 256 * 8 + 3;
/// The longest description the helper gives of what it was reading, in bytes.
pub const MAX_WHAT_LEN: usize = 64;
/// The most fields of a KV secret (`my_cm_hashivault::MAX_FIELDS`).
pub const MAX_FIELDS: usize = 4096;
/// The longest field name, escaped, in bytes: 1,024 bytes from the server, each character
/// written as at most an 8-byte escape.
pub const MAX_FIELD_NAME_BYTES: usize = 8 * 1024;
/// The longest field value, in bytes: a server's whole answer.
pub const MAX_FIELD_VALUE_BYTES: usize = 1 << 20;
/// The longest time stamp, in bytes (RFC 3339 with nanoseconds is 35).
pub const MAX_TIME_LEN: usize = 64;
/// The most custom metadata entries (`my_cm_hashivault::MAX_CUSTOM_METADATA`).
pub const MAX_METADATA_ENTRIES: usize = 256;
/// The longest custom metadata key or value, escaped, in bytes.
pub const MAX_METADATA_TEXT: usize = 4096;
/// The most versions of a secret's metadata (`my_cm_hashivault::MAX_VERSIONS`).
pub const MAX_VERSIONS: usize = 10_000;
/// The most names of a listing (`my_cm_hashivault::MAX_LIST_ENTRIES`).
pub const MAX_LIST_ENTRIES: usize = 100_000;
/// The longest name in a listing, in bytes.
pub const MAX_LIST_NAME: usize = 4096;
/// The largest certificate, in its wire encoding (`my_cm_hostkeys::MAX_KEY_BLOB`).
pub const MAX_CERTIFICATE_BYTES: usize = 32 * 1024;
/// The most principals of a signed certificate (`my_cm_hostkeys`' bound).
pub const MAX_CERTIFICATE_PRINCIPALS: usize = 256;
/// The longest key id, extension or critical option name or value of a certificate, escaped, in
/// bytes.
pub const MAX_CERTIFICATE_TEXT: usize = 8 * 1024;
/// The most extensions or critical options of a signed certificate.
pub const MAX_CERTIFICATE_OPTIONS: usize = 64;
/// The longest token, in bytes (`my_cm_hashivault::MAX_TOKEN_LEN`).
pub const MAX_TOKEN_BYTES: usize = 4096;
/// The longest time to live taken from a server, in seconds: ten years
/// (`my_cm_hashivault::MAX_TTL`).
pub const MAX_TTL_SECS: u64 = 10 * 365 * 24 * 3600;
/// The longest timeout a request may carry, in milliseconds: an hour.
pub const MAX_TIMEOUT_MS: u32 = 3_600_000;
/// The longest wait for the browser, in seconds (`my_cm_hashivault::MAX_CALLBACK_TIMEOUT`).
pub const MAX_OIDC_WAIT_SECS: u32 = 600;

/// A namespace, mount path or secret path, as text the helper parses with the library's rules.
pub type VaultPath = BoundedString<MAX_PATH_LEN>;
/// A role or user name, as text the helper parses with the library's rules.
pub type VaultName = BoundedString<MAX_NAME_LEN>;
/// A public key in its SSH wire encoding.
pub type KeyBytes = BoundedVec<u8, MAX_KEY_BYTES>;

/// Messages from the main process to the vault-client helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToVaultClient {
    /// The one request, after [`FromVaultClient::Ready`]. Carries
    /// [`VaultRequest::fd_count`] descriptors, in the order of the module documentation. Boxed:
    /// it is far larger than the other message.
    Request(Box<VaultRequest>),
    /// The connection an OIDC sign-in completes on, answering [`FromVaultClient::NeedSocket`].
    /// Carries one descriptor: a connected TCP socket to the server's address.
    Socket,
}

/// Messages from the vault-client helper to the main process. Everything here may be written by
/// a helper a server took over: decoded with bounds and checked before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromVaultClient {
    /// Confined and ready for the request: the facts of the confinement, as a worker reports
    /// them.
    Ready {
        /// What confinement the helper achieved.
        sandbox: SandboxReport,
    },
    /// The helper cannot go on and is about to exit.
    Fatal {
        /// What went wrong; its detail is shown as plain text only.
        report: FatalReport,
    },
    /// Open the provider's sign-in page in the browser (an OIDC sign-in only, once). The main
    /// process checks it is the page of the sign-in it asked for before it passes it on.
    OpenUrl {
        /// The authorisation URL Vault gave.
        url: BoundedString<MAX_AUTH_URL_LEN>,
    },
    /// The browser came back: send a new connection to complete the sign-in on (an OIDC
    /// sign-in only, once, after [`FromVaultClient::OpenUrl`]).
    NeedSocket,
    /// The answer. Carries one descriptor: a sealed `memfd` holding a [`VaultAnswer`] of at
    /// most [`MAX_ANSWER_BYTES`].
    Done,
    /// The request failed.
    Failed {
        /// Why.
        failure: VaultFailure,
    },
}

impl HelperMessage for ToVaultClient {
    fn name(&self) -> &'static str {
        match self {
            Self::Request(_) => "Request",
            Self::Socket => "Socket",
        }
    }

    fn fd_count(&self) -> usize {
        match self {
            Self::Request(request) => request.fd_count(),
            Self::Socket => 1,
        }
    }
}

impl HelperMessage for FromVaultClient {
    fn name(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "Ready",
            Self::Fatal { .. } => "Fatal",
            Self::OpenUrl { .. } => "OpenUrl",
            Self::NeedSocket => "NeedSocket",
            Self::Done => "Done",
            Self::Failed { .. } => "Failed",
        }
    }

    fn fd_count(&self) -> usize {
        match self {
            Self::Done => 1,
            Self::Ready { .. }
            | Self::Fatal { .. }
            | Self::OpenUrl { .. }
            | Self::NeedSocket
            | Self::Failed { .. } => 0,
        }
    }
}

/// What the main process asks the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRequest {
    /// The server's address, as `VAULT_ADDR` writes it.
    pub address: BoundedString<MAX_ADDRESS_LEN>,
    /// The namespace, if any.
    pub namespace: Option<VaultPath>,
    /// Whom the server's certificate must chain to.
    pub trust: TrustSource,
    /// How long the helper waits for the server.
    pub timeouts: RequestTimeouts,
    /// What to do.
    pub operation: Operation,
}

/// Where a request's descriptors are in its packet ([`VaultRequest::fd_layout`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdLayout {
    /// The connected socket: always the first.
    pub socket: usize,
    /// The listeners: these positions, after the socket.
    pub listeners: std::ops::Range<usize>,
    /// The credential, when the operation needs one.
    pub credential: Option<usize>,
    /// The CA file, when the trust is a chosen file.
    pub ca_file: Option<usize>,
}

impl VaultRequest {
    /// How many descriptors travel with the request: the socket, the listeners, the credential
    /// and the CA file.
    pub fn fd_count(&self) -> usize {
        let layout = self.fd_layout();
        [layout.credential, layout.ca_file]
            .into_iter()
            .flatten()
            .count()
            + 1
            + layout.listeners.len()
    }

    /// Where each descriptor is.
    pub fn fd_layout(&self) -> FdLayout {
        let listeners = self.operation.listeners();
        let mut next = 1 + listeners;
        let credential = (self.operation.credential() != Credential::None).then(|| {
            next += 1;
            next - 1
        });
        let ca_file = matches!(self.trust, TrustSource::CaFile).then_some(next);
        FdLayout {
            socket: 0,
            listeners: 1..1 + listeners,
            credential,
            ca_file,
        }
    }
}

/// Whom a server's certificate must chain to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustSource {
    /// The system's CA store, which the helper read before it confined itself.
    System,
    /// Only the CAs of the file the user chose, which the main process opened: its bytes come as
    /// a sealed `memfd` of at most [`MAX_CA_FILE_BYTES`].
    CaFile,
}

/// How long the helper waits for the server: the TLS handshake, and each request with its whole
/// answer. Each is 1 ms to an hour, also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TimeoutsWire", into = "TimeoutsWire")]
pub struct RequestTimeouts {
    handshake_ms: u32,
    request_ms: u32,
}

impl RequestTimeouts {
    /// The timeouts, if each is 1 ms to an hour.
    pub fn new(handshake: std::time::Duration, request: std::time::Duration) -> Option<Self> {
        let millis = |duration: std::time::Duration| {
            u32::try_from(duration.as_millis())
                .ok()
                .filter(|ms| (1..=MAX_TIMEOUT_MS).contains(ms))
        };
        Some(Self {
            handshake_ms: millis(handshake)?,
            request_ms: millis(request)?,
        })
    }

    /// The handshake's timeout.
    pub fn handshake(&self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(self.handshake_ms))
    }

    /// A request's timeout.
    pub fn request(&self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(self.request_ms))
    }
}

#[derive(Serialize, Deserialize)]
struct TimeoutsWire {
    handshake_ms: u32,
    request_ms: u32,
}

impl TryFrom<TimeoutsWire> for RequestTimeouts {
    type Error = &'static str;

    fn try_from(wire: TimeoutsWire) -> Result<Self, &'static str> {
        let valid = |ms: u32| (1..=MAX_TIMEOUT_MS).contains(&ms);
        if valid(wire.handshake_ms) && valid(wire.request_ms) {
            Ok(Self {
                handshake_ms: wire.handshake_ms,
                request_ms: wire.request_ms,
            })
        } else {
            Err("a timeout is not between 1 ms and an hour")
        }
    }
}

impl From<RequestTimeouts> for TimeoutsWire {
    fn from(timeouts: RequestTimeouts) -> Self {
        Self {
            handshake_ms: timeouts.handshake_ms,
            request_ms: timeouts.request_ms,
        }
    }
}

/// Which credential an operation needs, and so which descriptor comes with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// None.
    None,
    /// The Vault token.
    Token,
    /// The password of a `userpass` or `ldap` sign-in.
    Password,
}

/// What the helper does: one request of `my_cm_hashivault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    /// Read a KV version 2 secret: the newest version, or `version`. Answered with
    /// [`VaultAnswer::KvSecret`].
    KvRead {
        /// The KV mount.
        mount: VaultPath,
        /// The secret's path.
        path: VaultPath,
        /// The version, or the newest.
        version: Option<u64>,
    },
    /// Read a secret's metadata. Answered with [`VaultAnswer::KvMetadata`].
    KvMetadata {
        /// The KV mount.
        mount: VaultPath,
        /// The secret's path.
        path: VaultPath,
    },
    /// List a folder (the mount's top for an empty path). Answered with
    /// [`VaultAnswer::KvList`].
    KvList {
        /// The KV mount.
        mount: VaultPath,
        /// The folder's path.
        path: VaultPath,
    },
    /// Sign a public key with the SSH engine. Answered with [`VaultAnswer::Certificate`].
    SshSign(SshSign),
    /// The SSH engine's CA key (no token). Answered with [`VaultAnswer::CaPublicKey`].
    SshCaPublicKey {
        /// The SSH mount.
        mount: VaultPath,
    },
    /// Sign in with a user name and password (the credential). Answered with
    /// [`VaultAnswer::SignedIn`].
    SignInPassword {
        /// `userpass` or `ldap`.
        method: PasswordMethod,
        /// Where the method is mounted.
        mount: VaultPath,
        /// The user name.
        username: VaultName,
    },
    /// Sign in through OIDC in the browser, on the listeners that come with the request.
    /// Answered with [`VaultAnswer::SignedIn`].
    SignInOidc(OidcSignIn),
    /// Look the token up: also how a token the user gives is checked before it is kept.
    /// Answered with [`VaultAnswer::TokenInfo`].
    LookupSelf,
    /// Renew the token. Answered with [`VaultAnswer::Renewed`].
    RenewSelf {
        /// The time asked for, in seconds; the token's own period when `None`.
        increment_secs: Option<u32>,
    },
    /// Revoke the token. Answered with [`VaultAnswer::Revoked`].
    RevokeSelf,
}

impl Operation {
    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::KvRead { .. } => "KvRead",
            Self::KvMetadata { .. } => "KvMetadata",
            Self::KvList { .. } => "KvList",
            Self::SshSign(_) => "SshSign",
            Self::SshCaPublicKey { .. } => "SshCaPublicKey",
            Self::SignInPassword { .. } => "SignInPassword",
            Self::SignInOidc(_) => "SignInOidc",
            Self::LookupSelf => "LookupSelf",
            Self::RenewSelf { .. } => "RenewSelf",
            Self::RevokeSelf => "RevokeSelf",
        }
    }

    /// The credential it needs.
    pub fn credential(&self) -> Credential {
        match self {
            Self::KvRead { .. }
            | Self::KvMetadata { .. }
            | Self::KvList { .. }
            | Self::SshSign(_)
            | Self::LookupSelf
            | Self::RenewSelf { .. }
            | Self::RevokeSelf => Credential::Token,
            Self::SignInPassword { .. } => Credential::Password,
            Self::SshCaPublicKey { .. } | Self::SignInOidc(_) => Credential::None,
        }
    }

    /// How many listeners come with it.
    pub fn listeners(&self) -> usize {
        match self {
            Self::SignInOidc(oidc) => usize::from(oidc.listeners.get()),
            _ => 0,
        }
    }
}

/// A signing request of the SSH engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSign {
    /// The SSH mount.
    pub mount: VaultPath,
    /// The signing role.
    pub role: VaultName,
    /// The public key to sign, in its wire encoding.
    pub public_key: KeyBytes,
    /// The user names asked for; the role's default when empty.
    pub principals: BoundedVec<BoundedString<MAX_PRINCIPAL_LEN>, MAX_PRINCIPALS>,
    /// The time to live, in seconds; the library's default (10 minutes) when `None`.
    pub ttl_secs: Option<u32>,
    /// The extensions asked for, or accepted from the role.
    pub extensions: SignExtensions,
    /// The CA key the certificate must be signed by, when it is pinned.
    pub expected_ca: Option<KeyBytes>,
}

/// The extensions of a signing request (`my_cm_hashivault::Extensions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignExtensions {
    /// The role's defaults, granting no permission beyond these.
    RoleDefault {
        /// The permissions accepted.
        accepted: BoundedVec<BoundedString<MAX_EXTENSION_NAME>, MAX_EXTENSIONS>,
    },
    /// Exactly these names and values.
    Exactly(
        BoundedVec<
            (
                BoundedString<MAX_EXTENSION_NAME>,
                BoundedString<MAX_EXTENSION_VALUE>,
            ),
            MAX_EXTENSIONS,
        >,
    ),
}

/// The method of a password sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasswordMethod {
    /// Vault's own users (`userpass`).
    Userpass,
    /// A directory (`ldap`).
    Ldap,
}

/// An OIDC sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSignIn {
    /// Where the method is mounted.
    pub mount: VaultPath,
    /// The role; the method's default when `None`.
    pub role: Option<VaultName>,
    /// The redirect URI's host.
    pub callback_host: CallbackHostKind,
    /// The redirect URI's port, not 0.
    pub callback_port: CallbackPort,
    /// How many listeners come with the request.
    pub listeners: ListenerCount,
    /// How long to wait for the browser.
    pub wait_secs: OidcWait,
}

/// The host a redirect URI names (`my_cm_hashivault::CallbackHost`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallbackHostKind {
    /// `localhost`: listeners on `127.0.0.1` and, where this computer has it, `::1`.
    Localhost,
    /// `127.0.0.1`: one listener.
    Ipv4Loopback,
}

/// A redirect URI's port: 1 to 65535, also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct CallbackPort(u16);

impl CallbackPort {
    /// The port, unless it is 0.
    pub fn new(port: u16) -> Option<Self> {
        (port != 0).then_some(Self(port))
    }

    /// The port.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for CallbackPort {
    type Error = &'static str;

    fn try_from(port: u16) -> Result<Self, &'static str> {
        Self::new(port).ok_or("port 0")
    }
}

impl From<CallbackPort> for u16 {
    fn from(port: CallbackPort) -> u16 {
        port.0
    }
}

/// How many listeners an OIDC sign-in gets: one or two, also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct ListenerCount(u8);

impl ListenerCount {
    /// The count, if it is 1 or 2.
    pub fn new(count: u8) -> Option<Self> {
        (1..=2).contains(&count).then_some(Self(count))
    }

    /// The count.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for ListenerCount {
    type Error = &'static str;

    fn try_from(count: u8) -> Result<Self, &'static str> {
        Self::new(count).ok_or("not one or two listeners")
    }
}

impl From<ListenerCount> for u8 {
    fn from(count: ListenerCount) -> u8 {
        count.0
    }
}

/// How long an OIDC sign-in waits for the browser: 1 s to [`MAX_OIDC_WAIT_SECS`], also when
/// decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct OidcWait(u32);

impl OidcWait {
    /// The wait, if it is 1 s to [`MAX_OIDC_WAIT_SECS`].
    pub fn new(secs: u32) -> Option<Self> {
        (1..=MAX_OIDC_WAIT_SECS)
            .contains(&secs)
            .then_some(Self(secs))
    }

    /// The wait.
    pub fn get(self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.0))
    }
}

impl TryFrom<u32> for OidcWait {
    type Error = &'static str;

    fn try_from(secs: u32) -> Result<Self, &'static str> {
        Self::new(secs).ok_or("not between 1 s and 10 minutes")
    }
}

impl From<OidcWait> for u32 {
    fn from(wait: OidcWait) -> u32 {
        wait.0
    }
}

/// The helper's answer, the contents of the `memfd` that comes with [`FromVaultClient::Done`].
///
/// Secrets in it (a KV secret's values, a sign-in's token) are [`WipedText`]; the bytes it is
/// decoded from are read into wiped memory ([`crate::SecretFd::read_and_wipe`]).
#[derive(Debug, Serialize, Deserialize)]
pub enum VaultAnswer {
    /// A KV secret, answering [`Operation::KvRead`].
    KvSecret {
        /// Its fields, in the order of their names.
        fields: BoundedVec<KvField, MAX_FIELDS>,
        /// The version read.
        version: VersionInfo,
    },
    /// A secret's metadata, answering [`Operation::KvMetadata`].
    KvMetadata(KvMetadataInfo),
    /// A folder's names, answering [`Operation::KvList`].
    KvList {
        /// The secrets and folders.
        entries: BoundedVec<KvListEntry, MAX_LIST_ENTRIES>,
    },
    /// A signed certificate that passed the library's checks, answering
    /// [`Operation::SshSign`].
    Certificate(CertificateInfo),
    /// The SSH engine's CA key, answering [`Operation::SshCaPublicKey`].
    CaPublicKey {
        /// The key in its wire encoding.
        key: KeyBytes,
    },
    /// A sign-in's token, answering [`Operation::SignInPassword`] and
    /// [`Operation::SignInOidc`].
    SignedIn {
        /// The token.
        token: WipedText<MAX_TOKEN_BYTES>,
        /// How long it lives.
        lease: Lease,
        /// Its kind.
        token_type: TokenKind,
    },
    /// What Vault says about the token, answering [`Operation::LookupSelf`].
    TokenInfo {
        /// How long it still lives.
        lease: Lease,
        /// Its kind.
        token_type: TokenKind,
        /// The name Vault shows for it, escaped by the helper.
        display_name: ServerMessages,
    },
    /// A renewal's result, answering [`Operation::RenewSelf`].
    Renewed {
        /// The new lease.
        lease: Lease,
        /// Vault gave less than asked: a new sign-in will be needed soon.
        capped: bool,
    },
    /// The token was revoked, answering [`Operation::RevokeSelf`].
    Revoked,
}

impl VaultAnswer {
    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::KvSecret { .. } => "KvSecret",
            Self::KvMetadata(_) => "KvMetadata",
            Self::KvList { .. } => "KvList",
            Self::Certificate(_) => "Certificate",
            Self::CaPublicKey { .. } => "CaPublicKey",
            Self::SignedIn { .. } => "SignedIn",
            Self::TokenInfo { .. } => "TokenInfo",
            Self::Renewed { .. } => "Renewed",
            Self::Revoked => "Revoked",
        }
    }

    /// Whether this is the kind of answer `operation` gets.
    pub fn answers(&self, operation: &Operation) -> bool {
        matches!(
            (self, operation),
            (Self::KvSecret { .. }, Operation::KvRead { .. })
                | (Self::KvMetadata(_), Operation::KvMetadata { .. })
                | (Self::KvList { .. }, Operation::KvList { .. })
                | (Self::Certificate(_), Operation::SshSign(_))
                | (Self::CaPublicKey { .. }, Operation::SshCaPublicKey { .. })
                | (
                    Self::SignedIn { .. },
                    Operation::SignInPassword { .. } | Operation::SignInOidc(_)
                )
                | (Self::TokenInfo { .. }, Operation::LookupSelf)
                | (Self::Renewed { .. }, Operation::RenewSelf { .. })
                | (Self::Revoked, Operation::RevokeSelf)
        )
    }

    /// Encodes the answer into wiped memory of its exact size, at most [`MAX_ANSWER_BYTES`]:
    /// the size is computed first, so no reallocated copy of a secret is left behind.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] above [`MAX_ANSWER_BYTES`]; [`Error::Encode`].
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let size = postcard::serialize_with_flavor(self, postcard::ser_flavors::Size::default())
            .map_err(|e| Error::Encode(CodecError(e)))?;
        if size > MAX_ANSWER_BYTES {
            return Err(LengthError {
                len: size,
                max: MAX_ANSWER_BYTES,
            }
            .into());
        }
        let mut bytes = Zeroizing::new(vec![0u8; size]);
        let written = postcard::to_slice(self, bytes.as_mut_slice())
            .map_err(|e| Error::Encode(CodecError(e)))?
            .len();
        bytes.truncate(written);
        Ok(bytes)
    }

    /// Decodes an answer; the whole input must be exactly one answer.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] above [`MAX_ANSWER_BYTES`]; [`Error::Decode`] or
    /// [`Error::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err(LengthError {
                len: bytes.len(),
                max: MAX_ANSWER_BYTES,
            }
            .into());
        }
        crate::message::decode(bytes)
    }
}

/// One field of a KV secret.
#[derive(Debug, Serialize, Deserialize)]
pub struct KvField {
    /// The name, escaped by the helper (not a secret).
    pub name: BoundedString<MAX_FIELD_NAME_BYTES>,
    /// The value.
    pub value: WipedText<MAX_FIELD_VALUE_BYTES>,
    /// Whether the value is the JSON text of something that is not a string.
    pub json: bool,
}

/// One version of a KV secret.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VersionInfo {
    /// The version number.
    pub version: u64,
    /// When it was written (RFC 3339, as Vault wrote it).
    pub created_time: BoundedString<MAX_TIME_LEN>,
    /// When it was deleted, empty if it was not.
    pub deletion_time: BoundedString<MAX_TIME_LEN>,
    /// Whether it was destroyed.
    pub destroyed: bool,
    /// The custom metadata, keys and values escaped by the helper.
    pub custom_metadata: Metadata,
}

/// Custom metadata entries, keys and values escaped by the helper.
pub type Metadata = BoundedVec<
    (
        BoundedString<MAX_METADATA_TEXT>,
        BoundedString<MAX_METADATA_TEXT>,
    ),
    MAX_METADATA_ENTRIES,
>;

/// A secret's metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KvMetadataInfo {
    /// The newest version.
    pub current_version: u64,
    /// The oldest version kept.
    pub oldest_version: u64,
    /// How many versions are kept.
    pub max_versions: u64,
    /// When the secret was created.
    pub created_time: BoundedString<MAX_TIME_LEN>,
    /// When it was last written.
    pub updated_time: BoundedString<MAX_TIME_LEN>,
    /// The custom metadata.
    pub custom_metadata: Metadata,
    /// Every version Vault still knows.
    pub versions: BoundedVec<VersionInfo, MAX_VERSIONS>,
}

/// One name of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvListEntry {
    /// The name, without a final `/`.
    pub name: BoundedString<MAX_LIST_NAME>,
    /// Whether it is a folder.
    pub folder: bool,
}

/// A signed SSH user certificate: its wire bytes and the fields the helper read from them. The
/// main process decodes the bytes again and checks the fields agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// The certificate's wire encoding.
    pub wire: BoundedVec<u8, MAX_CERTIFICATE_BYTES>,
    /// The serial number.
    pub serial: u64,
    /// The key id, escaped.
    pub key_id: BoundedString<MAX_CERTIFICATE_TEXT>,
    /// The user names it is valid for.
    pub principals: BoundedVec<BoundedString<MAX_PRINCIPAL_LEN>, MAX_CERTIFICATE_PRINCIPALS>,
    /// Valid from (seconds since the Unix epoch).
    pub valid_after: u64,
    /// Valid until just before (seconds since the Unix epoch).
    pub valid_before: u64,
    /// The extensions, names and values escaped.
    pub extensions: CertificateOptions,
    /// The critical options, names and values escaped.
    pub critical_options: CertificateOptions,
}

/// A certificate's extensions or critical options.
pub type CertificateOptions = BoundedVec<
    (
        BoundedString<MAX_CERTIFICATE_TEXT>,
        BoundedString<MAX_CERTIFICATE_TEXT>,
    ),
    MAX_CERTIFICATE_OPTIONS,
>;

/// How long a token lives: at most [`MAX_TTL_SECS`], also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LeaseWire", into = "LeaseWire")]
pub struct Lease {
    ttl_secs: u64,
    renewable: bool,
}

impl Lease {
    /// A lease of `ttl_secs` (0: it never expires), cut to [`MAX_TTL_SECS`].
    pub fn new(ttl_secs: u64, renewable: bool) -> Self {
        Self {
            ttl_secs: ttl_secs.min(MAX_TTL_SECS),
            renewable,
        }
    }

    /// The time to live, in seconds; 0 when it never expires.
    pub fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// Whether it can be renewed.
    pub fn renewable(&self) -> bool {
        self.renewable
    }
}

#[derive(Serialize, Deserialize)]
struct LeaseWire {
    ttl_secs: u64,
    renewable: bool,
}

impl TryFrom<LeaseWire> for Lease {
    type Error = &'static str;

    fn try_from(wire: LeaseWire) -> Result<Self, &'static str> {
        if wire.ttl_secs > MAX_TTL_SECS {
            return Err("a time to live longer than ten years");
        }
        Ok(Self {
            ttl_secs: wire.ttl_secs,
            renewable: wire.renewable,
        })
    }
}

impl From<Lease> for LeaseWire {
    fn from(lease: Lease) -> Self {
        Self {
            ttl_secs: lease.ttl_secs,
            renewable: lease.renewable,
        }
    }
}

/// The kind of token (`my_cm_hashivault::TokenType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenKind {
    /// Renewable and revocable.
    Service,
    /// Neither; it expires.
    Batch,
    /// Vault did not say.
    Unknown,
}

/// Messages of Vault's, or a value it sent that is shown: bounded and escaped by the helper,
/// shown as plain text only (the main process makes each a plain line again).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerMessages {
    /// The messages kept.
    pub messages: BoundedVec<BoundedString<MAX_SERVER_MESSAGE_BYTES>, MAX_SERVER_MESSAGES>,
    /// How many more there were.
    pub omitted: u32,
}

impl ServerMessages {
    /// Whether there is nothing.
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

impl fmt::Display for ServerMessages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, message) in self.messages.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            f.write_str(message)?;
        }
        if self.omitted > 0 {
            write!(f, " (and {} more)", self.omitted)?;
        }
        Ok(())
    }
}

/// Why a request failed: the library's error kinds (`my_cm_hashivault::Error`), with Vault's
/// messages escaped, and the helper's own. No variant holds a secret or a response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum VaultFailure {
    /// The address, namespace, a mount, a path or a name was refused before anything was sent.
    #[error("{0}")]
    Address(AddressProblem),
    /// The TLS handshake failed.
    #[error("{0}")]
    Tls(TlsProblem),
    /// The connection failed or closed.
    #[error("the connection to the server failed ({0})")]
    Connection(ConnectionProblem),
    /// The answer was not HTTP/1.1, or broke a limit on headers.
    #[error("the server's answer was not valid HTTP")]
    Http,
    /// No answer in time.
    #[error("the server did not answer within {after_secs} s ({stage})")]
    Timeout {
        /// What was being waited for.
        stage: TimeoutStage,
        /// How long was waited, in seconds.
        after_secs: u32,
    },
    /// The answer was larger than allowed.
    #[error("the server's answer was larger than {limit} bytes")]
    ResponseTooLarge {
        /// The limit in bytes.
        limit: u32,
    },
    /// The answer nested too deep.
    #[error("the server's answer nests too deep")]
    TooDeep,
    /// The answer was not the JSON Vault sends for this request.
    #[error("the server's answer to {} could not be read", .what.as_str())]
    Malformed {
        /// What was being read, in the library's words.
        what: BoundedString<MAX_WHAT_LEN>,
    },
    /// A redirect to another server.
    #[error("the server redirected to another server ({target})")]
    RedirectedElsewhere {
        /// Where it pointed, escaped.
        target: ServerMessages,
    },
    /// Too many redirects, or one without a usable target.
    #[error("the server redirected too often or without a usable target")]
    BadRedirect,
    /// Vault refused the request.
    #[error("{kind} (HTTP {status}){}", if .messages.is_empty() { String::new() } else { format!(": {}", .messages) })]
    Server {
        /// What the status means.
        kind: ServerProblem,
        /// The HTTP status.
        status: u16,
        /// Vault's messages, escaped.
        messages: ServerMessages,
    },
    /// The version asked for was deleted.
    #[error("this version of the secret was deleted")]
    VersionDeleted,
    /// The version asked for was destroyed.
    #[error("this version of the secret was destroyed")]
    VersionDestroyed,
    /// The sign-in needs Vault's login MFA, which my-cm does not support yet.
    #[error("the sign-in needs a second factor (login MFA), which my-cm does not support yet")]
    MfaRequired,
    /// The helper could not read the kernel's random number generator.
    #[error("the random number generator could not be read")]
    RandomUnavailable,
    /// The signed certificate failed a check.
    #[error("{0}")]
    Certificate(CertificateProblem),
    /// The OIDC sign-in failed.
    #[error("{0}")]
    Oidc(OidcProblem),
    /// The credential the main process handed over is not one the library takes (a token with
    /// characters a header cannot carry).
    #[error("the credential is not one Vault takes")]
    CredentialRefused,
    /// The answer is larger than my-cm's limits for the helper's answers.
    #[error("Vault's answer is larger than my-cm can take")]
    AnswerTooLarge,
    /// A library error this build of the helper does not name.
    #[error("the request failed")]
    Other,
}

/// Why an address, namespace, path or name was refused (`my_cm_hashivault::AddressError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum AddressProblem {
    /// Not `https://` (or `http://`).
    #[error("the address must start with https://")]
    Scheme,
    /// `http://` to another computer.
    #[error(
        "plain http:// is allowed only to this computer (localhost, 127.0.0.1, ::1); use https://"
    )]
    PlainHttpToRemoteHost,
    /// User information in the address.
    #[error("the address may not hold a user name or password")]
    UserInfo,
    /// A query or fragment.
    #[error("the address may not hold a query or fragment")]
    QueryOrFragment,
    /// Not a host name or IP address.
    #[error("the host is not a valid host name or IP address")]
    Host,
    /// Not a port.
    #[error("the port must be a number from 1 to 65535")]
    Port,
    /// A path segment that may not be.
    #[error("a path segment is empty, '.', '..', too long or holds a character it may not")]
    Segment,
    /// Too long.
    #[error("the path is too long")]
    TooLong,
    /// A namespace with characters it may not hold.
    #[error("a namespace may hold only letters, digits, '-', '_' and '.' between its slashes")]
    Namespace,
    /// Another problem.
    #[error("the address or a path is not valid")]
    Other,
}

/// Why the TLS handshake failed (`my_cm_hashivault::TlsError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TlsProblem {
    /// Not signed by a trusted authority.
    #[error("the server's certificate is not signed by an authority this computer trusts")]
    UnknownIssuer,
    /// Not for this host name.
    #[error("the server's certificate is not valid for this host name")]
    WrongName,
    /// Expired.
    #[error("the server's certificate has expired")]
    Expired,
    /// Not valid yet.
    #[error("the server's certificate is not valid yet")]
    NotValidYet,
    /// Revoked.
    #[error("the server's certificate was revoked")]
    Revoked,
    /// Another problem with the certificate.
    #[error("the server's certificate is not acceptable")]
    BadCertificate,
    /// The handshake failed for another reason.
    #[error("the TLS handshake failed")]
    Handshake,
    /// The CA file holds no usable certificate.
    #[error("the CA file holds no usable certificate")]
    CaFile,
    /// The system's store yielded no certificate.
    #[error("no trusted certificate authorities were found on this computer")]
    NoSystemRoots,
    /// Another problem.
    #[error("the TLS connection failed")]
    Other,
}

/// How a connection failed (the kind of `std::io::Error`; nothing else is kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ConnectionProblem {
    /// The server reset it.
    #[error("reset by the server")]
    Reset,
    /// It was aborted.
    #[error("aborted")]
    Aborted,
    /// It closed before the answer ended.
    #[error("closed before the answer ended")]
    UnexpectedEof,
    /// Writing found it closed.
    #[error("closed while sending")]
    BrokenPipe,
    /// It timed out in the kernel.
    #[error("timed out")]
    TimedOut,
    /// It was refused.
    #[error("refused")]
    Refused,
    /// Another failure.
    #[error("another network error")]
    Other,
}

/// What was being waited for (`my_cm_hashivault::Stage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TimeoutStage {
    /// The TLS handshake.
    #[error("TLS handshake")]
    Handshake,
    /// A request and its answer.
    #[error("request")]
    Request,
    /// The browser's return.
    #[error("sign-in in the browser")]
    OidcCallback,
    /// Another stage.
    #[error("another step")]
    Other,
}

/// What an HTTP error status means (`my_cm_hashivault::ServerErrorKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ServerProblem {
    /// 400.
    #[error("Vault refused the request")]
    BadRequest,
    /// 401 and 403.
    #[error("permission denied")]
    PermissionDenied,
    /// 404.
    #[error("not found")]
    NotFound,
    /// 405.
    #[error("this path does not support the operation")]
    UnsupportedOperation,
    /// 429.
    #[error("Vault is limiting requests")]
    RateLimited,
    /// 500 and others.
    #[error("Vault failed")]
    Internal,
    /// 502.
    #[error("Vault could not reach a service it needs")]
    BadGateway,
    /// 503.
    #[error("Vault is sealed or unavailable")]
    Unavailable,
    /// 412.
    #[error("Vault has not caught up with a recent change")]
    Inconsistent,
    /// Another status.
    #[error("Vault answered with an unexpected status")]
    Other,
}

/// Why a certificate or a signing request was refused
/// (`my_cm_hashivault::CertificateCheckError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum CertificateProblem {
    /// A principal that may not be.
    #[error("a user name for the certificate is empty, too long or holds a character it may not")]
    BadPrincipal,
    /// Too many principals or extensions.
    #[error("too many user names or extensions for one certificate")]
    TooMany,
    /// An extension that may not be.
    #[error("an extension's name or value holds a character it may not")]
    BadExtension,
    /// Other extensions than asked for.
    #[error("the certificate grants other permissions than the ones asked for")]
    WrongExtensions,
    /// A time to live of zero.
    #[error("the certificate's time to live must be at least one second")]
    ZeroTtl,
    /// Not readable.
    #[error("the signed certificate could not be read")]
    Unreadable,
    /// A bad signature.
    #[error("the certificate's signature is not valid")]
    BadSignature,
    /// A host certificate.
    #[error("a host certificate came back instead of a user certificate")]
    NotAUserCertificate,
    /// Another key.
    #[error("the certificate is for another key than the one sent")]
    WrongKey,
    /// Other principals.
    #[error("the certificate is for other user names than the ones asked for")]
    WrongPrincipals,
    /// No principal.
    #[error("the certificate names no user")]
    NoPrincipals,
    /// Not valid yet.
    #[error("the certificate is not valid yet")]
    NotYetValid,
    /// Expired.
    #[error("the certificate has expired")]
    Expired,
    /// Valid longer than asked.
    #[error("the certificate is valid for longer than asked")]
    LongerThanAsked,
    /// Another CA.
    #[error("the certificate was signed by another authority than expected")]
    WrongAuthority,
    /// The serial does not match.
    #[error("the answer's serial number is not the certificate's")]
    SerialMismatch,
    /// The public key to sign, or the CA key to expect, could not be read.
    #[error("the public key could not be read")]
    BadPublicKey,
    /// Another problem.
    #[error("the certificate was refused")]
    Other,
}

/// Why an OIDC sign-in stopped (`my_cm_hashivault::OidcError`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum OidcProblem {
    /// No authorisation URL.
    #[error("Vault gave no sign-in address: check the role and that it allows the redirect URI")]
    NoAuthUrl,
    /// An authorisation URL that cannot be used.
    #[error("the sign-in address Vault gave cannot be used")]
    BadAuthUrl,
    /// The listeners are not the redirect URI's.
    #[error(
        "the sign-in listener must be bound to this computer's loopback address and the redirect URI's port"
    )]
    BadListener,
    /// The listener failed.
    #[error("the sign-in listener failed ({0})")]
    Listener(ConnectionProblem),
    /// The identity provider refused.
    #[error("the identity provider refused the sign-in: {error}{}", if .description.is_empty() { String::new() } else { format!(" ({})", .description) })]
    Provider {
        /// The OAuth error code, escaped.
        error: ServerMessages,
        /// Its description, escaped.
        description: ServerMessages,
    },
    /// No code came back.
    #[error("the identity provider returned no authorisation code")]
    NoCode,
    /// The browser could not be opened.
    #[error("the browser could not be opened")]
    BrowserNotOpened,
    /// Another problem.
    #[error("the sign-in failed")]
    Other,
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::MAX_FDS_PER_PACKET;
    use crate::message::{FatalKind, LandlockStatus, NamespaceStatus};

    fn text<const MAX: usize>(value: &str) -> BoundedString<MAX> {
        BoundedString::truncating(value)
    }

    fn arb_text<const MAX: usize>() -> impl Strategy<Value = BoundedString<MAX>> {
        ".{0,40}".prop_map(|t| BoundedString::truncating(&t))
    }

    fn arb_operation() -> impl Strategy<Value = Operation> {
        let path = arb_text::<MAX_PATH_LEN>;
        let name = arb_text::<MAX_NAME_LEN>;
        prop_oneof![
            (path(), path(), any::<Option<u64>>()).prop_map(|(mount, path, version)| {
                Operation::KvRead {
                    mount,
                    path,
                    version,
                }
            }),
            (path(), path()).prop_map(|(mount, path)| Operation::KvMetadata { mount, path }),
            (path(), path()).prop_map(|(mount, path)| Operation::KvList { mount, path }),
            (
                path(),
                name(),
                proptest::collection::vec(any::<u8>(), 0..64),
                proptest::collection::vec(arb_text::<MAX_PRINCIPAL_LEN>(), 0..4),
                any::<Option<u32>>(),
                any::<bool>(),
            )
                .prop_map(|(mount, role, key, principals, ttl_secs, exact)| {
                    Operation::SshSign(SshSign {
                        mount,
                        role,
                        public_key: BoundedVec::new(key.clone()).unwrap_or_default(),
                        principals: BoundedVec::new(principals).unwrap_or_default(),
                        ttl_secs,
                        extensions: if exact {
                            SignExtensions::Exactly(
                                BoundedVec::new(vec![(text("permit-pty"), text(""))])
                                    .unwrap_or_default(),
                            )
                        } else {
                            SignExtensions::RoleDefault {
                                accepted: BoundedVec::new(vec![text("permit-pty")])
                                    .unwrap_or_default(),
                            }
                        },
                        expected_ca: exact.then(|| BoundedVec::new(key).unwrap_or_default()),
                    })
                }),
            path().prop_map(|mount| Operation::SshCaPublicKey { mount }),
            (path(), name(), any::<bool>()).prop_map(|(mount, username, ldap)| {
                Operation::SignInPassword {
                    method: if ldap {
                        PasswordMethod::Ldap
                    } else {
                        PasswordMethod::Userpass
                    },
                    mount,
                    username,
                }
            }),
            (
                path(),
                proptest::option::of(name()),
                any::<bool>(),
                1..=u16::MAX,
                1..=2u8,
                1..=MAX_OIDC_WAIT_SECS
            )
                .prop_filter_map(
                    "valid",
                    |(mount, role, localhost, port, listeners, wait)| {
                        Some(Operation::SignInOidc(OidcSignIn {
                            mount,
                            role,
                            callback_host: if localhost {
                                CallbackHostKind::Localhost
                            } else {
                                CallbackHostKind::Ipv4Loopback
                            },
                            callback_port: CallbackPort::new(port)?,
                            listeners: ListenerCount::new(listeners)?,
                            wait_secs: OidcWait::new(wait)?,
                        }))
                    }
                ),
            Just(Operation::LookupSelf),
            any::<Option<u32>>().prop_map(|increment_secs| Operation::RenewSelf { increment_secs }),
            Just(Operation::RevokeSelf),
        ]
    }

    fn arb_request() -> impl Strategy<Value = VaultRequest> {
        (
            arb_text::<MAX_ADDRESS_LEN>(),
            proptest::option::of(arb_text::<MAX_PATH_LEN>()),
            any::<bool>(),
            1..=MAX_TIMEOUT_MS,
            1..=MAX_TIMEOUT_MS,
            arb_operation(),
        )
            .prop_map(
                |(address, namespace, ca, handshake_ms, request_ms, operation)| VaultRequest {
                    address,
                    namespace,
                    trust: if ca {
                        TrustSource::CaFile
                    } else {
                        TrustSource::System
                    },
                    timeouts: RequestTimeouts {
                        handshake_ms,
                        request_ms,
                    },
                    operation,
                },
            )
    }

    proptest! {
        #[test]
        fn requests_round_trip_and_never_carry_more_than_a_packet_s_descriptors(
            request in arb_request()
        ) {
            let message = ToVaultClient::Request(Box::new(request));
            let bytes = message.encode();
            prop_assert!(bytes.is_ok());
            let bytes = bytes.unwrap_or_default();
            prop_assert_eq!(ToVaultClient::decode(&bytes).ok(), Some(message.clone()));
            prop_assert!(message.fd_count() <= MAX_FDS_PER_PACKET);
            if let ToVaultClient::Request(request) = &message {
                let layout = request.fd_layout();
                let mut positions: Vec<usize> = vec![layout.socket];
                positions.extend(layout.listeners.clone());
                positions.extend(layout.credential);
                positions.extend(layout.ca_file);
                // Every descriptor has one place, and the places are 0..count.
                let expected: Vec<usize> = (0..message.fd_count()).collect();
                prop_assert_eq!(positions, expected);
            }
        }

        #[test]
        fn arbitrary_bytes_never_panic_the_decoders(
            bytes in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            if let Ok(message) = ToVaultClient::decode(&bytes) {
                let encoded = message.encode().unwrap_or_default();
                prop_assert_eq!(ToVaultClient::decode(&encoded).ok(), Some(message));
            }
            if let Ok(message) = FromVaultClient::decode(&bytes) {
                let encoded = message.encode().unwrap_or_default();
                prop_assert_eq!(FromVaultClient::decode(&encoded).ok(), Some(message));
            }
            if let Ok(answer) = VaultAnswer::decode(&bytes) {
                let encoded = answer.encode().map(|b| b.to_vec()).unwrap_or_default();
                let again = VaultAnswer::decode(&encoded).ok();
                let twice = again.and_then(|a| a.encode().ok()).map(|b| b.to_vec());
                prop_assert_eq!(twice, Some(encoded));
            }
        }
    }

    #[test]
    fn the_largest_request_fits_a_packet() -> Result<(), Error> {
        // Four bytes a character: the longest text of each bound.
        fn full<const MAX: usize>(len: usize) -> Result<BoundedString<MAX>, Error> {
            Ok(BoundedString::new("\u{10ffff}".repeat(len / 4))?)
        }
        let principals: Result<Vec<_>, Error> = (0..MAX_PRINCIPALS)
            .map(|_| full::<MAX_PRINCIPAL_LEN>(MAX_PRINCIPAL_LEN))
            .collect();
        let extensions: Result<Vec<_>, Error> = (0..MAX_EXTENSIONS)
            .map(|_| {
                Ok((
                    full::<MAX_EXTENSION_NAME>(MAX_EXTENSION_NAME)?,
                    full::<MAX_EXTENSION_VALUE>(MAX_EXTENSION_VALUE)?,
                ))
            })
            .collect();
        let request = VaultRequest {
            address: full::<MAX_ADDRESS_LEN>(MAX_ADDRESS_LEN)?,
            namespace: Some(full::<MAX_PATH_LEN>(MAX_PATH_LEN)?),
            trust: TrustSource::CaFile,
            timeouts: RequestTimeouts {
                handshake_ms: MAX_TIMEOUT_MS,
                request_ms: MAX_TIMEOUT_MS,
            },
            operation: Operation::SshSign(SshSign {
                mount: full::<MAX_PATH_LEN>(MAX_PATH_LEN)?,
                role: full::<MAX_NAME_LEN>(MAX_NAME_LEN)?,
                public_key: BoundedVec::new(vec![0xff; MAX_KEY_BYTES])?,
                principals: BoundedVec::new(principals?)?,
                ttl_secs: Some(u32::MAX),
                extensions: SignExtensions::Exactly(BoundedVec::new(extensions?)?),
                expected_ca: Some(BoundedVec::new(vec![0xff; MAX_KEY_BYTES])?),
            }),
        };
        let bytes = ToVaultClient::Request(Box::new(request)).encode()?;
        assert!(bytes.len() <= crate::MAX_PACKET_BYTES, "{}", bytes.len());

        let url = FromVaultClient::OpenUrl {
            url: BoundedString::new("a".repeat(MAX_AUTH_URL_LEN))?,
        };
        let failure = FromVaultClient::Failed {
            failure: VaultFailure::Oidc(OidcProblem::Provider {
                error: ServerMessages {
                    messages: BoundedVec::new(vec![
                        full::<MAX_SERVER_MESSAGE_BYTES>(
                            MAX_SERVER_MESSAGE_BYTES
                        )?;
                        MAX_SERVER_MESSAGES
                    ])?,
                    omitted: u32::MAX,
                },
                description: ServerMessages {
                    messages: BoundedVec::new(vec![
                        full::<MAX_SERVER_MESSAGE_BYTES>(
                            MAX_SERVER_MESSAGE_BYTES
                        )?;
                        MAX_SERVER_MESSAGES
                    ])?,
                    omitted: u32::MAX,
                },
            }),
        };
        let fatal = FromVaultClient::Fatal {
            report: FatalReport {
                kind: FatalKind::Internal,
                detail: full::<{ crate::MAX_FATAL_DETAIL_BYTES }>(crate::MAX_FATAL_DETAIL_BYTES)?,
            },
        };
        for message in [url, failure, fatal] {
            let bytes = message.encode()?;
            assert!(bytes.len() <= crate::MAX_PACKET_BYTES, "{}", message.name());
        }
        Ok(())
    }

    #[test]
    fn the_descriptor_layout_follows_the_operation() {
        let request = |operation, trust| VaultRequest {
            address: text("https://vault.example"),
            namespace: None,
            trust,
            timeouts: RequestTimeouts {
                handshake_ms: 1,
                request_ms: 1,
            },
            operation,
        };
        let read = request(
            Operation::KvRead {
                mount: text("kv"),
                path: text("a"),
                version: None,
            },
            TrustSource::CaFile,
        );
        assert_eq!(
            read.fd_layout(),
            FdLayout {
                socket: 0,
                listeners: 1..1,
                credential: Some(1),
                ca_file: Some(2),
            }
        );
        assert_eq!(read.fd_count(), 3);
        let oidc = request(
            Operation::SignInOidc(OidcSignIn {
                mount: text("oidc"),
                role: None,
                callback_host: CallbackHostKind::Localhost,
                callback_port: CallbackPort(8250),
                listeners: ListenerCount(2),
                wait_secs: OidcWait(300),
            }),
            TrustSource::System,
        );
        assert_eq!(
            oidc.fd_layout(),
            FdLayout {
                socket: 0,
                listeners: 1..3,
                credential: None,
                ca_file: None,
            }
        );
        let ca = request(
            Operation::SshCaPublicKey { mount: text("ssh") },
            TrustSource::System,
        );
        assert_eq!(ca.fd_count(), 1);
        assert_eq!(ToVaultClient::Socket.fd_count(), 1);
        assert_eq!(FromVaultClient::Done.fd_count(), 1);
        assert_eq!(FromVaultClient::NeedSocket.fd_count(), 0);
    }

    #[test]
    fn ranges_are_checked_while_decoding() -> Result<(), Error> {
        // A port of 0, three listeners, a wait of 0 or above ten minutes, a timeout of 0, a
        // lease above ten years: each is refused by the decoder, not only by the constructor.
        assert!(postcard::from_bytes::<CallbackPort>(&[0]).is_err());
        assert!(postcard::from_bytes::<ListenerCount>(&[3]).is_err());
        assert!(postcard::from_bytes::<ListenerCount>(&[0]).is_err());
        assert!(postcard::from_bytes::<OidcWait>(&[0]).is_err());
        let wait = postcard::to_allocvec(&(MAX_OIDC_WAIT_SECS + 1)).unwrap_or_default();
        assert!(postcard::from_bytes::<OidcWait>(&wait).is_err());
        let timeouts = postcard::to_allocvec(&(0u32, 5u32)).unwrap_or_default();
        assert!(postcard::from_bytes::<RequestTimeouts>(&timeouts).is_err());
        let too_long = postcard::to_allocvec(&(MAX_TIMEOUT_MS + 1, 5u32)).unwrap_or_default();
        assert!(postcard::from_bytes::<RequestTimeouts>(&too_long).is_err());
        let lease = postcard::to_allocvec(&(MAX_TTL_SECS + 1, true)).unwrap_or_default();
        assert!(postcard::from_bytes::<Lease>(&lease).is_err());
        let lease = postcard::to_allocvec(&(MAX_TTL_SECS, true)).unwrap_or_default();
        assert_eq!(
            postcard::from_bytes::<Lease>(&lease).ok(),
            Some(Lease::new(MAX_TTL_SECS, true))
        );
        assert_eq!(Lease::new(u64::MAX, false).ttl_secs(), MAX_TTL_SECS);
        assert!(
            RequestTimeouts::new(std::time::Duration::ZERO, std::time::Duration::from_secs(1))
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn answers_carry_secrets_as_wiped_text_and_match_their_operation() -> Result<(), Error> {
        let answer = VaultAnswer::KvSecret {
            fields: BoundedVec::new(vec![KvField {
                name: text("password"),
                value: WipedText::copy_from("pa55-word")?,
                json: false,
            }])?,
            version: VersionInfo {
                version: 3,
                ..VersionInfo::default()
            },
        };
        assert!(!format!("{answer:?}").contains("pa55"));
        let bytes = answer.encode()?;
        let VaultAnswer::KvSecret { fields, version } = VaultAnswer::decode(&bytes)? else {
            panic!("another answer");
        };
        assert_eq!(fields[0].value.expose_secret(), "pa55-word");
        assert_eq!(version.version, 3);
        let read = Operation::KvRead {
            mount: text("kv"),
            path: text("a"),
            version: None,
        };
        assert!(answer.answers(&read));
        assert!(!VaultAnswer::Revoked.answers(&read));
        assert!(VaultAnswer::Revoked.answers(&Operation::RevokeSelf));
        let mut trailing = VaultAnswer::Revoked.encode()?.to_vec();
        trailing.push(0);
        assert!(matches!(
            VaultAnswer::decode(&trailing),
            Err(Error::TrailingBytes { extra: 1 })
        ));
        Ok(())
    }

    #[test]
    fn an_answer_above_the_limit_is_refused_both_ways() -> Result<(), Error> {
        let value = "v".repeat(MAX_FIELD_VALUE_BYTES);
        let fields: Result<Vec<KvField>, Error> = (0..9)
            .map(|index| {
                Ok(KvField {
                    name: BoundedString::new(format!("f{index}"))?,
                    value: WipedText::copy_from(&value)?,
                    json: false,
                })
            })
            .collect();
        let answer = VaultAnswer::KvSecret {
            fields: BoundedVec::new(fields?)?,
            version: VersionInfo::default(),
        };
        assert!(matches!(answer.encode(), Err(Error::TooLong(_))));
        assert!(matches!(
            VaultAnswer::decode(&vec![0u8; MAX_ANSWER_BYTES + 1]),
            Err(Error::TooLong(_))
        ));
        Ok(())
    }

    #[test]
    fn failures_read_as_sentences() {
        let failure = VaultFailure::Server {
            kind: ServerProblem::PermissionDenied,
            status: 403,
            messages: ServerMessages {
                messages: BoundedVec::new(vec![text("permission denied")]).unwrap_or_default(),
                omitted: 2,
            },
        };
        assert_eq!(
            failure.to_string(),
            "permission denied (HTTP 403): permission denied (and 2 more)"
        );
        assert_eq!(
            VaultFailure::Timeout {
                stage: TimeoutStage::OidcCallback,
                after_secs: 300
            }
            .to_string(),
            "the server did not answer within 300 s (sign-in in the browser)"
        );
        let ready = FromVaultClient::Ready {
            sandbox: SandboxReport {
                landlock: LandlockStatus::Enforced { abi: 7 },
                seccomp: true,
                namespaces: NamespaceStatus::Full,
            },
        };
        assert_eq!(ready.fd_count(), 0);
    }
}
