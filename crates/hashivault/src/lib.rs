//! my-cm's client for HashiCorp Vault and OpenBao, over their HTTP API only (no code of theirs
//! is linked): KV version 2 secrets, the SSH secrets engine as a certificate authority, and
//! signing in by token, user name and password (`userpass`, `ldap`) or OIDC in the browser
//! (ARCHITECTURE sections 2.3, 2.5 and 9).
//!
//! It runs in the vault-client helper, a confined process that parses what the server writes so
//! the main process never does. The helper gets a connected socket from the broker, the token for
//! one request through a one-shot descriptor, and returns the one secret or certificate asked
//! for; it keeps nothing between requests. This crate is that helper's library: it opens no
//! connection and resolves no name of its own.
//!
//! ```no_run
//! # async fn example(socket: tokio::net::TcpStream, token: my_cm_hashivault::VaultToken)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! use my_cm_hashivault::{Client, ClientConfig, MountPath, SecretPath, Timeouts, Trust, VaultAddress};
//!
//! let config = ClientConfig {
//!     address: VaultAddress::parse("https://vault.example.org:8200")?,
//!     namespace: None,
//!     trust: Trust::system()?,
//!     timeouts: Timeouts::default(),
//! };
//! // `socket` is connected to `config.address.connect_target()` (in my-cm: by the broker).
//! let mut client = Client::connect(config, socket).await?;
//! let secret = client
//!     .kv_read(&token, &MountPath::parse("secret")?, &SecretPath::parse("team/db")?, None)
//!     .await?;
//! let password = secret.fields.get("password").map(|value| value.expose_secret());
//! # let _ = password;
//! # Ok(()) }
//! ```
//!
//! # Safety of what comes back
//!
//! - **TLS** is always verified, against the system's CA store or a CA file the user chose
//!   ([`Trust`]); there is no way to accept any certificate. `http://` is accepted only to this
//!   computer ([`VaultAddress::parse`]), and `localhost` is never resolved: the caller connects
//!   to the loopback addresses [`VaultAddress::connect_target`] names.
//! - **Bounds**: answers of at most [`MAX_RESPONSE_BYTES`], headers of at most
//!   [`MAX_HEADER_BYTES`], JSON nested at most [`MAX_JSON_DEPTH`] deep, timeouts on the handshake
//!   and on every request ([`Timeouts`]), at most [`MAX_REDIRECTS`] redirects and only to the
//!   same server, under the address's API root.
//! - **Secrets** (tokens, passwords, secret values, codes) are in wiped types that print
//!   `[redacted]` ([`SecretText`], [`VaultToken`], [`SecretValue`]); request bodies holding them
//!   are written once into wiped memory. What cannot be wiped (buffers inside hyper, rustls and
//!   serde_json) is listed in the `secret` module.
//! - **Errors** ([`Error`]) never hold a secret or a response body; Vault's own messages are
//!   kept bounded and escaped ([`ServerText`]), and a response that does not parse is reported
//!   by what was being read, never by its content.
//! - **Paths** from shared sources (mounts, secret paths, roles, user names) are checked and
//!   every segment percent-encoded, so none can reach another path ([`MountPath`],
//!   [`SecretPath`], [`Name`]).
//! - **Signed SSH certificates** are checked before use ([`ssh`]).
//!
//! # Not here
//!
//! KV version 1, response wrapping, Vault's login MFA ([`Error::MfaRequired`]), TLS client
//! certificates (the `cert` auth method) and OpenBao's `direct` and `device` OIDC callback modes.

mod address;
mod auth;
mod client;
mod error;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod json;
mod kv;
pub mod oidc;
mod percent;
mod secret;
pub mod ssh;
mod text;
mod tls;
mod transport;

pub use address::{
    AddressError, ConnectTarget, Host, MAX_ADDRESS_LEN, MAX_MOUNT_SEGMENTS, MAX_PATH_LEN,
    MAX_SECRET_SEGMENTS, MAX_SEGMENT_LEN, MountPath, Name, Namespace, Scheme, SecretPath,
    VaultAddress,
};
pub use auth::{MAX_TTL, Renewed, SignedIn, TokenInfo, TokenLease, TokenType};
pub use client::{Client, ClientConfig};
pub use error::{Error, ServerErrorKind, Stage, TlsError};
pub use json::{MAX_JSON_DEPTH, Malformed};
pub use kv::{
    KvEntry, KvMetadata, KvSecret, MAX_CUSTOM_METADATA, MAX_FIELD_NAME, MAX_FIELDS,
    MAX_LIST_ENTRIES, MAX_VERSIONS, SecretValue, VersionMetadata,
};
pub use oidc::{
    CallbackHost, MAX_CALLBACK_TIMEOUT, OidcCallback, OidcError, OidcPending, OpenUrl, RedirectUri,
    sign_in_oidc, wait_for_callback,
};
pub use secret::{InvalidToken, MAX_TOKEN_LEN, SecretText, VaultToken};
pub use ssh::{CertificateCheckError, DEFAULT_SIGN_TTL, Extensions, SignRequest, UserCertificate};
pub use text::{MAX_SERVER_MESSAGE_CHARS, MAX_SERVER_MESSAGES, ServerText};
pub use tls::{
    MAX_CA_CERTIFICATES, MAX_CA_FILE, MAX_SYSTEM_BUNDLE, MAX_SYSTEM_CERTIFICATES, SYSTEM_BUNDLES,
    Trust,
};
pub use transport::{MAX_HEADER_BYTES, MAX_REDIRECTS, MAX_RESPONSE_BYTES, Timeouts};
