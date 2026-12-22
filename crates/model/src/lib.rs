//! my-cm's connection model: connections, folders and their validation (ARCHITECTURE sections 3.1
//! and 8).
//!
//! This crate owns what a connection *is*, independent of where it is stored (crates/sources
//! writes it to files) and of how it is shown (the interface):
//!
//! - [`Connection`] with its protocol's [`Settings`] (SSH, RDP, VNC), [`Tunnel`]s and how it signs
//!   in; [`Folder`];
//! - stable ids ([`ConnectionId`], [`FolderId`], [`TunnelId`]) and a source's local id
//!   ([`SourceId`]), UUID version 7;
//! - checked values ([`Name`], [`Host`], [`Port`], [`UserName`], [`CredentialName`], [`Notes`]…):
//!   each is valid by construction and refuses control characters, direction-changing characters
//!   and lengths beyond its maximum, because a connection may come from a shared source or an
//!   import written by someone else;
//! - errors that name the field they belong to ([`FieldError`]), the checks that span fields
//!   ([`Connection::check`]) and jump-host chains ([`jump_chain`]);
//! - the order of the tree ([`natural_cmp`]) and the field-by-field comparison of the conflict
//!   screen ([`Connection::differences`], [`Connection::take`]);
//! - the settings that act on the user's own computer ([`Connection::powers`]), which a
//!   connection from a shared source uses only after the user approved them, and their digest
//!   ([`PowersDigest`]).
//!
//! **No secret lives here.** A connection names its credential ([`CredentialName`]) or a key
//! file's path ([`KeyPath`]); there is no field that holds a password, a passphrase, a private key
//! or a token, so no source file can carry one written by my-cm (CLAUDE.md, "Credentials are
//! referenced, not copied"; the test `no_secrets` proves it field by field).

mod connection;
mod error;
mod folder;
mod host;
mod id;
mod jump;
mod order;
mod powers;
#[cfg(feature = "proptest")]
pub mod strategies;
mod text;
mod unicode_tables;

pub use connection::{
    Connection, Forward, MAX_TUNNELS, Protocol, RdpGateway, RdpScreen, RdpSettings, RdpShare,
    ScreenSize, Settings, SshSettings, SshSignIn, Tunnel, TunnelStart, VncSettings,
};
pub use error::{Field, FieldError, FieldProblem, TunnelField};
pub use folder::Folder;
pub use host::{Endpoint, Host, Port};
pub use id::{ConnectionId, FolderId, SourceId, TunnelId};
pub use jump::{JumpError, JumpHop, MAX_JUMP_HOPS, jump_chain};
pub use order::{compare_names, natural_cmp};
pub use powers::{Powers, PowersDigest, Recipient, TunnelPower, TunnelReach};
pub use text::{
    CredentialName, Description, Domain, KeyPath, Name, Notes, ProxyCommand, UserName, VaultRole,
    is_plain_line, looks_like_secret, sanitize_line,
};
