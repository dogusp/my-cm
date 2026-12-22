//! Validation errors: which field is wrong ([`Field`]) and what is wrong with it
//! ([`FieldProblem`]), so the interface can show the sentence next to the field it belongs to.

use std::fmt;

/// A field of a connection or a folder, as the editor shows it.
///
/// Used both for validation errors and for the field-by-field comparison of the conflict screen
/// ([`crate::Connection::differences`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    /// The id (`id` in a file).
    Id,
    /// The protocol: SSH, RDP or VNC.
    Protocol,
    /// The connection's or folder's name.
    Name,
    /// The host name or address.
    Host,
    /// The port.
    Port,
    /// The user name.
    User,
    /// The jump host the connection goes through.
    Jump,
    /// The notes.
    Notes,
    /// How an SSH connection signs in.
    SshSignIn,
    /// The credential name an SSH connection signs in with.
    SshCredential,
    /// The HashiCorp Vault / OpenBao role that signs an SSH certificate.
    VaultRole,
    /// The path of an SSH key file.
    KeyFile,
    /// Whether the SSH agent is forwarded.
    ForwardAgent,
    /// Whether X11 windows are forwarded.
    ForwardX11,
    /// An SSH `ProxyCommand` kept from an import.
    ProxyCommand,
    /// The tunnel list as a whole (its length, duplicate listeners).
    Tunnels,
    /// One part of one tunnel.
    Tunnel {
        /// The tunnel's position in the list, from 0.
        index: usize,
        /// The part of that tunnel.
        part: TunnelField,
    },
    /// The RDP domain.
    RdpDomain,
    /// The credential name an RDP connection signs in with.
    RdpCredential,
    /// The Remote Desktop Gateway as a whole.
    RdpGateway,
    /// The gateway's host.
    RdpGatewayHost,
    /// The gateway's port.
    RdpGatewayPort,
    /// The credential name the gateway signs in with.
    RdpGatewayCredential,
    /// The RDP screen size.
    RdpScreen,
    /// Whether RDP uses all monitors.
    RdpAllMonitors,
    /// What is shared with the remote computer.
    RdpShare,
    /// The credential name a VNC connection signs in with.
    VncCredential,
    /// Whether the VNC screen is scaled to the window.
    VncScale,
    /// Whether the VNC session is view only.
    VncViewOnly,
    /// Whether the VNC clipboard is shared.
    VncClipboard,
}

/// A part of one tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelField {
    /// The tunnel's id.
    Id,
    /// Where it listens: host.
    ListenHost,
    /// Where it listens: port.
    ListenPort,
    /// Where it forwards to: host.
    TargetHost,
    /// Where it forwards to: port.
    TargetPort,
    /// Its description.
    Description,
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Id => "Id",
            Self::Protocol => "Protocol",
            Self::Name => "Name",
            Self::Host => "Host",
            Self::Port => "Port",
            Self::User => "User name",
            Self::Jump => "Jump host",
            Self::Notes => "Notes",
            Self::SshSignIn => "Sign in with",
            Self::SshCredential | Self::RdpCredential | Self::VncCredential => "Credential",
            Self::VaultRole => "HashiCorp Vault role",
            Self::KeyFile => "Key file",
            Self::ForwardAgent => "Forward my SSH agent",
            Self::ForwardX11 => "Forward X11 windows",
            Self::ProxyCommand => "Proxy command",
            Self::Tunnels => "Tunnels",
            Self::Tunnel { index, part } => {
                let part = match part {
                    TunnelField::Id => "id",
                    TunnelField::ListenHost => "listens on, host",
                    TunnelField::ListenPort => "listens on, port",
                    TunnelField::TargetHost => "forwards to, host",
                    TunnelField::TargetPort => "forwards to, port",
                    TunnelField::Description => "description",
                };
                return write!(f, "Tunnel {}: {part}", index.saturating_add(1));
            }
            Self::RdpDomain => "Domain",
            Self::RdpGateway => "Remote Desktop Gateway",
            Self::RdpGatewayHost => "Gateway host",
            Self::RdpGatewayPort => "Gateway port",
            Self::RdpGatewayCredential => "Gateway credential",
            Self::RdpScreen => "Screen size",
            Self::RdpAllMonitors => "Use all my monitors",
            Self::RdpShare => "Share with the remote computer",
            Self::VncScale => "Scale to window",
            Self::VncViewOnly => "View only",
            Self::VncClipboard => "Clipboard",
        };
        f.write_str(text)
    }
}

/// What is wrong with a value. Each message is a sentence the interface shows under the field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldProblem {
    /// Nothing was entered where something is required.
    #[error("Enter a value.")]
    Empty,
    /// The value is longer than allowed.
    #[error("Use at most {max} characters.")]
    TooLong {
        /// The maximum, in characters (Unicode scalar values).
        max: usize,
    },
    /// A control character (tab, new line, escape…) where none is allowed.
    #[error("Remove the control characters; they are not allowed here.")]
    ControlCharacter,
    /// A Unicode character that changes the direction of text, which can make a name read as
    /// something else ("Trojan Source").
    #[error("Remove the characters that change the direction of text.")]
    BidiControl,
    /// An invisible formatting character (a zero-width space, a word joiner, a byte order mark,
    /// a soft hyphen, a tag, a Hangul filler…), which can make two different names look the
    /// same.
    #[error("Remove the invisible characters (such as zero-width spaces).")]
    InvisibleCharacter,
    /// A user name with a space or a character a shell gives meaning to, or that starts with
    /// `-` or ends with `\`: it could become part of a command (`%u` / `%r` in a proxy command).
    #[error(
        "A user name cannot hold spaces or any of ' ` \" $ ; & < > | ( ) {{ }}, start with - or \
         end with \\."
    )]
    UnsafeUserName,
    /// Spaces at the start or the end.
    #[error("Remove the spaces at the start and the end.")]
    SurroundingWhitespace,
    /// A character outside the set this field allows.
    #[error("Use only {allowed}.")]
    InvalidCharacter {
        /// The allowed set, in words.
        allowed: &'static str,
    },
    /// A host name with letters outside ASCII (an internationalised name).
    #[error("Write internationalised host names in their ASCII form (xn--…).")]
    HostNotAscii,
    /// A part of a host name between dots is empty, too long, or starts or ends with a hyphen.
    #[error(
        "Each part of a host name between dots has 1 to 63 letters, digits, hyphens or \
         underscores, and does not start or end with a hyphen."
    )]
    InvalidHostLabel,
    /// A host name whose last part is a number: it was meant as an IPv4 address and is not one.
    #[error("This is not a valid IPv4 address.")]
    InvalidIpv4,
    /// Something with a colon that is not an IPv6 address.
    #[error("This is not a valid IPv6 address.")]
    InvalidIpv6,
    /// The zone after `%` in an IPv6 address is not an interface name.
    #[error("The zone after % must be an interface name of 1 to 15 letters, digits, ., _ or -.")]
    InvalidZone,
    /// A port that is not a whole number from 1 to 65535.
    #[error("Enter a port from 1 to 65535.")]
    PortOutOfRange,
    /// An id that is not a UUID, or is the nil or max UUID.
    #[error("This is not a valid id (a UUID such as 0193b2c4-…).")]
    InvalidId,
    /// A key path that is neither absolute nor starts with `~/`.
    #[error("Enter a full path, starting with / or ~/.")]
    NotAbsolutePath,
    /// A screen side outside what the protocol allows.
    #[error("Use a size from {min} to {max} pixels.")]
    ScreenSizeOutOfRange {
        /// The smallest allowed side.
        min: u16,
        /// The largest allowed side.
        max: u16,
    },
    /// A connection that names itself as its jump host.
    #[error("A connection cannot be its own jump host.")]
    JumpToSelf,
    /// Two tunnels listen on the same address and port.
    #[error("Another tunnel already listens on this address and port.")]
    DuplicateListener,
    /// Two tunnels share an id.
    #[error("Two tunnels have the same id.")]
    DuplicateTunnelId,
    /// A list with more entries than allowed.
    #[error("Use at most {max} entries.")]
    TooMany {
        /// The maximum number of entries.
        max: usize,
    },
}

/// A validation error: the field and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {problem}")]
pub struct FieldError {
    /// The field the message belongs next to.
    pub field: Field,
    /// What is wrong.
    pub problem: FieldProblem,
}

impl FieldError {
    /// A new error for `field`.
    pub fn new(field: Field, problem: FieldProblem) -> Self {
        Self { field, problem }
    }
}
