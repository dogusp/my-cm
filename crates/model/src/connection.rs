//! Connections: what the editor shows for SSH, RDP and VNC (DESIGN `editor.png`,
//! `editor-rdp.png`, `editor-tunnels.png`), and the checks that span more than one field.
//!
//! A connection holds no secret, and none of these types can hold one: there is no password,
//! passphrase, key or token field anywhere. Where a connection signs in with something secret, it
//! names a credential ([`CredentialName`]) or a key file's path ([`KeyPath`]); the secret itself
//! stays in the user's own store.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{Field, FieldError, FieldProblem, TunnelField};
use crate::host::{Endpoint, Host, Port};
use crate::id::{ConnectionId, TunnelId};
use crate::text::{
    CredentialName, Description, Domain, KeyPath, Name, Notes, ProxyCommand, UserName, VaultRole,
};

/// The most tunnels one connection has.
pub const MAX_TUNNELS: usize = 32;

/// The protocol of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    /// SSH: terminal, files and tunnels.
    Ssh,
    /// RDP: a Windows (or xrdp) desktop.
    Rdp,
    /// VNC: a remote framebuffer.
    Vnc,
}

impl Protocol {
    /// Every protocol, in the order the editor shows them.
    pub const ALL: [Self; 3] = [Self::Ssh, Self::Rdp, Self::Vnc];

    /// The protocol's port when the connection names none.
    pub fn default_port(self) -> Port {
        match self {
            Self::Ssh => Port::SSH,
            Self::Rdp => Port::RDP,
            Self::Vnc => Port::VNC,
        }
    }

    /// The name used in files and URLs: `ssh`, `rdp`, `vnc`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
        }
    }

    /// The protocol a file or URL names.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }

    /// The protocol's own settings with their defaults.
    pub fn default_settings(self) -> Settings {
        match self {
            Self::Ssh => Settings::Ssh(SshSettings::default()),
            Self::Rdp => Settings::Rdp(RdpSettings::default()),
            Self::Vnc => Settings::Vnc(VncSettings::default()),
        }
    }
}

/// A saved connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// Its stable id.
    pub id: ConnectionId,
    /// Its name in the tree.
    pub name: Name,
    /// The host to connect to.
    pub host: Host,
    /// The port; `None` means the protocol's default.
    pub port: Option<Port>,
    /// The user to sign in as; `None` means asked for (or, for SSH, the local user name).
    pub user: Option<UserName>,
    /// The SSH connection to go through: its own jump host, if it has one, comes before it. For
    /// RDP and VNC the session runs inside an SSH tunnel through it.
    pub jump: Option<ConnectionId>,
    /// Free notes.
    pub notes: Option<Notes>,
    /// What only this protocol has.
    pub settings: Settings,
}

/// The settings of one protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settings {
    /// SSH.
    Ssh(SshSettings),
    /// RDP.
    Rdp(RdpSettings),
    /// VNC.
    Vnc(VncSettings),
}

impl Settings {
    /// The protocol these settings belong to.
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Ssh(_) => Protocol::Ssh,
            Self::Rdp(_) => Protocol::Rdp,
            Self::Vnc(_) => Protocol::Vnc,
        }
    }
}

/// SSH settings (`editor.png`, `editor-tunnels.png`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshSettings {
    /// How the connection signs in.
    pub sign_in: SshSignIn,
    /// Forward the user's SSH agent. Off by default: the server could use the user's keys while
    /// the session is open.
    pub forward_agent: bool,
    /// Forward X11 windows. Off by default.
    pub forward_x11: bool,
    /// The tunnels, in the order the editor lists them.
    pub tunnels: Vec<Tunnel>,
    /// A `ProxyCommand` kept from an import; it never runs without the user's approval on their
    /// own computer ([`ProxyCommand`]).
    pub proxy_command: Option<ProxyCommand>,
}

/// How an SSH connection signs in (`editor.png`, "Sign in with").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SshSignIn {
    /// A credential by name: a password or a key in the user's vault, or a HashiCorp Vault
    /// secret, whichever the user set the name up as.
    Credential(CredentialName),
    /// A short-lived certificate signed by HashiCorp Vault / OpenBao's SSH engine for this role.
    VaultCertificate {
        /// The SSH role that signs.
        role: VaultRole,
    },
    /// Whatever the user's ssh-agent offers (hardware keys too).
    Agent,
    /// A private key file on this computer, by path (as `IdentityFile` names it).
    KeyFile(KeyPath),
    /// Ask at every connection; nothing is saved.
    #[default]
    Ask,
}

/// One tunnel of an SSH connection (`editor-tunnels.png`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// Its stable id inside the connection.
    pub id: TunnelId,
    /// Where it listens: on this computer for local and SOCKS tunnels, on the server for remote
    /// ones.
    pub listen: Endpoint,
    /// What it forwards to.
    pub forward: Forward,
    /// A short description ("The database, from here").
    pub description: Option<Description>,
    /// When it starts.
    pub start: TunnelStart,
    /// Its switch: an enabled tunnel starts as [`Tunnel::start`] says, a disabled one does not.
    pub enabled: bool,
}

/// What a tunnel forwards to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forward {
    /// A local tunnel: a port on this computer reaches `to` as the server sees it.
    Local {
        /// The target, as the server resolves it.
        to: Endpoint,
    },
    /// A remote tunnel: a port on the server reaches `to` on this computer. The editor warns
    /// that the server can then reach that port.
    Remote {
        /// The target, as this computer resolves it.
        to: Endpoint,
    },
    /// A SOCKS proxy on this computer that reaches anywhere the server can reach.
    Socks,
}

/// When a tunnel starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunnelStart {
    /// With the session.
    #[default]
    WithSession,
    /// Only when the user starts it.
    ByHand,
}

/// RDP settings (`editor-rdp.png`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpSettings {
    /// The Windows domain.
    pub domain: Option<Domain>,
    /// The credential to sign in with; `None` asks at every connection.
    pub credential: Option<CredentialName>,
    /// The Remote Desktop Gateway to go through; `None` connects directly.
    pub gateway: Option<RdpGateway>,
    /// The size of the remote screen.
    pub screen: RdpScreen,
    /// Use all the monitors of this computer.
    pub all_monitors: bool,
    /// What is shared with the remote computer.
    pub share: RdpShare,
}

impl Default for RdpSettings {
    fn default() -> Self {
        Self {
            domain: None,
            credential: None,
            gateway: None,
            screen: RdpScreen::FitWindow,
            all_monitors: false,
            share: RdpShare::default(),
        }
    }
}

/// A Remote Desktop Gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpGateway {
    /// Its host.
    pub host: Host,
    /// Its port; `None` means 443.
    pub port: Option<Port>,
    /// Its own credential; `None` means the connection's (`editor-rdp.png`: "Gateways sign in
    /// with the same credential unless you pick another in Advanced").
    pub credential: Option<CredentialName>,
}

/// The size of an RDP session's screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RdpScreen {
    /// Fit to the window and resize with it.
    #[default]
    FitWindow,
    /// Full screen.
    FullScreen,
    /// A fixed size.
    Fixed(ScreenSize),
}

/// A fixed screen size: each side from 200 to 8,192 pixels, the range RDP's core protocol
/// allows for a desktop (MS-RDPBCGR 2.2.1.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenSize {
    width: u16,
    height: u16,
}

impl ScreenSize {
    /// The smallest side.
    pub const MIN_SIDE: u16 = 200;
    /// The largest side.
    pub const MAX_SIDE: u16 = 8192;

    /// A size; each side must be within [`Self::MIN_SIDE`] and [`Self::MAX_SIDE`].
    pub fn new(width: u16, height: u16) -> Result<Self, FieldProblem> {
        let range = Self::MIN_SIDE..=Self::MAX_SIDE;
        if range.contains(&width) && range.contains(&height) {
            Ok(Self { width, height })
        } else {
            Err(FieldProblem::ScreenSizeOutOfRange {
                min: Self::MIN_SIDE,
                max: Self::MAX_SIDE,
            })
        }
    }

    /// The width in pixels.
    pub fn width(self) -> u16 {
        self.width
    }

    /// The height in pixels.
    pub fn height(self) -> u16 {
        self.height
    }
}

/// What an RDP session shares with the remote computer. Clipboard and sound are on by default,
/// as `editor-rdp.png` shows; a folder, printers and smart cards are off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdpShare {
    /// The clipboard, text and images, both ways.
    pub clipboard: bool,
    /// Sound, played on this computer.
    pub sound: bool,
    /// A folder the user chooses when connecting, never the whole disk.
    pub folder: bool,
    /// Printers.
    pub printers: bool,
    /// Smart cards.
    pub smart_cards: bool,
}

impl Default for RdpShare {
    fn default() -> Self {
        Self {
            clipboard: true,
            sound: true,
            folder: false,
            printers: false,
            smart_cards: false,
        }
    }
}

/// VNC settings (`vnc.png`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VncSettings {
    /// The credential to sign in with; `None` asks at every connection.
    pub credential: Option<CredentialName>,
    /// Scale the remote screen to the window (keeping its aspect ratio).
    pub scale_to_window: bool,
    /// Send no keyboard or mouse input.
    pub view_only: bool,
    /// Share the clipboard. Off by default.
    pub clipboard: bool,
}

impl Default for VncSettings {
    fn default() -> Self {
        Self {
            credential: None,
            scale_to_window: true,
            view_only: false,
            clipboard: false,
        }
    }
}

impl Connection {
    /// A new connection with a fresh id and the protocol's default settings.
    pub fn new(name: Name, host: Host, protocol: Protocol) -> Self {
        Self {
            id: ConnectionId::generate(),
            name,
            host,
            port: None,
            user: None,
            jump: None,
            notes: None,
            settings: protocol.default_settings(),
        }
    }

    /// The protocol.
    pub fn protocol(&self) -> Protocol {
        self.settings.protocol()
    }

    /// The port to connect to: the one set, or the protocol's default.
    pub fn effective_port(&self) -> Port {
        self.port.unwrap_or_else(|| self.protocol().default_port())
    }

    /// The checks that span more than one field. Each field is already valid by its type; this
    /// finds what only the whole connection shows: a connection that is its own jump host, too
    /// many tunnels, two tunnels with one id or one listening address. Every error is returned,
    /// not only the first, so the editor can mark them all.
    ///
    /// Jump-host cycles through other connections need the other connections: see
    /// [`crate::jump_chain`].
    pub fn check(&self) -> Result<(), Vec<FieldError>> {
        let mut errors = Vec::new();
        if self.jump == Some(self.id) {
            errors.push(FieldError::new(Field::Jump, FieldProblem::JumpToSelf));
        }
        if let Settings::Ssh(ssh) = &self.settings {
            check_tunnels(&ssh.tunnels, &mut errors);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// The fields in which `self` and `other` differ, in the editor's order: what the conflict
    /// screen lists (`conflict.png`). When the protocols differ, the protocol is one field that
    /// carries all of the protocol's settings with it.
    pub fn differences(&self, other: &Self) -> Vec<Field> {
        let mut fields = Vec::new();
        let mut push = |differs: bool, field| {
            if differs {
                fields.push(field);
            }
        };
        push(self.id != other.id, Field::Id);
        push(self.name != other.name, Field::Name);
        push(self.protocol() != other.protocol(), Field::Protocol);
        push(self.host != other.host, Field::Host);
        push(self.port != other.port, Field::Port);
        push(self.user != other.user, Field::User);
        push(self.jump != other.jump, Field::Jump);
        match (&self.settings, &other.settings) {
            (Settings::Ssh(a), Settings::Ssh(b)) => {
                push(a.sign_in != b.sign_in, Field::SshSignIn);
                push(a.forward_agent != b.forward_agent, Field::ForwardAgent);
                push(a.forward_x11 != b.forward_x11, Field::ForwardX11);
                push(a.tunnels != b.tunnels, Field::Tunnels);
                push(a.proxy_command != b.proxy_command, Field::ProxyCommand);
            }
            (Settings::Rdp(a), Settings::Rdp(b)) => {
                push(a.domain != b.domain, Field::RdpDomain);
                push(a.credential != b.credential, Field::RdpCredential);
                push(a.gateway != b.gateway, Field::RdpGateway);
                push(a.screen != b.screen, Field::RdpScreen);
                push(a.all_monitors != b.all_monitors, Field::RdpAllMonitors);
                push(a.share != b.share, Field::RdpShare);
            }
            (Settings::Vnc(a), Settings::Vnc(b)) => {
                push(a.credential != b.credential, Field::VncCredential);
                push(a.scale_to_window != b.scale_to_window, Field::VncScale);
                push(a.view_only != b.view_only, Field::VncViewOnly);
                push(a.clipboard != b.clipboard, Field::VncClipboard);
            }
            _ => {}
        }
        push(self.notes != other.notes, Field::Notes);
        fields
    }

    /// Takes one field's value from `other`, for the conflict screen's "choose a value for each
    /// difference". [`Field::Protocol`] takes the protocol with all its settings; a protocol
    /// field of another protocol than `self`'s, and [`Field::Id`], change nothing (the id of the
    /// edited connection is never replaced). Any tunnel field takes the whole tunnel list.
    pub fn take(&mut self, field: Field, other: &Self) {
        match (field, &mut self.settings, &other.settings) {
            (Field::Id, _, _) => {}
            (Field::Name, _, _) => self.name = other.name.clone(),
            (Field::Protocol, settings, theirs) => *settings = theirs.clone(),
            (Field::Host, _, _) => self.host = other.host.clone(),
            (Field::Port, _, _) => self.port = other.port,
            (Field::User, _, _) => self.user = other.user.clone(),
            (Field::Jump, _, _) => self.jump = other.jump,
            (Field::Notes, _, _) => self.notes = other.notes.clone(),
            (
                Field::SshSignIn | Field::SshCredential | Field::VaultRole | Field::KeyFile,
                Settings::Ssh(a),
                Settings::Ssh(b),
            ) => {
                a.sign_in = b.sign_in.clone();
            }
            (Field::ForwardAgent, Settings::Ssh(a), Settings::Ssh(b)) => {
                a.forward_agent = b.forward_agent
            }
            (Field::ForwardX11, Settings::Ssh(a), Settings::Ssh(b)) => {
                a.forward_x11 = b.forward_x11
            }
            (Field::Tunnels | Field::Tunnel { .. }, Settings::Ssh(a), Settings::Ssh(b)) => {
                a.tunnels = b.tunnels.clone();
            }
            (Field::ProxyCommand, Settings::Ssh(a), Settings::Ssh(b)) => {
                a.proxy_command = b.proxy_command.clone();
            }
            (Field::RdpDomain, Settings::Rdp(a), Settings::Rdp(b)) => a.domain = b.domain.clone(),
            (Field::RdpCredential, Settings::Rdp(a), Settings::Rdp(b)) => {
                a.credential = b.credential.clone();
            }
            (
                Field::RdpGateway
                | Field::RdpGatewayHost
                | Field::RdpGatewayPort
                | Field::RdpGatewayCredential,
                Settings::Rdp(a),
                Settings::Rdp(b),
            ) => a.gateway = b.gateway.clone(),
            (Field::RdpScreen, Settings::Rdp(a), Settings::Rdp(b)) => a.screen = b.screen,
            (Field::RdpAllMonitors, Settings::Rdp(a), Settings::Rdp(b)) => {
                a.all_monitors = b.all_monitors
            }
            (Field::RdpShare, Settings::Rdp(a), Settings::Rdp(b)) => a.share = b.share,
            (Field::VncCredential, Settings::Vnc(a), Settings::Vnc(b)) => {
                a.credential = b.credential.clone();
            }
            (Field::VncScale, Settings::Vnc(a), Settings::Vnc(b)) => {
                a.scale_to_window = b.scale_to_window
            }
            (Field::VncViewOnly, Settings::Vnc(a), Settings::Vnc(b)) => a.view_only = b.view_only,
            (Field::VncClipboard, Settings::Vnc(a), Settings::Vnc(b)) => a.clipboard = b.clipboard,
            _ => {}
        }
    }
}

/// What a listening address binds, to tell whether two listeners on one port clash by meaning
/// rather than by how they are written (`localhost`, `127.0.0.1` and `::1`; `0.0.0.0` and `::`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Bind {
    /// `0.0.0.0`: every IPv4 address.
    AnyV4,
    /// `::`: every address; on Linux an IPv6 socket on `::` takes IPv4 too unless
    /// `net.ipv6.bindv6only` is set, so it is taken to clash with everything.
    AnyV6,
    /// One IPv4 address.
    V4(Ipv4Addr),
    /// One IPv6 address, with its zone.
    V6(Ipv6Addr, Option<String>),
    /// A name other than `localhost`, compared without case but with its final dot: what it
    /// resolves to is not known here, and `proxy` and `proxy.` may resolve differently under a
    /// resolver's search domains, as everywhere else in the model.
    Name(String),
}

/// The addresses a listener on `host` binds.
fn binds(host: &Host) -> Vec<Bind> {
    if host.is_loopback()
        && let Host::Name(_) = host
    {
        // OpenSSH binds every address `localhost` resolves to: both loopback addresses.
        return vec![
            Bind::V4(Ipv4Addr::LOCALHOST),
            Bind::V6(Ipv6Addr::LOCALHOST, None),
        ];
    }
    match host {
        Host::Name(name) => vec![Bind::Name(name.to_ascii_lowercase())],
        Host::Ipv4(addr) if addr.is_unspecified() => vec![Bind::AnyV4],
        Host::Ipv4(addr) => vec![Bind::V4(*addr)],
        Host::Ipv6 { addr, .. } if addr.is_unspecified() => vec![Bind::AnyV6],
        Host::Ipv6 { addr, .. } if addr.to_ipv4_mapped().is_some() => {
            addr.to_ipv4_mapped().map(Bind::V4).into_iter().collect()
        }
        Host::Ipv6 { addr, zone } => vec![Bind::V6(*addr, zone.clone())],
    }
}

/// Whether a listener binding `any` takes the address `other` binds too.
fn covers(any: &Bind, other: &Bind) -> bool {
    match any {
        Bind::AnyV6 => true,
        // A name may resolve to an IPv4 address.
        Bind::AnyV4 => matches!(other, Bind::AnyV4 | Bind::V4(_) | Bind::Name(_)),
        _ => false,
    }
}

/// Whether two listeners on the same port would compete for an address.
fn listeners_clash(a: &Endpoint, b: &Endpoint) -> bool {
    if a.port != b.port {
        return false;
    }
    let (a, b) = (binds(&a.host), binds(&b.host));
    a.iter()
        .any(|x| b.iter().any(|y| x == y || covers(x, y) || covers(y, x)))
}

fn check_tunnels(tunnels: &[Tunnel], errors: &mut Vec<FieldError>) {
    if tunnels.len() > MAX_TUNNELS {
        errors.push(FieldError::new(
            Field::Tunnels,
            FieldProblem::TooMany { max: MAX_TUNNELS },
        ));
    }
    let mut ids = HashSet::new();
    for (index, tunnel) in tunnels.iter().enumerate() {
        if !ids.insert(tunnel.id) {
            let field = Field::Tunnel {
                index,
                part: TunnelField::Id,
            };
            errors.push(FieldError::new(field, FieldProblem::DuplicateTunnelId));
        }
        // Local and SOCKS tunnels listen on this computer, remote ones on the server.
        let remote = matches!(tunnel.forward, Forward::Remote { .. });
        let clashes = tunnels.iter().take(index).any(|earlier| {
            matches!(earlier.forward, Forward::Remote { .. }) == remote
                && listeners_clash(&earlier.listen, &tunnel.listen)
        });
        if clashes {
            let field = Field::Tunnel {
                index,
                part: TunnelField::ListenPort,
            };
            errors.push(FieldError::new(field, FieldProblem::DuplicateListener));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(name: &str) -> Connection {
        Connection::new(
            Name::new(name).unwrap(),
            Host::parse("web-01.example.org").unwrap(),
            Protocol::Ssh,
        )
    }

    fn tunnel(listen_port: u16, forward: Forward) -> Tunnel {
        Tunnel {
            id: TunnelId::generate(),
            listen: Endpoint {
                host: Host::parse("127.0.0.1").unwrap(),
                port: Port::new(listen_port).unwrap(),
            },
            forward,
            description: None,
            start: TunnelStart::WithSession,
            enabled: true,
        }
    }

    fn ssh_settings(connection: &mut Connection) -> &mut SshSettings {
        match &mut connection.settings {
            Settings::Ssh(ssh) => ssh,
            _ => unreachable!(),
        }
    }

    #[test]
    fn defaults_follow_the_design() {
        let c = ssh("web-01");
        assert_eq!(c.effective_port(), Port::SSH);
        let Settings::Ssh(s) = &c.settings else {
            unreachable!()
        };
        assert_eq!(s.sign_in, SshSignIn::Ask);
        assert!(!s.forward_agent && !s.forward_x11);
        let rdp = RdpSettings::default();
        assert!(rdp.share.clipboard && rdp.share.sound && !rdp.share.folder);
        assert_eq!(rdp.screen, RdpScreen::FitWindow);
        let vnc = VncSettings::default();
        assert!(vnc.scale_to_window && !vnc.clipboard && !vnc.view_only);
        assert_eq!(Protocol::Rdp.default_port(), Port::RDP);
        assert_eq!(Protocol::from_name("vnc"), Some(Protocol::Vnc));
        assert_eq!(Protocol::from_name("VNC"), None);
    }

    #[test]
    fn a_connection_cannot_be_its_own_jump_host() {
        let mut c = ssh("web-01");
        c.jump = Some(c.id);
        assert_eq!(
            c.check(),
            Err(vec![FieldError::new(Field::Jump, FieldProblem::JumpToSelf)])
        );
    }

    #[test]
    fn duplicate_listeners_are_found_per_side() {
        let mut c = ssh("web-01");
        let target = Endpoint {
            host: Host::parse("db.example.org").unwrap(),
            port: Port::new(5432).unwrap(),
        };
        let tunnels = &mut ssh_settings(&mut c).tunnels;
        tunnels.push(tunnel(5432, Forward::Local { to: target.clone() }));
        // The same port on the server side is a different listener.
        tunnels.push(tunnel(5432, Forward::Remote { to: target }));
        assert_eq!(c.check(), Ok(()));
        ssh_settings(&mut c)
            .tunnels
            .push(tunnel(5432, Forward::Socks));
        assert_eq!(
            c.check(),
            Err(vec![FieldError::new(
                Field::Tunnel {
                    index: 2,
                    part: TunnelField::ListenPort
                },
                FieldProblem::DuplicateListener
            )])
        );
    }

    #[test]
    fn listeners_clash_by_meaning_not_by_spelling() {
        let at = |host: &str, port: u16| Endpoint {
            host: Host::parse(host).unwrap(),
            port: Port::new(port).unwrap(),
        };
        let clash = |a: &str, b: &str| listeners_clash(&at(a, 8080), &at(b, 8080));
        assert!(clash("localhost", "127.0.0.1"));
        assert!(clash("LOCALHOST.", "::1"));
        assert!(clash("0.0.0.0", "127.0.0.1"));
        assert!(clash("0.0.0.0", "192.0.2.1"));
        assert!(clash("::", "127.0.0.1"));
        assert!(clash("::", "::1"));
        assert!(clash("::", "0.0.0.0"));
        assert!(clash("0.0.0.0", "proxy.example.org"));
        assert!(clash("::ffff:127.0.0.1", "127.0.0.1"));
        assert!(clash("Proxy.Example.org", "proxy.example.org"));
        // The final dot is part of the name: search domains may resolve the two differently.
        assert!(!clash("proxy.", "proxy"));
        assert!(!clash("127.0.0.1", "::1"));
        assert!(!clash("127.0.0.1", "127.0.0.2"));
        assert!(!clash("0.0.0.0", "::1"));
        assert!(!clash("192.0.2.1", "192.0.2.2"));
        assert!(!listeners_clash(&at("localhost", 1), &at("127.0.0.1", 2)));

        let mut c = ssh("web-01");
        let mut local = tunnel(8080, Forward::Socks);
        local.listen.host = Host::parse("localhost").unwrap();
        ssh_settings(&mut c).tunnels.push(local);
        ssh_settings(&mut c)
            .tunnels
            .push(tunnel(8080, Forward::Socks));
        assert_eq!(
            c.check(),
            Err(vec![FieldError::new(
                Field::Tunnel {
                    index: 1,
                    part: TunnelField::ListenPort
                },
                FieldProblem::DuplicateListener
            )])
        );
    }

    #[test]
    fn too_many_tunnels_and_duplicate_ids_are_found() {
        let mut c = ssh("web-01");
        let tunnels = &mut ssh_settings(&mut c).tunnels;
        for port in 0..=MAX_TUNNELS {
            tunnels.push(tunnel(1000 + port as u16, Forward::Socks));
        }
        tunnels[1].id = tunnels[0].id;
        let errors = c.check().unwrap_err();
        assert!(errors.contains(&FieldError::new(
            Field::Tunnels,
            FieldProblem::TooMany { max: MAX_TUNNELS }
        )));
        assert!(errors.contains(&FieldError::new(
            Field::Tunnel {
                index: 1,
                part: TunnelField::Id
            },
            FieldProblem::DuplicateTunnelId
        )));
    }

    #[test]
    fn screen_sizes_are_bounded() {
        assert!(ScreenSize::new(1920, 1080).is_ok());
        assert!(ScreenSize::new(200, 8192).is_ok());
        assert!(ScreenSize::new(199, 1080).is_err());
        assert!(ScreenSize::new(1920, 8193).is_err());
    }

    #[test]
    fn differences_and_take_resolve_a_conflict() {
        let mine = {
            let mut c = ssh("web-01");
            c.notes = Some(Notes::new("Nginx front end").unwrap());
            c
        };
        let mut theirs = mine.clone();
        theirs.port = Some(Port::new(2222).unwrap());
        theirs.jump = Some(ConnectionId::generate());
        theirs.notes = Some(Notes::new("Moved behind the new bastion").unwrap());
        assert_eq!(
            mine.differences(&theirs),
            vec![Field::Port, Field::Jump, Field::Notes]
        );

        let mut merged = mine.clone();
        merged.take(Field::Port, &theirs);
        merged.take(Field::Jump, &theirs);
        assert_eq!(merged.differences(&theirs), vec![Field::Notes]);
        assert_eq!(merged.differences(&mine), vec![Field::Port, Field::Jump]);
    }

    #[test]
    fn a_protocol_change_is_one_difference_and_takes_its_settings() {
        let mine = ssh("box");
        let mut theirs = mine.clone();
        theirs.settings = Protocol::Vnc.default_settings();
        assert_eq!(mine.differences(&theirs), vec![Field::Protocol]);
        let mut merged = mine.clone();
        merged.take(Field::VncViewOnly, &theirs);
        assert_eq!(merged, mine, "a field of another protocol changes nothing");
        merged.take(Field::Protocol, &theirs);
        assert_eq!(merged, theirs);
    }

    #[test]
    fn the_id_is_never_taken() {
        let mine = ssh("a");
        let theirs = ssh("a");
        let mut merged = mine.clone();
        merged.take(Field::Id, &theirs);
        assert_eq!(merged.id, mine.id);
    }
}
