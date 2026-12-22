//! Powers: the settings of a connection that act on the user's own computer rather than only on
//! the server (ARCHITECTURE section 10.3), and a stable digest of them.
//!
//! A connection from a shared source was written by whoever can write that source. Most of its
//! settings only decide where my-cm connects and how it looks; these few hand the server, or the
//! writer, something of the user's:
//!
//! | Power | What it hands over |
//! | --- | --- |
//! | `jump` | a session through one of the user's own connections |
//! | `ssh.forward_agent` | the use of the user's SSH keys while the session is open |
//! | `ssh.forward_x11` | a window on the user's display, and its input |
//! | `ssh.key_file` (sign in with a key file) | the reading of a file of the user's |
//! | `ssh.proxy_command` | a command run on the user's computer |
//! | every enabled tunnel | remote tunnels reach into the user's network; local and SOCKS tunnels listen on the user's computer (on more than loopback, facing the network); and any of them may start with the session |
//! | `rdp.share_folder`, `rdp.share_printers`, `rdp.share_smart_cards` | a folder, the printers, the smart cards |
//! | `vnc.clipboard` | the user's clipboard, both ways |
//!
//! Powers are given to a server: the same powers mean something else for another one. So
//! [`Powers`] also carries whom they go to ([`Recipient`]: protocol, host, effective port and
//! user), and the digest covers it whenever there is a power: a shared source that keeps the
//! approved agent forwarding but points the connection at another host asks again.
//!
//! [`Connection::powers`] lists exactly these. The core (not this crate) uses a connection's
//! powers only after the user approved them on this computer, keyed by (source, connection id,
//! [`PowersDigest`]), and asks again whenever the digest changes; until then the connection's
//! tunnels start by hand only. Approvals are local state, never written to a source. A
//! connection without powers ([`Powers::is_empty`]) needs no approval.
//!
//! # The digest
//!
//! [`Powers::digest`] is BLAKE2b-256 over a canonical encoding, so it depends on what the powers
//! *mean* and on nothing else: not the order of keys or tunnels in the file, its comments, the
//! case of a host name, a tunnel's id or description, or any setting that is neither a power nor
//! says whom the powers go to. Any change to a power, or to whom they go, changes it. The
//! encoding, version 1:
//!
//! - the 15 bytes `my-cm-powers-v1`;
//! - if there is at least one power, the recipient, in this order: `0x10` and the protocol (one
//!   byte: `s` SSH, `r` RDP, `v` VNC); `0x11` and the host; `0x12` and the effective port (the
//!   protocol's default when none is set); `0x13` and the user as text, or `0x14` alone when the
//!   connection names no user;
//! - then, in this order, a record for each power that is set: one tag byte, then its value;
//!   - `0x01` jump: the 16 bytes of the connection id;
//!   - `0x02` agent forwarding on; `0x03` X11 forwarding on (no value);
//!   - `0x04` key file and `0x05` proxy command: the text, as below;
//!   - `0x06` one record per enabled tunnel, sorted by the bytes of their values: the length of
//!     the tunnel's encoding (4 bytes, big-endian) and the encoding: its kind (`L` local, `R`
//!     remote, `S` SOCKS), its start (`W` with the session, `H` by hand), the listening host and
//!     port, and for local and remote tunnels the target host and port;
//!   - `0x07` folder, `0x08` printers, `0x09` smart card sharing on (no value);
//!   - `0x0A` VNC clipboard sharing on (no value).
//!
//! Text is its UTF-8 length (4 bytes, big-endian) followed by its bytes; a host is text in its
//! canonical form (a name in lower case, its final dot kept, since `db` and `db.` are different
//! names under a resolver's search domains; an address as Rust's standard library writes it; an
//! IPv6 zone after `%`); a port is 2 bytes, big-endian. Every record is either of fixed size or
//! carries its length, so no two different sets of powers encode alike.

use std::fmt;

use blake2::{Blake2b256, Digest};

use crate::connection::{Connection, Forward, Protocol, Settings, SshSignIn, Tunnel, TunnelStart};
use crate::host::{Endpoint, Host, Port};
use crate::id::{ConnectionId, TunnelId};
use crate::text::{KeyPath, ProxyCommand, UserName};

/// The first bytes of the encoding the digest is taken over; a new version changes them.
const DOMAIN: &[u8] = b"my-cm-powers-v1";

/// The power-bearing settings of one connection (the module's table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Powers {
    /// Whom the powers go to.
    pub recipient: Recipient,
    /// The connection it goes through.
    pub jump: Option<ConnectionId>,
    /// SSH agent forwarding.
    pub forward_agent: bool,
    /// X11 forwarding.
    pub forward_x11: bool,
    /// The key file it signs in with.
    pub key_file: Option<KeyPath>,
    /// The command it connects through.
    pub proxy_command: Option<ProxyCommand>,
    /// Its enabled tunnels, in the editor's order (a disabled tunnel never starts).
    pub tunnels: Vec<TunnelPower>,
    /// RDP: a folder shared with the remote computer.
    pub share_folder: bool,
    /// RDP: the printers.
    pub share_printers: bool,
    /// RDP: the smart cards.
    pub share_smart_cards: bool,
    /// VNC: the clipboard.
    pub vnc_clipboard: bool,
}

/// The server a connection's powers are given to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The protocol.
    pub protocol: Protocol,
    /// The host.
    pub host: Host,
    /// The port, the protocol's default when the connection sets none.
    pub port: Port,
    /// The user it signs in as, if the connection names one.
    pub user: Option<UserName>,
}

/// One enabled tunnel, as a power.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPower {
    /// The tunnel's id, to show it in the editor; not part of the digest.
    pub id: TunnelId,
    /// Where it listens.
    pub listen: Endpoint,
    /// What it forwards to.
    pub forward: Forward,
    /// When it starts.
    pub start: TunnelStart,
}

/// What a tunnel opens, for the approval question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelReach {
    /// A local or SOCKS tunnel listening on loopback: programs on this computer reach the
    /// server's side.
    ThisComputer,
    /// A local or SOCKS tunnel listening on more than loopback: other computers on the network
    /// reach the server's side through this one.
    Network,
    /// A remote tunnel: the server reaches into this computer or its network.
    IntoThisComputer,
}

impl TunnelPower {
    fn of(tunnel: &Tunnel) -> Self {
        Self {
            id: tunnel.id,
            listen: tunnel.listen.clone(),
            forward: tunnel.forward.clone(),
            start: tunnel.start,
        }
    }

    /// What it opens.
    pub fn reach(&self) -> TunnelReach {
        match self.forward {
            Forward::Remote { .. } => TunnelReach::IntoThisComputer,
            Forward::Local { .. } | Forward::Socks if self.listen.host.is_loopback() => {
                TunnelReach::ThisComputer
            }
            Forward::Local { .. } | Forward::Socks => TunnelReach::Network,
        }
    }

    /// The canonical encoding of the module's documentation.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(match self.forward {
            Forward::Local { .. } => b'L',
            Forward::Remote { .. } => b'R',
            Forward::Socks => b'S',
        });
        out.push(match self.start {
            TunnelStart::WithSession => b'W',
            TunnelStart::ByHand => b'H',
        });
        push_endpoint(&mut out, &self.listen);
        if let Forward::Local { to } | Forward::Remote { to } = &self.forward {
            push_endpoint(&mut out, to);
        }
        out
    }
}

impl Powers {
    /// Whether the connection has no power at all, and so needs no approval (whom it connects
    /// to does not count).
    pub fn is_empty(&self) -> bool {
        self.jump.is_none()
            && !self.forward_agent
            && !self.forward_x11
            && self.key_file.is_none()
            && self.proxy_command.is_none()
            && self.tunnels.is_empty()
            && !self.share_folder
            && !self.share_printers
            && !self.share_smart_cards
            && !self.vnc_clipboard
    }

    /// The digest of these powers (the module's documentation): equal for powers that mean the
    /// same, different for any change.
    pub fn digest(&self) -> PowersDigest {
        let mut out = DOMAIN.to_vec();
        if !self.is_empty() {
            let recipient = &self.recipient;
            out.push(0x10);
            out.push(match recipient.protocol {
                Protocol::Ssh => b's',
                Protocol::Rdp => b'r',
                Protocol::Vnc => b'v',
            });
            out.push(0x11);
            push_text(&mut out, &canonical_host(&recipient.host));
            out.push(0x12);
            out.extend_from_slice(&recipient.port.get().to_be_bytes());
            match &recipient.user {
                Some(user) => {
                    out.push(0x13);
                    push_text(&mut out, user.as_str());
                }
                None => out.push(0x14),
            }
        }
        if let Some(jump) = self.jump {
            out.push(0x01);
            out.extend_from_slice(jump.as_uuid().as_bytes());
        }
        if self.forward_agent {
            out.push(0x02);
        }
        if self.forward_x11 {
            out.push(0x03);
        }
        if let Some(key_file) = &self.key_file {
            out.push(0x04);
            push_text(&mut out, key_file.as_str());
        }
        if let Some(command) = &self.proxy_command {
            out.push(0x05);
            push_text(&mut out, command.as_str());
        }
        let mut tunnels: Vec<Vec<u8>> = self.tunnels.iter().map(TunnelPower::encode).collect();
        tunnels.sort();
        for tunnel in tunnels {
            out.push(0x06);
            push_len(&mut out, tunnel.len());
            out.extend_from_slice(&tunnel);
        }
        for (tag, on) in [
            (0x07, self.share_folder),
            (0x08, self.share_printers),
            (0x09, self.share_smart_cards),
            (0x0A, self.vnc_clipboard),
        ] {
            if on {
                out.push(tag);
            }
        }
        PowersDigest(Blake2b256::digest(&out).into())
    }
}

/// Text: its length, then its bytes.
fn push_text(out: &mut Vec<u8>, text: &str) {
    push_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

/// A length, 4 bytes big-endian. Every length written here is a few KiB at most (the longest
/// text is 1,024 characters, at most 4 KiB of UTF-8, and a tunnel's encoding holds two hosts and
/// two ports), so it always fits; the saturating conversion only keeps this function free of a
/// panic.
fn push_len(out: &mut Vec<u8>, len: usize) {
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
}

fn push_endpoint(out: &mut Vec<u8>, endpoint: &Endpoint) {
    push_text(out, &canonical_host(&endpoint.host));
    out.extend_from_slice(&endpoint.port.get().to_be_bytes());
}

/// A host as the digest sees it: a name in lower case with its final dot kept (`db` and `db.`
/// differ under search domains); an address as the standard library writes it (already
/// canonical).
fn canonical_host(host: &Host) -> String {
    match host {
        Host::Name(name) => name.to_ascii_lowercase(),
        _ => host.to_string(),
    }
}

/// The BLAKE2b-256 digest of a connection's powers ([`Powers::digest`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PowersDigest([u8; 32]);

impl PowersDigest {
    /// The digest's bytes, to keep in local state.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A digest kept in local state.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for PowersDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PowersDigest(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

impl Connection {
    /// The settings of this connection that act on the user's computer (the module's table).
    pub fn powers(&self) -> Powers {
        let mut powers = Powers {
            recipient: Recipient {
                protocol: self.protocol(),
                host: self.host.clone(),
                port: self.effective_port(),
                user: self.user.clone(),
            },
            jump: self.jump,
            forward_agent: false,
            forward_x11: false,
            key_file: None,
            proxy_command: None,
            tunnels: Vec::new(),
            share_folder: false,
            share_printers: false,
            share_smart_cards: false,
            vnc_clipboard: false,
        };
        match &self.settings {
            Settings::Ssh(ssh) => {
                powers.forward_agent = ssh.forward_agent;
                powers.forward_x11 = ssh.forward_x11;
                if let SshSignIn::KeyFile(path) = &ssh.sign_in {
                    powers.key_file = Some(path.clone());
                }
                powers.proxy_command = ssh.proxy_command.clone();
                powers.tunnels = ssh
                    .tunnels
                    .iter()
                    .filter(|t| t.enabled)
                    .map(TunnelPower::of)
                    .collect();
            }
            Settings::Rdp(rdp) => {
                powers.share_folder = rdp.share.folder;
                powers.share_printers = rdp.share.printers;
                powers.share_smart_cards = rdp.share.smart_cards;
            }
            Settings::Vnc(vnc) => powers.vnc_clipboard = vnc.clipboard,
        }
        powers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{Protocol, RdpSettings};
    use crate::text::{Description, Name};

    fn ssh() -> Connection {
        Connection::new(
            Name::new("web-01").unwrap(),
            Host::parse("web-01.example.org").unwrap(),
            Protocol::Ssh,
        )
    }

    fn endpoint(host: &str, port: u16) -> Endpoint {
        Endpoint {
            host: Host::parse(host).unwrap(),
            port: Port::new(port).unwrap(),
        }
    }

    fn tunnel(listen: &str, port: u16, forward: Forward) -> Tunnel {
        Tunnel {
            id: TunnelId::generate(),
            listen: endpoint(listen, port),
            forward,
            description: None,
            start: TunnelStart::WithSession,
            enabled: true,
        }
    }

    fn ssh_mut(c: &mut Connection) -> &mut crate::connection::SshSettings {
        match &mut c.settings {
            Settings::Ssh(ssh) => ssh,
            _ => unreachable!(),
        }
    }

    /// A connection with every SSH power set.
    fn powerful() -> Connection {
        let mut c = ssh();
        c.jump = Some(ConnectionId::generate());
        let s = ssh_mut(&mut c);
        s.forward_agent = true;
        s.forward_x11 = true;
        s.sign_in = SshSignIn::KeyFile(KeyPath::new("~/.ssh/id_ed25519").unwrap());
        s.proxy_command = Some(ProxyCommand::new("ssh -W %h:%p jump.example.org").unwrap());
        s.tunnels = vec![
            tunnel(
                "127.0.0.1",
                5432,
                Forward::Local {
                    to: endpoint("db.example.org", 5432),
                },
            ),
            tunnel("0.0.0.0", 1080, Forward::Socks),
            tunnel(
                "127.0.0.1",
                8080,
                Forward::Remote {
                    to: endpoint("localhost", 80),
                },
            ),
        ];
        c
    }

    #[test]
    fn a_plain_connection_has_no_powers() {
        assert!(ssh().powers().is_empty());
        let mut c = ssh();
        ssh_mut(&mut c).sign_in = SshSignIn::Agent;
        assert!(c.powers().is_empty());
        let mut rdp = Connection::new(
            Name::new("desk").unwrap(),
            Host::parse("192.0.2.10").unwrap(),
            Protocol::Rdp,
        );
        // Clipboard and sound are shared by default and are not powers.
        assert!(rdp.powers().is_empty());
        if let Settings::Rdp(RdpSettings { share, .. }) = &mut rdp.settings {
            share.printers = true;
        }
        assert!(rdp.powers().share_printers && !rdp.powers().is_empty());
    }

    #[test]
    fn every_power_is_listed_and_disabled_tunnels_are_not() {
        let mut c = powerful();
        let powers = c.powers();
        assert!(powers.jump.is_some() && powers.forward_agent && powers.forward_x11);
        assert!(powers.key_file.is_some() && powers.proxy_command.is_some());
        let reach: Vec<_> = powers.tunnels.iter().map(TunnelPower::reach).collect();
        assert_eq!(
            reach,
            [
                TunnelReach::ThisComputer,
                TunnelReach::Network,
                TunnelReach::IntoThisComputer
            ]
        );
        ssh_mut(&mut c).tunnels[1].enabled = false;
        assert_eq!(c.powers().tunnels.len(), 2);
    }

    #[test]
    fn the_digest_ignores_what_is_not_a_power() {
        let c = powerful();
        let digest = c.powers().digest();
        let mut same = c.clone();
        same.name = Name::new("renamed").unwrap();
        same.host = Host::parse("Web-01.EXAMPLE.org").unwrap();
        same.port = Some(Port::SSH);
        same.notes = Some(crate::text::Notes::new("notes").unwrap());
        let s = ssh_mut(&mut same);
        // Tunnel order, ids and descriptions, and the case of host names.
        s.tunnels.reverse();
        for t in &mut s.tunnels {
            t.id = TunnelId::generate();
            t.description = Some(Description::new("described").unwrap());
        }
        s.tunnels[2].forward = Forward::Local {
            to: endpoint("DB.Example.org", 5432),
        };
        // A disabled tunnel never starts.
        let mut off = tunnel("0.0.0.0", 2222, Forward::Socks);
        off.enabled = false;
        s.tunnels.push(off);
        assert_eq!(same.powers().digest(), digest);
    }

    #[test]
    fn any_change_of_a_power_changes_the_digest() {
        let base = powerful();
        let digest = base.powers().digest();
        type Edit = Box<dyn Fn(&mut Connection)>;
        let changes: Vec<Edit> = vec![
            Box::new(|c| c.jump = None),
            Box::new(|c| c.jump = Some(ConnectionId::generate())),
            Box::new(|c| ssh_mut(c).forward_agent = false),
            Box::new(|c| ssh_mut(c).forward_x11 = false),
            Box::new(|c| ssh_mut(c).sign_in = SshSignIn::Agent),
            Box::new(|c| {
                ssh_mut(c).sign_in = SshSignIn::KeyFile(KeyPath::new("~/.ssh/other").unwrap())
            }),
            Box::new(|c| ssh_mut(c).proxy_command = None),
            Box::new(|c| ssh_mut(c).proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap())),
            Box::new(|c| ssh_mut(c).tunnels[0].start = TunnelStart::ByHand),
            Box::new(|c| ssh_mut(c).tunnels[0].enabled = false),
            Box::new(|c| ssh_mut(c).tunnels[0].listen = endpoint("0.0.0.0", 5432)),
            Box::new(|c| ssh_mut(c).tunnels[0].listen = endpoint("127.0.0.1", 5433)),
            Box::new(|c| {
                ssh_mut(c).tunnels[0].forward = Forward::Local {
                    to: endpoint("db2.example.org", 5432),
                }
            }),
            Box::new(|c| {
                ssh_mut(c).tunnels[0].forward = Forward::Remote {
                    to: endpoint("db.example.org", 5432),
                }
            }),
            Box::new(|c| ssh_mut(c).tunnels[1].forward = Forward::Socks),
            Box::new(|c| {
                ssh_mut(c)
                    .tunnels
                    .push(tunnel("127.0.0.1", 9000, Forward::Socks))
            }),
            Box::new(|c| {
                c.settings = Settings::Rdp(RdpSettings::default());
            }),
            // Whom the powers go to.
            Box::new(|c| c.host = Host::parse("attacker.example.net").unwrap()),
            Box::new(|c| c.port = Some(Port::new(2222).unwrap())),
            Box::new(|c| c.user = Some(UserName::new("root").unwrap())),
            // `db` and `db.` are different names under search domains.
            Box::new(|c| {
                ssh_mut(c).tunnels[0].forward = Forward::Local {
                    to: endpoint("db.example.org.", 5432),
                }
            }),
        ];
        let mut seen = vec![digest];
        for (index, change) in changes.iter().enumerate() {
            let mut c = base.clone();
            change(&mut c);
            let changed = c.powers().digest();
            // Tunnel 1 is already SOCKS: that change is no change.
            if index == 14 {
                assert_eq!(changed, digest);
                continue;
            }
            assert!(!seen.contains(&changed), "change {index} kept a digest");
            seen.push(changed);
        }
        let mut rdp = Connection::new(
            Name::new("desk").unwrap(),
            Host::parse("192.0.2.10").unwrap(),
            Protocol::Rdp,
        );
        let mut digests = vec![rdp.powers().digest()];
        for flip in 0..3 {
            if let Settings::Rdp(RdpSettings { share, .. }) = &mut rdp.settings {
                match flip {
                    0 => share.folder = true,
                    1 => share.printers = true,
                    _ => share.smart_cards = true,
                }
            }
            let digest = rdp.powers().digest();
            assert!(!digests.contains(&digest));
            digests.push(digest);
        }
    }

    #[test]
    fn the_recipient_counts_only_when_there_are_powers() {
        let mut c = ssh();
        let empty = c.powers().digest();
        c.host = Host::parse("other.example.org").unwrap();
        assert!(c.powers().is_empty());
        assert_eq!(c.powers().digest(), empty);
        ssh_mut(&mut c).forward_agent = true;
        let approved = c.powers().digest();
        assert_eq!(c.powers().recipient.port, Port::SSH);
        // The approved agent forwarding, pointed at another server, is asked again.
        c.host = Host::parse("attacker.example.net").unwrap();
        assert_ne!(c.powers().digest(), approved);
    }

    #[test]
    fn vnc_clipboard_sharing_is_a_power() {
        let mut vnc = Connection::new(
            Name::new("v").unwrap(),
            Host::parse("192.0.2.20").unwrap(),
            Protocol::Vnc,
        );
        assert!(vnc.powers().is_empty());
        let before = vnc.powers().digest();
        if let Settings::Vnc(settings) = &mut vnc.settings {
            settings.clipboard = true;
        }
        assert!(vnc.powers().vnc_clipboard && !vnc.powers().is_empty());
        assert_ne!(vnc.powers().digest(), before);
    }

    #[test]
    fn the_digest_is_stable_across_versions() {
        // The encoding is a contract with approvals kept on disk: this value may only change
        // with a new version of the encoding.
        let mut c = ssh();
        c.jump = Some(ConnectionId::parse("0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d").unwrap());
        ssh_mut(&mut c).forward_agent = true;
        let hex: String = c
            .powers()
            .digest()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, EXPECTED);
        assert_eq!(
            PowersDigest::from_bytes(*c.powers().digest().as_bytes()),
            c.powers().digest()
        );
    }

    /// BLAKE2b-256 of `my-cm-powers-v1`; 0x10 `s`; 0x11, the length 18 in 4 bytes and
    /// `web-01.example.org`; 0x12 and port 22 in 2 bytes; 0x14 (no user); 0x01 and the id's 16
    /// bytes; 0x02. Computed with Python's `hashlib.blake2b(digest_size=32)`, independently of
    /// this code.
    const EXPECTED: &str = "cb56ec2001d21457547641cd1a074c4d1267dcc7df3e7545c283795404ced33a";
}
