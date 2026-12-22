//! Proves that the connection model has no place for a secret (CLAUDE.md, "Never leak a
//! credential"; credential-safety invariants 1 and 9).
//!
//! Every struct and enum of the model is destructured here **exhaustively**, with the type of
//! every field written out. Adding a field anywhere makes this file fail to compile, so nobody can
//! add a `password`, `passphrase`, `private_key` or `token` field without changing this test, and
//! the review of that change sees it. The types listed are all names, addresses, paths, flags or
//! ids: none of them can carry a secret's value.
//!
//! **If you are here because this file stopped compiling:** a new field must not hold a secret.
//! Secrets live in the vault or the Secret Service; a connection only names them
//! ([`CredentialName`]).

#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use my_cm_model::{
    Connection, ConnectionId, CredentialName, Description, Domain, Endpoint, Folder, FolderId,
    Forward, Host, KeyPath, Name, Notes, Port, Powers, Protocol, ProxyCommand, RdpGateway,
    RdpScreen, RdpSettings, RdpShare, Recipient, ScreenSize, Settings, SshSettings, SshSignIn,
    Tunnel, TunnelId, TunnelPower, TunnelStart, UserName, VaultRole, VncSettings,
};

/// Field names that would mean a secret is stored.
const SECRET_WORDS: [&str; 8] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "private",
    "pin",
    "otp",
];

fn sample_connections() -> Vec<Connection> {
    let host = Host::parse("web-01.example.org").unwrap();
    let ssh = Connection {
        settings: Settings::Ssh(SshSettings {
            sign_in: SshSignIn::Credential(CredentialName::new("team-deploy").unwrap()),
            forward_agent: true,
            forward_x11: true,
            tunnels: vec![Tunnel {
                id: TunnelId::generate(),
                listen: Endpoint {
                    host: Host::parse("127.0.0.1").unwrap(),
                    port: Port::new(5432).unwrap(),
                },
                forward: Forward::Local {
                    to: Endpoint {
                        host: Host::parse("db.example.org").unwrap(),
                        port: Port::new(5432).unwrap(),
                    },
                },
                description: Some(Description::new("The database").unwrap()),
                start: TunnelStart::ByHand,
                enabled: true,
            }],
            proxy_command: Some(ProxyCommand::new("nc %h %p").unwrap()),
        }),
        ..Connection::new(Name::new("web-01").unwrap(), host.clone(), Protocol::Ssh)
    };
    let rdp = Connection {
        settings: Settings::Rdp(RdpSettings {
            domain: Some(Domain::new("EXAMPLE").unwrap()),
            credential: Some(CredentialName::new("win-operator").unwrap()),
            gateway: Some(RdpGateway {
                host: host.clone(),
                port: None,
                credential: Some(CredentialName::new("gateway").unwrap()),
            }),
            screen: RdpScreen::Fixed(ScreenSize::new(1920, 1080).unwrap()),
            all_monitors: true,
            share: RdpShare::default(),
        }),
        ..Connection::new(Name::new("win-jump").unwrap(), host.clone(), Protocol::Rdp)
    };
    let vnc = Connection {
        settings: Settings::Vnc(VncSettings {
            credential: Some(CredentialName::new("kiosk").unwrap()),
            ..VncSettings::default()
        }),
        ..Connection::new(Name::new("kiosk-lobby").unwrap(), host, Protocol::Vnc)
    };
    vec![ssh, rdp, vnc]
}

/// Every field of every type, destructured exhaustively, each with its type.
fn walk(connection: &Connection) {
    let Connection {
        id,
        name,
        host,
        port,
        user,
        jump,
        notes,
        settings,
    } = connection;
    let _: (&ConnectionId, &Name, &Host, &Option<Port>) = (id, name, host, port);
    let _: (&Option<UserName>, &Option<ConnectionId>, &Option<Notes>) = (user, jump, notes);
    match settings {
        Settings::Ssh(SshSettings {
            sign_in,
            forward_agent,
            forward_x11,
            tunnels,
            proxy_command,
        }) => {
            let _: (&bool, &bool, &Option<ProxyCommand>) =
                (forward_agent, forward_x11, proxy_command);
            match sign_in {
                SshSignIn::Credential(name) => {
                    let _: &CredentialName = name;
                }
                SshSignIn::VaultCertificate { role } => {
                    let _: &VaultRole = role;
                }
                SshSignIn::Agent | SshSignIn::Ask => {}
                SshSignIn::KeyFile(path) => {
                    let _: &KeyPath = path;
                }
            }
            for Tunnel {
                id,
                listen,
                forward,
                description,
                start,
                enabled,
            } in tunnels
            {
                let _: (&TunnelId, &Endpoint, &Option<Description>, &bool) =
                    (id, listen, description, enabled);
                let (TunnelStart::WithSession | TunnelStart::ByHand) = start;
                let Endpoint { host, port } = listen;
                let _: (&Host, &Port) = (host, port);
                match forward {
                    Forward::Local { to } | Forward::Remote { to } => {
                        let _: &Endpoint = to;
                    }
                    Forward::Socks => {}
                }
            }
        }
        Settings::Rdp(RdpSettings {
            domain,
            credential,
            gateway,
            screen,
            all_monitors,
            share,
        }) => {
            let _: (&Option<Domain>, &Option<CredentialName>, &bool) =
                (domain, credential, all_monitors);
            if let Some(RdpGateway {
                host,
                port,
                credential,
            }) = gateway
            {
                let _: (&Host, &Option<Port>, &Option<CredentialName>) = (host, port, credential);
            }
            match screen {
                RdpScreen::FitWindow | RdpScreen::FullScreen => {}
                RdpScreen::Fixed(size) => {
                    let _: (u16, u16) = (size.width(), size.height());
                }
            }
            let RdpShare {
                clipboard,
                sound,
                folder,
                printers,
                smart_cards,
            } = share;
            let _: [&bool; 5] = [clipboard, sound, folder, printers, smart_cards];
        }
        Settings::Vnc(VncSettings {
            credential,
            scale_to_window,
            view_only,
            clipboard,
        }) => {
            let _: (&Option<CredentialName>, &bool, &bool, &bool) =
                (credential, scale_to_window, view_only, clipboard);
        }
    }
}

fn walk_folder(folder: &Folder) {
    let Folder { id, name, notes } = folder;
    let _: (&FolderId, &Name, &Option<Notes>) = (id, name, notes);
}

fn walk_powers(powers: &Powers) {
    let Powers {
        recipient,
        jump,
        forward_agent,
        forward_x11,
        key_file,
        proxy_command,
        tunnels,
        share_folder,
        share_printers,
        share_smart_cards,
        vnc_clipboard,
    } = powers;
    let Recipient {
        protocol,
        host,
        port,
        user,
    } = recipient;
    let _: (&Protocol, &Host, &Port, &Option<UserName>) = (protocol, host, port, user);
    let _: (
        &Option<ConnectionId>,
        &bool,
        &bool,
        &Option<KeyPath>,
        &Option<ProxyCommand>,
    ) = (jump, forward_agent, forward_x11, key_file, proxy_command);
    let _: (&bool, &bool, &bool, &bool) = (
        share_folder,
        share_printers,
        share_smart_cards,
        vnc_clipboard,
    );
    for TunnelPower {
        id,
        listen,
        forward,
        start,
    } in tunnels
    {
        let _: (&TunnelId, &Endpoint, &Forward, &TunnelStart) = (id, listen, forward, start);
    }
}

#[test]
fn every_field_is_a_name_an_address_a_path_a_flag_or_an_id() {
    for connection in sample_connections() {
        walk(&connection);
        walk_powers(&connection.powers());
    }
    walk_folder(&Folder::new(Name::new("Production").unwrap()));
}

/// The field names, read from `Debug` (which prints every field of a derived struct), contain no
/// word that means a secret. This catches a field added under a name the exhaustive walk above
/// would also make visible, as a second, independent tripwire.
#[test]
fn no_field_is_named_like_a_secret() {
    for connection in sample_connections() {
        let debug = format!("{connection:?}").to_lowercase();
        for field in debug.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            for word in SECRET_WORDS {
                // Whole words and snake_case parts: `pin` must not match `printers`.
                let named = field == word || field.split('_').any(|part| part == word);
                assert!(!named, "a field or value named like a secret: {field}");
            }
        }
    }
}

/// A credential is only a name: one line of at most 128 characters. A private key (several
/// lines) or a long token cannot be put in its place by mistake.
#[test]
fn a_credential_name_cannot_hold_a_key() {
    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
    assert!(CredentialName::new(pem).is_err());
    assert!(CredentialName::new("x".repeat(129)).is_err());
    assert!(CredentialName::new("team-deploy").is_ok());
}
