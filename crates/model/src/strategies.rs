//! Proptest strategies that produce valid connections and folders, with the awkward text a real
//! source can hold (quotes, backslashes, `#`, TOML's own triple quotes, any script). Enabled by
//! the `proptest` feature, for tests only.

use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use uuid::Uuid;

use crate::{
    Connection, ConnectionId, CredentialName, Description, Domain, Endpoint, Folder, FolderId,
    Forward, Host, KeyPath, Name, Notes, Port, ProxyCommand, RdpGateway, RdpScreen, RdpSettings,
    RdpShare, ScreenSize, Settings, SourceId, SshSettings, SshSignIn, Tunnel, TunnelId,
    TunnelStart, UserName, VaultRole, VncSettings,
};

/// Printable text, any script, with the characters TOML must escape or quote.
const TEXT: &str = "[\\PC\"'\\\\#=\\[\\]]{1,40}";

fn uuid() -> impl Strategy<Value = Uuid> {
    any::<u128>()
        .prop_map(Uuid::from_u128)
        .prop_filter("not nil or max", |u| !u.is_nil() && !u.is_max())
}

/// A connection id (any version).
pub fn connection_id() -> impl Strategy<Value = ConnectionId> {
    uuid().prop_filter_map("valid id", |u| ConnectionId::from_uuid(u).ok())
}

/// A folder id (any version).
pub fn folder_id() -> impl Strategy<Value = FolderId> {
    uuid().prop_filter_map("valid id", |u| FolderId::from_uuid(u).ok())
}

/// A source's local id (any version).
pub fn source_id() -> impl Strategy<Value = SourceId> {
    uuid().prop_filter_map("valid id", |u| SourceId::from_uuid(u).ok())
}

/// A tunnel id (any version).
pub fn tunnel_id() -> impl Strategy<Value = TunnelId> {
    uuid().prop_filter_map("valid id", |u| TunnelId::from_uuid(u).ok())
}

/// A name.
pub fn name() -> impl Strategy<Value = Name> {
    TEXT.prop_filter_map("valid name", |t| Name::new(t).ok())
}

/// A user name.
pub fn user_name() -> impl Strategy<Value = UserName> {
    TEXT.prop_filter_map("valid user name", |t| UserName::new(t).ok())
}

/// A credential name.
pub fn credential_name() -> impl Strategy<Value = CredentialName> {
    TEXT.prop_filter_map("valid credential name", |t| CredentialName::new(t).ok())
}

/// Notes over several lines.
pub fn notes() -> impl Strategy<Value = Notes> {
    "[\\PC\"'\\\\#\n\t]{1,200}".prop_filter_map("valid notes", |t| Notes::new(t).ok())
}

/// A host: a DNS name, an IPv4 address or an IPv6 address with or without a zone.
pub fn host() -> impl Strategy<Value = Host> {
    prop_oneof![
        "[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,20}[a-zA-Z0-9_])?(\\.[a-zA-Z]{1,10}){0,3}\\.?"
            .prop_filter_map("valid host name", |t| Host::parse(&t).ok()),
        any::<u32>().prop_map(|a| Host::Ipv4(Ipv4Addr::from(a))),
        (any::<u128>(), option::of("[a-z0-9]{1,8}")).prop_map(|(a, zone)| Host::Ipv6 {
            addr: Ipv6Addr::from(a),
            zone
        }),
    ]
}

/// A port.
pub fn port() -> impl Strategy<Value = Port> {
    (1..=u16::MAX).prop_filter_map("non-zero", |p| Port::new(p).ok())
}

fn endpoint() -> impl Strategy<Value = Endpoint> {
    (host(), port()).prop_map(|(host, port)| Endpoint { host, port })
}

fn tunnel() -> impl Strategy<Value = Tunnel> {
    let forward = prop_oneof![
        endpoint().prop_map(|to| Forward::Local { to }),
        endpoint().prop_map(|to| Forward::Remote { to }),
        Just(Forward::Socks),
    ];
    let description =
        option::of(TEXT.prop_filter_map("valid description", |t| Description::new(t).ok()));
    let start = prop_oneof![Just(TunnelStart::WithSession), Just(TunnelStart::ByHand)];
    (
        tunnel_id(),
        endpoint(),
        forward,
        description,
        start,
        any::<bool>(),
    )
        .prop_map(
            |(id, listen, forward, description, start, enabled)| Tunnel {
                id,
                listen,
                forward,
                description,
                start,
                enabled,
            },
        )
}

/// Tunnels that pass [`Connection::check`]: distinct ids and listeners.
fn tunnels() -> impl Strategy<Value = Vec<Tunnel>> {
    vec(tunnel(), 0..4).prop_map(|mut tunnels| {
        for (index, tunnel) in tunnels.iter_mut().enumerate() {
            // Distinct listeners: one port per position.
            tunnel.listen.port = Port::new(40000 + index as u16).unwrap_or(tunnel.listen.port);
        }
        tunnels
    })
}

fn ssh_sign_in() -> impl Strategy<Value = SshSignIn> {
    prop_oneof![
        credential_name().prop_map(SshSignIn::Credential),
        "[a-zA-Z0-9._-]{1,20}"
            .prop_filter_map("valid role", |t| VaultRole::new(t).ok())
            .prop_map(|role| SshSignIn::VaultCertificate { role }),
        Just(SshSignIn::Agent),
        "~/[\\PC]{1,30}"
            .prop_filter_map("valid path", |t| KeyPath::new(t).ok())
            .prop_map(SshSignIn::KeyFile),
        Just(SshSignIn::Ask),
    ]
}

fn ssh_settings() -> impl Strategy<Value = SshSettings> {
    let proxy = option::of(TEXT.prop_filter_map("valid command", |t| ProxyCommand::new(t).ok()));
    (
        ssh_sign_in(),
        any::<bool>(),
        any::<bool>(),
        tunnels(),
        proxy,
    )
        .prop_map(
            |(sign_in, forward_agent, forward_x11, tunnels, proxy_command)| SshSettings {
                sign_in,
                forward_agent,
                forward_x11,
                tunnels,
                proxy_command,
            },
        )
}

fn rdp_settings() -> impl Strategy<Value = RdpSettings> {
    let domain = option::of(TEXT.prop_filter_map("valid domain", |t| Domain::new(t).ok()));
    let gateway = option::of(
        (host(), option::of(port()), option::of(credential_name())).prop_map(
            |(host, port, credential)| RdpGateway {
                host,
                port,
                credential,
            },
        ),
    );
    let screen = prop_oneof![
        Just(RdpScreen::FitWindow),
        Just(RdpScreen::FullScreen),
        (
            ScreenSize::MIN_SIDE..=ScreenSize::MAX_SIDE,
            ScreenSize::MIN_SIDE..=ScreenSize::MAX_SIDE
        )
            .prop_filter_map("valid size", |(w, h)| ScreenSize::new(w, h).ok())
            .prop_map(RdpScreen::Fixed),
    ];
    let share =
        any::<[bool; 5]>().prop_map(
            |[clipboard, sound, folder, printers, smart_cards]| RdpShare {
                clipboard,
                sound,
                folder,
                printers,
                smart_cards,
            },
        );
    (
        domain,
        option::of(credential_name()),
        gateway,
        screen,
        any::<bool>(),
        share,
    )
        .prop_map(
            |(domain, credential, gateway, screen, all_monitors, share)| RdpSettings {
                domain,
                credential,
                gateway,
                screen,
                all_monitors,
                share,
            },
        )
}

fn vnc_settings() -> impl Strategy<Value = VncSettings> {
    (option::of(credential_name()), any::<[bool; 3]>()).prop_map(
        |(credential, [scale_to_window, view_only, clipboard])| VncSettings {
            credential,
            scale_to_window,
            view_only,
            clipboard,
        },
    )
}

/// A connection of any protocol that passes [`Connection::check`].
pub fn connection() -> impl Strategy<Value = Connection> {
    let settings = prop_oneof![
        ssh_settings().prop_map(Settings::Ssh),
        rdp_settings().prop_map(Settings::Rdp),
        vnc_settings().prop_map(Settings::Vnc),
    ];
    (
        connection_id(),
        name(),
        host(),
        option::of(port()),
        option::of(user_name()),
        option::of(connection_id()),
        option::of(notes()),
        settings,
    )
        .prop_map(
            |(id, name, host, port, user, jump, notes, settings)| Connection {
                id,
                name,
                host,
                port,
                user,
                // A connection is never its own jump host.
                jump: jump.filter(|j| *j != id),
                notes,
                settings,
            },
        )
}

/// A folder.
pub fn folder() -> impl Strategy<Value = Folder> {
    (folder_id(), name(), option::of(notes())).prop_map(|(id, name, notes)| Folder {
        id,
        name,
        notes,
    })
}
