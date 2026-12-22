//! Properties of the file format: every valid connection and folder survives a write and a read,
//! also written over another file; anything at all fed to the reader gives a value or an error,
//! never a panic, and never more than the size limit; the largest connection the model allows
//! fits the limit.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use my_cm_model::strategies;
use my_cm_model::{
    Connection, CredentialName, Description, Domain, Endpoint, Forward, Host, KeyPath, MAX_TUNNELS,
    Name, Notes, Port, Protocol, ProxyCommand, RdpGateway, RdpSettings, Settings, SshSettings,
    SshSignIn, Tunnel, TunnelId, TunnelStart, UserName,
};
use my_cm_sources::{
    FileError, Limits, parse_connection, parse_folder, render_connection, render_folder,
};
use proptest::prelude::*;

const MAX: u64 = 64 * 1024;

proptest! {
    #[test]
    fn every_connection_survives_a_write_and_a_read(connection in strategies::connection()) {
        let text = render_connection(&connection, None);
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        prop_assert_eq!(&parsed.value, &connection);
        prop_assert!(parsed.unknown_keys.is_empty());
        // Written again over itself: the same bytes.
        prop_assert_eq!(render_connection(&connection, Some(&text)), text);
    }

    #[test]
    fn a_connection_written_over_another_file_reads_back(
        before in strategies::connection(),
        after in strategies::connection(),
    ) {
        let previous = render_connection(&before, None) + "\n[future]\nkey = \"kept\"\n";
        let text = render_connection(&after, Some(&previous));
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        prop_assert_eq!(parsed.value, after);
        prop_assert_eq!(parsed.unknown_keys, vec!["future".to_owned()]);
    }

    #[test]
    fn every_folder_survives_a_write_and_a_read(folder in strategies::folder()) {
        let text = render_folder(&folder, None);
        prop_assert_eq!(parse_folder(text.as_bytes(), MAX, "dir").unwrap().value, folder);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = parse_connection(&bytes, MAX);
        let _ = parse_folder(&bytes, MAX, "dir");
    }

    #[test]
    fn toml_like_text_never_panics(
        lines in proptest::collection::vec(
            "(format|id|name|protocol|host|port|user|jump|notes|\\[ssh\\]|\\[rdp\\]|\\[vnc\\]|\\[\\[ssh\\.tunnels\\]\\]|kind|listen_port|target_host|screen|sign_in|credential)( = )?(\"[^\"\\n]{0,20}\"|[0-9-]{1,6}|true|\\{|\\[)?",
            0..30,
        )
    ) {
        let text = format!("format = 1\n{}", lines.join("\n"));
        let _ = parse_connection(text.as_bytes(), MAX);
        let _ = parse_folder(text.as_bytes(), MAX, "dir");
    }

    #[test]
    fn the_size_limit_holds_for_any_input(len in 0usize..300, limit in 0u64..200) {
        let bytes = vec![b'#'; len];
        let result = parse_connection(&bytes, limit);
        if u64::try_from(len).unwrap() > limit {
            prop_assert_eq!(result, Err(FileError::TooLarge { max: limit }));
        }
    }
}

/// The largest connection the model allows, written, still fits a file: a save can only fail
/// for size because of keys a newer my-cm added.
#[test]
fn the_largest_connection_fits_the_file_limit() {
    let wide = |n: usize| "😀".repeat(n);
    let host = Host::parse(&format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    ))
    .unwrap();
    let endpoint = Endpoint {
        host: host.clone(),
        port: Port::new(65535).unwrap(),
    };
    let tunnels = (0..MAX_TUNNELS)
        .map(|i| Tunnel {
            id: TunnelId::generate(),
            listen: Endpoint {
                host: host.clone(),
                port: Port::new(1000 + u16::try_from(i).unwrap()).unwrap(),
            },
            forward: Forward::Local {
                to: endpoint.clone(),
            },
            description: Some(Description::new(wide(Description::MAX_CHARS)).unwrap()),
            start: TunnelStart::ByHand,
            enabled: true,
        })
        .collect();
    let mut connection = Connection::new(
        Name::new(wide(Name::MAX_CHARS)).unwrap(),
        host.clone(),
        Protocol::Ssh,
    );
    connection.user = Some(UserName::new(wide(UserName::MAX_CHARS)).unwrap());
    connection.notes = Some(Notes::new(wide(Notes::MAX_CHARS)).unwrap());
    connection.port = Some(Port::new(65535).unwrap());
    connection.jump = Some(my_cm_model::ConnectionId::generate());
    connection.settings = Settings::Ssh(SshSettings {
        sign_in: SshSignIn::KeyFile(
            KeyPath::new(format!("~/{}", wide(KeyPath::MAX_CHARS - 2))).unwrap(),
        ),
        forward_agent: true,
        forward_x11: true,
        tunnels,
        proxy_command: Some(ProxyCommand::new(wide(ProxyCommand::MAX_CHARS)).unwrap()),
    });
    let text = render_connection(&connection, None);
    assert!(
        text.len() as u64 <= Limits::default().max_file_bytes,
        "{} bytes",
        text.len()
    );
    assert_eq!(
        parse_connection(text.as_bytes(), MAX).unwrap().value,
        connection
    );

    let mut rdp = connection.clone();
    rdp.settings = Settings::Rdp(RdpSettings {
        domain: Some(Domain::new(wide(Domain::MAX_CHARS)).unwrap()),
        credential: Some(CredentialName::new(wide(CredentialName::MAX_CHARS)).unwrap()),
        gateway: Some(RdpGateway {
            host,
            port: None,
            credential: Some(CredentialName::new(wide(CredentialName::MAX_CHARS)).unwrap()),
        }),
        ..RdpSettings::default()
    });
    let text = render_connection(&rdp, None);
    assert!(text.len() as u64 <= Limits::default().max_file_bytes);
}
