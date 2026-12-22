//! Each reader against a hand-written file of its format (`tests/fixtures/`), through the public
//! API only. Every name, address and password in them is made up: names under `example.com`,
//! addresses from the documentation ranges, the user `alice`.

#![allow(
    clippy::panic,
    reason = "the helpers stop the test at the fixture that failed"
)]

use std::path::Path;

use my_cm_import::{
    CredentialRole, FileNote, Import, InputFile, NameSet, Note, SecretKind, SkipReason, csv,
    mremoteng, rdm, rdp, remmina, ssh_config,
};
use my_cm_model::{Connection, Host, Port, RdpScreen, Settings, SshSignIn};
use my_cm_ssh_config::{LocalContext, SshConfig};
use secrecy::ExposeSecret;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn named<'a>(import: &'a Import, name: &str) -> &'a Connection {
    import
        .connections
        .iter()
        .map(|c| &c.connection)
        .find(|c| c.name.as_str() == name)
        .unwrap_or_else(|| panic!("no {name}"))
}

/// Every connection passes the model's own checks, and nothing prints a found secret.
fn sound(import: &Import) {
    assert_eq!(import.check(), Ok(()));
    let shown = format!("{import:?}");
    for secret in &import.secrets {
        assert!(!shown.contains(secret.value.expose_secret()));
    }
}

#[test]
fn an_ssh_config() {
    let local = LocalContext::new(
        "alice",
        1000,
        std::path::PathBuf::from("/home/alice"),
        "laptop",
    );
    let config = SshConfig::from_text(
        std::str::from_utf8(&fixture("ssh_config")).unwrap(),
        local.clone(),
    )
    .unwrap();
    let import = ssh_config::import(&config, &local);
    sound(&import);
    let names: Vec<&str> = import
        .connections
        .iter()
        .map(|c| c.connection.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "bastion",
            "web-01",
            "web-02",
            "inner.example.com",
            "db",
            "legacy"
        ]
    );
    let bastion = named(&import, "bastion");
    assert_eq!(bastion.user, None, "alice is the local user");
    assert_eq!(
        named(&import, "web-01").host,
        Host::parse("web-01.example.com").unwrap()
    );
    assert_eq!(named(&import, "web-02").jump, Some(bastion.id));
    let inner = named(&import, "inner.example.com");
    assert_eq!(inner.jump, Some(bastion.id));
    let db = named(&import, "db");
    assert_eq!(db.jump, Some(inner.id));
    assert_eq!(db.port, Some(Port::new(2222).unwrap()));
    let legacy = &import.connections[5];
    let Settings::Ssh(ssh) = &legacy.connection.settings else {
        panic!("legacy is SSH")
    };
    assert!(ssh.proxy_command.is_some());
    assert!(legacy.notes.contains(&Note::ProxyCommandOff));
    assert!(import.secrets.is_empty());
}

#[test]
fn an_rdp_file_in_utf16() {
    let bytes = fixture("Desk upstairs.rdp");
    let import = rdp::import(&[InputFile {
        name: "Desk upstairs.rdp",
        bytes: &bytes,
    }])
    .unwrap();
    sound(&import);
    let desk = named(&import, "Desk upstairs");
    assert_eq!(desk.port, Some(Port::new(3390).unwrap()));
    let Settings::Rdp(rdp) = &desk.settings else {
        panic!("RDP")
    };
    assert!(rdp.gateway.is_some());
    assert!(matches!(rdp.screen, RdpScreen::Fixed(_)));
}

#[test]
fn remmina_profiles_with_their_key() {
    let key = remmina::RemminaKey::from_pref(&fixture("remmina.pref")).unwrap();
    let web = fixture("web.remmina");
    let desk = fixture("desk.remmina");
    let import = remmina::import(
        &[
            InputFile {
                name: "web.remmina",
                bytes: &web,
            },
            InputFile {
                name: "desk.remmina",
                bytes: &desk,
            },
        ],
        Some(&key),
    )
    .unwrap();
    sound(&import);
    let bastion = named(&import, "bastion.example.com");
    assert_eq!(named(&import, "Web").jump, Some(bastion.id));
    assert_eq!(import.secrets.len(), 2);
    let passphrase = import
        .secrets
        .iter()
        .find(|s| matches!(s.kind, SecretKind::KeyPassphrase { .. }))
        .unwrap();
    assert_eq!(passphrase.value.expose_secret(), "key words");
    let password = import
        .secrets
        .iter()
        .find(|s| matches!(s.kind, SecretKind::Password { .. }))
        .unwrap();
    assert_eq!(password.value.expose_secret(), "desk-pass");
}

#[test]
fn an_mremoteng_file() {
    let import = mremoteng::import(&fixture("confCons.xml"), None).unwrap();
    sound(&import);
    assert_eq!(import.folders[0].folder.name.as_str(), "Office");
    let jump = named(&import, "Jump");
    assert_eq!(named(&import, "Web").jump, Some(jump.id));
    assert_eq!(
        named(&import, "Desk").user.as_ref().unwrap().as_str(),
        "alice"
    );
    // Desk and Jump share the folder's password.
    assert_eq!(import.secrets.len(), 2);
    assert_eq!(import.secrets[0].suggested_name.as_str(), "Office");
    assert_eq!(
        import.secrets[0].value.expose_secret(),
        "correct horse battery"
    );
    let uses = import
        .connections
        .iter()
        .filter(|c| c.credentials.iter().any(|u| u.secret == 0))
        .count();
    assert_eq!(uses, 2);
    assert!(matches!(
        import.skipped[0].reason,
        SkipReason::UnsupportedProtocol { .. }
    ));
}

#[test]
fn remote_desktop_manager_exports() {
    for name in ["export.rdm", "export.json"] {
        let import = rdm::import(&fixture(name)).unwrap();
        sound(&import);
        let files = named(&import, "Files");
        assert_eq!(files.user.as_ref().unwrap().as_str(), "alice");
        assert_eq!(import.secrets[0].suggested_name.as_str(), "Office account");
        assert!(import.file_notes.contains(&FileNote::PasswordsInClearText));
    }
    let xml = rdm::import(&fixture("export.rdm")).unwrap();
    let web = xml
        .connections
        .iter()
        .find(|c| c.connection.name.as_str() == "Web")
        .unwrap();
    assert!(web.notes.iter().any(|n| matches!(
        n,
        Note::CredentialNotImported {
            role: CredentialRole::SignIn,
            ..
        }
    )));
}

#[test]
fn a_csv_file_placed_into_a_folder() {
    let mut import = csv::import(&fixture("connections.csv")).unwrap();
    sound(&import);
    let web = named(&import, "web-01");
    assert_eq!(web.jump, Some(named(&import, "bastion").id));
    let Settings::Ssh(ssh) = &named(&import, "bastion").settings else {
        panic!("SSH")
    };
    assert!(matches!(&ssh.sign_in, SshSignIn::KeyFile(_)));
    import.place_into(&NameSet::from_names(["prod", "screen"]));
    assert_eq!(import.folders[0].folder.name.as_str(), "Prod (2)");
}
