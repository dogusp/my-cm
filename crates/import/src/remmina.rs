//! Remmina connection profiles (`~/.local/share/remmina/*.remmina`), one connection per file,
//! for SSH, SFTP (an SSH connection in my-cm), RDP and VNC; the other protocols (SPICE, X2Go,
//! web pages, commands) are skipped. Read as Remmina 1.4 reads them (`remmina_file.c`, the
//! protocol plugins): a GLib key file whose `[remmina]` group holds `name`, `protocol`,
//! `server` (`host`, `host:port`, `[v6]:port`; a VNC port below 100 is a display number),
//! `group` (folders, split by `/`) and the protocol's settings.
//!
//! Remmina encrypts saved passwords with 3DES-CBC under a random key kept in `remmina.pref`
//! (its `secret`: 24 bytes of key, 8 of IV), or keeps them in the desktop's keyring (the value
//! `.`). Given the key ([`RemminaKey`]), each password becomes a found secret; without it, or
//! from the keyring, the connection is imported without it and the note says why. 3DES-CBC has
//! no integrity check, so a wrong key is only noticed when the result is not text; such a
//! password is reported, never carried.
//!
//! An SSH tunnel (`ssh_tunnel_enabled`) becomes the connection's jump host: an SSH connection
//! of its own, shared by the profiles that use the same tunnel, added after the first.

use std::collections::HashMap;

use base64ct::{Base64, Encoding};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use my_cm_model::{
    Domain, Field, KeyPath, Port, Protocol, ProxyCommand, RdpGateway, RdpScreen, ScreenSize,
    Settings, SshSignIn,
};
use zeroize::{Zeroize, Zeroizing};

use crate::build::{Builder, Draft, JumpRef};
use crate::error::ImportError;
use crate::ini::{Group, read_group};
use crate::limits::MAX_FILE_BYTES;
use crate::report::{
    Adjustment, CredentialProblem, CredentialRole, FileNote, FileProblem, Label, NotCarriedReason,
    Note, SkipReason,
};
use crate::secret::{RawSecret, SecretKind};
use crate::text::{check_files, decode, flag, int, split_host_port};
use crate::{Import, InputFile};

/// Remmina's key for saved passwords, from `remmina.pref`. Wiped when dropped.
pub struct RemminaKey {
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RemminaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemminaKey([REDACTED])")
    }
}

impl RemminaKey {
    /// The key from the contents of `remmina.pref` (`~/.config/remmina/remmina.pref`): its
    /// `[remmina_pref]` group's `secret`.
    ///
    /// # Errors
    /// [`ImportError::RemminaKey`] when the file has no usable `secret`, or the size and text
    /// errors of any file.
    pub fn from_pref(bytes: &[u8]) -> Result<Self, ImportError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ImportError::TooLarge);
        }
        let text = decode(bytes)?;
        let group = read_group(&text, "remmina_pref")
            .map_err(|_| ImportError::RemminaKey)?
            .ok_or(ImportError::RemminaKey)?;
        Self::from_secret(group.get("secret").ok_or(ImportError::RemminaKey)?)
    }

    /// The key from the Base64 `secret` itself; Remmina reads its first 32 bytes.
    ///
    /// # Errors
    /// [`ImportError::RemminaKey`] when it is not Base64 of at least 32 bytes.
    pub fn from_secret(secret: &str) -> Result<Self, ImportError> {
        let mut decoded =
            Zeroizing::new(Base64::decode_vec(secret.trim()).map_err(|_| ImportError::RemminaKey)?);
        let mut key = Zeroizing::new([0u8; 32]);
        let first = decoded.get(..32).ok_or(ImportError::RemminaKey)?;
        key.copy_from_slice(first);
        decoded.zeroize();
        Ok(Self { secret: key })
    }

    /// Opens one saved password: Base64 of 3DES-CBC, zero-padded, read up to its first zero
    /// byte as Remmina does.
    fn open(&self, value: &str) -> Result<RawSecret, CredentialProblem> {
        let mut buffer = Zeroizing::new(
            Base64::decode_vec(value.trim()).map_err(|_| CredentialProblem::Unusable)?,
        );
        if buffer.is_empty() || !buffer.len().is_multiple_of(8) {
            return Err(CredentialProblem::Unusable);
        }
        let (key, iv) = self.secret.split_at(24);
        let mut cipher = cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv)
            .map_err(|_| CredentialProblem::Unusable)?;
        let (blocks, rest) = buffer.as_chunks_mut::<8>();
        if !rest.is_empty() {
            return Err(CredentialProblem::Unusable);
        }
        for block in blocks {
            cipher.decrypt_block(block.into());
        }
        let end = buffer
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(buffer.len() - 1);
        let plain = buffer.get(..end).unwrap_or_default();
        // Without an integrity check a wrong key gives noise: Remmina's passwords are typed
        // text, so anything that is not text, or holds control characters, is the wrong key.
        let text = std::str::from_utf8(plain).map_err(|_| CredentialProblem::WrongKey)?;
        if text.chars().any(char::is_control) {
            return Err(CredentialProblem::WrongKey);
        }
        Ok(RawSecret::new(text))
    }
}

/// Reads Remmina profiles, one connection each; `key` opens their saved passwords.
///
/// # Errors
/// [`ImportError::Empty`] or [`ImportError::TooManyFiles`]; a file that cannot be read is
/// skipped with its reason.
pub fn import(files: &[InputFile<'_>], key: Option<&RemminaKey>) -> Result<Import, ImportError> {
    check_files(files)?;
    let mut reader = Reader {
        builder: Builder::new(),
        key,
        tunnels: HashMap::new(),
    };
    for file in files {
        if let Err((item, reason)) = reader.file(file) {
            reader.builder.skip(&item, reason);
        }
    }
    Ok(reader.builder.finish())
}

/// What identifies a tunnel: host, port, user, sign-in and key.
type TunnelKey = (String, u16, String, i64, String);

struct Reader<'k> {
    builder: Builder,
    key: Option<&'k RemminaKey>,
    tunnels: HashMap<TunnelKey, usize>,
}

impl Reader<'_> {
    fn file(&mut self, file: &InputFile<'_>) -> Result<(), (String, SkipReason)> {
        let file_problem = |problem| (file.name.to_owned(), SkipReason::File { problem });
        if file.bytes.is_empty() {
            return Err(file_problem(FileProblem::Empty));
        }
        if file.bytes.len() > MAX_FILE_BYTES {
            return Err(file_problem(FileProblem::TooLarge));
        }
        let text = decode(file.bytes).map_err(|_| file_problem(FileProblem::NotText))?;
        let group = read_group(&text, "remmina")
            .map_err(file_problem)?
            .ok_or_else(|| file_problem(FileProblem::NotTheFormat))?;
        if group.unreadable > 0 {
            self.builder.file_note(FileNote::UnreadableLines {
                count: group.unreadable,
            });
        }
        let name = group.get("name").unwrap_or("");
        let label = if name.is_empty() { file.name } else { name }.to_owned();
        self.profile(&group, name).map_err(|reason| (label, reason))
    }

    fn profile(&mut self, group: &Group, name: &str) -> Result<(), SkipReason> {
        let protocol_text = group.get("protocol").unwrap_or("");
        let (protocol, sftp) = match protocol_text.to_ascii_uppercase().as_str() {
            "SSH" => (Protocol::Ssh, false),
            "SFTP" => (Protocol::Ssh, true),
            "RDP" => (Protocol::Rdp, false),
            "VNC" => (Protocol::Vnc, false),
            _ => {
                return Err(SkipReason::UnsupportedProtocol {
                    protocol: Label::new(protocol_text),
                });
            }
        };
        let folder = self
            .builder
            .folder_path(group.get("group").unwrap_or("").split('/'))?;
        let mut server = group.get("server").unwrap_or("");
        if server.is_empty() && protocol == Protocol::Ssh {
            // Before Remmina 1.4 an SSH profile kept its host here.
            server = group.get("ssh_server").unwrap_or("");
        }
        if server
            .get(..5)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("unix:"))
        {
            return Err(SkipReason::LocalSocket);
        }
        let (host, port) = split_host_port(server);
        let mut draft = self.builder.draft(protocol, folder, name, host)?;
        if sftp {
            draft.note(Note::Adjusted(Adjustment::SftpAsSsh));
        }
        if let Some(port) = port {
            let number = port.trim().parse::<u16>().map_err(|_| SkipReason::Port {
                value: Label::new(port),
            })?;
            if protocol == Protocol::Vnc && number < 100 {
                draft.note(Note::Adjusted(Adjustment::VncDisplayNumber));
                draft.set_port(number + 5900, port)?;
            } else {
                draft.set_port(number, port)?;
            }
        }
        let user = group
            .get("username")
            .or_else(|| {
                (protocol == Protocol::Ssh)
                    .then(|| group.get("ssh_username"))
                    .flatten()
            })
            .unwrap_or("");
        draft.set_user(user);
        if let Some(notes) = group.get("notes_text") {
            draft.set_notes(&unescape_uri(notes));
        }
        match protocol {
            Protocol::Ssh => self.ssh(group, &mut draft, false),
            Protocol::Rdp => self.rdp(group, &mut draft),
            Protocol::Vnc => self.vnc(group, &mut draft),
        }
        for key in [
            "precommand",
            "postcommand",
            "exec",
            "run_line",
            "ssh_tunnel_command",
        ] {
            if group.get(key).is_some() {
                draft.not_carried(key, NotCarriedReason::Command);
            }
        }
        let tunnel = (group.get("ssh_tunnel_enabled").and_then(flag) == Some(true))
            .then(|| self.tunnel(group, &draft));
        if let Some(tunnel) = tunnel {
            draft.jump = Some(JumpRef::Draft(tunnel?));
            if group.get("ssh_tunnel_loopback").and_then(flag) == Some(true) {
                draft.set_host(my_cm_model::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST));
                draft.note(Note::Adjusted(Adjustment::TunnelLoopback));
            }
        }
        self.builder.add(draft);
        Ok(())
    }

    /// Opens the saved password `key`: a found secret, or a note saying why not.
    fn password(
        &self,
        group: &Group,
        key: &str,
        draft: &mut Draft,
        kind: SecretKind,
        role: CredentialRole,
    ) {
        let Some(value) = group.get(key) else {
            return;
        };
        if value == "." {
            draft.credential_not_imported(role, CredentialProblem::Keyring);
            return;
        }
        let Some(remmina_key) = self.key else {
            draft.credential_not_imported(role, CredentialProblem::NoKey);
            return;
        };
        match remmina_key.open(value) {
            Ok(secret) => draft.secret(kind, secret, role, None),
            Err(problem) => draft.credential_not_imported(role, problem),
        }
    }

    /// The SSH settings, of an SSH profile or (with `tunnel`) of a tunnel.
    fn ssh(&self, group: &Group, draft: &mut Draft, tunnel: bool) {
        let prefix = if tunnel { "ssh_tunnel_" } else { "ssh_" };
        let get = |key: &str| group.get(&format!("{prefix}{key}"));
        let auth = get("auth").and_then(int).unwrap_or(0);
        let password_key = if tunnel {
            "ssh_tunnel_password"
        } else {
            "password"
        };
        let user = draft.user.clone();
        match auth {
            1 => {
                let path =
                    get("privatekey").and_then(|p| draft.typed(Field::KeyFile, p, KeyPath::new));
                if let Some(path) = path {
                    let kind = SecretKind::KeyPassphrase {
                        key_file: path.clone(),
                    };
                    self.password(
                        group,
                        &format!("{prefix}passphrase"),
                        draft,
                        kind,
                        CredentialRole::KeyPassphrase,
                    );
                    if let Settings::Ssh(ssh) = &mut draft.settings {
                        ssh.sign_in = SshSignIn::KeyFile(path);
                    }
                } else if get("passphrase").is_some() {
                    draft.credential_not_imported(
                        CredentialRole::KeyPassphrase,
                        CredentialProblem::NoKeyFile,
                    );
                }
            }
            2 | 3 => {
                if auth == 3 {
                    draft.note(Note::Adjusted(Adjustment::AgentKeys));
                }
                if let Settings::Ssh(ssh) = &mut draft.settings {
                    ssh.sign_in = SshSignIn::Agent;
                }
            }
            4 => draft.not_carried("Kerberos (GSSAPI) sign-in", NotCarriedReason::NotSupported),
            _ => {
                self.password(
                    group,
                    password_key,
                    draft,
                    SecretKind::Password { user },
                    CredentialRole::SignIn,
                );
            }
        }
        if get("certfile").is_some() {
            draft.not_carried(&format!("{prefix}certfile"), NotCarriedReason::NotYet);
        }
        if let Some(command) = get("proxycommand") {
            let command = draft.typed(Field::ProxyCommand, command, ProxyCommand::new);
            if let (Some(command), Settings::Ssh(ssh)) = (command, &mut draft.settings) {
                ssh.proxy_command = Some(command);
                draft.note(Note::ProxyCommandOff);
            }
        }
        if get("stricthostkeycheck").and_then(flag) == Some(false) {
            draft.not_carried(
                &format!("{prefix}stricthostkeycheck"),
                NotCarriedReason::AlwaysChecked,
            );
        }
        for key in ["ciphers", "kex_algorithms", "hostkeytypes", "allow_ssh_rsa"] {
            if get(key).is_some_and(|v| v != "0") {
                draft.not_carried(&format!("{prefix}{key}"), NotCarriedReason::NotSupported);
            }
        }
    }

    fn rdp(&self, group: &Group, draft: &mut Draft) {
        let domain = group
            .get("domain")
            .and_then(|d| draft.typed(Field::RdpDomain, d, Domain::new));
        let user = draft.user.clone();
        self.password(
            group,
            "password",
            draft,
            SecretKind::Password { user },
            CredentialRole::SignIn,
        );
        let gateway = group.get("gateway_server").and_then(|server| {
            let (host, port) = split_host_port(server);
            let host = draft.typed(Field::RdpGatewayHost, host, |h| {
                my_cm_model::Host::parse(&h)
            })?;
            let port = match port {
                Some(p) => Some(draft.typed(Field::RdpGatewayPort, p, |p| Port::parse(&p))?),
                None => None,
            };
            Some(RdpGateway {
                host,
                port: port.filter(|p| *p != Port::HTTPS),
                credential: None,
            })
        });
        if gateway.is_some() {
            if group.get("gateway_usage").and_then(flag) == Some(true) {
                draft.note(Note::Adjusted(Adjustment::GatewayAlways));
            }
            let gateway_user = group
                .get("gateway_username")
                .and_then(|u| my_cm_model::UserName::new(u.trim()).ok());
            self.password(
                group,
                "gateway_password",
                draft,
                SecretKind::Password { user: gateway_user },
                CredentialRole::Gateway,
            );
            if group.get("gateway_domain").is_some() {
                draft.not_carried("gateway_domain", NotCarriedReason::NotSupported);
            }
        }
        let screen = match group.get("resolution_mode").and_then(int) {
            Some(0) => {
                let side = |key| {
                    group
                        .get(key)
                        .and_then(int)
                        .and_then(|n| u16::try_from(n).ok())
                };
                match (side("resolution_width"), side("resolution_height")) {
                    (Some(w), Some(h)) => ScreenSize::new(w, h)
                        .map(RdpScreen::Fixed)
                        .unwrap_or(RdpScreen::FitWindow),
                    _ => RdpScreen::FitWindow,
                }
            }
            Some(1) => {
                draft.note(Note::Adjusted(Adjustment::ScreenFitsWindow));
                RdpScreen::FitWindow
            }
            _ => RdpScreen::FitWindow,
        };
        let sound = group.get("sound").unwrap_or("off");
        if sound == "remote" {
            draft.note(Note::Adjusted(Adjustment::SoundOnRemoteOff));
        }
        let folder = group
            .get("drive")
            .or_else(|| group.get("sharefolder"))
            .is_some();
        if folder {
            draft.note(Note::Adjusted(Adjustment::DrivesAsFolder));
        }
        if group.get("smartcardname").is_some() || group.get("smartcard_pin").is_some() {
            draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::SmartCardPin);
        }
        if let Settings::Rdp(rdp) = &mut draft.settings {
            rdp.domain = domain;
            rdp.gateway = gateway;
            rdp.screen = screen;
            rdp.all_monitors = group.get("multimon").and_then(flag) == Some(true);
            rdp.share.clipboard = group.get("disableclipboard").and_then(flag) != Some(true);
            rdp.share.sound = sound.starts_with("local");
            rdp.share.printers = group.get("shareprinter").and_then(flag) == Some(true);
            rdp.share.smart_cards = group.get("sharesmartcard").and_then(flag) == Some(true);
            rdp.share.folder = folder;
        }
        for key in [
            "microphone",
            "shareparallel",
            "shareserial",
            "usb",
            "loadbalanceinfo",
        ] {
            if group.get(key).is_some_and(|v| v != "0") {
                draft.not_carried(key, NotCarriedReason::NotSupported);
            }
        }
        if group.get("cert_ignore").and_then(flag) == Some(true) {
            draft.not_carried("cert_ignore", NotCarriedReason::AlwaysChecked);
        }
    }

    fn vnc(&self, group: &Group, draft: &mut Draft) {
        let user = draft.user.clone();
        self.password(
            group,
            "password",
            draft,
            SecretKind::Password { user },
            CredentialRole::SignIn,
        );
        if group.get("proxy").is_some() {
            draft.not_carried("proxy", NotCarriedReason::NotSupported);
        }
        if let Settings::Vnc(vnc) = &mut draft.settings {
            vnc.view_only = group.get("viewonly").and_then(flag) == Some(true);
            vnc.clipboard = group.get("disableclipboard").and_then(flag) != Some(true);
            vnc.scale_to_window = group.get("scale").and_then(flag) == Some(true);
        }
    }

    /// The tunnel host as a connection of its own, shared by every profile using it; its
    /// index.
    fn tunnel(&mut self, group: &Group, of: &Draft) -> Result<usize, SkipReason> {
        let server = group.get("ssh_tunnel_server").unwrap_or("");
        let (host, port) = if server.is_empty() {
            // "Same server at port 22".
            (of.host().to_string(), None)
        } else {
            let (h, p) = split_host_port(server);
            (h.to_owned(), p.map(str::to_owned))
        };
        let user = group.get("ssh_tunnel_username").unwrap_or("").to_owned();
        let auth = group.get("ssh_tunnel_auth").and_then(int).unwrap_or(0);
        let key_file = group.get("ssh_tunnel_privatekey").unwrap_or("").to_owned();
        let port_number = match port.as_deref() {
            Some(p) => p.trim().parse::<u16>().map_err(|_| SkipReason::Port {
                value: Label::new(p),
            })?,
            None => 22,
        };
        let key = (
            host.to_ascii_lowercase(),
            port_number,
            user.clone(),
            auth,
            key_file,
        );
        if let Some(&at) = self.tunnels.get(&key) {
            return Ok(at);
        }
        let mut tunnel = self
            .builder
            .draft(Protocol::Ssh, of.folder(), &host, &host)
            .map_err(|reason| match reason {
                SkipReason::Host { value, .. } | SkipReason::Port { value } => {
                    SkipReason::JumpNotFound { jump: value }
                }
                _ => SkipReason::JumpNotFound {
                    jump: Label::new(&host),
                },
            })?;
        tunnel.set_port(port_number, port.as_deref().unwrap_or("22"))?;
        tunnel.set_user(&user);
        self.ssh(group, &mut tunnel, true);
        tunnel.note(Note::AddedAsJumpHost { of: of.label() });
        let at = self.builder.add(tunnel).ok_or(SkipReason::TooMany)?;
        self.tunnels.insert(key, at);
        Ok(at)
    }
}

/// `notes_text` is URI-escaped (`g_uri_unescape_string`); text that does not unescape is kept
/// as written.
fn unescape_uri(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        if b == b'%'
            && let Some(hex) = bytes.get(at + 1..at + 3)
            && let Ok(hex) = std::str::from_utf8(hex)
            && let Ok(value) = u8::from_str_radix(hex, 16)
        {
            out.push(value);
            at += 3;
        } else {
            out.push(b);
            at += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

#[cfg(test)]
mod tests {
    use cbc::cipher::BlockModeEncrypt;
    use my_cm_model::Host;
    use proptest::prelude::*;
    use secrecy::ExposeSecret;

    use super::*;

    /// A made-up `remmina.pref` secret (32 bytes 0..31, as Base64).
    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// Encrypts as `remmina_crypt_encrypt` does: zero-padded to 8 bytes, always ending in zero.
    fn encrypt(secret: &str, plain: &str) -> String {
        let key = Base64::decode_vec(secret).unwrap();
        let mut buffer = plain.as_bytes().to_vec();
        buffer.push(0);
        while !buffer.len().is_multiple_of(8) {
            buffer.push(0);
        }
        let mut cipher =
            cbc::Encryptor::<des::TdesEde3>::new_from_slices(&key[..24], &key[24..32]).unwrap();
        let (blocks, _) = buffer.as_chunks_mut::<8>();
        for block in blocks {
            cipher.encrypt_block(block.into());
        }
        Base64::encode_string(&buffer)
    }

    fn profile(text: &str) -> Import {
        let key = RemminaKey::from_secret(SECRET).unwrap();
        import(
            &[InputFile {
                name: "p.remmina",
                bytes: text.as_bytes(),
            }],
            Some(&key),
        )
        .unwrap()
    }

    #[test]
    fn the_key_is_read_from_remmina_pref() {
        let pref = format!("[remmina_pref]\nsecret={SECRET}\nsave_view_mode=1\n");
        let key = RemminaKey::from_pref(pref.as_bytes()).unwrap();
        assert_eq!(
            key.open(&encrypt(SECRET, "hunter2")).unwrap().as_str(),
            "hunter2"
        );
        assert_eq!(format!("{key:?}"), "RemminaKey([REDACTED])");
        assert_eq!(
            RemminaKey::from_pref(b"[remmina_pref]\n").unwrap_err(),
            ImportError::RemminaKey
        );
        assert_eq!(
            RemminaKey::from_secret("AAEC").unwrap_err(),
            ImportError::RemminaKey
        );
    }

    #[test]
    fn an_rdp_profile_is_read() {
        let text = format!(
            "[remmina]\nname=Desk\nprotocol=RDP\nserver=desk.example.com:3390\ngroup=Prod/Win\n\
             username=alice\ndomain=EXAMPLE\npassword={}\nresolution_mode=0\nresolution_width=1600\n\
             resolution_height=900\nsound=local\nshareprinter=1\nmultimon=1\ndrive=/home/alice/share\n\
             gateway_server=gw.example.com:8443\ngateway_usage=1\ngateway_username=alice\n\
             gateway_password=.\nprecommand=/usr/bin/true\nnotes_text=first%0Asecond\n",
            encrypt(SECRET, "pässword")
        );
        let import = profile(&text);
        let c = &import.connections[0];
        assert_eq!(c.connection.name.as_str(), "Desk");
        assert_eq!(c.connection.port, Some(Port::new(3390).unwrap()));
        assert_eq!(
            c.connection.notes.as_ref().unwrap().as_str(),
            "first\nsecond"
        );
        assert_eq!(import.folders.len(), 2);
        let Settings::Rdp(rdp) = &c.connection.settings else {
            panic!()
        };
        assert_eq!(rdp.domain.as_ref().unwrap().as_str(), "EXAMPLE");
        assert_eq!(
            rdp.screen,
            RdpScreen::Fixed(ScreenSize::new(1600, 900).unwrap())
        );
        assert!(rdp.share.sound && rdp.share.printers && rdp.share.folder && rdp.all_monitors);
        let gateway = rdp.gateway.as_ref().unwrap();
        assert_eq!(gateway.port, Some(Port::new(8443).unwrap()));
        assert_eq!(import.secrets.len(), 1);
        assert_eq!(import.secrets[0].value.expose_secret(), "pässword");
        assert!(c.notes.contains(&Note::CredentialNotImported {
            role: CredentialRole::Gateway,
            problem: CredentialProblem::Keyring
        }));
        assert!(c.notes.contains(&Note::NotCarried {
            setting: Label::new("precommand"),
            reason: NotCarriedReason::Command
        }));
        assert!(c.notes.contains(&Note::Adjusted(Adjustment::GatewayAlways)));
    }

    #[test]
    fn ssh_profiles_sign_in_as_remmina_does() {
        let text = format!(
            "[remmina]\nname=Web\nprotocol=SFTP\nserver=web.example.com\nusername=alice\n\
             ssh_auth=1\nssh_privatekey=/home/alice/.ssh/id_ed25519\nssh_passphrase={}\n\
             ssh_proxycommand=nc -X 5 -x proxy.example.com %h %p\nssh_stricthostkeycheck=0\n",
            encrypt(SECRET, "key words")
        );
        let import = profile(&text);
        let c = &import.connections[0];
        let Settings::Ssh(ssh) = &c.connection.settings else {
            panic!()
        };
        assert!(
            matches!(&ssh.sign_in, SshSignIn::KeyFile(p) if p.as_str() == "/home/alice/.ssh/id_ed25519")
        );
        assert_eq!(
            ssh.proxy_command.as_ref().unwrap().as_str(),
            "nc -X 5 -x proxy.example.com %h %p"
        );
        assert!(c.notes.contains(&Note::ProxyCommandOff));
        assert!(c.notes.contains(&Note::Adjusted(Adjustment::SftpAsSsh)));
        assert_eq!(c.credentials[0].role, CredentialRole::KeyPassphrase);
        assert!(
            matches!(&import.secrets[0].kind, SecretKind::KeyPassphrase { key_file } if key_file.as_str().ends_with("id_ed25519"))
        );
        for (auth, expected) in [
            ("2", SshSignIn::Agent),
            ("3", SshSignIn::Agent),
            ("5", SshSignIn::Ask),
        ] {
            let import = profile(&format!(
                "[remmina]\nname=x\nprotocol=SSH\nserver=192.0.2.1\nssh_auth={auth}\n"
            ));
            let Settings::Ssh(ssh) = &import.connections[0].connection.settings else {
                panic!()
            };
            assert_eq!(ssh.sign_in, expected);
        }
    }

    #[test]
    fn a_tunnel_becomes_a_shared_jump_host() {
        let tunnel = "ssh_tunnel_enabled=1\nssh_tunnel_server=bastion.example.com:2222\n\
                      ssh_tunnel_username=alice\nssh_tunnel_auth=2\n";
        let import = import(
            &[
                InputFile {
                    name: "a.remmina",
                    bytes: format!("[remmina]\nname=A\nprotocol=VNC\nserver=192.0.2.1:1\n{tunnel}ssh_tunnel_loopback=1\n").as_bytes(),
                },
                InputFile {
                    name: "b.remmina",
                    bytes: format!("[remmina]\nname=B\nprotocol=RDP\nserver=192.0.2.2\n{tunnel}").as_bytes(),
                },
            ],
            None,
        )
        .unwrap();
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["bastion.example.com", "A", "B"]);
        let bastion = &import.connections[0].connection;
        assert_eq!(bastion.port, Some(Port::new(2222).unwrap()));
        let a = &import.connections[1];
        assert_eq!(a.connection.jump, Some(bastion.id));
        assert_eq!(import.connections[2].connection.jump, Some(bastion.id));
        assert_eq!(a.connection.host, Host::parse("127.0.0.1").unwrap());
        assert_eq!(a.connection.port, Some(Port::new(5901).unwrap()));
        assert!(
            a.notes
                .contains(&Note::Adjusted(Adjustment::TunnelLoopback))
        );
        assert!(
            a.notes
                .contains(&Note::Adjusted(Adjustment::VncDisplayNumber))
        );
        assert!(
            import.connections[0]
                .notes
                .contains(&Note::AddedAsJumpHost {
                    of: Label::new("A")
                })
        );
    }

    #[test]
    fn passwords_without_the_key_or_in_the_keyring_are_reported() {
        let text = format!(
            "[remmina]\nname=V\nprotocol=VNC\nserver=192.0.2.1\npassword={}\n",
            encrypt(SECRET, "x")
        );
        let import = import(
            &[InputFile {
                name: "v.remmina",
                bytes: text.as_bytes(),
            }],
            None,
        )
        .unwrap();
        assert!(
            import.connections[0]
                .notes
                .contains(&Note::CredentialNotImported {
                    role: CredentialRole::SignIn,
                    problem: CredentialProblem::NoKey
                })
        );
        let other =
            RemminaKey::from_secret("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=").unwrap();
        let wrong = import_with(&text, &other);
        assert!(wrong.secrets.is_empty());
        assert!(
            wrong.connections[0]
                .notes
                .contains(&Note::CredentialNotImported {
                    role: CredentialRole::SignIn,
                    problem: CredentialProblem::WrongKey
                })
        );
    }

    fn import_with(text: &str, key: &RemminaKey) -> Import {
        import(
            &[InputFile {
                name: "v.remmina",
                bytes: text.as_bytes(),
            }],
            Some(key),
        )
        .unwrap()
    }

    #[test]
    fn other_protocols_and_bad_files_are_skipped() {
        let import = import(
            &[
                InputFile {
                    name: "s.remmina",
                    bytes: b"[remmina]\nname=S\nprotocol=SPICE\nserver=192.0.2.1\n",
                },
                InputFile {
                    name: "n.remmina",
                    bytes: b"[other]\nname=x\n",
                },
                InputFile {
                    name: "h.remmina",
                    bytes: b"[remmina]\nname=H\nprotocol=SSH\nserver=unix:///tmp/x\n",
                },
            ],
            None,
        )
        .unwrap();
        assert!(import.connections.is_empty());
        assert!(matches!(
            import.skipped[0].reason,
            SkipReason::UnsupportedProtocol { .. }
        ));
        assert_eq!(
            import.skipped[1].reason,
            SkipReason::File {
                problem: FileProblem::NotTheFormat
            }
        );
        assert_eq!(import.skipped[1].item.as_str(), "n.remmina");
        assert_eq!(import.skipped[2].reason, SkipReason::LocalSocket);
    }

    #[test]
    fn uri_escapes_are_undone() {
        assert_eq!(unescape_uri("a%20b%0A%zz%"), "a b\n%zz%");
        assert_eq!(unescape_uri("%FF"), "%FF", "not UTF-8: kept as written");
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_skipped(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let import = import(&[InputFile { name: "x.remmina", bytes: &bytes }], None).unwrap();
            prop_assert!(import.connections.len() + import.skipped.len() >= 1);
        }

        #[test]
        fn wrong_ciphertext_never_panics(value in "[A-Za-z0-9+/=]{0,40}") {
            let key = RemminaKey::from_secret(SECRET).unwrap();
            let _ = key.open(&value);
        }

        #[test]
        fn profiles_are_read(lines in proptest::collection::vec(
            "(name|protocol|server|group|username|ssh_auth|ssh_tunnel_enabled|ssh_tunnel_server|resolution_mode|sound)=(SSH|RDP|VNC|SFTP|[a-z0-9./:\\[\\] -]{0,10})", 0..10)) {
            let text = format!("[remmina]\n{}", lines.join("\n"));
            let import = import(&[InputFile { name: "x.remmina", bytes: text.as_bytes() }], None).unwrap();
            prop_assert_eq!(import.check(), Ok(()));
        }
    }
}
