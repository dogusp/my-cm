//! The file format of a source, version 1 (`docs/source-format.md`): reading a connection file
//! or a folder's `folder.toml` into the model, and writing one back.
//!
//! Reading is bounded and strict about what it knows: a file over the size limit is refused
//! before it is parsed, every known key is checked by the model's types, and any error names the
//! key it is about. Keys it does not know are kept: they are listed (for the editor's Advanced
//! page), and a rewrite leaves them, and the comments around every key, where they were, so a
//! newer my-cm's fields survive an older one. TOML is parsed by `toml_edit`, which is memory
//! safe and limits nesting by default.

use std::str::FromStr;

use my_cm_model::{
    Connection, ConnectionId, CredentialName, Description, Domain, Endpoint, FieldProblem, Folder,
    FolderId, Forward, Host, KeyPath as KeyFilePath, Name, Notes, Port, Protocol, ProxyCommand,
    RdpGateway, RdpScreen, RdpSettings, RdpShare, ScreenSize, Settings, SshSettings, SshSignIn,
    Tunnel, TunnelId, TunnelStart, UserName, VaultRole, VncSettings,
};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, TableLike, Value};

use crate::error::{FileError, FileWarning, KeyPath};

/// The format this version reads and writes.
pub const FORMAT: i64 = 1;
/// The most unknown keys listed per file; the rest are still kept on rewrite.
const MAX_UNKNOWN_LISTED: usize = 64;
/// The longest unknown key name listed, in characters; longer ones are cut.
const MAX_UNKNOWN_KEY_CHARS: usize = 128;
/// The longest parser message kept, in characters.
const MAX_MESSAGE_CHARS: usize = 200;

/// Words that, as a whole key or a word of one, mean the key holds a secret.
const SECRET_WORDS: [&str; 7] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "privatekey",
    "apikey",
];

// The keys of format 1, per table. Anything else is unknown: listed and kept.
const ROOT_KEYS: &[&str] = &[
    "format", "id", "name", "protocol", "host", "port", "user", "jump", "notes", "ssh", "rdp",
    "vnc",
];
const SSH_KEYS: &[&str] = &[
    "sign_in",
    "credential",
    "vault_role",
    "key_file",
    "forward_agent",
    "forward_x11",
    "proxy_command",
    "tunnels",
];
const TUNNEL_KEYS: &[&str] = &[
    "id",
    "kind",
    "listen_host",
    "listen_port",
    "target_host",
    "target_port",
    "description",
    "start",
    "enabled",
];
const RDP_KEYS: &[&str] = &[
    "domain",
    "credential",
    "gateway_host",
    "gateway_port",
    "gateway_credential",
    "screen",
    "all_monitors",
    "share_clipboard",
    "share_sound",
    "share_folder",
    "share_printers",
    "share_smart_cards",
];
const VNC_KEYS: &[&str] = &["credential", "scale_to_window", "view_only", "clipboard"];
const FOLDER_KEYS: &[&str] = &["format", "id", "name", "notes"];

/// The listening host of a tunnel whose file names none: this computer's (or, for a remote
/// tunnel, the server's) loopback address, as OpenSSH does.
const DEFAULT_LISTEN_HOST: &str = "127.0.0.1";

/// A file read into the model, with what was found beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed<T> {
    /// The value.
    pub value: T,
    /// Keys this version does not know, as key paths (`ssh.new_option`), at most 64. They are
    /// kept when the file is rewritten.
    pub unknown_keys: Vec<String>,
    /// Findings about the file that did not stop it from loading.
    pub warnings: Vec<FileWarning>,
}

/// Reads a connection file. `max_bytes` is the size limit (64 KiB by default).
pub fn parse_connection(bytes: &[u8], max_bytes: u64) -> Result<Parsed<Connection>, FileError> {
    let doc = parse_document(bytes, max_bytes)?;
    let mut found = Found::default();
    let root = Reader::new(doc.as_table(), KeyPath::default());
    found.unknown(&root, ROOT_KEYS);

    let id = root.required("id", ConnectionId::parse)?;
    let name = root.required("name", Name::new)?;
    let protocol_key = KeyPath::top("protocol");
    let protocol =
        Protocol::from_name(root.required_str("protocol")?).ok_or(FileError::UnknownValue {
            key: protocol_key,
            allowed: "ssh, rdp, vnc",
        })?;
    let host = root.required("host", Host::parse)?;
    let port = root.port("port")?;
    let user = root.optional("user", UserName::new)?;
    let jump = root.optional("jump", ConnectionId::parse)?;
    let notes = root.optional("notes", notes)?;
    found.check_text(&KeyPath::top("notes"), notes.as_ref().map(Notes::as_str));

    let settings = match protocol {
        Protocol::Ssh => Settings::Ssh(read_ssh(&root, &mut found)?),
        Protocol::Rdp => Settings::Rdp(read_rdp(&root, &mut found)?),
        Protocol::Vnc => Settings::Vnc(read_vnc(&root, &mut found)?),
    };
    let connection = Connection {
        id,
        name,
        host,
        port,
        user,
        jump,
        notes,
        settings,
    };
    connection.check().map_err(FileError::Check)?;
    Ok(found.finish(connection))
}

/// Reads a folder's `folder.toml`. A file without `name` takes `dir_name`, the name of its
/// directory.
pub fn parse_folder(
    bytes: &[u8],
    max_bytes: u64,
    dir_name: &str,
) -> Result<Parsed<Folder>, FileError> {
    let doc = parse_document(bytes, max_bytes)?;
    let mut found = Found::default();
    let root = Reader::new(doc.as_table(), KeyPath::default());
    found.unknown(&root, FOLDER_KEYS);
    let id = root.required("id", FolderId::parse)?;
    let name = match root.optional("name", Name::new)? {
        Some(name) => name,
        None => Name::new(dir_name).map_err(|problem| FileError::Invalid {
            key: KeyPath::top("name"),
            problem,
        })?,
    };
    let notes = root.optional("notes", notes)?;
    found.check_text(&KeyPath::top("notes"), notes.as_ref().map(Notes::as_str));
    Ok(found.finish(Folder { id, name, notes }))
}

/// Writes a connection file. With `previous` (the file's current text), the result keeps its
/// unknown keys, its comments and the order of its keys; changed values keep the comment after
/// them. Without it, or when it is not TOML, a new file is written.
pub fn render_connection(connection: &Connection, previous: Option<&str>) -> String {
    let mut doc = previous
        .and_then(|text| DocumentMut::from_str(text).ok())
        .unwrap_or_default();
    let root = doc.as_table_mut();
    set_int(root, "format", Some(FORMAT));
    set_str(root, "id", Some(&connection.id.to_string()));
    set_str(root, "name", Some(connection.name.as_str()));
    set_str(root, "protocol", Some(connection.protocol().as_str()));
    set_str(root, "host", Some(&connection.host.to_string()));
    set_int(root, "port", connection.port.map(|p| i64::from(p.get())));
    set_str(root, "user", connection.user.as_ref().map(UserName::as_str));
    set_str(
        root,
        "jump",
        connection.jump.map(|j| j.to_string()).as_deref(),
    );
    set_str(root, "notes", connection.notes.as_ref().map(Notes::as_str));
    // Only the connection's own protocol has a table; another one's settings are dropped.
    for protocol in Protocol::ALL {
        if protocol != connection.protocol() {
            root.remove(protocol.as_str());
        }
    }
    match &connection.settings {
        Settings::Ssh(ssh) => write_ssh(table_mut(root, "ssh"), ssh),
        Settings::Rdp(rdp) => write_rdp(table_mut(root, "rdp"), rdp),
        Settings::Vnc(vnc) => write_vnc(table_mut(root, "vnc"), vnc),
    }
    doc.to_string()
}

/// Writes a folder's `folder.toml`, keeping what [`render_connection`] keeps.
pub fn render_folder(folder: &Folder, previous: Option<&str>) -> String {
    let mut doc = previous
        .and_then(|text| DocumentMut::from_str(text).ok())
        .unwrap_or_default();
    let root = doc.as_table_mut();
    set_int(root, "format", Some(FORMAT));
    set_str(root, "id", Some(&folder.id.to_string()));
    set_str(root, "name", Some(folder.name.as_str()));
    set_str(root, "notes", folder.notes.as_ref().map(Notes::as_str));
    doc.to_string()
}

/// Checks that a file on disk is one this version may rewrite: valid TOML, format 1. The value
/// in it does not have to be valid (the user is replacing it).
pub(crate) fn check_rewritable(bytes: &[u8], max_bytes: u64) -> Result<(), FileError> {
    parse_document(bytes, max_bytes).map(drop)
}

fn parse_document(bytes: &[u8], max_bytes: u64) -> Result<DocumentMut, FileError> {
    if u64::try_from(bytes.len()).map_or(true, |len| len > max_bytes) {
        return Err(FileError::TooLarge { max: max_bytes });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| FileError::NotUtf8)?;
    let doc = DocumentMut::from_str(text).map_err(|error| {
        let (line, column) = error
            .span()
            .map_or((1, 1), |span| line_and_column(text, span.start));
        FileError::Syntax {
            line,
            column,
            message: plain_message(error.message()),
        }
    })?;
    match doc.get("format") {
        None => Err(FileError::NoFormat),
        Some(item) => match item.as_integer() {
            Some(FORMAT) => Ok(doc),
            Some(found) => Err(FileError::UnsupportedFormat { found }),
            None => Err(FileError::WrongType {
                key: KeyPath::top("format"),
                expected: "a whole number",
            }),
        },
    }
}

fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let mut end = offset.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let before = &text[..end];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, column)
}

/// A parser message made safe to show: one plain line of at most 200 characters. toml_edit's
/// messages name what it expected, not what it found, but nothing from a parser is shown as it
/// is.
fn plain_message(message: &str) -> String {
    let message: String = message.trim().chars().take(MAX_MESSAGE_CHARS).collect();
    my_cm_model::sanitize_line(&message)
}

/// Notes as read from a file: line ends written as CRLF (a file edited on Windows) become `\n`.
fn notes(text: &str) -> Result<Notes, FieldProblem> {
    Notes::new(text.replace("\r\n", "\n"))
}

/// What a read found beside the value.
#[derive(Default)]
struct Found {
    unknown_keys: Vec<String>,
    warnings: Vec<FileWarning>,
}

impl Found {
    fn unknown(&mut self, reader: &Reader<'_>, known: &[&str]) {
        for (key, item) in reader.table.iter() {
            if item.is_none() || known.contains(&key) {
                continue;
            }
            let path = reader.path.child(&shown_key(key)).to_string();
            if is_secret_like(key) && self.warnings.len() < MAX_UNKNOWN_LISTED {
                self.warnings.push(FileWarning::SecretLikeKey(path.clone()));
            }
            if self.unknown_keys.len() < MAX_UNKNOWN_LISTED {
                self.unknown_keys.push(path);
            }
        }
    }

    /// Warns when free text (notes, a command) looks like it holds a secret.
    fn check_text(&mut self, path: &KeyPath, text: Option<&str>) {
        if text.is_some_and(my_cm_model::looks_like_secret) {
            self.warnings
                .push(FileWarning::SecretLikeValue(path.as_str().to_owned()));
        }
    }

    fn finish<T>(self, value: T) -> Parsed<T> {
        Parsed {
            value,
            unknown_keys: self.unknown_keys,
            warnings: self.warnings,
        }
    }
}

/// An unknown key as it is listed: cut to 128 characters, every character a one-line field
/// refuses replaced by U+FFFD, and in quotes (as TOML writes it, `"a.b"`) unless it is a bare key
/// of letters, digits, `_` and `-`, so a key path reads one way only (`ssh."a.b"` is one key,
/// `ssh.a.b` two).
fn shown_key(key: &str) -> String {
    let cut: String = key.chars().take(MAX_UNKNOWN_KEY_CHARS).collect();
    let plain = my_cm_model::sanitize_line(&cut);
    let bare = !plain.is_empty()
        && plain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if bare {
        plain
    } else {
        let mut quoted = String::with_capacity(plain.len() + 2);
        quoted.push('"');
        for c in plain.chars() {
            if matches!(c, '"' | '\\') {
                quoted.push('\\');
            }
            quoted.push(c);
        }
        quoted.push('"');
        quoted
    }
}

/// Whether a key's name says it holds a secret: a word of [`SECRET_WORDS`] is the whole key
/// once everything but letters and digits is taken out (`api-key`, `API.KEY`, `api\0key`), or
/// one of its words (split at anything that is not a letter or a digit, and where a lower-case
/// letter is followed by an upper-case one: `db_password`, `vaultToken`), or, for the longer
/// words, anywhere in it (`sshPrivateKeyData`). Case does not matter.
fn is_secret_like(key: &str) -> bool {
    let squashed: String = key
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut previous_lower = false;
    for c in key.chars() {
        if (!c.is_alphanumeric() || (previous_lower && c.is_uppercase())) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if c.is_alphanumeric() {
            word.extend(c.to_lowercase());
        }
        previous_lower = c.is_lowercase();
    }
    if !word.is_empty() {
        words.push(word);
    }
    SECRET_WORDS.iter().any(|secret| {
        squashed == *secret
            || words.iter().any(|w| w == secret)
            || (secret.len() > 6 && squashed.contains(secret))
    })
}

/// Reads the keys of one table.
struct Reader<'t> {
    table: &'t dyn TableLike,
    path: KeyPath,
}

impl<'t> Reader<'t> {
    fn new(table: &'t dyn TableLike, path: KeyPath) -> Self {
        Self { table, path }
    }

    fn get(&self, key: &str) -> Option<&'t Item> {
        self.table.get(key).filter(|item| !item.is_none())
    }

    fn str(&self, key: &str) -> Result<Option<&'t str>, FileError> {
        match self.get(key) {
            None => Ok(None),
            Some(item) => item.as_str().map(Some).ok_or(FileError::WrongType {
                key: self.path.child(key),
                expected: "text in quotes",
            }),
        }
    }

    fn required_str(&self, key: &str) -> Result<&'t str, FileError> {
        self.str(key)?.ok_or(FileError::Missing {
            key: self.path.child(key),
        })
    }

    fn optional<T>(
        &self,
        key: &str,
        make: impl FnOnce(&'t str) -> Result<T, FieldProblem>,
    ) -> Result<Option<T>, FileError> {
        self.str(key)?
            .map(|text| {
                make(text).map_err(|problem| FileError::Invalid {
                    key: self.path.child(key),
                    problem,
                })
            })
            .transpose()
    }

    fn required<T>(
        &self,
        key: &str,
        make: impl FnOnce(&'t str) -> Result<T, FieldProblem>,
    ) -> Result<T, FileError> {
        self.optional(key, make)?.ok_or(FileError::Missing {
            key: self.path.child(key),
        })
    }

    fn port(&self, key: &str) -> Result<Option<Port>, FileError> {
        match self.get(key) {
            None => Ok(None),
            Some(item) => {
                let number = item.as_integer().ok_or(FileError::WrongType {
                    key: self.path.child(key),
                    expected: "a whole number",
                })?;
                u16::try_from(number)
                    .map_err(|_| FieldProblem::PortOutOfRange)
                    .and_then(Port::new)
                    .map(Some)
                    .map_err(|problem| FileError::Invalid {
                        key: self.path.child(key),
                        problem,
                    })
            }
        }
    }

    fn required_port(&self, key: &str) -> Result<Port, FileError> {
        self.port(key)?.ok_or(FileError::Missing {
            key: self.path.child(key),
        })
    }

    fn bool(&self, key: &str, default: bool) -> Result<bool, FileError> {
        match self.get(key) {
            None => Ok(default),
            Some(item) => item.as_bool().ok_or(FileError::WrongType {
                key: self.path.child(key),
                expected: "true or false",
            }),
        }
    }

    fn word(
        &self,
        key: &str,
        allowed: &'static str,
        words: &[&str],
    ) -> Result<Option<usize>, FileError> {
        match self.str(key)? {
            None => Ok(None),
            Some(text) => {
                words
                    .iter()
                    .position(|w| *w == text)
                    .map(Some)
                    .ok_or(FileError::UnknownValue {
                        key: self.path.child(key),
                        allowed,
                    })
            }
        }
    }

    /// The table under `key`; an empty one when the key is absent.
    fn table(&self, key: &str) -> Result<Option<Reader<'t>>, FileError> {
        match self.get(key) {
            None => Ok(None),
            Some(item) => item
                .as_table_like()
                .map(|table| Some(Reader::new(table, self.path.child(key))))
                .ok_or(FileError::WrongType {
                    key: self.path.child(key),
                    expected: "a table",
                }),
        }
    }

    /// The tables of an array of tables (`[[ssh.tunnels]]`) or an array of inline tables.
    fn tables(&self, key: &str) -> Result<Vec<Reader<'t>>, FileError> {
        let path = self.path.child(key);
        let wrong = || FileError::WrongType {
            key: path.clone(),
            expected: "a list of tables",
        };
        match self.get(key) {
            None => Ok(Vec::new()),
            Some(Item::ArrayOfTables(array)) => Ok(array
                .iter()
                .enumerate()
                .map(|(i, t)| Reader::new(t, path.index(i)))
                .collect()),
            Some(Item::Value(Value::Array(array))) => array
                .iter()
                .enumerate()
                .map(|(i, value)| {
                    value
                        .as_inline_table()
                        .map(|t| Reader::new(t, path.index(i)))
                        .ok_or_else(wrong)
                })
                .collect(),
            Some(_) => Err(wrong()),
        }
    }
}

const SIGN_IN_WORDS: [&str; 5] = [
    "ask",
    "credential",
    "vault-certificate",
    "agent",
    "key-file",
];

fn read_ssh(root: &Reader<'_>, found: &mut Found) -> Result<SshSettings, FileError> {
    let Some(ssh) = root.table("ssh")? else {
        return Ok(SshSettings::default());
    };
    found.unknown(&ssh, SSH_KEYS);
    let sign_in = match ssh.word(
        "sign_in",
        "ask, credential, vault-certificate, agent, key-file",
        &SIGN_IN_WORDS,
    )? {
        None | Some(0) => SshSignIn::Ask,
        Some(1) => SshSignIn::Credential(ssh.required("credential", CredentialName::new)?),
        Some(2) => SshSignIn::VaultCertificate {
            role: ssh.required("vault_role", VaultRole::new)?,
        },
        Some(3) => SshSignIn::Agent,
        Some(_) => SshSignIn::KeyFile(ssh.required("key_file", KeyFilePath::new)?),
    };
    let mut tunnels = Vec::new();
    for tunnel in ssh.tables("tunnels")? {
        found.unknown(&tunnel, TUNNEL_KEYS);
        tunnels.push(read_tunnel(&tunnel)?);
    }
    let proxy_command = ssh.optional("proxy_command", ProxyCommand::new)?;
    found.check_text(
        &KeyPath::top("ssh").child("proxy_command"),
        proxy_command.as_ref().map(ProxyCommand::as_str),
    );
    Ok(SshSettings {
        sign_in,
        forward_agent: ssh.bool("forward_agent", false)?,
        forward_x11: ssh.bool("forward_x11", false)?,
        tunnels,
        proxy_command,
    })
}

const KIND_WORDS: [&str; 3] = ["local", "remote", "socks"];
const START_WORDS: [&str; 2] = ["with-session", "by-hand"];

fn read_tunnel(tunnel: &Reader<'_>) -> Result<Tunnel, FileError> {
    let id = tunnel.required("id", TunnelId::parse)?;
    let kind = tunnel
        .word("kind", "local, remote, socks", &KIND_WORDS)?
        .ok_or(FileError::Missing {
            key: tunnel.path.child("kind"),
        })?;
    let listen = Endpoint {
        host: match tunnel.optional("listen_host", Host::parse)? {
            Some(host) => host,
            None => Host::parse(DEFAULT_LISTEN_HOST).map_err(|problem| FileError::Invalid {
                key: tunnel.path.child("listen_host"),
                problem,
            })?,
        },
        port: tunnel.required_port("listen_port")?,
    };
    let target = || -> Result<Endpoint, FileError> {
        Ok(Endpoint {
            host: tunnel.required("target_host", Host::parse)?,
            port: tunnel.required_port("target_port")?,
        })
    };
    let forward = match kind {
        0 => Forward::Local { to: target()? },
        1 => Forward::Remote { to: target()? },
        _ => {
            for key in ["target_host", "target_port"] {
                if tunnel.get(key).is_some() {
                    return Err(FileError::Needs {
                        key: tunnel.path.child(key),
                        needs: "kind = \"local\" or \"remote\"",
                    });
                }
            }
            Forward::Socks
        }
    };
    let start = match tunnel.word("start", "with-session, by-hand", &START_WORDS)? {
        None | Some(0) => TunnelStart::WithSession,
        Some(_) => TunnelStart::ByHand,
    };
    Ok(Tunnel {
        id,
        listen,
        forward,
        description: tunnel.optional("description", Description::new)?,
        start,
        enabled: tunnel.bool("enabled", true)?,
    })
}

fn read_rdp(root: &Reader<'_>, found: &mut Found) -> Result<RdpSettings, FileError> {
    let Some(rdp) = root.table("rdp")? else {
        return Ok(RdpSettings::default());
    };
    found.unknown(&rdp, RDP_KEYS);
    let gateway = match rdp.optional("gateway_host", Host::parse)? {
        Some(host) => Some(RdpGateway {
            host,
            port: rdp.port("gateway_port")?,
            credential: rdp.optional("gateway_credential", CredentialName::new)?,
        }),
        None => {
            for key in ["gateway_port", "gateway_credential"] {
                if rdp.get(key).is_some() {
                    return Err(FileError::Needs {
                        key: rdp.path.child(key),
                        needs: "gateway_host",
                    });
                }
            }
            None
        }
    };
    let screen = match rdp.str("screen")? {
        None | Some("fit-window") => RdpScreen::FitWindow,
        Some("full-screen") => RdpScreen::FullScreen,
        Some(text) => {
            let key = rdp.path.child("screen");
            let unknown = || FileError::UnknownValue {
                key: key.clone(),
                allowed: "fit-window, full-screen, or a size such as 1920x1080",
            };
            let (width, height) = text.split_once('x').ok_or_else(unknown)?;
            let side = |s: &str| {
                if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(unknown());
                }
                u16::from_str(s).map_err(|_| unknown())
            };
            let size = ScreenSize::new(side(width)?, side(height)?)
                .map_err(|problem| FileError::Invalid { key, problem })?;
            RdpScreen::Fixed(size)
        }
    };
    let defaults = RdpShare::default();
    Ok(RdpSettings {
        domain: rdp.optional("domain", Domain::new)?,
        credential: rdp.optional("credential", CredentialName::new)?,
        gateway,
        screen,
        all_monitors: rdp.bool("all_monitors", false)?,
        share: RdpShare {
            clipboard: rdp.bool("share_clipboard", defaults.clipboard)?,
            sound: rdp.bool("share_sound", defaults.sound)?,
            folder: rdp.bool("share_folder", defaults.folder)?,
            printers: rdp.bool("share_printers", defaults.printers)?,
            smart_cards: rdp.bool("share_smart_cards", defaults.smart_cards)?,
        },
    })
}

fn read_vnc(root: &Reader<'_>, found: &mut Found) -> Result<VncSettings, FileError> {
    let Some(vnc) = root.table("vnc")? else {
        return Ok(VncSettings::default());
    };
    found.unknown(&vnc, VNC_KEYS);
    let defaults = VncSettings::default();
    Ok(VncSettings {
        credential: vnc.optional("credential", CredentialName::new)?,
        scale_to_window: vnc.bool("scale_to_window", defaults.scale_to_window)?,
        view_only: vnc.bool("view_only", defaults.view_only)?,
        clipboard: vnc.bool("clipboard", defaults.clipboard)?,
    })
}

// Writing.

/// Whether two values are the same TOML value, whatever their formatting.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(_), Value::String(_)) => a.as_str() == b.as_str(),
        (Value::Integer(_), Value::Integer(_)) => a.as_integer() == b.as_integer(),
        (Value::Boolean(_), Value::Boolean(_)) => a.as_bool() == b.as_bool(),
        _ => false,
    }
}

/// Sets or removes one key. An unchanged value is left exactly as written; a changed one keeps
/// the spacing and the comment around it.
fn set(table: &mut Table, key: &str, value: Option<Value>) {
    let Some(mut value) = value else {
        table.remove(key);
        return;
    };
    if let Some(Item::Value(old)) = table.get_mut(key) {
        if !same(old, &value) {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        }
        return;
    }
    table.insert(key, Item::Value(value));
}

fn set_str(table: &mut Table, key: &str, value: Option<&str>) {
    set(table, key, value.map(Value::from));
}

fn set_int(table: &mut Table, key: &str, value: Option<i64>) {
    set(table, key, value.map(Value::from));
}

fn set_bool(table: &mut Table, key: &str, value: bool) {
    set(table, key, Some(Value::from(value)));
}

/// The table under `key`, made a standard table: an inline one is turned into one (keeping its
/// keys), anything else under that key is replaced.
#[allow(
    clippy::expect_used,
    reason = "the item was made a table on the line before; see the comment there"
)]
fn table_mut<'a>(parent: &'a mut Table, key: &str) -> &'a mut Table {
    let item = parent.entry(key).or_insert(Item::None);
    let table = match std::mem::take(item) {
        Item::Table(table) => table,
        Item::Value(Value::InlineTable(inline)) => inline.into_table(),
        _ => Table::new(),
    };
    // `item` now holds a table, so `as_table_mut` returns it.
    *item = Item::Table(table);
    item.as_table_mut()
        .expect("the item was just set to a table")
}

fn write_ssh(ssh: &mut Table, settings: &SshSettings) {
    let (word, credential, role, key_file) = match &settings.sign_in {
        SshSignIn::Ask => ("ask", None, None, None),
        SshSignIn::Credential(name) => ("credential", Some(name.as_str()), None, None),
        SshSignIn::VaultCertificate { role } => {
            ("vault-certificate", None, Some(role.as_str()), None)
        }
        SshSignIn::Agent => ("agent", None, None, None),
        SshSignIn::KeyFile(path) => ("key-file", None, None, Some(path.as_str())),
    };
    set_str(ssh, "sign_in", Some(word));
    set_str(ssh, "credential", credential);
    set_str(ssh, "vault_role", role);
    set_str(ssh, "key_file", key_file);
    set_bool(ssh, "forward_agent", settings.forward_agent);
    set_bool(ssh, "forward_x11", settings.forward_x11);
    set_str(
        ssh,
        "proxy_command",
        settings.proxy_command.as_ref().map(ProxyCommand::as_str),
    );
    write_tunnels(ssh, &settings.tunnels);
}

/// Writes the tunnel list. Each tunnel is written over the table that had its id before, so the
/// keys a newer my-cm wrote into a tunnel stay with that tunnel however the list was reordered.
fn write_tunnels(ssh: &mut Table, tunnels: &[Tunnel]) {
    let mut old: Vec<(String, Table)> = match ssh.remove("tunnels") {
        Some(Item::ArrayOfTables(array)) => array.into_iter().filter_map(with_id).collect(),
        Some(Item::Value(Value::Array(array))) => array
            .into_iter()
            .filter_map(|value| match value {
                Value::InlineTable(inline) => with_id(inline.into_table()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    if tunnels.is_empty() {
        return;
    }
    // toml_edit writes tables in the order of their place in the document, not of the array.
    // The tunnels take the places the old ones had, in the new order; tunnels beyond them go at
    // the end of the file.
    let mut places: Vec<isize> = old.iter().filter_map(|(_, t)| t.position()).collect();
    places.sort_unstable();
    let mut array = ArrayOfTables::new();
    for (index, tunnel) in tunnels.iter().enumerate() {
        let id = tunnel.id.to_string();
        let mut table = old
            .iter()
            .position(|(old_id, _)| *old_id == id)
            .map(|at| old.swap_remove(at).1)
            .unwrap_or_default();
        write_tunnel(&mut table, tunnel, &id);
        table.set_position(places.get(index).copied());
        array.push(table);
    }
    ssh.insert("tunnels", Item::ArrayOfTables(array));
}

fn with_id(table: Table) -> Option<(String, Table)> {
    let id = table.get("id")?.as_str()?.to_ascii_lowercase();
    Some((id, table))
}

fn write_tunnel(table: &mut Table, tunnel: &Tunnel, id: &str) {
    set_str(table, "id", Some(id));
    let (kind, target) = match &tunnel.forward {
        Forward::Local { to } => ("local", Some(to)),
        Forward::Remote { to } => ("remote", Some(to)),
        Forward::Socks => ("socks", None),
    };
    set_str(table, "kind", Some(kind));
    set_str(table, "listen_host", Some(&tunnel.listen.host.to_string()));
    set_int(
        table,
        "listen_port",
        Some(i64::from(tunnel.listen.port.get())),
    );
    set_str(
        table,
        "target_host",
        target.map(|t| t.host.to_string()).as_deref(),
    );
    set_int(
        table,
        "target_port",
        target.map(|t| i64::from(t.port.get())),
    );
    set_str(
        table,
        "description",
        tunnel.description.as_ref().map(Description::as_str),
    );
    let start = match tunnel.start {
        TunnelStart::WithSession => "with-session",
        TunnelStart::ByHand => "by-hand",
    };
    set_str(table, "start", Some(start));
    set_bool(table, "enabled", tunnel.enabled);
}

fn write_rdp(rdp: &mut Table, settings: &RdpSettings) {
    set_str(rdp, "domain", settings.domain.as_ref().map(Domain::as_str));
    set_str(
        rdp,
        "credential",
        settings.credential.as_ref().map(CredentialName::as_str),
    );
    let gateway = settings.gateway.as_ref();
    set_str(
        rdp,
        "gateway_host",
        gateway.map(|g| g.host.to_string()).as_deref(),
    );
    set_int(
        rdp,
        "gateway_port",
        gateway.and_then(|g| g.port).map(|p| i64::from(p.get())),
    );
    set_str(
        rdp,
        "gateway_credential",
        gateway
            .and_then(|g| g.credential.as_ref())
            .map(CredentialName::as_str),
    );
    let screen = match settings.screen {
        RdpScreen::FitWindow => "fit-window".to_owned(),
        RdpScreen::FullScreen => "full-screen".to_owned(),
        RdpScreen::Fixed(size) => format!("{}x{}", size.width(), size.height()),
    };
    set_str(rdp, "screen", Some(&screen));
    set_bool(rdp, "all_monitors", settings.all_monitors);
    set_bool(rdp, "share_clipboard", settings.share.clipboard);
    set_bool(rdp, "share_sound", settings.share.sound);
    set_bool(rdp, "share_folder", settings.share.folder);
    set_bool(rdp, "share_printers", settings.share.printers);
    set_bool(rdp, "share_smart_cards", settings.share.smart_cards);
}

fn write_vnc(vnc: &mut Table, settings: &VncSettings) {
    set_str(
        vnc,
        "credential",
        settings.credential.as_ref().map(CredentialName::as_str),
    );
    set_bool(vnc, "scale_to_window", settings.scale_to_window);
    set_bool(vnc, "view_only", settings.view_only);
    set_bool(vnc, "clipboard", settings.clipboard);
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u64 = 64 * 1024;

    const WEB_01: &str = r#"# Front end, managed by the web team.
format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web-01"
protocol = "ssh"
host = "web-01.example.org"
port = 22 # moved from 2222 in May
user = "deploy"
notes = "Nginx front end"
colour = "blue" # a key from a newer my-cm

[ssh]
sign_in = "credential"
credential = "team-deploy"
forward_agent = false
forward_x11 = false
future_option = 3

[[ssh.tunnels]]
id = "0193b2c4-7d1e-7a3b-9c4d-000000000001"
kind = "local"
listen_host = "127.0.0.1"
listen_port = 5432
target_host = "db.example.org"
target_port = 5432
description = "The database, from here"
start = "with-session"
enabled = true
priority = "high"

[[ssh.tunnels]]
id = "0193b2c4-7d1e-7a3b-9c4d-000000000002"
kind = "socks"
listen_host = "127.0.0.1"
listen_port = 1080
start = "by-hand"
enabled = false
"#;

    #[test]
    fn a_full_file_reads_with_its_unknown_keys() {
        let parsed = parse_connection(WEB_01.as_bytes(), MAX).unwrap();
        let c = &parsed.value;
        assert_eq!(c.name.as_str(), "web-01");
        assert_eq!(c.port, Port::new(22).ok());
        let Settings::Ssh(ssh) = &c.settings else {
            unreachable!()
        };
        assert_eq!(
            ssh.sign_in,
            SshSignIn::Credential(CredentialName::new("team-deploy").unwrap())
        );
        assert_eq!(ssh.tunnels.len(), 2);
        assert_eq!(ssh.tunnels[1].forward, Forward::Socks);
        assert_eq!(ssh.tunnels[1].listen.host.to_string(), "127.0.0.1");
        assert_eq!(
            parsed.unknown_keys,
            ["colour", "ssh.future_option", "ssh.tunnels[0].priority"]
        );
        assert!(parsed.warnings.is_empty());
    }

    #[test]
    fn an_unchanged_connection_is_written_back_byte_for_byte() {
        let parsed = parse_connection(WEB_01.as_bytes(), MAX).unwrap();
        assert_eq!(render_connection(&parsed.value, Some(WEB_01)), WEB_01);
    }

    #[test]
    fn defaults_a_file_leaves_out_are_written_explicitly() {
        let text = WEB_01.replacen(
            "listen_host = \"127.0.0.1\"\nlisten_port = 1080",
            "listen_port = 1080",
            1,
        );
        assert_eq!(text.matches("listen_host").count(), 1);
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        let written = render_connection(&parsed.value, Some(&text));
        assert_eq!(written.matches("listen_host = \"127.0.0.1\"").count(), 2);
        assert_eq!(
            parse_connection(written.as_bytes(), MAX).unwrap().value,
            parsed.value
        );
    }

    #[test]
    fn a_change_keeps_comments_unknown_keys_and_follows_tunnels_by_id() {
        let mut c = parse_connection(WEB_01.as_bytes(), MAX).unwrap().value;
        c.port = Port::new(2200).ok();
        let Settings::Ssh(ssh) = &mut c.settings else {
            unreachable!()
        };
        ssh.tunnels.reverse();
        ssh.sign_in = SshSignIn::Agent;
        let text = render_connection(&c, Some(WEB_01));
        assert!(text.starts_with("# Front end, managed by the web team.\n"));
        assert!(
            text.contains("port = 2200 # moved from 2222 in May\n"),
            "{text}"
        );
        assert!(text.contains("colour = \"blue\" # a key from a newer my-cm"));
        assert!(text.contains("future_option = 3"));
        assert!(
            !text.contains("credential"),
            "the old sign-in's key is removed"
        );
        // `priority` followed its tunnel, now the second one.
        let reread = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(reread.value, c);
        assert_eq!(
            reread.unknown_keys,
            ["colour", "ssh.future_option", "ssh.tunnels[1].priority"]
        );
    }

    #[test]
    fn changing_the_protocol_drops_the_old_table() {
        let mut c = parse_connection(WEB_01.as_bytes(), MAX).unwrap().value;
        c.settings = Protocol::Vnc.default_settings();
        let text = render_connection(&c, Some(WEB_01));
        assert!(!text.contains("[ssh]") && !text.contains("tunnels") && text.contains("[vnc]"));
        assert_eq!(parse_connection(text.as_bytes(), MAX).unwrap().value, c);
    }

    #[test]
    fn inline_and_dotted_tables_are_read_and_rewritten() {
        let text = r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "kiosk"
protocol = "vnc"
host = "192.0.2.7"
vnc = { view_only = true, extra = 1 }
"#;
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(parsed.unknown_keys, ["vnc.extra"]);
        let written = render_connection(&parsed.value, Some(text));
        let again = parse_connection(written.as_bytes(), MAX).unwrap();
        assert_eq!(again.value, parsed.value);
        assert_eq!(again.unknown_keys, ["vnc.extra"]);

        let dotted = text.replace(
            "vnc = { view_only = true, extra = 1 }",
            "vnc.view_only = true",
        );
        let parsed = parse_connection(dotted.as_bytes(), MAX).unwrap();
        let Settings::Vnc(vnc) = &parsed.value.settings else {
            unreachable!()
        };
        assert!(vnc.view_only);
    }

    #[test]
    fn errors_name_their_key() {
        let cases: &[(&str, &str, FileError)] = &[
            (
                "port = 22",
                "port = 0",
                FileError::Invalid {
                    key: KeyPath::top("port"),
                    problem: FieldProblem::PortOutOfRange,
                },
            ),
            (
                "port = 22",
                "port = \"22\"",
                FileError::WrongType {
                    key: KeyPath::top("port"),
                    expected: "a whole number",
                },
            ),
            (
                "format = 1",
                "format = 2",
                FileError::UnsupportedFormat { found: 2 },
            ),
            (
                "protocol = \"ssh\"",
                "protocol = \"telnet\"",
                FileError::UnknownValue {
                    key: KeyPath::top("protocol"),
                    allowed: "ssh, rdp, vnc",
                },
            ),
            (
                "host = \"web-01.example.org\"",
                "host = \"web 01\"",
                FileError::Invalid {
                    key: KeyPath::top("host"),
                    problem: FieldProblem::InvalidHostLabel,
                },
            ),
            (
                "credential = \"team-deploy\"",
                "",
                FileError::Missing {
                    key: KeyPath::top("ssh").child("credential"),
                },
            ),
            (
                "listen_port = 1080",
                "listen_port = 5432",
                FileError::Check(vec![my_cm_model::FieldError::new(
                    my_cm_model::Field::Tunnel {
                        index: 1,
                        part: my_cm_model::TunnelField::ListenPort,
                    },
                    FieldProblem::DuplicateListener,
                )]),
            ),
            (
                "name = \"web-01\"",
                "name = \"web\\u001b[2J\"",
                FileError::Invalid {
                    key: KeyPath::top("name"),
                    problem: FieldProblem::ControlCharacter,
                },
            ),
            (
                "listen_port = 1080",
                "listen_port = 1080\ntarget_port = 1",
                FileError::Needs {
                    key: KeyPath::top("ssh")
                        .child("tunnels")
                        .index(1)
                        .child("target_port"),
                    needs: "kind = \"local\" or \"remote\"",
                },
            ),
        ];
        for (from, to, expected) in cases {
            let text = WEB_01.replacen(from, to, 1);
            assert_eq!(
                parse_connection(text.as_bytes(), MAX).as_ref().err(),
                Some(expected),
                "{to}"
            );
        }
    }

    #[test]
    fn size_utf8_and_syntax_are_checked_first() {
        let big = format!("format = 1\nnotes = \"{}\"\n", "x".repeat(70_000));
        assert_eq!(
            parse_connection(big.as_bytes(), MAX),
            Err(FileError::TooLarge { max: MAX })
        );
        assert_eq!(
            parse_connection(b"format = 1\n\xff", MAX),
            Err(FileError::NotUtf8)
        );
        assert_eq!(
            parse_connection(b"name = \"x\"", MAX),
            Err(FileError::NoFormat)
        );
        let Err(FileError::Syntax { line, .. }) = parse_connection(b"format = 1\nname = \n", MAX)
        else {
            unreachable!()
        };
        assert_eq!(line, 2);
        let deep = format!(
            "format = 1\nx = {}{}\n",
            "[".repeat(10_000),
            "]".repeat(10_000)
        );
        assert!(matches!(
            parse_connection(deep.as_bytes(), MAX),
            Err(FileError::Syntax { .. })
        ));
    }

    #[test]
    fn unknown_keys_are_listed_plainly_and_unambiguously() {
        let text = format!(
            "{}{}",
            r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web"
protocol = "ssh"
host = "example.org"
"#,
            "\"\\u202eevil\\n\\u001b[2Jx\" = 1\n\"api\\u0000token\" = 1\n\"a.b\" = 1\nplain_key-2 = 1\n\"q\\\"uote\" = 1\n\"\" = 1\n[ssh]\n\"x[0]\" = 1\n"
        );
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(
            parsed.unknown_keys,
            [
                "\"\u{FFFD}evil\u{FFFD}\u{FFFD}[2Jx\"",
                "\"api\u{FFFD}token\"",
                "\"a.b\"",
                "plain_key-2",
                "\"q\\\"uote\"",
                "\"\"",
                "ssh.\"x[0]\"",
            ]
        );
        for key in &parsed.unknown_keys {
            assert!(my_cm_model::is_plain_line(key), "{key:?}");
        }
        // The NUL does not hide the secret word.
        assert_eq!(
            parsed.warnings,
            [FileWarning::SecretLikeKey("\"api\u{FFFD}token\"".into())]
        );
    }

    #[test]
    fn parser_messages_are_plain() {
        assert_eq!(plain_message(" duplicate key\n"), "duplicate key");
        assert_eq!(
            plain_message("a\u{1b}[2Jb\u{202e}"),
            "a\u{FFFD}[2Jb\u{FFFD}"
        );
        assert_eq!(plain_message(&"x".repeat(500)).chars().count(), 200);
        let error = parse_connection(
            b"format = 1\n\"\\u001b[31mEVIL\" = 1\n\"\\u001b[31mEVIL\" = 2\n",
            MAX,
        )
        .unwrap_err();
        let shown = error.to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains("EVIL"),
            "{shown}"
        );
    }

    #[test]
    fn secret_like_notes_and_commands_are_warned_about() {
        let text = r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web"
protocol = "ssh"
host = "example.org"
notes = "root password=hunter2"

[ssh]
proxy_command = "sshpass -p hunter2 ssh -W %h:%p jump.example.org"
"#;
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(
            parsed.warnings,
            [
                FileWarning::SecretLikeValue("notes".into()),
                FileWarning::SecretLikeValue("ssh.proxy_command".into())
            ]
        );
        let shown = format!("{:?}{}", parsed.warnings, parsed.warnings[0]);
        assert!(!shown.contains("hunter2"));
        let folder = parse_folder(
            b"format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f\"\nnotes = \"-----BEGIN PRIVATE KEY-----\"\n",
            MAX,
            "prod",
        )
        .unwrap();
        assert_eq!(
            folder.warnings,
            [FileWarning::SecretLikeValue("notes".into())]
        );
    }

    #[test]
    fn secret_like_keys_are_reported_without_their_value() {
        let text = WEB_01.replacen(
            "[ssh]\n",
            "[ssh]\npassword = \"hunter2\"\nprivate_key_data = \"x\"\n",
            1,
        );
        let parsed = parse_connection(text.as_bytes(), MAX).unwrap();
        assert_eq!(
            parsed.warnings,
            [
                FileWarning::SecretLikeKey("ssh.password".into()),
                FileWarning::SecretLikeKey("ssh.private_key_data".into())
            ]
        );
        assert!(!format!("{:?}{}", parsed.warnings, parsed.warnings[0]).contains("hunter2"));
        for key in [
            "token",
            "api_key",
            "API-Key",
            "API.KEY",
            "api\0token",
            "vaultToken",
            "passwd",
            "ssh_passphrase",
            "PrivateKey",
            "sshPrivateKeyData",
            "\u{202e}password",
        ] {
            assert!(is_secret_like(key), "{key}");
        }
        for key in [
            "printers",
            "tokenizer_mode",
            "pinned",
            "colour",
            "secretary",
        ] {
            assert!(!is_secret_like(key), "{key}");
        }
    }

    #[test]
    fn rdp_and_folder_files() {
        let text = r#"format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e"
name = "win-jump"
protocol = "rdp"
host = "win-jump.example.org"
user = "operator"

[rdp]
domain = "EXAMPLE"
credential = "win-operator"
screen = "1920x1080"
share_folder = true
"#;
        let c = parse_connection(text.as_bytes(), MAX).unwrap().value;
        let Settings::Rdp(rdp) = &c.settings else {
            unreachable!()
        };
        assert_eq!(
            rdp.screen,
            RdpScreen::Fixed(ScreenSize::new(1920, 1080).unwrap())
        );
        assert!(rdp.share.folder && rdp.share.clipboard);
        for bad in [
            "\"1920x\"",
            "\"x1080\"",
            "\"19200x1080\"",
            "\"+1920x1080\"",
            "\"big\"",
        ] {
            let t = text.replace("\"1920x1080\"", bad);
            assert!(parse_connection(t.as_bytes(), MAX).is_err(), "{bad}");
        }
        let t = text.replace("screen", "gateway_port = 443\nscreen");
        assert!(matches!(
            parse_connection(t.as_bytes(), MAX),
            Err(FileError::Needs { .. })
        ));

        let folder = "format = 1\nid = \"0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0f\"\n";
        let parsed = parse_folder(folder.as_bytes(), MAX, "Production").unwrap();
        assert_eq!(parsed.value.name.as_str(), "Production");
        let written = render_folder(&parsed.value, Some(folder));
        assert_eq!(
            parse_folder(written.as_bytes(), MAX, "other")
                .unwrap()
                .value,
            parsed.value
        );
    }
}
