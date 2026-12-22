//! CSV files of connections (RFC 4180), for lists kept in a spreadsheet or exported by tools
//! my-cm has no reader for. The format is documented in `docs/import-csv.md`.
//!
//! The first line names the columns, in any order and case: `host` is required; `name`,
//! `protocol` (`ssh`, `rdp` or `vnc`; SSH when empty), `port`, `user`, `folder` (a path, its
//! parts split by `/`), `domain` (RDP), `key_file` (SSH: the path of a private key),
//! `credential` (the name of a credential in the user's vault), `notes`, `jump` (the name of
//! another row, an SSH connection to go through) and `password` are read; any other column is
//! reported and passed over. Fields are separated by commas, or by semicolons or tabs when the
//! first line has no comma; a field in double quotes may hold separators, line breaks and
//! doubled quotes. A UTF-8 or UTF-16 byte order mark is read.
//!
//! A `password` column is read as a found secret, never as part of a connection, and the
//! report says that the file holds passwords in clear text.

use my_cm_model::{CredentialName, Domain, Field, KeyPath, Protocol, Settings, SshSignIn};
use zeroize::Zeroize;

use crate::Import;
use crate::build::{Builder, JumpRef};
use crate::error::ImportError;
use crate::limits::{MAX_ITEMS, MAX_VALUE_BYTES};
use crate::report::{CredentialRole, FileNote, Label, NotCarriedReason, SkipReason};
use crate::secret::{RawSecret, SecretKind};
use crate::text::{check_size, decode};

/// The most columns a row may have.
const MAX_COLUMNS: usize = 256;

/// The columns read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Name,
    Protocol,
    Host,
    Port,
    User,
    Folder,
    Domain,
    KeyFile,
    Credential,
    Notes,
    Jump,
    Password,
}

impl Column {
    fn from_header(text: &str) -> Option<Self> {
        let text = text.trim().to_ascii_lowercase().replace([' ', '-'], "_");
        Some(match text.as_str() {
            "name" => Self::Name,
            "protocol" => Self::Protocol,
            "host" => Self::Host,
            "port" => Self::Port,
            "user" => Self::User,
            "folder" => Self::Folder,
            "domain" => Self::Domain,
            "key_file" => Self::KeyFile,
            "credential" => Self::Credential,
            "notes" => Self::Notes,
            "jump" => Self::Jump,
            "password" => Self::Password,
            _ => return None,
        })
    }
}

/// One row's fields, wiped when dropped (a `password` field is a secret).
struct Row(Vec<String>);

impl Drop for Row {
    fn drop(&mut self) {
        for field in &mut self.0 {
            field.zeroize();
        }
    }
}

/// Splits CSV text into rows (RFC 4180, with LF line ends allowed too).
fn rows(text: &str, separator: char) -> Result<Vec<Row>, ImportError> {
    let mut rows = Vec::new();
    let mut row = Row(Vec::new());
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut line = 1usize;
    let mut at_field_start = true;
    loop {
        let Some(c) = chars.next() else {
            if !at_field_start || !field.is_empty() || !row.0.is_empty() {
                row.0.push(std::mem::take(&mut field));
                rows.push(row);
            }
            break;
        };
        if at_field_start && c == '"' {
            at_field_start = false;
            let start_line = line;
            loop {
                match chars.next() {
                    None => return Err(ImportError::Csv { line: start_line }),
                    Some('"') if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    Some('"') => break,
                    Some(c) => {
                        if c == '\n' {
                            line += 1;
                        }
                        field.push(c);
                    }
                }
                if field.len() > MAX_VALUE_BYTES {
                    return Err(ImportError::TooLarge);
                }
            }
            match chars.peek() {
                None | Some('\r' | '\n') => {}
                Some(&c) if c == separator => {}
                Some(_) => return Err(ImportError::Csv { line }),
            }
            continue;
        }
        if c == separator {
            row.0.push(std::mem::take(&mut field));
            if row.0.len() > MAX_COLUMNS {
                return Err(ImportError::TooLarge);
            }
            at_field_start = true;
            continue;
        }
        if c == '\r' || c == '\n' {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            line += 1;
            row.0.push(std::mem::take(&mut field));
            rows.push(std::mem::replace(&mut row, Row(Vec::new())));
            if rows.len() > MAX_ITEMS + 1 {
                return Err(ImportError::TooLarge);
            }
            at_field_start = true;
            continue;
        }
        at_field_start = false;
        field.push(c);
        if field.len() > MAX_VALUE_BYTES {
            return Err(ImportError::TooLarge);
        }
    }
    field.zeroize();
    Ok(rows)
}

/// Reads a CSV file of connections.
///
/// # Errors
/// [`ImportError`] for a file that is too large, not text, not CSV, or without a `host`
/// column; rows that cannot be imported are reported in [`Import::skipped`].
pub fn import(bytes: &[u8]) -> Result<Import, ImportError> {
    check_size(bytes)?;
    let text = decode(bytes)?;
    let first_line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let separator = if first_line.contains(',') {
        ','
    } else if first_line.contains(';') {
        ';'
    } else if first_line.contains('\t') {
        '\t'
    } else {
        ','
    };
    let all = rows(&text, separator)?;
    let mut all = all
        .into_iter()
        .filter(|row| row.0.iter().any(|f| !f.trim().is_empty()));
    let header = all.next().ok_or(ImportError::Empty)?;
    let mut columns: Vec<Option<Column>> = Vec::with_capacity(header.0.len());
    let mut builder = Builder::new();
    for title in &header.0 {
        let column = Column::from_header(title);
        if column.is_some() && columns.contains(&column) {
            return Err(ImportError::DuplicateColumn);
        }
        if column.is_none() && !title.trim().is_empty() {
            builder.file_note(FileNote::NotRead {
                setting: Label::new(title.trim()),
            });
        }
        columns.push(column);
    }
    if !columns.contains(&Some(Column::Host)) {
        return Err(ImportError::MissingColumn { column: "host" });
    }
    if columns.contains(&Some(Column::Password)) {
        builder.file_note(FileNote::PasswordsInClearText);
    }
    for row in all {
        let get = |column: Column| -> &str {
            columns
                .iter()
                .position(|c| *c == Some(column))
                .and_then(|at| row.0.get(at))
                .map_or("", |f| f.trim())
        };
        let name = get(Column::Name);
        let host = get(Column::Host);
        let label = if name.is_empty() { host } else { name };
        if let Err(reason) = add_row(&mut builder, &get) {
            builder.skip(label, reason);
        }
    }
    Ok(builder.finish())
}

/// Adds one row as a connection.
fn add_row<'r>(builder: &mut Builder, get: &dyn Fn(Column) -> &'r str) -> Result<(), SkipReason> {
    let protocol_text = get(Column::Protocol);
    let protocol = match protocol_text {
        "" => Protocol::Ssh,
        text => Protocol::from_name(&text.to_ascii_lowercase()).ok_or_else(|| {
            SkipReason::UnsupportedProtocol {
                protocol: Label::new(text),
            }
        })?,
    };
    let folder = builder.folder_path(get(Column::Folder).split('/'))?;
    let mut draft = builder.draft(protocol, folder, get(Column::Name), get(Column::Host))?;
    draft.set_port_text(get(Column::Port))?;
    draft.set_user(get(Column::User));
    draft.set_notes(get(Column::Notes));
    let credential = draft.typed(
        Field::SshCredential,
        get(Column::Credential),
        CredentialName::new,
    );
    let key_file = get(Column::KeyFile);
    let domain = get(Column::Domain);
    match &mut draft.settings {
        Settings::Ssh(ssh) => {
            if let Some(credential) = credential {
                ssh.sign_in = SshSignIn::Credential(credential);
            }
        }
        Settings::Rdp(rdp) => rdp.credential = credential,
        Settings::Vnc(vnc) => vnc.credential = credential,
    }
    if !key_file.is_empty() {
        if protocol == Protocol::Ssh {
            let path = draft.typed(Field::KeyFile, key_file, KeyPath::new);
            if let (Some(path), Settings::Ssh(ssh)) = (path, &mut draft.settings)
                && ssh.sign_in == SshSignIn::Ask
            {
                ssh.sign_in = SshSignIn::KeyFile(path);
            }
        } else {
            draft.not_carried("key_file", NotCarriedReason::NotSupported);
        }
    }
    if !domain.is_empty() {
        if protocol == Protocol::Rdp {
            let domain = draft.typed(Field::RdpDomain, domain, Domain::new);
            if let Settings::Rdp(rdp) = &mut draft.settings {
                rdp.domain = domain;
            }
        } else {
            draft.not_carried("domain", NotCarriedReason::NotSupported);
        }
    }
    let password = get(Column::Password);
    if !password.is_empty() {
        let user = draft.user.clone();
        draft.secret(
            SecretKind::Password { user },
            RawSecret::new(password),
            CredentialRole::SignIn,
            None,
        );
    }
    let jump = get(Column::Jump);
    if !jump.is_empty() {
        draft.jump = Some(JumpRef::Name(jump.to_owned()));
    }
    builder.add(draft);
    Ok(())
}

#[cfg(test)]
mod tests {
    use my_cm_model::{Host, Port};
    use proptest::prelude::*;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::{Note, Skipped};

    #[test]
    fn rows_become_connections_in_folders() {
        let import = import(
            b"\xEF\xBB\xBFName,Protocol,Host,Port,User,Folder,Domain,Key_File,Notes,Colour\r\n\
              web-01,ssh,web.example.com,2222,alice,Prod/Web,,~/.ssh/id_ed25519,\"first, \"\"quoted\"\"\nsecond\",red\r\n\
              desk,RDP,192.0.2.10,3389,alice,Prod,EXAMPLE,,,\r\n\
              ,vnc,[2001:db8::5],5901,,,,,,\r\n",
        )
        .unwrap();
        assert_eq!(import.folders.len(), 2);
        assert_eq!(import.folders[0].folder.name.as_str(), "Prod");
        assert_eq!(import.folders[1].parent, Some(0));
        let [web, desk, vnc] = &import.connections[..] else {
            panic!("three connections: {:?}", import.connections);
        };
        assert_eq!(web.folder, Some(1));
        assert_eq!(web.connection.port, Some(Port::new(2222).unwrap()));
        assert_eq!(web.connection.user.as_ref().unwrap().as_str(), "alice");
        assert_eq!(
            web.connection.notes.as_ref().unwrap().as_str(),
            "first, \"quoted\"\nsecond"
        );
        assert!(matches!(&web.connection.settings, Settings::Ssh(s)
            if matches!(&s.sign_in, SshSignIn::KeyFile(p) if p.as_str() == "~/.ssh/id_ed25519")));
        assert_eq!(desk.connection.port, None, "the default port is no port");
        assert!(matches!(&desk.connection.settings, Settings::Rdp(r)
            if r.domain.as_ref().unwrap().as_str() == "EXAMPLE"));
        assert_eq!(vnc.connection.name.as_str(), "[2001:db8::5]");
        assert_eq!(vnc.connection.port, Some(Port::new(5901).unwrap()));
        assert_eq!(vnc.connection.host, Host::parse("2001:db8::5").unwrap());
        assert_eq!(
            import.file_notes,
            [FileNote::NotRead {
                setting: Label::new("Colour")
            }]
        );
    }

    #[test]
    fn semicolons_separate_when_the_header_has_no_comma() {
        let import = import(b"name;host;notes\nweb;192.0.2.1;a, b\n").unwrap();
        assert_eq!(
            import.connections[0]
                .connection
                .notes
                .as_ref()
                .unwrap()
                .as_str(),
            "a, b"
        );
    }

    #[test]
    fn a_vnc_host_with_a_port_in_the_host_column_is_refused() {
        // The host column is a host: a port belongs in its own column.
        let import = import(b"host\n192.0.2.1:5901\n").unwrap();
        assert!(import.connections.is_empty());
        assert!(matches!(import.skipped[0].reason, SkipReason::Host { .. }));
    }

    #[test]
    fn bad_rows_are_skipped_with_their_reason() {
        let import = import(
            b"name,protocol,host,port,user,jump\n\
              a,telnet,192.0.2.1,,,\n\
              b,ssh,,,,\n\
              c,ssh,bad host,,,\n\
              d,ssh,192.0.2.4,99999,,\n\
              e,ssh,192.0.2.5,,-oProxyCommand=x,\n\
              f,ssh,192.0.2.6,,,nowhere\n\
              g,ssh,192.0.2.7,,,f\n",
        )
        .unwrap();
        let reasons: Vec<&SkipReason> = import.skipped.iter().map(|s| &s.reason).collect();
        assert!(matches!(reasons[0], SkipReason::UnsupportedProtocol { .. }));
        assert_eq!(reasons[1], &SkipReason::NoHost);
        assert!(matches!(reasons[2], SkipReason::Host { .. }));
        assert!(matches!(reasons[3], SkipReason::Port { .. }));
        assert!(matches!(reasons[4], SkipReason::JumpNotFound { .. }));
        assert!(matches!(reasons[5], SkipReason::JumpNotImported { .. }));
        let [e] = &import.connections[..] else {
            panic!("only e is imported");
        };
        assert_eq!(e.connection.user, None, "an unsafe user name is dropped");
        assert!(matches!(
            &e.notes[0],
            Note::Dropped {
                field: Field::User,
                ..
            }
        ));
    }

    #[test]
    fn jumps_name_other_rows() {
        let import = import(
            b"name,host,jump\nweb,192.0.2.2,Bastion\nbastion,192.0.2.1,\ndesk,192.0.2.3,web\n",
        )
        .unwrap();
        let id = |n: &str| {
            import
                .connections
                .iter()
                .find(|c| c.connection.name.as_str() == n)
                .map(|c| c.connection.id)
        };
        assert_eq!(import.connections[0].connection.jump, id("bastion"));
        assert_eq!(import.connections[2].connection.jump, id("web"));
    }

    #[test]
    fn jump_loops_and_non_ssh_jumps_are_skipped() {
        let import = import(
            b"name,protocol,host,jump\na,ssh,192.0.2.1,b\nb,ssh,192.0.2.2,a\n\
              r,rdp,192.0.2.3,\nx,ssh,192.0.2.4,r\nself,ssh,192.0.2.5,self\n",
        )
        .unwrap();
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["r"]);
        let reasons: Vec<(&str, &SkipReason)> = import
            .skipped
            .iter()
            .map(|s| (s.item.as_str(), &s.reason))
            .collect();
        assert!(reasons.contains(&("a", &SkipReason::JumpChain)));
        assert!(reasons.contains(&("b", &SkipReason::JumpChain)));
        assert!(reasons.contains(&(
            "x",
            &SkipReason::JumpNotSsh {
                jump: Label::new("r")
            }
        )));
        assert!(reasons.contains(&(
            "self",
            &SkipReason::JumpNotFound {
                jump: Label::new("self")
            }
        )));
    }

    #[test]
    fn passwords_are_found_secrets_and_noted() {
        let import =
            import(b"name,host,user,password\nweb,192.0.2.1,alice,\"pa,ss\"\"word\"\n").unwrap();
        assert_eq!(import.secrets.len(), 1);
        assert_eq!(import.secrets[0].value.expose_secret(), "pa,ss\"word");
        assert_eq!(import.secrets[0].suggested_name.as_str(), "web");
        assert!(import.file_notes.contains(&FileNote::PasswordsInClearText));
        assert_eq!(import.connections[0].credentials.len(), 1);
        let shown = format!("{import:?}");
        assert!(!shown.contains("pa,ss"), "the import never prints a secret");
    }

    #[test]
    fn names_are_unique_per_folder() {
        let import =
            import(b"name,host,folder\nweb,192.0.2.1,a\nWEB,192.0.2.2,a\nweb,192.0.2.3,b\n")
                .unwrap();
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["web", "WEB (2)", "web"]);
    }

    #[test]
    fn hostile_text_is_kept_as_data() {
        let import = import(
            "name,host,notes\n\"web\u{202e}lmth.exe\",192.0.2.1,\"\u{1b}]52;c;eA==\u{7}\"\n"
                .as_bytes(),
        )
        .unwrap();
        let web = &import.connections[0];
        assert_eq!(web.connection.name.as_str(), "web\u{FFFD}lmth.exe");
        assert_eq!(
            web.connection.notes.as_ref().unwrap().as_str(),
            "\u{FFFD}]52;c;eA==\u{FFFD}"
        );
    }

    #[test]
    fn the_file_must_be_csv_with_a_host_column() {
        assert_eq!(import(b"").unwrap_err(), ImportError::Empty);
        assert_eq!(
            import(b"name,user\nx,y\n").unwrap_err(),
            ImportError::MissingColumn { column: "host" }
        );
        assert_eq!(
            import(b"host,HOST\nx,y\n").unwrap_err(),
            ImportError::DuplicateColumn
        );
        assert_eq!(
            import(b"host\n\"open\n").unwrap_err(),
            ImportError::Csv { line: 2 }
        );
        assert_eq!(
            import(b"host\n\"a\"b\n").unwrap_err(),
            ImportError::Csv { line: 2 }
        );
        assert_eq!(import(b"\xFF\xFE\x00").unwrap_err(), ImportError::NotText);
    }

    #[test]
    fn skipped_items_are_capped() {
        let mut text = String::from("host\n");
        for _ in 0..(crate::limits::MAX_SKIPPED_LISTED + 5) {
            text.push_str("-bad\n");
        }
        let import = import(text.as_bytes()).unwrap();
        assert_eq!(import.skipped.len(), crate::limits::MAX_SKIPPED_LISTED);
        assert_eq!(import.skipped_unlisted, 5);
        let _: &[Skipped] = &import.skipped;
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = import(&bytes);
        }

        #[test]
        fn csv_like_text_is_read_or_refused(text in "(name|host|user|jump|folder|protocol|[a-z\"]{0,3})([,;\n\"]{1,2}[a-z0-9./ \"-]{0,8}){0,24}") {
            if let Ok(import) = import(text.as_bytes()) {
                prop_assert_eq!(import.check(), Ok(()));
            }
        }
    }
}
