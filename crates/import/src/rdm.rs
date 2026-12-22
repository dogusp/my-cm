//! Remote Desktop Manager exports: the `.rdm` XML export (`<ArrayOfConnection>` of
//! `<Connection>` entries, as RDM writes it without a master key) and the JSON form RDM imports
//! and documents (`{"Connections": [ … ]}`, "JSON import strategies and file format").
//!
//! Devolutions does not publish a schema; it says the field list is open and that default
//! values are left out. What is read is what its documentation and its own sample files show:
//! `ConnectionType` (`RDPConfigured`, the default; `SSHShell`; `VNC`; `Group` for a folder;
//! `Credential` for a credential entry), `Name`, `Group` (the folder path, parts split by `\`),
//! `Description`, `Url` or `Host` (with an optional `:port`), `Username`, `Domain`, `Password`
//! (in clear text, as the JSON import takes it) and `CredentialConnectionID` (an entry of type
//! `Credential` whose `Credentials` hold `UserName`, `Domain` and `Password`). Beyond the
//! documentation, the host and port of SSH and VNC entries are also read from `Terminal/Host`,
//! `Terminal/HostPort`, `VNC/Host` and `VNC/Port`, and the user from `RDP/UserName`: these
//! names come from exported files, not from a published schema.
//!
//! Passwords RDM encrypts itself (`SafePassword`) use a scheme it does not document and are
//! reported, never guessed at; a file encrypted as a whole with a master key is refused with a
//! hint to export it without one ([`ImportError::RdmEncrypted`]).

use std::collections::HashMap;

use my_cm_model::{Domain, Field, Protocol, Settings};
use serde_json::Value;
use zeroize::Zeroize;

use crate::Import;
use crate::build::Builder;
use crate::error::ImportError;
use crate::limits::{MAX_ITEMS, MAX_VALUE_BYTES};
use crate::report::{
    CredentialProblem, CredentialRole, FileNote, Label, NotCarriedReason, SkipReason,
};
use crate::secret::{RawSecret, SecretKind};
use crate::text::{check_size, decode, split_host_port};
use crate::xml::{self, Element};

/// How deep nested fields are read (`RDP/UserName` is two).
const MAX_FIELD_DEPTH: usize = 4;

/// Fields that only keep RDM's own bookkeeping, passed over without a note.
const BOOKKEEPING: &[&str] = &[
    "id",
    "stamp",
    "name",
    "group",
    "connectiontype",
    "openembedded",
    "templatename",
    "credentialconnectionsavedpath",
    "creationdatetime",
    "creationdatetimestring",
    "sortpriority",
    "imagename",
    "imagedata",
    "metainformation",
    "rdp",
    "terminal",
    "vnc",
    "credentials",
];

/// One entry's fields, by path (`RDP/UserName`), wiped when dropped.
#[derive(Default)]
struct Entry {
    fields: Vec<(String, String)>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        for (_, value) in &mut self.fields {
            value.zeroize();
        }
    }
}

impl Entry {
    /// The first field with one of these paths, compared without case, if not empty.
    fn get(&self, paths: &[&str]) -> Option<&str> {
        paths.iter().find_map(|path| {
            self.fields
                .iter()
                .find(|(p, _)| p.eq_ignore_ascii_case(path))
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty())
        })
    }

    /// Whether any field's last part is `name`.
    fn has_leaf(&self, name: &str) -> bool {
        self.fields.iter().any(|(p, v)| {
            !v.trim().is_empty()
                && p.rsplit('/')
                    .next()
                    .is_some_and(|leaf| leaf.eq_ignore_ascii_case(name))
        })
    }

    fn push(&mut self, path: String, value: String) -> Result<(), ImportError> {
        if value.len() > MAX_VALUE_BYTES || path.len() > MAX_VALUE_BYTES {
            return Err(ImportError::TooLarge);
        }
        self.fields.push((path, value));
        Ok(())
    }

    fn from_xml(element: &Element) -> Result<Self, ImportError> {
        fn walk(
            entry: &mut Entry,
            element: &Element,
            prefix: &str,
            depth: usize,
        ) -> Result<(), ImportError> {
            for child in &element.children {
                let path = if prefix.is_empty() {
                    child.name.clone()
                } else {
                    format!("{prefix}/{}", child.name)
                };
                if child.children.is_empty() {
                    entry.push(path, child.text().to_owned())?;
                } else if depth < MAX_FIELD_DEPTH {
                    walk(entry, child, &path, depth + 1)?;
                }
            }
            Ok(())
        }
        let mut entry = Self::default();
        walk(&mut entry, element, "", 1)?;
        Ok(entry)
    }

    fn from_json(value: &Value) -> Result<Self, ImportError> {
        fn walk(
            entry: &mut Entry,
            value: &Value,
            prefix: &str,
            depth: usize,
        ) -> Result<(), ImportError> {
            let Value::Object(map) = value else {
                return Ok(());
            };
            for (key, value) in map {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}/{key}")
                };
                match value {
                    Value::String(s) => entry.push(path, s.clone())?,
                    Value::Bool(b) => entry.push(path, b.to_string())?,
                    Value::Number(n) => entry.push(path, n.to_string())?,
                    Value::Object(_) if depth < MAX_FIELD_DEPTH => {
                        walk(entry, value, &path, depth + 1)?
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        let mut entry = Self::default();
        walk(&mut entry, value, "", 1)?;
        Ok(entry)
    }
}

/// Wipes every string of a JSON value (the file's passwords are in clear text).
fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

/// Reads a Remote Desktop Manager export, XML or JSON.
///
/// # Errors
/// [`ImportError`] for a file that is too large, not text, not XML or JSON, encrypted as a
/// whole, or not a list of entries.
pub fn import(bytes: &[u8]) -> Result<Import, ImportError> {
    check_size(bytes)?;
    let text = decode(bytes)?;
    let entries = match text.trim_start().chars().next() {
        Some('<') => xml_entries(&text)?,
        Some('{') => json_entries(&text)?,
        _ => return Err(ImportError::RdmEncrypted),
    };
    let mut builder = Builder::new();
    let credentials: HashMap<String, usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| type_of(e).eq_ignore_ascii_case("Credential"))
        .filter_map(|(at, e)| e.get(&["ID"]).map(|id| (id.to_ascii_lowercase(), at)))
        .collect();
    for entry in &entries {
        let kind = type_of(entry);
        let name = entry.get(&["Name"]).unwrap_or("");
        if kind.eq_ignore_ascii_case("Credential") {
            continue;
        }
        if kind.eq_ignore_ascii_case("Group") {
            let path = entry.get(&["Group"]).unwrap_or(name);
            match builder.folder_path(path.split('\\')) {
                Ok(Some(at)) => {
                    if let Some(text) = entry.get(&["Description"]) {
                        builder.set_folder_notes(at, text);
                    }
                }
                Ok(None) => {}
                Err(reason) => builder.skip(name, reason),
            }
            continue;
        }
        let credential = entry
            .get(&["CredentialConnectionID"])
            .and_then(|id| credentials.get(&id.to_ascii_lowercase()))
            .and_then(|&at| entries.get(at));
        if let Err(reason) = connection(&mut builder, entry, kind, credential) {
            let label = if name.is_empty() {
                entry.get(&["Url", "Host"]).unwrap_or("")
            } else {
                name
            };
            builder.skip(label, reason);
        }
    }
    Ok(builder.finish())
}

/// The entry's type; RDP when it has none, as RDM reads it.
fn type_of(entry: &Entry) -> &str {
    entry.get(&["ConnectionType"]).unwrap_or("RDPConfigured")
}

fn xml_entries(text: &str) -> Result<Vec<Entry>, ImportError> {
    let root = xml::parse(text)?;
    if !matches!(root.name.as_str(), "ArrayOfConnection" | "Connections") {
        return Err(ImportError::RdmEncrypted);
    }
    let list: Vec<&Element> = root
        .children
        .iter()
        .filter(|c| c.name == "Connection")
        .collect();
    if list.len() > MAX_ITEMS {
        return Err(ImportError::TooLarge);
    }
    list.into_iter().map(Entry::from_xml).collect()
}

fn json_entries(text: &str) -> Result<Vec<Entry>, ImportError> {
    let mut value: Value = serde_json::from_str(text).map_err(|e| ImportError::Json {
        line: e.line(),
        column: e.column(),
    })?;
    let list = match value
        .get("Connections")
        .or_else(|| value.get("connections"))
    {
        Some(Value::Array(list)) => {
            if list.len() > MAX_ITEMS {
                wipe(&mut value);
                return Err(ImportError::TooLarge);
            }
            list.iter()
                .map(Entry::from_json)
                .collect::<Result<Vec<_>, _>>()
        }
        _ => Err(ImportError::RdmEncrypted),
    };
    wipe(&mut value);
    list
}

fn connection(
    builder: &mut Builder,
    entry: &Entry,
    kind: &str,
    credential: Option<&Entry>,
) -> Result<(), SkipReason> {
    let protocol = match kind.to_ascii_lowercase().as_str() {
        "rdpconfigured" => Protocol::Rdp,
        "sshshell" => Protocol::Ssh,
        "vnc" => Protocol::Vnc,
        _ => {
            return Err(SkipReason::UnsupportedProtocol {
                protocol: Label::new(kind),
            });
        }
    };
    let folder = builder.folder_path(entry.get(&["Group"]).unwrap_or("").split('\\'))?;
    let address = match protocol {
        Protocol::Rdp => entry.get(&["Url", "Host", "RDP/Host"]),
        Protocol::Ssh => entry.get(&["Terminal/Host", "Host", "Url"]),
        Protocol::Vnc => entry.get(&["VNC/Host", "Host", "Url"]),
    }
    .unwrap_or("");
    let (host, port) = split_host_port(address);
    let name = entry.get(&["Name"]).unwrap_or("");
    let mut draft = builder.draft(protocol, folder, name, host)?;
    let port = port.or_else(|| match protocol {
        Protocol::Rdp => entry.get(&["RDP/Port", "Port", "HostPort"]),
        Protocol::Ssh => entry.get(&["Terminal/HostPort", "Terminal/Port", "HostPort", "Port"]),
        Protocol::Vnc => entry.get(&["VNC/Port", "Port", "HostPort"]),
    });
    if let Some(port) = port {
        draft.set_port_text(port)?;
    }
    let user = entry
        .get(&[
            "Username",
            "RDP/UserName",
            "Terminal/Username",
            "VNC/Username",
        ])
        .or_else(|| credential.and_then(|c| c.get(&["Credentials/UserName"])));
    if let Some(user) = user {
        draft.set_user(user);
    }
    if let Some(text) = entry.get(&["Description"]) {
        draft.set_notes(text);
    }
    let domain = entry
        .get(&["Domain", "RDP/Domain"])
        .or_else(|| credential.and_then(|c| c.get(&["Credentials/Domain"])));
    if let Some(domain) = domain
        && protocol == Protocol::Rdp
    {
        let domain = draft.typed(Field::RdpDomain, domain, Domain::new);
        if let Settings::Rdp(rdp) = &mut draft.settings {
            rdp.domain = domain;
        }
    }
    let user = draft.user.clone();
    let kind_of = || SecretKind::Password { user: user.clone() };
    if let Some(password) = entry.get(&["Password"]) {
        builder.file_note(FileNote::PasswordsInClearText);
        draft.secret(
            kind_of(),
            RawSecret::new(password),
            CredentialRole::SignIn,
            None,
        );
    } else if let Some(credential) = credential {
        if let Some(password) = credential.get(&["Credentials/Password"]) {
            builder.file_note(FileNote::PasswordsInClearText);
            draft.secret(
                kind_of(),
                RawSecret::new(password),
                CredentialRole::SignIn,
                credential.get(&["Name"]),
            );
        } else if credential.has_leaf("SafePassword") {
            draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::Undocumented);
        }
    }
    if entry.has_leaf("SafePassword") {
        draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::Undocumented);
    }
    for (path, _) in &entry.fields {
        let leaf = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        let top = path.split('/').next().unwrap_or(path).to_ascii_lowercase();
        let read = [
            "description",
            "url",
            "host",
            "port",
            "hostport",
            "username",
            "domain",
            "password",
            "safepassword",
            "credentialconnectionid",
        ];
        if read.contains(&leaf.as_str())
            || (BOOKKEEPING.contains(&top.as_str()) && !path.contains('/'))
        {
            continue;
        }
        if top == "metainformation" {
            continue;
        }
        let reason = if [
            "alternateshell",
            "shellworkingdirectory",
            "remoteapplicationprogram",
            "afterconnectmacro",
            "beforeconnectmacro",
        ]
        .contains(&leaf.as_str())
        {
            NotCarriedReason::Command
        } else {
            NotCarriedReason::Unknown
        };
        if entry.get(&[path.as_str()]).is_some() {
            draft.not_carried(path, reason);
        }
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
    use crate::Note;

    #[test]
    fn an_xml_export_is_read() {
        let text = "<?xml version=\"1.0\"?>\n<ArrayOfConnection>\
            <Connection><ConnectionType>Group</ConnectionType><Group>Site\\Servers</Group>\
              <Name>Servers</Name><Description>All servers</Description></Connection>\
            <Connection><ConnectionType>RDPConfigured</ConnectionType><Group>Site\\Servers</Group>\
              <ID>11111111-0000-0000-0000-000000000010</ID><Name>Files</Name>\
              <Url>files.example.com:3390</Url><Domain>EXAMPLE</Domain>\
              <AlternateShell>cmd.exe</AlternateShell><Stamp>x</Stamp>\
              <RDP><UserName>alice</UserName><NetworkLevelAuthentication>false</NetworkLevelAuthentication></RDP>\
            </Connection>\
            <Connection><ConnectionType>SSHShell</ConnectionType><Name>Web</Name>\
              <Terminal><Host>192.0.2.21</Host><HostPort>2222</HostPort></Terminal>\
              <UserName>alice</UserName><Password>clear text</Password></Connection>\
            <Connection><ConnectionType>SSHShell</ConnectionType><Name>Locked</Name>\
              <Terminal><Host>192.0.2.22</Host><SafePassword>AAAA</SafePassword></Terminal></Connection>\
            <Connection><ConnectionType>WebBrowser</ConnectionType><Name>Site</Name><Url>https://example.com</Url></Connection>\
            </ArrayOfConnection>";
        let import = import(text.as_bytes()).unwrap();
        assert_eq!(import.folders.len(), 2);
        assert_eq!(
            import.folders[1].folder.notes.as_ref().unwrap().as_str(),
            "All servers"
        );
        let [files, web, locked] = &import.connections[..] else {
            panic!("{:?}", import.connections)
        };
        assert_eq!(files.folder, Some(1));
        assert_eq!(files.connection.port, Some(Port::new(3390).unwrap()));
        assert_eq!(files.connection.user.as_ref().unwrap().as_str(), "alice");
        assert!(files.notes.contains(&Note::NotCarried {
            setting: Label::new("AlternateShell"),
            reason: NotCarriedReason::Command
        }));
        assert!(files.notes.contains(&Note::NotCarried {
            setting: Label::new("RDP/NetworkLevelAuthentication"),
            reason: NotCarriedReason::Unknown
        }));
        assert_eq!(web.connection.host, Host::parse("192.0.2.21").unwrap());
        assert_eq!(web.connection.port, Some(Port::new(2222).unwrap()));
        assert_eq!(import.secrets[0].value.expose_secret(), "clear text");
        assert!(import.file_notes.contains(&FileNote::PasswordsInClearText));
        assert!(locked.notes.contains(&Note::CredentialNotImported {
            role: CredentialRole::SignIn,
            problem: CredentialProblem::Undocumented
        }));
        assert!(matches!(
            import.skipped[0].reason,
            SkipReason::UnsupportedProtocol { .. }
        ));
    }

    #[test]
    fn the_documented_json_form_is_read() {
        let text = r#"{ "Connections": [
            { "Url": "server.example.com", "ConnectionType": "RDPConfigured",
              "CredentialConnectionID": "D2FE9656-d3dd-4511-813e-b9bc4ab341c1",
              "Description": "Description of this RDP entry", "Name": "Server XYZ",
              "OpenEmbedded": true, "MetaInformation": { "SerialNumber": "AV123" }, "RDP": {} },
            { "ConnectionType": "Credential", "ID": "d2fe9656-d3dd-4511-813e-b9bc4ab341c1",
              "Name": "Bob", "Credentials": { "Domain": "EXAMPLE", "Password": "pw!", "UserName": "bob" } },
            { "Host": "192.0.2.30", "Name": "No type is RDP" }
        ] }"#;
        let import = import(text.as_bytes()).unwrap();
        let [server, default] = &import.connections[..] else {
            panic!("{:?}", import.connections)
        };
        assert_eq!(server.connection.user.as_ref().unwrap().as_str(), "bob");
        let Settings::Rdp(rdp) = &server.connection.settings else {
            panic!()
        };
        assert_eq!(rdp.domain.as_ref().unwrap().as_str(), "EXAMPLE");
        assert_eq!(import.secrets[0].suggested_name.as_str(), "Bob");
        assert_eq!(import.secrets[0].value.expose_secret(), "pw!");
        assert!(server.notes.is_empty(), "{:?}", server.notes);
        assert_eq!(default.connection.protocol(), Protocol::Rdp);
    }

    #[test]
    fn encrypted_and_foreign_files_are_refused() {
        assert_eq!(
            import(b"AAAAQkFTRTY0").unwrap_err(),
            ImportError::RdmEncrypted
        );
        assert_eq!(
            import(b"<RDMExport><Data>AAAA</Data></RDMExport>").unwrap_err(),
            ImportError::RdmEncrypted
        );
        assert_eq!(
            import(b"{\"Other\": []}").unwrap_err(),
            ImportError::RdmEncrypted
        );
        assert_eq!(
            import(b"{\"Connections\": [").unwrap_err(),
            ImportError::Json {
                line: 1,
                column: 17
            }
        );
        let deep = "[".repeat(200);
        assert!(matches!(
            import(format!("{{\"Connections\": {deep}").as_bytes()).unwrap_err(),
            ImportError::Json { .. }
        ));
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = import(&bytes);
        }

        #[test]
        fn json_entries_are_read(entries in proptest::collection::vec(
            ("(RDPConfigured|SSHShell|VNC|Group|Credential|x)", "[a-z0-9.:\\\\ -]{0,12}", "[a-z0-9.:-]{0,12}"), 0..8)) {
            let list: Vec<String> = entries
                .iter()
                .map(|(t, g, h)| {
                    let g = g.replace('\\', "\\\\");
                    format!("{{\"ConnectionType\":\"{t}\",\"Group\":\"{g}\",\"Url\":\"{h}\",\"Name\":\"n\"}}")
                })
                .collect();
            let text = format!("{{\"Connections\":[{}]}}", list.join(","));
            let import = import(text.as_bytes()).unwrap();
            prop_assert_eq!(import.check(), Ok(()));
        }
    }
}
