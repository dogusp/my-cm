//! The KV version 2 secrets engine: read a secret (a version of it), its metadata, and list a
//! folder for the credential picker.
//!
//! API: `GET /v1/<mount>/data/<path>?version=N`, `GET /v1/<mount>/metadata/<path>` and
//! `GET /v1/<mount>/metadata/<path>?list=true`.

use std::collections::BTreeMap;
use std::fmt;

use http::Method;
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::address::{ApiPath, MountPath, SecretPath};
use crate::client::Client;
use crate::error::Error;
use crate::json;
use crate::secret::{SecretText, VaultToken};
use crate::transport::Call;

/// The most fields kept from one secret.
pub const MAX_FIELDS: usize = 4096;
/// The longest field name, in bytes.
pub const MAX_FIELD_NAME: usize = 1024;
/// The most names kept from one listing.
pub const MAX_LIST_ENTRIES: usize = 100_000;
/// The most entries of custom metadata kept (Vault allows 64).
pub const MAX_CUSTOM_METADATA: usize = 256;
/// The most versions kept from a secret's metadata.
pub const MAX_VERSIONS: usize = 10_000;

/// One field's value. Strings are the usual case (`password`, `private_key`); any other JSON
/// value is kept as its JSON text.
pub enum SecretValue {
    /// A JSON string, unescaped.
    Text(SecretText),
    /// A number, `true`, `false`, `null`, an array or an object: its raw JSON text exactly as
    /// the server sent it (whitespace and escapes included, not re-encoded).
    Json(SecretText),
}

impl SecretValue {
    /// The text: a string's own text, or the JSON of another value.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        match self {
            Self::Text(text) | Self::Json(text) => text.expose_secret(),
        }
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text([redacted])"),
            Self::Json(_) => f.write_str("Json([redacted])"),
        }
    }
}

/// A version of a KV secret: its fields and the version's metadata.
#[derive(Debug)]
pub struct KvSecret {
    /// The fields by name. Names are not secret (they say what a value is); values are. A name
    /// holding a control, line-separator or direction-changing character has it written as a
    /// `\u{…}` escape, so names are safe to show as they are.
    pub fields: BTreeMap<String, SecretValue>,
    /// The version read.
    pub version: VersionMetadata,
}

/// What Vault says about one version.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VersionMetadata {
    /// The version number (from 1).
    pub version: u64,
    /// When it was written (RFC 3339, as Vault wrote it).
    pub created_time: String,
    /// When it was deleted, empty if it was not.
    pub deletion_time: String,
    /// Whether it was destroyed.
    pub destroyed: bool,
    /// The secret's custom metadata (KV version 2 returns it with every read), keys and values
    /// escaped as the fields' names are.
    pub custom_metadata: BTreeMap<String, String>,
}

/// What Vault says about a secret and all its versions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KvMetadata {
    /// The newest version.
    pub current_version: u64,
    /// The oldest version still kept.
    pub oldest_version: u64,
    /// How many versions are kept (0: the mount's setting).
    pub max_versions: u64,
    /// When the secret was created.
    pub created_time: String,
    /// When it was last written.
    pub updated_time: String,
    /// The custom metadata, keys and values escaped as [`KvSecret::fields`]' names are.
    pub custom_metadata: BTreeMap<String, String>,
    /// Every version Vault still knows, by number.
    pub versions: BTreeMap<u64, VersionMetadata>,
}

/// One name in a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvEntry {
    /// A secret.
    Secret(String),
    /// A folder (its name ended in `/`, which is removed).
    Folder(String),
}

impl Client {
    /// Reads a KV version 2 secret: the newest version, or `version`.
    ///
    /// # Errors
    /// [`Error::VersionDeleted`] or [`Error::VersionDestroyed`] for such a version;
    /// [`Error::Server`] with [`crate::ServerErrorKind::NotFound`] when there is no secret;
    /// connection, limit and parse errors.
    pub async fn kv_read(
        &mut self,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
        version: Option<u64>,
    ) -> Result<KvSecret, Error> {
        if path.is_root() {
            return Err(Error::Address(crate::address::AddressError::Segment));
        }
        let version_text = version.map(|v| v.to_string());
        let mut api = self.api_path(mount, "data", path);
        if let Some(version) = &version_text {
            api = api.with_query([("version", version.as_str())]);
        }
        let answer = self
            .send(Call {
                method: Method::GET,
                path: api,
                token: Some(token),
                body: None,
            })
            .await?;
        parse_read(answer.status, &answer.body)
    }

    /// Reads a KV version 2 secret's metadata: its versions and custom metadata.
    ///
    /// # Errors
    /// As [`Client::kv_read`].
    pub async fn kv_metadata(
        &mut self,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
    ) -> Result<KvMetadata, Error> {
        if path.is_root() {
            return Err(Error::Address(crate::address::AddressError::Segment));
        }
        let api = self.api_path(mount, "metadata", path);
        let answer = self
            .send(Call {
                method: Method::GET,
                path: api,
                token: Some(token),
                body: None,
            })
            .await?;
        parse_metadata(answer.status, &answer.body)
    }

    /// Lists the secrets and folders at `path` (the mount's top when `path` is empty). An empty
    /// or missing folder is an empty list, as Vault answers both with 404.
    ///
    /// # Errors
    /// Connection, limit, permission and parse errors.
    pub async fn kv_list(
        &mut self,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
    ) -> Result<Vec<KvEntry>, Error> {
        let api = self
            .api_path(mount, "metadata", path)
            .with_query([("list", "true")]);
        let answer = self
            .send(Call {
                method: Method::GET,
                path: api,
                token: Some(token),
                body: None,
            })
            .await?;
        parse_list(answer.status, &answer.body)
    }

    fn api_path(&self, mount: &MountPath, kind: &str, path: &SecretPath) -> ApiPath {
        ApiPath::new(
            self.address(),
            mount
                .segments()
                .iter()
                .map(String::as_str)
                .chain([kind])
                .chain(path.segments().iter().map(String::as_str)),
        )
    }
}

#[derive(Deserialize)]
struct ReadBody<'a> {
    #[serde(default, borrow)]
    data: Option<ReadData<'a>>,
}

#[derive(Deserialize)]
struct ReadData<'a> {
    #[serde(default, borrow)]
    data: Option<BTreeMap<String, &'a RawValue>>,
    #[serde(default)]
    metadata: Option<RawVersion>,
}

#[derive(Deserialize, Default)]
struct RawVersion {
    #[serde(default)]
    version: u64,
    #[serde(default)]
    created_time: Option<String>,
    #[serde(default)]
    deletion_time: Option<String>,
    #[serde(default)]
    destroyed: bool,
    #[serde(default)]
    custom_metadata: Option<BTreeMap<String, Option<String>>>,
}

impl RawVersion {
    fn into_metadata(self) -> Result<VersionMetadata, Error> {
        Ok(VersionMetadata {
            version: self.version,
            created_time: timestamp(self.created_time)?,
            deletion_time: timestamp(self.deletion_time)?,
            destroyed: self.destroyed,
            custom_metadata: custom_metadata(self.custom_metadata)?,
        })
    }
}

const READ: &str = "a KV read";
const METADATA: &str = "a KV metadata read";
const LIST: &str = "a KV listing";

/// Parses the answer to a KV read.
pub(crate) fn parse_read(status: u16, body: &[u8]) -> Result<KvSecret, Error> {
    if status == 404 {
        // A deleted or destroyed version is a 404 that still carries the version's metadata.
        if let Ok(ReadBody {
            data:
                Some(ReadData {
                    metadata: Some(metadata),
                    ..
                }),
        }) = json::parse::<ReadBody<'_>>(body, READ)
        {
            if metadata.destroyed {
                return Err(Error::VersionDestroyed);
            }
            if metadata
                .deletion_time
                .as_deref()
                .is_some_and(|time| !time.is_empty())
            {
                return Err(Error::VersionDeleted);
            }
        }
    }
    crate::client::check_status(status, body)?;
    let parsed: ReadBody<'_> = json::parse(body, READ).map_err(|e| e.into_error())?;
    let data = parsed.data.ok_or(json::Malformed { what: READ })?;
    let raw_fields = data.data.ok_or(json::Malformed { what: READ })?;
    if raw_fields.len() > MAX_FIELDS {
        return Err(json::Malformed { what: READ }.into());
    }
    let mut fields = BTreeMap::new();
    for (name, raw) in raw_fields {
        if name.len() > MAX_FIELD_NAME {
            return Err(json::Malformed { what: READ }.into());
        }
        let text = raw.get();
        let value = if text.starts_with('"') {
            SecretValue::Text(
                serde_json::from_str::<SecretText>(text)
                    .map_err(|_| json::Malformed { what: READ })?,
            )
        } else {
            SecretValue::Json(SecretText::copy_from(text))
        };
        // Two names that escape to the same text cannot be told apart: refused, not merged.
        if fields.insert(crate::text::escape(&name), value).is_some() {
            return Err(json::Malformed { what: READ }.into());
        }
    }
    let version = data.metadata.unwrap_or_default().into_metadata()?;
    Ok(KvSecret { fields, version })
}

#[derive(Deserialize)]
struct MetadataBody {
    data: Option<RawMetadata>,
}

#[derive(Deserialize)]
struct RawMetadata {
    #[serde(default)]
    current_version: u64,
    #[serde(default)]
    oldest_version: u64,
    #[serde(default)]
    max_versions: u64,
    #[serde(default)]
    created_time: Option<String>,
    #[serde(default)]
    updated_time: Option<String>,
    #[serde(default)]
    custom_metadata: Option<BTreeMap<String, Option<String>>>,
    #[serde(default)]
    versions: Option<BTreeMap<String, RawVersion>>,
}

/// Parses the answer to a KV metadata read.
pub(crate) fn parse_metadata(status: u16, body: &[u8]) -> Result<KvMetadata, Error> {
    crate::client::check_status(status, body)?;
    let parsed: MetadataBody = json::parse(body, METADATA).map_err(|e| e.into_error())?;
    let raw = parsed.data.ok_or(json::Malformed { what: METADATA })?;
    let raw_versions = raw.versions.unwrap_or_default();
    if raw_versions.len() > MAX_VERSIONS {
        return Err(json::Malformed { what: METADATA }.into());
    }
    let mut versions = BTreeMap::new();
    for (number, mut version) in raw_versions {
        let number: u64 = number
            .parse()
            .map_err(|_| json::Malformed { what: METADATA })?;
        version.version = number;
        versions.insert(number, version.into_metadata()?);
    }
    Ok(KvMetadata {
        current_version: raw.current_version,
        oldest_version: raw.oldest_version,
        max_versions: raw.max_versions,
        created_time: timestamp(raw.created_time)?,
        updated_time: timestamp(raw.updated_time)?,
        custom_metadata: custom_metadata(raw.custom_metadata)?,
        versions,
    })
}

#[derive(Deserialize)]
struct ListBody {
    data: Option<ListData>,
}

#[derive(Deserialize)]
struct ListData {
    #[serde(default)]
    keys: Vec<String>,
}

/// Parses the answer to a KV listing.
pub(crate) fn parse_list(status: u16, body: &[u8]) -> Result<Vec<KvEntry>, Error> {
    if status == 404 {
        return Ok(Vec::new());
    }
    crate::client::check_status(status, body)?;
    let parsed: ListBody = json::parse(body, LIST).map_err(|e| e.into_error())?;
    let keys = parsed.data.ok_or(json::Malformed { what: LIST })?.keys;
    if keys.len() > MAX_LIST_ENTRIES {
        return Err(json::Malformed { what: LIST }.into());
    }
    keys.into_iter()
        .map(|key| {
            let (name, folder) = match key.strip_suffix('/') {
                Some(name) => (name.to_owned(), true),
                None => (key, false),
            };
            // A name that is not one path segment could never be read back: refuse the listing
            // rather than offer it.
            crate::address::Name::parse(&name).map_err(|_| json::Malformed { what: LIST })?;
            Ok(if folder {
                KvEntry::Folder(name)
            } else {
                KvEntry::Secret(name)
            })
        })
        .collect()
}

/// A timestamp as Vault writes it (RFC 3339), or empty. Anything else is malformed.
fn timestamp(text: Option<String>) -> Result<String, Error> {
    let text = text.unwrap_or_default();
    let valid = text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.' | b'+' | b'T' | b'Z'));
    if valid {
        Ok(text)
    } else {
        Err(json::Malformed {
            what: "a timestamp",
        }
        .into())
    }
}

fn custom_metadata(
    raw: Option<BTreeMap<String, Option<String>>>,
) -> Result<BTreeMap<String, String>, Error> {
    let raw = raw.unwrap_or_default();
    if raw.len() > MAX_CUSTOM_METADATA
        || raw
            .iter()
            .any(|(key, value)| key.len() > 1024 || value.as_ref().is_some_and(|v| v.len() > 4096))
    {
        return Err(json::Malformed {
            what: "custom metadata",
        }
        .into());
    }
    let mut escaped = BTreeMap::new();
    for (key, value) in raw {
        let value = crate::text::escape(&value.unwrap_or_default());
        if escaped.insert(crate::text::escape(&key), value).is_some() {
            return Err(json::Malformed {
                what: "custom metadata",
            }
            .into());
        }
    }
    Ok(escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ_BODY: &str = r#"{"request_id":"x","lease_id":"","renewable":false,"lease_duration":0,
        "data":{"data":{"password":"s3cr\"et","port":22,"nested":{"a":[1,2]},"none":null},
        "metadata":{"created_time":"2026-12-22T10:00:00.123456Z","custom_metadata":{"owner":"ops","empty":null},
        "deletion_time":"","destroyed":false,"version":3}},"wrap_info":null,"warnings":null,"auth":null}"#;

    #[test]
    fn a_read_keeps_fields_as_secrets() {
        let secret = parse_read(200, READ_BODY.as_bytes()).unwrap();
        assert_eq!(secret.fields.len(), 4);
        assert!(
            matches!(&secret.fields["password"], SecretValue::Text(t) if t.expose_secret() == "s3cr\"et")
        );
        assert!(
            matches!(&secret.fields["port"], SecretValue::Json(t) if t.expose_secret() == "22")
        );
        assert_eq!(secret.fields["nested"].expose_secret(), r#"{"a":[1,2]}"#);
        assert_eq!(secret.fields["none"].expose_secret(), "null");
        assert_eq!(secret.version.version, 3);
        assert_eq!(secret.version.custom_metadata["owner"], "ops");
        assert_eq!(secret.version.custom_metadata["empty"], "");
        let shown = format!("{secret:?}");
        assert!(!shown.contains("s3cr"), "{shown}");
    }

    #[test]
    fn names_and_metadata_from_the_server_are_escaped() {
        let body = r#"{"data":{"data":{"pass\u202eword":"x","plain":"y"},
            "metadata":{"version":1,"custom_metadata":{"own\u001ber":"a\u2028b"}}}}"#;
        let secret = parse_read(200, body.as_bytes()).unwrap();
        let names: Vec<&str> = secret.fields.keys().map(String::as_str).collect();
        assert_eq!(names, ["pass\\u{202e}word", "plain"]);
        assert_eq!(
            secret.version.custom_metadata["own\\u{1b}er"],
            "a\\u{2028}b"
        );
        // A name that escapes to another name's text is refused, not merged.
        let clash = r#"{"data":{"data":{"a\u001b":"x","a\\u{1b}":"y"}}}"#;
        assert!(matches!(
            parse_read(200, clash.as_bytes()),
            Err(Error::Malformed(_))
        ));
        let listing = r#"{"data":{"keys":["ok","bad\u202e"]}}"#;
        assert!(matches!(
            parse_list(200, listing.as_bytes()),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn deleted_and_destroyed_versions() {
        let deleted = r#"{"data":{"data":null,"metadata":{"created_time":"2026-12-22T10:00:00Z","deletion_time":"2026-12-22T11:00:00Z","destroyed":false,"version":2}}}"#;
        assert!(matches!(
            parse_read(404, deleted.as_bytes()),
            Err(Error::VersionDeleted)
        ));
        let destroyed = r#"{"data":{"data":null,"metadata":{"created_time":"2026-12-22T10:00:00Z","deletion_time":"","destroyed":true,"version":2}}}"#;
        assert!(matches!(
            parse_read(404, destroyed.as_bytes()),
            Err(Error::VersionDestroyed)
        ));
        assert!(matches!(
            parse_read(404, br#"{"errors":[]}"#),
            Err(Error::Server { status: 404, .. })
        ));
    }

    #[test]
    fn a_malformed_read_never_quotes_a_secret() {
        let body = r#"{"data":{"data":{"password":"hunter2"},"metadata":{"version":"hunter2"}}}"#;
        let error = parse_read(200, body.as_bytes()).unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
        assert!(!format!("{error:?}").contains("hunter2"));
        assert!(matches!(
            parse_read(200, b"{\"data\":{}}"),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(parse_read(200, b"[]"), Err(Error::Malformed(_))));
        let deep = format!(
            r#"{{"data":{{"data":{{"a":{}{}}}}}}}"#,
            "[".repeat(40),
            "]".repeat(40)
        );
        assert!(matches!(
            parse_read(200, deep.as_bytes()),
            Err(Error::TooDeep)
        ));
    }

    #[test]
    fn metadata_parses() {
        let body = r#"{"data":{"cas_required":false,"created_time":"2026-12-20T10:00:00Z","current_version":3,
            "custom_metadata":null,"delete_version_after":"0s","max_versions":0,"oldest_version":1,
            "updated_time":"2026-12-22T10:00:00Z","versions":{"1":{"created_time":"2026-12-20T10:00:00Z","deletion_time":"","destroyed":false},
            "2":{"created_time":"2026-12-21T10:00:00Z","deletion_time":"2026-12-21T11:00:00Z","destroyed":false},
            "3":{"created_time":"2026-12-22T10:00:00Z","deletion_time":"","destroyed":true}}}}"#;
        let metadata = parse_metadata(200, body.as_bytes()).unwrap();
        assert_eq!(metadata.current_version, 3);
        assert_eq!(metadata.versions.len(), 3);
        assert_eq!(metadata.versions[&2].version, 2);
        assert!(metadata.versions[&3].destroyed);
        assert!(parse_metadata(200, br#"{"data":{"versions":{"x":{}}}}"#).is_err());
        assert!(parse_metadata(200, br#"{"data":{"created_time":"<script>"}}"#).is_err());
    }

    #[test]
    fn listings() {
        let body = r#"{"data":{"keys":["db","team/","with space"]}}"#;
        assert_eq!(
            parse_list(200, body.as_bytes()).unwrap(),
            vec![
                KvEntry::Secret("db".into()),
                KvEntry::Folder("team".into()),
                KvEntry::Secret("with space".into())
            ]
        );
        assert!(parse_list(404, br#"{"errors":[]}"#).unwrap().is_empty());
        assert!(parse_list(200, br#"{"data":{"keys":["../x"]}}"#).is_err());
        assert!(parse_list(200, br#"{"data":{"keys":["a/b"]}}"#).is_err());
        assert!(matches!(
            parse_list(403, br#"{"errors":["permission denied"]}"#),
            Err(Error::Server { status: 403, .. })
        ));
    }

    proptest::proptest! {
        #[test]
        fn any_string_fields_round_trip(
            fields in proptest::collection::btree_map(".{1,40}", ".{0,200}", 0..20),
            version in 1u64..1_000_000,
        ) {
            let body = serde_json::json!({"data": {"data": fields, "metadata": {
                "version": version, "created_time": "2026-12-22T10:00:00Z",
                "deletion_time": "", "destroyed": false}}});
            let escaped: std::collections::BTreeSet<String> =
                fields.keys().map(|name| crate::text::escape(name)).collect();
            let result = parse_read(200, &serde_json::to_vec(&body).unwrap());
            if escaped.len() < fields.len() {
                // Two names that escape alike are refused, never merged.
                proptest::prop_assert!(matches!(result, Err(Error::Malformed(_))));
                return Ok(());
            }
            let secret = result.unwrap();
            proptest::prop_assert_eq!(secret.version.version, version);
            proptest::prop_assert_eq!(secret.fields.len(), fields.len());
            for (name, value) in &fields {
                let shown = crate::text::escape(name);
                proptest::prop_assert!(!shown.chars().any(crate::text::must_escape));
                proptest::prop_assert!(
                    matches!(&secret.fields[&shown], SecretValue::Text(text) if text.expose_secret() == value)
                );
            }
        }

        #[test]
        fn parsers_never_panic(status in 100u16..600, body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300)) {
            let _ = parse_read(status, &body);
            let _ = parse_metadata(status, &body);
            let _ = parse_list(status, &body);
        }
    }
}
