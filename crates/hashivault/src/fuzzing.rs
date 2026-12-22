//! Entry points for the fuzz target in `fuzz/` (feature `fuzzing`, which the product never
//! enables): every parser of a server's answer, with the product's bounds. Nothing here opens a
//! connection or relaxes a check.

use std::time::{Duration, Instant, SystemTime};

use crate::error::Error;
use crate::oidc::{RedirectUri, check_auth_url};
use crate::ssh::{Extensions, SignRequest, decode_certificate, parse_ca_key, parse_signed};
use crate::text::must_escape;

/// Panics if `text`, which a parser returned to be shown, still holds a character that must be
/// escaped.
fn assert_escaped(text: &str) {
    assert!(
        !text.chars().any(must_escape),
        "an unescaped character in server text"
    );
}

/// A word the fuzzer is given in its dictionary. Wherever it sits in an answer (a secret's
/// value, a token, a field of the wrong type), no error may carry it, except Vault's own error
/// messages, which are shown on purpose (bounded and escaped).
pub const MARKER: &str = "Zq7Kx9WvMarker";

/// Runs every answer parser on `body` with `status`, and the text parsers on it as text.
///
/// # Panics
/// When an error other than Vault's own messages carries [`MARKER`], or when Vault's messages or
/// a name or value returned to be shown (field names, custom metadata, listings, a
/// certificate's key id, principals, extensions and options) still hold a control or
/// direction-changing character: all are bugs.
pub fn parse_answers(status: u16, body: &[u8], key: &my_cm_hostkeys::PublicKey) {
    let now = Instant::now();
    let check = |error: Error| {
        if let Error::Server { messages, .. } = &error {
            for message in messages.messages() {
                assert_escaped(message);
            }
            return;
        }
        let shown = format!("{error} {error:?}");
        assert!(
            !shown.contains(MARKER),
            "an error quoted the answer: {shown}"
        );
    };
    match crate::kv::parse_read(status, body) {
        Ok(secret) => {
            secret.fields.keys().for_each(|name| assert_escaped(name));
            for (name, value) in &secret.version.custom_metadata {
                assert_escaped(name);
                assert_escaped(value);
            }
        }
        Err(error) => check(error),
    }
    match crate::kv::parse_metadata(status, body) {
        Ok(metadata) => {
            for (name, value) in &metadata.custom_metadata {
                assert_escaped(name);
                assert_escaped(value);
            }
        }
        Err(error) => check(error),
    }
    match crate::kv::parse_list(status, body) {
        Ok(entries) => {
            for entry in &entries {
                let (crate::kv::KvEntry::Secret(name) | crate::kv::KvEntry::Folder(name)) = entry;
                assert_escaped(name);
            }
        }
        Err(error) => check(error),
    }
    if let Err(error) = crate::auth::parse_auth(status, body, now) {
        check(error);
    }
    if let Err(error) = crate::auth::parse_lookup(status, body, now) {
        check(error);
    }
    let request = SignRequest {
        public_key: key.clone(),
        valid_principals: vec!["user".into()],
        ttl: Some(Duration::from_secs(300)),
        extensions: Extensions::RoleDefault {
            accepted: ["permit-pty".to_owned()].into(),
        },
    };
    if let Err(error) = parse_signed(status, body, &request, None, SystemTime::now()) {
        check(error);
    }
    if let Err(error) = parse_ca_key(status, body) {
        check(error);
    }
    if let Ok(text) = std::str::from_utf8(body) {
        if let Ok(certificate) = decode_certificate(text) {
            assert_escaped(certificate.key_id());
            for (name, value) in certificate
                .extensions()
                .iter()
                .chain(certificate.critical_options())
            {
                assert_escaped(name);
                assert_escaped(value);
            }
        }
        let _ = check_auth_url(text, &RedirectUri::default());
        if let Some(decoded) = crate::percent::decode_component(text) {
            assert!(decoded.len() <= text.len());
        }
        let _ = crate::address::VaultAddress::parse(text);
        let _ = crate::address::SecretPath::parse(text);
    }
    let _ = crate::json::check_depth(body, crate::json::MAX_JSON_DEPTH);
}
