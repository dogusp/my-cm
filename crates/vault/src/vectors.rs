//! The test vectors of docs/VAULT-FORMAT.md (`crates/vault/tests/vectors/`), checked against
//! this crate. The vectors were computed by `check.mjs`, an independent implementation; here the
//! crate rebuilds every intermediate value and the whole file from the same inputs, and opens
//! the file with the password and the keyring key.
//!
//! The vectors use tiny Argon2id parameters, marked `test_parameters`. They are accepted only
//! through [`Policy::TestVectors`], which exists only in this crate's tests; the last check of
//! each vector is that the product's reader refuses the file.
//!
//! The negative vectors (`v1-negative.json`) are files that must be refused, each with its
//! reason; `check.mjs` built them and its own reader refuses each for the same reason.

use serde_json::Value;

use crate::contents::{self, Contents, Entry, EntryId, Secret};
use crate::crypto;
use crate::error::{Damage, VaultError};
use crate::format::{self, Header, KeyringSlot, PasswordSlot, VaultId};
use crate::kdf::{self, KdfParams, Policy};
use crate::secret::{Key32, KeyringKey, SecretBytes};
use crate::vault::{Unlock, unlock_bytes};
use secrecy::SecretString;

const VECTORS: [(&str, &str); 3] = [
    ("v1-empty", include_str!("../tests/vectors/v1-empty.json")),
    (
        "v1-password-only",
        include_str!("../tests/vectors/v1-password-only.json"),
    ),
    (
        "v1-password-and-keyring",
        include_str!("../tests/vectors/v1-password-and-keyring.json"),
    ),
];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value.as_str().unwrap()).try_into().unwrap()
}

fn key(value: &Value) -> Key32 {
    let mut key = Key32::zeroed();
    key.expose_mut().copy_from_slice(&array::<32>(value));
    key
}

/// A timestamp: a JSON number, or a decimal string where JavaScript would lose precision.
fn time(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        .unwrap()
}

fn text(value: &Value, field: &str) -> Option<String> {
    value.get(field).map(|v| v.as_str().unwrap().to_owned())
}

fn bytes(value: &Value, field: &str) -> Option<SecretBytes> {
    value
        .get(field)
        .map(|v| SecretBytes::copy_from(&unhex(v.as_str().unwrap())))
}

fn secret(value: &Value) -> Secret {
    let user = text(value, "user");
    match value["kind"].as_str().unwrap() {
        "password" => Secret::Password {
            user,
            password: bytes(value, "password_hex").unwrap(),
        },
        "ssh_key" => Secret::SshKey {
            user,
            private_key: bytes(value, "private_key_hex").unwrap(),
            passphrase: bytes(value, "passphrase_hex"),
            public_key: text(value, "public_key"),
            certificate: text(value, "certificate"),
        },
        "key_passphrase" => Secret::KeyPassphrase {
            user,
            key_file: text(value, "key_file"),
            passphrase: bytes(value, "passphrase_hex").unwrap(),
        },
        "token" => Secret::Token {
            user,
            token: bytes(value, "token_hex").unwrap(),
        },
        other => panic!("unknown kind {other}"),
    }
}

fn contents_of(vector: &Value) -> Contents {
    let mut entries: Vec<Entry> = vector["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry {
            id: EntryId::from_bytes(array(&e["id_hex"])),
            name: e["name"].as_str().unwrap().to_owned(),
            hosts: e["hosts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| h.as_str().unwrap().to_owned())
                .collect(),
            notes: e["notes"].as_str().unwrap().to_owned(),
            secret: secret(&e["secret"]),
            created: time(&e["created"]),
            modified: time(&e["modified"]),
        })
        .collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Contents { entries }
}

fn check(name: &str, json: &str) {
    let v: Value = serde_json::from_str(json).unwrap();
    assert_eq!(v["test_parameters"], Value::Bool(true), "{name}");
    let expected = &v["expected"];
    let kdf_json = &v["kdf"];
    assert_eq!(kdf_json["argon2_version"], 19, "{name}");
    let params = KdfParams::unchecked(
        u32::try_from(kdf_json["memory_kib"].as_u64().unwrap()).unwrap(),
        u32::try_from(kdf_json["passes"].as_u64().unwrap()).unwrap(),
        u32::try_from(kdf_json["lanes"].as_u64().unwrap()).unwrap(),
    );
    params.check(Policy::TestVectors).unwrap();
    assert!(params.check(Policy::Production).is_err(), "{name}");

    let password = v["password"].as_str().unwrap();
    let salt = array::<16>(&v["salt_hex"]);
    let kek = kdf::derive_kek(password.as_bytes(), &salt, &params).unwrap();
    assert_eq!(
        hex(kek.expose()),
        expected["password_kek_hex"].as_str().unwrap(),
        "{name}: password KEK"
    );

    let vault_key = key(&v["vault_key_hex"]);
    let keyring_key = v["keyring_key_hex"]
        .as_str()
        .map(|k| KeyringKey::from_bytes(&unhex(k)).unwrap());
    let mut header = Header {
        vault_id: VaultId(array(&v["vault_id_hex"])),
        generation: v["generation"].as_u64().unwrap(),
        password: PasswordSlot {
            params,
            salt,
            nonce: array(&v["password_slot_nonce_hex"]),
            wrapped: [0; crypto::WRAPPED_LEN],
        },
        keyring: keyring_key.as_ref().map(|_| KeyringSlot {
            nonce: array(&v["keyring_slot_nonce_hex"]),
            wrapped: [0; crypto::WRAPPED_LEN],
        }),
    };
    let password_aad = header.password_aad();
    assert_eq!(
        hex(&password_aad),
        expected["password_slot_aad_hex"].as_str().unwrap(),
        "{name}: password slot AAD"
    );
    header.password.wrapped =
        crypto::wrap_key(&kek, &header.password.nonce, &password_aad, &vault_key).unwrap();
    if let Some(keyring_key) = &keyring_key {
        let aad = header.keyring_aad();
        assert_eq!(
            hex(&aad),
            expected["keyring_slot_aad_hex"].as_str().unwrap(),
            "{name}: keyring slot AAD"
        );
        let slot = header.keyring.as_mut().unwrap();
        slot.wrapped = crypto::wrap_key(keyring_key.key(), &slot.nonce, &aad, &vault_key).unwrap();
    }

    let contents = contents_of(&v);
    let mut plaintext = contents::encode(&contents).unwrap();
    assert_eq!(
        hex(plaintext.as_slice()),
        expected["contents_cbor_hex"].as_str().unwrap(),
        "{name}: contents CBOR"
    );
    let file = format::encode(
        &header,
        &array(&v["body_nonce_hex"]),
        &vault_key,
        &mut plaintext,
    )
    .unwrap();
    let expected_file = expected["file_hex"].as_str().unwrap();
    assert_eq!(hex(&file), expected_file, "{name}: file");

    // The expected file opens, with the password and with the keyring key, to the inputs.
    let file = unhex(expected_file);
    let password = SecretString::from(password);
    let mut unlocks = vec![Unlock::Password(&password)];
    if let Some(keyring_key) = &keyring_key {
        unlocks.push(Unlock::Keyring(keyring_key));
    }
    for unlock in &unlocks {
        let unlocked = unlock_bytes(&file, unlock, Policy::TestVectors).unwrap();
        assert_eq!(unlocked.vault_key.expose(), vault_key.expose(), "{name}");
        assert_eq!(unlocked.header, header, "{name}");
        crate::contents::tests::assert_same(&unlocked.contents, &contents);
    }
    // And the product refuses it, before any key derivation.
    assert!(
        matches!(
            format::inspect(&file),
            Err(VaultError::KdfParamsRejected { .. })
        ),
        "{name}"
    );
}

#[test]
fn matches_the_vectors() {
    for (name, json) in VECTORS {
        check(name, json);
    }
}

/// The reason a negative vector names for what opening returned.
fn reason<T>(result: &Result<T, VaultError>) -> &'static str {
    match result {
        Ok(_) => "opened",
        Err(VaultError::WrongPassword) => "wrong_password",
        Err(VaultError::UnsupportedVersion { .. }) => "unsupported_version",
        Err(VaultError::KdfParamsRejected { .. }) => "kdf_params_rejected",
        Err(VaultError::Damaged { damage, .. }) => match damage {
            Damage::Missing => "missing",
            Damage::Truncated => "truncated",
            Damage::NotAVault => "not_a_vault",
            Damage::TooLarge => "too_large",
            Damage::ChecksumMismatch => "checksum_mismatch",
            Damage::Malformed(_) => "malformed",
            Damage::AuthenticationFailed => "authentication_failed",
            Damage::InvalidContents(_) => "invalid_contents",
        },
        Err(_) => "other",
    }
}

#[test]
fn refuses_the_negative_vectors_for_their_reasons() {
    let v: Value = serde_json::from_str(include_str!("../tests/vectors/v1-negative.json")).unwrap();
    assert_eq!(v["base"], "v1-password-only.json");
    let base: Value =
        serde_json::from_str(include_str!("../tests/vectors/v1-password-only.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let password = case["password"]
            .as_str()
            .or(base["password"].as_str())
            .unwrap();
        let password = SecretString::from(password);
        let file = unhex(case["file_hex"].as_str().unwrap());
        let result = unlock_bytes(&file, &Unlock::Password(&password), Policy::TestVectors);
        assert_eq!(
            reason(&result),
            case["reason"].as_str().unwrap(),
            "{name}: {:?}",
            result.err()
        );
    }
}
