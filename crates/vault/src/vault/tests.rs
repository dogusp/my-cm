//! The vault's behaviour, end to end on real files in temporary folders.
//!
//! These tests use the tiny Argon2id parameters of [`KdfParams::test`] through
//! [`Policy::TestVectors`] so that hundreds of unlocks stay fast; the real parameters are used in
//! `tests/real_parameters.rs`, and the product's readers refuse the tiny ones (checked below).

use std::collections::{BTreeMap, btree_map};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use proptest::prelude::*;

use super::*;
use crate::contents::tests::assert_same_secret;
use crate::error::IoStep;
use crate::format::MAGIC;
use crate::secret::SecretBytes;

const PARAMS: KdfParams = KdfParams::test(64, 1);
const PASSWORD: &str = "correct horse battery staple";

fn pw(text: &str) -> SecretString {
    SecretString::from(text)
}

fn password(bytes: &[u8]) -> Secret {
    Secret::Password {
        user: None,
        password: SecretBytes::copy_from(bytes),
    }
}

fn create(dir: &Path) -> (PathBuf, Vault) {
    let path = dir.join("vault.mycm");
    let vault = Vault::create_impl(&path, &pw(PASSWORD), PARAMS, Policy::TestVectors).unwrap();
    (path, vault)
}

fn open(path: &Path, text: &str) -> Result<Opened, VaultError> {
    Vault::open_impl(path, &Unlock::Password(&pw(text)), Policy::TestVectors)
}

fn open_key(path: &Path, key: &KeyringKey) -> Result<Opened, VaultError> {
    Vault::open_impl(path, &Unlock::Keyring(key), Policy::TestVectors)
}

/// Opens a vault that must open without recovery.
fn reopen(path: &Path) -> Vault {
    let opened = open(path, PASSWORD).unwrap();
    assert_eq!(opened.recovery, None);
    opened.vault
}

/// The vault's passwords by entry name.
fn passwords(vault: &Vault) -> BTreeMap<String, Vec<u8>> {
    vault
        .entries()
        .map(|entry| match entry.secret() {
            Secret::Password { password, .. } => {
                (entry.name().to_owned(), password.expose_secret().to_vec())
            }
            _ => (entry.name().to_owned(), Vec::new()),
        })
        .collect()
}

fn model(pairs: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
    pairs
        .iter()
        .map(|(n, p)| ((*n).to_owned(), p.as_bytes().to_vec()))
        .collect()
}

fn flip(path: &Path, at: usize) {
    let mut bytes = fs::read(path).unwrap();
    bytes[at] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

/// The keyring key the last save handed over ([`Vault::keyring_update`]), confirmed as stored.
fn stored_keyring_key(vault: &mut Vault) -> KeyringKey {
    let key = match vault.keyring_update() {
        Some(KeyringUpdate::Store(key)) => KeyringKey::from_bytes(key.expose_secret()).unwrap(),
        other => panic!("expected a key to store, got {other:?}"),
    };
    vault.keyring_updated();
    assert!(vault.keyring_update().is_none());
    key
}

fn backup(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".bak");
    PathBuf::from(name)
}

/// Copies every file of `dir` into a new temporary folder: the folder as a crash would leave it.
fn snapshot(dir: &Path) -> tempfile::TempDir {
    let copy = tempfile::tempdir().unwrap();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), copy.path().join(entry.file_name())).unwrap();
        }
    }
    copy
}

// ----- Creating, opening, entries -----

#[test]
fn create_and_reopen_every_kind() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    assert!(!vault.is_dirty());
    assert_eq!(vault.generation(), 1);
    assert_eq!(vault.entries().len(), 0);

    let sample = crate::contents::tests::sample();
    for entry in &sample.entries {
        let secret = match entry.secret() {
            Secret::Password { user, password } => Secret::Password {
                user: user.clone(),
                password: SecretBytes::copy_from(password.expose_secret()),
            },
            Secret::SshKey {
                user,
                private_key,
                passphrase,
                public_key,
                certificate,
            } => Secret::SshKey {
                user: user.clone(),
                private_key: SecretBytes::copy_from(private_key.expose_secret()),
                passphrase: passphrase
                    .as_ref()
                    .map(|p| SecretBytes::copy_from(p.expose_secret())),
                public_key: public_key.clone(),
                certificate: certificate.clone(),
            },
            Secret::KeyPassphrase {
                user,
                key_file,
                passphrase,
            } => Secret::KeyPassphrase {
                user: user.clone(),
                key_file: key_file.clone(),
                passphrase: SecretBytes::copy_from(passphrase.expose_secret()),
            },
            Secret::Token { user, token } => Secret::Token {
                user: user.clone(),
                token: SecretBytes::copy_from(token.expose_secret()),
            },
        };
        vault.add(entry.name(), secret, entry.notes()).unwrap();
        for host in entry.hosts() {
            vault.approve_host(entry.name(), host).unwrap();
        }
    }
    assert!(vault.is_dirty());
    vault.save().unwrap();
    assert!(!vault.is_dirty());
    assert_eq!(vault.generation(), 2);
    let id = vault.vault_id();
    vault.lock();

    let vault = reopen(&path);
    assert_eq!(vault.vault_id(), id);
    assert_eq!(vault.generation(), 2);
    assert_eq!(vault.entries().len(), sample.entries.len());
    for (got, want) in vault.entries().zip(&sample.entries) {
        assert_eq!(got.name(), want.name());
        assert_eq!(got.notes(), want.notes());
        assert_eq!(got.hosts(), want.hosts());
        assert_eq!(got.kind(), want.kind());
        assert_same_secret(got.secret(), want.secret());
        assert!(got.created() > 0 && got.modified() >= got.created());
    }
}

#[test]
fn passwords_and_absent_vaults() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        open(&dir.path().join("none"), PASSWORD),
        Err(VaultError::NotFound)
    ));
    let (path, vault) = create(dir.path());
    vault.lock();
    assert!(matches!(
        open(&path, "wrong"),
        Err(VaultError::WrongPassword)
    ));
    assert!(matches!(open(&path, ""), Err(VaultError::EmptyPassword)));
    assert!(matches!(
        open_key(&path, &KeyringKey::from_bytes(&[1; 32]).unwrap()),
        Err(VaultError::NoKeyringSlot)
    ));
    // The product refuses the test parameters, whatever the password.
    assert!(matches!(
        Vault::open_with_password(&path, &pw(PASSWORD)),
        Err(VaultError::KdfParamsRejected { .. })
    ));
    assert!(matches!(
        Vault::create(&dir.path().join("other"), &pw(PASSWORD), PARAMS),
        Err(VaultError::KdfParamsRejected { .. })
    ));
    assert!(matches!(
        Vault::create_impl(&dir.path().join("e"), &pw(""), PARAMS, Policy::TestVectors),
        Err(VaultError::EmptyPassword)
    ));
    // Never overwritten.
    assert!(matches!(
        Vault::create_impl(&path, &pw(PASSWORD), PARAMS, Policy::TestVectors),
        Err(VaultError::AlreadyExists)
    ));
    drop(reopen(&path));
}

#[test]
fn a_second_open_is_refused_while_the_first_holds_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = create(dir.path());
    assert!(matches!(open(&path, PASSWORD), Err(VaultError::InUse)));
    vault.lock();
    let vault = reopen(&path);
    assert!(matches!(open(&path, PASSWORD), Err(VaultError::InUse)));
    drop(vault);
    reopen(&path);
}

#[test]
fn entry_operations() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let id = vault.add("b", password(b"pb"), "").unwrap();
    vault.add("a", password(b"pa"), "note").unwrap();
    assert!(matches!(
        vault.add("a", password(b"x"), ""),
        Err(VaultError::Entry(EntryError::DuplicateName))
    ));
    assert!(matches!(
        vault.add(" a", password(b"x"), ""),
        Err(VaultError::Entry(EntryError::InvalidName))
    ));
    assert!(matches!(
        vault.add("c", password(b""), ""),
        Err(VaultError::Entry(EntryError::Empty { .. }))
    ));
    let names: Vec<&str> = vault.entries().map(Entry::name).collect();
    assert_eq!(names, ["a", "b"]);

    vault.rename("b", "c").unwrap();
    assert_eq!(vault.entry("c").unwrap().id(), id);
    assert!(vault.entry("b").is_none());
    assert!(matches!(
        vault.rename("c", "a"),
        Err(VaultError::Entry(EntryError::DuplicateName))
    ));
    assert!(matches!(
        vault.rename("zz", "y"),
        Err(VaultError::Entry(EntryError::NotFound))
    ));
    vault.rename("c", "c").unwrap();

    vault.set_notes("c", "line one\nline two").unwrap();
    vault.replace_secret("c", password(b"new")).unwrap();
    vault.approve_host("c", "web-02.example.test").unwrap();
    vault.approve_host("c", "web-01.example.test").unwrap();
    vault.approve_host("c", "web-01.example.test").unwrap();
    assert_eq!(
        vault.entry("c").unwrap().hosts(),
        ["web-01.example.test", "web-02.example.test"]
    );
    assert!(vault.revoke_host("c", "web-02.example.test").unwrap());
    assert!(!vault.revoke_host("c", "web-02.example.test").unwrap());

    let removed = vault.remove("a").unwrap();
    assert!(vault.entry("a").is_none());
    vault.restore(removed).unwrap();
    assert_eq!(vault.entry("a").unwrap().notes(), "note");
    let removed = vault.remove("a").unwrap();
    vault.add("a", password(b"other"), "").unwrap();
    assert!(matches!(
        vault.restore(removed),
        Err(VaultError::Entry(EntryError::DuplicateName))
    ));

    vault.save().unwrap();
    drop(vault);
    let vault = reopen(&path);
    assert_eq!(passwords(&vault), model(&[("a", "other"), ("c", "new")]));
    let c = vault.entry("c").unwrap();
    assert_eq!(c.notes(), "line one\nline two");
    assert_eq!(c.hosts(), ["web-01.example.test"]);
    assert_eq!(c.id(), id);
}

#[test]
fn saving_without_changes_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    let before = fs::read(&path).unwrap();
    vault.save().unwrap();
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(vault.generation(), 1);
    assert!(!backup(&path).exists());
}

#[test]
fn entry_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut vault) = create(dir.path());
    for i in 0..MAX_ENTRIES {
        vault.add(&format!("e{i:05}"), password(b"p"), "").unwrap();
    }
    assert!(matches!(
        vault.add("one-more", password(b"p"), ""),
        Err(VaultError::Entry(EntryError::TooManyEntries { .. }))
    ));
    // The tracked size equals the real encoding.
    let real = contents::encode(&vault.contents).unwrap().as_slice().len();
    assert_eq!(contents_len(vault.entries_len, vault.entries().len()), real);
}

#[test]
fn a_change_that_does_not_fit_leaves_the_vault_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut vault) = create(dir.path());
    vault.add("a", password(b"short"), "").unwrap();
    vault.save().unwrap();
    // Pretend the other entries already fill the file to within a few bytes of the limit.
    let room = MAX_FILE_BYTES - MAX_OVERHEAD - contents_len(vault.entries_len, 1);
    vault.entries_len += room - 2;
    let modified = vault.entry("a").unwrap().modified();
    assert!(matches!(
        vault.replace_secret("a", password(&[b'x'; 64])),
        Err(VaultError::TooLarge)
    ));
    assert!(matches!(
        vault.set_notes("a", "a longer note than fits"),
        Err(VaultError::TooLarge)
    ));
    assert!(matches!(
        vault.add("b", password(b"p"), ""),
        Err(VaultError::TooLarge)
    ));
    assert!(!vault.is_dirty());
    let a = vault.entry("a").unwrap();
    assert_eq!(a.modified(), modified);
    assert_eq!(a.notes(), "");
    match a.secret() {
        Secret::Password { password, .. } => assert_eq!(password.expose_secret(), b"short"),
        _ => panic!("kind changed"),
    }
    assert_eq!(vault.entries().len(), 1);
}

// ----- Key slots -----

#[test]
fn keyring_slot_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    assert!(!vault.has_keyring_slot());
    vault.add_keyring_slot().unwrap();
    // Not handed over before the save writes it: the vault file on disk has no slot yet.
    assert!(vault.keyring_update().is_none());
    // Adding never replaces a slot: that needs the password.
    assert!(matches!(
        vault.add_keyring_slot(),
        Err(VaultError::KeyringSlotPresent)
    ));
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    let key = stored_keyring_key(&mut vault);
    drop(vault);

    let mut vault = open_key(&path, &key).unwrap().vault;
    assert!(vault.has_keyring_slot());
    assert_eq!(passwords(&vault), model(&[("a", "pa")]));
    assert!(vault.keyring_update().is_none());
    drop(vault);
    assert!(matches!(
        open_key(&path, &KeyringKey::from_bytes(&[9; 32]).unwrap()),
        Err(VaultError::WrongKeyringKey)
    ));

    // Replacing the slot needs the password, and replaces the vault key: the old keyring key
    // stops working everywhere on disk, and opens no copy to the current key.
    vault = reopen(&path);
    let before = vault.vault_key_for_tests();
    assert!(matches!(
        vault.replace_keyring_slot(&pw("wrong")),
        Err(VaultError::WrongPassword)
    ));
    assert!(!vault.is_dirty());
    vault.replace_keyring_slot(&pw(PASSWORD)).unwrap();
    assert_ne!(vault.vault_key_for_tests(), before);
    vault.save().unwrap();
    let new_key = stored_keyring_key(&mut vault);
    let current = vault.vault_key_for_tests();
    drop(vault);
    assert!(matches!(
        open_key(&path, &key),
        Err(VaultError::WrongKeyringKey)
    ));
    assert!(keyring_files_opening_with(dir.path(), &key).is_empty());
    drop(open_key(&path, &new_key).unwrap());
    let bak = backup(&path);
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());
    let opening = keyring_files_opening_with(dir.path(), &new_key);
    assert_eq!(opening.len(), 2, "{opening:?}");
    assert!(opening.iter().all(|(_, k)| *k == current));

    // Removing it needs the password too, and replaces the vault key again.
    let mut vault = reopen(&path);
    assert!(matches!(
        vault.remove_keyring_slot(&pw("wrong")),
        Err(VaultError::WrongPassword)
    ));
    assert!(vault.remove_keyring_slot(&pw(PASSWORD)).unwrap());
    assert!(!vault.remove_keyring_slot(&pw(PASSWORD)).unwrap());
    assert_ne!(vault.vault_key_for_tests(), current);
    assert!(vault.keyring_update().is_none());
    vault.save().unwrap();
    assert!(matches!(
        vault.keyring_update(),
        Some(KeyringUpdate::Delete)
    ));
    vault.keyring_updated();
    drop(vault);
    assert!(matches!(
        open_key(&path, &new_key),
        Err(VaultError::NoKeyringSlot)
    ));
    // The backup no longer has the slot either: no file opens with the removed key.
    assert!(
        !crate::format::parse(&fs::read(&bak).unwrap(), Policy::TestVectors)
            .unwrap()
            .header
            .keyring
            .is_some()
    );
    assert!(keyring_files_opening_with(dir.path(), &new_key).is_empty());

    // With no slot, replacing one adds it.
    let mut vault = reopen(&path);
    vault.replace_keyring_slot(&pw(PASSWORD)).unwrap();
    vault.save().unwrap();
    let third = stored_keyring_key(&mut vault);
    drop(vault);
    drop(open_key(&path, &third).unwrap());
}

/// A new keyring slot's key is handed over once the vault file has the slot: after a save that
/// failed after replacing the vault file too, never after one that failed before.
#[test]
fn a_new_keyring_key_is_handed_over_once_the_vault_file_has_it() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();

    vault.add_keyring_slot().unwrap();
    let full = |at: IoStep| {
        move |step: IoStep| {
            if step == at {
                Err(io::Error::from(io::ErrorKind::StorageFull))
            } else {
                Ok(())
            }
        }
    };
    // Failing before the vault file is replaced: nothing to hand over yet.
    assert!(vault.save_with(&mut full(IoStep::WriteTemp)).is_err());
    assert!(vault.keyring_update().is_none());
    let on_disk = fs::read(&path).unwrap();
    let parsed = crate::format::parse(&on_disk, Policy::TestVectors).unwrap();
    assert!(parsed.header.keyring.is_none());
    // Failing after it (flushing the folder): the file has the slot, so the key is handed over
    // although the save reported an error.
    let mut calls = 0;
    let result = vault.save_with(&mut |step| {
        if step == IoStep::SyncFolder {
            calls += 1;
            if calls == 2 {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
        }
        Ok(())
    });
    assert!(result.is_err());
    assert!(vault.is_dirty());
    let key = match vault.keyring_update() {
        Some(KeyringUpdate::Store(key)) => KeyringKey::from_bytes(key.expose_secret()).unwrap(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        format!("{:?}", vault.keyring_update()),
        "Some(Store([redacted]))"
    );
    // A later save keeps it until the Secret Service has it.
    vault.save().unwrap();
    assert!(matches!(
        vault.keyring_update(),
        Some(KeyringUpdate::Store(_))
    ));
    let again = stored_keyring_key(&mut vault);
    assert_eq!(again.expose_secret(), key.expose_secret());
    vault.add("b", password(b"pb"), "").unwrap();
    vault.save().unwrap();
    assert!(vault.keyring_update().is_none());
    drop(vault);
    assert_eq!(
        passwords(&open_key(&path, &key).unwrap().vault),
        model(&[("a", "pa"), ("b", "pb")])
    );

    // A key replaced again before the first was confirmed: only the newest is handed over.
    let mut vault = reopen(&path);
    vault.rotate_vault_key(&pw(PASSWORD)).unwrap();
    vault.save().unwrap();
    vault.replace_keyring_slot(&pw(PASSWORD)).unwrap();
    vault.save().unwrap();
    let newest = stored_keyring_key(&mut vault);
    drop(vault);
    drop(open_key(&path, &newest).unwrap());
    // A slot removed, added again and removed before a save: only the removal is told.
    let mut vault = reopen(&path);
    assert!(vault.remove_keyring_slot(&pw(PASSWORD)).unwrap());
    vault.add_keyring_slot().unwrap();
    assert!(vault.remove_keyring_slot(&pw(PASSWORD)).unwrap());
    vault.save().unwrap();
    assert!(matches!(
        vault.keyring_update(),
        Some(KeyringUpdate::Delete)
    ));
}

#[test]
fn change_password() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    vault.add("b", password(b"pb"), "").unwrap();
    vault.save().unwrap();
    let key_before = vault.vault_key_for_tests();

    assert!(matches!(
        vault.change_password(&pw("wrong"), &pw("new one"), PARAMS),
        Err(VaultError::WrongPassword)
    ));
    assert!(matches!(
        vault.change_password(&pw(PASSWORD), &pw(""), PARAMS),
        Err(VaultError::EmptyPassword)
    ));
    assert!(!vault.is_dirty());

    let stronger = KdfParams::test(128, 2);
    assert!(vault.password_kdf_params().is_weaker_than(&stronger));
    vault
        .change_password(&pw(PASSWORD), &pw("new one"), stronger)
        .unwrap();
    assert!(
        vault.keyring_update().is_none(),
        "no keyring slot, no keyring key"
    );
    assert_ne!(
        vault.vault_key_for_tests(),
        key_before,
        "the vault key is replaced"
    );
    vault.save().unwrap();
    drop(vault);

    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::WrongPassword)
    ));
    let vault = open(&path, "new one").unwrap().vault;
    assert_eq!(vault.password_kdf_params(), stronger);
    assert_eq!(passwords(&vault), model(&[("a", "pa"), ("b", "pb")]));
    drop(vault);
    // No copy on disk opens with the old password any more.
    let bak = backup(&path);
    fs::rename(&bak, &path).unwrap();
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::WrongPassword)
    ));
    drop(open(&path, "new one").unwrap());

    // Lowering the parameters is refused unless asked for explicitly.
    let mut vault = open(&path, "new one").unwrap().vault;
    for weaker in [KdfParams::test(64, 2), KdfParams::test(128, 1), PARAMS] {
        assert!(matches!(
            vault.change_password(&pw("new one"), &pw("new one"), weaker),
            Err(VaultError::WeakerKdfParams)
        ));
    }
    assert!(!vault.is_dirty());
    assert_eq!(vault.password_kdf_params(), stronger);
    vault
        .change_password_with_weaker_params(&pw("new one"), &pw("new one"), PARAMS)
        .unwrap();
    assert_eq!(vault.password_kdf_params(), PARAMS);
    vault.save().unwrap();
    // Equal parameters are not weaker.
    vault
        .change_password(&pw("new one"), &pw("new one"), PARAMS)
        .unwrap();
    vault.save().unwrap();

    // With a keyring slot, the keyring key is replaced as well and handed over after the save.
    vault.add_keyring_slot().unwrap();
    vault.save().unwrap();
    let old_keyring = stored_keyring_key(&mut vault);
    vault
        .change_password(&pw("new one"), &pw("third"), PARAMS)
        .unwrap();
    assert!(vault.keyring_update().is_none());
    vault.save().unwrap();
    let new_keyring = stored_keyring_key(&mut vault);
    drop(vault);
    assert!(matches!(
        open_key(&path, &old_keyring),
        Err(VaultError::WrongKeyringKey)
    ));
    assert_eq!(
        passwords(&open_key(&path, &new_keyring).unwrap().vault),
        model(&[("a", "pa"), ("b", "pb")])
    );
}

/// The vault key a file's password slot gives with `password`, read without the checksum, the
/// version check or the contents: what an attacker holding the file and the password gets.
fn slot_key(bytes: &[u8], password: &str) -> Option<[u8; 32]> {
    let mut bytes = bytes.to_vec();
    if bytes.len() <= crypto::CHECKSUM_LEN {
        return None;
    }
    reseal(&mut bytes);
    let parsed = crate::format::parse(&bytes, Policy::TestVectors).ok()?;
    let slot = &parsed.header.password;
    let kek = kdf::derive_kek(password.as_bytes(), &slot.salt, &slot.params).ok()?;
    let key = crypto::unwrap_key(
        &kek,
        &slot.nonce,
        &parsed.header.password_aad(),
        &slot.wrapped,
    )
    .ok()?;
    Some(*key.expose())
}

/// Every file in `dir` with a password slot that `password` opens, and the key it gives.
fn files_opening_with(dir: &Path, password: &str) -> Vec<(String, [u8; 32])> {
    let mut found = Vec::new();
    for item in fs::read_dir(dir).unwrap() {
        let item = item.unwrap();
        let bytes = fs::read(item.path()).unwrap();
        if let Some(key) = slot_key(&bytes, password) {
            found.push((item.file_name().into_string().unwrap(), key));
        }
    }
    found
}

/// The vault key a file's keyring slot gives with `key`, read as [`slot_key`] reads it.
fn keyring_slot_key(bytes: &[u8], key: &KeyringKey) -> Option<[u8; 32]> {
    let mut bytes = bytes.to_vec();
    if bytes.len() <= crypto::CHECKSUM_LEN {
        return None;
    }
    reseal(&mut bytes);
    let parsed = crate::format::parse(&bytes, Policy::TestVectors).ok()?;
    let slot = parsed.header.keyring.as_ref()?;
    let vault_key = crypto::unwrap_key(
        key.key(),
        &slot.nonce,
        &parsed.header.keyring_aad(),
        &slot.wrapped,
    )
    .ok()?;
    Some(*vault_key.expose())
}

/// Every file in `dir` with a keyring slot that `key` opens, and the vault key it gives.
fn keyring_files_opening_with(dir: &Path, key: &KeyringKey) -> Vec<(String, [u8; 32])> {
    let mut found = Vec::new();
    for item in fs::read_dir(dir).unwrap() {
        let item = item.unwrap();
        if !item.file_type().unwrap().is_file() {
            continue;
        }
        let bytes = fs::read(item.path()).unwrap();
        if let Some(vault_key) = keyring_slot_key(&bytes, key) {
            found.push((item.file_name().into_string().unwrap(), vault_key));
        }
    }
    found
}

#[test]
fn after_a_recovery_and_a_password_change_no_copy_reveals_the_current_key() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"s1"), "").unwrap();
    vault.save().unwrap();
    vault.add("b", password(b"s2"), "").unwrap();
    vault.save().unwrap();
    drop(vault);
    flip(&path, 150);

    let opened = open(&path, PASSWORD).unwrap();
    assert!(opened.recovery.is_some());
    let mut vault = opened.vault;
    assert!(vault.damaged_copies().unwrap().is_empty());
    vault
        .change_password(&pw(PASSWORD), &pw("new one"), PARAMS)
        .unwrap();
    vault.save().unwrap();
    let current = vault.vault_key_for_tests();

    // The damaged file moved aside still opens with the old password, but only to its own,
    // old vault key, which opens nothing written since.
    let old_password = files_opening_with(dir.path(), PASSWORD);
    assert_eq!(old_password.len(), 1, "{old_password:?}");
    assert!(old_password[0].0.starts_with("vault.mycm.damaged-"));
    assert!(old_password.iter().all(|(_, key)| *key != current));
    // And the interface can list and delete it; nothing else is deleted that way.
    let copies = vault.damaged_copies().unwrap();
    assert_eq!(copies.len(), 1);
    assert!(!vault.remove_damaged_copy(&path).unwrap());
    assert!(!vault.remove_damaged_copy(&backup(&path)).unwrap());
    assert!(vault.remove_damaged_copy(&copies[0]).unwrap());
    assert!(vault.damaged_copies().unwrap().is_empty());
    assert!(files_opening_with(dir.path(), PASSWORD).is_empty());
    assert!(path.exists() && backup(&path).exists());
    drop(vault);
    assert_eq!(
        passwords(&open(&path, "new one").unwrap().vault),
        model(&[("a", "s1")])
    );
}

/// The changes that replace a way into the vault, and so the vault key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WayIn {
    Password,
    RotateKey,
    ReplaceKeyring,
    RemoveKeyring,
}

/// A crash at any point of saving a change that replaces a way into the vault (the password,
/// the keyring key, or the vault key itself): after the restart (which opens with the password
/// the vault file has, and finishes what the save left), once the change is on disk neither the
/// old password nor the old keyring key opens any file in the folder to the current vault key.
#[test]
fn a_crash_while_replacing_a_way_in_leaves_no_copy_for_the_old_one() {
    for change in [
        WayIn::Password,
        WayIn::RotateKey,
        WayIn::ReplaceKeyring,
        WayIn::RemoveKeyring,
    ] {
        for recovered in [false, true] {
            crash_while_replacing(change, recovered);
        }
    }
}

fn crash_while_replacing(change: WayIn, recovered: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = prepared(dir.path(), recovered);
    vault.add_keyring_slot().unwrap();
    vault.save().unwrap();
    let old_keyring = stored_keyring_key(&mut vault);
    let old_vault_key = vault.vault_key_for_tests();
    let new_password = match change {
        WayIn::Password => {
            vault
                .change_password(&pw(PASSWORD), &pw("new one"), PARAMS)
                .unwrap();
            "new one"
        }
        WayIn::RotateKey => {
            vault.rotate_vault_key(&pw(PASSWORD)).unwrap();
            PASSWORD
        }
        WayIn::ReplaceKeyring => {
            vault.replace_keyring_slot(&pw(PASSWORD)).unwrap();
            PASSWORD
        }
        WayIn::RemoveKeyring => {
            assert!(vault.remove_keyring_slot(&pw(PASSWORD)).unwrap());
            PASSWORD
        }
    };
    let mut snapshots = Vec::new();
    let mut steps = Vec::new();
    vault
        .save_with(&mut |step| {
            snapshots.push(snapshot(dir.path()));
            steps.push(step);
            Ok(())
        })
        .unwrap();
    snapshots.push(snapshot(dir.path()));
    steps.push(IoStep::SyncFolder);
    let new_keyring = match vault.keyring_update() {
        Some(KeyringUpdate::Store(_)) => Some(stored_keyring_key(&mut vault)),
        Some(KeyringUpdate::Delete) => None,
        None => panic!("{change:?}: the keyring slot changed, the Secret Service must be told"),
    };
    assert_eq!(new_keyring.is_none(), change == WayIn::RemoveKeyring);
    drop(vault);

    let (mut saw_old, mut saw_new) = (false, false);
    for (snapshot, step) in snapshots.iter().zip(&steps) {
        let file = snapshot.path().join(path.file_name().unwrap());
        let why = format!("{change:?}, recovered {recovered}, crash before {step:?}");
        let opened = match open(&file, PASSWORD) {
            Ok(opened) if opened.vault.vault_key_for_tests() == old_vault_key => {
                // The change is not on disk yet: the old ways in are still the ways in.
                saw_old = true;
                assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]), "{why}");
                drop(opened);
                drop(open_key(&file, &old_keyring).unwrap());
                continue;
            }
            Ok(opened) => {
                assert_ne!(change, WayIn::Password, "{why}");
                opened
            }
            Err(VaultError::WrongPassword) if change == WayIn::Password => {
                open(&file, new_password).unwrap()
            }
            Err(error) => panic!("{why}: {error:?}"),
        };
        assert!(opened.retire_error.is_none(), "{why}");
        assert_eq!(passwords(&opened.vault), model(&[("a", "pa")]), "{why}");
        assert!(!opened.vault.is_dirty(), "{why}");
        let current = opened.vault.vault_key_for_tests();
        assert_ne!(current, old_vault_key, "{why}");
        drop(opened);
        saw_new = true;
        let mut old_ways = Vec::new();
        if change == WayIn::Password {
            old_ways.extend(files_opening_with(snapshot.path(), PASSWORD));
        }
        old_ways.extend(keyring_files_opening_with(snapshot.path(), &old_keyring));
        for (name, key) in old_ways {
            assert_ne!(key, current, "{why}: {name}");
            // Only a damaged file moved aside by the recovery may still open: old contents.
            assert!(name.starts_with("vault.mycm.damaged-"), "{why}: {name}");
        }
        match &new_keyring {
            Some(key) => {
                let opened = open_key(&file, key).unwrap();
                assert_eq!(opened.vault.vault_key_for_tests(), current, "{why}");
            }
            None => assert!(
                matches!(
                    open_key(&file, &old_keyring),
                    Err(VaultError::NoKeyringSlot)
                ),
                "{why}"
            ),
        }
        for leftover in ["vault.mycm.tmp", "vault.mycm.bak.tmp"] {
            assert!(!snapshot.path().join(leftover).exists(), "{why}");
        }
    }
    assert!(saw_old && saw_new, "{change:?}, recovered {recovered}");
}

#[test]
fn rotate_vault_key() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add_keyring_slot().unwrap();
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    let old_keyring = stored_keyring_key(&mut vault);
    let before = vault.vault_key_for_tests();
    let old_file = fs::read(&path).unwrap();

    assert!(matches!(
        vault.rotate_vault_key(&pw("wrong")),
        Err(VaultError::WrongPassword)
    ));
    vault.rotate_vault_key(&pw(PASSWORD)).unwrap();
    assert_ne!(vault.vault_key_for_tests(), before);
    vault.save().unwrap();
    let new_keyring = stored_keyring_key(&mut vault);
    drop(vault);

    assert!(matches!(
        open_key(&path, &old_keyring),
        Err(VaultError::WrongKeyringKey)
    ));
    assert_eq!(
        passwords(&open_key(&path, &new_keyring).unwrap().vault),
        model(&[("a", "pa")])
    );
    assert_eq!(passwords(&reopen(&path)), model(&[("a", "pa")]));
    // The old vault key does not open the new contents.
    let new_file = fs::read(&path).unwrap();
    let old = crate::format::parse(&old_file, Policy::TestVectors).unwrap();
    let new = crate::format::parse(&new_file, Policy::TestVectors).unwrap();
    let mut old_key = Key32::zeroed();
    old_key.expose_mut().copy_from_slice(&before);
    let mut body = new.body.to_vec();
    assert!(
        crypto::open(
            &old_key,
            &new.body_nonce,
            new.body_aad,
            &mut body,
            &new.body_tag
        )
        .is_err()
    );
    assert_ne!(old.header.password.wrapped, new.header.password.wrapped);
    assert_eq!(fs::read(backup(&path)).unwrap(), new_file);

    // Without a keyring slot there is no key to hand over.
    let mut vault = reopen(&path);
    assert!(vault.remove_keyring_slot(&pw(PASSWORD)).unwrap());
    vault.save().unwrap();
    vault.keyring_updated();
    vault.rotate_vault_key(&pw(PASSWORD)).unwrap();
    vault.save().unwrap();
    assert!(vault.keyring_update().is_none());
    assert!(!vault.has_keyring_slot());
}

// ----- Damage, tampering, recovery -----

/// A saved vault with entries and both slots, and its bytes.
fn saved_vault(dir: &Path) -> (PathBuf, KeyringKey, Vec<u8>) {
    let (path, mut vault) = create(dir);
    vault.add_keyring_slot().unwrap();
    vault
        .add("alpha", password(b"hunter2-alpha"), "notes")
        .unwrap();
    vault
        .add(
            "beta",
            Secret::Token {
                user: Some("bot".into()),
                token: SecretBytes::copy_from(b"hunter2-token"),
            },
            "",
        )
        .unwrap();
    vault.save().unwrap();
    let key = stored_keyring_key(&mut vault);
    let bytes = vault.on_disk.clone();
    (path, key, bytes)
}

fn reseal(bytes: &mut [u8]) {
    let n = bytes.len() - crypto::CHECKSUM_LEN;
    let sum = crypto::checksum(&bytes[..n]);
    bytes[n..].copy_from_slice(&sum);
}

#[test]
fn secrets_are_not_on_disk_in_the_clear() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _key, bytes) = saved_vault(dir.path());
    for file in [path.clone(), backup(&path)] {
        let on_disk = fs::read(&file).unwrap();
        for needle in [
            &b"hunter2"[..],
            b"alpha",
            b"notes",
            b"bot",
            PASSWORD.as_bytes(),
        ] {
            assert!(
                !on_disk.windows(needle.len()).any(|w| w == needle),
                "{} holds plaintext",
                file.display()
            );
        }
    }
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn every_changed_byte_is_refused_and_nothing_is_half_read() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, key, good) = saved_vault(dir.path());
    let body_start = crate::format::parse(&good, Policy::TestVectors)
        .unwrap()
        .body_aad
        .len();
    let password = pw(PASSWORD);
    let unlocks = [Unlock::Password(&password), Unlock::Keyring(&key)];
    // The originals open.
    for unlock in &unlocks {
        unlock_bytes(&good, unlock, Policy::TestVectors).unwrap();
    }
    for at in 0..good.len() {
        for mask in [0x01u8, 0x80] {
            let mut bytes = good.clone();
            bytes[at] ^= mask;
            // Accidental damage: the checksum (or, in the first 8 bytes, the magic) catches it
            // before any key is tried.
            let expected = if at < MAGIC.len() {
                Damage::NotAVault
            } else {
                Damage::ChecksumMismatch
            };
            for unlock in &unlocks {
                let error = unlock_bytes(&bytes, unlock, Policy::TestVectors).err();
                assert!(
                    matches!(&error, Some(VaultError::Damaged { damage, .. }) if *damage == expected),
                    "byte {at}: {error:?}"
                );
            }
            // Deliberate change with the checksum recomputed: authentication refuses it.
            reseal(&mut bytes);
            if at >= good.len() - crypto::CHECKSUM_LEN {
                continue;
            }
            let unlocks: &[Unlock<'_>] = if mask == 0x01 {
                &unlocks
            } else {
                &unlocks[1..]
            };
            for unlock in unlocks {
                let error = unlock_bytes(&bytes, unlock, Policy::TestVectors).err();
                let refused = match &error {
                    Some(VaultError::Damaged { damage, .. }) => {
                        if at >= body_start {
                            *damage == Damage::AuthenticationFailed
                        } else {
                            matches!(
                                damage,
                                Damage::AuthenticationFailed
                                    | Damage::Malformed(_)
                                    | Damage::Truncated
                                    | Damage::NotAVault
                            )
                        }
                    }
                    Some(
                        VaultError::WrongPassword
                        | VaultError::WrongKeyringKey
                        | VaultError::NoKeyringSlot
                        | VaultError::KdfParamsRejected { .. }
                        | VaultError::UnsupportedVersion { .. },
                    ) => at < body_start,
                    _ => false,
                };
                assert!(refused, "byte {at} mask {mask:#x}: {error:?}");
            }
        }
    }
}

#[test]
fn every_truncation_and_extension_is_damage() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, key, good) = saved_vault(dir.path());
    let unlock = Unlock::Keyring(&key);
    for len in 0..good.len() {
        let error = unlock_bytes(&good[..len], &unlock, Policy::TestVectors).err();
        assert!(
            matches!(
                error,
                Some(VaultError::Damaged {
                    damage: Damage::Truncated | Damage::ChecksumMismatch,
                    ..
                })
            ),
            "length {len}: {error:?}"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert!(matches!(
        unlock_bytes(&longer, &unlock, Policy::TestVectors),
        Err(VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            ..
        })
    ));
}

#[test]
fn a_damaged_vault_file_is_recovered_from_the_backup() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"v2"), "").unwrap();
    vault.save().unwrap();
    vault.replace_secret("a", password(b"v3")).unwrap();
    vault.save().unwrap();
    drop(vault);

    flip(&path, 100);
    let opened = open(&path, PASSWORD).unwrap();
    assert_eq!(
        opened.recovery,
        Some(Recovery {
            damage: Damage::ChecksumMismatch,
            backup_generation: 2
        })
    );
    let mut vault = opened.vault;
    assert_eq!(passwords(&vault), model(&[("a", "v2")]));
    assert!(
        vault.is_dirty(),
        "a recovered vault is saved to repair the file"
    );
    // A wrong password never falls back.
    vault.save().unwrap();
    drop(vault);

    let vault = reopen(&path);
    assert_eq!(passwords(&vault), model(&[("a", "v2")]));
    assert_eq!(vault.generation(), 3);
    drop(vault);
    let aside: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("vault.mycm.damaged-"))
        .collect();
    assert_eq!(
        aside.len(),
        1,
        "the damaged file is kept aside, not deleted"
    );
}

#[test]
fn a_wrong_password_never_opens_the_backup() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _key, _bytes) = saved_vault(dir.path());
    // Even when the vault file is damaged, a wrong password is just that.
    flip(&path, 50);
    match open(&path, "wrong") {
        Err(VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            backup: BackupOutcome::Failed(backup),
        }) => assert!(matches!(*backup, VaultError::WrongPassword)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn missing_and_doubly_damaged_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _key, _bytes) = saved_vault(dir.path());
    let bak = backup(&path);

    fs::remove_file(&path).unwrap();
    let opened = open(&path, PASSWORD).unwrap();
    assert!(matches!(
        opened.recovery,
        Some(Recovery {
            damage: Damage::Missing,
            ..
        })
    ));
    let mut vault = opened.vault;
    vault.save().unwrap();
    drop(vault);
    reopen(&path);

    flip(&path, 60);
    flip(&bak, 60);
    match open(&path, PASSWORD) {
        Err(VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            backup: BackupOutcome::Failed(backup),
        }) => assert!(matches!(
            *backup,
            VaultError::Damaged {
                damage: Damage::ChecksumMismatch,
                backup: BackupOutcome::NotTried
            }
        )),
        other => panic!("{other:?}"),
    }
    fs::remove_file(&bak).unwrap();
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            backup: BackupOutcome::Missing
        })
    ));
    fs::write(&path, b"").unwrap();
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::Damaged {
            damage: Damage::Truncated,
            backup: BackupOutcome::Missing
        })
    ));
}

#[test]
fn a_newer_vault_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _key, bytes) = saved_vault(dir.path());
    let mut newer = bytes;
    newer[8..10].copy_from_slice(&2u16.to_be_bytes());
    reseal(&mut newer);
    fs::write(&path, &newer).unwrap();
    // The backup (version 1) is fine, but falling back would later overwrite the newer vault.
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::UnsupportedVersion {
            found: 2,
            supported: 1
        })
    ));
    assert_eq!(fs::read(&path).unwrap(), newer);
}

#[test]
fn something_else_writing_the_file_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    fs::write(&path, b"replaced by hand").unwrap();
    assert!(matches!(vault.save(), Err(VaultError::ChangedOnDisk)));
    assert_eq!(fs::read(&path).unwrap(), b"replaced by hand");
    assert!(vault.is_dirty());
}

// ----- Interrupted saves -----

type Scenario = fn(&mut Vault) -> BTreeMap<String, Vec<u8>>;

/// The saves to interrupt: a plain one, one that retires the backup, one after a recovery.
fn scenarios() -> Vec<(&'static str, Scenario, bool)> {
    fn plain(vault: &mut Vault) -> BTreeMap<String, Vec<u8>> {
        vault.add("b", password(b"pb"), "").unwrap();
        model(&[("a", "pa"), ("b", "pb")])
    }
    fn retiring(vault: &mut Vault) -> BTreeMap<String, Vec<u8>> {
        vault.add_keyring_slot().unwrap();
        vault.replace_keyring_slot(&pw(PASSWORD)).unwrap();
        vault.add("b", password(b"pb"), "").unwrap();
        model(&[("a", "pa"), ("b", "pb")])
    }
    vec![
        ("plain", plain, false),
        ("retiring the backup", retiring, false),
        ("after a recovery", plain, true),
    ]
}

/// A vault holding `a` (saved twice, so there is a backup), opened as the scenario needs.
fn prepared(dir: &Path, recovered: bool) -> (PathBuf, Vault) {
    let (path, mut vault) = create(dir);
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    vault.set_notes("a", "n").unwrap();
    vault.set_notes("a", "").unwrap();
    vault.save().unwrap();
    if !recovered {
        return (path, vault);
    }
    drop(vault);
    flip(&path, 70);
    let opened = open(&path, PASSWORD).unwrap();
    assert!(opened.recovery.is_some());
    (path, opened.vault)
}

#[test]
fn a_crash_at_any_step_leaves_the_old_or_the_new_vault() {
    for (name, scenario, recovered) in scenarios() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = prepared(dir.path(), recovered);
        let old = passwords(&vault);
        let new = scenario(&mut vault);
        let mut snapshots = Vec::new();
        let mut steps = Vec::new();
        vault
            .save_with(&mut |step| {
                snapshots.push(snapshot(dir.path()));
                steps.push(step);
                Ok(())
            })
            .unwrap();
        snapshots.push(snapshot(dir.path()));
        steps.push(IoStep::SyncFolder);
        drop(vault);
        assert!(steps.len() >= 8, "{name}: {steps:?}");

        let mut saw_old = false;
        let mut saw_new = false;
        for (snapshot, step) in snapshots.iter().zip(&steps) {
            let file = snapshot.path().join(path.file_name().unwrap());
            let opened = open(&file, PASSWORD).unwrap();
            let got = passwords(&opened.vault);
            if recovered && got == old {
                // Before the damaged file was moved aside, the backup still answers for it.
                saw_old = true;
                continue;
            }
            assert_eq!(opened.recovery, None, "{name}, crash before {step:?}");
            if got == old {
                saw_old = true;
            } else {
                assert_eq!(got, new, "{name}, crash before {step:?}");
                saw_new = true;
            }
        }
        assert!(saw_old && saw_new, "{name}");
    }
}

#[test]
fn a_failure_at_any_step_keeps_the_vault_usable() {
    for (name, scenario, recovered) in scenarios() {
        // How many steps the save has.
        let count = {
            let dir = tempfile::tempdir().unwrap();
            let (_path, mut vault) = prepared(dir.path(), recovered);
            scenario(&mut vault);
            let mut count = 0;
            vault
                .save_with(&mut |_| {
                    count += 1;
                    Ok(())
                })
                .unwrap();
            count
        };
        for fail_at in 0..count {
            let dir = tempfile::tempdir().unwrap();
            let (path, mut vault) = prepared(dir.path(), recovered);
            let old = passwords(&vault);
            let new = scenario(&mut vault);
            let mut calls = 0;
            let mut failed_step = None;
            let result = vault.save_with(&mut |step| {
                calls += 1;
                if calls - 1 == fail_at {
                    failed_step = Some(step);
                    // ENOSPC: the disk is full.
                    return Err(io::Error::from_raw_os_error(28));
                }
                Ok(())
            });
            let step = failed_step.unwrap();
            match result {
                Err(VaultError::Io { step: s, source }) => {
                    assert_eq!(s, step);
                    assert_eq!(source.raw_os_error(), Some(28));
                }
                other => panic!("{name}, {step:?}: {other:?}"),
            }
            assert!(vault.is_dirty(), "{name}, {step:?}: changes kept");
            // No temporary file is left behind.
            for leftover in ["vault.mycm.tmp", "vault.mycm.bak.tmp"] {
                assert!(!dir.path().join(leftover).exists(), "{name}, {step:?}");
            }
            // The file on disk is complete: the old version or (failure after the rename) the new.
            // After a recovery, the damaged file may already be moved aside: then the backup
            // (the old version) is what a reopen finds.
            let found = fs::read(&path).or_else(|_| {
                assert!(recovered, "{name}, {step:?}: the vault file vanished");
                fs::read(backup(&path))
            });
            {
                let bytes = found.unwrap();
                let disk = unlock_bytes(
                    &bytes,
                    &Unlock::Password(&pw(PASSWORD)),
                    Policy::TestVectors,
                );
                if let Ok(unlocked) = disk {
                    let got: BTreeMap<_, _> = unlocked
                        .contents
                        .entries
                        .iter()
                        .map(|e| match e.secret() {
                            Secret::Password { password, .. } => {
                                (e.name().to_owned(), password.expose_secret().to_vec())
                            }
                            _ => (e.name().to_owned(), Vec::new()),
                        })
                        .collect();
                    assert!(got == old || got == new, "{name}, {step:?}");
                } else {
                    // Only possible before a recovered vault's damaged file was moved aside.
                    assert!(recovered, "{name}, {step:?}: {disk:?}", disk = disk.err());
                }
            }
            // Retrying succeeds and writes the new version.
            vault.save().unwrap();
            assert!(!vault.is_dirty());
            drop(vault);
            let vault = reopen(&path);
            assert_eq!(passwords(&vault), new, "{name}, {step:?}");
        }
    }
}

#[test]
fn opening_a_missing_vault_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.mycm");
    assert!(matches!(open(&path, PASSWORD), Err(VaultError::NotFound)));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0, "no lock file");
    // Nor a missing folder: not found, and no folder is made.
    let deeper = dir.path().join("not-yet").join("vault.mycm");
    assert!(matches!(open(&deeper, PASSWORD), Err(VaultError::NotFound)));
    let key = KeyringKey::from_bytes(&[1; 32]).unwrap();
    assert!(matches!(open_key(&deeper, &key), Err(VaultError::NotFound)));
    assert!(!dir.path().join("not-yet").exists());
}

#[test]
fn a_folder_in_the_place_of_a_vault_file_is_named_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    let bak = backup(&path);
    fs::remove_file(&bak).unwrap();
    fs::create_dir(&bak).unwrap();
    fs::write(bak.join("inside"), b"x").unwrap();

    // A save keeps the previous version as the backup: refused before the vault file changes.
    vault.add("b", password(b"pb"), "").unwrap();
    let before = fs::read(&path).unwrap();
    let error = vault.save().unwrap_err();
    assert!(
        matches!(error, VaultError::NotAFile(IoStep::RenameBackup)),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "replacing the backup failed: a folder, a link or a device is in the file's place; \
         move it away"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(bak.join("inside").exists());
    drop(vault);

    // Opening: the vault opens, and says why the backup could not be replaced.
    let opened = open(&path, PASSWORD).unwrap();
    assert!(matches!(
        opened.retire_error,
        Some(VaultError::NotAFile(IoStep::RenameBackup))
    ));
    drop(opened);
    // With the vault file damaged, the error names both.
    flip(&path, 150);
    let error = open(&path, PASSWORD).unwrap_err();
    assert!(
        matches!(
            &error,
            VaultError::Damaged {
                backup: BackupOutcome::Failed(inner),
                ..
            } if matches!(**inner, VaultError::NotAFile(IoStep::ReadBackup))
        ),
        "{error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("the backup did not open: reading the vault's backup failed: a folder"),
        "{error}"
    );
    assert!(bak.join("inside").exists());

    // The vault file itself.
    fs::remove_dir_all(&bak).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::NotAFile(IoStep::ReadVault))
    ));
}

#[test]
fn a_new_vault_gets_a_private_folder_and_a_shared_one_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("data").join("my-cm");
    let path = nested.join("vault.mycm");
    drop(Vault::create_impl(&path, &pw(PASSWORD), PARAMS, Policy::TestVectors).unwrap());
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&nested), 0o700);
    assert_eq!(mode(&dir.path().join("data")), 0o700);

    for (shared, refused) in [(0o777, true), (0o770, true), (0o720, true), (0o755, false)] {
        fs::set_permissions(&nested, fs::Permissions::from_mode(shared)).unwrap();
        let result = open(&path, PASSWORD);
        assert_eq!(
            matches!(result, Err(VaultError::UnsafeFolder(_))),
            refused,
            "{shared:o}: {result:?}"
        );
        drop(result);
        let other = nested.join("other.mycm");
        let created = Vault::create_impl(&other, &pw(PASSWORD), PARAMS, Policy::TestVectors);
        assert_eq!(
            matches!(created, Err(VaultError::UnsafeFolder(_))),
            refused,
            "{shared:o}"
        );
        drop(created);
        for name in ["other.mycm", "other.mycm.lock"] {
            let _ = fs::remove_file(nested.join(name));
        }
    }
}

#[test]
fn opening_removes_what_an_interrupted_save_left() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    drop(vault);
    let leftovers = ["vault.mycm.tmp", "vault.mycm.bak.tmp"];
    for name in leftovers {
        fs::write(dir.path().join(name), b"half written").unwrap();
    }
    // A wrong password touches nothing.
    assert!(open(&path, "wrong").is_err());
    assert!(leftovers.iter().all(|name| dir.path().join(name).exists()));
    drop(reopen(&path));
    assert!(leftovers.iter().all(|name| !dir.path().join(name).exists()));
}

#[test]
fn a_backup_that_is_not_this_vaults_previous_version_is_replaced_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = create(dir.path());
    vault.add("a", password(b"pa"), "").unwrap();
    vault.save().unwrap();
    vault.add("b", password(b"pb"), "").unwrap();
    vault.save().unwrap();
    drop(vault);
    let bak = backup(&path);
    let previous = fs::read(&bak).unwrap();

    // The previous version (the same slots) stays the backup.
    let opened = open(&path, PASSWORD).unwrap();
    assert!(!opened.vault.is_dirty());
    drop(opened);
    assert_eq!(fs::read(&bak).unwrap(), previous);

    // A keyring slot added since: the backup without it is still the previous version.
    let mut vault = reopen(&path);
    vault.add_keyring_slot().unwrap();
    vault.save().unwrap();
    drop(vault);
    let without_keyring = fs::read(&bak).unwrap();
    assert!(!reopen(&path).is_dirty());
    assert_eq!(fs::read(&bak).unwrap(), without_keyring);

    // A damaged backup is replaced by the vault file at once.
    flip(&bak, 40);
    let opened = open(&path, PASSWORD).unwrap();
    assert!(opened.retire_error.is_none());
    assert!(!opened.vault.is_dirty());
    drop(opened);
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());

    // A backup whose password slot the vault file no longer has (as a crash after a password
    // change leaves it; here its salt is changed and the checksum made to match): replaced.
    let mut other_password = fs::read(&path).unwrap();
    other_password[60] ^= 1;
    reseal(&mut other_password);
    fs::write(&bak, &other_password).unwrap();
    let vault = reopen(&path);
    assert!(!vault.is_dirty());
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());
    drop(vault);
    // So is one with the same password slot and another keyring slot (made here by changing a
    // byte of the wrapped key in the keyring slot and resealing).
    let mut vault = reopen(&path);
    assert!(vault.has_keyring_slot());
    vault.add("other", password(b"po"), "").unwrap();
    vault.save().unwrap();
    drop(vault);
    let mut other_keyring = fs::read(&path).unwrap();
    other_keyring[37 + 104 + 75 - 1] ^= 1;
    reseal(&mut other_keyring);
    let header = |bytes: &[u8]| {
        crate::format::parse(bytes, Policy::TestVectors)
            .unwrap()
            .header
    };
    let real = fs::read(&path).unwrap();
    let (forged, real) = (header(&other_keyring), header(&real));
    assert_eq!(forged.password, real.password);
    assert!(forged.keyring.is_some() && forged.keyring != real.keyring);
    fs::write(&bak, &other_keyring).unwrap();
    assert!(!reopen(&path).is_dirty());
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());
    // Removing the keyring slot replaces the vault key, so the previous version is retired; the
    // next ordinary save keeps the version without the slot as the backup, which stays: no
    // keyring slot in either.
    let mut vault = reopen(&path);
    assert!(vault.remove_keyring_slot(&pw(PASSWORD)).unwrap());
    vault.save().unwrap();
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());
    vault.add("another", password(b"pa2"), "").unwrap();
    vault.save().unwrap();
    drop(vault);
    let without_keyring = fs::read(&bak).unwrap();
    assert!(header(&without_keyring).keyring.is_none());
    assert!(!reopen(&path).is_dirty());
    assert_eq!(
        fs::read(&bak).unwrap(),
        without_keyring,
        "no keyring slot in either"
    );
    let vault = reopen(&path);

    // A backup written by a newer my-cm is left alone.
    let mut newer = fs::read(&path).unwrap();
    newer[8..10].copy_from_slice(&2u16.to_be_bytes());
    reseal(&mut newer);
    fs::write(&bak, &newer).unwrap();
    drop(vault);
    let mut vault = reopen(&path);
    assert!(!vault.is_dirty());
    assert_eq!(fs::read(&bak).unwrap(), newer);

    // When replacing it fails, the vault opens anyway, says so and stays dirty.
    fs::write(&bak, &other_password).unwrap();
    drop(vault);
    {
        use std::os::unix::fs::PermissionsExt;
        // A read-only folder: the save cannot create its temporary file.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let opened = open(&path, PASSWORD).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(opened.retire_error, Some(VaultError::Io { .. })),
            "{:?}",
            opened.retire_error
        );
        vault = opened.vault;
        assert!(vault.is_dirty());
    }
    vault.save().unwrap();
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());
}

#[test]
fn a_crash_while_creating_leaves_no_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.mycm");
    let paths = Paths::open(&path, store::Folder::Create).unwrap();
    let mut calls = 0;
    let result = store::create(&paths, b"bytes", &mut |_| {
        calls += 1;
        if calls == 3 {
            Err(io::Error::from_raw_os_error(28))
        } else {
            Ok(())
        }
    });
    assert!(result.is_err());
    assert!(!path.exists());
    assert!(!dir.path().join("vault.mycm.tmp").exists());
    assert!(matches!(open(&path, PASSWORD), Err(VaultError::NotFound)));
}

// ----- Nothing secret is printed -----

#[test]
fn debug_output_and_errors_hold_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    let (path, key, _bytes) = saved_vault(dir.path());
    let vault = reopen(&path);
    let printed = format!(
        "{vault:?} {:?} {:?} {key:?}",
        vault.entries().collect::<Vec<_>>(),
        vault.entries().map(Entry::secret).collect::<Vec<_>>()
    );
    assert!(!printed.contains("hunter2"), "{printed}");
    assert!(!printed.contains("notes"), "{printed}");
    assert!(printed.contains("[redacted]"));
    drop(vault);

    let secret_password = "hunter2-password-in-error";
    let mut errors = vec![
        open(&path, secret_password).err().unwrap(),
        open_key(&path, &KeyringKey::from_bytes(&[0x68; 32]).unwrap())
            .err()
            .unwrap(),
    ];
    flip(&path, 80);
    fs::remove_file(backup(&path)).unwrap();
    errors.push(open(&path, secret_password).err().unwrap());
    for error in &errors {
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("hunter2"), "{text}");
        }
    }
}

// ----- Properties -----

#[derive(Debug, Clone)]
enum Op {
    Add(u8, Vec<u8>),
    Replace(u8, Vec<u8>),
    Remove(u8),
    Save,
    /// A save that fails at its n-th step, then the vault is locked and opened again.
    FailSaveAndReopen(u8),
    LockAndReopen,
}

fn op() -> impl Strategy<Value = Op> {
    let secret = proptest::collection::vec(any::<u8>(), 1..24);
    prop_oneof![
        3 => (0u8..6, secret.clone()).prop_map(|(n, s)| Op::Add(n, s)),
        2 => (0u8..6, secret).prop_map(|(n, s)| Op::Replace(n, s)),
        2 => (0u8..6).prop_map(Op::Remove),
        2 => Just(Op::Save),
        1 => (0u8..16).prop_map(Op::FailSaveAndReopen),
        1 => Just(Op::LockAndReopen),
    ]
}

proptest! {
    /// Random sequences of add, replace, remove, save, failed saves, lock and unlock keep the
    /// vault readable, holding every committed change and nothing uncommitted.
    #[test]
    fn any_sequence_keeps_every_committed_change(ops in proptest::collection::vec(op(), 1..24)) {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut vault) = create(dir.path());
        let mut committed: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut current = committed.clone();
        for op in ops {
            match op {
                Op::Add(n, secret) => {
                    let name = format!("n{n}");
                    let result = vault.add(&name, password(&secret), "");
                    match current.entry(name) {
                        btree_map::Entry::Occupied(_) => {
                            prop_assert!(matches!(result, Err(VaultError::Entry(EntryError::DuplicateName))));
                        }
                        btree_map::Entry::Vacant(slot) => {
                            result.unwrap();
                            slot.insert(secret);
                        }
                    }
                }
                Op::Replace(n, secret) => {
                    let name = format!("n{n}");
                    let result = vault.replace_secret(&name, password(&secret));
                    if let Some(slot) = current.get_mut(&name) {
                        result.unwrap();
                        *slot = secret;
                    } else {
                        prop_assert!(matches!(result, Err(VaultError::Entry(EntryError::NotFound))));
                    }
                }
                Op::Remove(n) => {
                    let name = format!("n{n}");
                    let result = vault.remove(&name);
                    prop_assert_eq!(result.is_ok(), current.remove(&name).is_some());
                }
                Op::Save => {
                    vault.save().unwrap();
                    committed = current.clone();
                }
                Op::FailSaveAndReopen(n) => {
                    let mut calls = 0u8;
                    let result = vault.save_with(&mut |_| {
                        calls += 1;
                        if calls > n { Err(io::Error::from_raw_os_error(5)) } else { Ok(()) }
                    });
                    drop(vault);
                    let opened = open(&path, PASSWORD).unwrap();
                    prop_assert_eq!(opened.recovery, None);
                    vault = opened.vault;
                    let got = passwords(&vault);
                    if result.is_ok() {
                        prop_assert_eq!(&got, &current);
                    } else {
                        prop_assert!(got == committed || got == current);
                    }
                    committed = got;
                    current = committed.clone();
                }
                Op::LockAndReopen => {
                    vault.lock();
                    vault = reopen(&path);
                    prop_assert_eq!(passwords(&vault), committed.clone());
                    current = committed.clone();
                }
            }
            prop_assert_eq!(passwords(&vault), current.clone());
        }
        vault.save().unwrap();
        drop(vault);
        prop_assert_eq!(passwords(&reopen(&path)), current);
    }

    /// Arbitrary bytes never panic the reader, and a valid file changed anywhere (with or
    /// without its checksum recomputed) never opens.
    #[test]
    fn hostile_bytes_never_open(
        noise in proptest::collection::vec(any::<u8>(), 0..512),
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..4),
        cut in any::<usize>(),
        resealed in any::<bool>(),
    ) {
        let key = KeyringKey::from_bytes(&[0x42; 32]).unwrap();
        let unlock = Unlock::Keyring(&key);
        prop_assert!(unlock_bytes(&noise, &unlock, Policy::TestVectors).is_err());
        let mut prefixed = MAGIC.to_vec();
        prefixed.extend_from_slice(&noise);
        prop_assert!(unlock_bytes(&prefixed, &unlock, Policy::TestVectors).is_err());

        let good = valid_file(&key);
        let mut bytes = good.clone();
        for (at, value) in edits {
            let at = at % bytes.len();
            bytes[at] = value;
        }
        if cut % 4 == 0 {
            bytes.truncate(cut % (bytes.len() + 1));
        }
        if resealed && bytes.len() > crypto::CHECKSUM_LEN {
            reseal(&mut bytes);
        }
        if bytes != good {
            prop_assert!(unlock_bytes(&bytes, &unlock, Policy::TestVectors).is_err());
        }
    }
}

/// A small valid file openable with `key` (built once per call; cheap).
fn valid_file(key: &KeyringKey) -> Vec<u8> {
    let mut vault_key = Key32::zeroed();
    vault_key.expose_mut().copy_from_slice(&[0x24; 32]);
    let mut header = crate::format::tests::sample_header(true);
    let aad = header.keyring_aad();
    let slot = header.keyring.as_mut().unwrap();
    slot.wrapped = crypto::wrap_key(key.key(), &slot.nonce, &aad, &vault_key).unwrap();
    let mut plaintext = contents::encode(&crate::contents::tests::sample()).unwrap();
    let bytes = format::encode(&header, &[0x99; 24], &vault_key, &mut plaintext).unwrap();
    unlock_bytes(&bytes, &Unlock::Keyring(key), Policy::TestVectors).unwrap();
    bytes
}
