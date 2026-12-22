//! The vault with its real Argon2id parameters (256 MiB, 3 passes, 4 lanes), through the public
//! API only. Slow by design (three derivations), so it is the only test that uses them; every
//! other test runs on tiny parameters that only the crate's own tests can choose.

use my_cm_vault::{KdfParams, Secret, SecretBytes, SecretString, Vault, VaultError, inspect};

#[test]
fn create_open_and_refuse_with_the_real_parameters() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.mycm");
    let password = SecretString::from("correct horse battery staple");

    let mut vault = Vault::create(&path, &password, KdfParams::DEFAULT).unwrap();
    vault
        .add(
            "web-admin",
            Secret::Password {
                user: Some("admin".into()),
                password: SecretBytes::copy_from(b"hunter2"),
            },
            "",
        )
        .unwrap();
    vault.save().unwrap();
    vault.lock();

    let info = inspect(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(info.password_kdf, KdfParams::DEFAULT);
    assert_eq!(info.password_kdf.memory_kib(), 256 * 1024);
    assert_eq!(info.password_kdf.passes(), 3);
    assert_eq!(info.password_kdf.lanes(), 4);
    assert_eq!(info.generation, 2);
    assert!(!info.has_keyring_slot);

    let opened = Vault::open_with_password(&path, &password).unwrap();
    assert!(opened.recovery.is_none());
    let entry = opened.vault.entry("web-admin").unwrap();
    match entry.secret() {
        Secret::Password { user, password } => {
            assert_eq!(user.as_deref(), Some("admin"));
            assert_eq!(password.expose_secret(), b"hunter2");
        }
        other => panic!("{other:?}"),
    }
    opened.vault.lock();

    assert!(matches!(
        Vault::open_with_password(&path, &SecretString::from("wrong")),
        Err(VaultError::WrongPassword)
    ));
}
