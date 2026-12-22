//! my-cm's own credential vault (ARCHITECTURE section 3.2; the format is specified in
//! `docs/VAULT-FORMAT.md`, with test vectors in `crates/vault/tests/vectors/`).
//!
//! One encrypted file per user holds every credential the user keeps in my-cm: passwords, SSH
//! private keys with their passphrases, passphrases of keys kept elsewhere, API tokens.
//!
//! - A random 256-bit **vault key** encrypts the contents with XChaCha20-Poly1305; the whole
//!   header is the associated data, so any change to the file is refused, never half-read.
//! - The vault key is stored **wrapped** in key slots: one under a key derived from the master
//!   password with Argon2id (RFC 9106; 256 MiB, 3 passes, 4 lanes by default, never below
//!   64 MiB / 3 passes), and optionally one under a random key the desktop keyring keeps
//!   ([`KeyringKey`]; talking to the Secret Service is the platform crate's job).
//! - The contents are deterministic CBOR ([`Entry`], [`Secret`]), and only that encoding is
//!   read.
//! - Saving is atomic, keeps the previous version as `<vault>.bak`, and opening falls back to it
//!   (and says so, [`Opened::recovery`]) when the vault file is damaged or missing.
//! - Changing the password, or replacing or removing the keyring slot, replaces the vault key,
//!   so an old copy of the file opens with the old password or keyring key only to its own old
//!   contents. A new keyring key is handed over after the save that writes it
//!   ([`Vault::keyring_update`]).
//!
//! Secrets live only in wiped types ([`SecretBytes`], [`KeyringKey`]) that print `[redacted]`;
//! no error carries data from the vault ([`VaultError`]).
//!
//! # Example
//!
//! ```no_run
//! use std::path::Path;
//! use my_cm_vault::{KdfParams, Secret, SecretBytes, Vault};
//! use secrecy::SecretString;
//!
//! # fn main() -> Result<(), my_cm_vault::VaultError> {
//! let path = Path::new("/home/user/.local/share/my-cm/vault.mycm");
//! let password = SecretString::from("correct horse battery staple");
//! let available = my_cm_vault::available_memory().unwrap_or(0);
//! let mut vault = Vault::create(path, &password, KdfParams::for_available_memory(available))?;
//! vault.add(
//!     "team-deploy",
//!     Secret::Password { user: Some("deploy".into()), password: SecretBytes::copy_from(b"...") },
//!     "",
//! )?;
//! vault.save()?;
//! vault.lock();
//!
//! let opened = Vault::open_with_password(path, &password)?;
//! if let Some(recovery) = opened.recovery {
//!     // Tell the user the backup was opened, and why.
//!     let _ = recovery;
//! }
//! if let Some(error) = opened.retire_error {
//!     // An interrupted change left an old backup that could not be replaced yet.
//!     let _ = error;
//! }
//! # Ok(()) }
//! ```
//!
//! # Memory
//!
//! Keys and secrets are wiped when dropped; transient plaintext (the encoded and the decrypted
//! contents, Argon2's working memory) is wiped too. Pages are not `mlock`ed: see
//! `docs/VAULT-FORMAT.md`, "Memory", for why. Disabling core dumps (`PR_SET_DUMPABLE`) while the
//! vault is open is the main process's job.

mod contents;
mod crypto;
mod error;
mod format;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod kdf;
mod secret;
mod store;
mod text;
mod vault;
#[cfg(test)]
mod vectors;

pub use contents::{
    Entry, EntryId, MAX_ENTRIES, MAX_HOST_BYTES, MAX_HOSTS, MAX_KEY_FILE_BYTES, MAX_NAME_CHARS,
    MAX_NOTES_BYTES, MAX_PUBLIC_BYTES, MAX_SECRET_BYTES, MAX_USER_BYTES, Secret, SecretKind,
};
pub use crypto::{NONCE_LEN, TAG_LEN};
pub use error::{BackupOutcome, Damage, EntryError, IoStep, VaultError};
pub use format::{FORMAT_VERSION, MAGIC, MAX_FILE_BYTES, VaultId, VaultInfo, inspect};
pub use kdf::{KdfParams, SALT_LEN, available_memory};
/// The password type the API takes, re-exported so callers use the same `secrecy` version.
pub use secrecy::SecretString;
pub use secret::{KEY_LEN, KeyringKey, SecretBytes};
pub use vault::{KeyringUpdate, Opened, Recovery, Vault};
