//! Secret values in memory: wiped when dropped, never printable.
//!
//! Every type here prints `[redacted]` in `Debug`, has no `Display`, no `Clone` and no `serde`
//! implementation, so a secret cannot reach a log, an error message or a serialiser by accident.
//! The bytes are reached only through `expose_secret`, which is easy to find in a review.

use std::fmt;

use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use zeroize::Zeroize;

use crate::error::VaultError;

/// Bytes that are a secret: a password, a private key, a passphrase, a token.
///
/// Held in one heap allocation of exactly the secret's length, which is wiped when the value is
/// dropped.
pub struct SecretBytes(SecretBox<[u8]>);

impl SecretBytes {
    /// Copies `bytes` into a new secret. The caller wipes its own copy.
    #[must_use]
    pub fn copy_from(bytes: &[u8]) -> Self {
        Self(SecretBox::new(Box::from(bytes)))
    }

    /// Copies the text of `secret` (its UTF-8 bytes) into a new secret.
    #[must_use]
    pub fn from_secret_string(secret: &SecretString) -> Self {
        Self::copy_from(secret.expose_secret().as_bytes())
    }

    /// The secret bytes. Keep the borrow short and do not copy them into a type that is not
    /// wiped.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// The length of the secret in bytes (not secret itself: the file's size reveals as much).
    #[must_use]
    pub fn len(&self) -> usize {
        self.expose_secret().len()
    }

    /// Whether the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl From<Vec<u8>> for SecretBytes {
    /// Takes the bytes of `bytes` and wipes the vector, including its spare capacity.
    fn from(mut bytes: Vec<u8>) -> Self {
        let secret = Self::copy_from(&bytes);
        bytes.zeroize();
        secret
    }
}

impl From<String> for SecretBytes {
    /// Takes the UTF-8 bytes of `text` and wipes the string, including its spare capacity.
    fn from(mut text: String) -> Self {
        let secret = Self::copy_from(text.as_bytes());
        text.zeroize();
        secret
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// The length of every symmetric key in the vault: the vault key and every key-encryption key.
pub const KEY_LEN: usize = 32;

/// A 256-bit key on the heap, wiped on drop.
pub(crate) struct Key32(SecretBox<[u8; KEY_LEN]>);

impl Key32 {
    /// A key of zeros, to be filled in place (so the key is never built on the stack and moved).
    pub(crate) fn zeroed() -> Self {
        Self(SecretBox::new(Box::new([0u8; KEY_LEN])))
    }

    /// A fresh random key from the kernel.
    pub(crate) fn random() -> Result<Self, VaultError> {
        let mut key = Self::zeroed();
        getrandom::fill(key.expose_mut()).map_err(|_| VaultError::Random)?;
        Ok(key)
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        self.0.expose_secret()
    }

    pub(crate) fn expose_mut(&mut self) -> &mut [u8; KEY_LEN] {
        self.0.expose_secret_mut()
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// The key that opens the vault without its password, kept in the desktop's Secret Service for
/// "unlock automatically when I log in" (ARCHITECTURE section 3.2).
///
/// This crate creates it ([`crate::Vault::add_keyring_slot`]) and accepts it back
/// ([`crate::Vault::open_with_keyring_key`]); storing it in and reading it from the Secret
/// Service is the platform crate's job. It is 32 random bytes, never derived from the password.
pub struct KeyringKey(Key32);

impl KeyringKey {
    /// The length of a keyring key in bytes.
    pub const LEN: usize = KEY_LEN;

    /// Takes a key read back from the Secret Service.
    ///
    /// # Errors
    /// [`VaultError::KeyringKeyLength`] when `bytes` is not exactly [`KeyringKey::LEN`] bytes
    /// long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != Self::LEN {
            return Err(VaultError::KeyringKeyLength(bytes.len()));
        }
        let mut key = Key32::zeroed();
        key.expose_mut().copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// The key's bytes, to store in the Secret Service.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }

    pub(crate) fn random() -> Result<Self, VaultError> {
        Key32::random().map(Self)
    }

    pub(crate) fn key(&self) -> &Key32 {
        &self.0
    }
}

impl fmt::Debug for KeyringKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_bytes() {
        let secret = SecretBytes::copy_from(b"hunter2-secret");
        assert_eq!(format!("{secret:?}"), "[redacted]");
        assert_eq!(format!("{secret:#?}"), "[redacted]");
        let key = KeyringKey::from_bytes(&[0x41; 32]).unwrap();
        assert_eq!(format!("{key:?}"), "[redacted]");
        assert_eq!(format!("{:?}", Key32::zeroed()), "[redacted]");
    }

    #[test]
    fn conversions_keep_the_bytes() {
        let secret = SecretBytes::from(b"abc".to_vec());
        assert_eq!(secret.expose_secret(), b"abc");
        let secret = SecretBytes::from(String::from("p\u{e4}ss"));
        assert_eq!(secret.expose_secret(), "p\u{e4}ss".as_bytes());
        let secret = SecretBytes::from_secret_string(&SecretString::from("x y"));
        assert_eq!(secret.expose_secret(), b"x y");
        assert_eq!(secret.len(), 3);
        assert!(!secret.is_empty());
        assert!(SecretBytes::copy_from(b"").is_empty());
    }

    #[test]
    fn keyring_key_must_be_32_bytes() {
        assert!(matches!(
            KeyringKey::from_bytes(&[0; 31]),
            Err(VaultError::KeyringKeyLength(31))
        ));
        assert!(matches!(
            KeyringKey::from_bytes(&[0; 33]),
            Err(VaultError::KeyringKeyLength(33))
        ));
        let key = KeyringKey::from_bytes(&[7; 32]).unwrap();
        assert_eq!(key.expose_secret(), &[7; 32]);
    }

    #[test]
    fn random_keys_differ() {
        let a = Key32::random().unwrap();
        let b = Key32::random().unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.expose(), &[0; 32]);
    }
}
