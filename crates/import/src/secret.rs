//! Credentials found in an imported file. They never become part of a connection or a source:
//! each is a [`FoundSecret`] that wipes itself when dropped and prints as `[REDACTED]`, which the
//! interface offers to keep in the user's vault (ARCHITECTURE 3.3).

use my_cm_model::{CredentialName, KeyPath, UserName};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::limits::MAX_SECRET_BYTES;

/// What a found secret is, in the vault's terms (docs/VAULT-FORMAT.md 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretKind {
    /// A password (a vault `password` entry), with the user it signs in as when the file names
    /// one.
    Password {
        /// The user.
        user: Option<UserName>,
    },
    /// The passphrase of a private key kept in a file (a vault `key_passphrase` entry).
    KeyPassphrase {
        /// The key file, as the connection names it.
        key_file: KeyPath,
    },
}

/// A password or passphrase found in an imported file.
pub struct FoundSecret {
    /// What it is.
    pub kind: SecretKind,
    /// The secret itself: 1 to [`MAX_SECRET_BYTES`] bytes of text.
    pub value: SecretString,
    /// A credential name to offer for it: the name of the connection (or the file's own
    /// credential entry) it came from, unique within the import.
    pub suggested_name: CredentialName,
}

impl std::fmt::Debug for FoundSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FoundSecret")
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .field("suggested_name", &self.suggested_name)
            .finish()
    }
}

/// A secret read from a file, before it is checked: owned, wiped when dropped.
pub(crate) struct RawSecret(Zeroizing<String>);

impl std::fmt::Debug for RawSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawSecret([REDACTED])")
    }
}

impl RawSecret {
    /// Takes `text`.
    pub(crate) fn new(text: &str) -> Self {
        Self(Zeroizing::new(text.to_owned()))
    }

    /// Takes decrypted bytes, if they are UTF-8 text.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        std::str::from_utf8(bytes).ok().map(Self::new)
    }

    /// The text.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the vault can keep it: 1 to [`MAX_SECRET_BYTES`] bytes.
    pub(crate) fn is_usable(&self) -> bool {
        (1..=MAX_SECRET_BYTES).contains(&self.0.len())
    }

    /// As a [`SecretString`]; the copy is exact in size, so nothing is left behind by a
    /// reallocation, and this one is wiped when dropped.
    pub(crate) fn to_secret(&self) -> SecretString {
        SecretString::from(Box::<str>::from(self.0.as_str()))
    }
}

/// Whether two secrets hold the same text.
pub(crate) fn same_value(a: &SecretString, b: &RawSecret) -> bool {
    a.expose_secret() == b.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_found_secret_does_not_print() {
        let secret = FoundSecret {
            kind: SecretKind::Password { user: None },
            value: RawSecret::new("hunter2").to_secret(),
            suggested_name: CredentialName::new("web").unwrap(),
        };
        let shown = format!("{secret:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("REDACTED"));
    }

    #[test]
    fn usable_secrets_fit_the_vault() {
        assert!(!RawSecret::new("").is_usable());
        assert!(RawSecret::new("x").is_usable());
        assert!(RawSecret::new(&"x".repeat(MAX_SECRET_BYTES)).is_usable());
        assert!(!RawSecret::new(&"x".repeat(MAX_SECRET_BYTES + 1)).is_usable());
        assert!(RawSecret::from_bytes(&[0xff, 0xfe]).is_none());
    }
}
