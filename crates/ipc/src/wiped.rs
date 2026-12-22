//! Text that is a secret, inside a decoded message or answer: bounded like
//! [`BoundedString`](crate::BoundedString), wiped when dropped, never printable.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::ser::{Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::error::LengthError;

/// A UTF-8 secret of at most `MAX` bytes: a token or a secret's value.
///
/// It is held in one allocation of exactly its length, wiped when dropped. `Debug` prints
/// `[redacted]`; there is no `Display`, `Clone` or comparison, so a secret reaches a log, a copy
/// or a timing-dependent comparison only through [`expose_secret`](Self::expose_secret), which
/// is easy to find in a review. Decoding copies the text once, from the buffer being decoded
/// (which the caller wipes), after checking its length.
pub struct WipedText<const MAX: usize>(Zeroizing<String>);

impl<const MAX: usize> WipedText<MAX> {
    /// The maximum length in bytes.
    pub const MAX: usize = MAX;

    /// Copies `text` into a new secret, if it is at most `MAX` bytes long. The caller wipes its
    /// own copy.
    ///
    /// # Errors
    ///
    /// [`LengthError`] for a longer text; nothing is copied then.
    pub fn copy_from(text: &str) -> Result<Self, LengthError> {
        if text.len() > MAX {
            return Err(LengthError {
                len: text.len(),
                max: MAX,
            });
        }
        let mut owned = Zeroizing::new(String::with_capacity(text.len()));
        owned.push_str(text);
        Ok(Self(owned))
    }

    /// The secret text. Keep the borrow short and copy it only into wiped memory.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the text is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<const MAX: usize> fmt::Debug for WipedText<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<const MAX: usize> Serialize for WipedText<MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for WipedText<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretVisitor<const MAX: usize>;

        impl<const MAX: usize> Visitor<'_> for SecretVisitor<MAX> {
            type Value = WipedText<MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a secret of at most {MAX} bytes")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                // The length is checked before anything is copied; the error names the length,
                // never the text.
                WipedText::copy_from(value).map_err(|_| E::invalid_length(value.len(), &self))
            }

            fn visit_string<E: de::Error>(self, mut value: String) -> Result<Self::Value, E> {
                let copied = self.visit_str(&value);
                value.zeroize();
                copied
            }
        }

        deserializer.deserialize_str(SecretVisitor::<MAX>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_bounded_and_never_printed() {
        let secret = WipedText::<8>::copy_from("hunter2").ok();
        assert_eq!(
            secret.as_ref().map(WipedText::expose_secret),
            Some("hunter2")
        );
        assert_eq!(format!("{secret:?}"), "Some([redacted])");
        assert_eq!(
            WipedText::<4>::copy_from("hunter2").err(),
            Some(LengthError { len: 7, max: 4 })
        );
    }

    #[test]
    fn decoding_checks_the_bound_and_never_quotes_the_text() {
        let bytes = postcard::to_allocvec("hunter2").unwrap_or_default();
        let ok = postcard::from_bytes::<WipedText<7>>(&bytes);
        assert_eq!(ok.ok().map(|s| s.len()), Some(7));
        let error = postcard::from_bytes::<WipedText<6>>(&bytes)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(!error.is_empty());
        assert!(!error.contains("hunter2"), "{error}");
    }
}
