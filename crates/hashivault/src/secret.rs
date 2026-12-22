//! Secret values in memory: wiped when dropped, never printable.
//!
//! Every type here prints `[redacted]` in `Debug`, has no `Display`, no `Clone` and no `serde`
//! `Serialize`, so a secret cannot reach a log, an error message or a serialiser by accident. The
//! text is reached only through `expose_secret`, which is easy to find in a review.
//!
//! What cannot be wiped, said plainly:
//!
//! - hyper's read buffer and its write buffer (the request line and headers as sent), and
//!   rustls's record buffers, in both directions;
//! - `serde_json`'s scratch buffer for strings with escapes;
//! - the `X-Vault-Token` header value, a copy of the token made for each request sent, a
//!   redirected request included;
//! - the request target as `http::Uri` keeps it: for the OIDC completion its query holds the
//!   authorisation code and the client nonce (the path itself is built in wiped memory, and
//!   the target followed after a redirect too).
//!
//! They hold a response or a request for the life of one connection; the vault-client helper
//! ends after its one request (ARCHITECTURE section 2.3), non-dumpable, so its memory goes back
//! to the kernel instead of living on in the main process.

use std::fmt;

use bytes::Buf;
use secrecy::{ExposeSecret, SecretBox};
use serde::de::{self, Deserialize, Deserializer, Visitor};
use zeroize::{Zeroize, Zeroizing};

/// Text that is a secret: a password, a token, a secret's field, an OIDC authorisation code.
///
/// Held in one heap allocation of exactly the text's length, wiped when the value is dropped.
pub struct SecretText(SecretBox<str>);

impl SecretText {
    /// Copies `text` into a new secret. The caller wipes its own copy.
    #[must_use]
    pub fn copy_from(text: &str) -> Self {
        Self(SecretBox::new(Box::from(text)))
    }

    /// The secret text. Keep the borrow short and do not copy it into a type that is not wiped.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    /// The length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.expose_secret().len()
    }

    /// Whether the text is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl From<String> for SecretText {
    /// Takes the text of `text` and wipes the string, its spare capacity included.
    fn from(mut text: String) -> Self {
        let secret = Self::copy_from(&text);
        text.zeroize();
        secret
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<'de> Deserialize<'de> for SecretText {
    /// Reads a JSON string straight into wiped memory: a string without escapes is copied once
    /// from the response buffer; one with escapes comes from `serde_json`'s scratch buffer.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretVisitor;

        impl Visitor<'_> for SecretVisitor {
            type Value = SecretText;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<SecretText, E> {
                Ok(SecretText::copy_from(text))
            }

            fn visit_string<E: de::Error>(self, text: String) -> Result<SecretText, E> {
                Ok(SecretText::from(text))
            }
        }

        deserializer.deserialize_str(SecretVisitor)
    }
}

/// The longest token accepted, in bytes. Service tokens are about 100 bytes and batch tokens a
/// few hundred; the limit leaves room and keeps the header bounded.
pub const MAX_TOKEN_LEN: usize = 4096;

/// A HashiCorp Vault or OpenBao token. It goes into the `X-Vault-Token` header only.
///
/// The caller keeps it in the Secret Service (ARCHITECTURE section 2.5) and hands it to the
/// vault-client helper for one request at a time.
pub struct VaultToken(SecretText);

impl VaultToken {
    /// Checks and takes a token: 1 to [`MAX_TOKEN_LEN`] bytes of visible ASCII (`!` to `~`), so
    /// it can never split or end a header.
    ///
    /// # Errors
    /// [`InvalidToken`] for anything else; the error says nothing about the text.
    pub fn new(token: SecretText) -> Result<Self, InvalidToken> {
        let bytes = token.expose_secret().as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_TOKEN_LEN
            || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
        {
            return Err(InvalidToken);
        }
        Ok(Self(token))
    }

    /// The token's text.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    /// Gives up the token as plain secret text, for the Secret Service.
    #[must_use]
    pub fn into_secret_text(self) -> SecretText {
        self.0
    }
}

impl fmt::Debug for VaultToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultToken([redacted])")
    }
}

/// A token that is empty, too long or holds characters a header cannot carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the token is empty, longer than 4,096 bytes or holds characters a token cannot have")]
pub struct InvalidToken;

/// A byte buffer that wipes every allocation it leaves behind: when it grows, the old allocation
/// is wiped before it is freed, and the last one when the buffer is dropped.
pub(crate) struct SecretBuffer {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

/// The buffer would grow past its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OverLimit;

impl SecretBuffer {
    /// An empty buffer that refuses to hold more than `limit` bytes, with room for `expected`
    /// bytes (a `Content-Length`, capped at the limit).
    pub(crate) fn new(limit: usize, expected: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(expected.min(limit))),
            limit,
        }
    }

    /// Appends `chunk`.
    pub(crate) fn extend(&mut self, chunk: &[u8]) -> Result<(), OverLimit> {
        let needed = self.bytes.len().checked_add(chunk.len()).ok_or(OverLimit)?;
        if needed > self.limit {
            return Err(OverLimit);
        }
        if needed > self.bytes.capacity() {
            let capacity = needed
                .max(self.bytes.capacity().saturating_mul(2))
                .clamp(1024, self.limit.max(1024));
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity.max(needed)));
            grown.extend_from_slice(&self.bytes);
            // The old allocation is wiped by `Zeroizing` when it is replaced here.
            self.bytes = grown;
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    /// The bytes held.
    #[cfg(test)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Takes the wiped vector out.
    pub(crate) fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

/// A request body that wipes itself when hyper drops it. The password of a sign-in and the
/// authorisation code of an OIDC callback travel in one.
pub(crate) struct SecretChunk {
    bytes: Zeroizing<Vec<u8>>,
    position: usize,
}

impl SecretChunk {
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes, position: 0 }
    }

    /// A copy for a request sent again after a redirect.
    pub(crate) fn duplicate(&self) -> Self {
        Self::new(Zeroizing::new(self.bytes.to_vec()))
    }
}

impl Buf for SecretChunk {
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.get(self.position..).unwrap_or_default()
    }

    fn advance(&mut self, count: usize) {
        self.position = self.position.saturating_add(count).min(self.bytes.len());
    }
}

impl fmt::Debug for SecretChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_secret() {
        let text = SecretText::copy_from("hunter2");
        assert_eq!(format!("{text:?}"), "[redacted]");
        let token = VaultToken::new(SecretText::copy_from("hvs.secret-token")).unwrap();
        assert!(!format!("{token:?}").contains("secret-token"));
        let chunk = SecretChunk::new(Zeroizing::new(b"password".to_vec()));
        assert_eq!(format!("{chunk:?}"), "[redacted]");
    }

    #[test]
    fn tokens_are_checked() {
        for bad in ["", "a b", "a\r\nX-Evil: 1", "é", "\0"] {
            assert_eq!(
                VaultToken::new(SecretText::copy_from(bad)).unwrap_err(),
                InvalidToken
            );
        }
        let long = "a".repeat(MAX_TOKEN_LEN + 1);
        assert!(VaultToken::new(SecretText::copy_from(&long)).is_err());
        let longest = "a".repeat(MAX_TOKEN_LEN);
        assert!(VaultToken::new(SecretText::copy_from(&longest)).is_ok());
        assert!(VaultToken::new(SecretText::copy_from("hvs.CAESIabc~!")).is_ok());
    }

    #[test]
    fn the_buffer_keeps_its_limit_and_its_bytes() {
        let mut buffer = SecretBuffer::new(10, 0);
        buffer.extend(b"hello").unwrap();
        buffer.extend(b"world").unwrap();
        assert_eq!(buffer.extend(b"!"), Err(OverLimit));
        assert_eq!(buffer.as_slice(), b"helloworld");
        let mut big = SecretBuffer::new(1 << 20, 0);
        for _ in 0..5000 {
            big.extend(b"0123456789").unwrap();
        }
        assert_eq!(big.as_slice().len(), 50_000);
        assert!(big.as_slice().chunks(10).all(|c| c == b"0123456789"));
    }

    #[test]
    fn a_chunk_reads_like_a_buffer() {
        let mut chunk = SecretChunk::new(Zeroizing::new(b"abcdef".to_vec()));
        let copy = chunk.duplicate();
        assert_eq!(chunk.remaining(), 6);
        chunk.advance(4);
        assert_eq!(chunk.chunk(), b"ef");
        chunk.advance(100);
        assert_eq!(chunk.remaining(), 0);
        assert_eq!(copy.chunk(), b"abcdef");
    }

    #[test]
    fn secret_text_deserialises_with_and_without_escapes() {
        let plain: SecretText = serde_json::from_str(r#""plain""#).unwrap();
        assert_eq!(plain.expose_secret(), "plain");
        let escaped: SecretText = serde_json::from_str(r#""a\"b\u00e9""#).unwrap();
        assert_eq!(escaped.expose_secret(), "a\"bé");
        let wrong = serde_json::from_str::<SecretText>("12").unwrap_err();
        assert!(!wrong.to_string().contains("12") || wrong.to_string().contains("integer"));
    }
}
