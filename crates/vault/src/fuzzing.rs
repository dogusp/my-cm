//! Entry points for the fuzz targets in `fuzz/` (feature `fuzzing`, which the product never
//! enables). They reach the decoders behind authentication, which random bytes cannot get
//! past; nothing here opens a vault or relaxes a check.

use crate::contents;
use crate::error::VaultError;
use crate::kdf::Policy;
use crate::secret::KeyringKey;
use crate::vault::{Unlock, unlock_bytes};

/// Decodes `bytes` as decrypted contents. Returns `false` only if a decoded value breaks an
/// invariant: the decoder accepts the deterministic encoding only, so whatever it accepts must
/// encode back to exactly the same bytes.
#[must_use]
pub fn contents_round_trip(bytes: &[u8]) -> bool {
    let Ok(decoded) = contents::decode(bytes) else {
        return true;
    };
    contents::encode(&decoded).is_ok_and(|encoded| encoded.as_slice() == bytes)
}

/// Opens a file's bytes in memory with a keyring key, with the product's bounds. Returns the
/// number of entries.
///
/// # Errors
/// Whatever opening returns.
pub fn open_with_keyring_key(bytes: &[u8], key: &KeyringKey) -> Result<usize, VaultError> {
    unlock_bytes(bytes, &Unlock::Keyring(key), Policy::Production)
        .map(|unlocked| unlocked.contents.entries.len())
}
