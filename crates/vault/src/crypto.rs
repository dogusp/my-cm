//! XChaCha20-Poly1305, BLAKE2b-256 and random bytes: thin wrappers around the RustCrypto crates,
//! so the rest of the crate never touches a primitive directly.

use blake2::{Blake2b256, Digest};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::secret::{KEY_LEN, Key32};

/// XChaCha20-Poly1305's nonce length: 192 bits, safe to choose at random for every message.
pub const NONCE_LEN: usize = 24;
/// Poly1305's tag length.
pub const TAG_LEN: usize = 16;
/// A wrapped key: the 32-byte key encrypted, followed by its tag.
pub(crate) const WRAPPED_LEN: usize = KEY_LEN + TAG_LEN;
/// BLAKE2b-256's output length.
pub(crate) const CHECKSUM_LEN: usize = 32;

/// Fills an array from the kernel's random number generator.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Random)?;
    Ok(bytes)
}

/// Encrypts `buffer` in place and returns the tag.
pub(crate) fn seal(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], VaultError> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let tag = cipher
        .encrypt_inout_detached(<&XNonce>::from(nonce), aad, buffer.into())
        // Only a message longer than 256 GiB fails; the vault's limits are far below.
        .map_err(|_| VaultError::TooLarge)?;
    Ok(tag.into())
}

/// Checks the tag and decrypts `buffer` in place. On failure `buffer` is left as it was (the
/// tag is checked before anything is decrypted), so no unauthenticated plaintext is ever seen.
pub(crate) fn open(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AuthenticationFailed> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    cipher
        .decrypt_inout_detached(
            <&XNonce>::from(nonce),
            aad,
            buffer.into(),
            <&Tag>::from(tag),
        )
        .map_err(|_| AuthenticationFailed)
}

/// A tag did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthenticationFailed;

/// Encrypts the 32-byte `key` under `kek`: the 48 bytes of a key slot.
///
/// The key is encrypted in a buffer that is wiped when it is dropped, so no copy of it in the
/// clear is left behind, even on the (unreachable) error path.
pub(crate) fn wrap_key(
    kek: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    key: &Key32,
) -> Result<[u8; WRAPPED_LEN], VaultError> {
    let mut body = Zeroizing::new([0u8; KEY_LEN]);
    body.copy_from_slice(key.expose());
    let tag = seal(kek, nonce, aad, body.as_mut_slice())?;
    let mut wrapped = [0u8; WRAPPED_LEN];
    let (ciphertext, tag_out) = wrapped.split_at_mut(KEY_LEN);
    ciphertext.copy_from_slice(body.as_slice());
    tag_out.copy_from_slice(&tag);
    Ok(wrapped)
}

/// Decrypts a key slot's 48 bytes under `kek`. The key is decrypted directly into its wiped
/// heap home.
pub(crate) fn unwrap_key(
    kek: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    wrapped: &[u8; WRAPPED_LEN],
) -> Result<Key32, AuthenticationFailed> {
    let (body, tag) = wrapped.split_at(KEY_LEN);
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| AuthenticationFailed)?;
    let mut key = Key32::zeroed();
    key.expose_mut().copy_from_slice(body);
    open(kek, nonce, aad, key.expose_mut(), tag)?;
    Ok(key)
}

/// BLAKE2b-256 of `bytes` (unkeyed): the file's checksum.
pub(crate) fn checksum(bytes: &[u8]) -> [u8; CHECKSUM_LEN] {
    Blake2b256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(bytes: &[u8]) -> Key32 {
        let mut key = Key32::zeroed();
        key.expose_mut().copy_from_slice(bytes);
        key
    }

    /// The AEAD_XChaCha20_Poly1305 test vector of draft-irtf-cfrg-xchacha-03, appendix A.3.1:
    /// the construction the vault uses is the standard one.
    #[test]
    fn xchacha20poly1305_matches_the_draft() {
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let k = key(&unhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ));
        let nonce: [u8; 24] = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let mut buffer = plaintext.to_vec();
        let tag = seal(&k, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(
            buffer,
            unhex(
                "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
                 731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
                 2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
                 21f9664c97637da9768812f615c68b13b52e"
            )
        );
        assert_eq!(tag.to_vec(), unhex("c0875924c1c7987947deafd8780acf49"));
        open(&k, &nonce, &aad, &mut buffer, &tag).unwrap();
        assert_eq!(buffer, plaintext);
    }

    #[test]
    fn open_refuses_any_change_and_leaves_the_ciphertext() {
        let k = key(&[9; 32]);
        let nonce = [1; 24];
        let mut buffer = b"secret".to_vec();
        let tag = seal(&k, &nonce, b"aad", &mut buffer).unwrap();
        let ciphertext = buffer.clone();

        let mut changed = buffer.clone();
        changed[0] ^= 1;
        let before = changed.clone();
        assert_eq!(
            open(&k, &nonce, b"aad", &mut changed, &tag),
            Err(AuthenticationFailed)
        );
        assert_eq!(changed, before, "nothing is decrypted when the tag fails");

        let mut copy = ciphertext.clone();
        assert!(open(&k, &nonce, b"aaD", &mut copy, &tag).is_err());
        let mut copy = ciphertext.clone();
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert!(open(&k, &nonce, b"aad", &mut copy, &bad_tag).is_err());
        let mut copy = ciphertext.clone();
        assert!(open(&k, &[2; 24], b"aad", &mut copy, &tag).is_err());
        let mut copy = ciphertext;
        assert!(open(&key(&[8; 32]), &nonce, b"aad", &mut copy, &tag).is_err());
    }

    #[test]
    fn wrap_and_unwrap() {
        let kek = key(&[5; 32]);
        let inner = key(&[6; 32]);
        let wrapped = wrap_key(&kek, &[7; 24], b"slot", &inner).unwrap();
        assert_ne!(&wrapped[..32], &[6; 32]);
        let back = unwrap_key(&kek, &[7; 24], b"slot", &wrapped).unwrap();
        assert_eq!(back.expose(), &[6; 32]);
        assert!(unwrap_key(&key(&[4; 32]), &[7; 24], b"slot", &wrapped).is_err());
        assert!(unwrap_key(&kek, &[7; 24], b"slot2", &wrapped).is_err());
    }

    /// BLAKE2b-256 of the empty string (RFC 7693's BLAKE2b with a 32-byte digest).
    #[test]
    fn checksum_is_blake2b_256() {
        assert_eq!(
            checksum(b"").to_vec(),
            unhex("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
        );
    }
}
