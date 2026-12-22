//! The vault file's bytes (docs/VAULT-FORMAT.md, "File layout").
//!
//! The parser borrows the file and allocates nothing but the (at most two) slot records, whatever
//! the bytes are; every length it reads is checked against what is left before it is used.

use std::fmt;

use crate::contents::SecretBuf;
use crate::crypto::{self, CHECKSUM_LEN, NONCE_LEN, TAG_LEN, WRAPPED_LEN};
use crate::error::{Damage, VaultError};
use crate::kdf::{ARGON2_VERSION, KdfParams, Policy, SALT_LEN};
use crate::secret::Key32;

/// The first 8 bytes of every vault file, in every format version.
pub const MAGIC: [u8; 8] = *b"MYCMVLT\0";
/// The format version this crate reads and writes.
pub const FORMAT_VERSION: u16 = 1;
/// The largest vault file read or written, in bytes (64 MiB).
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// The bytes every slot's associated data starts with: magic, version, flags, vault id.
const PREFIX_LEN: usize = 8 + 2 + 2 + 16;
pub(crate) const SLOT_PASSWORD: u8 = 1;
pub(crate) const SLOT_KEYRING: u8 = 2;
const PASSWORD_PARAMS_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;
/// The fixed part after the slots: body nonce and body length.
const BODY_HEAD_LEN: usize = NONCE_LEN + 4;

/// The vault's random 128-bit identity, fixed for its life. The platform crate files the keyring
/// key under it in the Secret Service.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultId(pub(crate) [u8; 16]);

impl VaultId {
    /// The id's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for VaultId {
    /// 32 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultId({self})")
    }
}

/// The password slot: the vault key wrapped under the Argon2id key of the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasswordSlot {
    pub(crate) params: KdfParams,
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped: [u8; WRAPPED_LEN],
}

/// The keyring slot: the vault key wrapped under a random key kept in the Secret Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyringSlot {
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped: [u8; WRAPPED_LEN],
}

/// The header: everything before the encrypted contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) vault_id: VaultId,
    pub(crate) generation: u64,
    pub(crate) password: PasswordSlot,
    pub(crate) keyring: Option<KeyringSlot>,
}

impl Header {
    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut prefix = [0u8; PREFIX_LEN];
        let (magic, rest) = prefix.split_at_mut(8);
        magic.copy_from_slice(&MAGIC);
        let (version, rest) = rest.split_at_mut(2);
        version.copy_from_slice(&FORMAT_VERSION.to_be_bytes());
        // Flags: two zero bytes.
        let (_, id) = rest.split_at_mut(2);
        id.copy_from_slice(&self.vault_id.0);
        prefix
    }

    /// The password slot's descriptor: kind, length, parameters (the slot's bytes before its
    /// nonce).
    fn password_descriptor(&self) -> Vec<u8> {
        let p = &self.password;
        let mut out = Vec::with_capacity(3 + PASSWORD_PARAMS_LEN);
        out.push(SLOT_PASSWORD);
        out.extend_from_slice(&(PASSWORD_PARAMS_LEN as u16).to_be_bytes());
        out.push(ARGON2_VERSION);
        out.extend_from_slice(&p.params.memory_kib().to_be_bytes());
        out.extend_from_slice(&p.params.passes().to_be_bytes());
        out.extend_from_slice(&p.params.lanes().to_be_bytes());
        out.extend_from_slice(&p.salt);
        out
    }

    fn keyring_descriptor() -> [u8; 3] {
        [SLOT_KEYRING, 0, 0]
    }

    /// The associated data of the password slot's wrapped key.
    pub(crate) fn password_aad(&self) -> Vec<u8> {
        slot_aad(&self.prefix(), &self.password_descriptor())
    }

    /// The associated data of the keyring slot's wrapped key.
    pub(crate) fn keyring_aad(&self) -> Vec<u8> {
        slot_aad(&self.prefix(), &Self::keyring_descriptor())
    }
}

fn slot_aad(prefix: &[u8], descriptor: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + descriptor.len());
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(descriptor);
    aad
}

/// A parsed file: its header and borrowed views of the parts the body's decryption needs.
#[derive(Debug)]
pub(crate) struct Parsed<'a> {
    pub(crate) header: Header,
    /// Everything before the body ciphertext: the body's associated data.
    pub(crate) body_aad: &'a [u8],
    pub(crate) body_nonce: [u8; NONCE_LEN],
    /// The body ciphertext without its tag.
    pub(crate) body: &'a [u8],
    pub(crate) body_tag: [u8; TAG_LEN],
}

/// A cursor that never reads past the end and never panics.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(VaultError::damaged(Damage::Truncated))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(VaultError::damaged(Damage::Truncated))?;
        self.pos = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        self.take(N)?
            .try_into()
            .map_err(|_| VaultError::damaged(Damage::Truncated))
    }

    fn u8(&mut self) -> Result<u8, VaultError> {
        self.array::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Result<u16, VaultError> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, VaultError> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, VaultError> {
        self.array().map(u64::from_be_bytes)
    }
}

fn malformed(rule: &'static str) -> VaultError {
    VaultError::damaged(Damage::Malformed(rule))
}

/// Parses a vault file. Checks, in this order: magic, size, checksum, version, then the
/// version-1 structure and the password slot's parameter bounds.
pub(crate) fn parse(bytes: &[u8], policy: Policy) -> Result<Parsed<'_>, VaultError> {
    if bytes.len() < MAGIC.len() {
        return Err(if MAGIC.starts_with(bytes) {
            VaultError::damaged(Damage::Truncated)
        } else {
            VaultError::damaged(Damage::NotAVault)
        });
    }
    if bytes.get(..MAGIC.len()) != Some(&MAGIC[..]) {
        return Err(VaultError::damaged(Damage::NotAVault));
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(VaultError::damaged(Damage::TooLarge));
    }
    // The envelope every version keeps: magic, a 2-byte version, ..., a BLAKE2b-256 checksum of
    // everything before it. A damaged version field is therefore reported as damage, never
    // mistaken for a newer format.
    if bytes.len() < MAGIC.len() + 2 + CHECKSUM_LEN {
        return Err(VaultError::damaged(Damage::Truncated));
    }
    let (covered, stored) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
    if crypto::checksum(covered) != stored {
        return Err(VaultError::damaged(Damage::ChecksumMismatch));
    }

    let mut r = Reader {
        bytes: covered,
        pos: MAGIC.len(),
    };
    let version = r.u16()?;
    if version == 0 {
        return Err(malformed("format version 0"));
    }
    if version > FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion {
            found: version,
            supported: FORMAT_VERSION,
        });
    }
    if r.u16()? != 0 {
        return Err(malformed("unknown flags"));
    }
    let vault_id = VaultId(r.array()?);
    let generation = r.u64()?;
    let slot_count = r.u8()?;
    if !(1..=2).contains(&slot_count) {
        return Err(malformed("slot count is not 1 or 2"));
    }

    // Slot 1: the password slot, always first.
    if r.u8()? != SLOT_PASSWORD {
        return Err(malformed("the first slot is not the password slot"));
    }
    if usize::from(r.u16()?) != PASSWORD_PARAMS_LEN {
        return Err(malformed("password slot parameters of the wrong length"));
    }
    if r.u8()? != ARGON2_VERSION {
        return Err(malformed("Argon2 version is not 0x13"));
    }
    let params = KdfParams::unchecked(r.u32()?, r.u32()?, r.u32()?);
    let salt = r.array()?;
    let password = PasswordSlot {
        params,
        salt,
        nonce: r.array()?,
        wrapped: r.array()?,
    };

    // Slot 2: the keyring slot, if present.
    let keyring = if slot_count == 2 {
        if r.u8()? != SLOT_KEYRING {
            return Err(malformed("the second slot is not the keyring slot"));
        }
        if r.u16()? != 0 {
            return Err(malformed("keyring slot parameters of the wrong length"));
        }
        Some(KeyringSlot {
            nonce: r.array()?,
            wrapped: r.array()?,
        })
    } else {
        None
    };

    let body_nonce = r.array()?;
    let body_len = usize::try_from(r.u32()?).map_err(|_| malformed("body length"))?;
    let body_aad = covered.get(..r.pos).ok_or(malformed("body"))?;
    if body_len < TAG_LEN {
        return Err(malformed("body shorter than its tag"));
    }
    let body = r.take(body_len - TAG_LEN)?;
    let body_tag = r.array()?;
    if r.pos != covered.len() {
        return Err(malformed("bytes after the body"));
    }

    // Checked last, so a damaged file is reported as damaged rather than as refused parameters.
    params.check(policy)?;

    Ok(Parsed {
        header: Header {
            vault_id,
            generation,
            password,
            keyring,
        },
        body_aad,
        body_nonce,
        body,
        body_tag,
    })
}

/// Writes a vault file: the header, `plaintext` encrypted under `vault_key` with a fresh
/// `body_nonce`, and the checksum. `plaintext` is encrypted in place and holds ciphertext
/// afterwards.
pub(crate) fn encode(
    header: &Header,
    body_nonce: &[u8; NONCE_LEN],
    vault_key: &Key32,
    plaintext: &mut SecretBuf,
) -> Result<Vec<u8>, VaultError> {
    let body_len = plaintext
        .as_slice()
        .len()
        .checked_add(TAG_LEN)
        .ok_or(VaultError::TooLarge)?;
    let body_len_u32 = u32::try_from(body_len).map_err(|_| VaultError::TooLarge)?;
    let slots_len = 3
        + PASSWORD_PARAMS_LEN
        + NONCE_LEN
        + WRAPPED_LEN
        + header
            .keyring
            .as_ref()
            .map_or(0, |_| 3 + NONCE_LEN + WRAPPED_LEN);
    let total = PREFIX_LEN + 8 + 1 + slots_len + BODY_HEAD_LEN + body_len + CHECKSUM_LEN;
    if total > MAX_FILE_BYTES {
        return Err(VaultError::TooLarge);
    }

    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| VaultError::TooLarge)?;
    out.extend_from_slice(&header.prefix());
    out.extend_from_slice(&header.generation.to_be_bytes());
    out.push(if header.keyring.is_some() { 2 } else { 1 });
    out.extend_from_slice(&header.password_descriptor());
    out.extend_from_slice(&header.password.nonce);
    out.extend_from_slice(&header.password.wrapped);
    if let Some(keyring) = &header.keyring {
        out.extend_from_slice(&Header::keyring_descriptor());
        out.extend_from_slice(&keyring.nonce);
        out.extend_from_slice(&keyring.wrapped);
    }
    out.extend_from_slice(body_nonce);
    out.extend_from_slice(&body_len_u32.to_be_bytes());

    let tag = crypto::seal(vault_key, body_nonce, &out, plaintext.as_mut_slice())?;
    out.extend_from_slice(plaintext.as_slice());
    out.extend_from_slice(&tag);
    let checksum = crypto::checksum(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

/// What can be learnt about a vault file without opening it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VaultInfo {
    /// The vault's identity.
    pub vault_id: VaultId,
    /// How many times it has been saved.
    pub generation: u64,
    /// The password slot's Argon2id parameters.
    pub password_kdf: KdfParams,
    /// Whether the desktop keyring can unlock it.
    pub has_keyring_slot: bool,
}

/// Reads what a vault file says about itself without opening it: checks the structure, the
/// checksum, the version and the parameter bounds exactly as opening does.
///
/// # Errors
/// The errors of opening that come before any key is needed: [`VaultError::Damaged`],
/// [`VaultError::UnsupportedVersion`], [`VaultError::KdfParamsRejected`].
pub fn inspect(bytes: &[u8]) -> Result<VaultInfo, VaultError> {
    let parsed = parse(bytes, Policy::Production)?;
    Ok(VaultInfo {
        vault_id: parsed.header.vault_id,
        generation: parsed.header.generation,
        password_kdf: parsed.header.password.params,
        has_keyring_slot: parsed.header.keyring.is_some(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::contents::{self, Contents};

    pub(crate) fn sample_header(keyring: bool) -> Header {
        Header {
            vault_id: VaultId([0x11; 16]),
            generation: 7,
            password: PasswordSlot {
                params: KdfParams::test(64, 1),
                salt: [0x22; 16],
                nonce: [0x33; 24],
                wrapped: [0x44; 48],
            },
            keyring: keyring.then_some(KeyringSlot {
                nonce: [0x55; 24],
                wrapped: [0x66; 48],
            }),
        }
    }

    pub(crate) fn sample_file(keyring: bool) -> Vec<u8> {
        let mut key = Key32::zeroed();
        key.expose_mut().copy_from_slice(&[0x77; 32]);
        let mut plaintext = contents::encode(&Contents::default()).unwrap();
        encode(&sample_header(keyring), &[0x88; 24], &key, &mut plaintext).unwrap()
    }

    fn reseal(bytes: &mut [u8]) {
        let n = bytes.len() - CHECKSUM_LEN;
        let sum = crypto::checksum(&bytes[..n]);
        bytes[n..].copy_from_slice(&sum);
    }

    #[test]
    fn layout_round_trip() {
        for keyring in [false, true] {
            let bytes = sample_file(keyring);
            let parsed = parse(&bytes, Policy::TestVectors).unwrap();
            assert_eq!(parsed.header, sample_header(keyring));
            assert_eq!(parsed.body_nonce, [0x88; 24]);
            assert_eq!(&bytes[..8], b"MYCMVLT\0");
            assert_eq!(&bytes[8..10], &[0, 1]);
            // Production refuses the test parameters.
            assert!(matches!(
                parse(&bytes, Policy::Production),
                Err(VaultError::KdfParamsRejected {
                    memory_kib: 64,
                    passes: 1,
                    lanes: 4
                })
            ));
        }
    }

    #[test]
    fn sizes_of_the_fixed_parts() {
        // prefix 28 + generation 8 + count 1 + password slot (3 + 29 + 24 + 48) + body head 28
        // + empty contents (10) + tag 16 + checksum 32.
        assert_eq!(
            sample_file(false).len(),
            28 + 8 + 1 + 104 + 28 + 10 + 16 + 32
        );
        // The keyring slot adds 3 + 24 + 48.
        assert_eq!(sample_file(true).len(), sample_file(false).len() + 75);
    }

    #[test]
    fn checks_come_in_order() {
        let good = sample_file(true);
        let damage = |bytes: &[u8]| match parse(bytes, Policy::TestVectors) {
            Err(VaultError::Damaged { damage, .. }) => damage,
            other => panic!("not damage: {other:?}"),
        };
        assert_eq!(damage(&[]), Damage::Truncated);
        assert_eq!(damage(b"MYCM"), Damage::Truncated);
        assert_eq!(damage(b"PK\x03\x04"), Damage::NotAVault);
        assert_eq!(damage(b"not a vault at all, longer"), Damage::NotAVault);
        assert_eq!(damage(&good[..good.len() - 1]), Damage::ChecksumMismatch);
        assert_eq!(damage(&good[..20]), Damage::Truncated);
        let mut flipped = good.clone();
        flipped[9] ^= 0x02; // version 1 -> 3, but the checksum catches it first
        assert_eq!(damage(&flipped), Damage::ChecksumMismatch);

        // A correctly checksummed newer version is refused as newer, untouched.
        let mut newer = good.clone();
        newer[8..10].copy_from_slice(&2u16.to_be_bytes());
        reseal(&mut newer);
        assert!(matches!(
            parse(&newer, Policy::TestVectors),
            Err(VaultError::UnsupportedVersion {
                found: 2,
                supported: 1
            })
        ));
        let mut zero = good.clone();
        zero[8..10].copy_from_slice(&[0, 0]);
        reseal(&mut zero);
        assert!(matches!(damage(&zero), Damage::Malformed(_)));
        let mut flags = good.clone();
        flags[11] = 1;
        reseal(&mut flags);
        assert!(matches!(damage(&flags), Damage::Malformed(_)));
        let mut count = good.clone();
        count[36] = 3;
        reseal(&mut count);
        assert!(matches!(damage(&count), Damage::Malformed(_)));
        let mut trailing = good[..good.len() - CHECKSUM_LEN].to_vec();
        trailing.push(0);
        trailing.extend_from_slice(&[0; CHECKSUM_LEN]);
        reseal(&mut trailing);
        assert!(matches!(damage(&trailing), Damage::Malformed(_)));
    }

    #[test]
    fn too_large_is_refused_before_hashing() {
        let mut big = vec![0u8; MAX_FILE_BYTES + 1];
        big[..8].copy_from_slice(&MAGIC);
        assert!(matches!(
            parse(&big, Policy::TestVectors),
            Err(VaultError::Damaged {
                damage: Damage::TooLarge,
                ..
            })
        ));
    }

    #[test]
    fn parameter_bounds_are_enforced_on_read() {
        let mut bytes = sample_file(false);
        // Memory (offset 28+8+1+3+1 = 41) set to 2 GiB.
        bytes[41..45].copy_from_slice(&(2 * 1024 * 1024u32).to_be_bytes());
        reseal(&mut bytes);
        assert!(matches!(
            parse(&bytes, Policy::TestVectors),
            Err(VaultError::KdfParamsRejected { .. })
        ));
    }

    #[test]
    fn vault_id_display() {
        let id = VaultId([0xab; 16]);
        assert_eq!(id.to_string(), "ab".repeat(16));
    }

    #[test]
    fn inspect_reports_and_applies_production_bounds() {
        assert!(matches!(
            inspect(&sample_file(true)),
            Err(VaultError::KdfParamsRejected { .. })
        ));
    }
}
