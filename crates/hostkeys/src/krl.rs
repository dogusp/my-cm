//! `RevokedHostKeys` files (`ssh_config(5)`): an OpenSSH key revocation list (KRL,
//! `PROTOCOL.krl`), or, when the file does not start with the KRL magic, a list of public keys
//! one per line. Both are read as OpenSSH 10.6p1 reads them (`sshkey_check_revoked` in
//! `authfile.c`, `ssh_krl_from_blob` and `ssh_krl_check_key` in `krl.c`): any defect makes the
//! whole file unusable, and an unusable file stops every connection (`verify_host_key` in
//! `sshconnect.c`), so nothing is ever accepted on a list that could not be read.
//!
//! A KRL is checked where it lies in memory: it is validated completely when it is read and
//! walked again for each key checked, so its size in memory is its size on disk, at most
//! [`MAX_REVOKED_KEYS_FILE`] bytes, whatever it holds.

use sha1::{Digest, Sha1};

use crate::key::{HostKey, PublicKey};
use crate::store::RevokedKey;

/// The largest `RevokedHostKeys` file read, in bytes.
pub const MAX_REVOKED_KEYS_FILE: u64 = 16 * 1024 * 1024;

/// `KRL_MAGIC`: `SSHKRL\n\0`.
const MAGIC: &[u8; 8] = b"SSHKRL\n\0";
/// `KRL_FORMAT_VERSION`.
const FORMAT_VERSION: u32 = 1;

const SECTION_CERTIFICATES: u8 = 1;
const SECTION_EXPLICIT_KEY: u8 = 2;
const SECTION_FINGERPRINT_SHA1: u8 = 3;
const SECTION_SIGNATURE: u8 = 4;
const SECTION_FINGERPRINT_SHA256: u8 = 5;
const SECTION_EXTENSION: u8 = 255;

const CERT_SERIAL_LIST: u8 = 0x20;
const CERT_SERIAL_RANGE: u8 = 0x21;
const CERT_SERIAL_BITMAP: u8 = 0x22;
const CERT_KEY_ID: u8 = 0x23;
const CERT_EXTENSION: u8 = 0x39;

/// `SSHBUF_MAX_BIGNUM`: the largest bitmap, in bytes, after its sign byte.
const MAX_BITMAP: usize = 16_384 / 8;

/// Why a revoked-keys file cannot be used. The text is fixed: never file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevocationProblem {
    /// The KRL ends inside a field.
    Truncated,
    /// A KRL format version other than 1.
    Version,
    /// A section or subsection type OpenSSH does not know.
    UnknownSection,
    /// A section holds data after its last field.
    TrailingData,
    /// A hash of the wrong length, a string with a NUL in it, or a key that cannot be read.
    BadField,
    /// A serial of zero, a range whose start is after its end, or a bitmap that wraps.
    BadSerial,
    /// An extension marked critical: OpenSSH supports none.
    CriticalExtension,
    /// A line of a key list is not a public key.
    BadKeyLine,
}

impl RevocationProblem {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Truncated => "the revocation list is cut short",
            Self::Version => "the revocation list has an unknown format version",
            Self::UnknownSection => "the revocation list has a section OpenSSH does not know",
            Self::TrailingData => "a section of the revocation list has extra data",
            Self::BadField => "the revocation list has a malformed field",
            Self::BadSerial => "the revocation list has an invalid serial number",
            Self::CriticalExtension => "the revocation list needs an extension OpenSSH lacks",
            Self::BadKeyLine => "a line of the revoked keys file is not a public key",
        }
    }
}

/// A parsed revoked-keys file.
#[derive(Debug, Clone)]
pub(crate) enum Revocations {
    /// A KRL, validated, kept as read.
    Krl(Vec<u8>),
    /// A key list: each key with its line number.
    Keys(Vec<(usize, PublicKey)>),
}

impl Revocations {
    /// Reads a file's contents.
    pub(crate) fn parse(contents: Vec<u8>) -> Result<Self, RevocationProblem> {
        if contents.starts_with(MAGIC) {
            walk(&contents, None)?;
            Ok(Self::Krl(contents))
        } else {
            parse_key_list(&contents).map(Self::Keys)
        }
    }

    /// Whether `offered` is revoked, which key the revocation names, and the line (0 for a
    /// KRL).
    pub(crate) fn check(&self, offered: &HostKey) -> Option<(RevokedKey, usize)> {
        match self {
            Self::Krl(data) => {
                // A key that cannot be encoded again cannot be looked up; it never comes from
                // `from_wire`, but if it did it would be taken as revoked, failing closed.
                let Some(query) = Query::new(offered) else {
                    return Some((RevokedKey::HostKey, 0));
                };
                // Validated when read: a walk cannot fail here, and if it did the key would
                // be taken as revoked, failing closed.
                match walk(data, Some(&query)) {
                    Ok(found) => found.map(|what| (what, 0)),
                    Err(_) => Some((RevokedKey::HostKey, 0)),
                }
            }
            Self::Keys(keys) => {
                let key = offered.public_key();
                let ca = offered.certificate().map(|certificate| certificate.ca());
                keys.iter().find_map(|(line, listed)| {
                    if listed == key {
                        Some((RevokedKey::HostKey, *line))
                    } else if ca == Some(listed) {
                        Some((RevokedKey::CertificateAuthority, *line))
                    } else {
                        None
                    }
                })
            }
        }
    }
}

/// `sshkey_in_file`: blank lines and `#` comments are skipped; every other line must be a
/// public key or a certificate (`sshkey_read`), else the whole file is unusable. RSA keys of a
/// size OpenSSH refuses are skipped, as OpenSSH skips `SSH_ERR_KEY_LENGTH`. A certificate
/// line revokes its certified key.
fn parse_key_list(contents: &[u8]) -> Result<Vec<(usize, PublicKey)>, RevocationProblem> {
    let mut keys = Vec::new();
    for (number, raw) in raw_lines(contents) {
        let line = raw.trim_ascii_start();
        if line.is_empty() || line[0] == b'#' || line[0] == 0 {
            continue;
        }
        let mut fields = line
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|f| !f.is_empty());
        let (Some(name), Some(encoded)) = (fields.next(), fields.next()) else {
            return Err(RevocationProblem::BadKeyLine);
        };
        let encoded = encoded.strip_suffix(b"\r").unwrap_or(encoded);
        match decode_listed(name, encoded) {
            Ok(key) => keys.push((number, key)),
            Err(crate::KeyError::RsaKeyLength { .. }) => {}
            Err(_) => return Err(RevocationProblem::BadKeyLine),
        }
    }
    Ok(keys)
}

/// Lines with their 1-based numbers.
fn raw_lines(contents: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    contents
        .split(|&b| b == b'\n')
        .enumerate()
        .map(|(index, line)| (index + 1, line))
}

/// A key list line's `<type> <base64>`: a plain key, or a certificate (its signature checked,
/// as `sshkey_read` checks it) standing for its certified key.
fn decode_listed(name: &[u8], encoded: &[u8]) -> Result<PublicKey, crate::KeyError> {
    use ssh_key::Algorithm;

    match crate::key::decode_key_fields(name, encoded) {
        Err(crate::KeyError::UnexpectedCertificate) => {}
        other => return other,
    }
    let text = std::str::from_utf8(encoded).map_err(|_| crate::KeyError::BadBase64)?;
    let blob = <base64ct::Base64 as base64ct::Encoding>::decode_vec(text)
        .map_err(|_| crate::KeyError::BadBase64)?;
    let certified = HostKey::from_wire(&blob)?.public_key().clone();
    let mismatch = || crate::KeyError::TypeMismatch {
        named: crate::error::algorithm_name(&String::from_utf8_lossy(name)),
        encoded: crate::error::algorithm_name(&certified.algorithm()),
    };
    let named = std::str::from_utf8(name)
        .ok()
        .and_then(|name| Algorithm::new_certificate(name).ok())
        .ok_or_else(mismatch)?;
    let encoded = Algorithm::new(&certified.algorithm()).map_err(|_| mismatch())?;
    // `ssh-rsa-cert-v01`, `rsa-sha2-256-cert-v01` and `rsa-sha2-512-cert-v01` all name an
    // RSA certificate (`sshkey_type_from_name`).
    let same = match (&named, &encoded) {
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        _ => named == encoded,
    };
    if same { Ok(certified) } else { Err(mismatch()) }
}

/// What a KRL is checked for: the offered key and, for a certificate, its CA.
struct Query {
    key: Hashes,
    certificate: Option<CertificateQuery>,
}

struct CertificateQuery {
    ca: PublicKey,
    ca_hashes: Hashes,
    serial: u64,
    key_id: Vec<u8>,
}

/// A plain key's blob and its SHA-1 and SHA-256 (`sshkey_fingerprint_raw` over the plain
/// key, `plain_key_blob`).
struct Hashes {
    blob: Vec<u8>,
    sha1: [u8; 20],
    sha256: [u8; 32],
}

impl Hashes {
    fn of(key: &PublicKey) -> Option<Self> {
        let blob = key.to_wire().ok()?;
        let sha1: [u8; 20] = Sha1::digest(&blob).into();
        Some(Self {
            sha256: *key.fingerprint().as_bytes(),
            sha1,
            blob,
        })
    }
}

impl Query {
    fn new(offered: &HostKey) -> Option<Self> {
        let certificate = match offered.certificate() {
            Some(certificate) => Some(CertificateQuery {
                ca: certificate.ca().clone(),
                ca_hashes: Hashes::of(certificate.ca())?,
                serial: certificate.serial(),
                key_id: certificate.key_id().as_bytes().to_vec(),
            }),
            None => None,
        };
        Some(Self {
            key: Hashes::of(offered.public_key())?,
            certificate,
        })
    }
}

/// A cursor over SSH wire data (`sshbuf`).
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], RevocationProblem> {
        if self.0.len() < n {
            return Err(RevocationProblem::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, RevocationProblem> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, RevocationProblem> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, RevocationProblem> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn string(&mut self) -> Result<&'a [u8], RevocationProblem> {
        let len = usize::try_from(self.u32()?).map_err(|_| RevocationProblem::Truncated)?;
        self.take(len)
    }

    /// `sshbuf_get_cstring`: a string without a NUL inside.
    fn cstring(&mut self) -> Result<&'a [u8], RevocationProblem> {
        let value = self.string()?;
        if value.contains(&0) {
            return Err(RevocationProblem::BadField);
        }
        Ok(value)
    }
}

/// Validates a KRL and, with a query, finds whether it revokes the key (`ssh_krl_from_blob`,
/// then `ssh_krl_check_key`).
fn walk(data: &[u8], query: Option<&Query>) -> Result<Option<RevokedKey>, RevocationProblem> {
    let mut reader = Reader(data);
    reader.take(MAGIC.len())?;
    if reader.u32()? != FORMAT_VERSION {
        return Err(RevocationProblem::Version);
    }
    reader.u64()?; // krl_version
    reader.u64()?; // generated_date
    reader.u64()?; // flags
    reader.string()?; // reserved
    reader.cstring()?; // comment

    let mut found: Option<RevokedKey> = None;
    let mut note = |what: RevokedKey| {
        // The certified key is checked before its CA (`ssh_krl_check_key`).
        if found.is_none() || what == RevokedKey::HostKey {
            found = Some(what);
        }
    };
    while !reader.is_empty() {
        let kind = reader.u8()?;
        let mut section = Reader(reader.string()?);
        match kind {
            SECTION_CERTIFICATES => {
                if certificate_section(&mut section, query)? {
                    note(RevokedKey::HostKey);
                }
            }
            SECTION_EXPLICIT_KEY | SECTION_FINGERPRINT_SHA1 | SECTION_FINGERPRINT_SHA256 => {
                let expected = match kind {
                    SECTION_FINGERPRINT_SHA1 => 20,
                    SECTION_FINGERPRINT_SHA256 => 32,
                    _ => 0,
                };
                while !section.is_empty() {
                    let blob = section.string()?;
                    if expected != 0 && blob.len() != expected {
                        return Err(RevocationProblem::BadField);
                    }
                    let Some(query) = query else { continue };
                    let matches = |hashes: &Hashes| match kind {
                        SECTION_FINGERPRINT_SHA1 => blob == hashes.sha1,
                        SECTION_FINGERPRINT_SHA256 => blob == hashes.sha256,
                        _ => blob == hashes.blob.as_slice(),
                    };
                    if matches(&query.key) {
                        note(RevokedKey::HostKey);
                    } else if query
                        .certificate
                        .as_ref()
                        .is_some_and(|certificate| matches(&certificate.ca_hashes))
                    {
                        note(RevokedKey::CertificateAuthority);
                    }
                }
            }
            SECTION_EXTENSION => extension(&mut section)?,
            SECTION_SIGNATURE => {
                // `signature_key` was the section; the signature follows as one more
                // string. OpenSSH skips both and does not use them.
                reader.string()?;
                continue;
            }
            _ => return Err(RevocationProblem::UnknownSection),
        }
        if !section.is_empty() {
            return Err(RevocationProblem::TrailingData);
        }
    }
    Ok(found)
}

/// `cert_extension_subsection` and `extension_section`: a name, a critical flag, a value;
/// critical ones are refused since none is supported.
fn extension(section: &mut Reader<'_>) -> Result<(), RevocationProblem> {
    section.cstring()?;
    let critical = section.u8()?;
    section.string()?;
    if !section.is_empty() {
        return Err(RevocationProblem::TrailingData);
    }
    if critical != 0 {
        return Err(RevocationProblem::CriticalExtension);
    }
    Ok(())
}

/// `parse_revoked_certs`, and `is_cert_revoked` for the query when the section's CA is the
/// certificate's CA or the wildcard (an empty CA key).
fn certificate_section(
    section: &mut Reader<'_>,
    query: Option<&Query>,
) -> Result<bool, RevocationProblem> {
    let ca_blob = section.string()?;
    section.string()?; // reserved
    let ca = if ca_blob.is_empty() {
        None
    } else {
        match PublicKey::from_wire(ca_blob) {
            Ok(key) => Some(Some(key)),
            // `sshkey_from_blob` reads a certificate too; it never equals a CA key.
            Err(crate::KeyError::UnexpectedCertificate) => Some(None),
            Err(_) => return Err(RevocationProblem::BadField),
        }
    };
    let certificate = query.and_then(|query| query.certificate.as_ref());
    let applies = certificate.is_some_and(|certificate| match &ca {
        None => true,
        Some(Some(key)) => *key == certificate.ca,
        Some(None) => false,
    });
    // Serial 0 is the default when a CA sets none: never revoked by serial.
    let serial = certificate
        .filter(|_| applies)
        .map(|certificate| certificate.serial)
        .filter(|&serial| serial != 0);
    let key_id = certificate
        .filter(|_| applies)
        .map(|certificate| certificate.key_id.as_slice());

    let mut revoked = false;
    while !section.is_empty() {
        let kind = section.u8()?;
        let mut sub = Reader(section.string()?);
        match kind {
            CERT_SERIAL_LIST => {
                while !sub.is_empty() {
                    let listed = sub.u64()?;
                    if listed == 0 {
                        return Err(RevocationProblem::BadSerial);
                    }
                    revoked |= serial == Some(listed);
                }
            }
            CERT_SERIAL_RANGE => {
                let low = sub.u64()?;
                let high = sub.u64()?;
                if low > high || low == 0 {
                    return Err(RevocationProblem::BadSerial);
                }
                revoked |= serial.is_some_and(|serial| (low..=high).contains(&serial));
            }
            CERT_SERIAL_BITMAP => {
                let offset = sub.u64()?;
                let bitmap = bitmap(sub.string()?)?;
                revoked |= bitmap_revokes(offset, bitmap, serial)?;
            }
            CERT_KEY_ID => {
                while !sub.is_empty() {
                    let listed = sub.cstring()?;
                    revoked |= key_id == Some(listed);
                }
            }
            CERT_EXTENSION => extension(&mut sub)?,
            _ => return Err(RevocationProblem::UnknownSection),
        }
        if !sub.is_empty() {
            return Err(RevocationProblem::TrailingData);
        }
    }
    Ok(revoked)
}

/// `sshbuf_get_bignum2_bytes_direct`: not negative, at most [`MAX_BITMAP`] bytes after a sign
/// byte, leading zeros dropped.
fn bitmap(mpint: &[u8]) -> Result<&[u8], RevocationProblem> {
    if mpint.first().is_some_and(|&b| b & 0x80 != 0) {
        return Err(RevocationProblem::BadField);
    }
    if mpint.len() > MAX_BITMAP + 1 || (mpint.len() == MAX_BITMAP + 1 && mpint[0] != 0) {
        return Err(RevocationProblem::BadField);
    }
    let start = mpint.iter().position(|&b| b != 0).unwrap_or(mpint.len());
    Ok(&mpint[start..])
}

/// Bit `n` of the bitmap (least significant bit of the last byte is bit 0) revokes serial
/// `offset + n`. As OpenSSH does, a bitmap whose highest bit wraps past 2^64 - 1 is refused,
/// and so is revoking serial 0.
fn bitmap_revokes(
    offset: u64,
    bitmap: &[u8],
    serial: Option<u64>,
) -> Result<bool, RevocationProblem> {
    let Some(&top) = bitmap.first() else {
        return Ok(false);
    };
    let bits = (bitmap.len() as u64 - 1) * 8 + u64::from(8 - top.leading_zeros());
    // `nbits` is at most 16,384, so `bits - 1` fits; the last serial must not wrap.
    if bits > 1 && offset.checked_add(bits - 1).is_none() {
        return Err(RevocationProblem::BadSerial);
    }
    let bit = |n: u64| -> bool {
        let index = usize::try_from(n / 8).unwrap_or(usize::MAX);
        bitmap
            .len()
            .checked_sub(1 + index)
            .is_some_and(|byte| bitmap[byte] >> (n % 8) & 1 == 1)
    };
    if offset == 0 && bit(0) {
        return Err(RevocationProblem::BadSerial);
    }
    Ok(serial.is_some_and(|serial| {
        serial
            .checked_sub(offset)
            .is_some_and(|n| n < bits && bit(n))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn header() -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(1u32.to_be_bytes());
        out.extend(7u64.to_be_bytes());
        out.extend(0u64.to_be_bytes());
        out.extend(0u64.to_be_bytes());
        out.extend(string(b""));
        out.extend(string(b"comment"));
        out
    }

    fn with_section(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = header();
        out.push(kind);
        out.extend(string(body));
        out
    }

    #[test]
    fn empty_and_damaged_krls() {
        assert!(Revocations::parse(header()).is_ok());
        let mut wrong = header();
        wrong[11] = 2;
        assert_eq!(
            Revocations::parse(wrong).unwrap_err(),
            RevocationProblem::Version
        );
        let full = header();
        for cut in 8..full.len() {
            assert!(
                Revocations::parse(full[..cut].to_vec()).is_err(),
                "cut at {cut}"
            );
        }
        assert_eq!(
            Revocations::parse(with_section(9, b"")).unwrap_err(),
            RevocationProblem::UnknownSection
        );
        assert_eq!(
            Revocations::parse(with_section(SECTION_FINGERPRINT_SHA1, &string(&[0; 19])))
                .unwrap_err(),
            RevocationProblem::BadField
        );
        let mut critical = string(b"x@example.org");
        critical.push(1);
        critical.extend(string(b""));
        assert_eq!(
            Revocations::parse(with_section(SECTION_EXTENSION, &critical)).unwrap_err(),
            RevocationProblem::CriticalExtension
        );
        let mut optional = string(b"x@example.org");
        optional.push(0);
        optional.extend(string(b""));
        assert!(Revocations::parse(with_section(SECTION_EXTENSION, &optional)).is_ok());
    }

    #[test]
    fn serial_rules() {
        let section = |kind: u8, body: &[u8]| {
            let mut out = string(b"");
            out.extend(string(b""));
            out.push(kind);
            out.extend(string(body));
            with_section(SECTION_CERTIFICATES, &out)
        };
        let range = |lo: u64, hi: u64| {
            let mut body = lo.to_be_bytes().to_vec();
            body.extend(hi.to_be_bytes());
            body
        };
        assert!(Revocations::parse(section(CERT_SERIAL_RANGE, &range(1, 5))).is_ok());
        for (lo, hi) in [(0, 5), (6, 5)] {
            assert_eq!(
                Revocations::parse(section(CERT_SERIAL_RANGE, &range(lo, hi))).unwrap_err(),
                RevocationProblem::BadSerial
            );
        }
        assert_eq!(
            Revocations::parse(section(CERT_SERIAL_LIST, &0u64.to_be_bytes())).unwrap_err(),
            RevocationProblem::BadSerial
        );
        assert_eq!(
            Revocations::parse(section(CERT_SERIAL_LIST, &[0; 7])).unwrap_err(),
            RevocationProblem::Truncated
        );
        let mut extra = range(1, 2);
        extra.push(0);
        assert_eq!(
            Revocations::parse(section(CERT_SERIAL_RANGE, &extra)).unwrap_err(),
            RevocationProblem::TrailingData
        );
        assert_eq!(
            Revocations::parse(section(CERT_KEY_ID, &string(b"a\0b"))).unwrap_err(),
            RevocationProblem::BadField
        );
    }

    #[test]
    fn bitmaps() {
        // 0b101 at offset 10: serials 10 and 12.
        assert_eq!(bitmap_revokes(10, &[5], Some(10)), Ok(true));
        assert_eq!(bitmap_revokes(10, &[5], Some(11)), Ok(false));
        assert_eq!(bitmap_revokes(10, &[5], Some(12)), Ok(true));
        assert_eq!(bitmap_revokes(10, &[5], Some(13)), Ok(false));
        assert_eq!(bitmap_revokes(10, &[5], Some(9)), Ok(false));
        assert_eq!(bitmap_revokes(10, &[1, 0], Some(18)), Ok(true));
        assert_eq!(bitmap_revokes(10, &[], Some(10)), Ok(false));
        assert_eq!(
            bitmap_revokes(0, &[1], None),
            Err(RevocationProblem::BadSerial)
        );
        assert_eq!(bitmap_revokes(0, &[2], Some(1)), Ok(true));
        assert_eq!(
            bitmap_revokes(u64::MAX, &[2], None),
            Err(RevocationProblem::BadSerial)
        );
        assert_eq!(bitmap_revokes(u64::MAX, &[1], Some(u64::MAX)), Ok(true));
        assert_eq!(bitmap(&[0x80]), Err(RevocationProblem::BadField));
        assert_eq!(bitmap(&[0, 0x80]), Ok(&[0x80][..]));
        assert!(bitmap(&vec![1; MAX_BITMAP + 1]).is_err());
        assert!(bitmap(&vec![1; MAX_BITMAP]).is_ok());
    }

    #[test]
    fn key_lists() {
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";
        let text = format!("# revoked\n\n  {KEY} old\r\n");
        let Revocations::Keys(keys) = Revocations::parse(text.into_bytes()).unwrap() else {
            panic!("not a key list");
        };
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].0, 3);
        let offered = HostKey::Plain(PublicKey::from_openssh(KEY).unwrap());
        let list = Revocations::Keys(keys);
        assert_eq!(list.check(&offered), Some((RevokedKey::HostKey, 3)));
        assert!(Revocations::parse(b"garbage\n".to_vec()).is_err());
        assert!(Revocations::parse(b"ssh-ed25519\n".to_vec()).is_err());
    }
}
