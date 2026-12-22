//! Public keys and host certificates as a server offers them, with fingerprints printed exactly
//! like `ssh-keygen -l` (OpenSSH 10.6p1).

use std::fmt;

use base64ct::{Base64, Base64Unpadded, Encoding};
use signature::Verifier;
use ssh_key::public::KeyData;
use ssh_key::{Certificate, EcdsaCurve, HashAlg};

use crate::error::{KeyError, algorithm_name};

/// The largest key or certificate blob accepted, in bytes.
///
/// Generous for every real host key: an RSA-16384 key is about 2 KiB, an ML-DSA-44+Ed25519
/// certificate signed by a CA of the same kind about 5.5 KiB, and OpenSSH caps a certificate at
/// 256 principals. A message from a worker (64 KiB, ARCHITECTURE section 2.4) carries one blob.
pub const MAX_KEY_BLOB: usize = 32 * 1024;

/// The CA signature algorithms verified when a certificate is read: OpenSSH 10.6p1's default
/// `CASignatureAlgorithms`, all of which `ssh-key` verifies with the features enabled here.
const VERIFIABLE_SIGNATURES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-mldsa44-ed25519",
];

/// The RSA modulus sizes OpenSSH 10.6 reads: `SSH_RSA_MINIMUM_MODULUS_SIZE` and
/// `SSHBUF_MAX_BIGNUM` bytes (`sshkey_check_rsa_length`).
const RSA_MIN_BITS: u32 = 1024;
const RSA_MAX_BITS: u32 = 16_384;
/// The largest RSA modulus `ssh-key`'s verifier accepts (`rsa::PublicKey::MAX_SIZE`); larger
/// CA keys, up to [`RSA_MAX_BITS`], are verified here directly.
const SSH_KEY_RSA_MAX_BITS: u32 = 8192;

/// OpenSSH refuses a certificate with more principals than this (`SSHKEY_CERT_MAX_PRINCIPALS`).
const MAX_PRINCIPALS: usize = 256;

/// A plain public key: never a certificate.
///
/// Two keys are equal when their type and key material are equal, as OpenSSH's
/// `sshkey_equal_public` compares them; comments play no part.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    data: KeyData,
}

impl PublicKey {
    /// Reads a plain public key from its SSH wire encoding (RFC 4253 section 6.6).
    ///
    /// # Errors
    /// [`KeyError`] when the blob is too large, malformed, a certificate, or of a type OpenSSH
    /// 10.6 does not accept as a host key.
    pub fn from_wire(blob: &[u8]) -> Result<Self, KeyError> {
        check_blob_size(blob)?;
        let key = ssh_key::PublicKey::from_bytes(blob).map_err(KeyError::Malformed)?;
        Self::from_key_data(key.key_data().clone())
    }

    /// Reads a public key in OpenSSH's one-line format, `<type> <base64> [comment]`, as in a
    /// `.pub` file; the comment is dropped.
    ///
    /// # Errors
    /// As [`PublicKey::from_wire`], and when the named type differs from the encoded one.
    pub fn from_openssh(line: &str) -> Result<Self, KeyError> {
        let mut fields = line.split_ascii_whitespace();
        let (Some(name), Some(encoded)) = (fields.next(), fields.next()) else {
            return Err(KeyError::NotOneLine);
        };
        let key = decode_key_fields(name.as_bytes(), encoded.as_bytes())?;
        Ok(key)
    }

    pub(crate) fn from_key_data(data: KeyData) -> Result<Self, KeyError> {
        match &data {
            KeyData::Certificate(_) => Err(KeyError::UnexpectedCertificate),
            KeyData::Ed25519(_)
            | KeyData::Ecdsa(_)
            | KeyData::Rsa(_)
            | KeyData::SkEd25519(_)
            | KeyData::SkEcdsaSha2NistP256(_)
            | KeyData::MlDsa44Ed25519(_) => {
                if let KeyData::Rsa(rsa) = &data {
                    let bits = significant_bits(rsa.n().as_bytes());
                    if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                        return Err(KeyError::RsaKeyLength {
                            bits: u64::from(bits),
                        });
                    }
                }
                Ok(Self { data })
            }
            other => Err(KeyError::UnsupportedType(algorithm_name(
                other.algorithm().as_str(),
            ))),
        }
    }

    /// The key's type name on the wire, such as `ssh-ed25519` or `ecdsa-sha2-nistp256`
    /// (`ssh-rsa` for every RSA key, whatever hash its signatures use).
    #[must_use]
    pub fn algorithm(&self) -> String {
        self.data.algorithm().as_str().to_owned()
    }

    /// The short type OpenSSH prints, such as `ED25519`, `ECDSA`, `RSA`, `ED25519-SK`
    /// (`sshkey_type`, the parenthesised word of `ssh-keygen -l`).
    #[must_use]
    pub fn key_type(&self) -> &'static str {
        match &self.data {
            KeyData::Ed25519(_) => "ED25519",
            KeyData::Ecdsa(_) => "ECDSA",
            KeyData::Rsa(_) => "RSA",
            KeyData::SkEd25519(_) => "ED25519-SK",
            KeyData::SkEcdsaSha2NistP256(_) => "ECDSA-SK",
            KeyData::MlDsa44Ed25519(_) => "MLDSA44-ED25519",
            _ => "UNKNOWN",
        }
    }

    /// The key size in bits as `ssh-keygen -l` prints it (`sshkey_size`): the modulus length for
    /// RSA, the curve for ECDSA, 256 for Ed25519 and the FIDO types, 512 for ML-DSA-44+Ed25519.
    #[must_use]
    pub fn bits(&self) -> u32 {
        match &self.data {
            KeyData::Ed25519(_) | KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_) => 256,
            KeyData::Ecdsa(key) => match key.curve() {
                EcdsaCurve::NistP256 => 256,
                EcdsaCurve::NistP384 => 384,
                EcdsaCurve::NistP521 => 521,
            },
            KeyData::Rsa(key) => significant_bits(key.n().as_bytes()),
            KeyData::MlDsa44Ed25519(_) => 512,
            _ => 0,
        }
    }

    /// The SHA-256 fingerprint of the key's wire encoding.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        let fingerprint = self.data.fingerprint(HashAlg::Sha256);
        let mut digest = [0u8; 32];
        if let Some(bytes) = fingerprint.sha256() {
            digest = bytes;
        }
        Fingerprint(digest)
    }

    /// The SSH wire encoding of the key.
    ///
    /// # Errors
    /// [`KeyError::Malformed`] if the key cannot be encoded (it was decoded, so this does not
    /// happen for keys this crate made).
    pub fn to_wire(&self) -> Result<Vec<u8>, KeyError> {
        ssh_key::PublicKey::from(self.data.clone())
            .to_bytes()
            .map_err(KeyError::Malformed)
    }

    /// `<type> <base64>`, the key part of a known_hosts line or a `.pub` file.
    ///
    /// # Errors
    /// As [`PublicKey::to_wire`].
    pub fn to_openssh(&self) -> Result<String, KeyError> {
        let blob = self.to_wire()?;
        Ok(format!(
            "{} {}",
            self.data.algorithm().as_str(),
            Base64::encode_string(&blob)
        ))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({} {})", self.key_type(), self.fingerprint())
    }
}

/// The number of bits of a big-endian unsigned integer, leading zero bytes ignored.
fn significant_bits(bytes: &[u8]) -> u32 {
    let Some(start) = bytes.iter().position(|&b| b != 0) else {
        return 0;
    };
    let rest = &bytes[start..];
    let len = u32::try_from(rest.len()).unwrap_or(u32::MAX / 8);
    len.saturating_mul(8)
        .saturating_sub(rest.first().map_or(0, |b| b.leading_zeros()))
}

/// Decodes `<type> <base64>` and checks that the type named matches the type encoded, as
/// OpenSSH's `sshkey_read` does.
pub(crate) fn decode_key_fields(name: &[u8], encoded: &[u8]) -> Result<PublicKey, KeyError> {
    // Base64 of the largest blob, with padding.
    if encoded.len() > MAX_KEY_BLOB.div_ceil(3) * 4 {
        return Err(KeyError::TooLarge {
            len: encoded.len() / 4 * 3,
            max: MAX_KEY_BLOB,
        });
    }
    let blob = Base64::decode_vec(std::str::from_utf8(encoded).map_err(|_| KeyError::BadBase64)?)
        .map_err(|_| KeyError::BadBase64)?;
    let key = PublicKey::from_wire(&blob)?;
    if key.data.algorithm().as_str().as_bytes() != name {
        return Err(KeyError::TypeMismatch {
            named: algorithm_name(&String::from_utf8_lossy(name)),
            encoded: algorithm_name(&key.algorithm()),
        });
    }
    Ok(key)
}

fn check_blob_size(blob: &[u8]) -> Result<(), KeyError> {
    if blob.len() > MAX_KEY_BLOB {
        return Err(KeyError::TooLarge {
            len: blob.len(),
            max: MAX_KEY_BLOB,
        });
    }
    Ok(())
}

/// A SHA-256 key fingerprint.
///
/// Displays as OpenSSH prints it: `SHA256:` and the digest in Base64 without padding
/// (`ssh-keygen -l`, `sshkey_fingerprint` with `SSH_FP_BASE64`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The 32-byte digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA256:{}", Base64Unpadded::encode_string(&self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// What a server offered as its host key: a plain key or an OpenSSH host certificate.
#[derive(Debug, Clone)]
pub enum HostKey {
    /// A plain public key.
    Plain(PublicKey),
    /// A `*-cert-v01@openssh.com` certificate (OpenSSH `PROTOCOL.certkeys`).
    Certificate(Box<HostCertificate>),
}

impl HostKey {
    /// Reads the host key blob a server sent in its key exchange reply (RFC 4253 section 8,
    /// `K_S`), as the worker passes it on.
    ///
    /// A certificate's CA signature is verified here, over the exact bytes received, as OpenSSH
    /// does when it decodes one (`cert_parse` in `sshkey.c`): a certificate whose signature does
    /// not verify is refused outright, never downgraded to its plain key.
    ///
    /// # Errors
    /// [`KeyError`] for oversized, malformed or unsupported blobs and for certificates that are
    /// not valid certificates of any kind (bad signature, CA that is itself a certificate,
    /// unknown certificate type, too many principals).
    pub fn from_wire(blob: &[u8]) -> Result<Self, KeyError> {
        check_blob_size(blob)?;
        let key = ssh_key::PublicKey::from_bytes(blob).map_err(KeyError::Malformed)?;
        match key.key_data() {
            KeyData::Certificate(certificate) => Ok(Self::Certificate(Box::new(
                HostCertificate::new(certificate, blob)?,
            ))),
            data => Ok(Self::Plain(PublicKey::from_key_data(data.clone())?)),
        }
    }

    /// The plain public key: the key itself, or the key a certificate certifies.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        match self {
            Self::Plain(key) => key,
            Self::Certificate(certificate) => certificate.key(),
        }
    }

    /// The certificate, when one was offered.
    #[must_use]
    pub fn certificate(&self) -> Option<&HostCertificate> {
        match self {
            Self::Plain(_) => None,
            Self::Certificate(certificate) => Some(certificate),
        }
    }

    /// The fingerprint of the plain key, as `ssh-keygen -l` prints it for a certificate too.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.public_key().fingerprint()
    }
}

/// Whether a certificate is for a user or for a host (`PROTOCOL.certkeys`: 1 user, 2 host).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateKind {
    /// `SSH_CERT_TYPE_USER`.
    User,
    /// `SSH_CERT_TYPE_HOST`.
    Host,
}

/// An OpenSSH certificate whose CA signature verified. Whether it is valid for a host, now,
/// and signed by a CA the user trusts is decided by [`crate::KnownHosts::check`].
#[derive(Debug, Clone)]
pub struct HostCertificate {
    key: PublicKey,
    ca: PublicKey,
    kind: CertificateKind,
    serial: u64,
    key_id: String,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    critical_options: Vec<String>,
    signature_algorithm: String,
    signature_verified: bool,
}

impl HostCertificate {
    fn new(certificate: &Certificate, blob: &[u8]) -> Result<Self, KeyError> {
        let key = PublicKey::from_key_data(certificate.public_key().clone())?;
        let ca = PublicKey::from_key_data(certificate.signature_key().clone())
            .map_err(|_| KeyError::BadCertificateAuthority)?;
        if certificate.valid_principals().len() > MAX_PRINCIPALS {
            return Err(KeyError::TooManyPrincipals);
        }
        let kind = if certificate.cert_type().is_host() {
            CertificateKind::Host
        } else {
            CertificateKind::User
        };
        let signature_algorithm = certificate.signature().algorithm().as_str().to_owned();
        // Signatures by an algorithm we can verify are verified now; others (SHA-1 RSA,
        // DSA, unknown) are kept unverified and can never be accepted
        // (`crate::cert::check_host_certificate` refuses them), so the plain key is checked
        // instead, as OpenSSH does for a CA algorithm `CASignatureAlgorithms` refuses.
        let signature_verified = VERIFIABLE_SIGNATURES.contains(&signature_algorithm.as_str());
        if signature_verified {
            verify_signature(certificate, blob)?;
        }
        Ok(Self {
            key,
            ca,
            kind,
            serial: certificate.serial(),
            key_id: certificate.key_id().to_owned(),
            principals: certificate.valid_principals().to_vec(),
            valid_after: certificate.valid_after(),
            valid_before: certificate.valid_before(),
            critical_options: certificate.critical_options().keys().cloned().collect(),
            signature_algorithm,
            signature_verified,
        })
    }

    /// The certified key.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The certificate authority's key, which signed the certificate.
    #[must_use]
    pub fn ca(&self) -> &PublicKey {
        &self.ca
    }

    /// User or host certificate.
    #[must_use]
    pub fn kind(&self) -> CertificateKind {
        self.kind
    }

    /// The CA's serial number for the certificate.
    #[must_use]
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// The key identifier the CA wrote (`ssh-keygen -I`). Written by whoever runs the CA:
    /// shown as plain text only.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The host names the certificate is valid for. Items may contain `*` and `?` wildcards.
    /// `PROTOCOL.certkeys` says an empty list means every name, but OpenSSH 10.6 refuses such
    /// host certificates, and so does this crate ([`crate::CertificateProblem::NoPrincipals`]).
    #[must_use]
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// Valid from this time on (seconds since the Unix epoch).
    #[must_use]
    pub fn valid_after(&self) -> u64 {
        self.valid_after
    }

    /// Valid until just before this time (seconds since the Unix epoch).
    #[must_use]
    pub fn valid_before(&self) -> u64 {
        self.valid_before
    }

    /// The names of the critical options. No critical option is defined for host
    /// certificates, so any present makes the certificate unusable (`sshkey_cert_check_host`).
    #[must_use]
    pub fn critical_options(&self) -> &[String] {
        &self.critical_options
    }

    /// The algorithm of the CA's signature, such as `ssh-ed25519` or `rsa-sha2-512`.
    #[must_use]
    pub fn signature_algorithm(&self) -> &str {
        &self.signature_algorithm
    }

    /// Whether the CA signature was verified. It is not for algorithms that are never
    /// accepted (SHA-1 RSA, DSA, unknown ones); such a certificate is never trusted.
    #[must_use]
    pub fn signature_verified(&self) -> bool {
        self.signature_verified
    }
}

/// Verifies the CA signature over the signed part of the blob: everything before the final
/// `string signature` field (`PROTOCOL.certkeys`).
fn verify_signature(certificate: &Certificate, blob: &[u8]) -> Result<(), KeyError> {
    use ssh_key::encoding::Encode;

    let signature = certificate.signature();
    let inner = signature
        .encoded_len()
        .map_err(|_| KeyError::BadCertificateSignature)?;
    // The blob ends with a 32-bit length and the signature it announces.
    let signed_len = blob
        .len()
        .checked_sub(inner)
        .and_then(|n| n.checked_sub(4))
        .ok_or(KeyError::BadCertificateSignature)?;
    let announced = blob
        .get(signed_len..signed_len + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
        .ok_or(KeyError::BadCertificateSignature)?;
    if usize::try_from(announced).ok() != Some(inner) {
        return Err(KeyError::BadCertificateSignature);
    }
    let message = &blob[..signed_len];
    if let KeyData::Rsa(ca) = certificate.signature_key()
        && significant_bits(ca.n().as_bytes()) > SSH_KEY_RSA_MAX_BITS
    {
        return verify_large_rsa(ca, message, signature);
    }
    certificate
        .signature_key()
        .verify(message, signature)
        .map_err(|_| KeyError::BadCertificateSignature)
}

/// RSA PKCS#1 v1.5 verification for CA keys of 8,193 to 16,384 bits, which OpenSSH accepts
/// and `ssh-key` refuses (it builds `rsa::PublicKey` with the default 8,192-bit limit). The
/// same `rsa` crate checks the signature; only the size limit differs.
fn verify_large_rsa(
    ca: &ssh_key::public::RsaPublicKey,
    message: &[u8],
    signature: &ssh_key::Signature,
) -> Result<(), KeyError> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::sha2::{Sha256, Sha512};
    use ssh_key::{Algorithm, HashAlg};

    let bad = |_| KeyError::BadCertificateSignature;
    let n = ca.n().as_bytes();
    let e = ca.e().as_bytes();
    let width = |bytes: &[u8]| u32::try_from(bytes.len() * 8).unwrap_or(u32::MAX);
    let n = rsa::BoxedUint::from_be_slice(n, width(n))
        .map_err(|_| KeyError::BadCertificateSignature)?;
    let e = rsa::BoxedUint::from_be_slice(e, width(e).max(64))
        .map_err(|_| KeyError::BadCertificateSignature)?;
    let key =
        rsa::PublicKey::new_with_size_limits(n, e, RSA_MIN_BITS as usize..=RSA_MAX_BITS as usize)
            .map_err(|_| KeyError::BadCertificateSignature)?;
    let sig = Signature::from_bytes_with_max_len(signature.as_bytes(), RSA_MAX_BITS as usize / 8)
        .map_err(bad)?;
    match signature.algorithm() {
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        } => VerifyingKey::<Sha512>::new(key)
            .verify(message, &sig)
            .map_err(bad),
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        } => VerifyingKey::<Sha256>::new(key)
            .verify(message, &sig)
            .map_err(bad),
        _ => Err(KeyError::BadCertificateSignature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7 c";

    #[test]
    fn reads_a_pub_line_and_prints_like_ssh_keygen() {
        let key = PublicKey::from_openssh(ED25519).unwrap();
        assert_eq!(key.algorithm(), "ssh-ed25519");
        assert_eq!(key.key_type(), "ED25519");
        assert_eq!(key.bits(), 256);
        let fp = key.fingerprint().to_string();
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(fp.len(), 7 + 43);
        assert!(!fp.ends_with('='));
        assert_eq!(
            key.to_openssh().unwrap(),
            ED25519.trim_end_matches(" c").to_owned()
        );
    }

    #[test]
    fn a_mismatched_type_name_is_refused() {
        let line = ED25519.replace("ssh-ed25519 ", "ecdsa-sha2-nistp256 ");
        assert!(matches!(
            PublicKey::from_openssh(&line),
            Err(KeyError::TypeMismatch { .. })
        ));
    }

    #[test]
    fn oversized_and_garbage_blobs_are_refused() {
        assert!(matches!(
            HostKey::from_wire(&vec![0u8; MAX_KEY_BLOB + 1]),
            Err(KeyError::TooLarge { .. })
        ));
        assert!(matches!(
            HostKey::from_wire(&[0, 0, 0, 3, b'a', b'b']),
            Err(KeyError::Malformed(_))
        ));
        assert!(HostKey::from_wire(&[]).is_err());
    }

    #[test]
    fn bits_of_a_big_endian_number() {
        assert_eq!(significant_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(significant_bits(&[0x01, 0x00]), 9);
        assert_eq!(significant_bits(&[0x00]), 0);
        assert_eq!(significant_bits(&[]), 0);
    }
}
