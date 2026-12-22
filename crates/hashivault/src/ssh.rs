//! The SSH secrets engine as a certificate authority: sign the user's public key
//! (`POST /v1/<mount>/sign/<role>`) and check the certificate before it is used.
//!
//! The private key never leaves my-cm's main process (ARCHITECTURE section 2.5): only the public
//! key is sent, and the certificate that comes back is public. It is decoded by `ssh-key` with
//! `my-cm-hostkeys`'s bounds, its CA signature verified over the exact bytes received, and it is
//! used only if all of these hold:
//!
//! - it is a user certificate, for exactly the key that was sent;
//! - its principals are exactly the ones asked for; when none were asked for (the role's
//!   default), there is at least one (none means "any user" to OpenSSH) and each is a plain user
//!   name;
//! - it is valid now (the CA's clock may be [`CLOCK_SKEW`] ahead) and not valid for longer than
//!   the time to live asked for, which is always sent ([`DEFAULT_SIGN_TTL`] when the caller names
//!   none), so a role's long default never applies;
//! - its extensions are exactly the ones asked for ([`Extensions::Exactly`]) or, with the role's
//!   defaults ([`Extensions::RoleDefault`]), it grants no permission (`permit-*`,
//!   `no-touch-required`) the caller did not accept;
//! - the serial in the answer is the certificate's;
//! - when the caller knows the CA's key, it is signed by that key.
//!
//! Its critical options (`force-command`, `source-address`) are not refused: the SSH server
//! enforces them, and the caller shows them ([`UserCertificate::critical_options`]) before use.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use http::Method;
use my_cm_hostkeys::{CertificateKind, HostKey, MAX_KEY_BLOB, PublicKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::address::{ApiPath, MountPath, Name};
use crate::client::{Client, check_status};
use crate::error::Error;
use crate::json;
use crate::text::{escape, must_escape};
use crate::transport::{Body, Call};

/// The most principals a request may name (OpenSSH's `SSHKEY_CERT_MAX_PRINCIPALS`).
pub const MAX_PRINCIPALS: usize = 256;
/// The longest principal, in bytes.
pub const MAX_PRINCIPAL_LEN: usize = 255;
/// The most extensions a request may name.
pub const MAX_EXTENSIONS: usize = 64;
/// How far the CA's clock may be ahead of ours: Vault itself back-dates a certificate by 30 s
/// (`not_before_duration`).
pub const CLOCK_SKEW: Duration = Duration::from_secs(60);
/// How long a certificate lives when the caller names no time to live: long enough to sign in
/// through a chain of jump hosts, short enough that a copy of it is soon worthless, and below
/// the maximum of nearly every role (Vault refuses a time to live above the role's `max_ttl`).
/// The certificate is needed only while signing in; a new connection signs a new one.
pub const DEFAULT_SIGN_TTL: Duration = Duration::from_secs(10 * 60);
/// The longest certificate line accepted, in bytes (Base64 of [`MAX_KEY_BLOB`] and a type).
const MAX_LINE: usize = MAX_KEY_BLOB / 3 * 4 + 512;
/// The longest extension name, in bytes.
const MAX_EXTENSION_NAME: usize = 128;
/// The longest extension value, in bytes.
const MAX_EXTENSION_VALUE: usize = 1024;

/// What to ask the SSH engine to sign.
#[derive(Debug, Clone)]
pub struct SignRequest {
    /// The user's public key (the private key stays in the main process).
    pub public_key: PublicKey,
    /// The user names the certificate is for. Empty: the role's default.
    pub valid_principals: Vec<String>,
    /// How long it should live. `None`: [`DEFAULT_SIGN_TTL`], never the role's default, which
    /// may be days.
    pub ttl: Option<Duration>,
    /// The extensions (OpenSSH's permissions) to ask for, or the ones to accept from the role.
    pub extensions: Extensions,
}

impl SignRequest {
    /// A request for `public_key` and `principals` with [`DEFAULT_SIGN_TTL`] and the role's
    /// default extensions, accepting `permit-pty` (a terminal) and `permit-port-forwarding`
    /// (tunnels) from them and refusing a certificate that grants more.
    #[must_use]
    pub fn new(public_key: PublicKey, principals: Vec<String>) -> Self {
        Self {
            public_key,
            valid_principals: principals,
            ttl: None,
            extensions: Extensions::RoleDefault {
                accepted: ["permit-pty", "permit-port-forwarding"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
            },
        }
    }

    fn effective_ttl(&self) -> Duration {
        self.ttl.unwrap_or(DEFAULT_SIGN_TTL)
    }
}

/// The extensions of a signing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extensions {
    /// Ask for none, and take the role's `default_extensions`; the certificate is refused if it
    /// grants a permission (an extension named `permit-…`, or `no-touch-required`) that is not
    /// in `accepted`. This works with roles that list no `allowed_extensions`.
    RoleDefault {
        /// The permissions the caller will take, such as `permit-pty`.
        accepted: BTreeSet<String>,
    },
    /// Ask for exactly these (each must be in the role's `allowed_extensions`); the certificate
    /// must carry exactly these, with these values. Must not be empty: Vault reads an empty set
    /// as "the role's defaults".
    Exactly(BTreeMap<String, String>),
}

/// Whether an extension grants something: OpenSSH's `permit-*` extensions, and
/// `no-touch-required`, which lets a FIDO key sign without a touch.
fn grants(name: &str) -> bool {
    name.starts_with("permit-") || name == "no-touch-required"
}

/// Why a signing request was refused before it was sent, or a certificate after it came back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertificateCheckError {
    /// A principal is empty, too long, or holds a comma, a space or a control character (Vault
    /// separates principals with commas).
    #[error("a user name for the certificate is empty, too long or holds a character it may not")]
    BadPrincipal,
    /// More than [`MAX_PRINCIPALS`] principals or [`MAX_EXTENSIONS`] extensions.
    #[error("too many user names or extensions for one certificate")]
    TooMany,
    /// An extension's name or value holds a character it may not, or an exact set of
    /// extensions is empty.
    #[error("an extension's name or value holds a character it may not")]
    BadExtension,
    /// The extensions are not the ones asked for, or grant a permission that was not accepted.
    #[error("the certificate grants other permissions than the ones asked for")]
    WrongExtensions,
    /// The time to live is zero.
    #[error("the certificate's time to live must be at least one second")]
    ZeroTtl,
    /// The answer was not a certificate `ssh-key` can decode within the bounds.
    #[error("the signed certificate could not be read")]
    Unreadable,
    /// The CA's signature does not verify, or uses an algorithm that is never accepted (SHA-1
    /// RSA, DSA).
    #[error("the certificate's signature is not valid")]
    BadSignature,
    /// A host certificate came back.
    #[error("a host certificate came back instead of a user certificate")]
    NotAUserCertificate,
    /// It certifies another key than the one sent.
    #[error("the certificate is for another key than the one sent")]
    WrongKey,
    /// Its principals are not the ones asked for.
    #[error("the certificate is for other user names than the ones asked for")]
    WrongPrincipals,
    /// It names no principal, which OpenSSH reads as "any user".
    #[error("the certificate names no user")]
    NoPrincipals,
    /// Not valid yet (the CA's clock is more than [`CLOCK_SKEW`] ahead).
    #[error("the certificate is not valid yet")]
    NotYetValid,
    /// Expired.
    #[error("the certificate has expired")]
    Expired,
    /// Valid for longer than the time to live asked for.
    #[error("the certificate is valid for longer than asked")]
    LongerThanAsked,
    /// Signed by another CA than the one expected.
    #[error("the certificate was signed by another authority than expected")]
    WrongAuthority,
    /// The serial in the answer is not the certificate's, or not a hexadecimal number.
    #[error("the answer's serial number is not the certificate's")]
    SerialMismatch,
}

/// A signed user certificate that passed the checks.
#[derive(Debug, Clone)]
pub struct UserCertificate {
    line: String,
    blob: Vec<u8>,
    key: PublicKey,
    ca: PublicKey,
    serial: u64,
    key_id: String,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    /// As the certificate holds them, for the checks.
    raw_extensions: BTreeMap<String, String>,
    /// Escaped, to show.
    extensions: BTreeMap<String, String>,
    critical_options: BTreeMap<String, String>,
}

impl UserCertificate {
    /// The certificate in OpenSSH's one-line format (`<type>-cert-v01@openssh.com <base64>`).
    #[must_use]
    pub fn to_openssh(&self) -> &str {
        &self.line
    }

    /// Its wire encoding, as an SSH client sends it.
    #[must_use]
    pub fn to_wire(&self) -> &[u8] {
        &self.blob
    }

    /// The certified key.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The CA's key.
    #[must_use]
    pub fn ca(&self) -> &PublicKey {
        &self.ca
    }

    /// The serial number.
    #[must_use]
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// The key id Vault wrote, with control, line-separator and direction-changing characters
    /// escaped (shown as plain text only).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The user names it is valid for: plain names (no space, comma, control or
    /// direction-changing character; a certificate with others is refused).
    #[must_use]
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// Valid from (seconds since the Unix epoch).
    #[must_use]
    pub fn valid_after(&self) -> u64 {
        self.valid_after
    }

    /// Valid until just before (seconds since the Unix epoch).
    #[must_use]
    pub fn valid_before(&self) -> u64 {
        self.valid_before
    }

    /// The extensions (`permit-pty`, …), names and values escaped as [`Self::key_id`].
    #[must_use]
    pub fn extensions(&self) -> &BTreeMap<String, String> {
        &self.extensions
    }

    /// The critical options (`force-command`, `source-address`, `verify-required`), enforced
    /// by the SSH server: show them to the user before the certificate is used, since a
    /// `force-command` replaces whatever the session would run. Names and values escaped as
    /// [`Self::key_id`].
    #[must_use]
    pub fn critical_options(&self) -> &BTreeMap<String, String> {
        &self.critical_options
    }

    /// Whether it is valid at `now` (to check again before each use).
    #[must_use]
    pub fn is_valid_at(&self, now: SystemTime) -> bool {
        let now = unix_seconds(now);
        self.valid_after <= now.saturating_add(CLOCK_SKEW.as_secs()) && now < self.valid_before
    }

    /// Whether it may be used to sign in as `user`.
    #[must_use]
    pub fn allows(&self, user: &str) -> bool {
        self.principals.iter().any(|principal| principal == user)
    }

    /// Decodes a certificate from its wire encoding, with the checks [`Client::ssh_sign`] makes
    /// on the one Vault returns: `my-cm-hostkeys`'s bounds, the CA's signature over these exact
    /// bytes, a user certificate, names and values escaped. For a process that receives a
    /// certificate from another (in my-cm, the main process from the vault-client helper) and
    /// checks it again before it uses it, with [`check`](Self::check).
    ///
    /// # Errors
    /// [`CertificateCheckError::Unreadable`], [`CertificateCheckError::BadSignature`] or
    /// [`CertificateCheckError::NotAUserCertificate`].
    pub fn from_wire(blob: &[u8]) -> Result<Self, CertificateCheckError> {
        if blob.len() > MAX_KEY_BLOB {
            return Err(CertificateCheckError::Unreadable);
        }
        let decoded =
            ssh_key::PublicKey::from_bytes(blob).map_err(|_| CertificateCheckError::Unreadable)?;
        let ssh_key::public::KeyData::Certificate(full) = decoded.key_data() else {
            return Err(CertificateCheckError::Unreadable);
        };
        let line = format!(
            "{} {}",
            full.algorithm().to_certificate_type(),
            Base64::encode_string(blob)
        );
        decode_certificate(&line)
    }

    /// Checks the certificate against `request` and `expected_ca` at `now`: the checks
    /// [`Client::ssh_sign`] makes after decoding (the module's documentation), except the
    /// answer's serial number, which only Vault's answer holds.
    ///
    /// # Errors
    /// The [`CertificateCheckError`] of the first check that failed.
    pub fn check(
        &self,
        request: &SignRequest,
        expected_ca: Option<&PublicKey>,
        now: SystemTime,
    ) -> Result<(), CertificateCheckError> {
        check_certificate(self, request, expected_ca, now)
    }
}

#[derive(Serialize)]
struct SignBody<'a> {
    public_key: String,
    cert_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    valid_principals: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extensions: Option<&'a BTreeMap<String, String>>,
}

/// Whether `principal` is a plain user name: Vault separates principals with commas, and a
/// name is shown to the user.
fn principal_ok(principal: &str) -> bool {
    !principal.is_empty()
        && principal.len() <= MAX_PRINCIPAL_LEN
        && !principal
            .chars()
            .any(|c| c == ',' || c.is_whitespace() || must_escape(c))
}

fn extension_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_EXTENSION_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

impl SignRequest {
    /// Checks the request before it is sent.
    fn check(&self) -> Result<(), CertificateCheckError> {
        let extension_count = match &self.extensions {
            Extensions::RoleDefault { accepted } => accepted.len(),
            Extensions::Exactly(extensions) => extensions.len(),
        };
        if self.valid_principals.len() > MAX_PRINCIPALS || extension_count > MAX_EXTENSIONS {
            return Err(CertificateCheckError::TooMany);
        }
        if !self.valid_principals.iter().all(|p| principal_ok(p)) {
            return Err(CertificateCheckError::BadPrincipal);
        }
        match &self.extensions {
            Extensions::RoleDefault { accepted } => {
                if !accepted.iter().all(|name| extension_name_ok(name)) {
                    return Err(CertificateCheckError::BadExtension);
                }
            }
            Extensions::Exactly(extensions) => {
                let all_ok = extensions.iter().all(|(name, value)| {
                    extension_name_ok(name)
                        && value.len() <= MAX_EXTENSION_VALUE
                        && !value.chars().any(must_escape)
                });
                if extensions.is_empty() || !all_ok {
                    return Err(CertificateCheckError::BadExtension);
                }
            }
        }
        if self.ttl.is_some_and(|ttl| ttl.as_secs() == 0) {
            return Err(CertificateCheckError::ZeroTtl);
        }
        Ok(())
    }

    fn body(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let public_key = self
            .public_key
            .to_openssh()
            .map_err(|_| CertificateCheckError::Unreadable)?;
        let body = SignBody {
            public_key,
            cert_type: "user",
            valid_principals: (!self.valid_principals.is_empty())
                .then(|| self.valid_principals.join(",")),
            ttl: Some(format!("{}s", self.effective_ttl().as_secs())),
            extensions: match &self.extensions {
                Extensions::RoleDefault { .. } => None,
                Extensions::Exactly(extensions) => Some(extensions),
            },
        };
        serde_json::to_vec(&body).map(Zeroizing::new).map_err(|_| {
            Error::Malformed(json::Malformed {
                what: "a signing request",
            })
        })
    }
}

impl Client {
    /// Asks the SSH engine at `mount` to sign `request`'s public key with `role`, and checks the
    /// certificate (see the module's documentation) against `expected_ca` if given, at the
    /// current time.
    ///
    /// # Errors
    /// [`Error::Certificate`] for a request refused before sending or a certificate that failed
    /// a check; [`Error::Server`] when Vault refused (a principal the role does not allow: 400);
    /// connection and parse errors.
    pub async fn ssh_sign(
        &mut self,
        token: &crate::VaultToken,
        mount: &MountPath,
        role: &Name,
        request: &SignRequest,
        expected_ca: Option<&PublicKey>,
    ) -> Result<UserCertificate, Error> {
        request.check()?;
        let path = ApiPath::new(
            self.address(),
            mount
                .segments()
                .iter()
                .map(String::as_str)
                .chain(["sign", role.as_str()]),
        );
        let answer = self
            .send(Call {
                method: Method::POST,
                path,
                token: Some(token),
                body: Some(Body::json(request.body()?)),
            })
            .await?;
        parse_signed(
            answer.status,
            &answer.body,
            request,
            expected_ca,
            SystemTime::now(),
        )
    }

    /// The SSH engine's CA public key (`GET /v1/<mount>/public_key`, no token needed), to pin
    /// it the first time and compare signed certificates with it afterwards.
    ///
    /// # Errors
    /// [`Error::Certificate`] if the answer is not one public key; server and connection errors.
    pub async fn ssh_ca_public_key(&mut self, mount: &MountPath) -> Result<PublicKey, Error> {
        let path = ApiPath::new(
            self.address(),
            mount
                .segments()
                .iter()
                .map(String::as_str)
                .chain(["public_key"]),
        );
        let answer = self
            .send(Call {
                method: Method::GET,
                path,
                token: None,
                body: None,
            })
            .await?;
        parse_ca_key(answer.status, &answer.body)
    }
}

#[derive(Deserialize)]
struct SignAnswer {
    data: Option<SignData>,
}

#[derive(Deserialize)]
struct SignData {
    serial_number: String,
    signed_key: String,
}

const SIGN: &str = "a signing request";

/// Parses and checks the answer to a signing request.
pub(crate) fn parse_signed(
    status: u16,
    body: &[u8],
    request: &SignRequest,
    expected_ca: Option<&PublicKey>,
    now: SystemTime,
) -> Result<UserCertificate, Error> {
    check_status(status, body)?;
    let parsed: SignAnswer = json::parse(body, SIGN)?;
    let data = parsed.data.ok_or(json::Malformed { what: SIGN })?;
    let certificate = decode_certificate(&data.signed_key)?;
    if parse_serial(&data.serial_number) != Some(certificate.serial) {
        return Err(CertificateCheckError::SerialMismatch.into());
    }
    check_certificate(&certificate, request, expected_ca, now)?;
    Ok(certificate)
}

/// Vault's serial number: hexadecimal, as `c73f26d2340276aa` or with `:` or `-` between the
/// bytes. Only hexadecimal digits: no sign, no space, no `0x` (`from_str_radix` alone would take
/// a leading `+`).
fn parse_serial(text: &str) -> Option<u64> {
    if text.len() > 64 {
        return None;
    }
    // Separators only between groups of digits: never first, last or doubled.
    let mut digits = String::with_capacity(text.len());
    for group in text.split([':', '-']) {
        if group.is_empty() || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        digits.push_str(group);
    }
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(significant, 16).ok()
}

/// Decodes `<type> <base64> [comment]` into a certificate whose CA signature verified.
pub(crate) fn decode_certificate(line: &str) -> Result<UserCertificate, CertificateCheckError> {
    use CertificateCheckError as E;
    let line = line.trim_end_matches(['\n', '\r']);
    if line.len() > MAX_LINE {
        return Err(E::Unreadable);
    }
    let mut fields = line.split_ascii_whitespace();
    let (Some(type_name), Some(encoded)) = (fields.next(), fields.next()) else {
        return Err(E::Unreadable);
    };
    let blob = Base64::decode_vec(encoded).map_err(|_| E::Unreadable)?;
    // Signature, bounds and key type: the checks the main process applies to host certificates.
    let checked = HostKey::from_wire(&blob).map_err(|error| match error {
        my_cm_hostkeys::KeyError::BadCertificateSignature => E::BadSignature,
        _ => E::Unreadable,
    })?;
    let Some(host_certificate) = checked.certificate() else {
        return Err(E::Unreadable);
    };
    if !host_certificate.signature_verified() {
        return Err(E::BadSignature);
    }
    if host_certificate.kind() != CertificateKind::User {
        return Err(E::NotAUserCertificate);
    }
    // The fields `my-cm-hostkeys` does not keep (extensions, critical option values).
    let decoded = ssh_key::PublicKey::from_bytes(&blob).map_err(|_| E::Unreadable)?;
    let ssh_key::public::KeyData::Certificate(full) = decoded.key_data() else {
        return Err(E::Unreadable);
    };
    if full.algorithm().to_certificate_type() != type_name {
        return Err(E::Unreadable);
    }
    // Escaped to be shown; two names that escape to the same text could not be told apart (one
    // would hide the other), so such a certificate is refused, as KV refuses such fields.
    let escaped = |map: &BTreeMap<String, String>| -> Result<BTreeMap<String, String>, E> {
        let mut shown = BTreeMap::new();
        for (name, value) in map {
            if shown.insert(escape(name), escape(value)).is_some() {
                return Err(E::Unreadable);
            }
        }
        Ok(shown)
    };
    Ok(UserCertificate {
        line: format!("{type_name} {encoded}"),
        key: host_certificate.key().clone(),
        ca: host_certificate.ca().clone(),
        serial: host_certificate.serial(),
        key_id: escape(host_certificate.key_id()),
        principals: host_certificate.principals().to_vec(),
        valid_after: host_certificate.valid_after(),
        valid_before: host_certificate.valid_before(),
        raw_extensions: full.extensions().0.clone(),
        extensions: escaped(&full.extensions().0)?,
        critical_options: escaped(&full.critical_options().0)?,
        blob,
    })
}

/// The checks of a certificate against what was asked for.
pub(crate) fn check_certificate(
    certificate: &UserCertificate,
    request: &SignRequest,
    expected_ca: Option<&PublicKey>,
    now: SystemTime,
) -> Result<(), CertificateCheckError> {
    use CertificateCheckError as E;
    if certificate.key != request.public_key {
        return Err(E::WrongKey);
    }
    if let Some(ca) = expected_ca
        && &certificate.ca != ca
    {
        return Err(E::WrongAuthority);
    }
    if certificate.principals.is_empty() {
        return Err(E::NoPrincipals);
    }
    if !certificate.principals.iter().all(|p| principal_ok(p)) {
        return Err(E::BadPrincipal);
    }
    if !request.valid_principals.is_empty() {
        let mut asked: Vec<&str> = request
            .valid_principals
            .iter()
            .map(String::as_str)
            .collect();
        let mut given: Vec<&str> = certificate.principals.iter().map(String::as_str).collect();
        asked.sort_unstable();
        asked.dedup();
        given.sort_unstable();
        given.dedup();
        if asked != given {
            return Err(E::WrongPrincipals);
        }
    }
    let now_seconds = unix_seconds(now);
    if certificate.valid_after > now_seconds.saturating_add(CLOCK_SKEW.as_secs()) {
        return Err(E::NotYetValid);
    }
    if now_seconds >= certificate.valid_before {
        return Err(E::Expired);
    }
    let latest = now_seconds
        .saturating_add(request.effective_ttl().as_secs())
        .saturating_add(CLOCK_SKEW.as_secs());
    if certificate.valid_before > latest {
        return Err(E::LongerThanAsked);
    }
    match &request.extensions {
        Extensions::Exactly(asked) => {
            if &certificate.raw_extensions != asked {
                return Err(E::WrongExtensions);
            }
        }
        Extensions::RoleDefault { accepted } => {
            if certificate
                .raw_extensions
                .keys()
                .any(|name| grants(name) && !accepted.contains(name))
            {
                return Err(E::WrongExtensions);
            }
        }
    }
    Ok(())
}

/// Parses the CA key answer: one public key line, as text.
pub(crate) fn parse_ca_key(status: u16, body: &[u8]) -> Result<PublicKey, Error> {
    check_status(status, body)?;
    let text = std::str::from_utf8(body).map_err(|_| CertificateCheckError::Unreadable)?;
    if text.len() > MAX_LINE {
        return Err(CertificateCheckError::Unreadable.into());
    }
    PublicKey::from_openssh(text.trim()).map_err(|_| CertificateCheckError::Unreadable.into())
}

fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::PrivateKey;
    use ssh_key::certificate::{Builder, CertType};
    use ssh_key::private::{Ed25519Keypair, KeypairData};

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[seed; 32])),
            "",
        )
        .unwrap()
    }

    fn public(private: &PrivateKey) -> PublicKey {
        PublicKey::from_wire(&private.public_key().to_bytes().unwrap()).unwrap()
    }

    const NOW: u64 = 1_800_000_000;

    fn sign(
        user: &PrivateKey,
        ca: &PrivateKey,
        kind: CertType,
        principals: &[&str],
        valid: (u64, u64),
    ) -> String {
        sign_with(
            user,
            ca,
            kind,
            principals,
            valid,
            &[("permit-pty", "")],
            &[],
            "vault-userpass-alice",
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "a test helper naming every field"
    )]
    fn sign_with(
        user: &PrivateKey,
        ca: &PrivateKey,
        kind: CertType,
        principals: &[&str],
        valid: (u64, u64),
        extensions: &[(&str, &str)],
        options: &[(&str, &str)],
        key_id: &str,
    ) -> String {
        let mut builder = Builder::new(
            [7u8; 16],
            user.public_key().key_data().clone(),
            valid.0,
            valid.1,
        )
        .unwrap();
        builder.serial(0xc73f_26d2_3402_76aa).unwrap();
        builder.key_id(key_id).unwrap();
        builder.cert_type(kind).unwrap();
        if principals.is_empty() {
            builder.all_principals_valid().unwrap();
        }
        for principal in principals {
            builder.valid_principal(*principal).unwrap();
        }
        for (name, value) in extensions {
            builder.extension(*name, *value).unwrap();
        }
        for (name, value) in options {
            builder.critical_option(*name, *value).unwrap();
        }
        let certificate = builder.sign(ca).unwrap();
        certificate.to_openssh().unwrap()
    }

    fn answer(line: &str, serial: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "data": {"serial_number": serial, "signed_key": format!("{line}\n")}
        }))
        .unwrap()
    }

    #[test]
    fn a_certificate_from_wire_bytes_gets_the_same_checks() {
        let (user, ca) = (key(1), key(2));
        let now = UNIX_EPOCH + Duration::from_secs(NOW);
        let line = sign(
            &user,
            &ca,
            CertType::User,
            &["alice"],
            (NOW - 30, NOW + 600),
        );
        let from_line = decode_certificate(&line).unwrap();
        let from_wire = UserCertificate::from_wire(from_line.to_wire()).unwrap();
        assert_eq!(from_wire.to_openssh(), from_line.to_openssh());
        assert_eq!(from_wire.serial(), from_line.serial());
        assert_eq!(from_wire.principals(), ["alice"]);
        assert_eq!(from_wire.extensions(), from_line.extensions());
        let asked = request(&user, &["alice"], None);
        assert_eq!(from_wire.check(&asked, Some(&public(&ca)), now), Ok(()));
        assert_eq!(
            from_wire.check(&asked, Some(&public(&user)), now),
            Err(CertificateCheckError::WrongAuthority)
        );
        assert_eq!(
            from_wire.check(&request(&user, &["bob"], None), None, now),
            Err(CertificateCheckError::WrongPrincipals)
        );

        // One flipped byte in the signed part breaks the signature; a host certificate and a
        // plain key are refused; so is anything above the bound.
        let mut tampered = from_line.to_wire().to_vec();
        let middle = tampered.len() / 2;
        tampered[middle] ^= 1;
        assert!(UserCertificate::from_wire(&tampered).is_err());
        let host = sign(
            &user,
            &ca,
            CertType::Host,
            &["alice"],
            (NOW - 30, NOW + 600),
        );
        let host = decode_certificate(&host).map(|c| c.to_wire().to_vec());
        assert_eq!(host.err(), Some(CertificateCheckError::NotAUserCertificate));
        let plain = user.public_key().to_bytes().unwrap();
        assert_eq!(
            UserCertificate::from_wire(&plain).err(),
            Some(CertificateCheckError::Unreadable)
        );
        assert_eq!(
            UserCertificate::from_wire(&vec![0; MAX_KEY_BLOB + 1]).err(),
            Some(CertificateCheckError::Unreadable)
        );
    }

    fn request(user: &PrivateKey, principals: &[&str], ttl: Option<u64>) -> SignRequest {
        SignRequest {
            public_key: public(user),
            valid_principals: principals.iter().map(|p| (*p).to_owned()).collect(),
            ttl: ttl.map(Duration::from_secs),
            extensions: Extensions::RoleDefault {
                accepted: ["permit-pty".to_owned()].into(),
            },
        }
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn a_good_certificate_passes() {
        let (user, ca) = (key(1), key(2));
        let line = sign(
            &user,
            &ca,
            CertType::User,
            &["alice"],
            (NOW - 30, NOW + 300),
        );
        let certificate = parse_signed(
            200,
            &answer(&line, "c73f26d2340276aa"),
            &request(&user, &["alice"], Some(300)),
            Some(&public(&ca)),
            at(NOW),
        )
        .unwrap();
        assert_eq!(certificate.principals(), ["alice"]);
        assert!(certificate.allows("alice"));
        assert!(!certificate.allows("root"));
        assert_eq!(certificate.extensions()["permit-pty"], "");
        assert_eq!(certificate.to_openssh(), line);
        assert!(certificate.is_valid_at(at(NOW)));
        assert!(!certificate.is_valid_at(at(NOW + 300)));
        assert_eq!(certificate.key_id(), "vault-userpass-alice");
    }

    #[test]
    fn every_check_refuses_what_it_must() {
        let (user, ca, other) = (key(1), key(2), key(3));
        let good = sign(
            &user,
            &ca,
            CertType::User,
            &["alice"],
            (NOW - 30, NOW + 300),
        );
        let check = |line: &str, request: &SignRequest, ca_key: Option<&PublicKey>, now: u64| {
            parse_signed(
                200,
                &answer(line, "c73f26d2340276aa"),
                request,
                ca_key,
                at(now),
            )
        };
        let expect =
            |result: Result<UserCertificate, Error>, wanted: CertificateCheckError| match result {
                Err(Error::Certificate(found)) => assert_eq!(found, wanted),
                other => panic!("{other:?} instead of {wanted:?}"),
            };
        expect(
            check(&good, &request(&other, &["alice"], None), None, NOW),
            CertificateCheckError::WrongKey,
        );
        expect(
            check(&good, &request(&user, &["alice", "root"], None), None, NOW),
            CertificateCheckError::WrongPrincipals,
        );
        expect(
            check(
                &good,
                &request(&user, &["alice"], None),
                Some(&public(&other)),
                NOW,
            ),
            CertificateCheckError::WrongAuthority,
        );
        expect(
            check(&good, &request(&user, &["alice"], None), None, NOW + 300),
            CertificateCheckError::Expired,
        );
        expect(
            check(&good, &request(&user, &["alice"], None), None, NOW - 200),
            CertificateCheckError::NotYetValid,
        );
        expect(
            check(&good, &request(&user, &["alice"], Some(60)), None, NOW),
            CertificateCheckError::LongerThanAsked,
        );
        let host = sign(
            &user,
            &ca,
            CertType::Host,
            &["alice"],
            (NOW - 30, NOW + 300),
        );
        expect(
            check(&host, &request(&user, &["alice"], None), None, NOW),
            CertificateCheckError::NotAUserCertificate,
        );
        let anyone = sign(&user, &ca, CertType::User, &[], (NOW - 30, NOW + 300));
        expect(
            check(&anyone, &request(&user, &[], None), None, NOW),
            CertificateCheckError::NoPrincipals,
        );
        expect(
            parse_signed(
                200,
                &answer(&good, "01"),
                &request(&user, &["alice"], None),
                None,
                at(NOW),
            ),
            CertificateCheckError::SerialMismatch,
        );
        // One flipped bit inside the signed part.
        let (type_name, encoded) = good.split_once(' ').unwrap();
        let mut blob = Base64::decode_vec(encoded).unwrap();
        let middle = blob.len() / 2;
        blob[middle] ^= 1;
        let tampered = format!("{type_name} {}", Base64::encode_string(&blob));
        let result = check(&tampered, &request(&user, &["alice"], None), None, NOW);
        assert!(
            matches!(
                result,
                Err(Error::Certificate(
                    CertificateCheckError::BadSignature | CertificateCheckError::Unreadable
                ))
            ),
            "{result:?}"
        );
        expect(
            check(
                "ssh-ed25519-cert-v01@openssh.com !!!",
                &request(&user, &[], None),
                None,
                NOW,
            ),
            CertificateCheckError::Unreadable,
        );
        // The type word must name the encoded type.
        let renamed = good.replacen(
            "ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            1,
        );
        expect(
            check(&renamed, &request(&user, &["alice"], None), None, NOW),
            CertificateCheckError::Unreadable,
        );
    }

    #[test]
    fn extensions_are_what_was_asked_or_accepted() {
        let (user, ca) = (key(1), key(2));
        let check = |extensions: &[(&str, &str)], asked: Extensions| {
            let line = sign_with(
                &user,
                &ca,
                CertType::User,
                &["alice"],
                (NOW - 30, NOW + 300),
                extensions,
                &[],
                "id",
            );
            let mut request = request(&user, &["alice"], None);
            request.extensions = asked;
            parse_signed(
                200,
                &answer(&line, "c73f26d2340276aa"),
                &request,
                None,
                at(NOW),
            )
        };
        let accept = |names: &[&str]| Extensions::RoleDefault {
            accepted: names.iter().map(|name| (*name).to_owned()).collect(),
        };
        let exactly = |pairs: &[(&str, &str)]| {
            Extensions::Exactly(
                pairs
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            )
        };
        let wrong = |result: Result<UserCertificate, Error>| {
            matches!(
                result,
                Err(Error::Certificate(CertificateCheckError::WrongExtensions))
            )
        };
        // The role's defaults: only accepted permissions; other extensions pass.
        assert!(check(&[("permit-pty", "")], accept(&["permit-pty"])).is_ok());
        assert!(check(&[], accept(&["permit-pty"])).is_ok());
        assert!(check(&[("login@example.org", "x")], accept(&[])).is_ok());
        assert!(wrong(check(&[("permit-pty", "")], accept(&[]))));
        assert!(wrong(check(
            &[("permit-agent-forwarding", ""), ("permit-pty", "")],
            accept(&["permit-pty"])
        )));
        assert!(wrong(check(&[("no-touch-required", "")], accept(&[]))));
        // Exactly: the same names and values, nothing more, nothing less.
        assert!(check(&[("permit-pty", "")], exactly(&[("permit-pty", "")])).is_ok());
        assert!(wrong(check(
            &[("permit-pty", ""), ("permit-user-rc", "")],
            exactly(&[("permit-pty", "")])
        )));
        assert!(wrong(check(&[], exactly(&[("permit-pty", "")]))));
        assert!(wrong(check(
            &[("permit-pty", "x")],
            exactly(&[("permit-pty", "")])
        )));
    }

    #[test]
    fn server_text_in_a_certificate_is_escaped_and_options_are_shown() {
        let (user, ca) = (key(1), key(2));
        let line = sign_with(
            &user,
            &ca,
            CertType::User,
            &["alice"],
            (NOW - 30, NOW + 300),
            &[("permit-pty", "")],
            &[("force-command", "echo \u{1b}[2J\u{202e}")],
            "vault-\u{202e}id\n",
        );
        let certificate = parse_signed(
            200,
            &answer(&line, "c73f26d2340276aa"),
            &request(&user, &["alice"], None),
            None,
            at(NOW),
        )
        .unwrap();
        assert_eq!(certificate.key_id(), "vault-\\u{202e}id\\u{a}");
        assert_eq!(
            certificate.critical_options()["force-command"],
            "echo \\u{1b}[2J\\u{202e}"
        );
        // A principal that is not a plain user name is refused, even from the role's default.
        for odd in ["al ice", "bob\u{202e}", "a,b"] {
            let line = sign(&user, &ca, CertType::User, &[odd], (NOW - 30, NOW + 300));
            let result = parse_signed(
                200,
                &answer(&line, "c73f26d2340276aa"),
                &request(&user, &[], None),
                None,
                at(NOW),
            );
            assert!(
                matches!(
                    result,
                    Err(Error::Certificate(CertificateCheckError::BadPrincipal))
                ),
                "{odd:?}: {result:?}"
            );
        }
    }

    #[test]
    fn names_that_escape_alike_are_refused() {
        let (user, ca) = (key(1), key(2));
        let sign_these = |extensions: &[(&str, &str)], options: &[(&str, &str)]| {
            sign_with(
                &user,
                &ca,
                CertType::User,
                &["alice"],
                (NOW - 30, NOW + 300),
                extensions,
                options,
                "id",
            )
        };
        for line in [
            sign_these(&[], &[("x\x1b", "hidden"), ("x\\u{1b}", "shown")]),
            sign_these(&[("x\x1b", "hidden"), ("x\\u{1b}", "shown")], &[]),
        ] {
            assert!(matches!(
                decode_certificate(&line),
                Err(CertificateCheckError::Unreadable)
            ));
        }
        // Different names that stay different once escaped are both kept.
        let line = sign_these(&[], &[("x\x1b", "a"), ("y", "b")]);
        let certificate = decode_certificate(&line).unwrap();
        assert_eq!(certificate.critical_options().len(), 2);
        assert_eq!(certificate.critical_options()["x\\u{1b}"], "a");
    }

    #[test]
    fn serials_are_plain_hexadecimal() {
        assert_eq!(
            parse_serial("c73f26d2340276aa"),
            Some(0xc73f_26d2_3402_76aa)
        );
        assert_eq!(
            parse_serial("c7:3f:26:d2:34:02:76:aa"),
            Some(0xc73f_26d2_3402_76aa)
        );
        assert_eq!(parse_serial("00000002"), Some(2));
        assert_eq!(parse_serial("00"), Some(0));
        for bad in [
            "+2",
            "-2",
            "2-",
            "2::3",
            " 2",
            "0x2",
            "",
            ":",
            "g",
            "1_0",
            "1ffffffffffffffff",
        ] {
            assert_eq!(parse_serial(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_default_ttl_is_always_sent_and_enforced() {
        let (user, ca) = (key(1), key(2));
        let request = SignRequest::new(public(&user), vec!["alice".into()]);
        let body: serde_json::Value = serde_json::from_slice(&request.body().unwrap()).unwrap();
        assert_eq!(body["ttl"], format!("{}s", DEFAULT_SIGN_TTL.as_secs()));
        assert!(body.get("extensions").is_none());
        // A role default of a day is refused when no time to live was named.
        let long = sign(
            &user,
            &ca,
            CertType::User,
            &["alice"],
            (NOW - 30, NOW + 86_400),
        );
        assert!(matches!(
            parse_signed(
                200,
                &answer(&long, "c73f26d2340276aa"),
                &request,
                None,
                at(NOW)
            ),
            Err(Error::Certificate(CertificateCheckError::LongerThanAsked))
        ));
        let mut empty = request.clone();
        empty.extensions = Extensions::Exactly(BTreeMap::new());
        assert_eq!(empty.check(), Err(CertificateCheckError::BadExtension));
    }

    #[test]
    fn requests_are_checked_before_sending() {
        let user = key(1);
        let mut bad = request(&user, &["a,b"], None);
        assert_eq!(bad.check(), Err(CertificateCheckError::BadPrincipal));
        bad.valid_principals = vec!["a b".into()];
        assert_eq!(bad.check(), Err(CertificateCheckError::BadPrincipal));
        bad.valid_principals = vec![String::new()];
        assert_eq!(bad.check(), Err(CertificateCheckError::BadPrincipal));
        bad.valid_principals = vec!["bob\u{2066}".into()];
        assert_eq!(bad.check(), Err(CertificateCheckError::BadPrincipal));
        let mut zero = request(&user, &["a"], Some(0));
        assert_eq!(zero.check(), Err(CertificateCheckError::ZeroTtl));
        zero.ttl = None;
        zero.extensions = Extensions::Exactly([("permit pty".into(), String::new())].into());
        assert_eq!(zero.check(), Err(CertificateCheckError::BadExtension));
        let good = request(&user, &["alice", "ops"], Some(600));
        let body: serde_json::Value = serde_json::from_slice(&good.body().unwrap()).unwrap();
        assert_eq!(body["valid_principals"], "alice,ops");
        assert_eq!(body["ttl"], "600s");
        assert_eq!(body["cert_type"], "user");
        assert!(
            body["public_key"]
                .as_str()
                .unwrap()
                .starts_with("ssh-ed25519 ")
        );
        assert!(body.get("extensions").is_none());
    }

    #[test]
    fn the_ca_key_answer_is_one_key() {
        let ca = key(2);
        let line = format!("{}\n", ca.public_key().to_openssh().unwrap());
        assert_eq!(parse_ca_key(200, line.as_bytes()).unwrap(), public(&ca));
        assert!(parse_ca_key(200, b"garbage").is_err());
        assert!(parse_ca_key(200, &[0xff, 0xfe]).is_err());
    }
}
