//! The vault's contents: the credential entries and their CBOR encoding (docs/VAULT-FORMAT.md,
//! "Contents").
//!
//! The public types ([`Entry`], [`Secret`]) have no `serde` implementations, so a secret cannot be
//! serialised anywhere but here. Both directions are written by hand for the one structure the
//! contents have, with the subset of CBOR (RFC 8949) it uses:
//!
//! - encoding writes the deterministic form of RFC 8949 section 4.2.1: the shortest heads,
//!   definite lengths, map keys in canonical order (shorter first, then bytewise), optional
//!   fields left out rather than empty;
//! - decoding accepts that form only: every head is checked to be the shortest, every key to be
//!   the next one allowed, every length against its limit and against what is left, before
//!   anything is allocated. Secrets are copied once, from the (wiped) plaintext into their wiped
//!   homes; nothing else is copied. A decoded value is then encoded again and compared with the
//!   input, so the file is exactly the encoding of what was read.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Damage, EntryError, VaultError};
use crate::secret::SecretBytes;
use crate::text::{self, CharProblem, Rule};

/// The most entries a vault holds.
pub const MAX_ENTRIES: usize = 10_000;
/// The longest entry name, in characters (Unicode scalar values).
pub const MAX_NAME_CHARS: usize = 128;
/// The longest user name, in bytes.
pub const MAX_USER_BYTES: usize = 256;
/// The longest secret value (password, private key, passphrase, token), in bytes.
pub const MAX_SECRET_BYTES: usize = 16 * 1024;
/// The longest notes, in bytes.
pub const MAX_NOTES_BYTES: usize = 16 * 1024;
/// The longest public key or certificate, in bytes.
pub const MAX_PUBLIC_BYTES: usize = 16 * 1024;
/// The longest key file path, in bytes.
pub const MAX_KEY_FILE_BYTES: usize = 4096;
/// The most approved hosts per entry.
pub const MAX_HOSTS: usize = 256;
/// The longest approved host, in bytes.
pub const MAX_HOST_BYTES: usize = 512;
/// The longest entry name in bytes (four per character at most).
const MAX_NAME_BYTES: usize = MAX_NAME_CHARS * 4;

/// The stable identity of an entry: 16 random bytes (a UUID version 4), kept when it is renamed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId([u8; 16]);

impl EntryId {
    /// A new random id.
    pub(crate) fn random() -> Result<Self, VaultError> {
        let mut bytes: [u8; 16] = crate::crypto::random()?;
        // RFC 9562: version 4, variant 10.
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Ok(Self(bytes))
    }

    /// The id from its 16 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The id's 16 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for EntryId {
    /// The usual hyphenated UUID form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EntryId({self})")
    }
}

/// What kind of secret an entry holds, without the secret (for lists).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretKind {
    /// A password.
    Password,
    /// An SSH private key, with its passphrase if it has one.
    SshKey,
    /// Only the passphrase of a key kept elsewhere (a key file, a hardware key).
    KeyPassphrase,
    /// An API token.
    Token,
}

/// A credential's secret and the facts that belong to it.
///
/// `user` is the user name a connection uses when it names none of its own. Every
/// [`SecretBytes`] field is a secret; the other fields are shown in the interface as they are.
#[derive(Debug)]
#[non_exhaustive]
pub enum Secret {
    /// A password.
    Password {
        /// User name.
        user: Option<String>,
        /// The password.
        password: SecretBytes,
    },
    /// An SSH private key (OpenSSH's own format or PEM, kept as given).
    SshKey {
        /// User name.
        user: Option<String>,
        /// The private key file's bytes.
        private_key: SecretBytes,
        /// The passphrase the private key is encrypted with, if it is.
        passphrase: Option<SecretBytes>,
        /// The public key in OpenSSH's one-line form, for display.
        public_key: Option<String>,
        /// An OpenSSH certificate for the key, in its one-line form.
        certificate: Option<String>,
    },
    /// The passphrase of a private key kept elsewhere.
    KeyPassphrase {
        /// User name.
        user: Option<String>,
        /// Where the key is, as the user named it (`~/.ssh/id_ed25519`); not resolved here.
        key_file: Option<String>,
        /// The passphrase.
        passphrase: SecretBytes,
    },
    /// An API token.
    Token {
        /// User name, for services that want one with the token.
        user: Option<String>,
        /// The token.
        token: SecretBytes,
    },
}

impl Secret {
    /// The kind of this secret.
    #[must_use]
    pub const fn kind(&self) -> SecretKind {
        match self {
            Self::Password { .. } => SecretKind::Password,
            Self::SshKey { .. } => SecretKind::SshKey,
            Self::KeyPassphrase { .. } => SecretKind::KeyPassphrase,
            Self::Token { .. } => SecretKind::Token,
        }
    }

    /// The user name, if the secret has one.
    #[must_use]
    pub fn user(&self) -> Option<&str> {
        match self {
            Self::Password { user, .. }
            | Self::SshKey { user, .. }
            | Self::KeyPassphrase { user, .. }
            | Self::Token { user, .. } => user.as_deref(),
        }
    }

    /// Checks the secret for writing.
    pub(crate) fn validate(&self) -> Result<(), EntryError> {
        self.check(Rule::Write)
    }

    fn check(&self, rule: Rule) -> Result<(), EntryError> {
        fn secret(value: &SecretBytes, field: &'static str) -> Result<(), EntryError> {
            if value.is_empty() {
                return Err(EntryError::Empty { field });
            }
            if value.len() > MAX_SECRET_BYTES {
                return Err(EntryError::FieldTooLong {
                    field,
                    max: MAX_SECRET_BYTES,
                });
            }
            Ok(())
        }
        let user = match self {
            Self::Password { user, password } => {
                secret(password, "password")?;
                user
            }
            Self::SshKey {
                user,
                private_key,
                passphrase,
                public_key,
                certificate,
            } => {
                secret(private_key, "private key")?;
                if let Some(passphrase) = passphrase {
                    secret(passphrase, "passphrase")?;
                }
                optional_text(public_key, "public key", MAX_PUBLIC_BYTES, rule)?;
                optional_text(certificate, "certificate", MAX_PUBLIC_BYTES, rule)?;
                user
            }
            Self::KeyPassphrase {
                user,
                key_file,
                passphrase,
            } => {
                secret(passphrase, "passphrase")?;
                optional_text(key_file, "key file", MAX_KEY_FILE_BYTES, rule)?;
                user
            }
            Self::Token { user, token } => {
                secret(token, "token")?;
                user
            }
        };
        optional_text(user, "user name", MAX_USER_BYTES, rule)
    }
}

/// Checks an optional one-line text field: when present, not empty (absent means none), not
/// longer than `max`, and only characters `rule` allows.
fn optional_text(
    value: &Option<String>,
    field: &'static str,
    max: usize,
    rule: Rule,
) -> Result<(), EntryError> {
    match value {
        Some(text) if text.is_empty() => Err(EntryError::Empty { field }),
        Some(text) => checked_text(text, field, max, false, rule),
        None => Ok(()),
    }
}

fn checked_text(
    text: &str,
    field: &'static str,
    max: usize,
    multi_line: bool,
    rule: Rule,
) -> Result<(), EntryError> {
    if text.len() > max {
        return Err(EntryError::FieldTooLong { field, max });
    }
    match text::first_problem(text, multi_line, rule) {
        None => Ok(()),
        Some(CharProblem::Control) => Err(EntryError::ControlCharacter { field }),
        Some(CharProblem::Invisible) => Err(EntryError::InvisibleCharacter { field }),
    }
}

/// Checks an entry name for writing: 1 to [`MAX_NAME_CHARS`] characters, no white space at
/// either end, none of the characters the text rule refuses; that is, a valid
/// `my_cm_model::CredentialName`.
pub(crate) fn validate_name(name: &str) -> Result<(), EntryError> {
    check_name(name, Rule::Write)
}

fn check_name(name: &str, rule: Rule) -> Result<(), EntryError> {
    let chars = name.chars().count();
    let trimmed = name.trim() == name;
    if chars == 0
        || chars > MAX_NAME_CHARS
        || !trimmed
        || text::first_problem(name, false, rule).is_some()
    {
        return Err(EntryError::InvalidName);
    }
    Ok(())
}

pub(crate) fn validate_notes(notes: &str) -> Result<(), EntryError> {
    check_notes(notes, Rule::Write)
}

fn check_notes(notes: &str, rule: Rule) -> Result<(), EntryError> {
    checked_text(notes, "notes", MAX_NOTES_BYTES, true, rule)
}

pub(crate) fn validate_host(host: &str) -> Result<(), EntryError> {
    check_host(host, Rule::Write)
}

fn check_host(host: &str, rule: Rule) -> Result<(), EntryError> {
    if host.is_empty() {
        return Err(EntryError::Empty { field: "host" });
    }
    checked_text(host, "host", MAX_HOST_BYTES, false, rule)
}

/// One credential in the vault.
pub struct Entry {
    pub(crate) id: EntryId,
    pub(crate) name: String,
    pub(crate) hosts: Vec<String>,
    pub(crate) notes: String,
    pub(crate) secret: Secret,
    pub(crate) created: u64,
    pub(crate) modified: u64,
}

impl Entry {
    /// The entry's stable id.
    #[must_use]
    pub const fn id(&self) -> EntryId {
        self.id
    }

    /// The name connections refer to it by; unique in the vault.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The secret.
    #[must_use]
    pub const fn secret(&self) -> &Secret {
        &self.secret
    }

    /// The kind of the secret.
    #[must_use]
    pub const fn kind(&self) -> SecretKind {
        self.secret.kind()
    }

    /// Free text the user wrote about the credential (may be empty).
    #[must_use]
    pub fn notes(&self) -> &str {
        &self.notes
    }

    /// The hosts the user approved this credential for (ARCHITECTURE section 10.3: a shared
    /// connection that uses the credential with a host not in this list asks first), sorted.
    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    /// When the entry was created, in seconds since the Unix epoch (UTC).
    #[must_use]
    pub const fn created(&self) -> u64 {
        self.created
    }

    /// When the entry last changed, in seconds since the Unix epoch (UTC).
    #[must_use]
    pub const fn modified(&self) -> u64 {
        self.modified
    }

    /// Checks the whole entry under `rule`.
    pub(crate) fn check(&self, rule: Rule) -> Result<(), EntryError> {
        check_name(&self.name, rule)?;
        check_notes(&self.notes, rule)?;
        if self.hosts.len() > MAX_HOSTS {
            return Err(EntryError::TooManyHosts { max: MAX_HOSTS });
        }
        for host in &self.hosts {
            check_host(host, rule)?;
        }
        self.secret.check(rule)
    }
}

impl fmt::Debug for Entry {
    /// The id, name and kind only: notes may be private and the secret is never shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

/// All the entries, sorted by name (bytewise), names unique.
#[derive(Default, Debug)]
pub(crate) struct Contents {
    pub(crate) entries: Vec<Entry>,
}

impl Contents {
    pub(crate) fn position(&self, name: &str) -> Result<usize, usize> {
        self.entries
            .binary_search_by(|entry| entry.name.as_str().cmp(name))
    }

    /// The length of the encoded contents, without encoding any secret into memory.
    pub(crate) fn encoded_len(&self) -> Result<usize, VaultError> {
        let mut counter = Counter(0);
        encode_contents(&mut counter, &self.entries)?;
        Ok(counter.0)
    }
}

/// The encoded length of one entry, counted without keeping any of its bytes.
pub(crate) fn entry_len(entry: &Entry) -> Result<usize, VaultError> {
    let mut counter = Counter(0);
    encode_entry(&mut counter, entry)?;
    Ok(counter.0)
}

// ----- Where encoded bytes go -----

/// The destination of encoded bytes.
trait Sink {
    fn put(&mut self, bytes: &[u8]) -> Result<(), VaultError>;
}

/// Counts bytes and keeps none of them.
struct Counter(usize);

impl Sink for Counter {
    fn put(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or(VaultError::TooLarge)?;
        Ok(())
    }
}

/// Compares the bytes with an encoding already read, keeping none of them.
struct Compare<'a> {
    rest: &'a [u8],
    same: bool,
}

impl Sink for Compare<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        match self.rest.strip_prefix(bytes) {
            Some(rest) if self.same => self.rest = rest,
            _ => self.same = false,
        }
        Ok(())
    }
}

/// A growable buffer for plaintext that wipes every allocation it lets go of, including the ones
/// left behind when it grows.
pub(crate) struct SecretBuf(Zeroizing<Vec<u8>>);

impl SecretBuf {
    pub(crate) fn with_capacity(capacity: usize) -> Result<Self, VaultError> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| VaultError::OutOfMemory)?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Sink for SecretBuf {
    fn put(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        let needed = self
            .0
            .len()
            .checked_add(bytes.len())
            .ok_or(VaultError::TooLarge)?;
        if needed > self.0.capacity() {
            // Grow by moving into a new allocation and wiping the old one, never by `realloc`,
            // which may free the old bytes without wiping them.
            let mut grown = Vec::new();
            grown
                .try_reserve_exact(needed.max(self.0.capacity().saturating_mul(2)))
                .map_err(|_| VaultError::OutOfMemory)?;
            grown.extend_from_slice(&self.0);
            let mut old = std::mem::replace(&mut self.0, Zeroizing::new(grown));
            old.zeroize();
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

// ----- Encoding -----

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;

/// A data item's head in its shortest form.
fn put_head(sink: &mut impl Sink, major: u8, value: u64) -> Result<(), VaultError> {
    let initial = major << 5;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = value.to_be_bytes();
    match value {
        0..24 => sink.put(&[initial | b7]),
        24..=0xff => sink.put(&[initial | 24, b7]),
        0x100..=0xffff => sink.put(&[initial | 25, b6, b7]),
        0x1_0000..=0xffff_ffff => sink.put(&[initial | 26, b4, b5, b6, b7]),
        _ => sink.put(&[initial | 27, b0, b1, b2, b3, b4, b5, b6, b7]),
    }
}

fn put_len(sink: &mut impl Sink, major: u8, len: usize) -> Result<(), VaultError> {
    put_head(
        sink,
        major,
        u64::try_from(len).map_err(|_| VaultError::TooLarge)?,
    )
}

fn put_text(sink: &mut impl Sink, text: &str) -> Result<(), VaultError> {
    put_len(sink, MAJOR_TEXT, text.len())?;
    sink.put(text.as_bytes())
}

fn put_bytes(sink: &mut impl Sink, bytes: &[u8]) -> Result<(), VaultError> {
    put_len(sink, MAJOR_BYTES, bytes.len())?;
    sink.put(bytes)
}

/// A map's key and a text value.
fn put_text_field(sink: &mut impl Sink, key: &str, value: &str) -> Result<(), VaultError> {
    put_text(sink, key)?;
    put_text(sink, value)
}

/// A map's key and a secret (a byte string).
fn put_secret_field(
    sink: &mut impl Sink,
    key: &str,
    value: &SecretBytes,
) -> Result<(), VaultError> {
    put_text(sink, key)?;
    put_bytes(sink, value.expose_secret())
}

fn put_optional_text(
    sink: &mut impl Sink,
    key: &str,
    value: Option<&str>,
) -> Result<(), VaultError> {
    value.map_or(Ok(()), |value| put_text_field(sink, key, value))
}

/// `{"entries": [entry...]}`.
fn encode_contents(sink: &mut impl Sink, entries: &[Entry]) -> Result<(), VaultError> {
    put_head(sink, MAJOR_MAP, 1)?;
    put_text(sink, "entries")?;
    put_len(sink, MAJOR_ARRAY, entries.len())?;
    entries
        .iter()
        .try_for_each(|entry| encode_entry(sink, entry))
}

/// One entry; keys in canonical order: id, name, hosts, notes, secret, created, modified.
fn encode_entry(sink: &mut impl Sink, entry: &Entry) -> Result<(), VaultError> {
    let has_hosts = !entry.hosts.is_empty();
    let has_notes = !entry.notes.is_empty();
    put_len(
        sink,
        MAJOR_MAP,
        5 + usize::from(has_hosts) + usize::from(has_notes),
    )?;
    put_text(sink, "id")?;
    put_bytes(sink, &entry.id.0)?;
    put_text_field(sink, "name", &entry.name)?;
    if has_hosts {
        put_text(sink, "hosts")?;
        put_len(sink, MAJOR_ARRAY, entry.hosts.len())?;
        entry
            .hosts
            .iter()
            .try_for_each(|host| put_text(sink, host))?;
    }
    if has_notes {
        put_text_field(sink, "notes", &entry.notes)?;
    }
    put_text(sink, "secret")?;
    encode_secret(sink, &entry.secret)?;
    put_text(sink, "created")?;
    put_head(sink, MAJOR_UNSIGNED, entry.created)?;
    put_text(sink, "modified")?;
    put_head(sink, MAJOR_UNSIGNED, entry.modified)
}

/// `{kind: {fields}}`; the fields of each kind in canonical order.
fn encode_secret(sink: &mut impl Sink, secret: &Secret) -> Result<(), VaultError> {
    let fields = |present: &[bool]| present.iter().filter(|present| **present).count();
    put_head(sink, MAJOR_MAP, 1)?;
    match secret {
        Secret::Password { user, password } => {
            put_text(sink, "password")?;
            put_len(sink, MAJOR_MAP, fields(&[user.is_some(), true]))?;
            put_optional_text(sink, "user", user.as_deref())?;
            put_secret_field(sink, "password", password)
        }
        Secret::SshKey {
            user,
            private_key,
            passphrase,
            public_key,
            certificate,
        } => {
            put_text(sink, "ssh_key")?;
            put_len(
                sink,
                MAJOR_MAP,
                fields(&[
                    user.is_some(),
                    passphrase.is_some(),
                    public_key.is_some(),
                    certificate.is_some(),
                    true,
                ]),
            )?;
            put_optional_text(sink, "user", user.as_deref())?;
            if let Some(passphrase) = passphrase {
                put_secret_field(sink, "passphrase", passphrase)?;
            }
            put_optional_text(sink, "public_key", public_key.as_deref())?;
            put_optional_text(sink, "certificate", certificate.as_deref())?;
            put_secret_field(sink, "private_key", private_key)
        }
        Secret::KeyPassphrase {
            user,
            key_file,
            passphrase,
        } => {
            put_text(sink, "key_passphrase")?;
            put_len(
                sink,
                MAJOR_MAP,
                fields(&[user.is_some(), key_file.is_some(), true]),
            )?;
            put_optional_text(sink, "user", user.as_deref())?;
            put_optional_text(sink, "key_file", key_file.as_deref())?;
            put_secret_field(sink, "passphrase", passphrase)
        }
        Secret::Token { user, token } => {
            put_text(sink, "token")?;
            put_len(sink, MAJOR_MAP, fields(&[user.is_some(), true]))?;
            put_optional_text(sink, "user", user.as_deref())?;
            put_secret_field(sink, "token", token)
        }
    }
}

/// Encodes the contents as deterministic CBOR into a wiped buffer of exactly their length.
pub(crate) fn encode(contents: &Contents) -> Result<SecretBuf, VaultError> {
    let mut buffer = SecretBuf::with_capacity(contents.encoded_len()?)?;
    encode_contents(&mut buffer, &contents.entries)?;
    Ok(buffer)
}

// ----- Decoding -----

/// A decoding failure: the rule that failed, in fixed words that never quote the input.
fn invalid(rule: &'static str) -> Damage {
    Damage::InvalidContents(rule)
}

/// A cursor over the plaintext that reads only the deterministic encoding.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Damage> {
        if len > self.rest.len() {
            return Err(invalid("the contents end inside a value"));
        }
        let (taken, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Damage> {
        self.take(N)?
            .try_into()
            .map_err(|_| invalid("the contents end inside a value"))
    }

    /// The argument of a head of type `major`, which must be in its shortest form and of
    /// definite length.
    fn head(&mut self, major: u8) -> Result<u64, Damage> {
        let [initial] = self.array::<1>()?;
        if initial >> 5 != major {
            return Err(invalid("a value of the wrong type"));
        }
        let (value, least) = match initial & 0x1f {
            info @ 0..24 => return Ok(u64::from(info)),
            24 => (u64::from(u8::from_be_bytes(self.array()?)), 24),
            25 => (u64::from(u16::from_be_bytes(self.array()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
            _ => return Err(invalid("an indefinite length or a reserved head")),
        };
        if value < least {
            return Err(invalid("a head longer than its shortest form"));
        }
        Ok(value)
    }

    /// A length of type `major`, at most `max`.
    fn len(&mut self, major: u8, max: usize) -> Result<usize, Damage> {
        let len = self.head(major)?;
        usize::try_from(len)
            .ok()
            .filter(|len| *len <= max)
            .ok_or(invalid("a value longer than its limit"))
    }

    fn bytes(&mut self, max: usize) -> Result<&'a [u8], Damage> {
        let len = self.len(MAJOR_BYTES, max)?;
        self.take(len)
    }

    fn text(&mut self, max: usize) -> Result<&'a str, Damage> {
        let len = self.len(MAJOR_TEXT, max)?;
        std::str::from_utf8(self.take(len)?).map_err(|_| invalid("a text that is not UTF-8"))
    }

    fn integer(&mut self) -> Result<u64, Damage> {
        self.head(MAJOR_UNSIGNED)
    }

    /// The next key of a map whose keys are `keys`, in canonical order: it must come after the
    /// key `after` (the previous one read).
    fn key(&mut self, keys: &[&str], after: Option<usize>) -> Result<usize, Damage> {
        let key = self.text(16)?;
        let index = keys
            .iter()
            .position(|known| *known == key)
            .ok_or(invalid("an unknown key"))?;
        if after.is_some_and(|after| index <= after) {
            return Err(invalid("keys out of canonical order, or a key repeated"));
        }
        Ok(index)
    }

    /// A map of the fields `keys`: calls `field` with each key's index, in order, and returns
    /// which keys were present.
    fn map(
        &mut self,
        keys: &[&str],
        mut field: impl FnMut(&mut Self, usize) -> Result<(), Damage>,
    ) -> Result<u32, Damage> {
        let len = self.len(MAJOR_MAP, keys.len())?;
        let mut present = 0u32;
        let mut after = None;
        for _ in 0..len {
            let index = self.key(keys, after)?;
            field(self, index)?;
            present |= 1 << index;
            after = Some(index);
        }
        Ok(present)
    }

    fn owned_text(&mut self, max: usize) -> Result<String, Damage> {
        self.text(max).map(str::to_owned)
    }

    /// A present optional text: never empty (an empty one is left out).
    fn optional_text(&mut self, max: usize) -> Result<Option<String>, Damage> {
        let text = self.text(max)?;
        if text.is_empty() {
            return Err(invalid("an optional field present but empty"));
        }
        Ok(Some(text.to_owned()))
    }

    /// A secret, copied once from the plaintext into its wiped home.
    fn secret(&mut self) -> Result<SecretBytes, Damage> {
        self.bytes(MAX_SECRET_BYTES).map(SecretBytes::copy_from)
    }
}

const ENTRY_KEYS: [&str; 7] = [
    "id", "name", "hosts", "notes", "secret", "created", "modified",
];
/// The keys an entry must have: id, name, secret, created, modified.
const ENTRY_REQUIRED: u32 = 0b111_0011;

fn decode_entry(reader: &mut Reader<'_>) -> Result<Entry, Damage> {
    let mut id = None;
    let mut name = String::new();
    let mut hosts = Vec::new();
    let mut notes = String::new();
    let mut secret = None;
    let mut created = 0;
    let mut modified = 0;
    let present = reader.map(&ENTRY_KEYS, |reader, index| {
        match index {
            0 => {
                let bytes = reader.bytes(16)?;
                id = Some(EntryId(
                    bytes.try_into().map_err(|_| invalid("an id is 16 bytes"))?,
                ));
            }
            1 => name = reader.owned_text(MAX_NAME_BYTES)?,
            2 => {
                let count = reader.len(MAJOR_ARRAY, MAX_HOSTS)?;
                if count == 0 {
                    return Err(invalid("an optional field present but empty"));
                }
                hosts = (0..count)
                    .map(|_| reader.owned_text(MAX_HOST_BYTES))
                    .collect::<Result<_, _>>()?;
            }
            3 => {
                notes = reader.optional_text(MAX_NOTES_BYTES)?.unwrap_or_default();
            }
            4 => secret = Some(decode_secret(reader)?),
            5 => created = reader.integer()?,
            6 => modified = reader.integer()?,
            _ => return Err(invalid("an unknown key")),
        }
        Ok(())
    })?;
    match (id, secret) {
        (Some(id), Some(secret)) if present & ENTRY_REQUIRED == ENTRY_REQUIRED => Ok(Entry {
            id,
            name,
            hosts,
            notes,
            secret,
            created,
            modified,
        }),
        _ => Err(invalid("an entry without a required field")),
    }
}

const KINDS: [&str; 4] = ["token", "ssh_key", "password", "key_passphrase"];

fn decode_secret(reader: &mut Reader<'_>) -> Result<Secret, Damage> {
    if reader.len(MAJOR_MAP, 1)? != 1 {
        return Err(invalid("a secret is a map of one kind"));
    }
    let kind = reader.key(&KINDS, None)?;
    let mut user = None;
    let mut first: Option<SecretBytes> = None;
    let mut second: Option<SecretBytes> = None;
    let mut texts: [Option<String>; 2] = [None, None];
    let secret = match kind {
        0 => {
            reader.map(&["user", "token"], |reader, index| {
                match index {
                    0 => user = reader.optional_text(MAX_USER_BYTES)?,
                    _ => first = Some(reader.secret()?),
                }
                Ok(())
            })?;
            first.map(|token| Secret::Token { user, token })
        }
        1 => {
            let keys = [
                "user",
                "passphrase",
                "public_key",
                "certificate",
                "private_key",
            ];
            reader.map(&keys, |reader, index| {
                match index {
                    0 => user = reader.optional_text(MAX_USER_BYTES)?,
                    1 => second = Some(reader.secret()?),
                    2 => texts[0] = reader.optional_text(MAX_PUBLIC_BYTES)?,
                    3 => texts[1] = reader.optional_text(MAX_PUBLIC_BYTES)?,
                    _ => first = Some(reader.secret()?),
                }
                Ok(())
            })?;
            let [public_key, certificate] = texts;
            first.map(|private_key| Secret::SshKey {
                user,
                private_key,
                passphrase: second,
                public_key,
                certificate,
            })
        }
        2 => {
            reader.map(&["user", "password"], |reader, index| {
                match index {
                    0 => user = reader.optional_text(MAX_USER_BYTES)?,
                    _ => first = Some(reader.secret()?),
                }
                Ok(())
            })?;
            first.map(|password| Secret::Password { user, password })
        }
        _ => {
            reader.map(&["user", "key_file", "passphrase"], |reader, index| {
                match index {
                    0 => user = reader.optional_text(MAX_USER_BYTES)?,
                    1 => texts[0] = reader.optional_text(MAX_KEY_FILE_BYTES)?,
                    _ => first = Some(reader.secret()?),
                }
                Ok(())
            })?;
            let [key_file, _] = texts;
            first.map(|passphrase| Secret::KeyPassphrase {
                user,
                key_file,
                passphrase,
            })
        }
    };
    secret.ok_or(invalid("a secret without its value"))
}

/// Decodes and checks the contents. Every failure is a fixed text that never quotes the input.
pub(crate) fn decode(plaintext: &[u8]) -> Result<Contents, Damage> {
    let mut reader = Reader { rest: plaintext };
    if reader.len(MAJOR_MAP, 1)? != 1 || reader.key(&["entries"], None)? != 0 {
        return Err(invalid("the contents are a map of one key, entries"));
    }
    let count = reader.len(MAJOR_ARRAY, MAX_ENTRIES)?;
    let mut entries = Vec::new();
    for _ in 0..count {
        entries.push(decode_entry(&mut reader)?);
    }
    if !reader.rest.is_empty() {
        return Err(invalid("bytes after the contents"));
    }
    if !entries.windows(2).all(|pair| pair[0].name < pair[1].name) {
        return Err(invalid("entries not sorted by name, or a name repeated"));
    }
    let mut ids: Vec<EntryId> = entries.iter().map(|entry| entry.id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid("an entry id repeated"));
    }
    for entry in &entries {
        entry
            .check(Rule::Read)
            .map_err(|_| invalid("an entry outside its limits"))?;
        if !entry.hosts.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(invalid("hosts not sorted, or a host repeated"));
        }
    }
    // The reader accepts the deterministic encoding only; encoding what it read again and
    // comparing proves it, byte for byte, without keeping a second copy.
    let mut compare = Compare {
        rest: plaintext,
        same: true,
    };
    encode_contents(&mut compare, &entries).map_err(|_| invalid("not the canonical encoding"))?;
    if !compare.same || !compare.rest.is_empty() {
        return Err(invalid("not the canonical encoding"));
    }
    Ok(Contents { entries })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ciborium::Value;

    pub(crate) fn sample() -> Contents {
        let mut entries = vec![
            Entry {
                id: EntryId([1; 16]),
                name: "team-deploy".into(),
                hosts: vec!["build-01.example.test".into(), "web-01.example.test".into()],
                notes: "deploy key\nrotated yearly".into(),
                secret: Secret::SshKey {
                    user: Some("deploy".into()),
                    private_key: SecretBytes::copy_from(b"not a real private key"),
                    passphrase: Some(SecretBytes::copy_from(b"pass phrase")),
                    public_key: Some("ssh-ed25519 AAAA test".into()),
                    certificate: Some("ssh-ed25519-cert-v01@openssh.com AAAA test".into()),
                },
                created: 1_700_000_000,
                modified: 1_700_000_100,
            },
            Entry {
                id: EntryId([2; 16]),
                name: "kiosk-vnc".into(),
                hosts: vec![],
                notes: String::new(),
                secret: Secret::Password {
                    user: None,
                    password: SecretBytes::copy_from(b"hunter2"),
                },
                created: 5,
                modified: 5,
            },
            Entry {
                id: EntryId([3; 16]),
                name: "laptop-key".into(),
                hosts: vec![],
                notes: String::new(),
                secret: Secret::KeyPassphrase {
                    user: None,
                    key_file: Some("~/.ssh/id_ed25519".into()),
                    passphrase: SecretBytes::copy_from(b"another phrase"),
                },
                created: 0,
                modified: u64::MAX,
            },
            Entry {
                id: EntryId([4; 16]),
                name: "api".into(),
                hosts: vec![],
                notes: String::new(),
                secret: Secret::Token {
                    user: Some("bot".into()),
                    token: SecretBytes::copy_from(&[0, 255, 1, 254]),
                },
                created: 1,
                modified: 2,
            },
        ];
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Contents { entries }
    }

    pub(crate) fn assert_same(a: &Contents, b: &Contents) {
        assert_eq!(a.entries.len(), b.entries.len());
        for (x, y) in a.entries.iter().zip(&b.entries) {
            assert_eq!(x.id, y.id);
            assert_eq!(x.name, y.name);
            assert_eq!(x.hosts, y.hosts);
            assert_eq!(x.notes, y.notes);
            assert_eq!(x.created, y.created);
            assert_eq!(x.modified, y.modified);
            assert_same_secret(&x.secret, &y.secret);
        }
    }

    pub(crate) fn assert_same_secret(a: &Secret, b: &Secret) {
        fn bytes(s: &Option<SecretBytes>) -> Option<&[u8]> {
            s.as_ref().map(SecretBytes::expose_secret)
        }
        match (a, b) {
            (
                Secret::Password { user, password },
                Secret::Password {
                    user: u2,
                    password: p2,
                },
            ) => {
                assert_eq!(user, u2);
                assert_eq!(password.expose_secret(), p2.expose_secret());
            }
            (
                Secret::SshKey {
                    user,
                    private_key,
                    passphrase,
                    public_key,
                    certificate,
                },
                Secret::SshKey {
                    user: u2,
                    private_key: k2,
                    passphrase: p2,
                    public_key: pk2,
                    certificate: c2,
                },
            ) => {
                assert_eq!(user, u2);
                assert_eq!(private_key.expose_secret(), k2.expose_secret());
                assert_eq!(bytes(passphrase), bytes(p2));
                assert_eq!(public_key, pk2);
                assert_eq!(certificate, c2);
            }
            (
                Secret::KeyPassphrase {
                    user,
                    key_file,
                    passphrase,
                },
                Secret::KeyPassphrase {
                    user: u2,
                    key_file: k2,
                    passphrase: p2,
                },
            ) => {
                assert_eq!(user, u2);
                assert_eq!(key_file, k2);
                assert_eq!(passphrase.expose_secret(), p2.expose_secret());
            }
            (
                Secret::Token { user, token },
                Secret::Token {
                    user: u2,
                    token: t2,
                },
            ) => {
                assert_eq!(user, u2);
                assert_eq!(token.expose_secret(), t2.expose_secret());
            }
            _ => panic!("different kinds"),
        }
    }

    #[test]
    fn round_trip() {
        let contents = sample();
        let encoded = encode(&contents).unwrap();
        assert_eq!(encoded.as_slice().len(), contents.encoded_len().unwrap());
        let decoded = decode(encoded.as_slice()).unwrap();
        assert_same(&contents, &decoded);
        // Deterministic: the same contents give the same bytes.
        let again = encode(&decoded).unwrap();
        assert_eq!(encoded.as_slice(), again.as_slice());
    }

    #[test]
    fn empty_contents() {
        let encoded = encode(&Contents::default()).unwrap();
        // {"entries": []}
        assert_eq!(
            encoded.as_slice(),
            [0xa1, 0x67, b'e', b'n', b't', b'r', b'i', b'e', b's', 0x80]
        );
        assert!(decode(encoded.as_slice()).unwrap().entries.is_empty());
    }

    /// Every map's keys are in RFC 8949 section 4.2.1 order (the bytes of the encoded keys,
    /// compared bytewise) and every length is definite: the encoding is the deterministic one.
    #[test]
    fn encoding_is_canonical() {
        fn encoded(value: &Value) -> Vec<u8> {
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(value, &mut bytes).unwrap();
            bytes
        }
        fn walk(value: &Value) {
            match value {
                Value::Map(pairs) => {
                    let keys: Vec<Vec<u8>> = pairs.iter().map(|(k, _)| encoded(k)).collect();
                    assert!(
                        keys.windows(2).all(|pair| pair[0] < pair[1]),
                        "keys out of order: {pairs:?}"
                    );
                    for (_, v) in pairs {
                        walk(v);
                    }
                }
                Value::Array(items) => items.iter().for_each(walk),
                _ => {}
            }
        }
        let bytes = encode(&sample()).unwrap();
        let value: Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
        walk(&value);
        // Re-encoding the generic value (which keeps order and uses definite lengths and the
        // shortest heads) gives the same bytes.
        assert_eq!(encoded(&value), bytes.as_slice());
    }

    fn value_bytes(value: &Value) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(value, &mut bytes).unwrap();
        bytes
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn one_entry(entry: Vec<(Value, Value)>) -> Vec<u8> {
        value_bytes(&Value::Map(vec![(
            text("entries"),
            Value::Array(vec![Value::Map(entry)]),
        )]))
    }

    fn password_entry(name: &str) -> Vec<(Value, Value)> {
        vec![
            (text("id"), Value::Bytes(vec![9; 16])),
            (text("name"), text(name)),
            (
                text("secret"),
                Value::Map(vec![(
                    text("password"),
                    Value::Map(vec![(text("password"), Value::Bytes(b"pw".to_vec()))]),
                )]),
            ),
            (text("created"), Value::Integer(1.into())),
            (text("modified"), Value::Integer(2.into())),
        ]
    }

    #[test]
    fn decode_accepts_a_minimal_entry() {
        let contents = decode(&one_entry(password_entry("a"))).unwrap();
        assert_eq!(contents.entries[0].name(), "a");
        assert_eq!(contents.entries[0].kind(), SecretKind::Password);
    }

    fn with_entries(entries: Vec<Value>) -> Vec<u8> {
        value_bytes(&Value::Map(vec![(text("entries"), Value::Array(entries))]))
    }

    /// `bytes` with the first occurrence of `from` replaced by `to`.
    fn replaced(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = bytes.windows(from.len()).position(|w| w == from).unwrap();
        let mut out = bytes.to_vec();
        out.splice(at..at + from.len(), to.iter().copied());
        out
    }

    #[test]
    fn decode_refuses_what_the_specification_forbids() {
        let refused = |bytes: &[u8], why: &str| {
            assert!(decode(bytes).is_err(), "accepted: {why}");
        };
        // Unknown key.
        let mut entry = password_entry("a");
        entry.push((text("extra"), Value::Integer(0.into())));
        refused(&one_entry(entry), "unknown key");
        // Unknown kind.
        let mut entry = password_entry("a");
        entry[2].1 = Value::Map(vec![(text("smartcard"), Value::Map(vec![]))]);
        refused(&one_entry(entry), "unknown kind");
        // Two kinds in one secret.
        let mut entry = password_entry("a");
        let token = Value::Map(vec![(text("token"), Value::Bytes(b"t".to_vec()))]);
        let password = Value::Map(vec![(text("password"), Value::Bytes(b"p".to_vec()))]);
        entry[2].1 = Value::Map(vec![(text("token"), token), (text("password"), password)]);
        refused(&one_entry(entry), "two kinds");
        // A missing required field and a missing secret value.
        let mut entry = password_entry("a");
        entry.remove(4);
        refused(&one_entry(entry), "no modified");
        let mut entry = password_entry("a");
        entry[2].1 = Value::Map(vec![(text("password"), Value::Map(vec![]))]);
        refused(&one_entry(entry), "no password");
        // Empty secret.
        let mut entry = password_entry("a");
        entry[2].1 = Value::Map(vec![(
            text("password"),
            Value::Map(vec![(text("password"), Value::Bytes(vec![]))]),
        )]);
        refused(&one_entry(entry), "empty secret");
        // Secret over the limit.
        let mut entry = password_entry("a");
        entry[2].1 = Value::Map(vec![(
            text("password"),
            Value::Map(vec![(
                text("password"),
                Value::Bytes(vec![1; MAX_SECRET_BYTES + 1]),
            )]),
        )]);
        refused(&one_entry(entry), "secret too long");
        // Id of the wrong length.
        let mut entry = password_entry("a");
        entry[0].1 = Value::Bytes(vec![1; 15]);
        refused(&one_entry(entry), "short id");
        // Invalid names.
        refused(&one_entry(password_entry(" a")), "name with leading space");
        refused(&one_entry(password_entry("")), "empty name");
        refused(&one_entry(password_entry("a\u{7}")), "control character");
        refused(
            &one_entry(password_entry("a\u{202E}b")),
            "direction override",
        );
        refused(
            &one_entry(password_entry("a\u{2029}b")),
            "paragraph separator",
        );
        // An invisible character follows the Unicode version of the writer: refused when
        // writing, not when reading, so an older file keeps opening.
        assert!(decode(&one_entry(password_entry("a\u{200B}b"))).is_ok());
        assert!(validate_name("a\u{200B}b").is_err());
        // Unsorted and duplicate names, duplicate ids.
        let two = |a: &str, b: &str, same_id: bool| {
            let mut second = password_entry(b);
            if !same_id {
                second[0].1 = Value::Bytes(vec![8; 16]);
            }
            with_entries(vec![Value::Map(password_entry(a)), Value::Map(second)])
        };
        assert!(decode(&two("a", "b", false)).is_ok());
        refused(&two("b", "a", false), "unsorted");
        refused(&two("a", "a", false), "duplicate name");
        refused(&two("a", "b", true), "duplicate id");
        // Trailing bytes.
        let mut bytes = one_entry(password_entry("a"));
        bytes.push(0);
        refused(&bytes, "trailing byte");
        // Not a map at all, and nothing.
        refused(&[0x80], "array at the top");
        refused(&[], "empty");
        // Cut short anywhere.
        let whole = one_entry(password_entry("a"));
        for len in 0..whole.len() {
            refused(&whole[..len], "truncated");
        }
    }

    /// Everything that is valid CBOR for the same values but not their deterministic encoding
    /// (RFC 8949 section 4.2.1) is refused, so a file has exactly one way to say its contents.
    #[test]
    fn decode_refuses_every_other_encoding_of_the_same_values() {
        let refused = |bytes: &[u8], why: &str| {
            assert!(decode(bytes).is_err(), "accepted: {why}");
        };
        let canonical = one_entry(password_entry("a"));
        assert!(decode(&canonical).is_ok());
        // Keys out of canonical order (the generic encoder keeps the order it is given).
        let mut entry = password_entry("a");
        entry.reverse();
        refused(&one_entry(entry), "entry keys reversed");
        let mut entry = password_entry("a");
        entry.swap(3, 4);
        refused(&one_entry(entry), "created after modified");
        let secret = Value::Map(vec![(
            text("ssh_key"),
            Value::Map(vec![
                (text("private_key"), Value::Bytes(b"k".to_vec())),
                (text("user"), text("u")),
            ]),
        )]);
        let mut entry = password_entry("a");
        entry[2].1 = secret;
        refused(&one_entry(entry), "secret fields reversed");
        // A key repeated.
        let mut entry = password_entry("a");
        entry.insert(2, (text("name"), text("a")));
        refused(&one_entry(entry), "name twice");
        // Indefinite-length array, map, byte and text strings.
        let empty = [&[0xa1, 0x67][..], b"entries", &[0x80]].concat();
        assert!(decode(&empty).is_ok());
        refused(
            &[&[0xa1, 0x67][..], b"entries", &[0x9f, 0xff]].concat(),
            "indefinite array",
        );
        refused(
            &[&[0xbf, 0x67][..], b"entries", &[0x80, 0xff]].concat(),
            "indefinite map",
        );
        refused(
            &[&[0xa1, 0x7f, 0x67][..], b"entries", &[0xff, 0x80]].concat(),
            "indefinite text key",
        );
        refused(
            &replaced(
                &canonical,
                &[0x42, b'p', b'w'],
                &[0x5f, 0x42, b'p', b'w', 0xff],
            ),
            "indefinite secret",
        );
        // A byte string where a text key belongs.
        refused(
            &[&[0xa1, 0x47][..], b"entries", &[0x80]].concat(),
            "byte-string key",
        );
        // A tag in front of a value.
        refused(
            &[&[0xa1, 0x67][..], b"entries", &[0xd8, 0x20, 0x80]].concat(),
            "tagged array",
        );
        refused(
            &[&[0xd9, 0xd9, 0xf7][..], &empty].concat(),
            "self-described CBOR tag",
        );
        // Heads longer than their shortest form.
        refused(
            &[&[0xa1, 0x67][..], b"entries", &[0x98, 0x00]].concat(),
            "array length in two bytes",
        );
        refused(
            &[&[0xb8, 0x01, 0x67][..], b"entries", &[0x80]].concat(),
            "map length in two bytes",
        );
        refused(
            &[&[0xa1, 0x78, 0x07][..], b"entries", &[0x80]].concat(),
            "key length in two bytes",
        );
        refused(
            &replaced(&canonical, &[0x01, 0x68], &[0x18, 0x01, 0x68]),
            "created as a non-shortest integer",
        );
        refused(
            &replaced(&canonical, &[0x42, b'p', b'w'], &[0x58, 0x02, b'p', b'w']),
            "secret length in two bytes",
        );
        // An integer as a bignum, or as a float.
        let mut entry = password_entry("a");
        entry[3].1 = Value::Tag(2, Box::new(Value::Bytes(vec![0x01])));
        refused(&one_entry(entry), "bignum created");
        let mut entry = password_entry("a");
        entry[3].1 = Value::Float(1.0);
        refused(&one_entry(entry), "float created");
        // Optional fields present but empty (the encoder leaves them out).
        let mut entry = password_entry("a");
        entry.insert(2, (text("hosts"), Value::Array(vec![])));
        refused(&one_entry(entry), "empty hosts");
        let mut entry = password_entry("a");
        entry.insert(2, (text("notes"), text("")));
        refused(&one_entry(entry), "empty notes");
        let mut entry = password_entry("a");
        entry[2].1 = Value::Map(vec![(
            text("password"),
            Value::Map(vec![
                (text("user"), text("")),
                (text("password"), Value::Bytes(b"pw".to_vec())),
            ]),
        )]);
        refused(&one_entry(entry), "empty user");
        // A byte string where the hosts array belongs is refused at its head, before any of it
        // is read or copied.
        let mut entry = password_entry("a");
        entry.insert(2, (text("hosts"), Value::Bytes(vec![0x41; 100_000])));
        refused(&one_entry(entry), "bytes for hosts");
    }

    #[test]
    fn names_and_fields() {
        assert!(validate_name("team-deploy").is_ok());
        assert!(validate_name(&"x".repeat(MAX_NAME_CHARS)).is_ok());
        assert!(validate_name(&"\u{e9}".repeat(MAX_NAME_CHARS)).is_ok());
        assert!(validate_name(&"x".repeat(MAX_NAME_CHARS + 1)).is_err());
        assert!(validate_name("a ").is_err());
        assert!(validate_name("a\tb").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_notes("line\nline\ttab").is_ok());
        assert!(validate_notes("bell\u{7}").is_err());
        assert!(validate_notes(&"n".repeat(MAX_NOTES_BYTES + 1)).is_err());
        assert!(validate_host("").is_err());
        assert!(validate_host("a\nb").is_err());
        assert_eq!(validate_name("a\u{202E}b"), Err(EntryError::InvalidName));
        assert_eq!(validate_name("\u{FEFF}a"), Err(EntryError::InvalidName));
        assert!(validate_name("\u{645}\u{6CC}\u{200C}\u{62E}").is_ok());
        assert_eq!(
            validate_host("web\u{200B}01"),
            Err(EntryError::InvisibleCharacter { field: "host" })
        );
        assert_eq!(
            validate_notes("see \u{2066}this"),
            Err(EntryError::InvisibleCharacter { field: "notes" })
        );
        let token = |user: &str| Secret::Token {
            user: Some(user.into()),
            token: SecretBytes::copy_from(b"t"),
        };
        assert_eq!(
            token("").validate(),
            Err(EntryError::Empty { field: "user name" })
        );
        assert_eq!(
            token("ro\u{200F}ot").validate(),
            Err(EntryError::InvisibleCharacter { field: "user name" })
        );
        let ssh = Secret::SshKey {
            user: Some("u\n".into()),
            private_key: SecretBytes::copy_from(b"k"),
            passphrase: None,
            public_key: None,
            certificate: None,
        };
        assert_eq!(
            ssh.validate(),
            Err(EntryError::ControlCharacter { field: "user name" })
        );
        let ssh = Secret::SshKey {
            user: None,
            private_key: SecretBytes::copy_from(b"k"),
            passphrase: Some(SecretBytes::copy_from(b"")),
            public_key: None,
            certificate: None,
        };
        assert_eq!(
            ssh.validate(),
            Err(EntryError::Empty {
                field: "passphrase"
            })
        );
    }

    /// An entry name is written only if it is a valid credential name of the connection model,
    /// the name a connection uses to refer to it: checked for every character, alone, between
    /// ASCII letters and between non-ASCII letters, and at the length limits.
    #[test]
    fn names_are_exactly_the_models_credential_names() {
        let same = |name: &str| {
            assert_eq!(
                validate_name(name).is_ok(),
                my_cm_model::CredentialName::new(name).is_ok(),
                "{name:?}"
            );
        };
        for c in crate::text::tests::interesting_chars() {
            same(&format!("{c}"));
            same(&format!("a{c}b"));
            same(&format!("\u{e9}{c}\u{e9}"));
        }
        for len in [0, 1, MAX_NAME_CHARS, MAX_NAME_CHARS + 1] {
            same(&"x".repeat(len));
            same(&"\u{e9}".repeat(len));
        }
        same(" a");
        same("a\u{3000}");
    }

    #[test]
    fn entry_id_display() {
        let id = EntryId::from_bytes([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ]);
        assert_eq!(id.to_string(), "12345678-9abc-4def-8123-456789abcdef");
        let random = EntryId::random().unwrap();
        assert_eq!(random.as_bytes()[6] >> 4, 4);
        assert_eq!(random.as_bytes()[8] >> 6, 2);
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn name() -> impl Strategy<Value = String> {
            "[a-z0-9\u{e9}\u{6e2c}_.-][a-z0-9 \u{e9}\u{6e2c}_.-]{0,40}"
                .prop_map(|s| s.trim_end().to_owned())
                .prop_filter("valid name", |s| validate_name(s).is_ok())
        }

        /// Text of 1 to `max` characters (an optional text is never empty).
        fn text(max: usize) -> impl Strategy<Value = String> {
            proptest::string::string_regex(&format!("[ -~\u{e4}\u{2014}\u{6e2c}]{{1,{max}}}"))
                .unwrap()
        }

        fn bytes() -> impl Strategy<Value = Vec<u8>> {
            proptest::collection::vec(any::<u8>(), 1..200)
        }

        fn secret() -> impl Strategy<Value = Secret> {
            let user = || proptest::option::of(text(40));
            prop_oneof![
                (user(), bytes()).prop_map(|(user, p)| Secret::Password {
                    user,
                    password: SecretBytes::from(p),
                }),
                (
                    user(),
                    bytes(),
                    proptest::option::of(bytes()),
                    proptest::option::of(text(100)),
                    proptest::option::of(text(100)),
                )
                    .prop_map(|(user, k, p, public_key, certificate)| {
                        Secret::SshKey {
                            user,
                            private_key: SecretBytes::from(k),
                            passphrase: p.map(SecretBytes::from),
                            public_key,
                            certificate,
                        }
                    }),
                (user(), proptest::option::of(text(60)), bytes()).prop_map(
                    |(user, key_file, p)| Secret::KeyPassphrase {
                        user,
                        key_file,
                        passphrase: SecretBytes::from(p),
                    }
                ),
                (user(), bytes()).prop_map(|(user, t)| Secret::Token {
                    user,
                    token: SecretBytes::from(t),
                }),
            ]
        }

        fn contents() -> impl Strategy<Value = Contents> {
            let entry = (
                secret(),
                "[ -~\n\t\u{e4}]{0,80}",
                proptest::collection::btree_set("[a-z0-9.:-]{1,30}", 0..4),
                any::<u64>(),
                any::<u64>(),
            );
            proptest::collection::btree_map(name(), entry, 0..8).prop_map(|map| {
                let entries = map
                    .into_iter()
                    .enumerate()
                    .map(|(i, (name, (secret, notes, hosts, created, modified)))| {
                        let mut id = [0u8; 16];
                        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                        Entry {
                            id: EntryId(id),
                            name,
                            hosts: hosts.into_iter().collect(),
                            notes,
                            secret,
                            created,
                            modified,
                        }
                    })
                    .collect();
                Contents { entries }
            })
        }

        proptest! {
            /// Any valid contents encode deterministically, to the length counted without
            /// encoding, and decode to the same contents, alone and inside a whole encrypted file.
            #[test]
            fn arbitrary_contents_round_trip(contents in contents()) {
                for entry in &contents.entries {
                    prop_assert!(entry.check(Rule::Write).is_ok());
                }
                let encoded = encode(&contents).unwrap();
                prop_assert_eq!(encoded.as_slice().len(), contents.encoded_len().unwrap());
                let decoded = decode(encoded.as_slice()).unwrap();
                assert_same(&contents, &decoded);
                let again = encode(&decoded).unwrap();
                prop_assert_eq!(again.as_slice(), encoded.as_slice());

                let mut key = crate::secret::Key32::zeroed();
                key.expose_mut().copy_from_slice(&[0x5a; 32]);
                let header = crate::format::tests::sample_header(false);
                let mut plaintext = encode(&contents).unwrap();
                let file = crate::format::encode(&header, &[0x17; 24], &key, &mut plaintext).unwrap();
                let parsed = crate::format::parse(&file, crate::kdf::Policy::TestVectors).unwrap();
                let mut body = parsed.body.to_vec();
                crate::crypto::open(&key, &parsed.body_nonce, parsed.body_aad, &mut body, &parsed.body_tag)
                    .unwrap();
                assert_same(&contents, &decode(&body).unwrap());
            }
        }
    }

    #[test]
    fn secret_buf_grows_and_keeps_bytes() {
        let mut buffer = SecretBuf::with_capacity(1).unwrap();
        for i in 0..1000u32 {
            buffer.put(&i.to_le_bytes()).unwrap();
        }
        assert_eq!(buffer.as_slice().len(), 4000);
        assert_eq!(&buffer.as_slice()[4..8], &1u32.to_le_bytes());
    }
}
