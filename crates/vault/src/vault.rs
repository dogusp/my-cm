//! The open vault: unlocking, entries, key slots, saving, locking.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::contents::{
    self, Contents, Entry, EntryId, MAX_ENTRIES, MAX_HOSTS, Secret, validate_host, validate_name,
    validate_notes,
};
use crate::crypto::{self, NONCE_LEN};
use crate::error::{BackupOutcome, Damage, EntryError, VaultError};
use crate::format::{self, Header, KeyringSlot, MAX_FILE_BYTES, PasswordSlot, VaultId};
use crate::kdf::{self, KdfParams, Policy};
use crate::secret::{Key32, KeyringKey};
use crate::store::{self, Backup, Folder, Found, Hook, Lock, Paths, Save, Which};

/// The most a vault's header, tag and checksum can add to its contents (both slots present):
/// the contents may be at most [`MAX_FILE_BYTES`] minus this.
pub(crate) const MAX_OVERHEAD: usize = 28 + 8 + 1 + 104 + 75 + 28 + 16 + 32;

/// An unlocked vault.
///
/// It holds the vault key and every decrypted secret in memory, in wiped types, and the vault's
/// lock file, so no other my-cm process can open it meanwhile. Changes stay in memory until
/// [`Vault::save`]. [`Vault::lock`] (or dropping it) wipes the keys and secrets and releases the
/// lock; open sessions are not affected, the vault simply has to be unlocked again.
pub struct Vault {
    paths: Paths,
    _lock: Lock,
    policy: Policy,
    vault_key: Key32,
    header: Header,
    contents: Contents,
    /// The sum of the entries' encoded lengths, kept so a change can be checked against the
    /// size limit without encoding the whole vault.
    entries_len: usize,
    /// The file's bytes as this vault was opened or last saved (ciphertext, not secret).
    on_disk: Vec<u8>,
    /// Opened from the backup because the vault file is damaged or missing.
    recovered: bool,
    /// The next save replaces the backup with the new version too: a way to open the vault was
    /// removed or replaced, and the previous version still has it.
    retire_backup: bool,
    dirty: bool,
    /// The keyring slot the vault file on disk has.
    disk_keyring: Option<KeyringSlot>,
    /// The key of the keyring slot in `header`, while that slot is not on disk yet.
    keyring_key: Option<KeyringKey>,
    /// What the Secret Service must be told since the vault file got a new keyring slot (or
    /// lost it), until [`Vault::keyring_updated`].
    keyring_written: Option<Written>,
}

/// A keyring change on disk that the Secret Service has not been told of yet.
enum Written {
    Store(KeyringKey),
    Delete,
}

/// What [`Vault::rekey`] does with the keyring slot.
#[derive(Clone, Copy)]
enum KeyringPlan {
    /// A slot that is there gets a new key; none stays none.
    Rewrap,
    /// A new slot under a new key, whether there was one or not.
    New,
    /// No slot.
    Remove,
}

/// What the desktop keyring must be told after a save changed the vault's keyring slot
/// ([`Vault::keyring_update`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyringUpdate<'a> {
    /// Store this key in the Secret Service under [`Vault::vault_id`], in place of the one
    /// kept there.
    Store(&'a KeyringKey),
    /// Delete the key kept in the Secret Service for this vault.
    Delete,
}

/// A vault just opened, and whether it had to be recovered from its backup.
#[derive(Debug)]
#[must_use = "a recovery must be shown to the user"]
pub struct Opened {
    /// The unlocked vault.
    pub vault: Vault,
    /// `Some` when the vault file was damaged or missing and the backup was opened instead. The
    /// caller tells the user; the next [`Vault::save`] writes a sound vault file and moves the
    /// damaged one aside (`<vault>.damaged-<seconds>`), never deleting it: the interface offers
    /// to delete such copies ([`Vault::damaged_copies`]) once the user has seen that the
    /// recovered vault holds what they need.
    pub recovery: Option<Recovery>,
    /// `Some` when an interrupted change of the vault's keys (a crash after the vault file was
    /// replaced, before the backup was) left a backup that an old password or keyring key still
    /// opens, and replacing it while opening failed with this error. The vault is usable and
    /// stays dirty; the next [`Vault::save`] tries again. Show it like a failed save.
    pub retire_error: Option<VaultError>,
}

/// Why and from what the vault was recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Recovery {
    /// What was wrong with the vault file.
    pub damage: Damage,
    /// The generation (save count) of the backup that was opened: the changes of later saves
    /// are lost.
    pub backup_generation: u64,
}

pub(crate) enum Unlock<'a> {
    Password(&'a SecretString),
    Keyring(&'a KeyringKey),
}

pub(crate) struct Unlocked {
    pub(crate) header: Header,
    pub(crate) vault_key: Key32,
    pub(crate) contents: Contents,
    pub(crate) entries_len: usize,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn password_bytes(password: &SecretString) -> Result<&[u8], VaultError> {
    let bytes = password.expose_secret().as_bytes();
    if bytes.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    Ok(bytes)
}

/// The length of a CBOR head for `n`: the array of `n` entries.
const fn head_len(n: usize) -> usize {
    match n {
        0..24 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The encoded length of contents whose `count` entries encode to `entries_len` bytes in all:
/// `{"entries": [...]}`.
pub(crate) const fn contents_len(entries_len: usize, count: usize) -> usize {
    1 + 8 + head_len(count) + entries_len
}

/// Checks that contents of this size fit in a vault file.
pub(crate) fn fits(entries_len: usize, count: usize) -> Result<(), VaultError> {
    if contents_len(entries_len, count) > MAX_FILE_BYTES - MAX_OVERHEAD {
        return Err(VaultError::TooLarge);
    }
    Ok(())
}

/// Opens a file's bytes with `unlock`: parse, unwrap the vault key, authenticate and decrypt the
/// contents, decode them. Nothing is returned unless every step succeeded.
pub(crate) fn unlock_bytes(
    bytes: &[u8],
    unlock: &Unlock<'_>,
    policy: Policy,
) -> Result<Unlocked, VaultError> {
    let parsed = format::parse(bytes, policy)?;
    let header = parsed.header;
    let vault_key = match unlock {
        Unlock::Password(password) => {
            let password = password_bytes(password)?;
            let slot = &header.password;
            let kek = kdf::derive_kek(password, &slot.salt, &slot.params)?;
            crypto::unwrap_key(&kek, &slot.nonce, &header.password_aad(), &slot.wrapped)
                .map_err(|_| VaultError::WrongPassword)?
        }
        Unlock::Keyring(key) => {
            let slot = header.keyring.as_ref().ok_or(VaultError::NoKeyringSlot)?;
            crypto::unwrap_key(key.key(), &slot.nonce, &header.keyring_aad(), &slot.wrapped)
                .map_err(|_| VaultError::WrongKeyringKey)?
        }
    };

    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(parsed.body.len())
        .map_err(|_| VaultError::TooLarge)?;
    plaintext.extend_from_slice(parsed.body);
    crypto::open(
        &vault_key,
        &parsed.body_nonce,
        parsed.body_aad,
        &mut plaintext,
        &parsed.body_tag,
    )
    .map_err(|_| VaultError::damaged(Damage::AuthenticationFailed))?;
    let contents = contents::decode(&plaintext).map_err(VaultError::damaged)?;
    let mut entries_len = 0usize;
    for entry in &contents.entries {
        entries_len = entries_len.saturating_add(contents::entry_len(entry)?);
    }
    Ok(Unlocked {
        header,
        vault_key,
        contents,
        entries_len,
    })
}

impl Vault {
    /// Creates a new, empty vault at `path`, protected by `password`, and writes it.
    ///
    /// A missing folder is created, private to the user (mode 0700); an existing one must be
    /// private already, and the folders above it safe (see [`VaultError::UnsafeFolder`]). `params` is usually
    /// [`KdfParams::for_available_memory`] of [`crate::available_memory`]. This derives a key
    /// from the password (about a second at the default parameters): call it off the interface
    /// thread.
    ///
    /// # Errors
    /// [`VaultError::AlreadyExists`] when a vault or its backup is already there (it is never
    /// overwritten), [`VaultError::EmptyPassword`], [`VaultError::UnsafeFolder`],
    /// [`VaultError::NotAFile`],
    /// [`VaultError::InUse`], [`VaultError::NotEnoughMemory`], [`VaultError::OutOfMemory`],
    /// [`VaultError::Random`], [`VaultError::Io`].
    pub fn create(
        path: &Path,
        password: &SecretString,
        params: KdfParams,
    ) -> Result<Self, VaultError> {
        Self::create_impl(path, password, params, Policy::Production)
    }

    pub(crate) fn create_impl(
        path: &Path,
        password: &SecretString,
        params: KdfParams,
        policy: Policy,
    ) -> Result<Self, VaultError> {
        params.check(policy)?;
        let password = password_bytes(password)?;
        let paths = Paths::open(path, Folder::Create)?;
        let lock = store::lock(&paths)?;

        let vault_key = Key32::random()?;
        let mut header = Header {
            vault_id: VaultId(crypto::random()?),
            generation: 1,
            password: PasswordSlot {
                params,
                salt: crypto::random()?,
                nonce: crypto::random()?,
                wrapped: [0; crypto::WRAPPED_LEN],
            },
            keyring: None,
        };
        let kek = kdf::derive_kek(password, &header.password.salt, &params)?;
        header.password.wrapped = crypto::wrap_key(
            &kek,
            &header.password.nonce,
            &header.password_aad(),
            &vault_key,
        )?;
        let contents = Contents::default();
        let mut plaintext = contents::encode(&contents)?;
        let bytes = format::encode(&header, &crypto::random()?, &vault_key, &mut plaintext)?;
        store::create(&paths, &bytes, &mut |_| Ok(()))?;
        Ok(Self {
            paths,
            _lock: lock,
            policy,
            vault_key,
            header,
            contents,
            entries_len: 0,
            on_disk: bytes,
            recovered: false,
            retire_backup: false,
            dirty: false,
            disk_keyring: None,
            keyring_key: None,
            keyring_written: None,
        })
    }

    /// Opens the vault at `path` with its password.
    ///
    /// When the vault file is damaged or missing and its backup opens, the backup's contents are
    /// returned and [`Opened::recovery`] says so. A wrong password never falls back to the
    /// backup. This derives a key from the password: call it off the interface thread.
    ///
    /// Opening also finishes what an interrupted save left: its temporary files are removed, and
    /// a backup that a replaced password or keyring key still opens is replaced
    /// ([`Opened::retire_error`]).
    ///
    /// # Errors
    /// [`VaultError::NotFound`] (no vault file and no backup, or no folder; nothing is created
    /// then), [`VaultError::WrongPassword`],
    /// [`VaultError::EmptyPassword`], [`VaultError::Damaged`] (with what became of the backup),
    /// [`VaultError::UnsupportedVersion`] (the file is left untouched and the backup is not
    /// tried), [`VaultError::KdfParamsRejected`], [`VaultError::UnsafeFolder`],
    /// [`VaultError::NotAFile`] (something other than a file in the vault file's place),
    /// [`VaultError::InUse`], [`VaultError::NotEnoughMemory`], [`VaultError::OutOfMemory`],
    /// [`VaultError::Io`].
    pub fn open_with_password(path: &Path, password: &SecretString) -> Result<Opened, VaultError> {
        Self::open_impl(path, &Unlock::Password(password), Policy::Production)
    }

    /// Opens the vault at `path` with the key the desktop keyring kept for it (see
    /// [`Vault::add_keyring_slot`]). Recovery works as in [`Vault::open_with_password`].
    ///
    /// # Errors
    /// As [`Vault::open_with_password`], with [`VaultError::WrongKeyringKey`] and
    /// [`VaultError::NoKeyringSlot`] in place of the password errors.
    pub fn open_with_keyring_key(path: &Path, key: &KeyringKey) -> Result<Opened, VaultError> {
        Self::open_impl(path, &Unlock::Keyring(key), Policy::Production)
    }

    pub(crate) fn open_impl(
        path: &Path,
        unlock: &Unlock<'_>,
        policy: Policy,
    ) -> Result<Opened, VaultError> {
        // A missing folder is not found too, and is not created.
        let paths = Paths::open(path, Folder::Existing)?;
        // Checked before the lock file is made, so a wrong path leaves nothing behind.
        if !store::vault_exists(&paths)? {
            return Err(VaultError::NotFound);
        }
        let lock = store::lock(&paths)?;
        let damage = match store::read(&paths, Which::Vault)? {
            Found::Bytes(bytes) => match unlock_bytes(&bytes, unlock, policy) {
                Ok(unlocked) => {
                    store::remove_stale(&paths)?;
                    let mut vault =
                        Self::from_unlocked(paths, lock, policy, unlocked, bytes, false);
                    let retire_error = vault.finish_retiring().err();
                    return Ok(Opened {
                        vault,
                        recovery: None,
                        retire_error,
                    });
                }
                Err(VaultError::Damaged { damage, .. }) => damage,
                Err(other) => return Err(other),
            },
            Found::Missing => {
                if !store::backup_exists(&paths)? {
                    return Err(VaultError::NotFound);
                }
                Damage::Missing
            }
            Found::TooLarge => Damage::TooLarge,
        };

        let backup = match store::read(&paths, Which::Backup) {
            Ok(Found::Bytes(bytes)) => match unlock_bytes(&bytes, unlock, policy) {
                Ok(unlocked) => {
                    store::remove_stale(&paths)?;
                    let backup_generation = unlocked.header.generation;
                    return Ok(Opened {
                        vault: Self::from_unlocked(paths, lock, policy, unlocked, bytes, true),
                        recovery: Some(Recovery {
                            damage,
                            backup_generation,
                        }),
                        retire_error: None,
                    });
                }
                Err(error) => BackupOutcome::Failed(Box::new(error)),
            },
            Ok(Found::Missing) => BackupOutcome::Missing,
            Ok(Found::TooLarge) => {
                BackupOutcome::Failed(Box::new(VaultError::damaged(Damage::TooLarge)))
            }
            Err(error) => BackupOutcome::Failed(Box::new(error)),
        };
        Err(VaultError::Damaged { damage, backup })
    }

    /// After a clean open: when the backup still has a way to open the vault that the vault
    /// file no longer has (a crash came after a password change, a key rotation or a keyring
    /// slot's removal or replacement had replaced the vault file, before it replaced the
    /// backup), or the backup cannot be read as this vault's (unless a newer my-cm wrote it),
    /// retires it now by saving.
    ///
    /// A keyring slot that the vault file has and the backup lacks is no reason: adding one
    /// keeps the previous version as the backup.
    fn finish_retiring(&mut self) -> Result<(), VaultError> {
        let stale = match store::read(&self.paths, Which::Backup) {
            Ok(Found::Missing) => false,
            Ok(Found::Bytes(bytes)) => match format::parse(&bytes, self.policy) {
                Ok(parsed) => {
                    let (old, now) = (&parsed.header, &self.header);
                    old.vault_id != now.vault_id
                        || old.password != now.password
                        || (old.keyring.is_some() && old.keyring != now.keyring)
                }
                // A newer my-cm's file is never overwritten by this one.
                Err(VaultError::UnsupportedVersion { .. }) => false,
                Err(_) => true,
            },
            Ok(Found::TooLarge) | Err(_) => true,
        };
        if !stale {
            return Ok(());
        }
        self.retire_backup = true;
        self.dirty = true;
        self.save()
    }

    fn from_unlocked(
        paths: Paths,
        lock: Lock,
        policy: Policy,
        unlocked: Unlocked,
        on_disk: Vec<u8>,
        recovered: bool,
    ) -> Self {
        Self {
            paths,
            _lock: lock,
            policy,
            vault_key: unlocked.vault_key,
            disk_keyring: unlocked.header.keyring.clone(),
            header: unlocked.header,
            contents: unlocked.contents,
            entries_len: unlocked.entries_len,
            on_disk,
            recovered,
            retire_backup: false,
            // A recovered vault is dirty, so the next save repairs the vault file.
            dirty: recovered,
            keyring_key: None,
            keyring_written: None,
        }
    }

    // ----- Facts -----

    /// The vault file's path (symbolic links resolved).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.paths.main
    }

    /// The vault's identity.
    #[must_use]
    pub const fn vault_id(&self) -> VaultId {
        self.header.vault_id
    }

    /// How many times the vault has been saved (the version on disk).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.header.generation
    }

    /// The password slot's Argon2id parameters. When they are weaker than what the machine can
    /// afford now ([`KdfParams::is_weaker_than`]), raise them with [`Vault::change_password`]
    /// (the same password twice) right after unlocking; like every password change, that also
    /// replaces the vault key, so a keyring key it returns must be stored.
    #[must_use]
    pub const fn password_kdf_params(&self) -> KdfParams {
        self.header.password.params
    }

    /// Whether the desktop keyring can unlock the vault.
    #[must_use]
    pub const fn has_keyring_slot(&self) -> bool {
        self.header.keyring.is_some()
    }

    /// Whether there are changes not yet saved.
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    // ----- Entries -----

    /// The entries, sorted by name (bytewise).
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &Entry> {
        self.contents.entries.iter()
    }

    /// The entry called `name`.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.contents
            .position(name)
            .ok()
            .and_then(|index| self.contents.entries.get(index))
    }

    fn index(&self, name: &str) -> Result<usize, VaultError> {
        self.contents
            .position(name)
            .map_err(|_| EntryError::NotFound.into())
    }

    /// Where `entry` goes and the entries' new encoded length, when it can be added on top of
    /// entries that encode to `base_len` bytes.
    fn placement(&self, entry: &Entry, base_len: usize) -> Result<(usize, usize), VaultError> {
        let at = match self.contents.position(&entry.name) {
            Ok(_) => return Err(EntryError::DuplicateName.into()),
            Err(at) => at,
        };
        let count = self.contents.entries.len() + 1;
        if count > MAX_ENTRIES {
            return Err(EntryError::TooManyEntries { max: MAX_ENTRIES }.into());
        }
        let total = base_len.saturating_add(contents::entry_len(entry)?);
        fits(total, count)?;
        Ok((at, total))
    }

    fn insert_at(&mut self, (at, total): (usize, usize), entry: Entry) {
        self.contents.entries.insert(at, entry);
        self.entries_len = total;
        self.dirty = true;
    }

    /// Takes the entry at `index` out; returns it and the encoded length of the others.
    fn take(&mut self, index: usize) -> Result<(Entry, usize), VaultError> {
        let len = self
            .contents
            .entries
            .get(index)
            .map(contents::entry_len)
            .ok_or(EntryError::NotFound)??;
        let entry = self.contents.entries.remove(index);
        let base = self.entries_len.saturating_sub(len);
        self.entries_len = base;
        Ok((entry, base))
    }

    /// Puts an entry back where it was taken from, unchanged (it fitted there before).
    fn put_back(&mut self, index: usize, entry: Entry, base: usize, len: usize) {
        self.contents.entries.insert(index, entry);
        self.entries_len = base.saturating_add(len);
    }

    /// Applies `change` to the entry called `name` and puts it back. When the change fails or
    /// the changed entry does not fit, `undo` restores it and the vault is exactly as it was.
    fn change<T>(
        &mut self,
        name: &str,
        change: impl FnOnce(&mut Entry) -> Result<T, VaultError>,
        undo: impl FnOnce(&mut Entry, T),
    ) -> Result<(), VaultError> {
        let index = self.index(name)?;
        let old_len = self
            .contents
            .entries
            .get(index)
            .map(contents::entry_len)
            .ok_or(EntryError::NotFound)??;
        let was_dirty = self.dirty;
        let (mut entry, base) = self.take(index)?;
        let old_modified = entry.modified;
        let saved = match change(&mut entry) {
            Ok(saved) => saved,
            Err(error) => {
                self.put_back(index, entry, base, old_len);
                return Err(error);
            }
        };
        entry.modified = now();
        match self.placement(&entry, base) {
            Ok(place) => {
                self.insert_at(place, entry);
                Ok(())
            }
            Err(error) => {
                undo(&mut entry, saved);
                entry.modified = old_modified;
                self.put_back(index, entry, base, old_len);
                self.dirty = was_dirty;
                Err(error)
            }
        }
    }

    /// Adds a credential called `name`.
    ///
    /// # Errors
    /// [`EntryError::DuplicateName`], [`EntryError::InvalidName`] and the other field checks,
    /// [`EntryError::TooManyEntries`], [`VaultError::TooLarge`], [`VaultError::Random`].
    pub fn add(&mut self, name: &str, secret: Secret, notes: &str) -> Result<EntryId, VaultError> {
        validate_name(name)?;
        validate_notes(notes)?;
        secret.validate()?;
        let now = now();
        let entry = Entry {
            id: EntryId::random()?,
            name: name.to_owned(),
            hosts: Vec::new(),
            notes: notes.to_owned(),
            secret,
            created: now,
            modified: now,
        };
        let id = entry.id;
        let place = self.placement(&entry, self.entries_len)?;
        self.insert_at(place, entry);
        Ok(id)
    }

    /// Replaces the secret of the entry called `name` (a new password, a replaced key).
    ///
    /// # Errors
    /// [`EntryError::NotFound`], the field checks, [`VaultError::TooLarge`].
    pub fn replace_secret(&mut self, name: &str, secret: Secret) -> Result<(), VaultError> {
        secret.validate()?;
        self.change(
            name,
            |entry| Ok(std::mem::replace(&mut entry.secret, secret)),
            |entry, old| entry.secret = old,
        )
    }

    /// Changes the notes of the entry called `name`.
    ///
    /// # Errors
    /// [`EntryError::NotFound`], the notes' checks, [`VaultError::TooLarge`].
    pub fn set_notes(&mut self, name: &str, notes: &str) -> Result<(), VaultError> {
        validate_notes(notes)?;
        self.change(
            name,
            |entry| Ok(std::mem::replace(&mut entry.notes, notes.to_owned())),
            |entry, old| entry.notes = old,
        )
    }

    /// Renames the entry called `name` to `new_name`. Connections that use the old name no
    /// longer find it; the caller says so.
    ///
    /// # Errors
    /// [`EntryError::NotFound`], [`EntryError::DuplicateName`], [`EntryError::InvalidName`],
    /// [`VaultError::TooLarge`].
    pub fn rename(&mut self, name: &str, new_name: &str) -> Result<(), VaultError> {
        validate_name(new_name)?;
        self.index(name)?;
        if name != new_name && self.contents.position(new_name).is_ok() {
            return Err(EntryError::DuplicateName.into());
        }
        self.change(
            name,
            |entry| Ok(std::mem::replace(&mut entry.name, new_name.to_owned())),
            |entry, old| entry.name = old,
        )
    }

    /// Records that the user approved the entry called `name` for `host` (ARCHITECTURE section
    /// 10.3). Approving a host twice changes nothing.
    ///
    /// # Errors
    /// [`EntryError::NotFound`], the host's checks, [`EntryError::TooManyHosts`],
    /// [`VaultError::TooLarge`].
    pub fn approve_host(&mut self, name: &str, host: &str) -> Result<(), VaultError> {
        validate_host(host)?;
        let index = self.index(name)?;
        let at = match self
            .contents
            .entries
            .get(index)
            .map(|entry| entry.hosts.binary_search_by(|h| h.as_str().cmp(host)))
        {
            Some(Ok(_)) => return Ok(()),
            Some(Err(at)) => at,
            None => return Err(EntryError::NotFound.into()),
        };
        self.change(
            name,
            |entry| {
                if entry.hosts.len() >= MAX_HOSTS {
                    return Err(EntryError::TooManyHosts { max: MAX_HOSTS }.into());
                }
                entry.hosts.insert(at, host.to_owned());
                Ok(at)
            },
            |entry, at| {
                entry.hosts.remove(at);
            },
        )
    }

    /// Withdraws the approval of `host` for the entry called `name`. Returns whether it was
    /// approved.
    ///
    /// # Errors
    /// [`EntryError::NotFound`].
    pub fn revoke_host(&mut self, name: &str, host: &str) -> Result<bool, VaultError> {
        let index = self.index(name)?;
        let Some(Ok(at)) = self
            .contents
            .entries
            .get(index)
            .map(|entry| entry.hosts.binary_search_by(|h| h.as_str().cmp(host)))
        else {
            return Ok(false);
        };
        self.change(
            name,
            |entry| Ok(entry.hosts.remove(at)),
            |entry, host| entry.hosts.insert(at, host),
        )?;
        Ok(true)
    }

    /// Removes the entry called `name` and gives it back, so the interface can offer Undo with
    /// [`Vault::restore`]; dropping it wipes its secret.
    ///
    /// # Errors
    /// [`EntryError::NotFound`].
    pub fn remove(&mut self, name: &str) -> Result<Entry, VaultError> {
        let index = self.index(name)?;
        let (entry, _) = self.take(index)?;
        self.dirty = true;
        Ok(entry)
    }

    /// Puts back an entry taken out by [`Vault::remove`], with its id and times.
    ///
    /// # Errors
    /// [`EntryError::DuplicateName`] when an entry with its name or id is there now,
    /// [`EntryError::TooManyEntries`], [`VaultError::TooLarge`]; the entry is dropped then.
    pub fn restore(&mut self, entry: Entry) -> Result<(), VaultError> {
        if self.contents.entries.iter().any(|e| e.id == entry.id) {
            return Err(EntryError::DuplicateName.into());
        }
        let place = self.placement(&entry, self.entries_len)?;
        self.insert_at(place, entry);
        Ok(())
    }

    // ----- Key slots -----

    /// Derives the password's key with the present slot and checks that it opens the slot.
    fn verify_password(&self, password: &SecretString) -> Result<Key32, VaultError> {
        let slot = &self.header.password;
        let kek = kdf::derive_kek(password_bytes(password)?, &slot.salt, &slot.params)?;
        crypto::unwrap_key(
            &kek,
            &slot.nonce,
            &self.header.password_aad(),
            &slot.wrapped,
        )
        .map_err(|_| VaultError::WrongPassword)?;
        Ok(kek)
    }

    /// A password slot wrapping `vault_key` under `kek` with a fresh nonce.
    fn password_slot(
        &self,
        kek: &Key32,
        params: KdfParams,
        salt: [u8; kdf::SALT_LEN],
        vault_key: &Key32,
    ) -> Result<PasswordSlot, VaultError> {
        let mut header = self.header.clone();
        header.password = PasswordSlot {
            params,
            salt,
            nonce: crypto::random()?,
            wrapped: [0; crypto::WRAPPED_LEN],
        };
        header.password.wrapped = crypto::wrap_key(
            kek,
            &header.password.nonce,
            &header.password_aad(),
            vault_key,
        )?;
        Ok(header.password)
    }

    /// A keyring slot wrapping `vault_key` under `key` with a fresh nonce.
    fn keyring_slot(&self, key: &KeyringKey, vault_key: &Key32) -> Result<KeyringSlot, VaultError> {
        let nonce: [u8; NONCE_LEN] = crypto::random()?;
        let wrapped = crypto::wrap_key(key.key(), &nonce, &self.header.keyring_aad(), vault_key)?;
        Ok(KeyringSlot { nonce, wrapped })
    }

    /// Changes the master password, or raises the password slot's Argon2id parameters (give the
    /// same password twice).
    ///
    /// The vault key is replaced too, and every slot rewrapped: the password's under the new
    /// password (with a new salt), the keyring's (if any) under a new random key, given to the
    /// Secret Service after the save ([`Vault::keyring_update`]). So no copy of the vault file
    /// made before (a backup the user kept, a damaged file moved aside) opens the current
    /// contents with the old password or the old keyring key: an old copy opens only its own,
    /// old contents. The next save also replaces the backup.
    ///
    /// `params` may not be weaker than the vault's present parameters (lower memory or fewer
    /// passes): that would make the password cheaper to guess, and is done only on purpose, with
    /// [`Vault::change_password_with_weaker_params`].
    ///
    /// Two key derivations: call it off the interface thread.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] when `current` is wrong (nothing changes),
    /// [`VaultError::WeakerKdfParams`], [`VaultError::EmptyPassword`],
    /// [`VaultError::KdfParamsRejected`], [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn change_password(
        &mut self,
        current: &SecretString,
        new: &SecretString,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        let present = self.header.password.params;
        if params.is_weaker_than(&present) {
            return Err(VaultError::WeakerKdfParams);
        }
        self.change_password_with_weaker_params(current, new, params)
    }

    /// [`Vault::change_password`], allowing `params` weaker than the present ones (still at
    /// least the floor, [`KdfParams::MIN_MEMORY_KIB`] and [`KdfParams::MIN_PASSES`]): for a
    /// vault that has to open on a machine with less memory than the one that set them. The
    /// interface asks for it explicitly and says that it makes the password cheaper to guess.
    ///
    /// # Errors
    /// As [`Vault::change_password`], without [`VaultError::WeakerKdfParams`].
    pub fn change_password_with_weaker_params(
        &mut self,
        current: &SecretString,
        new: &SecretString,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        params.check(self.policy)?;
        let new = password_bytes(new)?;
        self.verify_password(current)?;
        let salt = crypto::random()?;
        let kek = kdf::derive_kek(new, &salt, &params)?;
        self.rekey(&kek, params, salt, KeyringPlan::Rewrap)
    }

    /// Replaces the vault key itself, keeping the password, for when a password or a keyring key
    /// may have leaked together with an old copy of the vault file. Every slot is rewrapped: the
    /// password's under its present key, the keyring's (if any) under a new random key, given to
    /// the Secret Service after the save ([`Vault::keyring_update`]). The next save also
    /// replaces the backup.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] (nothing changes), [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn rotate_vault_key(&mut self, password: &SecretString) -> Result<(), VaultError> {
        let kek = self.verify_password(password)?;
        let slot = &self.header.password;
        let (params, salt) = (slot.params, slot.salt);
        self.rekey(&kek, params, salt, KeyringPlan::Rewrap)
    }

    /// Makes a new vault key and wraps it in every slot: the password's under `password_kek`
    /// (derived with `params` and `salt`), the keyring's as `keyring` says. A new keyring key is
    /// kept until a save writes it ([`Vault::keyring_update`]). Nothing changes unless all of it
    /// succeeds.
    fn rekey(
        &mut self,
        password_kek: &Key32,
        params: KdfParams,
        salt: [u8; kdf::SALT_LEN],
        keyring: KeyringPlan,
    ) -> Result<(), VaultError> {
        let vault_key = Key32::random()?;
        let password_slot = self.password_slot(password_kek, params, salt, &vault_key)?;
        let wanted = match keyring {
            KeyringPlan::Rewrap => self.header.keyring.is_some(),
            KeyringPlan::New => true,
            KeyringPlan::Remove => false,
        };
        let keyring = match wanted {
            true => {
                let key = KeyringKey::random()?;
                let slot = self.keyring_slot(&key, &vault_key)?;
                Some((key, slot))
            }
            false => None,
        };
        self.header.password = password_slot;
        match keyring {
            Some((key, slot)) => {
                self.header.keyring = Some(slot);
                self.keyring_key = Some(key);
            }
            None => {
                self.header.keyring = None;
                self.keyring_key = None;
            }
        }
        self.vault_key = vault_key;
        self.retire_backup = true;
        self.dirty = true;
        Ok(())
    }

    /// Lets the desktop keyring unlock the vault: makes a new random key and wraps the vault key
    /// under it. After the next save, [`Vault::keyring_update`] hands the key over to be stored
    /// in the Secret Service under [`Vault::vault_id`]; this crate never talks to the Secret
    /// Service itself.
    ///
    /// Only adds: the vault key stays, because no earlier copy of the vault file has this key.
    /// A vault that already has a keyring slot (its key lost from the Secret Service, say) gets
    /// a new one with [`Vault::replace_keyring_slot`], which needs the password.
    ///
    /// # Errors
    /// [`VaultError::KeyringSlotPresent`] (nothing changes), [`VaultError::Random`].
    pub fn add_keyring_slot(&mut self) -> Result<(), VaultError> {
        if self.header.keyring.is_some() {
            return Err(VaultError::KeyringSlotPresent);
        }
        let key = KeyringKey::random()?;
        let slot = self.keyring_slot(&key, &self.vault_key)?;
        self.header.keyring = Some(slot);
        self.keyring_key = Some(key);
        self.dirty = true;
        Ok(())
    }

    /// Gives the vault a new keyring slot under a new key, in place of the present one (or of
    /// none), and replaces the vault key, as [`Vault::rotate_vault_key`] does: the old keyring
    /// key, wherever a copy of it is left (an old backup of the desktop keyring), opens no
    /// version of the vault written from now on. The next save also replaces the backup; after
    /// it, [`Vault::keyring_update`] hands the new key over.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] (nothing changes), [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn replace_keyring_slot(&mut self, password: &SecretString) -> Result<(), VaultError> {
        let kek = self.verify_password(password)?;
        let slot = &self.header.password;
        let (params, salt) = (slot.params, slot.salt);
        self.rekey(&kek, params, salt, KeyringPlan::New)
    }

    /// Stops the desktop keyring from unlocking the vault, and replaces the vault key, as
    /// [`Vault::rotate_vault_key`] does: the removed key, wherever a copy of it is left, opens no
    /// version of the vault written from now on. Returns whether there was a keyring slot
    /// (without one, nothing changes). The next save also replaces the backup; after it,
    /// [`Vault::keyring_update`] says to delete the key from the Secret Service.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] (nothing changes), [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn remove_keyring_slot(&mut self, password: &SecretString) -> Result<bool, VaultError> {
        let kek = self.verify_password(password)?;
        if self.header.keyring.is_none() {
            return Ok(false);
        }
        let slot = &self.header.password;
        let (params, salt) = (slot.params, slot.salt);
        self.rekey(&kek, params, salt, KeyringPlan::Remove)?;
        Ok(true)
    }

    /// What the desktop keyring must be told because a save changed the vault file's keyring
    /// slot: store a new key, or delete the one it keeps. `None` when nothing is to be done.
    ///
    /// It is set when the vault file on disk gets the change, which is after a successful
    /// [`Vault::save`] and also after a failed one that had already replaced the vault file (a
    /// failure flushing the folder or replacing the backup): so a new keyring key is never lost
    /// while the vault file needs it. It stays set, through later saves, until
    /// [`Vault::keyring_updated`] says the Secret Service holds the change. A key stored after a
    /// failed save may not be durable on disk yet; if the system then crashes, the vault file
    /// can come back as the version before it, which the password still opens.
    /// Locking the vault (or dropping it) before that wipes the key too: automatic unlock is
    /// then lost, never the vault, which the password opens; so the caller acts on this right
    /// after each save.
    #[must_use]
    pub fn keyring_update(&self) -> Option<KeyringUpdate<'_>> {
        self.keyring_written.as_ref().map(|written| match written {
            Written::Store(key) => KeyringUpdate::Store(key),
            Written::Delete => KeyringUpdate::Delete,
        })
    }

    /// Says that the Secret Service now holds what [`Vault::keyring_update`] asked for; the new
    /// key is wiped from this vault.
    pub fn keyring_updated(&mut self) {
        self.keyring_written = None;
    }

    // ----- Saving and locking -----

    /// Writes the changes atomically (docs/VAULT-FORMAT.md, "Saving"): a temporary file in the
    /// vault's folder, flushed; the previous version written to `<vault>.bak` the same way; the
    /// temporary file renamed over the vault file; the folder flushed. Does nothing when nothing
    /// changed.
    ///
    /// On an error the vault file on disk is a complete version, the previous one or (when the
    /// failure came after it was replaced: flushing the folder, retiring the backup) the new
    /// one, and this vault keeps its changes, so the save can be tried again. A new keyring key
    /// is handed over as soon as the vault file has it ([`Vault::keyring_update`]).
    ///
    /// # Errors
    /// [`VaultError::ChangedOnDisk`] when something else wrote the vault file since it was
    /// opened (nothing is written), [`VaultError::TooLarge`], [`VaultError::Random`],
    /// [`VaultError::NotAFile`] (a folder in the backup's place), [`VaultError::Io`] (a full
    /// disk is `Io` at [`crate::IoStep::WriteTemp`] or [`crate::IoStep::SyncTemp`]).
    pub fn save(&mut self) -> Result<(), VaultError> {
        self.save_with(&mut |_| Ok(()))
    }

    pub(crate) fn save_with(&mut self, hook: Hook<'_>) -> Result<(), VaultError> {
        if !self.dirty {
            return Ok(());
        }
        let mut header = self.header.clone();
        header.generation = header.generation.saturating_add(1);
        let mut plaintext = contents::encode(&self.contents)?;
        let bytes = format::encode(&header, &crypto::random()?, &self.vault_key, &mut plaintext)?;
        drop(plaintext);
        let backup = if self.retire_backup {
            Backup::New
        } else if self.recovered {
            Backup::Keep
        } else {
            Backup::Previous(&self.on_disk)
        };
        let plan = Save {
            new: &bytes,
            expected: (!self.recovered).then_some(self.on_disk.as_slice()),
            backup,
        };
        let result = store::save(&self.paths, &plan, hook);
        let replaced = match &result {
            Ok(()) => true,
            Err(failed) => failed.replaced,
        };
        if replaced {
            // The new version is the vault file now; later saves compare against it.
            if header.keyring != self.disk_keyring {
                // A changed slot that is present was made by this vault, which kept its key.
                self.keyring_written = match header.keyring {
                    Some(_) => self.keyring_key.take().map(Written::Store),
                    None => Some(Written::Delete),
                };
                self.disk_keyring.clone_from(&header.keyring);
            }
            self.header = header;
            self.on_disk = bytes;
            self.recovered = false;
        }
        match result {
            Ok(()) => {
                self.retire_backup = false;
                self.dirty = false;
                Ok(())
            }
            // Still dirty: the next save writes (and flushes) again, and still retires the
            // backup if this one was to.
            Err(failed) => Err(failed.error),
        }
    }

    /// The copies of damaged vault files that saves after a recovery moved aside
    /// (`<vault>.damaged-*`), sorted by name. Each still opens with the password (or keyring
    /// key) it had then, and holds the contents of then: the interface offers to delete them
    /// with [`Vault::remove_damaged_copy`] once the user has checked the recovered vault.
    ///
    /// # Errors
    /// [`VaultError::Io`] when the folder cannot be listed.
    pub fn damaged_copies(&self) -> Result<Vec<PathBuf>, VaultError> {
        store::damaged_copies(&self.paths)
    }

    /// Deletes one of [`Vault::damaged_copies`]. Returns whether `path` was one of them; any
    /// other path is left alone.
    ///
    /// # Errors
    /// [`VaultError::Io`].
    pub fn remove_damaged_copy(&self, path: &Path) -> Result<bool, VaultError> {
        store::remove_damaged(&self.paths, path)
    }

    /// Locks the vault: wipes the vault key and every decrypted secret and releases the lock
    /// file. Unsaved changes are dropped; save first when [`Vault::is_dirty`].
    pub fn lock(self) {
        drop(self);
    }

    #[cfg(test)]
    pub(crate) fn vault_key_for_tests(&self) -> [u8; 32] {
        *self.vault_key.expose()
    }
}

impl fmt::Debug for Vault {
    /// The path, identity, generation and entry count: no key, no secret, no entry name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.paths.main)
            .field("vault_id", &self.header.vault_id)
            .field("generation", &self.header.generation)
            .field("entries", &self.contents.entries.len())
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
