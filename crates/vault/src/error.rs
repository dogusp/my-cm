//! The vault's errors.
//!
//! No error carries data from the vault or from the caller: no secret, no entry name, no bytes
//! of the file, no text of a decoder's message (a `serde` message can quote the value it
//! rejected). Each says what happened in fixed words, so it is safe to log and to show.

use std::fmt;
use std::io;

/// Everything that can go wrong with the vault.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultError {
    /// No vault file (and no backup) exists at the path, or its folder does not exist.
    #[error("no vault exists at this path")]
    NotFound,
    /// [`crate::Vault::create`] found a vault (or its backup) already at the path.
    #[error("a vault already exists at this path")]
    AlreadyExists,
    /// Another process holds the vault's lock: my-cm is running twice.
    #[error("the vault is open in another my-cm process")]
    InUse,
    /// The password did not open the password key slot. Either the password is wrong or the slot
    /// was changed on purpose (accidental damage is caught by the checksum first).
    #[error("the password is wrong")]
    WrongPassword,
    /// The key given from the desktop keyring did not open the keyring key slot.
    #[error("the key from the desktop keyring does not open this vault")]
    WrongKeyringKey,
    /// [`crate::Vault::add_keyring_slot`] found a keyring slot already;
    /// [`crate::Vault::replace_keyring_slot`] (with the password) replaces it.
    #[error("the vault can already be unlocked by the desktop keyring")]
    KeyringSlotPresent,
    /// The new key derivation parameters are weaker than the vault's present ones (less memory
    /// or fewer passes), which makes the password cheaper to guess; only
    /// [`crate::Vault::change_password_with_weaker_params`] lowers them.
    #[error("the new key derivation parameters are weaker than the vault's present ones")]
    WeakerKdfParams,
    /// The vault has no keyring key slot ("unlock automatically" is off).
    #[error("this vault cannot be unlocked by the desktop keyring")]
    NoKeyringSlot,
    /// An empty password was given; a vault always has a non-empty password.
    #[error("the password is empty")]
    EmptyPassword,
    /// A keyring key of the wrong length was given.
    #[error("a keyring key is 32 bytes long, this one is {0}")]
    KeyringKeyLength(usize),
    /// The file was written by a newer my-cm. It is left untouched.
    #[error(
        "the vault was written by a newer my-cm (format {found}; this version reads format {supported})"
    )]
    UnsupportedVersion {
        /// The format version in the file.
        found: u16,
        /// The newest format version this crate reads and writes.
        supported: u16,
    },
    /// The password slot's Argon2id parameters are outside what my-cm accepts: weaker than
    /// RFC 9106's floor, or so costly that opening the file would exhaust the machine.
    #[error(
        "the vault's key derivation parameters are not accepted ({memory_kib} KiB, {passes} passes, {lanes} lanes)"
    )]
    KdfParamsRejected {
        /// Memory in KiB.
        memory_kib: u32,
        /// Passes.
        passes: u32,
        /// Lanes.
        lanes: u32,
    },
    /// The vault file is damaged and its backup could not be opened either (or there is none).
    #[error("the vault file is damaged ({damage}){backup}")]
    Damaged {
        /// What is wrong with the vault file.
        damage: Damage,
        /// What became of the backup.
        backup: BackupOutcome,
    },
    /// The vault file on disk is not the one this vault was opened from (something else wrote
    /// it). Nothing was written; reopen the vault to see the other version.
    #[error("the vault file was changed on disk by something else since it was opened")]
    ChangedOnDisk,
    /// The memory for the key derivation (or for the contents) could not be allocated.
    #[error("not enough memory for the key derivation")]
    OutOfMemory,
    /// The key derivation needs more memory than the system has available now (`MemAvailable`,
    /// or the limit of the process's control group): it was not started, so the system's
    /// out-of-memory killer is not met. Closing other programs and trying again helps.
    #[error(
        "unlocking needs {} MiB of free memory and {} MiB is available; close other programs and try again",
        needed / (1024 * 1024),
        available / (1024 * 1024)
    )]
    NotEnoughMemory {
        /// Bytes the key derivation needs.
        needed: u64,
        /// Bytes available.
        available: u64,
    },
    /// The vault's folder is not private, or a folder above it (up to the home folder) belongs
    /// to another user or can be written by others without the sticky bit: other users could
    /// replace or remove the vault's files. Like OpenSSH's `StrictModes`, the vault is not
    /// opened or created there.
    #[error("the vault's folder {0}; make it private to you (chmod 700) or choose another folder")]
    UnsafeFolder(&'static str),
    /// The change would make the vault larger than [`crate::MAX_FILE_BYTES`].
    #[error("the vault would grow beyond its size limit")]
    TooLarge,
    /// An entry was refused.
    #[error(transparent)]
    Entry(#[from] EntryError),
    /// The kernel's random number generator failed.
    #[error("could not read random bytes from the kernel")]
    Random,
    /// Something other than a regular file (a folder, a symbolic link, a FIFO or a device) has
    /// the name of one of the vault's files. It is never followed, read or replaced.
    #[error("{0} failed: a folder, a link or a device is in the file's place; move it away")]
    NotAFile(IoStep),
    /// A file system operation failed. The operating system's error is the [`source`]
    /// (`std::error::Error::source`), not part of this message.
    ///
    /// [`source`]: std::error::Error::source
    #[error("{step} failed")]
    Io {
        /// What was being done.
        step: IoStep,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
}

impl VaultError {
    pub(crate) fn io(step: IoStep) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io { step, source }
    }

    pub(crate) fn damaged(damage: Damage) -> Self {
        Self::Damaged {
            damage,
            backup: BackupOutcome::NotTried,
        }
    }
}

/// What became of the backup when the vault file was found damaged.
#[derive(Debug)]
#[non_exhaustive]
pub enum BackupOutcome {
    /// The backup was not looked at: the bytes were given directly ([`crate::inspect`]).
    NotTried,
    /// There is no backup.
    Missing,
    /// The backup did not open either, for this reason.
    Failed(Box<VaultError>),
}

impl fmt::Display for BackupOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTried => Ok(()),
            Self::Missing => f.write_str(", and there is no backup"),
            Self::Failed(error) => match error.as_ref() {
                VaultError::Damaged { damage, .. } => {
                    write!(f, ", and the backup is damaged too ({damage})")
                }
                // The backup's I/O error is not a `source` of `Damaged`: it is said here.
                VaultError::Io { step, source } => {
                    write!(f, ", and {step} failed too ({source})")
                }
                error => write!(f, ", and the backup did not open: {error}"),
            },
        }
    }
}

/// What is wrong with a damaged vault file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Damage {
    /// The vault file is missing while its backup exists.
    Missing,
    /// The file ends before its structure does.
    Truncated,
    /// The file does not start with the vault's magic bytes.
    NotAVault,
    /// The file is larger than [`crate::MAX_FILE_BYTES`].
    TooLarge,
    /// The checksum over the file does not match: bytes changed after it was written.
    ChecksumMismatch,
    /// The structure is invalid; the text names the rule that failed.
    Malformed(&'static str),
    /// The contents failed authentication with the vault key: they were changed on purpose.
    AuthenticationFailed,
    /// The decrypted contents are not valid; the text names the rule that failed.
    InvalidContents(&'static str),
}

impl fmt::Display for Damage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("the file is missing"),
            Self::Truncated => f.write_str("the file is cut short"),
            Self::NotAVault => f.write_str("the file is not a my-cm vault"),
            Self::TooLarge => f.write_str("the file is too large"),
            Self::ChecksumMismatch => f.write_str("its checksum does not match"),
            Self::Malformed(rule) => write!(f, "invalid structure: {rule}"),
            Self::AuthenticationFailed => f.write_str("its contents fail authentication"),
            Self::InvalidContents(rule) => write!(f, "invalid contents: {rule}"),
        }
    }
}

/// An entry the vault refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EntryError {
    /// No entry has that name.
    #[error("no credential has this name")]
    NotFound,
    /// Another entry already has that name.
    #[error("another credential already has this name")]
    DuplicateName,
    /// The name is empty, too long, has space at either end, or a control, direction or
    /// invisible character.
    #[error(
        "a credential name is 1 to 128 characters, without space at either end and without control, direction or invisible characters"
    )]
    InvalidName,
    /// A field is longer than its limit.
    #[error("the {field} is longer than {max} bytes")]
    FieldTooLong {
        /// Which field.
        field: &'static str,
        /// Its limit in bytes.
        max: usize,
    },
    /// A field that may not be empty is empty.
    #[error("the {field} is empty")]
    Empty {
        /// Which field.
        field: &'static str,
    },
    /// A text field has a control character it may not have.
    #[error("the {field} has a control character")]
    ControlCharacter {
        /// Which field.
        field: &'static str,
    },
    /// A text field has a character that changes the direction of the text or draws nothing
    /// (a zero-width space, a byte order mark…), so it could read as something it is not.
    #[error("the {field} has a direction or invisible formatting character")]
    InvisibleCharacter {
        /// Which field.
        field: &'static str,
    },
    /// The vault already holds [`crate::MAX_ENTRIES`] entries.
    #[error("the vault holds the most credentials it can ({max})")]
    TooManyEntries {
        /// The limit.
        max: usize,
    },
    /// The entry already has [`crate::MAX_HOSTS`] approved hosts.
    #[error("the credential has the most approved hosts it can ({max})")]
    TooManyHosts {
        /// The limit.
        max: usize,
    },
}

/// The file system step an [`VaultError::Io`] happened in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IoStep {
    /// Resolving the vault's path.
    ResolvePath,
    /// Creating the vault's folder.
    CreateFolder,
    /// Checking the vault's folder (its owner and permissions).
    CheckFolder,
    /// Listing the vault's folder (for the copies of damaged vault files).
    ListFolder,
    /// Removing a copy of a damaged vault file.
    RemoveDamaged,
    /// Taking the vault's lock file.
    Lock,
    /// Reading the vault file.
    ReadVault,
    /// Reading the backup.
    ReadBackup,
    /// Moving a damaged vault file aside.
    MoveDamaged,
    /// Removing a temporary file left by an interrupted save.
    RemoveStale,
    /// Creating a temporary file.
    CreateTemp,
    /// Writing a temporary file.
    WriteTemp,
    /// Flushing a temporary file to disk.
    SyncTemp,
    /// Renaming the temporary backup over the backup.
    RenameBackup,
    /// Renaming the temporary file over the vault file.
    RenameVault,
    /// Flushing the folder's entries to disk.
    SyncFolder,
}

impl fmt::Display for IoStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ResolvePath => "resolving the vault's path",
            Self::CreateFolder => "creating the vault's folder",
            Self::CheckFolder => "checking the vault's folder",
            Self::ListFolder => "listing the vault's folder",
            Self::RemoveDamaged => "removing a damaged copy of the vault",
            Self::Lock => "locking the vault",
            Self::ReadVault => "reading the vault",
            Self::ReadBackup => "reading the vault's backup",
            Self::MoveDamaged => "moving the damaged vault aside",
            Self::RemoveStale => "removing a leftover temporary file",
            Self::CreateTemp => "creating a temporary file",
            Self::WriteTemp => "writing a temporary file",
            Self::SyncTemp => "flushing a temporary file to disk",
            Self::RenameBackup => "replacing the backup",
            Self::RenameVault => "replacing the vault file",
            Self::SyncFolder => "flushing the vault's folder to disk",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_says_what_happened_to_the_backup() {
        let alone = VaultError::damaged(Damage::Truncated);
        assert_eq!(
            alone.to_string(),
            "the vault file is damaged (the file is cut short)"
        );
        let none = VaultError::Damaged {
            damage: Damage::Truncated,
            backup: BackupOutcome::Missing,
        };
        assert_eq!(
            none.to_string(),
            "the vault file is damaged (the file is cut short), and there is no backup"
        );
        let damaged = VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            backup: BackupOutcome::Failed(Box::new(VaultError::damaged(Damage::NotAVault))),
        };
        assert_eq!(
            damaged.to_string(),
            "the vault file is damaged (its checksum does not match), and the backup is damaged \
             too (the file is not a my-cm vault)"
        );
        let unreadable = VaultError::Damaged {
            damage: Damage::Missing,
            backup: BackupOutcome::Failed(Box::new(VaultError::WrongPassword)),
        };
        assert_eq!(
            unreadable.to_string(),
            "the vault file is damaged (the file is missing), and the backup did not open: the \
             password is wrong"
        );
        let folder = VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            backup: BackupOutcome::Failed(Box::new(VaultError::NotAFile(IoStep::ReadBackup))),
        };
        assert_eq!(
            folder.to_string(),
            "the vault file is damaged (its checksum does not match), and the backup did not \
             open: reading the vault's backup failed: a folder, a link or a device is in the \
             file's place; move it away"
        );
        let denied = VaultError::Damaged {
            damage: Damage::Truncated,
            backup: BackupOutcome::Failed(Box::new(VaultError::Io {
                step: IoStep::ReadBackup,
                source: io::Error::from(io::ErrorKind::PermissionDenied),
            })),
        };
        assert_eq!(
            denied.to_string(),
            "the vault file is damaged (the file is cut short), and reading the vault's backup \
             failed too (permission denied)"
        );
        // An I/O error names its step; the system's error is its source, said once.
        let io = VaultError::Io {
            step: IoStep::RenameVault,
            source: io::Error::from(io::ErrorKind::StorageFull),
        };
        assert_eq!(io.to_string(), "replacing the vault file failed");
        let source = std::error::Error::source(&io).map(ToString::to_string);
        assert_eq!(source.as_deref(), Some("no storage space"));
        let memory = VaultError::NotEnoughMemory {
            needed: 256 << 20,
            available: 100 << 20,
        };
        assert_eq!(
            memory.to_string(),
            "unlocking needs 256 MiB of free memory and 100 MiB is available; close other \
             programs and try again"
        );
    }
}
