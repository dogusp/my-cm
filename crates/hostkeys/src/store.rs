//! The known-hosts store: my-cm's own file, read and written, and the user's and the system's
//! OpenSSH files, read only (ARCHITECTURE section 3). The decision follows OpenSSH 10.6p1's
//! `check_host_key` (`sshconnect.c`) and `check_hostkeys_by_key_or_type` (`hostfile.c`).

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{Mode, OFlags};

use self::lock::{Failure, LOCK_TIMEOUT, Queue, WritersLock};

use crate::address::canonical_host_name;
use crate::cert::{CertificateProblem, DEFAULT_CA_SIGNATURE_ALGORITHMS, check_host_certificate};
use crate::error::KnownHostsError;
use crate::key::{HostCertificate, HostKey, PublicKey};
use crate::known_hosts::{Line, LineProblem, MAX_FILE_SIZE, Marker, lines};
use crate::krl::{MAX_REVOKED_KEYS_FILE, Revocations};
use crate::time::{ADDED_PREFIX, added_at, format_rfc3339};

mod lock;

/// The SSH port; a host on it is written without a port (`put_host_port`).
const DEFAULT_PORT: u16 = 22;
/// The longest host name or alias accepted, in bytes (DNS names are at most 253).
const MAX_HOST_NAME: usize = 1024;
/// At most this many skipped lines are reported per check.
const MAX_REPORTED_SKIPPED: usize = 32;
/// Characters OpenSSH refuses to record in a host name (`check_host_key`), plus the ones that
/// would change the meaning of the field (a comma splits names, `!` negates).
const UNSAVABLE: &[char] = &['@', '?', '*', '#', '[', ']', '|', '\'', '"', '\\', ',', '!'];

/// Where an entry was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// my-cm's own file, which my-cm writes.
    MyCm,
    /// The user's OpenSSH files (`~/.ssh/known_hosts`, `known_hosts2`): read, never written.
    User,
    /// The system's files (`/etc/ssh/ssh_known_hosts`, `ssh_known_hosts2`): read only.
    System,
    /// A `RevokedHostKeys` file (`ssh_config(5)`): a key revocation list, whose entries have
    /// no line (0), or a list of keys. Read only.
    RevokedKeys,
}

/// The place of an entry: file and 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRef {
    /// Which kind of file.
    pub source: Source,
    /// The file.
    pub path: PathBuf,
    /// The line, from 1; 0 for an entry of a key revocation list, which has no lines.
    pub line: usize,
}

/// A line that was skipped while checking, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedLine {
    /// Where.
    pub entry: EntryRef,
    /// Why.
    pub problem: LineProblem,
}

/// A file that exists but could not be read. Only the user's and the system's files end up
/// here; when my-cm's own file cannot be read, nothing is decided at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadFile {
    /// Which kind of file.
    pub source: Source,
    /// The file.
    pub path: PathBuf,
    /// What went wrong, for Show log.
    pub reason: String,
}

/// The host being connected to, as known_hosts names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: String,
    port: u16,
    alias: Option<String>,
}

impl Target {
    /// The host (the resolved `HostName`, before any address lookup) and port.
    ///
    /// The name is normalised as `ssh` does ([`crate::canonical_host_name`]): a name
    /// lower-cased, an address in its canonical text.
    ///
    /// # Errors
    /// [`KnownHostsError::InvalidHostName`] for an empty name, one longer than 1,024 bytes, or
    /// one holding whitespace, control characters or brackets.
    pub fn new(host: &str, port: u16) -> Result<Self, KnownHostsError> {
        Ok(Self {
            host: normalise(host)?,
            port,
            alias: None,
        })
    }

    /// Sets `HostKeyAlias`: the name keys are looked up and saved under instead of the host
    /// and port, and the name a certificate must list.
    ///
    /// # Errors
    /// As [`Target::new`].
    pub fn with_alias(mut self, alias: &str) -> Result<Self, KnownHostsError> {
        self.alias = Some(normalise(alias)?);
        Ok(self)
    }

    /// The name looked up and written: the alias, or `host`, or `[host]:port` when the port is
    /// not 22 (`get_hostfile_hostname_ipaddr`, `put_host_port`).
    #[must_use]
    pub fn lookup_name(&self) -> String {
        match &self.alias {
            Some(alias) => alias.clone(),
            None if self.port == DEFAULT_PORT || self.port == 0 => self.host.clone(),
            None => format!("[{}]:{}", self.host, self.port),
        }
    }

    /// For a port other than 22 without an alias, the bare host name, which OpenSSH also
    /// accepts a key under ("checking without port identifier").
    fn portless_name(&self) -> Option<String> {
        (self.alias.is_none() && self.port != DEFAULT_PORT && self.port != 0)
            .then(|| self.host.clone())
    }

    /// The name a host certificate must list.
    fn certificate_name(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.host)
    }

    /// The name written when the key is saved, refused when OpenSSH would refuse it.
    fn savable_name(&self) -> Result<String, KnownHostsError> {
        let bare = self.alias.as_deref().unwrap_or(&self.host);
        if bare.contains(UNSAVABLE) {
            return Err(KnownHostsError::UnsavableHostName);
        }
        Ok(self.lookup_name())
    }
}

fn normalise(name: &str) -> Result<String, KnownHostsError> {
    // Brackets belong to the `[host]:port` form this crate writes; a name holding them would
    // look up another host's entries.
    if name.is_empty()
        || name.len() > MAX_HOST_NAME
        || name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '[' || c == ']')
    {
        return Err(KnownHostsError::InvalidHostName);
    }
    Ok(canonical_host_name(name))
}

/// How a key was found trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedBy {
    /// The key itself is saved for the host.
    Key(EntryRef),
    /// It is a host certificate signed by a CA trusted for the host (`@cert-authority`), valid
    /// now and naming the host.
    CertificateAuthority(EntryRef),
}

/// What is revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedKey {
    /// The host key itself.
    HostKey,
    /// The CA that signed the host's certificate.
    CertificateAuthority,
}

/// A key saved for a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedKey {
    /// The key.
    pub key: PublicKey,
    /// Where it is saved.
    pub entry: EntryRef,
    /// When my-cm saved it (seconds since the Unix epoch), for keys my-cm wrote.
    pub added: Option<u64>,
}

/// The decision about an offered host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Trusted: connect.
    Known(TrustedBy),
    /// Nothing is saved for this host: ask the user, showing the fingerprint
    /// (`host-key-new` screen).
    Unknown,
    /// Keys are saved for this host and the offered one is none of them: stop, and replace
    /// only after the user typed the host's name (`host-key-changed` screen). A key of another
    /// type counts as changed, as in OpenSSH 10.6.
    Changed {
        /// The keys saved for this name.
        saved: Vec<SavedKey>,
    },
    /// The key or its CA is marked `@revoked`: stop; nothing in my-cm overrides this.
    Revoked {
        /// Which key.
        what: RevokedKey,
        /// The revocation line.
        entry: EntryRef,
    },
}

/// What happened to a certificate the server offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateOutcome {
    /// It was accepted ([`TrustedBy::CertificateAuthority`]).
    Accepted,
    /// No CA trusted for this host signed it; its plain key was checked instead.
    NoTrustedAuthority,
    /// A trusted CA signed it, but it is not valid for this host now; its plain key was
    /// checked instead, as OpenSSH does.
    Invalid(CertificateProblem),
}

/// The result of [`Snapshot::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The decision.
    pub verdict: Verdict,
    /// For a certificate, what became of it; `None` when a plain key was offered, and when the
    /// certificate's key or CA is revoked (the verdict says which).
    pub certificate: Option<CertificateOutcome>,
    /// Lines skipped in the files read (at most 32).
    pub skipped: Vec<SkippedLine>,
    /// Files that could not be read: when the verdict is [`Verdict::Unknown`], the key may be
    /// saved there, and the interface should say so.
    pub unread: Vec<UnreadFile>,
}

/// The known-hosts files.
#[derive(Debug, Clone)]
pub struct KnownHosts {
    own: PathBuf,
    user: Vec<PathBuf>,
    system: Vec<PathBuf>,
    revoked: Vec<PathBuf>,
}

impl KnownHosts {
    /// my-cm's own file (written), and the user's and the system's files (read only), in the
    /// order they are read.
    #[must_use]
    pub fn new(own: PathBuf, user: Vec<PathBuf>, system: Vec<PathBuf>) -> Self {
        Self {
            own,
            user,
            system,
            revoked: Vec::new(),
        }
    }

    /// Adds `RevokedHostKeys` files (`ssh_config(5)`): key revocation lists or key lists. As
    /// in OpenSSH, a file named here that cannot be read or is not valid stops every check
    /// ([`KnownHostsError::RevokedKeysFile`]), a missing one included.
    #[must_use]
    pub fn with_revoked_host_keys(mut self, files: Vec<PathBuf>) -> Self {
        self.revoked = files;
        self
    }

    /// The standard places (ARCHITECTURE section 3): `<data_home>/my-cm/known_hosts`,
    /// `<home>/.ssh/known_hosts` and `known_hosts2`, `/etc/ssh/ssh_known_hosts` and
    /// `ssh_known_hosts2` (OpenSSH's `UserKnownHostsFile` and `GlobalKnownHostsFile` defaults).
    #[must_use]
    pub fn standard(data_home: &Path, home: &Path) -> Self {
        let ssh = home.join(".ssh");
        Self::new(
            data_home.join("my-cm").join("known_hosts"),
            vec![ssh.join("known_hosts"), ssh.join("known_hosts2")],
            vec![
                PathBuf::from("/etc/ssh/ssh_known_hosts"),
                PathBuf::from("/etc/ssh/ssh_known_hosts2"),
            ],
        )
    }

    /// my-cm's own file.
    #[must_use]
    pub fn own_path(&self) -> &Path {
        &self.own
    }

    /// Reads every file now. A missing known_hosts file has no entries.
    ///
    /// # Errors
    /// When my-cm's own file exists but cannot be read or is too large, or is a symbolic link
    /// to nothing: deciding without it could show a changed key as new. When a revoked-keys
    /// file cannot be used ([`KnownHosts::with_revoked_host_keys`]). The other files'
    /// problems are reported in the snapshot instead ([`Check::unread`]), as OpenSSH skips
    /// known_hosts files it cannot open.
    pub fn snapshot(&self) -> Result<Snapshot, KnownHostsError> {
        let mut snapshot = Snapshot::default();
        let own = own_target(&self.own)?;
        if let Some(contents) = read_bounded(&own, MAX_FILE_SIZE)? {
            snapshot.files.push(File_ {
                source: Source::MyCm,
                path: self.own.clone(),
                contents,
            });
        }
        let others = self
            .user
            .iter()
            .map(|path| (Source::User, path))
            .chain(self.system.iter().map(|path| (Source::System, path)));
        for (source, path) in others {
            match read_bounded(path, MAX_FILE_SIZE) {
                Ok(Some(contents)) => snapshot.files.push(File_ {
                    source,
                    path: path.clone(),
                    contents,
                }),
                Ok(None) => {}
                Err(error) => snapshot.unread.push(UnreadFile {
                    source,
                    path: path.clone(),
                    reason: error_reason(&error),
                }),
            }
        }
        for path in &self.revoked {
            let unusable = |reason: String| KnownHostsError::RevokedKeysFile {
                path: path.clone(),
                reason,
            };
            let contents = match read_bounded(path, MAX_REVOKED_KEYS_FILE) {
                Ok(Some(contents)) => contents,
                Ok(None) => return Err(unusable("it does not exist".to_owned())),
                Err(error) => return Err(unusable(error_reason(&error))),
            };
            snapshot = snapshot.with_revoked_keys(path.clone(), contents)?;
        }
        Ok(snapshot)
    }

    /// Reads the files and checks `offered` for `target` at `now`
    /// ([`Snapshot::check`]).
    ///
    /// # Errors
    /// As [`KnownHosts::snapshot`].
    pub fn check(
        &self,
        target: &Target,
        offered: &HostKey,
        now: SystemTime,
    ) -> Result<Check, KnownHostsError> {
        Ok(self.snapshot()?.check(target, offered, now))
    }

    /// "Trust and connect": saves `key` for the target in my-cm's own file, with the time, in
    /// OpenSSH's format with the name in clear (`HashKnownHosts no`, OpenSSH's and Fedora's
    /// default; the connections in my-cm's sources name the same hosts in clear, so hashing
    /// would hide nothing and would stop the user from reviewing the file).
    ///
    /// The decision is taken again on the files as they are now, under the writers' lock: a
    /// key already trusted changes nothing; a key that is still unknown is saved; if another
    /// key was saved for the host in the meantime, or the key is revoked, nothing is written.
    /// Only [`KnownHosts::replace`] supersedes a saved key.
    ///
    /// # Errors
    /// [`KnownHostsError::KeyChangedMeanwhile`] and [`KnownHostsError::KeyRevoked`] as above;
    /// [`KnownHostsError::UnsavableHostName`] for names OpenSSH would not record (the key can
    /// still be trusted once); [`KnownHostsError::Busy`] when another writer holds the lock
    /// too long; read or write failures. On failure the file is unchanged.
    pub fn trust(
        &self,
        target: &Target,
        key: &PublicKey,
        now: SystemTime,
    ) -> Result<(), KnownHostsError> {
        let name = target.savable_name()?;
        self.locked(|own| {
            let offered = HostKey::Plain(key.clone());
            match self.snapshot()?.check(target, &offered, now).verdict {
                Verdict::Known(_) => Ok(()),
                Verdict::Changed { .. } => Err(KnownHostsError::KeyChangedMeanwhile),
                Verdict::Revoked { .. } => Err(KnownHostsError::KeyRevoked),
                Verdict::Unknown => {
                    let mut updated = read_bounded(own, MAX_FILE_SIZE)?.unwrap_or_default();
                    append_line(&mut updated, &name, key, now)?;
                    write_own(own, &updated)
                }
            }
        })
    }

    /// "Replace key and connect": removes the keys my-cm's own file holds for the target and
    /// saves `key` instead, in one atomic write under the writers' lock. Keys in the user's or
    /// the system's files are not touched (they are never written); the new key wins over
    /// them, since a matching key anywhere makes the host known. Returns how many lines were
    /// removed.
    ///
    /// # Errors
    /// [`KnownHostsError::KeyRevoked`] when the key is revoked for the host (saving it would
    /// change nothing); otherwise as [`KnownHosts::trust`].
    pub fn replace(
        &self,
        target: &Target,
        key: &PublicKey,
        now: SystemTime,
    ) -> Result<usize, KnownHostsError> {
        let name = target.savable_name()?;
        self.locked(|own| {
            let offered = HostKey::Plain(key.clone());
            if matches!(
                self.snapshot()?.check(target, &offered, now).verdict,
                Verdict::Revoked { .. }
            ) {
                return Err(KnownHostsError::KeyRevoked);
            }
            let contents = read_bounded(own, MAX_FILE_SIZE)?.unwrap_or_default();
            let (mut kept, removed) = without_entries_for(&contents, &name);
            append_line(&mut kept, &name, key, now)?;
            write_own(own, &kept)?;
            Ok(removed)
        })
    }

    /// "Forget": removes the keys my-cm's own file holds for the target, like
    /// `ssh-keygen -R` (lines that match the name, `@cert-authority` and `@revoked` lines
    /// kept). Returns how many lines were removed; nothing is written when none matched.
    ///
    /// # Errors
    /// [`KnownHostsError::Busy`], and read or write failures; on failure the file is
    /// unchanged.
    pub fn forget(&self, target: &Target) -> Result<usize, KnownHostsError> {
        let name = target.lookup_name();
        self.locked(|own| {
            let Some(contents) = read_bounded(own, MAX_FILE_SIZE)? else {
                return Ok(0);
            };
            let (kept, removed) = without_entries_for(&contents, &name);
            if removed > 0 {
                write_own(own, &kept)?;
            }
            Ok(removed)
        })
    }

    /// Runs a read-modify-write of my-cm's own file (given its resolved path) while holding
    /// the writers' lock ([`lock`]): a fair turn among the threads of this process and `flock`
    /// on two files beside it for other processes, all within one deadline of
    /// [`LOCK_TIMEOUT`]. Temporary files a crashed writer left behind are removed first.
    ///
    /// One queue serves every [`KnownHosts`] in the process, whatever file it names (the app
    /// has one store): writers of two different files wait for each other too, which costs
    /// nothing in practice and keeps the NFS rule simple (one thread at a time holds lock
    /// files open).
    fn locked<T>(
        &self,
        action: impl FnOnce(&Path) -> Result<T, KnownHostsError>,
    ) -> Result<T, KnownHostsError> {
        static WRITERS: Queue = Queue::new();
        let deadline = Instant::now() + LOCK_TIMEOUT;
        let own = own_target(&self.own)?;
        let write_error = |source| KnownHostsError::Write {
            path: own.clone(),
            source,
        };
        let dir = parent_dir(&own);
        create_private_dir(dir).map_err(write_error)?;
        let gate = dir.join(sibling_name(&own, ".gate").map_err(write_error)?);
        let lock = dir.join(sibling_name(&own, ".lock").map_err(write_error)?);
        let held = match WritersLock::acquire(&WRITERS, &gate, &lock, deadline) {
            Ok(held) => held,
            Err(Failure::Busy) => return Err(KnownHostsError::Busy),
            Err(Failure::Io(error)) => return Err(write_error(error)),
        };
        remove_leftover_temporary_files(&own).map_err(write_error)?;
        let result = action(&own);
        // Released after the action, the file closed before the turn passes on.
        drop(held);
        result
    }
}

fn write_own(own: &Path, contents: &[u8]) -> Result<(), KnownHostsError> {
    write_atomically(own, contents).map_err(|source| KnownHostsError::Write {
        path: own.to_path_buf(),
        source,
    })
}

/// The file my-cm's own known_hosts really is: the path itself, or, when it is a symbolic
/// link (a user's dotfiles), the file it points to, so the link is kept when the file is
/// replaced. A link to nothing is an error, never "no keys saved".
fn own_target(own: &Path) -> Result<PathBuf, KnownHostsError> {
    let read_error = |source| KnownHostsError::Read {
        path: own.to_path_buf(),
        source,
    };
    match fs::symlink_metadata(own) {
        Ok(metadata) if metadata.file_type().is_symlink() => match fs::canonicalize(own) {
            Ok(target) => Ok(target),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(read_error(
                io::Error::new(io::ErrorKind::NotFound, "a symbolic link to nothing"),
            )),
            Err(error) => Err(read_error(error)),
        },
        Ok(_) => Ok(own.to_path_buf()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(own.to_path_buf()),
        Err(error) => Err(read_error(error)),
    }
}

/// The file contents read at one moment; every decision for one connection is taken on the
/// same snapshot.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    files: Vec<File_>,
    unread: Vec<UnreadFile>,
    revocations: Vec<(PathBuf, Revocations)>,
}

#[derive(Debug, Clone)]
struct File_ {
    source: Source,
    path: PathBuf,
    contents: Vec<u8>,
}

/// An entry that names the host, decoded.
#[derive(Debug, Clone)]
struct Found {
    marker: Option<Marker>,
    key: PublicKey,
    comment: String,
    entry: EntryRef,
}

/// `HostStatus` of `hostfile.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// `HOST_OK`, with the index of the matching entry.
    Ok(usize),
    /// `HOST_NEW`.
    New,
    /// `HOST_CHANGED`.
    Changed,
    /// `HOST_REVOKED`, with the revocation entry and which key it names.
    Revoked(usize, RevokedKey),
}

impl Snapshot {
    /// A snapshot of known_hosts files already in memory: `(source, path, contents)`.
    /// Contents larger than [`MAX_FILE_SIZE`] are reported as unreadable, except my-cm's own
    /// file's, which fail: deciding without it could show a changed key as new.
    ///
    /// # Errors
    /// [`KnownHostsError::FileTooLarge`] for my-cm's own file;
    /// [`KnownHostsError::RevokedKeysFile`] for a [`Source::RevokedKeys`] file (use
    /// [`Snapshot::with_revoked_keys`] for those).
    pub fn from_contents(files: Vec<(Source, PathBuf, Vec<u8>)>) -> Result<Self, KnownHostsError> {
        let mut snapshot = Self::default();
        for (source, path, contents) in files {
            if source == Source::RevokedKeys {
                return Err(KnownHostsError::RevokedKeysFile {
                    path,
                    reason: "given as a known_hosts file".to_owned(),
                });
            }
            if u64::try_from(contents.len()).map_or(true, |len| len > MAX_FILE_SIZE) {
                if source == Source::MyCm {
                    return Err(KnownHostsError::FileTooLarge {
                        path,
                        max: MAX_FILE_SIZE,
                    });
                }
                snapshot.unread.push(UnreadFile {
                    source,
                    path,
                    reason: format!("larger than {MAX_FILE_SIZE} bytes"),
                });
            } else {
                snapshot.files.push(File_ {
                    source,
                    path,
                    contents,
                });
            }
        }
        Ok(snapshot)
    }

    /// Adds a `RevokedHostKeys` file already in memory: a key revocation list
    /// (`PROTOCOL.krl`) or a list of public keys. Checks then refuse every key it revokes,
    /// before anything else (`verify_host_key` in `sshconnect.c`).
    ///
    /// # Errors
    /// [`KnownHostsError::RevokedKeysFile`] when it is larger than
    /// [`MAX_REVOKED_KEYS_FILE`] or not valid. Nothing may be accepted then.
    pub fn with_revoked_keys(
        mut self,
        path: PathBuf,
        contents: Vec<u8>,
    ) -> Result<Self, KnownHostsError> {
        if u64::try_from(contents.len()).map_or(true, |len| len > MAX_REVOKED_KEYS_FILE) {
            return Err(KnownHostsError::RevokedKeysFile {
                path,
                reason: format!("larger than {MAX_REVOKED_KEYS_FILE} bytes"),
            });
        }
        match Revocations::parse(contents) {
            Ok(revocations) => {
                self.revocations.push((path, revocations));
                Ok(self)
            }
            Err(problem) => Err(KnownHostsError::RevokedKeysFile {
                path,
                reason: problem.describe().to_owned(),
            }),
        }
    }

    /// The files that could not be read.
    #[must_use]
    pub fn unread(&self) -> &[UnreadFile] {
        &self.unread
    }

    /// Decides about `offered` for `target` at `now`, accepting CA signatures with OpenSSH's
    /// default algorithms ([`DEFAULT_CA_SIGNATURE_ALGORITHMS`]).
    #[must_use]
    pub fn check(&self, target: &Target, offered: &HostKey, now: SystemTime) -> Check {
        self.check_with(target, offered, now, DEFAULT_CA_SIGNATURE_ALGORITHMS)
    }

    /// As [`Snapshot::check`], with the CA signature algorithms allowed given as an OpenSSH
    /// pattern list (`CASignatureAlgorithms`).
    ///
    /// The order is OpenSSH's: a certificate is checked against `@cert-authority` lines first
    /// (revocation of the certified key or of the CA wins over everything); a certificate that
    /// no trusted CA signed, or that is not valid for the host now, is then checked as its
    /// plain key. For a port other than 22 without an alias, a key saved under the bare host
    /// name is accepted too. One difference from OpenSSH, on the safe side: a revocation found
    /// under the bare host name also stops the connection (OpenSSH would ask instead).
    #[must_use]
    pub fn check_with(
        &self,
        target: &Target,
        offered: &HostKey,
        now: SystemTime,
        allowed_ca_signatures: &str,
    ) -> Check {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        for (path, revocations) in &self.revocations {
            if let Some((what, line)) = revocations.check(offered) {
                return self.finish(
                    Verdict::Revoked {
                        what,
                        entry: EntryRef {
                            source: Source::RevokedKeys,
                            path: path.clone(),
                            line,
                        },
                    },
                    None,
                    Vec::new(),
                );
            }
        }
        let mut skipped = Vec::new();
        let primary_name = target.lookup_name();
        let primary = self.collect(&primary_name, &mut skipped);
        let portless = target
            .portless_name()
            .map(|name| self.collect(&name, &mut skipped));
        let names: Vec<&[Found]> = std::iter::once(primary.as_slice())
            .chain(portless.as_deref())
            .collect();

        let mut certificate_outcome = None;
        if let HostKey::Certificate(certificate) = offered {
            let mut outcome = CertificateOutcome::NoTrustedAuthority;
            for found in &names {
                match status_of_certificate(found, certificate) {
                    Status::Revoked(index, what) => {
                        return self.finish(
                            Verdict::Revoked {
                                what,
                                entry: found[index].entry.clone(),
                            },
                            None,
                            skipped,
                        );
                    }
                    Status::Ok(index) => {
                        match check_host_certificate(
                            certificate,
                            target.certificate_name(),
                            now,
                            allowed_ca_signatures,
                        ) {
                            Ok(()) => {
                                return self.finish(
                                    Verdict::Known(TrustedBy::CertificateAuthority(
                                        found[index].entry.clone(),
                                    )),
                                    Some(CertificateOutcome::Accepted),
                                    skipped,
                                );
                            }
                            Err(problem) => {
                                outcome = CertificateOutcome::Invalid(problem);
                                break;
                            }
                        }
                    }
                    Status::New | Status::Changed => {}
                }
            }
            certificate_outcome = Some(outcome);
        }

        let key = offered.public_key();
        let verdict = match status_of_key(&primary, key) {
            Status::Ok(index) => Verdict::Known(TrustedBy::Key(primary[index].entry.clone())),
            Status::Revoked(index, what) => Verdict::Revoked {
                what,
                entry: primary[index].entry.clone(),
            },
            Status::Changed => Verdict::Changed {
                saved: saved_keys(&primary),
            },
            Status::New => match portless
                .as_deref()
                .map(|found| (found, status_of_key(found, key)))
            {
                Some((found, Status::Ok(index))) => {
                    Verdict::Known(TrustedBy::Key(found[index].entry.clone()))
                }
                Some((found, Status::Revoked(index, what))) => Verdict::Revoked {
                    what,
                    entry: found[index].entry.clone(),
                },
                _ => Verdict::Unknown,
            },
        };
        self.finish(verdict, certificate_outcome, skipped)
    }

    fn finish(
        &self,
        verdict: Verdict,
        certificate: Option<CertificateOutcome>,
        skipped: Vec<SkippedLine>,
    ) -> Check {
        Check {
            verdict,
            certificate,
            skipped,
            unread: self.unread.clone(),
        }
    }

    /// The keys saved for the target (for the connection editor's "saved host key" and its
    /// Forget), from every file, without `@cert-authority` and `@revoked` lines.
    #[must_use]
    pub fn saved_keys(&self, target: &Target) -> Vec<SavedKey> {
        let mut skipped = Vec::new();
        saved_keys(&self.collect(&target.lookup_name(), &mut skipped))
    }

    /// Puts first the host key algorithms of `configured` (in their order) whose key type is
    /// saved for the target, and every certificate algorithm when a CA is trusted for it, so
    /// the server is asked for a key that can be verified: OpenSSH's `order_hostkeyalgs`
    /// (`sshconnect2.c`). When the first algorithm's type is already saved, `configured` is
    /// returned as it is.
    #[must_use]
    pub fn order_host_key_algorithms(&self, target: &Target, configured: &[String]) -> Vec<String> {
        let mut skipped = Vec::new();
        let found = self.collect(&target.lookup_name(), &mut skipped);
        let has_ca = found
            .iter()
            .any(|f| f.marker == Some(Marker::CertAuthority));
        // `lookup_key_in_hostkeys_by_type`: the first saved key of that type, unless it is
        // revoked.
        let known_type = |kind: KeyKind| {
            found
                .iter()
                .find(|f| f.marker.is_none() && KeyKind::of(&f.key) == kind)
                .is_some_and(|f| revoked(&found, &f.key, None).is_none())
        };
        if let Some(best) = configured.first().and_then(|name| algorithm_kind(name))
            && known_type(best.0)
        {
            return configured.to_vec();
        }
        let (mut first, mut last) = (Vec::new(), Vec::new());
        for name in configured {
            let preferred = match algorithm_kind(name) {
                Some((_, true)) if has_ca => true,
                Some((kind, _)) => known_type(kind),
                None => false,
            };
            if preferred {
                first.push(name.clone());
            } else {
                last.push(name.clone());
            }
        }
        first.extend(last);
        first
    }

    /// The entries naming `name`, decoded, in file order; damaged lines go to `skipped`.
    fn collect(&self, name: &str, skipped: &mut Vec<SkippedLine>) -> Vec<Found> {
        let mut found = Vec::new();
        for file in &self.files {
            let place = |line| EntryRef {
                source: file.source,
                path: file.path.clone(),
                line,
            };
            let mut skip = |line, problem| {
                let entry = place(line);
                if skipped.len() < MAX_REPORTED_SKIPPED
                    && !skipped.iter().any(|s: &SkippedLine| s.entry == entry)
                {
                    skipped.push(SkippedLine { entry, problem });
                }
            };
            for (number, line) in lines(&file.contents) {
                let entry = match line {
                    Line::Comment => continue,
                    Line::Skipped(problem) => {
                        skip(number, problem);
                        continue;
                    }
                    Line::Entry(entry) => entry,
                };
                match entry.matches(name) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(problem) => {
                        skip(number, problem);
                        continue;
                    }
                }
                match entry.key() {
                    Ok(key) => found.push(Found {
                        marker: entry.marker(),
                        key,
                        comment: entry.comment(),
                        entry: place(number),
                    }),
                    Err(problem) => skip(number, problem),
                }
            }
        }
        found
    }
}

/// `check_hostkeys_by_key_or_type` for a plain key.
fn status_of_key(found: &[Found], key: &PublicKey) -> Status {
    let mut status = Status::New;
    for (index, f) in found.iter().enumerate() {
        if f.marker.is_some() {
            continue;
        }
        if &f.key == key {
            status = Status::Ok(index);
            break;
        }
        status = Status::Changed;
    }
    revoked(found, key, None).unwrap_or(status)
}

/// `check_hostkeys_by_key_or_type` for a certificate: a matching `@cert-authority` line.
fn status_of_certificate(found: &[Found], certificate: &HostCertificate) -> Status {
    let status = found
        .iter()
        .position(|f| f.marker == Some(Marker::CertAuthority) && &f.key == certificate.ca())
        .map_or(Status::New, Status::Ok);
    revoked(found, certificate.key(), Some(certificate.ca())).unwrap_or(status)
}

/// `check_key_not_revoked`: the key, or for a certificate its CA, on a `@revoked` line.
fn revoked(found: &[Found], key: &PublicKey, ca: Option<&PublicKey>) -> Option<Status> {
    found.iter().enumerate().find_map(|(index, f)| {
        if f.marker != Some(Marker::Revoked) {
            None
        } else if &f.key == key {
            Some(Status::Revoked(index, RevokedKey::HostKey))
        } else if ca == Some(&f.key) {
            Some(Status::Revoked(index, RevokedKey::CertificateAuthority))
        } else {
            None
        }
    })
}

fn saved_keys(found: &[Found]) -> Vec<SavedKey> {
    found
        .iter()
        .filter(|f| f.marker.is_none())
        .map(|f| SavedKey {
            key: f.key.clone(),
            entry: f.entry.clone(),
            added: added_at(&f.comment),
        })
        .collect()
}

/// A key's type as host key algorithm names group them (`sshkey_type_plain` plus the ECDSA
/// curve).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Ed25519,
    Ecdsa(u16),
    Rsa,
    SkEd25519,
    SkEcdsa,
    MlDsa44Ed25519,
    Other,
}

impl KeyKind {
    fn of(key: &PublicKey) -> Self {
        match (key.key_type(), key.bits()) {
            ("ED25519", _) => Self::Ed25519,
            ("ECDSA", bits) => Self::Ecdsa(u16::try_from(bits).unwrap_or(0)),
            ("RSA", _) => Self::Rsa,
            ("ED25519-SK", _) => Self::SkEd25519,
            ("ECDSA-SK", _) => Self::SkEcdsa,
            ("MLDSA44-ED25519", _) => Self::MlDsa44Ed25519,
            _ => Self::Other,
        }
    }
}

/// The key type a host key algorithm name stands for, and whether it is a certificate
/// algorithm (`sshkey_type_from_name`).
fn algorithm_kind(name: &str) -> Option<(KeyKind, bool)> {
    const CERT: &str = "-cert-v01@openssh.com";
    let (plain, is_cert) = match name.strip_suffix(CERT) {
        Some(plain) => (plain, true),
        None => match name.strip_suffix("-cert") {
            Some(plain) if plain == "ssh-mldsa44-ed25519" => (plain, true),
            _ => (name, false),
        },
    };
    let kind = match plain {
        "ssh-ed25519" => KeyKind::Ed25519,
        "ecdsa-sha2-nistp256" => KeyKind::Ecdsa(256),
        "ecdsa-sha2-nistp384" => KeyKind::Ecdsa(384),
        "ecdsa-sha2-nistp521" => KeyKind::Ecdsa(521),
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => KeyKind::Rsa,
        "sk-ssh-ed25519@openssh.com" | "sk-ssh-ed25519" => KeyKind::SkEd25519,
        "sk-ecdsa-sha2-nistp256@openssh.com"
        | "sk-ecdsa-sha2-nistp256"
        | "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
        | "webauthn-sk-ecdsa-sha2-nistp256" => KeyKind::SkEcdsa,
        "ssh-mldsa44-ed25519" => KeyKind::MlDsa44Ed25519,
        _ => return None,
    };
    Some((kind, is_cert))
}

/// Removes the entry lines (no marker) that name `name`; returns the rest and the count.
fn without_entries_for(contents: &[u8], name: &str) -> (Vec<u8>, usize) {
    let mut kept = Vec::with_capacity(contents.len());
    let mut removed = 0;
    let mut rest = contents;
    for (_, line) in lines(contents) {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let raw = &rest[..end];
        rest = &rest[end..];
        let remove = matches!(
            line,
            Line::Entry(entry) if entry.marker().is_none() && entry.matches(name) == Ok(true)
        );
        if remove {
            removed += 1;
        } else {
            kept.extend_from_slice(raw);
        }
    }
    (kept, removed)
}

fn append_line(
    contents: &mut Vec<u8>,
    name: &str,
    key: &PublicKey,
    now: SystemTime,
) -> Result<(), KnownHostsError> {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    if !contents.is_empty() && !contents.ends_with(b"\n") {
        contents.push(b'\n');
    }
    let line = format!(
        "{name} {} {ADDED_PREFIX}{}\n",
        key.to_openssh()?,
        format_rfc3339(seconds)
    );
    contents.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Reads a whole file of at most [`MAX_FILE_SIZE`] bytes; `None` when it does not exist.
fn read_bounded(path: &Path, max: u64) -> Result<Option<Vec<u8>>, KnownHostsError> {
    let read_error = |source| KnownHostsError::Read {
        path: path.to_path_buf(),
        source,
    };
    // Opened without blocking (a FIFO would otherwise wait for a writer), checked on the
    // descriptor itself (no window between a check and the open), then read normally.
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(read_error(io::Error::from(errno))),
    };
    let file = File::from(fd);
    let metadata = file.metadata().map_err(read_error)?;
    if !metadata.is_file() {
        return Err(read_error(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    if metadata.len() > max {
        return Err(KnownHostsError::FileTooLarge {
            path: path.to_path_buf(),
            max,
        });
    }
    rustix::fs::fcntl_setfl(&file, OFlags::empty()).map_err(|errno| read_error(errno.into()))?;
    let mut contents = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut contents)
        .map_err(read_error)?;
    if u64::try_from(contents.len()).map_or(true, |len| len > max) {
        return Err(KnownHostsError::FileTooLarge {
            path: path.to_path_buf(),
            max,
        });
    }
    Ok(Some(contents))
}

fn error_reason(error: &KnownHostsError) -> String {
    match error {
        KnownHostsError::Read { source, .. } => source.to_string(),
        other => other.to_string(),
    }
}

/// Writes `contents` to `path` atomically: a new file with a random name created with
/// `O_EXCL` in the same folder (mode 0600), synced, renamed over the old one, and the folder
/// synced; a crash leaves the old or the new file, and two writers never share a temporary
/// file.
fn write_atomically(path: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = parent_dir(path);
    create_private_dir(dir)?;
    let mut temp = tempfile::Builder::new()
        .prefix(&sibling_name(path, "")?)
        .rand_bytes(TEMPORARY_RANDOM_CHARACTERS)
        .suffix(TEMPORARY_SUFFIX)
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(dir)?;
    temp.write_all(contents)?;
    temp.as_file().sync_all()?;
    // On failure the temporary file is removed when `temp` is dropped.
    temp.persist(path).map_err(|error| error.error)?;
    File::open(dir)?.sync_all()
}

/// How many random characters (`A-Z a-z 0-9`, tempfile's alphabet) a temporary file's name
/// holds between `.<file name>` and [`TEMPORARY_SUFFIX`].
const TEMPORARY_RANDOM_CHARACTERS: usize = 6;
/// The end of a temporary file's name.
const TEMPORARY_SUFFIX: &str = ".tmp";

/// Removes the temporary files a writer that crashed between creating and renaming one left
/// beside `own`, and returns how many. Only names made exactly as [`write_atomically`] makes
/// them (`.<file name>`, six of `A-Z a-z 0-9`, `.tmp`) and only regular files: a symbolic link
/// or a folder of that name is left alone, and nothing is followed. Called under the writers'
/// lock, when no writer can be between creating and renaming one.
fn remove_leftover_temporary_files(own: &Path) -> io::Result<usize> {
    use std::os::unix::ffi::OsStrExt;
    let prefix = sibling_name(own, "")?;
    let prefix = prefix.as_bytes();
    let mut removed = 0;
    for entry in fs::read_dir(parent_dir(own))? {
        let entry = entry?;
        let name = entry.file_name();
        let is_ours = name
            .as_bytes()
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(TEMPORARY_SUFFIX.as_bytes()))
            .is_some_and(|random| {
                random.len() == TEMPORARY_RANDOM_CHARACTERS
                    && random.iter().all(u8::is_ascii_alphanumeric)
            });
        // `file_type` does not follow a symbolic link.
        if !is_ours || !entry.file_type()?.is_file() {
            continue;
        }
        match fs::remove_file(entry.path()) {
            Ok(()) => removed += 1,
            // Gone already: what was wanted.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(removed)
}

/// The folder of a file (`.` for a bare name).
fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Creates the folder (and its parents) private to the user, if missing.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// `.<file name><suffix>`: a hidden name beside the file.
fn sibling_name(path: &Path, suffix: &str) -> io::Result<std::ffi::OsString> {
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let mut name = std::ffi::OsString::from(".");
    name.push(file_name);
    name.push(suffix);
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test keys generated with `ssh-keygen` for these tests only.
    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";
    const EC: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPjRpiOKr8vQ48yH970TEqTJs4sJ6LgdW3OVTuLE/OCdwVIwG7oyMxYZHuaXMpdsssPdfdFV4p3QBio2GgNOQ68=";

    fn offered(line: &str) -> HostKey {
        HostKey::from_wire(&PublicKey::from_openssh(line).unwrap().to_wire().unwrap()).unwrap()
    }

    fn snapshot(files: &[(Source, &str)]) -> Snapshot {
        Snapshot::from_contents(
            files
                .iter()
                .enumerate()
                .map(|(i, (source, text))| {
                    (
                        *source,
                        PathBuf::from(format!("f{i}")),
                        text.as_bytes().to_vec(),
                    )
                })
                .collect(),
        )
        .unwrap()
    }

    fn verdict(files: &[(Source, &str)], host: &str, port: u16, key: &str) -> Verdict {
        let target = Target::new(host, port).unwrap();
        snapshot(files)
            .check(&target, &offered(key), SystemTime::now())
            .verdict
    }

    #[test]
    fn known_unknown_and_changed() {
        let text = format!("a.example.org {ED}\n");
        let files = [(Source::MyCm, text.as_str())];
        assert!(matches!(
            verdict(&files, "A.Example.ORG", 22, ED),
            Verdict::Known(TrustedBy::Key(ref e)) if e.line == 1 && e.source == Source::MyCm
        ));
        assert_eq!(verdict(&files, "b.example.org", 22, ED), Verdict::Unknown);
        // A key of another type counts as changed (OpenSSH 10.6, and the DESIGN screen).
        match verdict(&files, "a.example.org", 22, EC) {
            Verdict::Changed { saved } => {
                assert_eq!(saved.len(), 1);
                assert_eq!(saved[0].key.key_type(), "ED25519");
                assert_eq!(saved[0].added, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_match_in_any_file_wins_and_changed_lists_every_saved_key() {
        let mine = format!("a.example.org {EC}\n");
        let theirs = format!("# x\na.example.org {ED} my-cm-added:2026-12-02T09:32:44Z\n");
        let files = [
            (Source::MyCm, mine.as_str()),
            (Source::User, theirs.as_str()),
        ];
        assert!(matches!(
            verdict(&files, "a.example.org", 22, ED),
            Verdict::Known(TrustedBy::Key(ref e)) if e.source == Source::User && e.line == 2
        ));
        let other_ed =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJY26AsHCMVL7VfLEUJcEDqZF/7x0ul9/KiPLKntKczS";
        let files_without_match = [
            (Source::User, theirs.as_str()),
            (Source::System, mine.as_str()),
        ];
        match verdict(&files_without_match, "a.example.org", 22, other_ed) {
            Verdict::Changed { saved } => {
                assert_eq!(saved.len(), 2);
                assert_eq!(saved[0].added, Some(1_796_203_964));
                assert_eq!(saved[1].entry.source, Source::System);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn revocation_wins_over_a_match() {
        let text = format!("a.example.org {ED}\n@revoked *.example.org {ED}\n");
        let files = [(Source::System, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 22, ED),
            Verdict::Revoked { what: RevokedKey::HostKey, ref entry } if entry.line == 2
        ));
        // The revocation applies to names its pattern matches only.
        let text = format!("a.example.org {ED}\n@revoked *.example.net {ED}\n");
        let files = [(Source::System, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 22, ED),
            Verdict::Known(_)
        ));
    }

    #[test]
    fn certificate_authority_lines_never_trust_plain_keys() {
        let text = format!("@cert-authority * {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert_eq!(verdict(&files, "a.example.org", 22, ED), Verdict::Unknown);
        let target = Target::new("a.example.org", 22).unwrap();
        assert!(snapshot(&files).saved_keys(&target).is_empty());
    }

    #[test]
    fn a_port_falls_back_to_the_bare_name() {
        let text = format!("a.example.org {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 2222, ED),
            Verdict::Known(_)
        ));
        // Only a match counts there: a different key under the bare name is not "changed".
        assert_eq!(verdict(&files, "a.example.org", 2222, EC), Verdict::Unknown);
        // A key saved with the port takes precedence.
        let text = format!("[a.example.org]:2222 {EC}\na.example.org {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 2222, ED),
            Verdict::Changed { .. }
        ));
        // Revoked under the bare name stops the connection (stricter than OpenSSH).
        let text = format!("@revoked a.example.org {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 2222, ED),
            Verdict::Revoked { .. }
        ));
        // With an alias there is no fallback.
        let text = format!("a.example.org {ED}\n");
        let snapshot = snapshot(&[(Source::User, text.as_str())]);
        let target = Target::new("a.example.org", 2222)
            .unwrap()
            .with_alias("other")
            .unwrap();
        assert_eq!(
            snapshot
                .check(&target, &offered(ED), SystemTime::now())
                .verdict,
            Verdict::Unknown
        );
    }

    #[test]
    fn names_are_normalised() {
        assert_eq!(
            Target::new("A.Example.ORG", 22).unwrap().lookup_name(),
            "a.example.org"
        );
        assert_eq!(
            Target::new("2001:DB8::0001", 2200).unwrap().lookup_name(),
            "[2001:db8::1]:2200"
        );
        assert_eq!(
            Target::new("192.0.2.1", 22).unwrap().lookup_name(),
            "192.0.2.1"
        );
        assert_eq!(
            Target::new("h", 2222)
                .unwrap()
                .with_alias("Alias")
                .unwrap()
                .lookup_name(),
            "alias"
        );
        assert!(Target::new(&"a".repeat(1025), 22).is_err());
        assert!(Target::new("a\u{7f}", 22).is_err());
    }

    #[test]
    fn damaged_lines_are_reported_and_skipped() {
        let text = format!(
            "garbage\na.example.org ssh-ed25519 AAAA\n|1|bad|bad {ED}\na.example.org {ED}\n"
        );
        let snapshot = snapshot(&[(Source::User, text.as_str())]);
        let check = snapshot.check(
            &Target::new("a.example.org", 22).unwrap(),
            &offered(ED),
            SystemTime::now(),
        );
        assert!(matches!(check.verdict, Verdict::Known(_)));
        let lines: Vec<usize> = check.skipped.iter().map(|s| s.entry.line).collect();
        assert_eq!(lines, vec![1, 2, 3]);
    }

    #[test]
    fn known_key_types_are_asked_for_first() {
        let configured: Vec<String> = [
            "ssh-ed25519-cert-v01@openssh.com",
            "ssh-ed25519",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256",
            "rsa-sha2-512",
        ]
        .map(str::to_owned)
        .to_vec();
        let text = format!("a.example.org {EC}\n");
        let snapshot = snapshot(&[(Source::User, text.as_str())]);
        let target = Target::new("a.example.org", 22).unwrap();
        assert_eq!(
            snapshot.order_host_key_algorithms(&target, &configured),
            [
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ecdsa-sha2-nistp256",
                "ssh-ed25519-cert-v01@openssh.com",
                "ssh-ed25519",
                "rsa-sha2-512",
            ]
        );
        // The best one already known: as configured.
        let text = format!("a.example.org {ED}\n");
        let snapshot2 = snapshot_of(&text);
        assert_eq!(
            snapshot2.order_host_key_algorithms(&target, &configured),
            configured
        );
        // A trusted CA: certificate algorithms first.
        let text = format!("@cert-authority *.example.org {EC}\n");
        assert_eq!(
            snapshot_of(&text).order_host_key_algorithms(&target, &configured),
            [
                "ssh-ed25519-cert-v01@openssh.com",
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "rsa-sha2-512",
            ]
        );
        // Nothing known: unchanged.
        assert_eq!(
            snapshot_of("").order_host_key_algorithms(&target, &configured),
            configured
        );
    }

    fn snapshot_of(text: &str) -> Snapshot {
        snapshot(&[(Source::User, text)])
    }

    #[test]
    fn forgetting_keeps_markers_and_other_hosts() {
        let text = format!(
            "a.example.org {ED}\n@revoked a.example.org {EC}\nb.example.org,a.example.org {EC}\nc.example.org {ED}"
        );
        let (kept, removed) = without_entries_for(text.as_bytes(), "a.example.org");
        assert_eq!(removed, 2);
        assert_eq!(
            String::from_utf8(kept).unwrap(),
            format!("@revoked a.example.org {EC}\nc.example.org {ED}")
        );
    }

    #[test]
    fn non_regular_files_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_bounded(dir.path(), MAX_FILE_SIZE).is_err());
        assert_eq!(
            read_bounded(&dir.path().join("missing"), MAX_FILE_SIZE).unwrap(),
            None
        );
        let store = KnownHosts::new(
            dir.path().join("own"),
            vec![dir.path().to_path_buf()],
            vec![],
        );
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.unread().len(), 1);
        assert_eq!(snapshot.unread()[0].source, Source::User);
        // Our own file unreadable: no verdict at all.
        let store = KnownHosts::new(dir.path().to_path_buf(), vec![], vec![]);
        assert!(store.snapshot().is_err());
    }

    #[test]
    fn trust_never_adds_a_second_key_for_a_host() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("my-cm").join("known_hosts");
        let store = KnownHosts::new(own.clone(), vec![], vec![]);
        let target = Target::new("a.example.org", 22).unwrap();
        let ed = PublicKey::from_openssh(ED).unwrap();
        let ec = PublicKey::from_openssh(EC).unwrap();
        store.trust(&target, &ed, SystemTime::now()).unwrap();
        let before = fs::read(&own).unwrap();
        // Another window saved a key first: "trust" must not add a second one.
        assert!(matches!(
            store.trust(&target, &ec, SystemTime::now()),
            Err(KnownHostsError::KeyChangedMeanwhile)
        ));
        assert_eq!(fs::read(&own).unwrap(), before);
        // Trusting the saved key again changes nothing.
        store.trust(&target, &ed, SystemTime::now()).unwrap();
        assert_eq!(fs::read(&own).unwrap(), before);
        // Only replace() supersedes.
        assert_eq!(store.replace(&target, &ec, SystemTime::now()).unwrap(), 1);
        assert!(matches!(
            store
                .check(&target, &offered(EC), SystemTime::now())
                .unwrap()
                .verdict,
            Verdict::Known(_)
        ));
        // A revoked key is neither trusted nor saved by replace().
        let mut text = fs::read_to_string(&own).unwrap();
        text.push_str(&format!("@revoked * {ED}\n"));
        fs::write(&own, &text).unwrap();
        let other = Target::new("b.example.org", 22).unwrap();
        assert!(matches!(
            store.trust(&other, &ed, SystemTime::now()),
            Err(KnownHostsError::KeyRevoked)
        ));
        assert!(matches!(
            store.replace(&other, &ed, SystemTime::now()),
            Err(KnownHostsError::KeyRevoked)
        ));
        assert_eq!(fs::read_to_string(&own).unwrap(), text);
    }

    #[test]
    fn our_file_behind_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("known_hosts");
        let ed = PublicKey::from_openssh(ED).unwrap();
        let target = Target::new("a.example.org", 22).unwrap();
        // A link to nothing fails closed: it is not "no keys saved".
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &link).unwrap();
        let store = KnownHosts::new(link.clone(), vec![], vec![]);
        assert!(matches!(
            store.snapshot(),
            Err(KnownHostsError::Read { .. })
        ));
        assert!(store.trust(&target, &ed, SystemTime::now()).is_err());
        assert!(!dir.path().join("elsewhere").exists());
        // A link to a file: read and written through, and kept a link.
        fs::write(dir.path().join("elsewhere"), "").unwrap();
        store.trust(&target, &ed, SystemTime::now()).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::read_to_string(dir.path().join("elsewhere"))
                .unwrap()
                .starts_with("a.example.org ssh-ed25519 ")
        );
        assert!(matches!(
            store
                .check(&target, &offered(ED), SystemTime::now())
                .unwrap()
                .verdict,
            Verdict::Known(_)
        ));
    }

    #[test]
    fn leftover_temporary_files_are_removed_under_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let own_dir = dir.path().join("my-cm");
        fs::create_dir(&own_dir).unwrap();
        let own = own_dir.join("known_hosts");
        // Left by a writer that crashed between creating and renaming.
        let leftovers = [".known_hostsAbC123.tmp", ".known_hosts000000.tmp"];
        for name in leftovers {
            fs::write(own_dir.join(name), "partial").unwrap();
        }
        // Not ours: other lengths, characters, prefixes or suffixes.
        let others = [
            ".known_hostsAbC12.tmp",
            ".known_hostsAbC1234.tmp",
            ".known_hostsAb-123.tmp",
            ".known_hostsAbC123.tmp~",
            "known_hostsAbC123.tmp",
            ".other_fileAbC123.tmp",
            ".known_hosts.lock.tmp",
        ];
        for name in others {
            fs::write(own_dir.join(name), "keep").unwrap();
        }
        // Our name, but a folder and a symbolic link: left alone, the link not followed.
        fs::create_dir(own_dir.join(".known_hostsFolder.tmp")).unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "keep").unwrap();
        std::os::unix::fs::symlink(&outside, own_dir.join(".known_hostsLink00.tmp")).unwrap();

        let store = KnownHosts::new(own.clone(), vec![], vec![]);
        let target = Target::new("a.example.org", 22).unwrap();
        // Even an operation that writes nothing cleans up.
        assert_eq!(store.forget(&target).unwrap(), 0);
        for name in leftovers {
            assert!(!own_dir.join(name).exists(), "{name}");
        }
        for name in others {
            assert_eq!(fs::read_to_string(own_dir.join(name)).unwrap(), "keep");
        }
        assert!(own_dir.join(".known_hostsFolder.tmp").is_dir());
        assert!(
            fs::symlink_metadata(own_dir.join(".known_hostsLink00.tmp"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
        // Nothing left to remove the second time.
        assert_eq!(remove_leftover_temporary_files(&own).unwrap(), 0);
    }

    #[test]
    fn a_fifo_is_never_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        // As a user file: reported, not waited for.
        let store = KnownHosts::new(dir.path().join("own"), vec![fifo.clone()], vec![]);
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.unread().len(), 1);
        // As our own file: an error.
        let store = KnownHosts::new(fifo, vec![], vec![]);
        assert!(store.snapshot().is_err());
    }

    #[test]
    fn an_oversized_file_of_ours_fails_closed() {
        let big = vec![b'#'; usize::try_from(MAX_FILE_SIZE).unwrap() + 1];
        assert!(matches!(
            Snapshot::from_contents(vec![(Source::MyCm, PathBuf::from("own"), big.clone())]),
            Err(KnownHostsError::FileTooLarge { .. })
        ));
        let snapshot =
            Snapshot::from_contents(vec![(Source::User, PathBuf::from("user"), big)]).unwrap();
        assert_eq!(snapshot.unread().len(), 1);
    }

    #[test]
    fn revoked_types_are_not_preferred() {
        let configured: Vec<String> = ["ssh-ed25519", "ecdsa-sha2-nistp256"]
            .map(str::to_owned)
            .to_vec();
        let target = Target::new("a.example.org", 22).unwrap();
        // The saved ECDSA key is revoked: nothing is known, the list stays as configured.
        let text = format!("a.example.org {EC}\n@revoked * {EC}\n");
        assert_eq!(
            snapshot_of(&text).order_host_key_algorithms(&target, &configured),
            configured
        );
        let text = format!("a.example.org {EC}\n");
        assert_eq!(
            snapshot_of(&text).order_host_key_algorithms(&target, &configured),
            ["ecdsa-sha2-nistp256", "ssh-ed25519"]
        );
    }

    #[test]
    fn revoked_keys_files_come_first() {
        let list = format!("# revoked\n{ED}\n");
        let text = format!("a.example.org {ED}\n");
        let snapshot = snapshot_of(&text)
            .with_revoked_keys(PathBuf::from("revoked"), list.into_bytes())
            .unwrap();
        let target = Target::new("a.example.org", 22).unwrap();
        match snapshot
            .check(&target, &offered(ED), SystemTime::now())
            .verdict
        {
            Verdict::Revoked { what, entry } => {
                assert_eq!(what, RevokedKey::HostKey);
                assert_eq!(entry.source, Source::RevokedKeys);
                assert_eq!(entry.line, 2);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            snapshot
                .check(&target, &offered(EC), SystemTime::now())
                .verdict,
            Verdict::Changed { .. }
        ));
        // Unusable or missing: no check at all.
        assert!(matches!(
            snapshot_of("").with_revoked_keys(PathBuf::from("r"), b"not a key\n".to_vec()),
            Err(KnownHostsError::RevokedKeysFile { .. })
        ));
        let dir = tempfile::tempdir().unwrap();
        let store = KnownHosts::new(dir.path().join("own"), vec![], vec![])
            .with_revoked_host_keys(vec![dir.path().join("missing")]);
        assert!(matches!(
            store.snapshot(),
            Err(KnownHostsError::RevokedKeysFile { .. })
        ));
    }

    #[test]
    fn brackets_are_refused_in_names() {
        for name in ["[a.example.org]:22", "[::1]", "a]", "["] {
            assert!(Target::new(name, 22).is_err(), "{name}");
        }
    }

    proptest::proptest! {
        /// Removing a host's entries removes exactly the lines naming it without a marker,
        /// keeps every other byte in order, and removes nothing the second time.
        #[test]
        fn removing_entries_keeps_everything_else(
            picks in proptest::collection::vec(0usize..8, 0..24),
            name in proptest::sample::select(vec!["a.example.org", "b.example.org", "[a.example.org]:2222"]),
            trailing_newline in proptest::bool::ANY,
        ) {
            let pieces = [
                format!("a.example.org {ED}"),
                format!("b.example.org,a.example.org {EC}"),
                format!("@revoked a.example.org {EC}"),
                format!("[a.example.org]:2222 {ED} c"),
                "# comment".to_owned(),
                "garbage".to_owned(),
                format!("*.example.org,!b.example.org {ED}\r"),
                String::new(),
            ];
            let mut text = picks.iter().map(|&i| pieces[i].clone()).collect::<Vec<_>>().join("\n");
            if trailing_newline {
                text.push('\n');
            }
            let (kept, removed) = without_entries_for(text.as_bytes(), name);
            let kept = String::from_utf8(kept).unwrap();
            let mut expected = String::new();
            let mut count = 0;
            for raw in text.split_inclusive('\n') {
                let line = raw.strip_suffix('\n').unwrap_or(raw);
                let names_it = matches!(
                    crate::known_hosts::parse_line(1, line.as_bytes()),
                    Line::Entry(entry) if entry.marker().is_none() && entry.matches(name) == Ok(true)
                );
                if names_it {
                    count += 1;
                } else {
                    expected.push_str(raw);
                }
            }
            proptest::prop_assert_eq!(&kept, &expected);
            proptest::prop_assert_eq!(removed, count);
            proptest::prop_assert_eq!(without_entries_for(kept.as_bytes(), name).1, 0);
        }
    }
}
