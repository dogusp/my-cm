//! One-shot sealed `memfd`s for secrets (ARCHITECTURE section 2.5): a credential, or an answer
//! that holds one, handed to another process at the moment of use and read once.
//!
//! A secret never travels inside a message: a message may be logged by its name, waits in a
//! socket's queue, and is decoded into types that are not wiped. It travels as a descriptor
//! instead, next to the message that says what it is:
//!
//! 1. the sender writes the secret into a new `memfd` (close-on-exec, no execute permission
//!    where the kernel knows `MFD_NOEXEC_SEAL`), seals it against shrinking, growing and further
//!    sealing ([`SecretFd::create`]), sends it and drops its own copy;
//! 2. the receiver checks it on arrival ([`SecretFd::from_fd`]): a regular file in shared memory
//!    (not huge page backed), open for reading, with the three seals, no larger than the
//!    receiver's limit for that message, the size read after the seals so that it cannot
//!    change;
//! 3. the receiver reads it once into wiped memory and overwrites the file's pages with zeros
//!    before closing it ([`SecretFd::read_and_wipe`]), so the secret does not stay in the
//!    kernel's page cache until the pages are reused. It is not sealed against writing for that
//!    reason: the receiver reads it with `pread` into its own buffer and parses only that copy,
//!    so a sender that kept a copy and changed it meanwhile changes nothing the receiver uses.
//!
//! Nothing maps the file, so a sender cannot raise `SIGBUS` in the receiver.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{FileType, MemfdFlags, OFlags, SealFlags};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::error::{Error, FdRejection};
use crate::shm::{REQUIRED_SEALS, TMPFS_MAGIC};

/// The largest secret descriptor anyone accepts, in bytes, whatever a message's own limit:
/// an answer of the vault-client helper is the largest (a KV secret of at most 1 MiB, with its
/// field names escaped).
pub const MAX_SECRET_FD_BYTES: usize = 8 << 20;

/// The pages written with zeros at a time when a secret is wiped.
const WIPE_CHUNK: usize = 64 * 1024;

/// A sealed `memfd` holding one secret, to be read once.
#[derive(Debug)]
pub struct SecretFd {
    fd: OwnedFd,
    len: usize,
}

impl SecretFd {
    /// Writes `bytes` into a new sealed `memfd`. The caller wipes its own copy of the bytes, sends
    /// the descriptor, and drops this value.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when `bytes` are longer than [`MAX_SECRET_FD_BYTES`]; [`Error::Io`]
    /// when the kernel refuses the `memfd` or a write.
    pub fn create(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_SECRET_FD_BYTES {
            return Err(crate::LengthError {
                len: bytes.len(),
                max: MAX_SECRET_FD_BYTES,
            }
            .into());
        }
        let fd = create_memfd()?;
        let mut written = 0;
        while written < bytes.len() {
            let rest = bytes.get(written..).unwrap_or_default();
            match rustix::io::pwrite(&fd, rest, written as u64) {
                Ok(0) => return Err(Error::Io(std::io::ErrorKind::WriteZero.into())),
                Ok(count) => written += count,
                Err(Errno::INTR) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
        rustix::fs::fcntl_add_seals(&fd, REQUIRED_SEALS)?;
        Ok(Self {
            fd,
            len: bytes.len(),
        })
    }

    /// Checks a received descriptor and takes it: a regular file in shared memory (`memfd`, not
    /// huge page backed), open for reading, sealed with `F_SEAL_SHRINK | F_SEAL_GROW |
    /// F_SEAL_SEAL`, and at most `max` bytes (and at most [`MAX_SECRET_FD_BYTES`]). The seals are
    /// checked before the size, which then cannot change.
    ///
    /// # Errors
    ///
    /// [`Error::FdRejected`] naming what is wrong; [`Error::Io`] when a check cannot be made.
    pub fn from_fd(fd: OwnedFd, max: usize) -> Result<Self, Error> {
        let stat = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(FdRejection::NotARegularFile.into());
        }
        let flags = rustix::fs::fcntl_getfl(&fd)?;
        let access = flags & OFlags::ACCMODE;
        if flags.contains(OFlags::PATH) || !(access == OFlags::RDONLY || access == OFlags::RDWR) {
            return Err(FdRejection::NotReadable.into());
        }
        let statfs = rustix::fs::fstatfs(&fd)?;
        // `f_type` is a signed C long on some architectures; magic numbers are compared as bits.
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let fs_type = statfs.f_type as u64;
        if fs_type != TMPFS_MAGIC {
            return Err(FdRejection::NotSharedMemory.into());
        }
        let seals = match rustix::fs::fcntl_get_seals(&fd) {
            Ok(seals) => seals,
            // Files that do not support sealing answer `EINVAL`.
            Err(Errno::INVAL) => SealFlags::empty(),
            Err(errno) => return Err(errno.into()),
        };
        if !seals.contains(REQUIRED_SEALS) {
            return Err(FdRejection::MissingSeals {
                present: seals.bits(),
            }
            .into());
        }
        let sealed = rustix::fs::fstat(&fd)?;
        let actual = u64::try_from(sealed.st_size).unwrap_or(u64::MAX);
        let limit = max.min(MAX_SECRET_FD_BYTES);
        let len = usize::try_from(actual)
            .ok()
            .filter(|len| *len <= limit)
            .ok_or(FdRejection::TooLarge {
                max: limit as u64,
                actual,
            })?;
        Ok(Self { fd, len })
    }

    /// The secret's length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Reads the secret into wiped memory of its exact size, then overwrites the file with
    /// zeros and closes it. The overwrite is best effort: a file the sender passed read-only
    /// stays as it is (its pages go when the sender's copy closes too); the secret is returned
    /// either way.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when it cannot be read, or ends before its sealed size (which the seals
    /// rule out).
    pub fn read_and_wipe(self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut secret = Zeroizing::new(vec![0u8; self.len]);
        let mut read = 0;
        while read < self.len {
            let rest = secret.get_mut(read..).unwrap_or_default();
            match rustix::io::pread(&self.fd, rest, read as u64) {
                Ok(0) => return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into())),
                Ok(count) => read += count,
                Err(Errno::INTR) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
        self.wipe();
        Ok(secret)
    }

    /// Overwrites the file's bytes with zeros, as far as the descriptor allows.
    fn wipe(&self) {
        let zeros = [0u8; WIPE_CHUNK];
        let mut done = 0;
        while done < self.len {
            let count = (self.len - done).min(WIPE_CHUNK);
            let chunk = zeros.get(..count).unwrap_or_default();
            match rustix::io::pwrite(&self.fd, chunk, done as u64) {
                Ok(0) => return,
                Ok(written) => done += written,
                Err(Errno::INTR) => {}
                Err(_) => return,
            }
        }
    }
}

impl AsFd for SecretFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Creates the `memfd`, asking for `MFD_NOEXEC_SEAL` and falling back without it on kernels
/// older than 6.3, which refuse the unknown flag with `EINVAL`.
fn create_memfd() -> Result<OwnedFd, Error> {
    const NAME: &str = "my-cm-secret";
    let base = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    match rustix::fs::memfd_create(NAME, base | MemfdFlags::NOEXEC_SEAL) {
        Err(Errno::INVAL) => Ok(rustix::fs::memfd_create(NAME, base)?),
        other => Ok(other?),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use proptest::prelude::*;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// What the file holds now, read through a second descriptor.
    fn contents(fd: BorrowedFd<'_>, len: usize) -> Vec<u8> {
        let mut bytes = vec![0xaa; len];
        let read = rustix::io::pread(fd, &mut bytes, 0).unwrap_or(0);
        bytes.truncate(read);
        bytes
    }

    #[test]
    fn a_secret_crosses_once_and_is_wiped_behind() -> TestResult {
        let sent = SecretFd::create(b"hvs.a-token")?;
        // The sender's copy stays open here, as a compromised sender's would: the receiver's
        // wipe reaches the same pages.
        let observer = sent.fd.try_clone()?;
        let received = SecretFd::from_fd(sent.fd.try_clone()?, 64)?;
        assert_eq!(received.len(), 11);
        let secret = received.read_and_wipe()?;
        assert_eq!(secret.as_slice(), b"hvs.a-token");
        assert_eq!(contents(observer.as_fd(), 11), vec![0u8; 11]);
        Ok(())
    }

    #[test]
    fn an_empty_secret_and_the_largest_one() -> TestResult {
        let empty = SecretFd::create(b"")?;
        assert!(empty.is_empty());
        let fd = empty.fd;
        assert!(SecretFd::from_fd(fd, 0)?.read_and_wipe()?.is_empty());
        let large = vec![7u8; 3 * WIPE_CHUNK + 5];
        let sent = SecretFd::create(&large)?;
        let observer = sent.fd.try_clone()?;
        let secret = SecretFd::from_fd(sent.fd, large.len())?.read_and_wipe()?;
        assert_eq!(secret.as_slice(), large.as_slice());
        assert!(
            contents(observer.as_fd(), large.len())
                .iter()
                .all(|b| *b == 0)
        );
        assert!(SecretFd::create(&vec![0u8; MAX_SECRET_FD_BYTES + 1]).is_err());
        Ok(())
    }

    #[test]
    fn the_receiver_s_limit_holds() -> TestResult {
        let sent = SecretFd::create(&[1u8; 100])?;
        assert!(matches!(
            SecretFd::from_fd(sent.fd, 99),
            Err(Error::FdRejected(FdRejection::TooLarge {
                max: 99,
                actual: 100
            }))
        ));
        Ok(())
    }

    #[test]
    fn unsealed_files_and_other_descriptors_are_refused() -> TestResult {
        // A memfd without the seals: it could grow while being read.
        let unsealed =
            rustix::fs::memfd_create("test", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
        rustix::io::pwrite(&unsealed, b"x", 0)?;
        assert!(matches!(
            SecretFd::from_fd(unsealed, 64),
            Err(Error::FdRejected(FdRejection::MissingSeals { .. }))
        ));
        // A file on disk (not shared memory).
        let mut file = tempfile::tempfile()?;
        file.write_all(b"x")?;
        assert!(matches!(
            SecretFd::from_fd(file.into(), 64),
            Err(Error::FdRejected(FdRejection::NotSharedMemory))
        ));
        // A pipe and a socket.
        let (read, _write) = std::io::pipe()?;
        assert!(matches!(
            SecretFd::from_fd(read.into(), 64),
            Err(Error::FdRejected(FdRejection::NotARegularFile))
        ));
        let (socket, _peer) = std::os::unix::net::UnixStream::pair()?;
        assert!(matches!(
            SecretFd::from_fd(socket.into(), 64),
            Err(Error::FdRejected(FdRejection::NotARegularFile))
        ));
        Ok(())
    }

    #[test]
    fn a_write_only_descriptor_is_refused() -> TestResult {
        let sent = SecretFd::create(b"secret")?;
        let path = format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&sent.fd)
        );
        let write_only = std::fs::OpenOptions::new().write(true).open(path)?;
        assert!(matches!(
            SecretFd::from_fd(write_only.into(), 64),
            Err(Error::FdRejected(FdRejection::NotReadable))
        ));
        Ok(())
    }

    #[test]
    fn a_read_only_copy_is_read_and_left_for_its_sender() -> TestResult {
        let sent = SecretFd::create(b"secret")?;
        let path = format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&sent.fd)
        );
        let read_only = std::fs::File::open(path)?;
        let secret = SecretFd::from_fd(read_only.into(), 64)?.read_and_wipe()?;
        assert_eq!(secret.as_slice(), b"secret");
        // The wipe could not write through the read-only copy; the secret was still returned.
        assert_eq!(contents(sent.fd.as_fd(), 6), b"secret");
        Ok(())
    }

    proptest! {
        #[test]
        fn any_secret_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let sent = SecretFd::create(&bytes).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let received = SecretFd::from_fd(sent.fd, bytes.len())
                .and_then(SecretFd::read_and_wipe)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(received.as_slice(), bytes.as_slice());
        }
    }
}
