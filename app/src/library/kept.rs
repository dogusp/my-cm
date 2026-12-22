//! Undos asked for and not done yet, kept on this computer (decided 2026-12-22: an Undo asked
//! for is never turned into a final delete). Each is written here before it is tried and
//! forgotten once it is done or its item is nowhere any more, so a crash, a kill or a power
//! loss in between loses nothing: the next start does what is left. While a source has one
//! here, or while the file cannot be read, nothing is swept in that source.
//!
//! One file in my-cm's private data folder (`<data>/my-cm/undo-later`), one line per item:
//! the source's folder, the folder the item is in and its hidden name, each as hexadecimal
//! bytes (a path may hold any byte but NUL, a newline too). It holds paths only, never a secret.
//! It is written whole, atomically (a temporary file, then a rename), so a crash leaves the old
//! version or the new one.

use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::OpenOptionsExt as _;
// `O_NOFOLLOW` below: the file is never read or written through a symbolic link put in its
// place.
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use my_cm_sources::ItemPath;

/// The file's name in my-cm's data folder.
pub const FILE_NAME: &str = "undo-later";

/// The largest the file may be (it holds a few lines): a larger one is not read, and nothing
/// is added that would make it larger.
const MAX_BYTES: u64 = 1024 * 1024;

/// One Undo to do later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The source's folder.
    pub root: PathBuf,
    /// The folder the item is in, inside the source.
    pub parent: ItemPath,
    /// The item's hidden name there.
    pub hidden: String,
}

/// The file, shared by the sources' tasks (they write it one at a time).
#[derive(Clone, Debug)]
pub struct Kept {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl Kept {
    /// The file at `path` (it need not exist).
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// The Undos kept for the source at `root`. A line that cannot be read is skipped (and
    /// kept in the file). A file that cannot be read is an error: then nothing may be swept,
    /// as an Undo kept there may name an item the sweep would remove.
    pub fn for_source(&self, root: &Path) -> io::Result<Vec<Entry>> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(read(&self.path)?
            .entries
            .into_iter()
            .filter(|entry| entry.root == root)
            .collect())
    }

    /// Keeps `entry`. If the file cannot be read, it is left as it is (never rewritten with
    /// only this entry) and the error says why.
    pub fn add(&self, entry: Entry) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut file = read(&self.path)?;
        if file.entries.contains(&entry) {
            return Ok(());
        }
        file.entries.push(entry);
        write(&self.path, &file)
    }

    /// Forgets `entry` (done, or its item is gone). If the file cannot be read, it is left as
    /// it is.
    pub fn remove(&self, entry: &Entry) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut file = read(&self.path)?;
        let before = file.entries.len();
        file.entries.retain(|kept| kept != entry);
        if file.entries.len() == before {
            return Ok(());
        }
        write(&self.path, &file)
    }
}

/// The file as read.
#[derive(Default)]
struct File {
    entries: Vec<Entry>,
    /// Lines that could not be read, written back as they were.
    other: Vec<Vec<u8>>,
}

fn read(path: &Path) -> io::Result<File> {
    let mut bytes = Vec::new();
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    match opened.and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes)) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(File::default()),
        Err(error) => return Err(error),
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::other(
            "the file is larger than my-cm ever writes it",
        ));
    }
    let mut file = File::default();
    for line in bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        match parse_line(line) {
            Some(entry) => file.entries.push(entry),
            None => {
                tracing::warn!("a line of the Undos kept for later cannot be read; it is kept");
                file.other.push(line.to_vec());
            }
        }
    }
    Ok(file)
}

fn parse_line(line: &[u8]) -> Option<Entry> {
    let text = std::str::from_utf8(line).ok()?;
    let mut fields = text.split(' ');
    let root = PathBuf::from(std::ffi::OsString::from_vec(unhex(fields.next()?)?));
    let parent = ItemPath::parse(&String::from_utf8(unhex(fields.next()?)?).ok()?)?;
    let hidden = String::from_utf8(unhex(fields.next()?)?).ok()?;
    if fields.next().is_some() || !root.is_absolute() || hidden.is_empty() || hidden.contains('/') {
        return None;
    }
    Some(Entry {
        root,
        parent,
        hidden,
    })
}

fn write(path: &Path, file: &File) -> io::Result<()> {
    let entries = &file.entries;
    let Some(dir) = path.parent() else {
        return Err(io::Error::other("the file has no folder"));
    };
    if entries.is_empty() && file.other.is_empty() {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    }
    let mut bytes: Vec<u8> = Vec::new();
    for line in &file.other {
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
    }
    for entry in entries {
        let line = format!(
            "{} {} {}\n",
            hex(entry.root.as_os_str().as_bytes()),
            hex(entry.parent.as_str().as_bytes()),
            hex(entry.hidden.as_bytes())
        );
        bytes.extend_from_slice(line.as_bytes());
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("too many Undos are kept already"));
    }
    // The tasks write one at a time (the lock), and one my-cm runs per user: the name is free
    // unless a crash left it, which is replaced.
    let temp = dir.join(format!(".{FILE_NAME}.tmp"));
    let _ = std::fs::remove_file(&temp);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written?;
    std::fs::File::open(dir)?.sync_all()
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    // `from_str_radix` alone would take a sign ("+f").
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(root: &str, parent: &str, hidden: &str) -> Entry {
        Entry {
            root: PathBuf::from(root),
            parent: ItemPath::parse(parent).unwrap(),
            hidden: hidden.to_owned(),
        }
    }

    #[test]
    fn entries_are_kept_per_source_and_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::new(dir.path().join(FILE_NAME));
        let a = entry("/srv/a b\nc", "team/web", ".my-cm-deleted.x.web-01.toml");
        let b = entry("/srv/other", "", ".my-cm-deleted.y.db");
        kept.add(a.clone()).unwrap();
        kept.add(a.clone()).unwrap();
        kept.add(b.clone()).unwrap();
        assert_eq!(
            kept.for_source(Path::new("/srv/a b\nc")).unwrap(),
            std::slice::from_ref(&a)
        );
        assert_eq!(
            kept.for_source(Path::new("/srv/other")).unwrap(),
            std::slice::from_ref(&b)
        );
        let mode = std::fs::metadata(dir.path().join(FILE_NAME))
            .unwrap()
            .permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );
        kept.remove(&a).unwrap();
        assert!(
            kept.for_source(Path::new("/srv/a b\nc"))
                .unwrap()
                .is_empty()
        );
        kept.remove(&b).unwrap();
        assert!(!dir.path().join(FILE_NAME).exists(), "no file once empty");
    }

    #[test]
    fn a_damaged_line_is_skipped_and_the_rest_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let good = entry("/srv/a", "", ".my-cm-deleted.x.web");
        let line = format!(
            "{} {} {}\n",
            hex(b"/srv/a"),
            hex(b""),
            hex(b".my-cm-deleted.x.web")
        );
        let bad = [
            "zz 00 00\n".to_owned(),
            format!("{} {}\n", hex(b"/srv/a"), hex(b"")),
            format!("{} {} {}\n", hex(b"relative"), hex(b""), hex(b"x")),
            format!("{} {} {}\n", hex(b"/srv/a"), hex(b"../up"), hex(b"x")),
            format!("{} {} {}\n", hex(b"/srv/a"), hex(b""), hex(b"a/b")),
            // A sign is not a hexadecimal digit.
            format!("{} {} +f\n", hex(b"/srv/a"), hex(b"")),
        ]
        .concat();
        std::fs::write(&path, format!("{bad}{line}")).unwrap();
        let kept = Kept::new(path.clone());
        assert_eq!(
            kept.for_source(Path::new("/srv/a")).unwrap(),
            std::slice::from_ref(&good)
        );
        // Forgetting an entry keeps the lines it could not read, as they were.
        kept.remove(&good).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_an_error_and_never_rewritten() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let kept = Kept::new(path.clone());
        let old = entry("/srv/a", "", ".my-cm-deleted.x.web");
        kept.add(old.clone()).unwrap();
        let before = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(kept.for_source(Path::new("/srv/a")).is_err());
        assert!(
            kept.add(entry("/srv/a", "", ".my-cm-deleted.y.db"))
                .is_err()
        );
        assert!(kept.remove(&old).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before, "untouched");

        // Larger than my-cm ever writes it: an error too.
        std::fs::write(&path, vec![b'a'; usize::try_from(MAX_BYTES).unwrap() + 1]).unwrap();
        assert!(kept.for_source(Path::new("/srv/a")).is_err());
    }
}
