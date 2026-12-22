//! Where configuration files come from, and `glob(3)` over them.
//!
//! The reader asks a [`FileProvider`] for every file it needs, and each file is read once:
//! [`SystemFiles`] opens it without blocking, checks the open file (`fstat`: its type, size,
//! owner and mode) and reads it from that same descriptor; nothing is opened again later. A
//! [`MemoryFiles`] serves files held in memory (an imported bundle, tests, fuzzing).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use rustix::fs::{Mode, OFlags};

use crate::ConfigError;

/// The largest configuration file read, in bytes. Real ones are a few KiB.
pub const MAX_FILE_SIZE: u64 = 1024 * 1024;
/// How deep `Include` may nest (OpenSSH 10.6p1 `READCONF_MAX_DEPTH`).
pub const MAX_INCLUDE_DEPTH: usize = 16;
/// How many different files one configuration may read, and how many times files may be
/// included in one pass over it.
pub const MAX_FILES: usize = 256;
/// How many directory entries one `Include` pattern may look at.
pub const MAX_GLOB_ENTRIES: usize = 65_536;
/// How many paths one `Include` pattern may have in hand at once, between two components
/// (`/*/.*/*` multiplies them; each is up to [`MAX_INCLUDE_PATH`] long).
pub const MAX_GLOB_PATHS: usize = 1024;
/// The longest `Include` path, after `~` is expanded (`PATH_MAX`).
pub const MAX_INCLUDE_PATH: usize = 4096;
/// The longest component of an `Include` path (`NAME_MAX`).
pub const MAX_NAME: usize = 255;
/// How many matching steps one `Include` pattern may use over the names it looks at.
const GLOB_STEPS: u64 = 1 << 24;

/// What a path holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileContent {
    /// A regular file's bytes.
    Text(Vec<u8>),
    /// A directory. `ssh` reads one named by `Include` as an empty file (`fopen` succeeds,
    /// reading fails), and so does this crate.
    Directory,
}

/// A file as read, with what `fstat` said about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileData {
    /// Its content.
    pub content: FileContent,
    /// The owner's user id.
    pub owner: u32,
    /// The mode bits (`st_mode`).
    pub mode: u32,
}

/// Where configuration files come from.
pub trait FileProvider: Send + Sync {
    /// The file at `path` (symbolic links followed, as `fopen` does), or `None` when nothing
    /// is there. Anything but a regular file or a directory, and a file larger than
    /// [`MAX_FILE_SIZE`], is an error, never waited for.
    ///
    /// # Errors
    /// [`ConfigError`] when the file cannot be read or is refused.
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError>;

    /// The names in the directory `path`, `.` and `..` included as `readdir` gives them, or
    /// `None` when it is not a readable directory. Reading stops past `limit` names.
    ///
    /// # Errors
    /// [`ConfigError::TooManyFiles`] when the directory has more than `limit` names.
    fn list(&self, path: &Path, limit: usize) -> Result<Option<Vec<OsString>>, ConfigError>;

    /// Whether something (even a dangling symbolic link) is at `path` (`lstat`).
    fn exists(&self, path: &Path) -> bool;

    /// The TCP port of a service name (`getservbyname`, for `Port ssh`), if known.
    fn service_port(&self, name: &str) -> Option<u16> {
        let _ = name;
        None
    }
}

/// The files of this computer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemFiles;

impl FileProvider for SystemFiles {
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError> {
        read_bounded(path, MAX_FILE_SIZE)
    }

    fn list(&self, path: &Path, limit: usize) -> Result<Option<Vec<OsString>>, ConfigError> {
        let Ok(entries) = std::fs::read_dir(path) else {
            return Ok(None);
        };
        let mut names = vec![OsString::from("."), OsString::from("..")];
        for entry in entries.filter_map(Result::ok) {
            if names.len() >= limit {
                return Err(ConfigError::TooManyFiles);
            }
            names.push(entry.file_name());
        }
        if names.len() > limit {
            return Err(ConfigError::TooManyFiles);
        }
        Ok(Some(names))
    }

    fn exists(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    fn service_port(&self, name: &str) -> Option<u16> {
        static SERVICES: OnceLock<BTreeMap<String, u16>> = OnceLock::new();
        SERVICES
            .get_or_init(|| {
                read_bounded(Path::new("/etc/services"), MAX_FILE_SIZE)
                    .ok()
                    .flatten()
                    .and_then(|file| match file.content {
                        FileContent::Text(bytes) => Some(parse_services(&bytes)),
                        FileContent::Directory => None,
                    })
                    .unwrap_or_default()
            })
            .get(name)
            .copied()
    }
}

/// `/etc/services`: `name port/proto [aliases…]`; the first TCP entry of each name wins.
fn parse_services(bytes: &[u8]) -> BTreeMap<String, u16> {
    let mut services = BTreeMap::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let (Some(name), Some(port)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some((port, "tcp")) = port.split_once('/') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        for name in std::iter::once(name).chain(fields) {
            services.entry(name.to_owned()).or_insert(port);
        }
    }
    services
}

/// Reads a file within `max` bytes: opened without blocking (a FIFO or a device is never
/// waited for), checked on the descriptor, read from it. The descriptor stays non-blocking
/// while it is read: a file system that honours that for a regular file answers `EAGAIN`,
/// which is reported, never waited on.
pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Option<FileData>, ConfigError> {
    let io_error = |source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    };
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(io_error(io::Error::from(errno))),
    };
    let stat = rustix::fs::fstat(&fd).map_err(|errno| io_error(errno.into()))?;
    let (owner, mode) = (stat.st_uid, stat.st_mode);
    match rustix::fs::FileType::from_raw_mode(stat.st_mode) {
        rustix::fs::FileType::RegularFile => {}
        rustix::fs::FileType::Directory => {
            return Ok(Some(FileData {
                content: FileContent::Directory,
                owner,
                mode,
            }));
        }
        _ => return Err(ConfigError::NotAFile(path.to_path_buf())),
    }
    if u64::try_from(stat.st_size).map_or(true, |size| size > max) {
        return Err(ConfigError::TooLarge(path.to_path_buf()));
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > max) {
        return Err(ConfigError::TooLarge(path.to_path_buf()));
    }
    Ok(Some(FileData {
        content: FileContent::Text(bytes),
        owner,
        mode,
    }))
}

/// Files held in memory: an imported bundle of files, tests and fuzzing. Directories are
/// implied by the files under them.
#[derive(Debug, Clone, Default)]
pub struct MemoryFiles {
    files: BTreeMap<PathBuf, FileData>,
}

impl MemoryFiles {
    /// No files.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a regular file (absolute path) with its owner and mode.
    #[must_use]
    pub fn with_file(
        mut self,
        path: impl Into<PathBuf>,
        contents: impl Into<Vec<u8>>,
        owner: u32,
        mode: u32,
    ) -> Self {
        self.files.insert(
            path.into(),
            FileData {
                content: FileContent::Text(contents.into()),
                owner,
                mode: mode | 0o100_000,
            },
        );
        self
    }

    fn is_directory(&self, path: &Path) -> bool {
        self.files
            .keys()
            .any(|file| file != path && file.starts_with(path))
    }
}

impl FileProvider for MemoryFiles {
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError> {
        let path = normalise(path);
        if let Some(file) = self.files.get(&path) {
            if let FileContent::Text(bytes) = &file.content
                && u64::try_from(bytes.len()).map_or(true, |len| len > MAX_FILE_SIZE)
            {
                return Err(ConfigError::TooLarge(path));
            }
            return Ok(Some(file.clone()));
        }
        Ok(self.is_directory(&path).then_some(FileData {
            content: FileContent::Directory,
            owner: 0,
            mode: 0o040_755,
        }))
    }

    fn list(&self, path: &Path, limit: usize) -> Result<Option<Vec<OsString>>, ConfigError> {
        let path = normalise(path);
        if !self.is_directory(&path) {
            return Ok(None);
        }
        let mut names: Vec<OsString> = vec![OsString::from("."), OsString::from("..")];
        names.extend(
            self.files
                .keys()
                .filter_map(|file| file.strip_prefix(&path).ok())
                .filter_map(|rest| rest.components().next())
                .map(|component| component.as_os_str().to_owned()),
        );
        names.sort();
        names.dedup();
        if names.len() > limit {
            return Err(ConfigError::TooManyFiles);
        }
        Ok(Some(names))
    }

    fn exists(&self, path: &Path) -> bool {
        let path = normalise(path);
        self.files.contains_key(&path) || self.is_directory(&path)
    }
}

/// `a//b/./c/../d` as `a/b/d`, for looking a path up in memory (no symbolic links there).
fn normalise(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// `glob(3)` as OpenSSH calls it for `Include` (`GLOB_TILDE`, sorted, no `GLOB_PERIOD`):
/// `*`, `?` and `[…]` within one path component (never `/`), a leading `.` only matched by a
/// `.`, `\` quoting the next character, results sorted by bytes (OpenSSH leaves `LC_COLLATE`
/// at "C"). `**` is two `*`, as in `glob(3)`: never recursive. `~` and `~/` are `home`, the
/// context's include home (`$HOME`, as OpenSSH's own `glob` expands it); `~user` is refused,
/// since looking up other users' homes is not something a connection manager needs (OpenSSH
/// would use that user's home).
///
/// Bounded: a path longer than [`MAX_INCLUDE_PATH`] or with a component longer than
/// [`MAX_NAME`] is refused (`glob` would find nothing there; refusing says why), at most
/// [`MAX_GLOB_ENTRIES`] directory entries are looked at, and matching them has a step budget.
pub(crate) fn glob(
    files: &dyn FileProvider,
    pattern: &str,
    home: &Path,
) -> Result<Vec<PathBuf>, ConfigError> {
    let bad = || ConfigError::BadInclude(Some(crate::excerpt(pattern)));
    let pattern: Vec<u8> = if let Some(rest) = pattern.strip_prefix('~') {
        if !rest.is_empty() && !rest.starts_with('/') {
            return Err(bad());
        }
        let mut expanded = home.as_os_str().as_bytes().to_vec();
        expanded.extend_from_slice(rest.as_bytes());
        expanded
    } else {
        pattern.as_bytes().to_vec()
    };
    if pattern.first() != Some(&b'/') || pattern.len() > MAX_INCLUDE_PATH {
        return Err(bad());
    }
    let components: Vec<&[u8]> = pattern[1..].split(|&b| b == b'/').collect();
    if components
        .iter()
        .any(|component| component.len() > MAX_NAME)
    {
        return Err(bad());
    }
    let mut candidates = vec![PathBuf::from("/")];
    let mut looked_at = 0usize;
    let mut steps = 0u64;
    let last = components
        .iter()
        .rposition(|component| !component.is_empty())
        .unwrap_or(0);
    for (index, component) in components.iter().enumerate() {
        if component.is_empty() {
            // `a//b` and a trailing `/`: nothing to match.
            continue;
        }
        let mut next = Vec::new();
        if has_magic(component) {
            let compiled = Compiled::new(component);
            for directory in &candidates {
                let limit = MAX_GLOB_ENTRIES.saturating_sub(looked_at);
                let Some(mut names) = files.list(directory, limit)? else {
                    continue;
                };
                looked_at = looked_at.saturating_add(names.len());
                if looked_at > MAX_GLOB_ENTRIES {
                    return Err(ConfigError::TooManyFiles);
                }
                names.sort();
                for name in names {
                    let cost = u64::try_from(name.len().saturating_add(1))
                        .unwrap_or(u64::MAX)
                        .saturating_mul(
                            u64::try_from(component.len().saturating_add(1)).unwrap_or(u64::MAX),
                        );
                    steps = steps.saturating_add(cost);
                    if steps > GLOB_STEPS {
                        return Err(ConfigError::TooComplex);
                    }
                    if compiled.matches(name.as_bytes()) {
                        next.push(directory.join(&name));
                    }
                }
            }
        } else {
            let literal = OsString::from_vec(unescape(component));
            for directory in &candidates {
                let path = directory.join(&literal);
                if index != last || files.exists(&path) {
                    next.push(path);
                }
            }
        }
        if next.len() > MAX_GLOB_PATHS {
            return Err(ConfigError::TooManyFiles);
        }
        candidates = next;
        if candidates.is_empty() {
            break;
        }
    }
    if components.iter().all(|component| component.is_empty()) {
        candidates.retain(|path| files.exists(path));
    }
    candidates.sort_by(|a, b| a.as_os_str().as_bytes().cmp(b.as_os_str().as_bytes()));
    Ok(candidates)
}

/// Whether a component is a pattern, as glibc's `__glob_pattern_type` decides: an unquoted
/// `*` or `?`, or a `[` with a `]` after it.
fn has_magic(component: &[u8]) -> bool {
    let mut bracket = false;
    let mut i = 0;
    while i < component.len() {
        match component[i] {
            b'\\' if i + 1 < component.len() => i += 2,
            b'*' | b'?' => return true,
            b'[' => {
                bracket = true;
                i += 1;
            }
            b']' if bracket => return true,
            _ => i += 1,
        }
    }
    false
}

fn unescape(component: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(component.len());
    let mut i = 0;
    while i < component.len() {
        if component[i] == b'\\' && i + 1 < component.len() {
            i += 1;
        }
        out.push(component[i]);
        i += 1;
    }
    out
}

/// One component of a pattern, decoded once for every name it is matched against.
struct Compiled<'a> {
    bytes: &'a [u8],
    /// The pattern as UTF-8 characters, when it is UTF-8.
    text: Option<Vec<char>>,
    /// The pattern a byte per character, for names that are not UTF-8.
    raw: Vec<char>,
}

impl<'a> Compiled<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            text: std::str::from_utf8(bytes)
                .ok()
                .map(|text| text.chars().collect()),
            raw: bytes.iter().map(|&b| char::from(b)).collect(),
        }
    }

    /// `fnmatch(3)` with `FNM_PERIOD` for one file name, over bytes (names are matched as
    /// UTF-8 characters when both are UTF-8, as glibc does in OpenSSH's UTF-8 `LC_CTYPE`).
    fn matches(&self, name: &[u8]) -> bool {
        let pattern = self.bytes;
        if name.first() == Some(&b'.') && pattern.first() != Some(&b'.') {
            // A leading dot is matched only by a literal dot.
            if !(pattern.first() == Some(&b'\\') && pattern.get(1) == Some(&b'.')) {
                return false;
            }
        }
        match (&self.text, std::str::from_utf8(name)) {
            (Some(pattern), Ok(name)) => {
                let name: Vec<char> = name.chars().collect();
                matches(pattern, &name)
            }
            _ => {
                let name: Vec<char> = name.iter().map(|&b| char::from(b)).collect();
                matches(&self.raw, &name)
            }
        }
    }
}

#[cfg(test)]
fn fnmatch(pattern: &[u8], name: &[u8]) -> bool {
    Compiled::new(pattern).matches(name)
}

/// Wildcard matching with backtracking over the last `*` (linear in practice).
fn matches(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() {
            match pattern[p] {
                '*' => {
                    star = Some((p, n));
                    p += 1;
                    continue;
                }
                '?' => {
                    p += 1;
                    n += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, end)) = bracket(pattern, p, name[n]) {
                        if matched {
                            p = end;
                            n += 1;
                            continue;
                        }
                    } else if name[n] == '[' {
                        // An unclosed `[` is itself.
                        p += 1;
                        n += 1;
                        continue;
                    }
                }
                '\\' if p + 1 < pattern.len() => {
                    if pattern[p + 1] == name[n] {
                        p += 2;
                        n += 1;
                        continue;
                    }
                }
                c => {
                    if c == name[n] {
                        p += 1;
                        n += 1;
                        continue;
                    }
                }
            }
        }
        match star {
            Some((star_p, star_n)) => {
                p = star_p + 1;
                n = star_n + 1;
                star = Some((star_p, star_n + 1));
            }
            None => return false,
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// A bracket expression at `pattern[start]` (`[`): whether `c` matches it, and where it ends;
/// `None` when it is not closed.
fn bracket(pattern: &[char], start: usize, c: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    let negated = matches!(pattern.get(i), Some('!' | '^'));
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    loop {
        let &current = pattern.get(i)?;
        if current == ']' && !first {
            return Some((matched != negated, i + 1));
        }
        first = false;
        if current == '[' && pattern.get(i + 1) == Some(&':') {
            let close = (i + 2..pattern.len().saturating_sub(1))
                .find(|&j| pattern[j] == ':' && pattern[j + 1] == ']')?;
            let class: String = pattern[i + 2..close].iter().collect();
            matched |= in_class(&class, c);
            i = close + 2;
            continue;
        }
        let low = if current == '\\' {
            i += 1;
            *pattern.get(i)?
        } else {
            current
        };
        if pattern.get(i + 1) == Some(&'-') && pattern.get(i + 2).is_some_and(|&h| h != ']') {
            let mut high_at = i + 2;
            if pattern[high_at] == '\\' {
                high_at += 1;
            }
            let &high = pattern.get(high_at)?;
            matched |= low <= c && c <= high;
            i = high_at + 1;
        } else {
            matched |= low == c;
            i += 1;
        }
    }
}

fn in_class(class: &str, c: char) -> bool {
    match class {
        "alnum" => c.is_alphanumeric(),
        "alpha" => c.is_alphabetic(),
        "blank" => c == ' ' || c == '\t',
        "cntrl" => c.is_control(),
        "digit" => c.is_ascii_digit(),
        "graph" => !c.is_whitespace() && !c.is_control() && c != ' ',
        "lower" => c.is_lowercase(),
        "print" => !c.is_control(),
        "punct" => c.is_ascii_punctuation(),
        "space" => c.is_whitespace(),
        "upper" => c.is_uppercase(),
        "xdigit" => c.is_ascii_hexdigit(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> MemoryFiles {
        let mut files = MemoryFiles::new();
        for name in [
            "/h/.ssh/config.d/10-a.conf",
            "/h/.ssh/config.d/20-b.conf",
            "/h/.ssh/config.d/.hidden.conf",
            "/h/.ssh/config.d/sub/30-c.conf",
            "/h/.ssh/x[1].conf",
            "/h/.ssh/star*.conf",
            "/etc/ssh/ssh_config.d/50-redhat.conf",
        ] {
            files = files.with_file(name, "", 1000, 0o600);
        }
        files
    }

    fn names(pattern: &str) -> Vec<String> {
        glob(&tree(), pattern, Path::new("/h"))
            .unwrap()
            .into_iter()
            .map(|path| path.display().to_string())
            .collect()
    }

    #[test]
    fn glob_as_glob3() {
        assert_eq!(
            names("~/.ssh/config.d/*.conf"),
            ["/h/.ssh/config.d/10-a.conf", "/h/.ssh/config.d/20-b.conf"]
        );
        // `.*` matches `.` and `..` too, as `readdir` lists them.
        assert_eq!(
            names("~/.ssh/config.d/.*"),
            [
                "/h/.ssh/config.d/.",
                "/h/.ssh/config.d/..",
                "/h/.ssh/config.d/.hidden.conf"
            ]
        );
        assert_eq!(
            tree()
                .read(Path::new("/h/.ssh/config.d/.."))
                .unwrap()
                .unwrap()
                .content,
            FileContent::Directory
        );
        assert_eq!(
            names("~/.ssh/config.d/*"),
            [
                "/h/.ssh/config.d/10-a.conf",
                "/h/.ssh/config.d/20-b.conf",
                "/h/.ssh/config.d/sub"
            ]
        );
        // `**` is not recursive.
        assert_eq!(names("/h/**/30-c.conf"), Vec::<String>::new());
        assert_eq!(
            names("/h/.ssh/*/*/30-c.conf"),
            ["/h/.ssh/config.d/sub/30-c.conf"]
        );
        assert_eq!(
            names("/h/.ssh/config.d/[12]0-?.conf"),
            ["/h/.ssh/config.d/10-a.conf", "/h/.ssh/config.d/20-b.conf"]
        );
        assert_eq!(
            names("/h/.ssh/config.d/[!1]0-*"),
            ["/h/.ssh/config.d/20-b.conf"]
        );
        assert_eq!(
            names("/h/.ssh/config.d/[[:digit:]]0-a.conf"),
            ["/h/.ssh/config.d/10-a.conf"]
        );
        assert_eq!(names("/h/.ssh/x\\[1\\].conf"), ["/h/.ssh/x[1].conf"]);
        assert_eq!(names("/h/.ssh/star\\*.conf"), ["/h/.ssh/star*.conf"]);
        assert_eq!(names("/h/.ssh/missing.conf"), Vec::<String>::new());
        assert_eq!(
            names("/etc/ssh/ssh_config.d/*.conf"),
            ["/etc/ssh/ssh_config.d/50-redhat.conf"]
        );
        assert!(glob(&tree(), "~bob/x", Path::new("/h")).is_err());
        assert!(glob(&tree(), "relative/x", Path::new("/h")).is_err());
    }

    #[test]
    fn magic_as_glibc_decides_it() {
        assert!(has_magic(b"a*"));
        assert!(has_magic(b"a?"));
        assert!(has_magic(b"a[b]"));
        // A `[` with no `]` after it is a plain character.
        assert!(!has_magic(b"a[b"));
        assert!(!has_magic(b"a]b["));
        assert!(!has_magic(b"a\\*"));
        assert!(!has_magic(b"a\\"));
        let files = tree().with_file("/h/.ssh/x[2", "", 1000, 0o600);
        let found = glob(&files, "~/.ssh/x[2", Path::new("/h")).unwrap();
        assert_eq!(found, [PathBuf::from("/h/.ssh/x[2")]);
    }

    #[test]
    fn include_paths_are_bounded() {
        let long = format!("/{}", "a/".repeat(MAX_INCLUDE_PATH / 2));
        assert!(matches!(
            glob(&tree(), &long, Path::new("/h")),
            Err(ConfigError::BadInclude(_))
        ));
        let component = format!("/d/{}*", "x".repeat(MAX_NAME));
        assert!(matches!(
            glob(&tree(), &component, Path::new("/h")),
            Err(ConfigError::BadInclude(_))
        ));
        // Components that multiply the paths in hand (`.*` matches `.` and `..`) stop at
        // `MAX_GLOB_PATHS`, not at 3^n paths of up to 4 KiB each.
        let deep = format!("/h/.ssh{}", "/.*".repeat(12));
        assert!(matches!(
            glob(&tree(), &deep, Path::new("/h")),
            Err(ConfigError::TooManyFiles)
        ));
        // A directory with more names than may be looked at stops the listing.
        let mut big = MemoryFiles::new();
        for index in 0..10 {
            big = big.with_file(format!("/d/{index}"), "", 1000, 0o600);
        }
        assert!(matches!(
            big.list(Path::new("/d"), 5),
            Err(ConfigError::TooManyFiles)
        ));
        let dir = std::env::temp_dir();
        assert!(matches!(
            SystemFiles.list(&dir, 1),
            Err(ConfigError::TooManyFiles)
        ));
    }

    #[test]
    fn fnmatch_rules() {
        for (pattern, name, expected) in [
            ("*", "a", true),
            ("*", ".a", false),
            (".*", ".a", true),
            ("\\.*", ".a", true),
            ("?", ".", false),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
            ("[a-c]x", "bx", true),
            ("[a-c]x", "dx", false),
            ("[]]", "]", true),
            ("[!]]", "a", true),
            ("[", "[", true),
            ("[ab", "[ab", true),
            ("é?", "éa", true),
            ("?", "é", true),
        ] {
            assert_eq!(
                fnmatch(pattern.as_bytes(), name.as_bytes()),
                expected,
                "{pattern} {name}"
            );
        }
    }

    #[test]
    fn services_are_read() {
        let services =
            parse_services(b"ssh 22/tcp # The Secure Shell\nssh 22/udp\nhttp 80/tcp www\n");
        assert_eq!(services.get("ssh"), Some(&22));
        assert_eq!(services.get("www"), Some(&80));
    }

    #[test]
    fn special_files_are_not_waited_for() {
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
        assert!(matches!(
            SystemFiles.read(&fifo),
            Err(ConfigError::NotAFile(_))
        ));
        assert!(matches!(
            SystemFiles.read(Path::new("/dev/zero")),
            Err(ConfigError::NotAFile(_))
        ));
        assert!(matches!(
            SystemFiles.read(dir.path()).unwrap().unwrap().content,
            FileContent::Directory
        ));
        assert_eq!(SystemFiles.read(&dir.path().join("missing")).unwrap(), None);
        let big = dir.path().join("big");
        std::fs::write(
            &big,
            vec![b'#'; usize::try_from(MAX_FILE_SIZE).unwrap() + 1],
        )
        .unwrap();
        assert!(matches!(
            SystemFiles.read(&big),
            Err(ConfigError::TooLarge(_))
        ));
    }
}
