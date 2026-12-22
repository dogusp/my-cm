//! Names inside a source: item paths, file names derived from connection and folder names, and
//! the hidden names my-cm uses for temporary and deleted files.
//!
//! Every name read from a source folder is checked before it is used or shown: valid UTF-8, no
//! control or direction-changing characters, no `/`, not `.` or `..`. Names starting with a dot
//! are hidden: my-cm never loads them, and keeps its own temporary files and deleted items under
//! such names (`docs/source-format.md`, "Names").

use std::fmt;
use std::time::{Duration, SystemTime};

use my_cm_model::ConnectionId;

/// The file that describes a folder.
pub const FOLDER_FILE: &str = "folder.toml";
/// The suffix of connection files.
pub const CONNECTION_SUFFIX: &str = ".toml";
/// The prefix of a deleted item kept for Undo: `.my-cm-deleted.<uuid v7>.<original name>`.
const TRASH_PREFIX: &str = ".my-cm-deleted.";
/// The prefix of a deleted item whose Undo was asked for but could not be done, kept to be
/// brought back when the source can be written again: `.my-cm-restore.<uuid v7>.<original name>`.
/// Never swept.
const RESTORE_PREFIX: &str = ".my-cm-restore.";
/// The prefix of a temporary file or folder: `.my-cm-tmp.<uuid v7>.<final name>`.
const TEMP_PREFIX: &str = ".my-cm-tmp.";
/// The longest file name derived from a name, in bytes, before a `-<n>` suffix and `.toml`.
const MAX_STEM_BYTES: usize = 64;
/// The longest name of an entry in a folder (Linux `NAME_MAX`).
const NAME_MAX: usize = 255;
/// The longest item path, in bytes (Linux `PATH_MAX`, 4,096): deeper names are not read, so a
/// source cannot make my-cm keep or show paths of unbounded length.
pub const MAX_PATH_BYTES: usize = 4096;

/// Whether a name read from a folder may be used: at most 255 bytes, no `/`, not `.` or `..`,
/// and only characters a one-line text field takes (no control, direction-changing or invisible
/// formatting characters: `my_cm_model::is_plain_line`), since a folder's name is shown in the
/// tree.
pub(crate) fn is_valid_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name != "."
        && name != ".."
        && !name.contains('/')
        && my_cm_model::is_plain_line(name)
}

/// Whether a name is hidden (starts with a dot): never loaded.
pub(crate) fn is_hidden(name: &str) -> bool {
    name.starts_with('.')
}

/// The place of a folder or a connection file inside its source: the names from the source's
/// folder down, separated by `/`. The source's own folder is the empty path.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ItemPath(String);

impl ItemPath {
    /// The source's own folder.
    pub fn root() -> Self {
        Self(String::new())
    }

    /// Reads a path written with `/` between names, checking each name. Hidden names (starting
    /// with a dot) and paths longer than [`MAX_PATH_BYTES`] are refused: they are never items.
    pub fn parse(text: &str) -> Option<Self> {
        if text.is_empty() {
            return Some(Self::root());
        }
        if text.len() > MAX_PATH_BYTES {
            return None;
        }
        text.split('/')
            .all(|c| is_valid_component(c) && !is_hidden(c))
            .then(|| Self(text.to_owned()))
    }

    /// Whether this is the source's own folder.
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The path as text, `/` between names.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The names from the source's folder down.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|c| !c.is_empty())
    }

    /// How many names deep this is: 0 for the root, 1 for a folder or file directly in it.
    pub fn depth(&self) -> usize {
        self.components().count()
    }

    /// The last name; empty for the root.
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or("")
    }

    /// The folder this is in; the root for a top-level item and for the root itself.
    pub fn parent(&self) -> Self {
        match self.0.rfind('/') {
            Some(at) => Self(self.0[..at].to_owned()),
            None => Self::root(),
        }
    }

    /// This path with one more name, if the result is at most [`MAX_PATH_BYTES`] long. The
    /// caller has checked the name.
    pub(crate) fn child(&self, name: &str) -> Option<Self> {
        let len = self.0.len() + usize::from(!self.0.is_empty()) + name.len();
        (len <= MAX_PATH_BYTES).then(|| self.join(name))
    }

    /// A path made by moving a checked path from one checked folder to another, whose length the
    /// caller checked.
    pub(crate) fn from_trusted(text: String) -> Self {
        Self(text)
    }

    /// This path with one more name, of any length (for keys and messages, never for an item
    /// read or written). The caller has checked the name.
    pub(crate) fn join(&self, name: &str) -> Self {
        if self.0.is_empty() {
            Self(name.to_owned())
        } else {
            Self(format!("{}/{name}", self.0))
        }
    }

    /// Whether `self` is `other` or inside it.
    pub fn starts_with(&self, other: &Self) -> bool {
        other.is_root()
            || self.0 == other.0
            || (self.0.starts_with(&other.0) && self.0.as_bytes().get(other.0.len()) == Some(&b'/'))
    }
}

impl fmt::Display for ItemPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ItemPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ItemPath({:?})", self.0)
    }
}

/// The file-name stem derived from a name: lower-case ASCII letters, digits and `_`, with `-` for
/// everything else (spaces, punctuation, other scripts), runs of `-` collapsed, at most 64 bytes;
/// `fallback` when nothing is left. Lower case, so a share on a case-insensitive file system
/// (SMB) never sees two names that differ only in case.
pub fn stem_for(name: &str, fallback: &str) -> String {
    let mut stem = String::new();
    for c in name.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '_' {
            stem.push(c);
        } else if !stem.is_empty() && !stem.ends_with('-') {
            stem.push('-');
        }
        if stem.len() >= MAX_STEM_BYTES {
            break;
        }
    }
    let stem = stem.trim_end_matches('-');
    if stem.is_empty() {
        fallback.to_owned()
    } else {
        stem.to_owned()
    }
}

/// The candidates for a connection's file name, in order: `web-01.toml`, `web-01-2.toml`, … The
/// stem `folder` is skipped, so a connection never takes the name of a folder's own file.
pub(crate) fn connection_file_names(name: &str) -> impl Iterator<Item = String> {
    let stem = stem_for(name, "connection");
    let first = (stem != "folder").then(|| format!("{stem}{CONNECTION_SUFFIX}"));
    first
        .into_iter()
        .chain((2..).map(move |n| format!("{stem}-{n}{CONNECTION_SUFFIX}")))
}

/// The candidates for a folder's directory name, in order: `production`, `production-2`, …
pub(crate) fn folder_dir_names(name: &str) -> impl Iterator<Item = String> {
    let stem = stem_for(name, "folder");
    std::iter::once(stem.clone()).chain((2..).map(move |n| format!("{stem}-{n}")))
}

/// The hidden name of a temporary file or folder that becomes `final_name`.
pub(crate) fn temp_name(final_name: &str) -> String {
    let id = ConnectionId::generate();
    let mut name = format!("{TEMP_PREFIX}{id}.{final_name}");
    truncate_to_name_max(&mut name);
    name
}

/// The hidden name a deleted item is kept under until Undo expires.
pub(crate) fn trash_name(original: &str) -> String {
    let id = ConnectionId::generate();
    let mut name = format!("{TRASH_PREFIX}{id}.{original}");
    truncate_to_name_max(&mut name);
    name
}

/// The name a deleted item (`hidden`, a [`trash_name`]) is kept under once its Undo was asked
/// for and could not be done; `None` for a name that is not a deleted item's. The same length
/// as `hidden`: only the prefix changes.
pub(crate) fn restore_name(hidden: &str) -> Option<String> {
    let rest = hidden.strip_prefix(TRASH_PREFIX)?;
    Some(format!("{RESTORE_PREFIX}{rest}"))
}

/// The original name of an item kept to be brought back ([`restore_name`]); `None` for any
/// other name, or one cut short.
pub(crate) fn restore_original(name: &str) -> Option<&str> {
    original_after(RESTORE_PREFIX, name)
}

/// The original name of a deleted item, under its [`trash_name`] or its [`restore_name`];
/// `None` for any other name.
pub(crate) fn deleted_original(name: &str) -> Option<&str> {
    original_after(TRASH_PREFIX, name).or_else(|| original_after(RESTORE_PREFIX, name))
}

fn original_after<'a>(prefix: &str, name: &'a str) -> Option<&'a str> {
    let rest = name.strip_prefix(prefix)?;
    ConnectionId::parse(rest.get(..36)?).ok()?;
    rest.get(36..)?
        .strip_prefix('.')
        .filter(|original| !original.is_empty())
}

fn truncate_to_name_max(name: &mut String) {
    if name.len() > NAME_MAX {
        let mut end = NAME_MAX;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
    }
}

/// When a hidden name of ours (a temporary or a deleted item) was made; `None` for any other
/// name. The time comes from the UUID v7 in the name, not from the file's dates: a rename keeps
/// the dates of the file, and a file's dates may be set by anyone.
pub(crate) fn leftover_created(name: &str) -> Option<SystemTime> {
    let rest = name
        .strip_prefix(TRASH_PREFIX)
        .or_else(|| name.strip_prefix(TEMP_PREFIX))?;
    let id = rest.get(..36)?;
    ConnectionId::parse(id).ok()?.created()
}

/// Whether a leftover of ours is at least `age` old at `now`.
pub(crate) fn is_stale_leftover(name: &str, now: SystemTime, age: Duration) -> bool {
    leftover_created(name)
        .and_then(|created| now.duration_since(created).ok())
        .is_some_and(|elapsed| elapsed >= age)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_to_bring_back_keeps_its_name_and_is_never_swept() {
        let hidden = trash_name("web-01.toml");
        let kept = restore_name(&hidden).unwrap();
        assert_eq!(kept.len(), hidden.len());
        assert_eq!(restore_original(&kept), Some("web-01.toml"));
        assert_eq!(restore_name("web-01.toml"), None);
        assert_eq!(restore_original(&hidden), None);
        assert_eq!(restore_original(".my-cm-restore.x.web-01.toml"), None);
        assert_eq!(deleted_original(&hidden), Some("web-01.toml"));
        assert_eq!(deleted_original(&kept), Some("web-01.toml"));
        assert_eq!(deleted_original(&temp_name("web-01.toml")), None);
        let later = SystemTime::now() + Duration::from_secs(10 * 24 * 60 * 60);
        assert!(!is_stale_leftover(&kept, later, Duration::from_secs(1)));
        assert!(is_hidden(&kept));
    }

    /// A deleted item is swept after a week, not before: an Undo held on a computer away from a
    /// shared source over a weekend is not lost to another user's sweep.
    #[test]
    fn a_leftover_is_swept_after_a_week() {
        let hidden = trash_name("web-01.toml");
        let day = Duration::from_secs(24 * 60 * 60);
        let now = SystemTime::now();
        assert!(!is_stale_leftover(
            &hidden,
            now + 3 * day,
            crate::LEFTOVER_AGE
        ));
        assert!(!is_stale_leftover(
            &hidden,
            now + 6 * day,
            crate::LEFTOVER_AGE
        ));
        assert!(is_stale_leftover(
            &hidden,
            now + 8 * day,
            crate::LEFTOVER_AGE
        ));
    }

    #[test]
    fn stems_are_safe_lower_case_ascii() {
        assert_eq!(stem_for("web-01", "c"), "web-01");
        assert_eq!(stem_for("Home lab", "c"), "home-lab");
        assert_eq!(stem_for("  DB  primary!! ", "c"), "db-primary");
        assert_eq!(stem_for("../../etc/passwd", "c"), "etc-passwd");
        assert_eq!(stem_for(".hidden", "c"), "hidden");
        assert_eq!(stem_for("数据库", "connection"), "connection");
        assert_eq!(stem_for("Ünlü sunucu", "c"), "nl-sunucu");
        assert_eq!(stem_for(&"a".repeat(300), "c").len(), MAX_STEM_BYTES);
    }

    #[test]
    fn connection_names_never_take_the_folder_file() {
        let names: Vec<_> = connection_file_names("Folder").take(2).collect();
        assert_eq!(names, ["folder-2.toml", "folder-3.toml"]);
        let names: Vec<_> = connection_file_names("web 01").take(3).collect();
        assert_eq!(names, ["web-01.toml", "web-01-2.toml", "web-01-3.toml"]);
        let names: Vec<_> = folder_dir_names("Production").take(2).collect();
        assert_eq!(names, ["production", "production-2"]);
    }

    #[test]
    fn components_are_checked() {
        for good in ["web-01.toml", "Home lab", "ünlü", "a.b"] {
            assert!(is_valid_component(good), "{good}");
        }
        let long = "x".repeat(256);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\nb",
            "a\u{1b}b",
            "a\u{202e}b",
            "a\u{200b}b",
            "a\u{feff}",
            &long,
        ] {
            assert!(!is_valid_component(bad), "{bad:?}");
        }
    }

    #[test]
    fn item_paths() {
        let path = ItemPath::parse("production/web/web-01.toml").unwrap();
        assert_eq!(path.depth(), 3);
        assert_eq!(path.file_name(), "web-01.toml");
        assert_eq!(path.parent(), ItemPath::parse("production/web").unwrap());
        assert_eq!(path.parent().parent().parent(), ItemPath::root());
        assert!(path.starts_with(&ItemPath::parse("production").unwrap()));
        assert!(!path.starts_with(&ItemPath::parse("prod").unwrap()));
        assert!(path.starts_with(&ItemPath::root()));
        assert_eq!(ItemPath::root().join("a").join("b").as_str(), "a/b");
        for bad in ["/abs", "a//b", "a/../b", ".hidden/x", "a/"] {
            assert_eq!(ItemPath::parse(bad), None, "{bad}");
        }
        // The longest path is PATH_MAX.
        let name = "x".repeat(255);
        let mut path = ItemPath::root();
        while let Some(longer) = path.child(&name) {
            path = longer;
        }
        assert!(path.as_str().len() <= MAX_PATH_BYTES);
        assert!(path.as_str().len() + 256 > MAX_PATH_BYTES);
        assert_eq!(ItemPath::parse(path.as_str()), Some(path.clone()));
        assert_eq!(ItemPath::parse(&format!("{path}/{name}")), None);
        assert_eq!(
            ItemPath::root().child(&"x".repeat(MAX_PATH_BYTES + 1)),
            None
        );
    }

    #[test]
    fn leftovers_carry_their_creation_time() {
        let now = SystemTime::now();
        let trash = trash_name("web-01.toml");
        assert!(is_hidden(&trash) && trash.ends_with(".web-01.toml"));
        assert!(!is_stale_leftover(&trash, now, Duration::from_secs(60)));
        assert!(is_stale_leftover(
            &trash,
            now + Duration::from_secs(120),
            Duration::from_secs(60)
        ));
        let temp = temp_name(&"x".repeat(250));
        assert!(temp.len() <= NAME_MAX && leftover_created(&temp).is_some());
        assert_eq!(
            leftover_created(".my-cm-deleted.not-an-id.web-01.toml"),
            None
        );
        assert_eq!(leftover_created("web-01.toml"), None);
    }
}
