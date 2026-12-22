//! The values that cross between the main process and the portal helper, checked.
//!
//! Each type here can only be made through a constructor that checks it, and both sides build
//! them through these constructors: the main process when it asks, the helper when it reads the
//! request; the helper when it answers, the main process when it reads the answer. So a request
//! the main process could not have made is refused by the helper, and an answer a correct helper
//! could not have given is refused by the main process, whatever arrives on the channel.
//!
//! The rules:
//!
//! - **Text** (titles, labels, notification text) is plain: one line with no control, direction
//!   or invisible characters ([`my_cm_model::is_plain_line`], the rule every name in my-cm
//!   follows), or for a notification's body several such lines separated by `\n`; never empty
//!   where a title is needed, and never longer than its limit.
//! - **Paths** are absolute, UTF-8, plain (a path is shown to the user, and a path that cannot be
//!   shown as it is could hide what it names), at most [`MAX_PATH_LEN`] bytes, and normal: no
//!   empty, `.` or `..` components and no `/` at the end, except for `/` itself. The main
//!   process opens a chosen path itself, with `O_NOFOLLOW`, and checks what it finds.
//! - **Links** to open in the browser are `http` or `https` only, printable ASCII, with a host
//!   and without a user name or password in them (`https://bank.example@evil.example/` reads as
//!   one site and goes to another).

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The longest title of a file chooser or a notification, in bytes.
pub const MAX_TITLE_LEN: usize = 256;
/// The longest label (the accept button of a file chooser, the name of a file filter), in bytes.
pub const MAX_LABEL_LEN: usize = 128;
/// The most file filters one file chooser offers.
pub const MAX_FILTERS: usize = 16;
/// The most patterns (globs or media types) in one file filter.
pub const MAX_PATTERNS: usize = 16;
/// The longest glob pattern or media type of a filter, in bytes.
pub const MAX_PATTERN_LEN: usize = 128;
/// The longest file name a save dialog suggests, in bytes (`NAME_MAX`).
pub const MAX_FILE_NAME_LEN: usize = 255;
/// The longest path, in bytes (`PATH_MAX` without its terminating NUL).
pub const MAX_PATH_LEN: usize = 4095;
/// The most files one file chooser answer may name.
pub const MAX_CHOSEN_FILES: usize = 256;
/// The most bytes the paths of one file chooser answer may take together, so that the answer
/// fits in one message (64 KiB) with room for its framing. A selection beyond it is refused as
/// [`PortalFailure::TooManyFiles`].
pub const MAX_CHOSEN_BYTES: usize = 60 * 1024;
/// The longest notification body, in bytes.
pub const MAX_BODY_LEN: usize = 1024;
/// The longest notification key, in bytes.
pub const MAX_NOTIFICATION_KEY_LEN: usize = 64;
/// The longest link opened in the browser, in bytes. Sign-in links (OIDC authorization requests
/// with their state, nonce, PKCE challenge and scopes) stay well below it.
pub const MAX_WEB_LINK_LEN: usize = 8 * 1024;
/// The longest parent window identifier, in bytes.
pub const MAX_PARENT_WINDOW_LEN: usize = 256;
/// The longest activation token passed to the browser, in bytes.
pub const MAX_ACTIVATION_TOKEN_LEN: usize = 256;
/// The longest D-Bus error name kept from a failure (the D-Bus limit for names).
pub const MAX_ERROR_NAME_LEN: usize = 255;

/// What is wrong with a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ValueProblem {
    /// It is empty, and must not be.
    #[error("is empty")]
    Empty,
    /// It is longer than its limit.
    #[error("is longer than {max} bytes")]
    TooLong {
        /// The limit, in bytes.
        max: usize,
    },
    /// It has more items than its limit.
    #[error("has more than {max} items")]
    TooMany {
        /// The limit.
        max: usize,
    },
    /// It holds a control, direction or invisible character, or a line break where none may be.
    #[error("is not plain text")]
    NotPlain,
    /// A path that does not start at `/`.
    #[error("is not an absolute path")]
    NotAbsolute,
    /// A path with an empty, `.` or `..` component or a `/` at its end.
    #[error("is not a normal path")]
    NotNormal,
    /// A path or name that is not UTF-8.
    #[error("is not UTF-8")]
    NotUtf8,
    /// A file name holding a `/`, or that is `.` or `..`.
    #[error("is not a file name")]
    NotAFileName,
    /// A link whose scheme is not `http` or `https`.
    #[error("is not an http or https link")]
    NotWeb,
    /// A link without a host, or with a user name or password before its host.
    #[error("has no host or names a user")]
    BadAuthority,
    /// An `http` link to a host other than this computer (`127.0.0.1`, `[::1]`, `localhost`):
    /// unencrypted, so anyone on the way could read or change what the browser gets.
    #[error("is an unencrypted http link to another computer")]
    NotLoopback,
    /// A value that must be printable ASCII without spaces and is not.
    #[error("is not printable ASCII")]
    NotAscii,
    /// A parent window identifier that is neither `x11:<hex>` nor `wayland:<handle>`.
    #[error("is not an x11 or wayland window identifier")]
    BadWindow,
    /// A notification key with other characters than ASCII letters, digits, `-`, `_` and `.`.
    #[error("has characters a notification key does not take")]
    BadKey,
}

/// A value that was refused, and which one it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the {what} {problem}")]
pub struct ValueError {
    /// Which value, in words (`"title"`, `"chosen path"`…).
    pub what: &'static str,
    /// What is wrong with it.
    pub problem: ValueProblem,
}

impl ValueError {
    pub(crate) const fn new(what: &'static str, problem: ValueProblem) -> Self {
        Self { what, problem }
    }
}

/// Checks a one-line text: not empty unless `may_be_empty`, at most `max` bytes, plain.
fn check_line(
    what: &'static str,
    text: &str,
    max: usize,
    may_be_empty: bool,
) -> Result<(), ValueError> {
    if text.is_empty() && !may_be_empty {
        return Err(ValueError::new(what, ValueProblem::Empty));
    }
    if text.len() > max {
        return Err(ValueError::new(what, ValueProblem::TooLong { max }));
    }
    if !my_cm_model::is_plain_line(text) {
        return Err(ValueError::new(what, ValueProblem::NotPlain));
    }
    Ok(())
}

/// Checks a text of plain lines separated by `\n`, at most `max` bytes.
fn check_lines(what: &'static str, text: &str, max: usize) -> Result<(), ValueError> {
    if text.len() > max {
        return Err(ValueError::new(what, ValueProblem::TooLong { max }));
    }
    if !text.split('\n').all(my_cm_model::is_plain_line) {
        return Err(ValueError::new(what, ValueProblem::NotPlain));
    }
    Ok(())
}

/// Checks an absolute, normal, plain UTF-8 path of at most [`MAX_PATH_LEN`] bytes.
fn check_path(what: &'static str, path: &Path) -> Result<(), ValueError> {
    let Some(text) = path.to_str() else {
        return Err(ValueError::new(what, ValueProblem::NotUtf8));
    };
    if text.is_empty() {
        return Err(ValueError::new(what, ValueProblem::Empty));
    }
    if text.len() > MAX_PATH_LEN {
        return Err(ValueError::new(
            what,
            ValueProblem::TooLong { max: MAX_PATH_LEN },
        ));
    }
    // NUL is a control character, so this also keeps out the one byte no path can hold.
    if !my_cm_model::is_plain_line(text) {
        return Err(ValueError::new(what, ValueProblem::NotPlain));
    }
    if !text.starts_with('/') {
        return Err(ValueError::new(what, ValueProblem::NotAbsolute));
    }
    if text == "/" {
        return Ok(());
    }
    // `Path::components` hides empty and `.` components, so the text is split by hand.
    let normal = text.strip_prefix('/').is_some_and(|rest| {
        rest.split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
    });
    if !normal {
        return Err(ValueError::new(what, ValueProblem::NotNormal));
    }
    Ok(())
}

/// A path chosen in a file chooser, or a folder a file chooser starts in: absolute, normal,
/// plain UTF-8, at most [`MAX_PATH_LEN`] bytes (module documentation).
///
/// It names what the user chose; it is not proof of anything about the file, which can change
/// or be swapped between the choice and the open. Code that opens a chosen path follows these
/// rules:
///
/// - **off the interface's runtime thread** (`spawn_blocking` or a thread of its own): the path
///   may be on a network share (NFS, SMB) or a FUSE file system that hangs;
/// - open it with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (and `O_RDONLY` to read): no symbolic
///   link is followed at the last component, a FIFO or device does not block the open, and the
///   descriptor never reaches a child;
/// - `fstat` the descriptor (never the path) and refuse anything but the expected type
///   (a regular file to import, a directory for a source folder), then clear `O_NONBLOCK`;
/// - read with a bound (the importer's own size limit), never "to the end";
/// - save by writing a temporary file in the same folder and renaming it over the target
///   (as sources do), so a failed or interrupted save never leaves half a file, and never
///   follow a link at the target.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PortalPath(PathBuf);

impl PortalPath {
    /// The path, if it follows the rules.
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, ValueError> {
        let path = path.into();
        check_path("path", &path)?;
        Ok(Self(path))
    }

    /// The path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// The path as text (it is always UTF-8).
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Checked to be UTF-8 at construction; the fallback is never taken.
        self.0.to_str().unwrap_or_default()
    }

    /// The path, unwrapped.
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl fmt::Debug for PortalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// What a file chooser asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChooserKind {
    /// One existing file.
    OpenFile,
    /// One or more existing files.
    OpenFiles,
    /// One existing folder. Needs version 3 of the file chooser portal (xdg-desktop-portal 1.8,
    /// 2020); an older portal answers [`PortalFailure::Unsupported`].
    OpenFolder,
    /// A place to save one file, which may not exist yet.
    SaveFile,
}

/// One pattern of a [`FileFilter`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FilterPattern {
    /// A shell glob on the file name, such as `*.rdp` (case-sensitive, as the portal says).
    Glob(String),
    /// A media type, such as `text/plain`.
    MediaType(String),
}

impl FilterPattern {
    /// A glob pattern: a plain line of at most [`MAX_PATTERN_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn glob(pattern: impl Into<String>) -> Result<Self, ValueError> {
        let pattern = pattern.into();
        check_line("filter pattern", &pattern, MAX_PATTERN_LEN, false)?;
        Ok(Self::Glob(pattern))
    }

    /// A media type: printable ASCII without spaces, at most [`MAX_PATTERN_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn media_type(media_type: impl Into<String>) -> Result<Self, ValueError> {
        let media_type = media_type.into();
        if media_type.is_empty() {
            return Err(ValueError::new("media type", ValueProblem::Empty));
        }
        if media_type.len() > MAX_PATTERN_LEN {
            return Err(ValueError::new(
                "media type",
                ValueProblem::TooLong {
                    max: MAX_PATTERN_LEN,
                },
            ));
        }
        if !crate::text::is_printable_ascii(&media_type, MAX_PATTERN_LEN) {
            return Err(ValueError::new("media type", ValueProblem::NotAscii));
        }
        Ok(Self::MediaType(media_type))
    }

    /// The pattern's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Glob(text) | Self::MediaType(text) => text,
        }
    }
}

/// A named set of patterns the user can pick in a file chooser ("Connection files").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileFilter {
    label: String,
    patterns: Vec<FilterPattern>,
}

impl FileFilter {
    /// A filter shown as `label` (a plain line of at most [`MAX_LABEL_LEN`] bytes) that matches
    /// any of `patterns` (1 to [`MAX_PATTERNS`]).
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn new(label: impl Into<String>, patterns: Vec<FilterPattern>) -> Result<Self, ValueError> {
        let label = label.into();
        check_line("filter label", &label, MAX_LABEL_LEN, false)?;
        if patterns.is_empty() {
            return Err(ValueError::new("filter", ValueProblem::Empty));
        }
        if patterns.len() > MAX_PATTERNS {
            return Err(ValueError::new(
                "filter",
                ValueProblem::TooMany { max: MAX_PATTERNS },
            ));
        }
        // Patterns are only made through their checked constructors.
        Ok(Self { label, patterns })
    }

    /// The label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The patterns.
    #[must_use]
    pub fn patterns(&self) -> &[FilterPattern] {
        &self.patterns
    }
}

/// The window a portal dialog belongs to, as the portals name it: `x11:<XID in hex>` or
/// `wayland:<handle exported with xdg-foreign>`. With it the desktop keeps the dialog above
/// my-cm's window and modal to it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParentWindow(String);

impl ParentWindow {
    /// An X11 window.
    #[must_use]
    pub fn x11(window: u32) -> Self {
        Self(format!("x11:{window:x}"))
    }

    /// A Wayland toplevel exported with `xdg-foreign` (`zxdg_exporter_v2`): its handle,
    /// printable ASCII of at most [`MAX_PARENT_WINDOW_LEN`] bytes with the prefix.
    ///
    /// # Errors
    ///
    /// [`ValueError`] when the handle is empty, too long or not printable ASCII.
    pub fn wayland(handle: &str) -> Result<Self, ValueError> {
        Self::parse(&format!("wayland:{handle}"))
    }

    /// An identifier in the portals' form.
    ///
    /// # Errors
    ///
    /// [`ValueError`] when it is not `x11:` and 1 to 16 hexadecimal digits, or `wayland:` and a
    /// printable ASCII handle, within [`MAX_PARENT_WINDOW_LEN`] bytes.
    pub fn parse(identifier: &str) -> Result<Self, ValueError> {
        const WHAT: &str = "parent window";
        if identifier.len() > MAX_PARENT_WINDOW_LEN {
            return Err(ValueError::new(
                WHAT,
                ValueProblem::TooLong {
                    max: MAX_PARENT_WINDOW_LEN,
                },
            ));
        }
        let valid = match identifier.split_once(':') {
            Some(("x11", xid)) => {
                (1..=16).contains(&xid.len()) && xid.bytes().all(|b| b.is_ascii_hexdigit())
            }
            Some(("wayland", handle)) => {
                crate::text::is_printable_ascii(handle, MAX_PARENT_WINDOW_LEN)
            }
            _ => false,
        };
        if valid {
            Ok(Self(identifier.to_owned()))
        } else {
            Err(ValueError::new(WHAT, ValueProblem::BadWindow))
        }
    }

    /// The identifier in the portals' form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A file chooser to show.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileChooserRequest {
    kind: ChooserKind,
    title: String,
    accept_label: Option<String>,
    filters: Vec<FileFilter>,
    current_folder: Option<PortalPath>,
    suggested_name: Option<String>,
    parent: Option<ParentWindow>,
}

impl FileChooserRequest {
    /// A file chooser of `kind` titled `title` (a plain line of 1 to [`MAX_TITLE_LEN`] bytes).
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn new(kind: ChooserKind, title: impl Into<String>) -> Result<Self, ValueError> {
        let title = title.into();
        check_line("title", &title, MAX_TITLE_LEN, false)?;
        Ok(Self {
            kind,
            title,
            accept_label: None,
            filters: Vec::new(),
            current_folder: None,
            suggested_name: None,
            parent: None,
        })
    }

    /// The label of the accept button ("Import"), a plain line of 1 to [`MAX_LABEL_LEN`] bytes;
    /// the desktop's own ("Open", "Save") otherwise. Use `_` before the access key, as the
    /// portal says.
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn with_accept_label(mut self, label: impl Into<String>) -> Result<Self, ValueError> {
        let label = label.into();
        check_line("accept label", &label, MAX_LABEL_LEN, false)?;
        self.accept_label = Some(label);
        Ok(self)
    }

    /// Adds a filter; the first one added is selected at first. At most [`MAX_FILTERS`].
    ///
    /// # Errors
    ///
    /// [`ValueError`] when there are already [`MAX_FILTERS`].
    pub fn with_filter(mut self, filter: FileFilter) -> Result<Self, ValueError> {
        if self.filters.len() == MAX_FILTERS {
            return Err(ValueError::new(
                "filters",
                ValueProblem::TooMany { max: MAX_FILTERS },
            ));
        }
        self.filters.push(filter);
        Ok(self)
    }

    /// The folder the chooser starts in. The desktop may ignore it.
    #[must_use]
    pub fn with_current_folder(mut self, folder: PortalPath) -> Self {
        self.current_folder = Some(folder);
        self
    }

    /// The file name a save dialog suggests: a plain line of 1 to [`MAX_FILE_NAME_LEN`] bytes
    /// without `/`, and not `.` or `..`. Only for [`ChooserKind::SaveFile`].
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong, or when the chooser does not save.
    pub fn with_suggested_name(mut self, name: impl Into<String>) -> Result<Self, ValueError> {
        const WHAT: &str = "suggested file name";
        let name = name.into();
        if self.kind != ChooserKind::SaveFile {
            return Err(ValueError::new(WHAT, ValueProblem::NotAFileName));
        }
        check_line(WHAT, &name, MAX_FILE_NAME_LEN, false)?;
        if name.contains('/') || name == "." || name == ".." {
            return Err(ValueError::new(WHAT, ValueProblem::NotAFileName));
        }
        self.suggested_name = Some(name);
        Ok(self)
    }

    /// The window the dialog belongs to.
    #[must_use]
    pub fn with_parent(mut self, parent: ParentWindow) -> Self {
        self.parent = Some(parent);
        self
    }

    /// What it asks for.
    #[must_use]
    pub fn kind(&self) -> ChooserKind {
        self.kind
    }

    /// Its title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The accept button's label, if set.
    #[must_use]
    pub fn accept_label(&self) -> Option<&str> {
        self.accept_label.as_deref()
    }

    /// Its filters.
    #[must_use]
    pub fn filters(&self) -> &[FileFilter] {
        &self.filters
    }

    /// The folder it starts in, if set.
    #[must_use]
    pub fn current_folder(&self) -> Option<&PortalPath> {
        self.current_folder.as_ref()
    }

    /// The suggested file name of a save dialog, if set.
    #[must_use]
    pub fn suggested_name(&self) -> Option<&str> {
        self.suggested_name.as_deref()
    }

    /// The parent window, if set.
    #[must_use]
    pub fn parent(&self) -> Option<&ParentWindow> {
        self.parent.as_ref()
    }
}

/// What the user chose in a file chooser: at least one path, exactly one unless the chooser
/// was [`ChooserKind::OpenFiles`], at most [`MAX_CHOSEN_FILES`] and [`MAX_CHOSEN_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChosenFiles(Vec<PortalPath>);

impl ChosenFiles {
    /// The answer to a chooser of `kind`.
    ///
    /// # Errors
    ///
    /// [`ValueError`] when there are none, more than one for a chooser of one, or more than the
    /// limits allow.
    pub fn new(kind: ChooserKind, paths: Vec<PortalPath>) -> Result<Self, ValueError> {
        const WHAT: &str = "chosen files";
        if paths.is_empty() {
            return Err(ValueError::new(WHAT, ValueProblem::Empty));
        }
        let max = if kind == ChooserKind::OpenFiles {
            MAX_CHOSEN_FILES
        } else {
            1
        };
        if paths.len() > max {
            return Err(ValueError::new(WHAT, ValueProblem::TooMany { max }));
        }
        let bytes: usize = paths.iter().map(|p| p.as_str().len()).sum();
        if bytes > MAX_CHOSEN_BYTES {
            return Err(ValueError::new(
                WHAT,
                ValueProblem::TooLong {
                    max: MAX_CHOSEN_BYTES,
                },
            ));
        }
        Ok(Self(paths))
    }

    /// The paths, in the order the desktop gave them.
    #[must_use]
    pub fn paths(&self) -> &[PortalPath] {
        &self.0
    }

    /// The paths, unwrapped.
    #[must_use]
    pub fn into_paths(self) -> Vec<PortalPath> {
        self.0
    }
}

/// How urgent a notification is; the desktop decides what that means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum NotificationPriority {
    /// Background information.
    Low,
    /// The default.
    #[default]
    Normal,
    /// Something the user should see soon.
    High,
    /// Something the user must see now.
    Urgent,
}

impl NotificationPriority {
    /// The portal's name for it.
    pub(crate) fn as_portal_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }
}

/// Names a notification so that a later one with the same key replaces it and it can be
/// withdrawn: 1 to [`MAX_NOTIFICATION_KEY_LEN`] ASCII letters, digits, `-`, `_` and `.`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NotificationKey(String);

impl NotificationKey {
    /// The key, if it follows the rule.
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn new(key: impl Into<String>) -> Result<Self, ValueError> {
        const WHAT: &str = "notification key";
        let key = key.into();
        if key.is_empty() {
            return Err(ValueError::new(WHAT, ValueProblem::Empty));
        }
        if key.len() > MAX_NOTIFICATION_KEY_LEN {
            return Err(ValueError::new(
                WHAT,
                ValueProblem::TooLong {
                    max: MAX_NOTIFICATION_KEY_LEN,
                },
            ));
        }
        if !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ValueError::new(WHAT, ValueProblem::BadKey));
        }
        Ok(Self(key))
    }

    /// The key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A desktop notification. Its text is composed by my-cm and never quotes what a server wrote
/// (DESIGN): the portal shows it outside my-cm's window, where nothing marks it as remote text.
///
/// **No markup reaches the desktop.** The portal's `title` and `body` are plain text, and the
/// specification says they "must not contain markup"; but `xdg-desktop-portal` passes them to
/// the desktop's backend unchanged (seen on KDE Plasma 6.8 with xdg-desktop-portal 1.22.2:
/// `<b>` and `&amp;` arrive as written), and a backend built on a notification server with
/// `body-markup` (Plasma's has it) may read them as markup. Text my-cm composes may include
/// names from a shared source, written by someone else. So `<`, `>` and `&` are replaced by
/// look-alikes that no server reads as markup (`‹`, `›`, `＆`): the text reads the same under
/// either interpretation. Escaping instead (`&lt;`) would show the entities on a backend that
/// takes the text as plain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Notification {
    key: NotificationKey,
    title: String,
    body: String,
    priority: NotificationPriority,
}

impl Notification {
    /// A notification named `key`, with a `title` (a plain line of 1 to [`MAX_TITLE_LEN`] bytes)
    /// and a `body` (plain lines separated by `\n`, at most [`MAX_BODY_LEN`] bytes, may be empty).
    ///
    /// `<`, `>` and `&` are replaced first (type documentation), and the limits are counted
    /// after the replacement: each of them takes 3 bytes in UTF-8 instead of 1.
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn new(
        key: NotificationKey,
        title: impl Into<String>,
        body: impl Into<String>,
        priority: NotificationPriority,
    ) -> Result<Self, ValueError> {
        let title = without_markup(&title.into());
        let body = without_markup(&body.into());
        check_line("notification title", &title, MAX_TITLE_LEN, false)?;
        check_lines("notification body", &body, MAX_BODY_LEN)?;
        Ok(Self {
            key,
            title,
            body,
            priority,
        })
    }

    /// Its key.
    #[must_use]
    pub fn key(&self) -> &NotificationKey {
        &self.key
    }

    /// Its title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Its body; may be empty.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Its priority.
    #[must_use]
    pub fn priority(&self) -> NotificationPriority {
        self.priority
    }
}

/// `text` with the characters that start markup (`<`, `>`, `&`) replaced by look-alikes that do
/// not (U+2039, U+203A, U+FF06). Applying it twice changes nothing more.
fn without_markup(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '<' => '\u{2039}',
            '>' => '\u{203a}',
            '&' => '\u{ff06}',
            other => other,
        })
        .collect()
}

/// A link to open in the user's browser (an OIDC sign-in page): `https` to any host, or `http`
/// to this computer only (`127.0.0.1`, `[::1]`, `localhost`: the redirect to the local listener
/// of an OIDC sign-in, RFC 8252 7.3); printable ASCII, a host and no user name or password
/// before it, at most [`MAX_WEB_LINK_LEN`] bytes.
///
/// The scheme and host are compared without regard to case, as RFC 3986 says; the link is
/// passed on as it was given.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WebLink(String);

impl WebLink {
    /// The link, if it follows the rules.
    ///
    /// # Errors
    ///
    /// [`ValueError`] naming what is wrong.
    pub fn new(link: impl Into<String>) -> Result<Self, ValueError> {
        const WHAT: &str = "link";
        let link = link.into();
        if link.is_empty() {
            return Err(ValueError::new(WHAT, ValueProblem::Empty));
        }
        if link.len() > MAX_WEB_LINK_LEN {
            return Err(ValueError::new(
                WHAT,
                ValueProblem::TooLong {
                    max: MAX_WEB_LINK_LEN,
                },
            ));
        }
        if !crate::text::is_printable_ascii(&link, MAX_WEB_LINK_LEN) {
            return Err(ValueError::new(WHAT, ValueProblem::NotAscii));
        }
        let Some((scheme, rest)) = link.split_once("://") else {
            return Err(ValueError::new(WHAT, ValueProblem::NotWeb));
        };
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return Err(ValueError::new(WHAT, ValueProblem::NotWeb));
        }
        // The authority runs to the first `/`, `?` or `#` (RFC 3986, 3.2).
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        // A host is needed, and nothing before it: `@` may only appear in the authority as the
        // end of user information, which a sign-in link never has.
        let host = authority
            .rsplit_once(':')
            .map_or(authority, |(host, port)| {
                // A port is digits; anything else after a colon is part of an IPv6 literal.
                if port.bytes().all(|b| b.is_ascii_digit()) {
                    host
                } else {
                    authority
                }
            });
        if host.is_empty() || authority.contains('@') {
            return Err(ValueError::new(WHAT, ValueProblem::BadAuthority));
        }
        let loopback = ["127.0.0.1", "[::1]", "localhost"]
            .iter()
            .any(|name| host.eq_ignore_ascii_case(name));
        if scheme.eq_ignore_ascii_case("http") && !loopback {
            return Err(ValueError::new(WHAT, ValueProblem::NotLoopback));
        }
        Ok(Self(link))
    }

    /// The link.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An XDG activation token (Wayland) or startup notification ID (X11) passed on to the program
/// a portal starts, so that the desktop lets it take the focus: printable ASCII without spaces,
/// 1 to [`MAX_ACTIVATION_TOKEN_LEN`] bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ActivationToken(String);

impl ActivationToken {
    /// The token, if it follows the rule.
    ///
    /// # Errors
    ///
    /// [`ValueError`] when it is empty, too long or not printable ASCII.
    pub fn new(token: impl Into<String>) -> Result<Self, ValueError> {
        const WHAT: &str = "activation token";
        let token = token.into();
        if token.is_empty() {
            return Err(ValueError::new(WHAT, ValueProblem::Empty));
        }
        if token.len() > MAX_ACTIVATION_TOKEN_LEN {
            return Err(ValueError::new(
                WHAT,
                ValueProblem::TooLong {
                    max: MAX_ACTIVATION_TOKEN_LEN,
                },
            ));
        }
        if !crate::text::is_printable_ascii(&token, MAX_ACTIVATION_TOKEN_LEN) {
            return Err(ValueError::new(WHAT, ValueProblem::NotAscii));
        }
        Ok(Self(token))
    }

    /// The token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ActivationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not a secret, but nothing a log needs: only that there was one.
        f.write_str("ActivationToken(..)")
    }
}

/// A link to open, with what the browser needs to come to the front.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OpenLinkRequest {
    link: WebLink,
    parent: Option<ParentWindow>,
    activation_token: Option<ActivationToken>,
}

impl OpenLinkRequest {
    /// Opens `link`.
    #[must_use]
    pub fn new(link: WebLink) -> Self {
        Self {
            link,
            parent: None,
            activation_token: None,
        }
    }

    /// The window that asked, for a dialog the desktop may show first.
    #[must_use]
    pub fn with_parent(mut self, parent: ParentWindow) -> Self {
        self.parent = Some(parent);
        self
    }

    /// A token that lets the browser take the focus.
    #[must_use]
    pub fn with_activation_token(mut self, token: ActivationToken) -> Self {
        self.activation_token = Some(token);
        self
    }

    /// The link.
    #[must_use]
    pub fn link(&self) -> &WebLink {
        &self.link
    }

    /// The parent window, if set.
    #[must_use]
    pub fn parent(&self) -> Option<&ParentWindow> {
        self.parent.as_ref()
    }

    /// The activation token, if set.
    #[must_use]
    pub fn activation_token(&self) -> Option<&ActivationToken> {
        self.activation_token.as_ref()
    }
}

/// Why a portal call did not do what was asked. A closed set: no text of the portal's crosses
/// to the main process, only this and, for the log, the D-Bus error name ([`DbusErrorName`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum PortalFailure {
    /// No `xdg-desktop-portal` runs on the session bus, or it lacks this portal.
    #[error("the desktop has no portal for this (xdg-desktop-portal)")]
    Missing,
    /// The bus could not start the portal.
    #[error("the desktop's portal (xdg-desktop-portal) could not be started")]
    NotStarted,
    /// The portal refused (`AccessDenied`, `NotAllowed`).
    #[error("the desktop's portal refused")]
    Denied,
    /// The portal is too old for what was asked (a folder chooser needs version 3).
    #[error("the desktop's portal is too old for this")]
    Unsupported,
    /// The user dismissed the dialog.
    #[error("the dialog was dismissed")]
    Cancelled,
    /// The portal ended the interaction without saying why.
    #[error("the desktop's portal ended the request")]
    Ended,
    /// The portal did not answer in time.
    #[error("the desktop's portal did not answer in time")]
    TimedOut,
    /// The portal's answer did not make sense.
    #[error("the desktop's portal gave an answer my-cm cannot use")]
    InvalidAnswer,
    /// The file chooser gave something that is not a file on this computer, or whose name
    /// cannot be shown as plain text.
    #[error("the chosen file is not a local file with a plain-text name")]
    NotLocal,
    /// The file chooser gave more files than my-cm takes at once.
    #[error("more files were chosen than my-cm takes at once")]
    TooManyFiles,
    /// The portal failed in another way.
    #[error("the desktop's portal failed")]
    Failed,
}

/// The name of a D-Bus error (`org.freedesktop.portal.Error.NotAllowed`), for the log: at most
/// [`MAX_ERROR_NAME_LEN`] bytes of ASCII letters, digits, `_` and `.`, which is all a D-Bus
/// name may hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DbusErrorName(String);

impl DbusErrorName {
    /// The name, if it is one.
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        let valid = !name.is_empty()
            && name.len() <= MAX_ERROR_NAME_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'));
        valid.then(|| Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A portal call that did not do what was asked: why, and the D-Bus error name if there was
/// one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{failure}")]
pub struct PortalError {
    /// Why.
    pub failure: PortalFailure,
    /// The D-Bus error the portal or the bus answered, for the log.
    pub dbus_error: Option<DbusErrorName>,
}

impl PortalError {
    /// A failure without a D-Bus error.
    #[must_use]
    pub const fn new(failure: PortalFailure) -> Self {
        Self {
            failure,
            dbus_error: None,
        }
    }
}

impl From<PortalFailure> for PortalError {
    fn from(failure: PortalFailure) -> Self {
        Self::new(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_must_be_absolute_normal_plain_and_bounded() {
        for good in ["/", "/home/user/import.rdp", "/a b/ü/c.d", "/x"] {
            assert!(PortalPath::new(good).is_ok(), "{good:?}");
        }
        let cases = [
            ("", ValueProblem::Empty),
            ("relative/path", ValueProblem::NotAbsolute),
            ("./x", ValueProblem::NotAbsolute),
            ("/a//b", ValueProblem::NotNormal),
            ("/a/./b", ValueProblem::NotNormal),
            ("/a/../etc/shadow", ValueProblem::NotNormal),
            ("/a/", ValueProblem::NotNormal),
            ("//", ValueProblem::NotNormal),
            ("/a\0b", ValueProblem::NotPlain),
            ("/a\nb", ValueProblem::NotPlain),
            ("/a\u{1b}[31mb", ValueProblem::NotPlain),
            ("/\u{202e}fdp.exe", ValueProblem::NotPlain),
            ("/a\u{200b}", ValueProblem::NotPlain),
            ("/a\u{85}", ValueProblem::NotPlain),
        ];
        for (bad, problem) in cases {
            assert_eq!(
                PortalPath::new(bad).map_err(|e| e.problem),
                Err(problem),
                "{bad:?}"
            );
        }
        let long = format!("/{}", "a".repeat(MAX_PATH_LEN));
        assert_eq!(
            PortalPath::new(long).map_err(|e| e.problem),
            Err(ValueProblem::TooLong { max: MAX_PATH_LEN })
        );
        let longest = format!("/{}", "a".repeat(MAX_PATH_LEN - 1));
        assert!(PortalPath::new(longest).is_ok());
    }

    #[test]
    fn a_path_that_is_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff"));
        assert_eq!(
            PortalPath::new(path).map_err(|e| e.problem),
            Err(ValueProblem::NotUtf8)
        );
    }

    #[test]
    fn chosen_files_follow_the_chooser_kind_and_bounds() -> Result<(), ValueError> {
        let one = PortalPath::new("/a")?;
        let two = PortalPath::new("/b")?;
        assert!(ChosenFiles::new(ChooserKind::OpenFile, vec![one.clone()]).is_ok());
        assert_eq!(
            ChosenFiles::new(ChooserKind::OpenFile, vec![one.clone(), two.clone()])
                .map_err(|e| e.problem),
            Err(ValueProblem::TooMany { max: 1 })
        );
        assert!(ChosenFiles::new(ChooserKind::OpenFiles, vec![one.clone(), two]).is_ok());
        assert_eq!(
            ChosenFiles::new(ChooserKind::SaveFile, vec![]).map_err(|e| e.problem),
            Err(ValueProblem::Empty)
        );
        let many = vec![one; MAX_CHOSEN_FILES + 1];
        assert_eq!(
            ChosenFiles::new(ChooserKind::OpenFiles, many).map_err(|e| e.problem),
            Err(ValueProblem::TooMany {
                max: MAX_CHOSEN_FILES
            })
        );
        let big = PortalPath::new(format!("/{}", "a".repeat(MAX_PATH_LEN - 1)))?;
        let heavy = vec![big; MAX_CHOSEN_BYTES / MAX_PATH_LEN + 1];
        assert_eq!(
            ChosenFiles::new(ChooserKind::OpenFiles, heavy).map_err(|e| e.problem),
            Err(ValueProblem::TooLong {
                max: MAX_CHOSEN_BYTES
            })
        );
        Ok(())
    }

    #[test]
    fn requests_check_their_text() -> Result<(), ValueError> {
        assert!(FileChooserRequest::new(ChooserKind::OpenFile, "").is_err());
        assert!(FileChooserRequest::new(ChooserKind::OpenFile, "a\nb").is_err());
        assert!(
            FileChooserRequest::new(ChooserKind::OpenFile, "x".repeat(MAX_TITLE_LEN + 1)).is_err()
        );
        let request = FileChooserRequest::new(ChooserKind::OpenFiles, "Import connections")?
            .with_accept_label("_Import")?
            .with_filter(FileFilter::new(
                "Remote Desktop files",
                vec![
                    FilterPattern::glob("*.rdp")?,
                    FilterPattern::media_type("application/x-rdp")?,
                ],
            )?)?;
        assert_eq!(request.filters().len(), 1);
        assert!(request.clone().with_suggested_name("a.toml").is_err());
        let save = FileChooserRequest::new(ChooserKind::SaveFile, "Export")?;
        assert!(save.clone().with_suggested_name("export.csv").is_ok());
        for bad in ["", ".", "..", "a/b", "a\u{202e}b"] {
            assert!(save.clone().with_suggested_name(bad).is_err(), "{bad:?}");
        }
        assert!(FilterPattern::media_type("text plain").is_err());
        assert!(FilterPattern::glob("*\u{1b}").is_err());
        assert!(FileFilter::new("x", vec![]).is_err());
        let mut too_many = FileChooserRequest::new(ChooserKind::OpenFile, "t")?;
        for _ in 0..MAX_FILTERS {
            too_many =
                too_many.with_filter(FileFilter::new("f", vec![FilterPattern::glob("*")?])?)?;
        }
        assert!(
            too_many
                .with_filter(FileFilter::new("f", vec![FilterPattern::glob("*")?])?)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn notifications_are_plain_and_bounded() -> Result<(), ValueError> {
        let key = NotificationKey::new("session-ended.42")?;
        assert!(
            Notification::new(
                key.clone(),
                "Session ended",
                "web01\nby the server",
                NotificationPriority::Normal
            )
            .is_ok()
        );
        assert!(
            Notification::new(key.clone(), "Session ended", "", NotificationPriority::Low).is_ok()
        );
        assert!(Notification::new(key.clone(), "", "b", NotificationPriority::Low).is_err());
        assert!(Notification::new(key.clone(), "t\n", "b", NotificationPriority::Low).is_err());
        assert!(Notification::new(key.clone(), "t", "a\r\nb", NotificationPriority::Low).is_err());
        assert!(
            Notification::new(
                key.clone(),
                "t",
                "\u{1b}]8;;http://x\u{7}",
                NotificationPriority::Low
            )
            .is_err()
        );
        assert!(
            Notification::new(
                key.clone(),
                "t",
                "x".repeat(MAX_BODY_LEN + 1),
                NotificationPriority::Low
            )
            .is_err()
        );
        assert!(
            Notification::new(
                key,
                "x".repeat(MAX_TITLE_LEN + 1),
                "b",
                NotificationPriority::Low
            )
            .is_err()
        );
        for bad in [
            "",
            "a b",
            "a/b",
            "ü",
            &"k".repeat(MAX_NOTIFICATION_KEY_LEN + 1),
        ] {
            assert!(NotificationKey::new(bad).is_err(), "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn notification_text_carries_no_markup() -> Result<(), ValueError> {
        let notification = Notification::new(
            NotificationKey::new("k")?,
            "Tom & Jerry <b>x</b>",
            "<a href=\"https://example.org\">link</a> &amp; &lt;i&gt;",
            NotificationPriority::Normal,
        )?;
        for text in [notification.title(), notification.body()] {
            assert!(!text.contains(['<', '>', '&']), "{text:?}");
        }
        assert_eq!(
            notification.title(),
            "Tom \u{ff06} Jerry \u{2039}b\u{203a}x\u{2039}/b\u{203a}"
        );
        // What the helper checks again on its side comes out the same.
        let again = Notification::new(
            notification.key().clone(),
            notification.title(),
            notification.body(),
            notification.priority(),
        )?;
        assert_eq!(again, notification);
        // The look-alikes are longer: the bound is checked on what is sent.
        let full = "&".repeat(MAX_TITLE_LEN);
        assert!(
            Notification::new(
                NotificationKey::new("k")?,
                full,
                "",
                NotificationPriority::Low
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn only_https_links_and_http_to_this_computer_open() {
        for good in [
            "https://login.example.org/authorize?client_id=x&state=y",
            "HTTPS://login.example.org",
            "http://127.0.0.1:8250/oidc/callback",
            "http://127.0.0.1/",
            "http://[::1]:8250/oidc/callback",
            "http://[::1]",
            "http://localhost:8250/oidc/callback",
            "HTTP://LOCALHOST:8250",
            "http://localhost?x=1",
            "https://[::1]:8443/x",
            "https://example.org#frag",
        ] {
            assert!(WebLink::new(good).is_ok(), "{good:?}");
        }
        let cases = [
            ("", ValueProblem::Empty),
            ("file:///etc/passwd", ValueProblem::NotWeb),
            ("ssh://host", ValueProblem::NotWeb),
            ("javascript:alert(1)", ValueProblem::NotWeb),
            ("https:example.org", ValueProblem::NotWeb),
            ("data://text/html,x", ValueProblem::NotWeb),
            ("https://", ValueProblem::BadAuthority),
            ("https:///path", ValueProblem::BadAuthority),
            ("https://:443/", ValueProblem::BadAuthority),
            (
                "https://bank.example@evil.example/",
                ValueProblem::BadAuthority,
            ),
            ("https://a b", ValueProblem::NotAscii),
            ("https://exämple.org", ValueProblem::NotAscii),
            ("https://example.org/\u{202e}", ValueProblem::NotAscii),
            (
                "http://login.example.org/authorize",
                ValueProblem::NotLoopback,
            ),
            ("http://127.0.0.2:8250/", ValueProblem::NotLoopback),
            ("http://localhost.example.org/", ValueProblem::NotLoopback),
            ("http://localhost./", ValueProblem::NotLoopback),
            ("http://[::2]/", ValueProblem::NotLoopback),
            ("http://[::ffff:127.0.0.1]/", ValueProblem::NotLoopback),
            ("http://0.0.0.0:8250/", ValueProblem::NotLoopback),
            ("http://2130706433/", ValueProblem::NotLoopback),
        ];
        for (bad, problem) in cases {
            assert_eq!(
                WebLink::new(bad).map_err(|e| e.problem),
                Err(problem),
                "{bad:?}"
            );
        }
        let long = format!("https://example.org/{}", "a".repeat(MAX_WEB_LINK_LEN));
        assert!(WebLink::new(long).is_err());
    }

    #[test]
    fn parent_windows_take_the_portal_forms_only() {
        assert_eq!(ParentWindow::x11(0x3a0_0007).as_str(), "x11:3a00007");
        assert!(ParentWindow::wayland("abc-123_XYZ").is_ok());
        for good in ["x11:1", "x11:ffffffffffffffff", "wayland:h"] {
            assert!(ParentWindow::parse(good).is_ok(), "{good:?}");
        }
        for bad in [
            "",
            "x11:",
            "x11:0x1f",
            "x11:zz",
            "x11:12345678901234567",
            "wayland:",
            "wayland:a b",
            "mir:1",
            "x11",
        ] {
            assert!(ParentWindow::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn error_names_are_dbus_names_only() {
        assert!(DbusErrorName::new("org.freedesktop.portal.Error.NotAllowed").is_some());
        for bad in [
            "",
            "a b",
            "a\u{1b}",
            "ü",
            &"a".repeat(MAX_ERROR_NAME_LEN + 1),
        ] {
            assert!(DbusErrorName::new(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn activation_tokens_are_printable_ascii() {
        assert!(ActivationToken::new("kwin-token_1").is_ok());
        for bad in [
            "",
            "a b",
            "a\u{0}",
            &"t".repeat(MAX_ACTIVATION_TOKEN_LEN + 1),
        ] {
            assert!(ActivationToken::new(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            format!("{:?}", ActivationToken::new("secret-ish").ok()),
            "Some(ActivationToken(..))"
        );
    }
}
