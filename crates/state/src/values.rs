//! The typed values the store keeps: keys, window and tree state, per-user overrides, approvals,
//! recent connections and switches. Each checks its bounds when it is made, and the schema checks
//! them again (`CHECK` constraints), so nothing out of bounds is stored either way.

use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use my_cm_model::{ConnectionId, CredentialName, Host, Port, PowersDigest, Protocol, SourceId};
use my_cm_sources::ItemPath;

use crate::error::InvalidValue;

/// The longest window side and pane width kept, in logical pixels (Qt's own limit on a window's
/// size is 16,777,215; no screen comes near this one).
pub const MAX_WINDOW_SIDE: u32 = 32_767;
/// The most rows of one source kept expanded: the most items a source may hold (ARCHITECTURE
/// section 3.1).
pub const MAX_EXPANDED: usize = 100_000;
/// The most recent connections kept; older ones are dropped as new ones are recorded.
pub const MAX_RECENT: usize = 50;
/// The longest download folder path, in bytes (Linux `PATH_MAX`).
pub const MAX_FOLDER_BYTES: usize = 4096;

/// A connection on this computer: its source's local id and its own id. All state about one
/// connection is keyed by both, never by the connection id alone (ARCHITECTURE section 10.3):
/// ids are unique only inside a source, and a copy of a source holds the same ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionKey {
    /// The source's local id.
    pub source: SourceId,
    /// The connection's id in it.
    pub connection: ConnectionId,
}

impl ConnectionKey {
    /// The key of `connection` in `source`.
    pub fn new(source: SourceId, connection: ConnectionId) -> Self {
        Self { source, connection }
    }
}

/// The main window's size and the connection pane's width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowState {
    /// Width of the window when it is not maximised, in logical pixels.
    pub width: u32,
    /// Height of the window when it is not maximised, in logical pixels.
    pub height: u32,
    /// Whether it was maximised.
    pub maximized: bool,
    /// Width of the connection pane, in logical pixels (0 when it was hidden).
    pub pane_width: u32,
}

impl WindowState {
    /// Checks the bounds: sides 1 to [`MAX_WINDOW_SIDE`], the pane at most that.
    pub fn check(&self) -> Result<(), InvalidValue> {
        let side = 1..=MAX_WINDOW_SIDE;
        if !side.contains(&self.width) || !side.contains(&self.height) {
            return Err(InvalidValue::WindowSide);
        }
        if self.pane_width > MAX_WINDOW_SIDE {
            return Err(InvalidValue::PaneWidth);
        }
        Ok(())
    }
}

/// A row of the connection tree: a source's section ([`ItemPath::root`]), a folder or a
/// connection, by its place in the source.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TreeRow {
    /// The source's local id.
    pub source: SourceId,
    /// The row's place inside it.
    pub path: ItemPath,
}

/// What is expanded in one source's part of the tree. Rows are kept by their place in the source
/// ([`ItemPath`]), as file managers keep a tree, because a folder has an id only once its
/// properties were saved (`docs/source-format.md`); a renamed folder is shown collapsed. The
/// source's own section is the root path. At most [`MAX_EXPANDED`] rows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TreeState {
    expanded: BTreeSet<ItemPath>,
}

impl TreeState {
    /// Nothing expanded.
    pub fn new() -> Self {
        Self::default()
    }

    /// These rows expanded; more than [`MAX_EXPANDED`] is refused.
    pub fn from_expanded(rows: impl IntoIterator<Item = ItemPath>) -> Result<Self, InvalidValue> {
        let mut state = Self::new();
        for row in rows {
            state.set_expanded(row, true)?;
        }
        Ok(state)
    }

    /// The expanded rows.
    pub fn expanded(&self) -> &BTreeSet<ItemPath> {
        &self.expanded
    }

    /// Whether `row` is expanded.
    pub fn is_expanded(&self, row: &ItemPath) -> bool {
        self.expanded.contains(row)
    }

    /// Expands or collapses `row`. Expanding a row beyond [`MAX_EXPANDED`] is refused.
    pub fn set_expanded(&mut self, row: ItemPath, expanded: bool) -> Result<(), InvalidValue> {
        if !expanded {
            self.expanded.remove(&row);
            return Ok(());
        }
        if self.expanded.len() >= MAX_EXPANDED && !self.expanded.contains(&row) {
            return Err(InvalidValue::TooManyExpanded);
        }
        self.expanded.insert(row);
        Ok(())
    }
}

/// A terminal font size in points: 6 to 72.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FontSize(u8);

impl FontSize {
    /// The smallest size.
    pub const MIN: u8 = 6;
    /// The largest size.
    pub const MAX: u8 = 72;

    /// A size in points, checked.
    pub fn new(points: u8) -> Result<Self, InvalidValue> {
        if (Self::MIN..=Self::MAX).contains(&points) {
            Ok(Self(points))
        } else {
            Err(InvalidValue::FontSize)
        }
    }

    /// The size in points.
    pub fn points(self) -> u8 {
        self.0
    }
}

/// How many lines a terminal keeps above the screen: 0 to 100,000 (DESIGN "The editor's
/// Terminal page": Alacritty's maximum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Scrollback(u32);

impl Scrollback {
    /// The most lines.
    pub const MAX: u32 = 100_000;

    /// A number of lines, checked.
    pub fn new(lines: u32) -> Result<Self, InvalidValue> {
        if lines <= Self::MAX {
            Ok(Self(lines))
        } else {
            Err(InvalidValue::Scrollback)
        }
    }

    /// The number of lines.
    pub fn lines(self) -> u32 {
        self.0
    }
}

/// The name of a terminal colour scheme: 1 to 64 characters on one line, no spaces at its ends.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemeName(String);

impl SchemeName {
    /// The most characters.
    pub const MAX_CHARS: usize = 64;

    /// A name, checked.
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidValue> {
        let name = name.into();
        let count = name.chars().count();
        let trimmed = name.trim() == name;
        if count == 0 || count > Self::MAX_CHARS || !trimmed || !my_cm_model::is_plain_line(&name) {
            return Err(InvalidValue::SchemeName);
        }
        Ok(Self(name))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The terminal cursor's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CursorShape {
    /// A filled block (the default in Settings).
    Block,
    /// A thin vertical bar.
    Bar,
    /// A line under the character.
    Underline,
}

/// What the terminal bell does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bell {
    /// Nothing.
    Off,
    /// A bell on the tab until the tab is looked at (the default in Settings).
    MarkTab,
    /// A sound.
    Sound,
}

/// A folder chosen for downloads: a full path without NUL of at most [`MAX_FOLDER_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DownloadPath(PathBuf);

impl DownloadPath {
    /// A path, checked.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, InvalidValue> {
        let path = path.into();
        let bytes = path.as_os_str().as_bytes();
        if !path.is_absolute() || bytes.len() > MAX_FOLDER_BYTES || bytes.contains(&0) {
            return Err(InvalidValue::DownloadFolder);
        }
        Ok(Self(path))
    }

    /// The path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Where SFTP downloads go.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DownloadFolder {
    /// The user's Downloads folder (the default in Settings).
    Downloads,
    /// Ask every time, in the file chooser.
    AskEveryTime,
    /// This folder.
    Folder(DownloadPath),
}

/// What happens when a downloaded file's name is already taken. Replacing is never a standing
/// choice (DESIGN "The editor's Files page").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameClash {
    /// Ask (the default in Settings).
    Ask,
    /// Keep both, numbering the new one.
    KeepBoth,
    /// Skip the file.
    Skip,
}

/// One user's own settings for one connection, kept on this computer, never in the connection's
/// file (DESIGN "The M2 screens", "Settings of a connection have two owners"). `None` means "as
/// in Settings": the setting follows the user's Settings until it is changed here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Overrides {
    /// The terminal's font size.
    pub font_size: Option<FontSize>,
    /// The terminal's colour scheme.
    pub color_scheme: Option<SchemeName>,
    /// The cursor's shape.
    pub cursor_shape: Option<CursorShape>,
    /// Whether the cursor blinks.
    pub cursor_blink: Option<bool>,
    /// Lines kept above the screen.
    pub scrollback: Option<Scrollback>,
    /// What the bell does.
    pub bell: Option<Bell>,
    /// Whether selecting copies.
    pub copy_on_select: Option<bool>,
    /// Whether to ask before a paste whose line breaks would run at once (bracketed paste off).
    /// Only this question can be switched off; the other paste reviews cannot (ARCHITECTURE
    /// section 4.4).
    pub paste_line_break_question: Option<bool>,
    /// Whether the Files pane shows hidden files.
    pub show_hidden_files: Option<bool>,
    /// Where downloads go.
    pub download_folder: Option<DownloadFolder>,
    /// What a download does when its name is taken.
    pub name_clash: Option<NameClash>,
}

impl Overrides {
    /// Whether every setting is "as in Settings".
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A setting of the user's that holds for every connection, kept in local state so no source
/// can change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Switch {
    /// Ask before a paste whose line breaks would run at once, for every connection without an
    /// override of its own (ARCHITECTURE section 4.4; on until the user switches it off).
    PasteLineBreakQuestion,
}

impl Switch {
    /// Every switch.
    pub const ALL: [Self; 1] = [Self::PasteLineBreakQuestion];

    /// Its value until the user changes it.
    pub const fn default_value(self) -> bool {
        match self {
            Self::PasteLineBreakQuestion => true,
        }
    }

    /// The value that asks or refuses more: setting it is a write that takes a permission away,
    /// committed to the disk before the call returns ([`crate::Store::set_switch`]).
    pub const fn safe_value(self) -> bool {
        match self {
            Self::PasteLineBreakQuestion => true,
        }
    }

    /// Its name in the database.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::PasteLineBreakQuestion => "paste-line-break-question",
        }
    }
}

/// The user's approval of a connection's powers on this computer (ARCHITECTURE section 10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    /// The digest of the powers approved.
    pub digest: PowersDigest,
    /// When ("Allowed on this computer on 22 December").
    pub approved: SystemTime,
}

/// A connection opened recently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecentConnection {
    /// Which.
    pub key: ConnectionKey,
    /// When it was last opened.
    pub opened: SystemTime,
}

/// The service a credential is sent to: a connection's protocol, or the Remote Desktop Gateway
/// an RDP connection goes through (which signs in with a credential of its own).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CredentialService {
    /// An SSH server (a connection or a jump host).
    Ssh,
    /// An RDP server.
    Rdp,
    /// A VNC server.
    Vnc,
    /// A Remote Desktop Gateway.
    RdpGateway,
}

impl CredentialService {
    /// Every service.
    pub const ALL: [Self; 4] = [Self::Ssh, Self::Rdp, Self::Vnc, Self::RdpGateway];

    /// The name stored: `ssh`, `rdp`, `vnc`, `rdp-gateway`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::RdpGateway => "rdp-gateway",
        }
    }

    /// The service a stored name stands for.
    pub(crate) fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|service| service.as_str() == word)
    }
}

impl From<Protocol> for CredentialService {
    fn from(protocol: Protocol) -> Self {
        match protocol {
            Protocol::Ssh => Self::Ssh,
            Protocol::Rdp => Self::Rdp,
            Protocol::Vnc => Self::Vnc,
        }
    }
}

/// Where a credential is sent: the service, the host and the port (ARCHITECTURE section 10.3).
/// The port is part of it because another user of the same computer, or anyone who can open a
/// port on it, may run a server of their own beside the one the credential was allowed for: a
/// password allowed for `host:22` is not sent to whatever answers on `host:2222`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialTarget {
    /// The service.
    pub service: CredentialService,
    /// The host; compared as [`canonical_host`] writes it.
    pub host: Host,
    /// The port.
    pub port: Port,
}

impl CredentialTarget {
    /// A target.
    pub fn new(service: impl Into<CredentialService>, host: Host, port: Port) -> Self {
        Self {
            service: service.into(),
            host,
            port,
        }
    }
}

/// A credential the user allowed to be sent to a target (ARCHITECTURE section 10.3: the first
/// time a shared connection uses a credential name with a service, host and port it has not been
/// used with, my-cm asks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialUse {
    /// The credential's name (never the credential).
    pub credential: CredentialName,
    /// Where it may be sent; its host as [`canonical_host`] writes it.
    pub target: CredentialTarget,
    /// When it was allowed.
    pub allowed: SystemTime,
}

/// A host as it is compared and stored: a name in lower case (its final dot kept, since `db` and
/// `db.` are different names under a resolver's search domains), an address as written by
/// Rust's standard library, an IPv6 zone after `%`; the same form as the powers digest.
pub fn canonical_host(host: &Host) -> String {
    match host {
        Host::Name(name) => name.to_ascii_lowercase(),
        _ => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_bounds() {
        let ok = WindowState {
            width: 1,
            height: MAX_WINDOW_SIDE,
            maximized: false,
            pane_width: 0,
        };
        assert_eq!(ok.check(), Ok(()));
        for (width, height) in [(0, 1), (1, 0), (MAX_WINDOW_SIDE + 1, 1), (1, u32::MAX)] {
            let state = WindowState {
                width,
                height,
                ..ok
            };
            assert_eq!(state.check(), Err(InvalidValue::WindowSide));
        }
        let state = WindowState {
            pane_width: MAX_WINDOW_SIDE + 1,
            ..ok
        };
        assert_eq!(state.check(), Err(InvalidValue::PaneWidth));
    }

    #[test]
    fn bounded_numbers() {
        assert!(FontSize::new(5).is_err());
        assert_eq!(FontSize::new(6).map(FontSize::points), Ok(6));
        assert_eq!(FontSize::new(72).map(FontSize::points), Ok(72));
        assert!(FontSize::new(73).is_err());
        assert_eq!(Scrollback::new(0).map(Scrollback::lines), Ok(0));
        assert_eq!(Scrollback::new(100_000).map(Scrollback::lines), Ok(100_000));
        assert!(Scrollback::new(100_001).is_err());
    }

    #[test]
    fn scheme_names_are_one_plain_line() {
        assert!(SchemeName::new("Solarized Dark").is_ok());
        assert!(SchemeName::new("ü".repeat(64)).is_ok());
        for bad in [
            String::new(),
            "a".repeat(65),
            " lead".into(),
            "trail ".into(),
            "two\nlines".into(),
            "rtl\u{202E}x".into(),
        ] {
            assert_eq!(SchemeName::new(bad), Err(InvalidValue::SchemeName));
        }
    }

    #[test]
    fn download_paths_are_full_and_bounded() {
        assert!(DownloadPath::new("/home/u/Downloads").is_ok());
        assert!(DownloadPath::new(format!("/{}", "a".repeat(4095))).is_ok());
        for bad in [
            PathBuf::from("Downloads"),
            PathBuf::from(""),
            PathBuf::from(format!("/{}", "a".repeat(4096))),
        ] {
            assert_eq!(DownloadPath::new(bad), Err(InvalidValue::DownloadFolder));
        }
        let nul = PathBuf::from(std::ffi::OsStr::from_bytes(b"/a\0b"));
        assert_eq!(DownloadPath::new(nul), Err(InvalidValue::DownloadFolder));
    }

    #[test]
    fn the_tree_state_is_bounded() {
        let row = |n: usize| ItemPath::parse(&format!("f{n}")).unwrap_or_else(ItemPath::root);
        let mut state = TreeState::from_expanded((0..MAX_EXPANDED).map(row)).unwrap();
        assert_eq!(state.expanded().len(), MAX_EXPANDED);
        assert_eq!(
            state.set_expanded(row(MAX_EXPANDED), true),
            Err(InvalidValue::TooManyExpanded)
        );
        // Expanding one already expanded, or collapsing, is always fine.
        assert_eq!(state.set_expanded(row(0), true), Ok(()));
        assert_eq!(state.set_expanded(row(0), false), Ok(()));
        assert_eq!(state.set_expanded(row(MAX_EXPANDED), true), Ok(()));
        assert!(state.is_expanded(&row(MAX_EXPANDED)));
    }

    #[test]
    fn hosts_are_compared_in_one_form() {
        let host = |text: &str| Host::parse(text).unwrap_or_else(|_| Host::Name(String::new()));
        assert_eq!(canonical_host(&host("DB.Example.ORG")), "db.example.org");
        assert_eq!(canonical_host(&host("db.")), "db.");
        assert_eq!(canonical_host(&host("2001:DB8::1")), "2001:db8::1");
        assert_eq!(canonical_host(&host("fe80::1%eth0")), "fe80::1%eth0");
    }
}
