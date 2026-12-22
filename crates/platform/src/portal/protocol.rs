//! The messages between the main process and the portal helper, on a typed helper channel of
//! `my_cm_ipc` (the handshake, the packets and their bounds are its).
//!
//! Every variable-length field is bounded while it is decoded ([`BoundedString`],
//! [`BoundedVec`]); the receiving side then turns each wire value into its checked type
//! ([`crate::portal::values`]) through the same constructors the sending side used, so what one
//! side could not have built is refused by the other. The enums carry no text: failures are a
//! closed set ([`PortalFailure`]) plus a D-Bus error name.
//!
//! The order: the main process sends [`ToHelper::Start`] first; the helper answers
//! [`FromHelper::Ready`] once it is connected and confined, [`FromHelper::Unavailable`] when it
//! cannot reach the bus, or [`FromHelper::Fatal`]. Then the
//! main process sends calls, each with an id of its own choosing that no outstanding call uses,
//! and pings; the helper answers each call once ([`FromHelper::Answer`]) and each ping, and
//! sends [`FromHelper::AppearanceChanged`] whenever the desktop's appearance changes.

use my_cm_ipc::{BoundedString, BoundedVec, FatalReport, HelperMessage, SandboxReport};
use serde::{Deserialize, Serialize};

use crate::appearance::{Appearance, ColorScheme, Contrast};
use crate::portal::calls::Registration;
use crate::portal::values::{
    ActivationToken, ChooserKind, ChosenFiles, DbusErrorName, FileChooserRequest, FileFilter,
    FilterPattern, MAX_ACTIVATION_TOKEN_LEN, MAX_BODY_LEN, MAX_CHOSEN_FILES, MAX_ERROR_NAME_LEN,
    MAX_FILE_NAME_LEN, MAX_FILTERS, MAX_LABEL_LEN, MAX_NOTIFICATION_KEY_LEN, MAX_PARENT_WINDOW_LEN,
    MAX_PATH_LEN, MAX_PATTERN_LEN, MAX_PATTERNS, MAX_TITLE_LEN, MAX_WEB_LINK_LEN, Notification,
    NotificationKey, NotificationPriority, OpenLinkRequest, ParentWindow, PortalError,
    PortalFailure, PortalPath, ValueError, WebLink,
};

/// The version of the portal helper's protocol, checked in the handshake. It changes whenever an
/// encoded message changes.
pub const PROTOCOL_VERSION: u32 = 1;

/// The longest session bus address passed to the helper, in bytes.
pub const MAX_BUS_ADDRESS_LEN: usize = 1024;

/// Names a call for the time it is outstanding.
pub type CallId = u32;

/// Messages from the main process to the portal helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToHelper {
    /// The first message: the session bus to connect to.
    Start {
        /// A D-Bus address (`unix:path=/run/user/1000/bus`).
        bus_address: BoundedString<MAX_BUS_ADDRESS_LEN>,
    },
    /// A liveness check; answered with [`FromHelper::Pong`] and the same nonce.
    Ping {
        /// Chosen by the main process.
        nonce: u64,
    },
    /// A portal call.
    Call {
        /// The call's id: not used by any outstanding call.
        id: CallId,
        /// What to do.
        call: WireCall,
    },
    /// The main process no longer waits for this call: close its dialog. The call is still
    /// answered (as dismissed, or with what came first).
    Cancel {
        /// The call.
        id: CallId,
    },
    /// Close the bus connection and exit.
    Shutdown,
}

/// Messages from the portal helper to the main process. A helper holds nothing worth stealing
/// but is a separate program the main process cannot see into: everything here is checked
/// before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromHelper {
    /// Connected to the bus and confined.
    Ready {
        /// What confinement the helper achieved: facts, as a worker reports them.
        sandbox: SandboxReport,
        /// Whether the portal knows the helper's connection as my-cm.
        registration: WireRegistration,
        /// The desktop's appearance, or why it cannot be followed.
        appearance: WireAppearanceStart,
    },
    /// The helper cannot reach the session bus and is about to exit. Sent instead of
    /// [`FromHelper::Ready`]; starting it again will not help until the session changes.
    Unavailable {
        /// Why.
        failure: WireFailure,
    },
    /// The helper cannot go on and is about to exit.
    Fatal {
        /// What went wrong; its detail is shown as plain text only.
        report: FatalReport,
    },
    /// The answer to [`ToHelper::Ping`].
    Pong {
        /// The ping's nonce.
        nonce: u64,
    },
    /// The answer to a [`ToHelper::Call`].
    Answer {
        /// The call's id.
        id: CallId,
        /// What came of it.
        answer: WireAnswer,
    },
    /// The desktop's appearance changed.
    AppearanceChanged {
        /// The new appearance.
        appearance: WireAppearance,
    },
}

impl HelperMessage for ToHelper {
    fn name(&self) -> &'static str {
        match self {
            Self::Start { .. } => "Start",
            Self::Ping { .. } => "Ping",
            Self::Call { .. } => "Call",
            Self::Cancel { .. } => "Cancel",
            Self::Shutdown => "Shutdown",
        }
    }
}

impl HelperMessage for FromHelper {
    fn name(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "Ready",
            Self::Unavailable { .. } => "Unavailable",
            Self::Fatal { .. } => "Fatal",
            Self::Pong { .. } => "Pong",
            Self::Answer { .. } => "Answer",
            Self::AppearanceChanged { .. } => "AppearanceChanged",
        }
    }
}

/// A portal call, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireCall {
    /// Show a file chooser.
    ChooseFiles(WireChooser),
    /// Show a notification.
    Notify(WireNotification),
    /// Withdraw a notification.
    Withdraw {
        /// Its key.
        key: BoundedString<MAX_NOTIFICATION_KEY_LEN>,
    },
    /// Open a link in the browser.
    OpenLink(WireOpenLink),
}

/// A checked portal call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Call {
    ChooseFiles(FileChooserRequest),
    Notify(Notification),
    Withdraw(NotificationKey),
    OpenLink(OpenLinkRequest),
}

impl Call {
    pub(crate) fn to_wire(&self) -> WireCall {
        match self {
            Self::ChooseFiles(request) => WireCall::ChooseFiles(WireChooser::from(request)),
            Self::Notify(notification) => WireCall::Notify(WireNotification::from(notification)),
            Self::Withdraw(key) => WireCall::Withdraw {
                key: bounded(key.as_str()),
            },
            Self::OpenLink(request) => WireCall::OpenLink(WireOpenLink::from(request)),
        }
    }

    /// The checked call, as the helper reads it.
    pub(crate) fn from_wire(call: WireCall) -> Result<Self, ValueError> {
        Ok(match call {
            WireCall::ChooseFiles(chooser) => Self::ChooseFiles(chooser.check()?),
            WireCall::Notify(notification) => Self::Notify(notification.check()?),
            WireCall::Withdraw { key } => Self::Withdraw(NotificationKey::new(key.into_inner())?),
            WireCall::OpenLink(link) => Self::OpenLink(link.check()?),
        })
    }

    /// What kind of answer the call takes.
    pub(crate) fn expects_files(&self) -> Option<ChooserKind> {
        match self {
            Self::ChooseFiles(request) => Some(request.kind()),
            _ => None,
        }
    }
}

/// A value that is known to fit its bound: what the checked types hold always does, since they
/// were checked against the same limits. Cut at a character boundary, never failing, if it ever
/// did not; the receiving side then refuses the cut value as it would any other.
fn bounded<const MAX: usize>(text: &str) -> BoundedString<MAX> {
    BoundedString::truncating(text)
}

/// A list known to fit its bound, as [`bounded`] for text.
fn bounded_vec<T, const MAX: usize>(mut items: Vec<T>) -> BoundedVec<T, MAX> {
    items.truncate(MAX);
    BoundedVec::new(items).unwrap_or_default()
}

/// A file chooser, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireChooser {
    kind: ChooserKind,
    title: BoundedString<MAX_TITLE_LEN>,
    accept_label: Option<BoundedString<MAX_LABEL_LEN>>,
    filters: BoundedVec<WireFilter, MAX_FILTERS>,
    current_folder: Option<BoundedString<MAX_PATH_LEN>>,
    suggested_name: Option<BoundedString<MAX_FILE_NAME_LEN>>,
    parent: Option<BoundedString<MAX_PARENT_WINDOW_LEN>>,
}

/// A file filter, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFilter {
    label: BoundedString<MAX_LABEL_LEN>,
    patterns: BoundedVec<WirePattern, MAX_PATTERNS>,
}

/// A filter pattern, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WirePattern {
    /// A glob.
    Glob(BoundedString<MAX_PATTERN_LEN>),
    /// A media type.
    MediaType(BoundedString<MAX_PATTERN_LEN>),
}

impl From<&FileChooserRequest> for WireChooser {
    fn from(request: &FileChooserRequest) -> Self {
        let filters = request
            .filters()
            .iter()
            .map(|filter| WireFilter {
                label: bounded(filter.label()),
                patterns: bounded_vec(
                    filter
                        .patterns()
                        .iter()
                        .map(|pattern| match pattern {
                            FilterPattern::Glob(glob) => WirePattern::Glob(bounded(glob)),
                            FilterPattern::MediaType(media_type) => {
                                WirePattern::MediaType(bounded(media_type))
                            }
                        })
                        .collect(),
                ),
            })
            .collect();
        Self {
            kind: request.kind(),
            title: bounded(request.title()),
            accept_label: request.accept_label().map(bounded),
            filters: bounded_vec(filters),
            current_folder: request.current_folder().map(|p| bounded(p.as_str())),
            suggested_name: request.suggested_name().map(bounded),
            parent: request.parent().map(|p| bounded(p.as_str())),
        }
    }
}

impl WireChooser {
    fn check(self) -> Result<FileChooserRequest, ValueError> {
        let mut request = FileChooserRequest::new(self.kind, self.title.into_inner())?;
        if let Some(label) = self.accept_label {
            request = request.with_accept_label(label.into_inner())?;
        }
        for filter in self.filters.into_inner() {
            let patterns = filter
                .patterns
                .into_inner()
                .into_iter()
                .map(|pattern| match pattern {
                    WirePattern::Glob(glob) => FilterPattern::glob(glob.into_inner()),
                    WirePattern::MediaType(media_type) => {
                        FilterPattern::media_type(media_type.into_inner())
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            request = request.with_filter(FileFilter::new(filter.label.into_inner(), patterns)?)?;
        }
        if let Some(folder) = self.current_folder {
            request = request.with_current_folder(PortalPath::new(folder.into_inner())?);
        }
        if let Some(name) = self.suggested_name {
            request = request.with_suggested_name(name.into_inner())?;
        }
        if let Some(parent) = self.parent {
            request = request.with_parent(ParentWindow::parse(&parent)?);
        }
        Ok(request)
    }
}

/// A notification, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireNotification {
    key: BoundedString<MAX_NOTIFICATION_KEY_LEN>,
    title: BoundedString<MAX_TITLE_LEN>,
    body: BoundedString<MAX_BODY_LEN>,
    priority: NotificationPriority,
}

impl From<&Notification> for WireNotification {
    fn from(notification: &Notification) -> Self {
        Self {
            key: bounded(notification.key().as_str()),
            title: bounded(notification.title()),
            body: bounded(notification.body()),
            priority: notification.priority(),
        }
    }
}

impl WireNotification {
    fn check(self) -> Result<Notification, ValueError> {
        Notification::new(
            NotificationKey::new(self.key.into_inner())?,
            self.title.into_inner(),
            self.body.into_inner(),
            self.priority,
        )
    }
}

/// A link to open, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireOpenLink {
    link: BoundedString<MAX_WEB_LINK_LEN>,
    parent: Option<BoundedString<MAX_PARENT_WINDOW_LEN>>,
    activation_token: Option<BoundedString<MAX_ACTIVATION_TOKEN_LEN>>,
}

impl From<&OpenLinkRequest> for WireOpenLink {
    fn from(request: &OpenLinkRequest) -> Self {
        Self {
            link: bounded(request.link().as_str()),
            parent: request.parent().map(|p| bounded(p.as_str())),
            activation_token: request.activation_token().map(|t| bounded(t.as_str())),
        }
    }
}

impl WireOpenLink {
    fn check(self) -> Result<OpenLinkRequest, ValueError> {
        let mut request = OpenLinkRequest::new(WebLink::new(self.link.into_inner())?);
        if let Some(parent) = self.parent {
            request = request.with_parent(ParentWindow::parse(&parent)?);
        }
        if let Some(token) = self.activation_token {
            request = request.with_activation_token(ActivationToken::new(token.into_inner())?);
        }
        Ok(request)
    }
}

/// The answer to a call, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireAnswer {
    /// The paths the user chose.
    Files(BoundedVec<BoundedString<MAX_PATH_LEN>, MAX_CHOSEN_FILES>),
    /// The user dismissed the file chooser.
    Dismissed,
    /// Done (a notification shown or withdrawn, a link handed to the browser).
    Done,
    /// The call failed.
    Failed(WireFailure),
}

/// What a call came to, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    Files(Option<ChosenFiles>),
    Done,
}

impl WireAnswer {
    /// The answer to a call that is still outstanding, as the main process reads it: files only
    /// for a file chooser (of the number its kind allows), `Done` only for the other calls.
    pub(crate) fn check(
        self,
        call: Option<ChooserKind>,
    ) -> Result<Result<Answer, PortalError>, ValueError> {
        use crate::portal::values::ValueProblem;
        const WHAT: &str = "answer";
        let wrong = || ValueError::new(WHAT, ValueProblem::NotNormal);
        Ok(match (self, call) {
            (Self::Files(paths), Some(kind)) => {
                let paths = paths
                    .into_inner()
                    .into_iter()
                    .map(|path| PortalPath::new(path.into_inner()))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Answer::Files(Some(ChosenFiles::new(kind, paths)?)))
            }
            (Self::Dismissed, Some(_)) => Ok(Answer::Files(None)),
            (Self::Done, None) => Ok(Answer::Done),
            (Self::Failed(failure), _) => Err(failure.check()?),
            (Self::Files(_) | Self::Dismissed, None) | (Self::Done, Some(_)) => return Err(wrong()),
        })
    }

    /// The wire form of what a call came to, as the helper sends it.
    pub(crate) fn from_result(result: &Result<Answer, PortalError>) -> Self {
        match result {
            Ok(Answer::Files(Some(files))) => Self::Files(bounded_vec(
                files.paths().iter().map(|p| bounded(p.as_str())).collect(),
            )),
            Ok(Answer::Files(None)) => Self::Dismissed,
            Ok(Answer::Done) => Self::Done,
            Err(error) => Self::Failed(WireFailure::from(error)),
        }
    }
}

/// A failure, on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFailure {
    failure: PortalFailure,
    dbus_error: Option<BoundedString<MAX_ERROR_NAME_LEN>>,
}

impl From<&PortalError> for WireFailure {
    fn from(error: &PortalError) -> Self {
        Self {
            failure: error.failure,
            dbus_error: error.dbus_error.as_ref().map(|name| bounded(name.as_str())),
        }
    }
}

impl WireFailure {
    pub(crate) fn check(self) -> Result<PortalError, ValueError> {
        use crate::portal::values::ValueProblem;
        let dbus_error = match self.dbus_error {
            Some(name) => Some(
                DbusErrorName::new(&name)
                    .ok_or(ValueError::new("D-Bus error name", ValueProblem::NotAscii))?,
            ),
            None => None,
        };
        Ok(PortalError {
            failure: self.failure,
            dbus_error,
        })
    }
}

/// Whether the portal knows the helper as my-cm, on the wire.
pub type WireRegistration = Result<Registration, WireFailure>;

/// The appearance at the start, or why it cannot be followed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireAppearanceStart {
    /// Read from the Settings portal, and followed from then on.
    Known(WireAppearance),
    /// Not available.
    Unavailable(WireFailure),
}

/// The desktop's appearance, on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WireAppearance {
    /// Light or dark.
    pub color_scheme: ColorScheme,
    /// Contrast.
    pub contrast: Contrast,
    /// Whether the portal offers `color-scheme`.
    pub color_scheme_offered: bool,
    /// Whether the portal offers `contrast`.
    pub contrast_offered: bool,
}

impl WireAppearance {
    /// The appearance it holds.
    #[must_use]
    pub fn appearance(&self) -> Appearance {
        Appearance {
            color_scheme: self.color_scheme,
            contrast: self.contrast,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn round_trip<M: HelperMessage + PartialEq + std::fmt::Debug>(message: &M) -> TestResult {
        let bytes = message.encode()?;
        assert_eq!(&M::decode(&bytes)?, message);
        Ok(())
    }

    #[test]
    fn calls_round_trip_through_the_wire_and_their_checks() -> TestResult {
        let chooser = FileChooserRequest::new(ChooserKind::SaveFile, "Export")?
            .with_accept_label("_Export")?
            .with_filter(FileFilter::new(
                "CSV",
                vec![
                    FilterPattern::glob("*.csv")?,
                    FilterPattern::media_type("text/csv")?,
                ],
            )?)?
            .with_current_folder(PortalPath::new("/home/user")?)
            .with_suggested_name("export.csv")?
            .with_parent(ParentWindow::x11(42));
        let notification = Notification::new(
            NotificationKey::new("k")?,
            "Title",
            "Body\nline",
            NotificationPriority::High,
        )?;
        let link = OpenLinkRequest::new(WebLink::new("https://sso.example.org/auth?x=1")?)
            .with_activation_token(ActivationToken::new("token")?)
            .with_parent(ParentWindow::wayland("handle")?);
        for call in [
            Call::ChooseFiles(chooser),
            Call::Notify(notification),
            Call::Withdraw(NotificationKey::new("k")?),
            Call::OpenLink(link),
        ] {
            let message = ToHelper::Call {
                id: 7,
                call: call.to_wire(),
            };
            round_trip(&message)?;
            let ToHelper::Call { call: wire, .. } = ToHelper::decode(&message.encode()?)? else {
                return Err("not a call".into());
            };
            assert_eq!(Call::from_wire(wire)?, call);
        }
        Ok(())
    }

    #[test]
    fn answers_are_checked_against_their_call() -> TestResult {
        let files = WireAnswer::Files(BoundedVec::new(vec![
            BoundedString::new("/a")?,
            BoundedString::new("/b")?,
        ])?);
        assert!(matches!(
            files.clone().check(Some(ChooserKind::OpenFiles)),
            Ok(Ok(Answer::Files(Some(_))))
        ));
        // Two paths for a chooser of one, files for a notification, done for a chooser.
        assert!(files.clone().check(Some(ChooserKind::OpenFile)).is_err());
        assert!(files.check(None).is_err());
        assert!(WireAnswer::Done.check(Some(ChooserKind::OpenFile)).is_err());
        assert!(WireAnswer::Dismissed.check(None).is_err());
        assert!(matches!(
            WireAnswer::Dismissed.check(Some(ChooserKind::OpenFolder)),
            Ok(Ok(Answer::Files(None)))
        ));
        for bad in [
            "relative",
            "/a/../b",
            "/a\0b",
            "/\u{1b}[2J",
            "/a\u{202e}b",
            "",
        ] {
            let answer = WireAnswer::Files(BoundedVec::new(vec![BoundedString::new(bad)?])?);
            assert!(
                answer.check(Some(ChooserKind::OpenFile)).is_err(),
                "{bad:?}"
            );
        }
        let failed = WireAnswer::Failed(WireFailure {
            failure: PortalFailure::Denied,
            dbus_error: Some(BoundedString::new(
                "org.freedesktop.DBus.Error.AccessDenied",
            )?),
        });
        assert!(matches!(
            failed.check(None),
            Ok(Err(PortalError {
                failure: PortalFailure::Denied,
                dbus_error: Some(_)
            }))
        ));
        let forged = WireAnswer::Failed(WireFailure {
            failure: PortalFailure::Failed,
            dbus_error: Some(BoundedString::new("x\u{1b}[31m")?),
        });
        assert!(forged.check(None).is_err());
        Ok(())
    }

    #[test]
    fn helper_messages_round_trip() -> TestResult {
        round_trip(&ToHelper::Start {
            bus_address: BoundedString::new("unix:path=/run/user/1000/bus")?,
        })?;
        round_trip(&ToHelper::Ping { nonce: u64::MAX })?;
        round_trip(&ToHelper::Cancel { id: 3 })?;
        round_trip(&ToHelper::Shutdown)?;
        round_trip(&FromHelper::Pong { nonce: 1 })?;
        round_trip(&FromHelper::AppearanceChanged {
            appearance: WireAppearance {
                color_scheme: ColorScheme::Light,
                contrast: Contrast::High,
                color_scheme_offered: true,
                contrast_offered: true,
            },
        })?;
        Ok(())
    }

    #[test]
    fn bounds_hold_while_decoding() -> TestResult {
        // A stated length above a bound is refused before anything is allocated for it.
        let too_long = ToHelper::Start {
            bus_address: BoundedString::new("x".repeat(MAX_BUS_ADDRESS_LEN))?,
        }
        .encode()?;
        // Change the stated length of the address (one byte after the variant) to one more.
        let mut bytes = too_long;
        bytes.truncate(1);
        bytes.extend_from_slice(&postcard_varint(MAX_BUS_ADDRESS_LEN + 1));
        bytes.extend(std::iter::repeat_n(b'x', MAX_BUS_ADDRESS_LEN + 1));
        assert!(ToHelper::decode(&bytes).is_err());
        Ok(())
    }

    fn postcard_varint(mut value: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }
}
