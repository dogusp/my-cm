//! The portal calls the helper makes, straight on its D-Bus connection.
//!
//! The file chooser and OpenURI portals answer through a `org.freedesktop.portal.Request`
//! object: the call returns at once, and the answer comes later as that object's `Response`
//! signal, after the user has dealt with the dialog. The helper:
//!
//! - chooses the request's handle token itself, so it knows the object's path before the call
//!   and subscribes to its `Response` first (no answer can be missed), and so it can close the
//!   dialog with `Request.Close` when the main process gives up on it (the call's future is
//!   dropped);
//! - listens through a proxy of the portal's well-known name, which accepts signals only from
//!   the name's current owner: another program on the bus cannot forge an answer;
//! - decodes the answer with bounds, keeping only what it needs (the chosen URIs), skipping the
//!   rest without building it.
//!
//! Notifications are plain method calls of the Notification portal. The Settings portal is read
//! by [`crate::appearance::AppearanceWatch`].

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use zbus::proxy::CacheProperties;
use zbus::{OwnedObjectPath, SerializeDict, Signature, Type};

use crate::APP_ID;
use crate::portal::file_uri::{MAX_FILE_URI_LEN, path_from_file_uri};
use crate::portal::values::{
    ChooserKind, ChosenFiles, DbusErrorName, FileChooserRequest, FilterPattern, MAX_CHOSEN_FILES,
    Notification, NotificationKey, OpenLinkRequest, PortalError, PortalFailure,
};

/// The bus name of `xdg-desktop-portal`.
pub(crate) const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
/// The object every portal is served at.
pub(crate) const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
/// The file chooser portal.
pub(crate) const FILE_CHOOSER: &str = "org.freedesktop.portal.FileChooser";
/// The notification portal.
pub(crate) const NOTIFICATION: &str = "org.freedesktop.portal.Notification";
/// The portal that opens links and files in other programs.
pub(crate) const OPEN_URI: &str = "org.freedesktop.portal.OpenURI";
/// The interface of a portal request object.
pub(crate) const REQUEST: &str = "org.freedesktop.portal.Request";
/// The host-application registry (xdg-desktop-portal 1.19.1 and later).
pub(crate) const REGISTRY: &str = "org.freedesktop.host.portal.Registry";

/// The first file chooser version with folder choosing (`directory`).
const FOLDER_CHOOSER_VERSION: u32 = 3;

/// How long a call that shows nothing (a notification, a version read, closing a request) may
/// take before it counts as failed.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// The most entries of a response's results that are read.
const MAX_RESULT_ENTRIES: usize = 64;
/// The longest key of a response's results, in bytes.
const MAX_RESULT_KEY_LEN: usize = 256;
/// The longest variant signature read (the D-Bus limit).
const MAX_SIGNATURE_LEN: usize = 255;

/// The helper's connection to the portals.
#[derive(Debug)]
pub(crate) struct Portals {
    connection: zbus::Connection,
    next_token: AtomicU64,
}

impl Portals {
    pub(crate) fn new(connection: zbus::Connection) -> Self {
        Self {
            connection,
            next_token: AtomicU64::new(1),
        }
    }

    /// Tells the portal that this connection is my-cm ([`APP_ID`]), as a host application
    /// must before any other portal call for the portal to know which application it is
    /// (notifications are shown under its name and icon, permissions are kept under it). Inside
    /// Flatpak or Snap the sandbox already says so, and the call is skipped.
    ///
    /// A portal without the registry (before xdg-desktop-portal 1.19.1) is no error: the portal
    /// then finds the application from its systemd unit where it can.
    pub(crate) async fn register(&self, sandboxed: bool) -> Result<Registration, PortalError> {
        if sandboxed {
            return Ok(Registration::Sandboxed);
        }
        let proxy = self.proxy(REGISTRY, PORTAL_PATH).await?;
        let options = std::collections::HashMap::<&str, zbus::Variant<'_>>::new();
        match timed(proxy.call_method("Register", &(APP_ID, options))).await {
            Ok(_) => Ok(Registration::Registered),
            Err(error) if error.failure == PortalFailure::Missing => Ok(Registration::NoRegistry),
            Err(error) => Err(error),
        }
    }

    /// Shows a file chooser and waits for the user. `Ok(None)` when the user dismissed it.
    ///
    /// Dropping the future closes the dialog.
    pub(crate) async fn choose_files(
        &self,
        request: &FileChooserRequest,
    ) -> Result<Option<ChosenFiles>, PortalError> {
        let portal = self.proxy(FILE_CHOOSER, PORTAL_PATH).await?;
        if request.kind() == ChooserKind::OpenFolder
            && self.version(FILE_CHOOSER).await? < FOLDER_CHOOSER_VERSION
        {
            return Err(PortalFailure::Unsupported.into());
        }
        let token = self.token();
        let filters: Vec<WireFilter> = request.filters().iter().map(wire_filter).collect();
        let current_filter = filters.first().cloned();
        let current_folder = request
            .current_folder()
            .map(|folder| nul_terminated(folder.as_str()));
        let parent = request.parent().map_or("", |p| p.as_str());
        let modal = request.parent().is_some().then_some(true);
        let accept_label = request.accept_label().map(str::to_owned);
        let (method, body) = match request.kind() {
            ChooserKind::SaveFile => (
                "SaveFile",
                ChooserOptions::Save(SaveFileOptions {
                    handle_token: token.clone(),
                    accept_label,
                    modal,
                    filters: (!filters.is_empty()).then_some(filters),
                    current_filter,
                    current_name: request.suggested_name().map(str::to_owned),
                    current_folder,
                }),
            ),
            kind => (
                "OpenFile",
                ChooserOptions::Open(OpenFileOptions {
                    handle_token: token.clone(),
                    accept_label,
                    modal,
                    multiple: Some(kind == ChooserKind::OpenFiles),
                    directory: (kind == ChooserKind::OpenFolder).then_some(true),
                    filters: (!filters.is_empty()).then_some(filters),
                    current_filter,
                    current_folder,
                }),
            ),
        };
        let response = match body {
            ChooserOptions::Save(options) => {
                self.request(&portal, &token, method, &(parent, request.title(), options))
                    .await?
            }
            ChooserOptions::Open(options) => {
                self.request(&portal, &token, method, &(parent, request.title(), options))
                    .await?
            }
        };
        let answer = response
            .body()
            .deserialize::<WireChooserResponse>()
            .map_err(|_| PortalError::new(PortalFailure::InvalidAnswer))?;
        match answer.code {
            0 => {}
            1 => return Ok(None),
            2 => return Err(PortalFailure::Ended.into()),
            _ => return Err(PortalFailure::InvalidAnswer.into()),
        }
        let uris = answer.uris.ok_or(PortalFailure::InvalidAnswer)??;
        let mut paths = Vec::with_capacity(uris.len());
        for uri in &uris {
            paths.push(path_from_file_uri(uri)?);
        }
        // Answers that are empty, or hold several paths for a chooser of one, are not answers a
        // portal may give; too many bytes is a selection too big to pass on.
        ChosenFiles::new(request.kind(), paths)
            .map(Some)
            .map_err(|error| {
                PortalError::new(match error.problem {
                    crate::portal::values::ValueProblem::TooLong { .. } => {
                        PortalFailure::TooManyFiles
                    }
                    _ => PortalFailure::InvalidAnswer,
                })
            })
    }

    /// Shows a notification, replacing one with the same key.
    pub(crate) async fn notify(&self, notification: &Notification) -> Result<(), PortalError> {
        let proxy = self.proxy(NOTIFICATION, PORTAL_PATH).await?;
        let options = NotificationOptions {
            title: notification.title().to_owned(),
            body: (!notification.body().is_empty()).then(|| notification.body().to_owned()),
            priority: notification.priority().as_portal_str().to_owned(),
        };
        timed(proxy.call_method("AddNotification", &(notification.key().as_str(), options)))
            .await
            .map(|_| ())
    }

    /// Withdraws a notification. One that is not shown (any more) is no error.
    pub(crate) async fn withdraw(&self, key: &NotificationKey) -> Result<(), PortalError> {
        let proxy = self.proxy(NOTIFICATION, PORTAL_PATH).await?;
        timed(proxy.call_method("RemoveNotification", &(key.as_str(),)))
            .await
            .map(|_| ())
    }

    /// Opens a link in the user's browser and waits until the portal has handed it over.
    ///
    /// Dropping the future closes a dialog the portal may show.
    pub(crate) async fn open_link(&self, request: &OpenLinkRequest) -> Result<(), PortalError> {
        let portal = self.proxy(OPEN_URI, PORTAL_PATH).await?;
        let token = self.token();
        let options = OpenUriOptions {
            handle_token: token.clone(),
            ask: Some(false),
            activation_token: request.activation_token().map(|t| t.as_str().to_owned()),
        };
        let parent = request.parent().map_or("", |p| p.as_str());
        let response = self
            .request(
                &portal,
                &token,
                "OpenURI",
                &(parent, request.link().as_str(), options),
            )
            .await?;
        let answer = response
            .body()
            .deserialize::<WireResponseCode>()
            .map_err(|_| PortalError::new(PortalFailure::InvalidAnswer))?;
        match answer.0 {
            0 => Ok(()),
            1 => Err(PortalFailure::Cancelled.into()),
            2 => Err(PortalFailure::Ended.into()),
            _ => Err(PortalFailure::InvalidAnswer.into()),
        }
    }

    /// A proxy of a portal interface at `path`, without the property cache (which would make
    /// calls of its own and follow every change).
    async fn proxy(
        &self,
        interface: &'static str,
        path: &str,
    ) -> Result<zbus::Proxy<'static>, PortalError> {
        let path = zbus::ObjectPath::try_from(path.to_owned()).map_err(|error| classify(&error))?;
        zbus::proxy::Builder::<zbus::Proxy<'static>>::new(&self.connection)
            .destination(PORTAL_NAME)
            .path(path)
            .interface(interface)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(|error| classify(&error))
    }

    /// The `version` property of a portal interface.
    async fn version(&self, interface: &'static str) -> Result<u32, PortalError> {
        let properties = self
            .proxy("org.freedesktop.DBus.Properties", PORTAL_PATH)
            .await?;
        let reply = timed(properties.call_method("Get", &(interface, "version"))).await?;
        match reply.body().deserialize::<crate::wire::WireUint>() {
            Ok(crate::wire::WireUint(Some(version))) => Ok(version),
            _ => Err(PortalFailure::InvalidAnswer.into()),
        }
    }

    /// A handle token no other request of this connection uses.
    fn token(&self) -> String {
        format!("my_cm_{}", self.next_token.fetch_add(1, Ordering::Relaxed))
    }

    /// Makes a request-based call and waits for its `Response` signal.
    async fn request<B>(
        &self,
        portal: &zbus::Proxy<'static>,
        token: &str,
        method: &'static str,
        body: &B,
    ) -> Result<zbus::message::Message, PortalError>
    where
        B: serde::Serialize + zbus::DynamicType,
    {
        let sender = self
            .connection
            .unique_name()
            .ok_or_else(|| PortalError::new(PortalFailure::Failed))?;
        // The path the portal will use (xdg-desktop-portal 0.9 and later): the sender's unique
        // name without its colon and with its dots as underscores, then the token.
        let path = format!(
            "{PORTAL_PATH}/request/{}/{token}",
            sender.trim_start_matches(':').replace('.', "_")
        );
        let request = self.proxy(REQUEST, &path).await?;
        // `Response` on the request's path from **any** sender: the sender is checked below
        // against the connection that answered the call, and only there. (A proxy's signal
        // stream would also filter by the owner of the portal's name as zbus tracks it; the one
        // check that counts is kept in one place, where a test pins it.)
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(REQUEST)
            .member("Response")
            .path(path.as_str())
            .build()
            .map_err(|error| classify(&error))?;
        let mut responses = zbus::MessageStream::for_match_rule(rule, &self.connection, None)
            .await
            .map_err(|error| classify(&error))?;
        // Who owns the portal's name, watched from before the call so that no change between
        // the reply and the wait is missed: if the portal that took the request goes away
        // (crashed, restarted), its answer will never come.
        let owners = zbus::fdo::DBusProxy::builder(&self.connection)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(|error| classify(&error))?;
        let mut owner_changes = owners
            .receive_name_owner_changed_with_args(&[(0, PORTAL_NAME)])
            .await
            .map_err(|error| classify(&error))?;
        let mut close = CloseOnDrop {
            request: Some(request),
        };
        let reply = portal
            .call_method(method, body)
            .await
            .map_err(|error| classify(&error))?;
        let handle = reply
            .body()
            .deserialize::<OwnedObjectPath>()
            .map_err(|_| PortalError::new(PortalFailure::InvalidAnswer))?;
        if handle.as_str() != path {
            // A portal older than 0.9 would choose its own path, whose signal could already have
            // gone by: refused rather than half-supported. Close what it opened.
            if let Ok(other) = self.proxy(REQUEST, handle.as_str()).await {
                close.request = Some(other);
            }
            return Err(PortalFailure::Unsupported.into());
        }
        // The connection that answered the call is the portal (the bus sets a reply's sender);
        // the answer must come from it. Any program of the user can send us a `Response` on
        // this path, and any program can take the portal's name once the portal is gone.
        let portal_sender = reply
            .header()
            .sender()
            .map(|sender| sender.as_str().to_owned())
            .ok_or_else(|| PortalError::new(PortalFailure::InvalidAnswer))?;
        loop {
            tokio::select! {
                // An answer that came before the portal left is taken.
                biased;
                response = responses.next() => match response {
                    Some(Ok(response)) if sent_by(&response, &portal_sender) => {
                        // Answered: the request object is gone, nothing to close.
                        close.request = None;
                        return Ok(response);
                    }
                    // From someone else, or a message zbus could not read: not the answer.
                    Some(_) => {}
                    None => {
                        close.request = None;
                        return Err(PortalFailure::Failed.into());
                    }
                },
                change = owner_changes.next() => match change {
                    Some(change) if portal_left(change.message(), &portal_sender) => {
                        // Its request object went with it: nothing to close, and calling
                        // `Close` on the name could start a new portal for nothing.
                        close.request = None;
                        return Err(PortalFailure::Ended.into());
                    }
                    Some(_) => {}
                    None => {
                        close.request = None;
                        return Err(PortalFailure::Failed.into());
                    }
                },
            }
        }
    }
}

/// Whether `message` was sent by `sender`: a connection's unique name, or
/// `org.freedesktop.DBus` for the bus itself. The bus sets the sender of everything it
/// delivers, so this cannot be forged.
fn sent_by(message: &zbus::Message, sender: &str) -> bool {
    message
        .header()
        .sender()
        .is_some_and(|name| name.as_str() == sender)
}

/// Whether `change`, a `NameOwnerChanged` for the portal's name, says that `portal` no longer
/// owns it. Only the bus's own signal counts: any program can send us one in its name, and the
/// bus sets the sender, so a forged one is told apart and ignored.
fn portal_left(change: &zbus::Message, portal: &str) -> bool {
    if !sent_by(change, "org.freedesktop.DBus") {
        return false;
    }
    change
        .body()
        .deserialize::<(String, String, String)>()
        .is_ok_and(|(name, old_owner, new_owner)| {
            name == PORTAL_NAME && old_owner == portal && new_owner != portal
        })
}

/// Whether the portal knows this connection as my-cm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Registration {
    /// Registered as [`APP_ID`].
    Registered,
    /// The portal has no registry (older than xdg-desktop-portal 1.19.1).
    NoRegistry,
    /// my-cm runs in Flatpak or Snap, whose sandbox names it.
    Sandboxed,
}

/// Closes a portal request whose answer nobody will wait for any more.
struct CloseOnDrop {
    request: Option<zbus::Proxy<'static>>,
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        let Some(request) = self.request.take() else {
            return;
        };
        // Closing is a call, so it runs on a task of its own; without a runtime (the helper is
        // ending), the portal closes the request when the connection goes away.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = tokio::time::timeout(CALL_TIMEOUT, request.call_method("Close", &())).await;
            });
        }
    }
}

/// A call with [`CALL_TIMEOUT`], its failure sorted.
async fn timed(
    call: impl Future<Output = zbus::Result<zbus::message::Message>>,
) -> Result<zbus::message::Message, PortalError> {
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(error)) => Err(classify(&error)),
        Err(_elapsed) => Err(PortalFailure::TimedOut.into()),
    }
}

/// Sorts a D-Bus failure by the error's name.
pub(crate) fn classify(error: &zbus::Error) -> PortalError {
    let name = match error {
        zbus::Error::MethodError(name, _, _) => Some(name.as_str().to_owned()),
        zbus::Error::FDO(fdo) => Some(zbus::DBusError::name(&**fdo).as_str().to_owned()),
        _ => None,
    };
    let failure = name.as_deref().map_or(PortalFailure::Failed, failure_of);
    PortalError {
        failure,
        dbus_error: name.as_deref().and_then(DbusErrorName::new),
    }
}

/// The failure a D-Bus error name means.
pub(crate) fn failure_of(name: &str) -> PortalFailure {
    match name {
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner"
        | "org.freedesktop.DBus.Error.UnknownInterface"
        | "org.freedesktop.DBus.Error.UnknownMethod"
        | "org.freedesktop.DBus.Error.UnknownObject"
        | "org.freedesktop.DBus.Error.UnknownProperty" => PortalFailure::Missing,
        "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.portal.Error.NotAllowed" => {
            PortalFailure::Denied
        }
        "org.freedesktop.portal.Error.Cancelled" => PortalFailure::Cancelled,
        "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Timeout"
        | "org.freedesktop.DBus.Error.TimedOut" => PortalFailure::TimedOut,
        spawn if spawn.starts_with("org.freedesktop.DBus.Error.Spawn.") => {
            PortalFailure::NotStarted
        }
        _ => PortalFailure::Failed,
    }
}

/// A file filter as the portal takes it: `(sa(us))`, 0 for a glob and 1 for a media type.
type WireFilter = (String, Vec<(u32, String)>);

fn wire_filter(filter: &crate::portal::values::FileFilter) -> WireFilter {
    (
        filter.label().to_owned(),
        filter
            .patterns()
            .iter()
            .map(|pattern| match pattern {
                FilterPattern::Glob(glob) => (0, glob.clone()),
                FilterPattern::MediaType(media_type) => (1, media_type.clone()),
            })
            .collect(),
    )
}

/// A path as the portal takes one: bytes ending in NUL (`ay`).
fn nul_terminated(path: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(path.len() + 1);
    bytes.extend_from_slice(path.as_bytes());
    bytes.push(0);
    bytes
}

enum ChooserOptions {
    Open(OpenFileOptions),
    Save(SaveFileOptions),
}

/// The options of `FileChooser.OpenFile`.
#[derive(Debug, SerializeDict, Type)]
#[zbus(signature = "a{sv}")]
struct OpenFileOptions {
    handle_token: String,
    accept_label: Option<String>,
    modal: Option<bool>,
    multiple: Option<bool>,
    directory: Option<bool>,
    filters: Option<Vec<WireFilter>>,
    current_filter: Option<WireFilter>,
    current_folder: Option<Vec<u8>>,
}

/// The options of `FileChooser.SaveFile`.
#[derive(Debug, SerializeDict, Type)]
#[zbus(signature = "a{sv}")]
struct SaveFileOptions {
    handle_token: String,
    accept_label: Option<String>,
    modal: Option<bool>,
    filters: Option<Vec<WireFilter>>,
    current_filter: Option<WireFilter>,
    current_name: Option<String>,
    current_folder: Option<Vec<u8>>,
}

/// The notification of `Notification.AddNotification`: plain text only (no `markup-body`), no
/// icon (the portal shows the application's), no actions.
#[derive(Debug, SerializeDict, Type)]
#[zbus(signature = "a{sv}")]
struct NotificationOptions {
    title: String,
    body: Option<String>,
    priority: String,
}

/// The options of `OpenURI.OpenURI`: never `writable`, and `ask` false, so the user's browser
/// opens without a chooser.
#[derive(Debug, SerializeDict, Type)]
#[zbus(signature = "a{sv}")]
struct OpenUriOptions {
    handle_token: String,
    ask: Option<bool>,
    activation_token: Option<String>,
}

/// The code of a `Response` (`ua{sv}`), its results skipped without being built.
struct WireResponseCode(u32);

impl Type for WireResponseCode {
    const SIGNATURE: &'static Signature =
        <(u32, std::collections::HashMap<String, zbus::OwnedVariant>) as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for WireResponseCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CodeVisitor;
        impl<'de> Visitor<'de> for CodeVisitor {
            type Value = WireResponseCode;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a response code and results")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let code = seq
                    .next_element::<u32>()?
                    .ok_or_else(|| de::Error::custom("a response without its code"))?;
                seq.next_element::<IgnoredAny>()?;
                Ok(WireResponseCode(code))
            }
        }
        deserializer.deserialize_tuple(2, CodeVisitor)
    }
}

/// The `Response` of a file chooser (`ua{sv}`): its code, and its `uris` (`as`) if present.
/// Every other result is skipped without being built.
struct WireChooserResponse {
    code: u32,
    /// `None` without `uris`; the failure when they are more or longer than taken, or of
    /// another type.
    uris: Option<Result<Vec<String>, PortalFailure>>,
}

impl Type for WireChooserResponse {
    const SIGNATURE: &'static Signature = WireResponseCode::SIGNATURE;
}

impl<'de> Deserialize<'de> for WireChooserResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_tuple(2, ChooserResponseVisitor)
    }
}

struct ChooserResponseVisitor;

impl<'de> Visitor<'de> for ChooserResponseVisitor {
    type Value = WireChooserResponse;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a response code and results")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let code = seq
            .next_element::<u32>()?
            .ok_or_else(|| de::Error::custom("a response without its code"))?;
        let uris = seq
            .next_element_seed(ResultsSeed)?
            .ok_or_else(|| de::Error::custom("a response without its results"))?;
        Ok(WireChooserResponse { code, uris })
    }
}

/// The results (`a{sv}`): only `uris` is read.
struct ResultsSeed;

impl<'de> DeserializeSeed<'de> for ResultsSeed {
    type Value = Option<Result<Vec<String>, PortalFailure>>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ResultsSeed {
    type Value = Option<Result<Vec<String>, PortalFailure>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at most {MAX_RESULT_ENTRIES} results")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut uris = None;
        let mut entries = 0_usize;
        while let Some(key) = map.next_key_seed(crate::wire::BoundedStr {
            max: MAX_RESULT_KEY_LEN,
            what: "a result key",
        })? {
            entries += 1;
            if entries > MAX_RESULT_ENTRIES {
                return Err(de::Error::custom("too many results"));
            }
            if key == "uris" && uris.is_none() {
                uris = Some(map.next_value_seed(UrisVariant)?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(uris)
    }
}

/// The `uris` variant: `as`, at most [`MAX_CHOSEN_FILES`] of at most [`MAX_FILE_URI_LEN`] bytes.
struct UrisVariant;

impl<'de> DeserializeSeed<'de> for UrisVariant {
    type Value = Result<Vec<String>, PortalFailure>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        // A variant reads as its signature, then its value.
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for UrisVariant {
    type Value = Result<Vec<String>, PortalFailure>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a variant")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let signature = seq
            .next_element_seed(crate::wire::BoundedStr {
                max: MAX_SIGNATURE_LEN,
                what: "a signature",
            })?
            .ok_or_else(|| de::Error::custom("a variant without its signature"))?;
        if signature == "as" {
            Ok(seq
                .next_element_seed(UriList)?
                .unwrap_or(Err(PortalFailure::InvalidAnswer)))
        } else {
            seq.next_element::<IgnoredAny>()?;
            Ok(Err(PortalFailure::InvalidAnswer))
        }
    }
}

/// The list of URIs; one too many, or one too long, stops the copying and is remembered.
struct UriList;

impl<'de> DeserializeSeed<'de> for UriList {
    type Value = Result<Vec<String>, PortalFailure>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for UriList {
    type Value = Result<Vec<String>, PortalFailure>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of URIs")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        // No capacity from the size hint: it comes from the portal.
        let mut uris = Vec::new();
        let mut failure = None;
        while let Some(uri) = seq.next_element_seed(OptionalUri)? {
            if failure.is_some() {
                continue;
            }
            match uri {
                Some(_) if uris.len() == MAX_CHOSEN_FILES => {
                    failure = Some(PortalFailure::TooManyFiles);
                    uris = Vec::new();
                }
                Some(uri) => uris.push(uri),
                None => {
                    failure = Some(PortalFailure::NotLocal);
                    uris = Vec::new();
                }
            }
        }
        Ok(failure.map_or(Ok(uris), Err))
    }
}

/// One URI: `Some` if it is at most [`MAX_FILE_URI_LEN`] bytes, `None` (and not copied) if not.
struct OptionalUri;

impl<'de> DeserializeSeed<'de> for OptionalUri {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for OptionalUri {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a URI")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok((value.len() <= MAX_FILE_URI_LEN).then(|| value.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use zbus::Variant;
    use zbus::wire::Endian;
    use zbus::wire::serialized::Context;

    use super::*;

    #[test]
    fn only_the_portal_s_own_response_is_taken() -> zbus::Result<()> {
        let response = |sender: Option<&'static str>| {
            let builder = zbus::Message::signal(
                "/org/freedesktop/portal/desktop/request/1_5/my_cm_1",
                "org.freedesktop.portal.Request",
                "Response",
            );
            let builder = match sender {
                Some(sender) => builder.sender(sender),
                None => builder,
            };
            builder.build(&(0u32, HashMap::<&str, Variant<'_>>::new()))
        };
        assert!(sent_by(&response(Some(":1.7"))?, ":1.7"));
        assert!(!sent_by(&response(Some(":1.70"))?, ":1.7"));
        assert!(!sent_by(&response(Some(":1.8"))?, ":1.7"));
        assert!(!sent_by(&response(None)?, ":1.7"));
        Ok(())
    }

    #[test]
    fn only_the_bus_says_that_the_portal_left() -> zbus::Result<()> {
        let change = |sender: &'static str, old: &str, new: &str| {
            zbus::Message::signal(
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameOwnerChanged",
            )
            .sender(sender)
            .build(&(PORTAL_NAME, old, new))
        };
        let bus = "org.freedesktop.DBus";
        assert!(portal_left(&change(bus, ":1.7", "")?, ":1.7"));
        assert!(portal_left(&change(bus, ":1.7", ":1.9")?, ":1.7"));
        // Another portal's change, or one that keeps ours.
        assert!(!portal_left(&change(bus, ":1.8", "")?, ":1.7"));
        assert!(!portal_left(&change(bus, "", ":1.7")?, ":1.7"));
        assert!(!portal_left(&change(bus, ":1.7", ":1.7")?, ":1.7"));
        // Forged by a peer.
        assert!(!portal_left(&change(":1.9", ":1.7", ":1.9")?, ":1.7"));
        // Another name.
        let other = zbus::Message::signal(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
        )
        .sender(bus)
        .build(&("org.example.Other", ":1.7", ""))?;
        assert!(!portal_left(&other, ":1.7"));
        Ok(())
    }

    fn decode<T>(value: &(impl serde::Serialize + zbus::DynamicType)) -> zbus::Result<T>
    where
        T: for<'de> Deserialize<'de> + Type,
    {
        let ctxt = Context::new(Endian::Little, 0);
        let data = zbus::wire::to_bytes(ctxt, value)?;
        Ok(data.deserialize_for_signature::<_, T>(T::SIGNATURE)?.0)
    }

    fn results(uris: Variant<'static>) -> HashMap<&'static str, Variant<'static>> {
        let mut results = HashMap::new();
        results.insert("uris", uris);
        results.insert(
            "choices",
            Variant::from(zbus::wire::Array::from(vec![1_u32; 1024])),
        );
        results
    }

    #[test]
    fn a_chooser_response_keeps_only_its_uris() -> zbus::Result<()> {
        let uris = Variant::from(vec!["file:///a", "file:///b"]);
        let answer = decode::<WireChooserResponse>(&(0_u32, results(uris)))?;
        assert_eq!(answer.code, 0);
        assert_eq!(
            answer.uris,
            Some(Ok(vec!["file:///a".to_owned(), "file:///b".to_owned()]))
        );
        let empty: HashMap<&str, Variant<'_>> = HashMap::new();
        let cancelled = decode::<WireChooserResponse>(&(1_u32, empty))?;
        assert_eq!((cancelled.code, cancelled.uris), (1, None));
        Ok(())
    }

    #[test]
    fn hostile_chooser_responses_are_bounded() -> zbus::Result<()> {
        let many = Variant::from(vec!["file:///a"; MAX_CHOSEN_FILES + 1]);
        let answer = decode::<WireChooserResponse>(&(0_u32, results(many)))?;
        assert_eq!(answer.uris, Some(Err(PortalFailure::TooManyFiles)));

        let huge = Variant::from(vec!["x".repeat(MAX_FILE_URI_LEN + 1)]);
        let answer = decode::<WireChooserResponse>(&(0_u32, results(huge)))?;
        assert_eq!(answer.uris, Some(Err(PortalFailure::NotLocal)));

        let wrong_type = Variant::from(7_u32);
        let answer = decode::<WireChooserResponse>(&(0_u32, results(wrong_type)))?;
        assert_eq!(answer.uris, Some(Err(PortalFailure::InvalidAnswer)));

        let crowded: HashMap<String, Variant<'_>> = (0..=MAX_RESULT_ENTRIES)
            .map(|i| (format!("k{i}"), Variant::from(1_u32)))
            .collect();
        assert!(decode::<WireChooserResponse>(&(0_u32, crowded)).is_err());

        let mut long_key: HashMap<String, Variant<'_>> = HashMap::new();
        long_key.insert("k".repeat(MAX_RESULT_KEY_LEN + 1), Variant::from(1_u32));
        assert!(decode::<WireChooserResponse>(&(0_u32, long_key)).is_err());
        Ok(())
    }

    #[test]
    fn a_response_code_skips_its_results() -> zbus::Result<()> {
        assert_eq!(
            decode::<WireResponseCode>(&(2_u32, results(Variant::from(1_u32))))?.0,
            2
        );
        Ok(())
    }

    #[test]
    fn error_names_sort_into_failures() {
        for (name, failure) in [
            (
                "org.freedesktop.DBus.Error.ServiceUnknown",
                PortalFailure::Missing,
            ),
            (
                "org.freedesktop.DBus.Error.UnknownMethod",
                PortalFailure::Missing,
            ),
            (
                "org.freedesktop.DBus.Error.AccessDenied",
                PortalFailure::Denied,
            ),
            (
                "org.freedesktop.portal.Error.NotAllowed",
                PortalFailure::Denied,
            ),
            (
                "org.freedesktop.portal.Error.Cancelled",
                PortalFailure::Cancelled,
            ),
            (
                "org.freedesktop.DBus.Error.NoReply",
                PortalFailure::TimedOut,
            ),
            (
                "org.freedesktop.DBus.Error.Spawn.ChildExited",
                PortalFailure::NotStarted,
            ),
            ("org.freedesktop.portal.Error.Failed", PortalFailure::Failed),
            ("org.example.Whatever", PortalFailure::Failed),
        ] {
            assert_eq!(failure_of(name), failure, "{name}");
        }
    }

    #[test]
    fn options_serialize_as_the_portal_expects() -> zbus::Result<()> {
        let options = OpenFileOptions {
            handle_token: "my_cm_1".to_owned(),
            accept_label: None,
            modal: Some(true),
            multiple: Some(false),
            directory: None,
            filters: Some(vec![("RDP".to_owned(), vec![(0, "*.rdp".to_owned())])]),
            current_filter: None,
            current_folder: Some(nul_terminated("/home")),
        };
        let ctxt = Context::new(Endian::Little, 0);
        let data = zbus::wire::to_bytes(ctxt, &options)?;
        let back: HashMap<String, zbus::OwnedVariant> = data.deserialize_for_signature("a{sv}")?.0;
        let mut keys: Vec<&str> = back.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "current_folder",
                "filters",
                "handle_token",
                "modal",
                "multiple"
            ]
        );
        Ok(())
    }
}
