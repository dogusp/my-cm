//! A fake `xdg-desktop-portal` on a private bus: Settings, FileChooser, Notification, OpenURI
//! and the host registry, each recording what it was asked and answering as a test tells it,
//! hostile answers included.

#![allow(dead_code, unreachable_pub, missing_docs)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

pub const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
pub const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const REQUEST: &str = "org.freedesktop.portal.Request";

/// How the file chooser answers.
#[derive(Debug, Clone, PartialEq)]
pub enum ChooserAnswer {
    /// `Response` 0 with these URIs.
    Uris(Vec<String>),
    /// `Response` 0 with `uris` of the wrong type (a string, not a list).
    WrongType,
    /// `Response` 1: the user dismissed it.
    Dismissed,
    /// Another program on the bus sends `Response` 0 with these URIs first; the portal answers
    /// with its own a moment later.
    ForgedFirst {
        forged: Vec<String>,
        real: Vec<String>,
    },
    /// Another program first tells the caller, in a `NameOwnerChanged` signal sent to it
    /// directly, that it now owns the portal's name, then sends its own `Response`; the portal
    /// answers with its own a moment later.
    ForgedOwnerFirst {
        forged: Vec<String>,
        real: Vec<String>,
    },
    /// The portal gives its name up without answering (it crashed or was restarted); another
    /// program takes the name and sends a `Response` on the request's path.
    HandedOver { taker: Vec<String> },
    /// No answer until the request is closed.
    Never,
}

#[derive(Debug, Clone, Default)]
pub struct Recorded {
    pub registered: Vec<String>,
    pub chooser_calls: Vec<ChooserCall>,
    pub closed_requests: Vec<String>,
    pub notifications: Vec<NotificationCall>,
    pub removed: Vec<String>,
    pub opened: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ChooserCall {
    pub method: String,
    pub title: String,
    pub parent: String,
    pub option_keys: Vec<String>,
    pub multiple: Option<bool>,
    pub directory: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct NotificationCall {
    pub id: String,
    pub title: Option<String>,
    pub body: Option<String>,
    pub priority: Option<String>,
}

#[derive(Debug)]
struct State {
    recorded: Recorded,
    chooser: ChooserAnswer,
    color_scheme: u32,
    /// A second connection, not the portal's, that forges answers.
    forger: Option<zbus::Connection>,
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The path of a request object: the sender's unique name without `:` and with `.` as `_`.
fn request_path(
    header: &Header<'_>,
    options: &HashMap<String, OwnedVariant>,
) -> zbus::fdo::Result<String> {
    let sender = header
        .sender()
        .ok_or_else(|| zbus::fdo::Error::Failed("no sender".into()))?;
    let token = options
        .get("handle_token")
        .and_then(|value| String::try_from(value.clone()).ok())
        .ok_or_else(|| zbus::fdo::Error::InvalidArgs("no handle_token".into()))?;
    Ok(format!(
        "{PORTAL_PATH}/request/{}/{token}",
        sender.as_str().trim_start_matches(':').replace('.', "_")
    ))
}

fn uris(list: &[String]) -> HashMap<String, OwnedVariant> {
    let mut results = HashMap::new();
    if let Ok(value) = OwnedVariant::try_from(Variant::from(list.to_vec())) {
        results.insert("uris".to_owned(), value);
    }
    results
}

async fn respond(
    connection: &zbus::Connection,
    destination: &str,
    path: &str,
    code: u32,
    results: HashMap<String, OwnedVariant>,
) -> zbus::Result<()> {
    connection
        .emit_signal(
            Some(destination),
            path,
            REQUEST,
            "Response",
            &(code, results),
        )
        .await
}

/// A request object the portal serves until it answers or is closed.
struct FakeRequest {
    path: String,
    state: Shared,
}

#[zbus::interface(name = "org.freedesktop.portal.Request")]
impl FakeRequest {
    async fn close(
        &self,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> zbus::fdo::Result<()> {
        lock(&self.state)
            .recorded
            .closed_requests
            .push(self.path.clone());
        let _ = server.remove::<FakeRequest, _>(self.path.as_str()).await;
        Ok(())
    }
}

struct FakeFileChooser {
    state: Shared,
    version: u32,
}

impl FakeFileChooser {
    async fn call(
        &self,
        method: &str,
        header: Header<'_>,
        connection: &zbus::Connection,
        parent: &str,
        title: &str,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let path = request_path(&header, &options)?;
        let destination = header
            .sender()
            .map(|sender| sender.as_str().to_owned())
            .unwrap_or_default();
        let flag = |key: &str| {
            options
                .get(key)
                .and_then(|v| bool::try_from(v.clone()).ok())
        };
        let mut keys: Vec<String> = options.keys().cloned().collect();
        keys.sort();
        let (answer, forger) = {
            let mut state = lock(&self.state);
            state.recorded.chooser_calls.push(ChooserCall {
                method: method.to_owned(),
                title: title.to_owned(),
                parent: parent.to_owned(),
                option_keys: keys,
                multiple: flag("multiple"),
                directory: flag("directory"),
            });
            (state.chooser.clone(), state.forger.clone())
        };
        let request = FakeRequest {
            path: path.clone(),
            state: Arc::clone(&self.state),
        };
        connection
            .object_server()
            .at(path.as_str(), request)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let connection = connection.clone();
        let answer_path = path.clone();
        tokio::spawn(async move {
            // After the method's reply, as the real portal answers after the dialog.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let path = answer_path.as_str();
            let _ = match answer {
                ChooserAnswer::Uris(list) => {
                    respond(&connection, &destination, path, 0, uris(&list)).await
                }
                ChooserAnswer::WrongType => {
                    let mut results = HashMap::new();
                    if let Ok(value) = OwnedVariant::try_from(Variant::from("file:///x")) {
                        results.insert("uris".to_owned(), value);
                    }
                    respond(&connection, &destination, path, 0, results).await
                }
                ChooserAnswer::Dismissed => {
                    respond(&connection, &destination, path, 1, HashMap::new()).await
                }
                ChooserAnswer::ForgedFirst { forged, real } => {
                    if let Some(forger) = forger {
                        let _ = respond(&forger, &destination, path, 0, uris(&forged)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    respond(&connection, &destination, path, 0, uris(&real)).await
                }
                ChooserAnswer::ForgedOwnerFirst { forged, real } => {
                    if let Some(forger) = forger {
                        let forger_name = forger
                            .unique_name()
                            .map(|name| name.as_str().to_owned())
                            .unwrap_or_default();
                        let portal_name = connection
                            .unique_name()
                            .map(|name| name.as_str().to_owned())
                            .unwrap_or_default();
                        let _ = forger
                            .emit_signal(
                                Some(destination.as_str()),
                                "/org/freedesktop/DBus",
                                "org.freedesktop.DBus",
                                "NameOwnerChanged",
                                &(PORTAL_NAME, portal_name.as_str(), forger_name.as_str()),
                            )
                            .await;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let _ = respond(&forger, &destination, path, 0, uris(&forged)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    respond(&connection, &destination, path, 0, uris(&real)).await
                }
                ChooserAnswer::HandedOver { taker } => {
                    let Some(forger) = forger else { return };
                    if connection.release_name(PORTAL_NAME).await.is_err()
                        || forger.request_name(PORTAL_NAME).await.is_err()
                    {
                        return;
                    }
                    respond(&forger, &destination, path, 0, uris(&taker)).await
                }
                ChooserAnswer::Never => return,
            };
            let _ = connection
                .object_server()
                .remove::<FakeRequest, _>(path)
                .await;
        });
        OwnedObjectPath::try_from(path).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }
}

#[zbus::interface(name = "org.freedesktop.portal.FileChooser")]
impl FakeFileChooser {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        self.version
    }

    async fn open_file(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        parent_window: &str,
        title: &str,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.call(
            "OpenFile",
            header,
            connection,
            parent_window,
            title,
            options,
        )
        .await
    }

    async fn save_file(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        parent_window: &str,
        title: &str,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.call(
            "SaveFile",
            header,
            connection,
            parent_window,
            title,
            options,
        )
        .await
    }
}

struct FakeNotification {
    state: Shared,
}

#[zbus::interface(name = "org.freedesktop.portal.Notification")]
impl FakeNotification {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        2
    }

    fn add_notification(&self, id: &str, notification: HashMap<String, OwnedVariant>) {
        let text = |key: &str| {
            notification
                .get(key)
                .and_then(|value| String::try_from(value.clone()).ok())
        };
        let call = NotificationCall {
            id: id.to_owned(),
            title: text("title"),
            body: text("body"),
            priority: text("priority"),
        };
        lock(&self.state).recorded.notifications.push(call);
    }

    fn remove_notification(&self, id: &str) {
        lock(&self.state).recorded.removed.push(id.to_owned());
    }
}

struct FakeOpenUri {
    state: Shared,
}

#[zbus::interface(name = "org.freedesktop.portal.OpenURI")]
impl FakeOpenUri {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        4
    }

    #[zbus(name = "OpenURI")]
    async fn open_uri(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        _parent_window: &str,
        uri: &str,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let path = request_path(&header, &options)?;
        let destination = header
            .sender()
            .map(|sender| sender.as_str().to_owned())
            .unwrap_or_default();
        lock(&self.state).recorded.opened.push(uri.to_owned());
        let connection = connection.clone();
        let answer_path = path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = respond(&connection, &destination, &answer_path, 0, HashMap::new()).await;
        });
        OwnedObjectPath::try_from(path).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }
}

struct FakeRegistry {
    state: Shared,
}

#[zbus::interface(name = "org.freedesktop.host.portal.Registry")]
impl FakeRegistry {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        1
    }

    fn register(&self, app_id: &str, _options: HashMap<String, OwnedVariant>) {
        lock(&self.state)
            .recorded
            .registered
            .push(app_id.to_owned());
    }
}

struct FakeSettings {
    state: Shared,
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.portal.Error")]
enum SettingsError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NotFound(String),
}

impl FakeSettings {
    fn value(&self, namespace: &str, key: &str) -> Result<OwnedVariant, SettingsError> {
        if namespace == "org.freedesktop.appearance" && key == "color-scheme" {
            let scheme = lock(&self.state).color_scheme;
            return OwnedVariant::try_from(Variant::from(scheme)).map_err(SettingsError::ZBus);
        }
        Err(SettingsError::NotFound(
            "Requested setting not found".to_owned(),
        ))
    }
}

#[zbus::interface(name = "org.freedesktop.portal.Settings")]
impl FakeSettings {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        2
    }

    fn read_all(&self, _namespaces: Vec<String>) -> HashMap<String, HashMap<String, OwnedVariant>> {
        let mut all = HashMap::new();
        if let Ok(value) = self.value("org.freedesktop.appearance", "color-scheme") {
            let mut appearance = HashMap::new();
            appearance.insert("color-scheme".to_owned(), value);
            all.insert("org.freedesktop.appearance".to_owned(), appearance);
        }
        all
    }

    fn read(&self, namespace: &str, key: &str) -> Result<OwnedVariant, SettingsError> {
        let value = self.value(namespace, key)?;
        OwnedVariant::try_from(Variant::Variant(Box::new(Variant::from(value))))
            .map_err(SettingsError::ZBus)
    }

    fn read_one(&self, namespace: &str, key: &str) -> Result<OwnedVariant, SettingsError> {
        self.value(namespace, key)
    }

    #[zbus(signal)]
    async fn setting_changed(
        emitter: &SignalEmitter<'_>,
        namespace: &str,
        key: &str,
        value: Variant<'_>,
    ) -> zbus::Result<()>;
}

/// The fake portal, on its own connection, like the real one in its own process.
pub struct FakePortal {
    connection: zbus::Connection,
    state: Shared,
}

impl FakePortal {
    /// Starts it on the bus at `address` with the file chooser at `chooser_version`.
    pub async fn start(address: &str, chooser_version: u32) -> zbus::Result<Self> {
        let state = Arc::new(Mutex::new(State {
            recorded: Recorded::default(),
            chooser: ChooserAnswer::Dismissed,
            color_scheme: 1,
            forger: Some(zbus::connection::Builder::address(address).build().await?),
        }));
        let connection = zbus::connection::Builder::address(address)
            .serve_at(
                PORTAL_PATH,
                FakeSettings {
                    state: Arc::clone(&state),
                },
            )
            .serve_at(
                PORTAL_PATH,
                FakeFileChooser {
                    state: Arc::clone(&state),
                    version: chooser_version,
                },
            )
            .serve_at(
                PORTAL_PATH,
                FakeNotification {
                    state: Arc::clone(&state),
                },
            )
            .serve_at(
                PORTAL_PATH,
                FakeOpenUri {
                    state: Arc::clone(&state),
                },
            )
            .serve_at(
                PORTAL_PATH,
                FakeRegistry {
                    state: Arc::clone(&state),
                },
            )
            .name(PORTAL_NAME)
            .build()
            .await?;
        Ok(Self { connection, state })
    }

    pub fn answer_chooser_with(&self, answer: ChooserAnswer) {
        lock(&self.state).chooser = answer;
    }

    pub fn recorded(&self) -> Recorded {
        lock(&self.state).recorded.clone()
    }

    /// Changes `color-scheme` and says so, as the desktop's setting changes.
    pub async fn set_color_scheme(&self, scheme: u32) -> zbus::Result<()> {
        lock(&self.state).color_scheme = scheme;
        let settings = self
            .connection
            .object_server()
            .interface::<_, FakeSettings>(PORTAL_PATH)
            .await?;
        FakeSettings::setting_changed(
            settings.signal_emitter(),
            "org.freedesktop.appearance",
            "color-scheme",
            Variant::from(scheme),
        )
        .await
    }
}
