//! One my-cm per user session.
//!
//! The first my-cm to start owns the bus name [`APP_ID`] on the session bus (without queueing,
//! so it is never handed over to a later start) and serves the standard
//! `org.freedesktop.Application` interface at [`OBJECT_PATH`]: `Activate`, `Open` and
//! `ActivateAction`, with the platform data of the Desktop Entry Specification's "D-Bus
//! Activation" section. A later start finds the name taken, checks that its owner is my-cm, calls
//! the same method on it with its own request and activation token, and exits. Because it is the
//! standard interface, a desktop that starts my-cm by D-Bus activation later talks to it the same
//! way.
//!
//! Every request reaches the running my-cm as an [`InstanceEvent`] from
//! [`Primary::next_event`]. Requests come from any program of the same user on the session bus:
//!
//! - their arguments are bounded while they are decoded (the `wire` module): zbus holds the
//!   whole message (up to the 128 MiB D-Bus allows) while it is decoded, but decoding never
//!   builds more than the limits below;
//! - calls are handled one at a time and in order, without awaiting, and at most
//!   [`REQUEST_QUEUE_LEN`] wait for the application; more are refused as busy;
//! - links are [`UntrustedLink`]s: they open the connect dialog filled in, never a connection by
//!   themselves;
//! - actions are an allow-list ([`Action`]); my-cm has none yet, so every action is refused.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::mpsc;
use zbus::Variant;
use zbus::fdo::{RequestNameFlags, RequestNameReply};
use zbus::proxy::{CacheProperties, MethodFlags};

use crate::bus::{DbusFailure, SessionBus};
use crate::peer::{self, Owner};
use crate::text;
use crate::wire::{
    ACTIVATION_TOKEN_KEY, STARTUP_ID_KEY, WireActionName, WireIgnoredParameter, WireLinks,
    WirePlatformData,
};
use crate::{APP_ID, OBJECT_PATH};

/// The D-Bus interface the running instance serves.
pub const APPLICATION_INTERFACE: &str = "org.freedesktop.Application";

/// The most links one `Open` request may carry.
pub const MAX_URIS: usize = 256;
/// The longest link an `Open` request may carry, in bytes.
pub const MAX_URI_LEN: usize = 8 * 1024;
/// The longest action name, in bytes.
pub const MAX_ACTION_NAME_LEN: usize = 255;
/// The longest activation token or startup ID that is passed on, in bytes. Longer ones are
/// dropped: real tokens are well under a hundred bytes.
pub const MAX_TOKEN_LEN: usize = 4 * 1024;
/// How many requests may wait for the application before more are refused as busy.
pub const REQUEST_QUEUE_LEN: usize = 32;

/// How many times [`claim`] tries again when the running instance went away or was quitting.
const CLAIM_ATTEMPTS: usize = 3;

/// The error the running instance answers while it quits. Its prefix is [`APP_ID`]; a unit test
/// checks that the two agree.
const QUITTING_ERROR: &str = "io.github.dogusp.MyCm.Error.Quitting";

/// What a start of my-cm asks the running instance for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Show the window and bring it to the front.
    Activate,
    /// Open these links (`ssh://`, `rdp://`, `vnc://` from M7): each opens the connect dialog
    /// filled in, never a connection by itself.
    Open(Vec<UntrustedLink>),
    /// Run one of my-cm's actions.
    Action(Action),
}

/// The actions another start or the desktop may ask for, by name: an allow-list.
///
/// my-cm has none yet, so this has no variants and every `ActivateAction` is refused. An
/// action is never one that connects, unlocks, exports or changes trust (host keys,
/// certificates, credentials): those always need the user in the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {}

impl Action {
    /// The action with this name, if my-cm has it.
    #[must_use]
    pub fn from_name(_name: &str) -> Option<Self> {
        None
    }

    /// The action's name on D-Bus.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {}
    }
}

/// A link from another program: untrusted.
///
/// It is 1 to [`MAX_URI_LEN`] bytes of printable ASCII without spaces (RFC 3986 URIs are ASCII;
/// anything else is percent-encoded), which keeps out control characters, bidi overrides and
/// look-alike letters. It is not a string: it is shown only through its [`Display`](fmt::Display)
/// form, and M7 turns it into a proposal for the connect dialog.
#[derive(Clone, PartialEq, Eq)]
pub struct UntrustedLink(String);

/// Why a link is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a link is 1 to {MAX_URI_LEN} bytes of printable ASCII without spaces")]
pub struct InvalidLink;

impl UntrustedLink {
    /// Checks a link given to this start.
    ///
    /// # Errors
    ///
    /// [`InvalidLink`] when it is empty, too long or not printable ASCII.
    pub fn new(link: impl Into<String>) -> Result<Self, InvalidLink> {
        let link = link.into();
        if text::is_printable_ascii(&link, MAX_URI_LEN) {
            Ok(Self(link))
        } else {
            Err(InvalidLink)
        }
    }

    /// The link as it goes over D-Bus.
    pub(crate) fn wire(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UntrustedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Printable ASCII by construction; escaped all the same, so no change of the rule above
        // can make this a way out for raw text.
        f.write_str(&text::escape(&self.0, MAX_URI_LEN))
    }
}

impl fmt::Debug for UntrustedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UntrustedLink({self})")
    }
}

/// The launcher's data for raising the window: the Desktop Entry Specification's platform data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformData {
    /// The XDG activation token (Wayland `xdg_activation_v1`): pass it to the window when
    /// raising it, so the compositor lets the window take the focus.
    pub activation_token: Option<String>,
    /// The X11 startup notification ID: complete the startup notification with it, so the
    /// launcher stops showing "starting".
    pub startup_id: Option<String>,
}

/// A request with the launcher's data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationRequest {
    /// What is asked for.
    pub request: Request,
    /// How to raise the window for it.
    pub platform_data: PlatformData,
}

/// What reaches the running instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceEvent {
    /// A later start, or the desktop, asked for something.
    Request(ActivationRequest),
    /// The running instance no longer owns its name (the session bus went away). my-cm goes on
    /// running, but a later start will not find it; say so. Comes once, as the last event.
    NameLost,
}

/// How [`claim`] behaves. Built with [`ClaimOptions::default`] and the `with_` methods.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClaimOptions {
    /// How long a later start waits for the running instance to answer, or to finish quitting,
    /// before it gives up. The running instance only queues the request before it answers, so
    /// this is about a hung process, not a busy one.
    pub forward_timeout: Duration,
}

impl Default for ClaimOptions {
    fn default() -> Self {
        Self {
            forward_timeout: Duration::from_secs(10),
        }
    }
}

impl ClaimOptions {
    /// These options with another [`ClaimOptions::forward_timeout`].
    #[must_use]
    pub fn with_forward_timeout(mut self, timeout: Duration) -> Self {
        self.forward_timeout = timeout;
        self
    }
}

/// The outcome of [`claim`].
#[derive(Debug)]
pub enum Claim {
    /// This process is the instance: show the window for its own request, then serve
    /// [`Primary::next_event`].
    Primary(Primary),
    /// The running instance accepted the request: this process exits successfully.
    Forwarded,
}

/// Why [`claim`] could not settle which process is the instance. The texts are fixed and in
/// my-cm's own words; nothing another program wrote is in them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InstanceError {
    /// my-cm is running but did not answer: it hangs.
    #[error(
        "my-cm is already running but did not answer within {} ms; close it and start my-cm again",
        waited.as_millis()
    )]
    NotResponding {
        /// How long this start waited.
        waited: Duration,
    },
    /// The running my-cm is quitting and did not finish in time.
    #[error(
        "my-cm is quitting but did not finish within {} ms; start my-cm again in a moment",
        waited.as_millis()
    )]
    StillQuitting {
        /// How long this start waited.
        waited: Duration,
    },
    /// The running my-cm has too many requests waiting.
    #[error("my-cm is already running but too busy to take the request; try again")]
    Busy,
    /// The running my-cm found the request invalid.
    #[error("my-cm is already running and refused the request as invalid")]
    Rejected,
    /// Another program owns my-cm's bus name and is not my-cm: it does not offer my-cm's
    /// interface.
    #[error(
        "another program holds my-cm's bus name {APP_ID} and is not my-cm; close it and start \
         my-cm again"
    )]
    NameHeldByOther,
    /// Another program, by its executable, owns my-cm's bus name; nothing was sent to it.
    #[error(
        "the program with process ID {pid} holds my-cm's bus name {APP_ID} but is not my-cm; \
         nothing was sent to it; close it and start my-cm again"
    )]
    NameHeldByAnotherProgram {
        /// Its process ID, as the bus reported it.
        pid: u32,
    },
    /// The request breaks one of the limits of this module, so it is not sent.
    #[error("the request cannot be passed to my-cm: {0}")]
    InvalidRequest(&'static str),
    /// This connection already is the running instance: claim once per process.
    #[error("this my-cm already is the running my-cm")]
    AlreadyClaimed,
    /// The instance kept changing hands while this start tried to reach it.
    #[error("my-cm was starting and stopping at the same time; start it again")]
    Unsettled,
    /// D-Bus failed in a way that leaves it unknown whether my-cm runs.
    #[error("the session bus failed while my-cm looked for a running my-cm: {source}")]
    Bus {
        /// What D-Bus said, escaped and cut.
        source: DbusFailure,
    },
}

impl InstanceError {
    fn bus(error: zbus::Error) -> Self {
        Self::Bus {
            source: DbusFailure::zbus(error),
        }
    }
}

/// The sender of the request queue, while the instance accepts requests. Taken (set to `None`)
/// under the lock when it stops, so every call either is in the queue or was answered
/// "quitting".
type Accepting = Arc<Mutex<Option<mpsc::Sender<InstanceEvent>>>>;

fn stop_accepting(accepting: &Accepting) {
    accepting
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
}

/// The running instance: owns the name and receives requests.
///
/// When my-cm quits it calls [`Primary::release`]. Dropping it without that stops accepting
/// requests at once (later starts are told it is quitting and wait for it) and, when dropped
/// inside a Tokio runtime, gives the name up in a task; outside one the name goes when the
/// connection closes.
#[derive(Debug)]
#[must_use = "the instance stops accepting requests when this is dropped"]
pub struct Primary {
    bus: SessionBus,
    accepting: Accepting,
    events: mpsc::Receiver<InstanceEvent>,
    watcher: tokio::task::JoinHandle<()>,
    released: bool,
}

/// Stops a [`Primary`] from taking requests, at once and from any thread: what the window calls
/// the moment it has accepted to close, before [`Primary::release`] runs on the runtime. From
/// then on later starts are answered "quitting", wait, and become the instance themselves.
#[derive(Debug, Clone)]
pub struct StopAccepting(Accepting);

impl StopAccepting {
    /// Stops accepting requests (synchronous; requests already accepted stay in the queue for
    /// [`Primary::release`] to return).
    pub fn stop(&self) {
        stop_accepting(&self.0);
    }
}

impl Primary {
    /// A handle that stops this instance from taking requests, synchronously.
    #[must_use]
    pub fn stop_accepting_handle(&self) -> StopAccepting {
        StopAccepting(Arc::clone(&self.accepting))
    }

    /// The next request, or `None` once nothing more can come (after [`InstanceEvent::NameLost`]).
    pub async fn next_event(&mut self) -> Option<InstanceEvent> {
        self.events.recv().await
    }

    /// Stops accepting requests, gives the name up and stops serving the interface, so that the
    /// next start becomes the instance. Called when my-cm quits.
    ///
    /// Returns the requests that were accepted but not yet read: each start that sent one was
    /// told it was handed over. The application decides what to do with them (for example not
    /// to quit after all); calls that come after this point are answered "quitting", and their
    /// starts wait and become the instance themselves.
    ///
    /// # Errors
    ///
    /// [`InstanceError::Bus`] when the session bus fails; the name goes anyway when the
    /// connection closes.
    pub async fn release(mut self) -> Result<Vec<ActivationRequest>, InstanceError> {
        stop_accepting(&self.accepting);
        self.watcher.abort();
        self.events.close();
        let mut pending = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            if let InstanceEvent::Request(request) = event {
                pending.push(request);
            }
        }
        self.released = true;
        let connection = self.bus.connection();
        connection
            .release_name(APP_ID)
            .await
            .map_err(InstanceError::bus)?;
        match connection
            .object_server()
            .remove::<ApplicationInterface, _>(OBJECT_PATH)
            .await
        {
            // Gone already: the name was lost and the watcher took the interface away.
            Ok(_) | Err(zbus::Error::InterfaceNotFound) => Ok(pending),
            Err(error) => Err(InstanceError::bus(error)),
        }
    }
}

impl Drop for Primary {
    fn drop(&mut self) {
        self.watcher.abort();
        if self.released {
            return;
        }
        stop_accepting(&self.accepting);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let connection = self.bus.connection().clone();
            runtime.spawn(async move {
                // Best effort while quitting: if it fails, the name goes with the connection.
                let _released = connection.release_name(APP_ID).await;
                remove_interface(&connection).await;
            });
        }
    }
}

impl ActivationRequest {
    /// "Show the window", with the launcher's tokens from the environment.
    #[must_use]
    pub fn activate_from_environment() -> Self {
        Self {
            request: Request::Activate,
            platform_data: PlatformData::from_environment(),
        }
    }

    /// Checks the request against the limits of this module.
    ///
    /// # Errors
    ///
    /// [`InstanceError::InvalidRequest`] naming the limit that is broken.
    pub fn validate(&self) -> Result<(), InstanceError> {
        validate_request(&self.request).map_err(InstanceError::InvalidRequest)
    }
}

impl PlatformData {
    /// The tokens a launcher gives a process it starts, from the environment:
    /// `XDG_ACTIVATION_TOKEN` (Wayland) and `DESKTOP_STARTUP_ID` (X11). Values that are not
    /// valid tokens are left out.
    ///
    /// The application reads them once, early in `main`, and then removes both variables
    /// before any thread starts (removing a variable is only sound while the process has one
    /// thread), so that no helper, worker or later program inherits a token meant for this
    /// start. It then raises its first window with its own token, the same way as for a
    /// forwarded request. (Qt reads these variables itself for its first window: QtGui contains
    /// `XDG_ACTIVATION_TOKEN`, the X11 platform plugin `DESKTOP_STARTUP_ID`, and both import
    /// `qunsetenv`; removing them first makes my-cm's own handling the only one.)
    #[must_use]
    pub fn from_environment() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// The tokens, looked up by variable name through `lookup`. Values that are not valid
    /// tokens are left out.
    #[must_use]
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let read = |name: &str| lookup(name).filter(|value| valid_token(value));
        Self {
            activation_token: read("XDG_ACTIVATION_TOKEN"),
            startup_id: read("DESKTOP_STARTUP_ID"),
        }
    }

    fn to_dbus(&self) -> std::collections::HashMap<&'static str, Variant<'_>> {
        let mut data = std::collections::HashMap::new();
        if let Some(token) = &self.activation_token {
            data.insert(ACTIVATION_TOKEN_KEY, Variant::from(token.as_str()));
        }
        if let Some(id) = &self.startup_id {
            data.insert(STARTUP_ID_KEY, Variant::from(id.as_str()));
        }
        data
    }
}

/// A token is opaque, but real ones (KWin's, GNOME Shell's, X11 startup IDs) are printable
/// ASCII of a sane length.
pub(crate) fn valid_token(token: &str) -> bool {
    text::is_printable_ascii(token, MAX_TOKEN_LEN)
}

fn validate_request(request: &Request) -> Result<(), &'static str> {
    match request {
        Request::Activate => Ok(()),
        Request::Open(links) if links.is_empty() => Err("Open needs at least one link"),
        Request::Open(links) if links.len() > MAX_URIS => Err("Open takes at most 256 links"),
        Request::Open(_) => Ok(()),
        Request::Action(action) => match *action {},
    }
}

/// The errors the running instance answers with.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.dogusp.MyCm.Error")]
enum ServiceError {
    /// A standard D-Bus error (invalid arguments, limits exceeded).
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The instance is quitting: the caller waits for the name to change hands.
    Quitting(String),
}

impl ServiceError {
    fn invalid_args(reason: String) -> Self {
        Self::ZBus(zbus::Error::FDO(Box::new(zbus::fdo::Error::InvalidArgs(
            reason,
        ))))
    }

    fn quitting() -> Self {
        Self::Quitting("my-cm is quitting".to_owned())
    }
}

/// `org.freedesktop.Application`, served by the running instance.
struct ApplicationInterface {
    accepting: Accepting,
}

impl ApplicationInterface {
    fn queue(&self, request: Request, platform_data: PlatformData) -> Result<(), ServiceError> {
        validate_request(&request)
            .map_err(|reason| ServiceError::invalid_args(reason.to_owned()))?;
        let accepting = self
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(sender) = accepting.as_ref() else {
            return Err(ServiceError::quitting());
        };
        let event = InstanceEvent::Request(ActivationRequest {
            request,
            platform_data,
        });
        sender.try_send(event).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => ServiceError::ZBus(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::LimitsExceeded(
                    "my-cm has too many requests waiting; try again".to_owned(),
                ),
            ))),
            mpsc::error::TrySendError::Closed(_) => ServiceError::quitting(),
        })
    }
}

// `spawn = false`: calls are handled one at a time, in order, on the connection's own task; the
// handlers never await, so a caller cannot pile up tasks.
#[zbus::interface(name = "org.freedesktop.Application", spawn = false)]
impl ApplicationInterface {
    /// Shows the window.
    fn activate(&self, platform_data: WirePlatformData) -> Result<(), ServiceError> {
        self.queue(Request::Activate, platform_data.0)
    }

    /// Opens links.
    fn open(&self, uris: WireLinks, platform_data: WirePlatformData) -> Result<(), ServiceError> {
        self.queue(Request::Open(uris.0), platform_data.0)
    }

    /// Runs an action: only those of the allow-list, which is empty today.
    fn activate_action(
        &self,
        action_name: WireActionName,
        _parameter: WireIgnoredParameter,
        platform_data: WirePlatformData,
    ) -> Result<(), ServiceError> {
        match Action::from_name(&action_name.0) {
            Some(action) => self.queue(Request::Action(action), platform_data.0),
            None => Err(ServiceError::invalid_args(format!(
                "my-cm has no action named {}",
                text::escape(&action_name.0, MAX_ACTION_NAME_LEN)
            ))),
        }
    }
}

/// Settles whether this process is the instance.
///
/// If no my-cm runs, this process takes the name and gets a [`Primary`]; it handles its own
/// `request` itself. Otherwise the owner of the name is checked to be my-cm, `request` is handed
/// to it and this returns [`Claim::Forwarded`]: the process exits. If the running my-cm is
/// quitting, this waits (at most [`ClaimOptions::forward_timeout`]) for it to give the name up
/// and tries again.
///
/// # Errors
///
/// [`InstanceError`]: the running my-cm hangs, is busy or refused, the name is held by another
/// program, the request breaks a limit, or the bus failed. The application tells the user the
/// error's text and exits with a failure.
pub async fn claim(
    bus: &SessionBus,
    request: &ActivationRequest,
    options: &ClaimOptions,
) -> Result<Claim, InstanceError> {
    request.validate()?;
    for _ in 0..CLAIM_ATTEMPTS {
        if let Some(primary) = try_own(bus).await? {
            return Ok(Claim::Primary(primary));
        }
        let dbus = zbus::fdo::DBusProxy::new(bus.connection())
            .await
            .map_err(InstanceError::bus)?;
        // Which connection owns the name now, to tell later whether it changed hands.
        let owner = match dbus
            .get_name_owner(APP_ID.try_into().map_err(InstanceError::bus)?)
            .await
        {
            Ok(owner) => owner,
            Err(zbus::fdo::Error::NameHasNoOwner(_)) => continue,
            Err(error) => return Err(InstanceError::bus(zbus::Error::FDO(Box::new(error)))),
        };
        match peer::owner_of_app_id(bus.connection())
            .await
            .map_err(InstanceError::bus)?
        {
            Owner::Gone => continue,
            Owner::Other { pid } => return Err(InstanceError::NameHeldByAnotherProgram { pid }),
            Owner::Same => {}
        }
        match forward(bus, request, options.forward_timeout).await {
            Ok(()) => return Ok(Claim::Forwarded),
            // The running instance quit between the two steps: try to become it.
            Err(Forward::OwnerGone) => {}
            Err(Forward::Quitting) => {
                wait_for_new_owner(&dbus, &owner, options.forward_timeout).await?;
            }
            Err(Forward::Failed(error)) => return Err(error),
        }
    }
    Err(InstanceError::Unsettled)
}

/// Waits until `owner`, which answered "quitting", no longer owns the name.
///
/// The signal stream is made only now and read until it ends here: a stream that is made but
/// not read would let forged signals fill its queue and hold up the connection. That the owner
/// may have let go between its answer and the subscription is covered by asking the bus once
/// the stream exists.
async fn wait_for_new_owner(
    dbus: &zbus::fdo::DBusProxy<'_>,
    owner: &zbus::names::OwnedUniqueName,
    timeout: Duration,
) -> Result<(), InstanceError> {
    let wait = async {
        let mut changes = dbus
            .receive_name_owner_changed_with_args(&[(0, APP_ID)])
            .await
            .map_err(InstanceError::bus)?;
        let name = APP_ID.try_into().map_err(InstanceError::bus)?;
        match dbus.get_name_owner(name).await {
            Ok(now) if now == *owner => {}
            // Gone, or another owner already.
            Ok(_) | Err(zbus::fdo::Error::NameHasNoOwner(_)) => return Ok(()),
            Err(error) => return Err(InstanceError::bus(zbus::Error::FDO(Box::new(error)))),
        }
        match changes.next().await {
            Some(_change) => Ok(()),
            None => Err(InstanceError::Unsettled),
        }
    };
    match tokio::time::timeout(timeout, wait).await {
        Ok(result) => result,
        Err(_elapsed) => Err(InstanceError::StillQuitting { waited: timeout }),
    }
}

/// Serves the interface and asks for the name; `None` when another process owns it.
async fn try_own(bus: &SessionBus) -> Result<Option<Primary>, InstanceError> {
    let connection = bus.connection();
    let (sender, events) = mpsc::channel(REQUEST_QUEUE_LEN);
    let watcher_sender = sender.clone();
    let accepting: Accepting = Arc::new(Mutex::new(Some(sender)));
    // The interface is served before the name is taken, so no call to the new owner is lost.
    let refused = connection
        .object_server()
        .at(
            OBJECT_PATH,
            ApplicationInterface {
                accepting: Arc::clone(&accepting),
            },
        )
        .await
        .map_err(InstanceError::bus)?;
    if refused.is_some() {
        // A Primary of this connection already serves the path: a second claim on the same
        // connection is a mistake of the caller, reported rather than silently sharing it.
        return Err(InstanceError::AlreadyClaimed);
    }
    // Watched from before the request, so a loss right after it is not missed.
    let lost = match zbus::fdo::DBusProxy::new(connection).await {
        Ok(proxy) => proxy.receive_name_lost().await,
        Err(error) => Err(error),
    };
    let lost = match lost {
        Ok(lost) => lost,
        Err(error) => {
            remove_interface(connection).await;
            return Err(InstanceError::bus(error));
        }
    };
    let reply = connection
        .request_name_with_flags(APP_ID, RequestNameFlags::DO_NOT_QUEUE)
        .await;
    match reply {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {}
        Ok(RequestNameReply::InQueue | RequestNameReply::Exists) | Err(zbus::Error::NameTaken) => {
            remove_interface(connection).await;
            return Ok(None);
        }
        Err(error) => {
            remove_interface(connection).await;
            return Err(InstanceError::bus(error));
        }
    }
    let watcher = tokio::spawn(watch_name(
        connection.clone(),
        lost,
        Arc::clone(&accepting),
        watcher_sender,
    ));
    Ok(Some(Primary {
        bus: bus.clone(),
        accepting,
        events,
        watcher,
        released: false,
    }))
}

async fn remove_interface(connection: &zbus::Connection) {
    // Best effort on a path that is being abandoned: if the bus failed, the caller reports that
    // failure, and the object goes with the connection.
    let _removed = connection
        .object_server()
        .remove::<ApplicationInterface, _>(OBJECT_PATH)
        .await;
}

/// Reports `NameLost` once, when the instance stops owning its name.
///
/// The name is requested with `DO_NOT_QUEUE` and without `ALLOW_REPLACEMENT`, so no other peer
/// can take it. The bus's `NameLost` signal then comes only when something on this connection
/// releases the name through the bus directly (`ReleaseName`, which zbus's own
/// `Connection::release_name` is not); a closed connection (the bus went away, the session
/// ended) is caught by `closed()`.
async fn watch_name(
    connection: zbus::Connection,
    mut lost: zbus::fdo::NameLostStream,
    accepting: Accepting,
    sender: mpsc::Sender<InstanceEvent>,
) {
    let name_lost = async {
        // Read until it comes: a stream that is not read would hold up the whole connection.
        while let Some(signal) = lost.next().await {
            if signal.args().is_ok_and(|args| args.name.as_str() == APP_ID) {
                return;
            }
        }
    };
    tokio::select! {
        () = name_lost => {}
        () = connection.closed() => {}
    }
    // Not read any more: drop it at once, so its queue cannot fill.
    drop(lost);
    stop_accepting(&accepting);
    // The interface no longer belongs to the instance.
    remove_interface(&connection).await;
    // The application reads events as it can; wait for room rather than lose the event. It
    // fails only when the application dropped its `Primary`, and then nobody is listening.
    // With this sender gone, `NameLost` is the last event and the channel closes after it.
    let _sent = sender.send(InstanceEvent::NameLost).await;
}

/// How a forward ended, when not with success.
enum Forward {
    OwnerGone,
    Quitting,
    Failed(InstanceError),
}

async fn forward(
    bus: &SessionBus,
    request: &ActivationRequest,
    timeout: Duration,
) -> Result<(), Forward> {
    let call = async {
        let proxy = zbus::proxy::Builder::<zbus::Proxy<'_>>::new(bus.connection())
            .destination(APP_ID)
            .path(OBJECT_PATH)
            .interface(APPLICATION_INTERFACE)
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let platform_data = request.platform_data.to_dbus();
        // Never let the bus start a my-cm for this call: if the running one quit, this
        // process becomes the instance itself.
        let flags = MethodFlags::NO_AUTO_START;
        match &request.request {
            Request::Activate => {
                proxy
                    .call_with_flags::<_, _, ()>("Activate", flags, &(platform_data,))
                    .await?;
            }
            Request::Open(links) => {
                let links: Vec<&str> = links.iter().map(UntrustedLink::wire).collect();
                proxy
                    .call_with_flags::<_, _, ()>("Open", flags, &(links, platform_data))
                    .await?;
            }
            Request::Action(action) => match *action {},
        }
        Ok::<(), zbus::Error>(())
    };
    match tokio::time::timeout(timeout, call).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(classify_forward_error(error, timeout)),
        Err(_elapsed) => Err(Forward::Failed(InstanceError::NotResponding {
            waited: timeout,
        })),
    }
}

/// Sorts the owner's answer by the error's name only; its message, written by the owner, is
/// dropped.
fn classify_forward_error(error: zbus::Error, timeout: Duration) -> Forward {
    use zbus::fdo::Error as Fdo;
    match error {
        zbus::Error::FDO(fdo) => match *fdo {
            Fdo::ServiceUnknown(_) | Fdo::NameHasNoOwner(_) => Forward::OwnerGone,
            // The bus gave up waiting before this start did.
            Fdo::NoReply(_) | Fdo::Timeout(_) | Fdo::TimedOut(_) => {
                Forward::Failed(InstanceError::NotResponding { waited: timeout })
            }
            Fdo::LimitsExceeded(_) => Forward::Failed(InstanceError::Busy),
            Fdo::InvalidArgs(_) => Forward::Failed(InstanceError::Rejected),
            Fdo::UnknownMethod(_)
            | Fdo::UnknownInterface(_)
            | Fdo::UnknownObject(_)
            | Fdo::AccessDenied(_) => Forward::Failed(InstanceError::NameHeldByOther),
            _ => Forward::Failed(InstanceError::Rejected),
        },
        zbus::Error::MethodError(name, _, _) if name.as_str() == QUITTING_ERROR => {
            Forward::Quitting
        }
        // Any other error name is the owner's own: a refusal, in our words.
        zbus::Error::MethodError(..) => Forward::Failed(InstanceError::Rejected),
        other => Forward::Failed(InstanceError::bus(other)),
    }
}

#[cfg(test)]
mod tests {
    use zbus::DBusError as _;

    use super::*;

    #[test]
    fn the_quitting_error_is_named_after_the_app_id() {
        assert_eq!(QUITTING_ERROR, format!("{APP_ID}.Error.Quitting"));
        assert_eq!(ServiceError::quitting().name().as_str(), QUITTING_ERROR);
    }

    #[test]
    fn tokens_are_printable_ascii_and_bounded() {
        assert!(valid_token("kwin-3d2f8c1e-1_TIME0"));
        assert!(valid_token("gnome-shell/my-cm/1234-5-host_TIME42"));
        assert!(!valid_token(""));
        assert!(!valid_token("a b"));
        assert!(!valid_token("a\u{1b}[31m"));
        assert!(!valid_token("a\u{202e}b"));
        assert!(valid_token(&"x".repeat(MAX_TOKEN_LEN)));
        assert!(!valid_token(&"x".repeat(MAX_TOKEN_LEN + 1)));
    }

    #[test]
    fn platform_data_comes_from_a_lookup() {
        let data = PlatformData::from_lookup(|name| match name {
            "XDG_ACTIVATION_TOKEN" => Some("wayland-token".to_owned()),
            "DESKTOP_STARTUP_ID" => Some("x11_TIME5".to_owned()),
            _ => None,
        });
        assert_eq!(data.activation_token.as_deref(), Some("wayland-token"));
        assert_eq!(data.startup_id.as_deref(), Some("x11_TIME5"));

        let none = PlatformData::from_lookup(|_| None);
        assert_eq!(none, PlatformData::default());

        let invalid = PlatformData::from_lookup(|name| match name {
            "XDG_ACTIVATION_TOKEN" => Some("token\u{200b}".to_owned()),
            _ => Some(String::new()),
        });
        assert_eq!(invalid, PlatformData::default());
    }

    #[test]
    fn platform_data_goes_out_only_with_the_tokens_it_has() {
        assert!(PlatformData::default().to_dbus().is_empty());
        let both = PlatformData {
            activation_token: Some("a".to_owned()),
            startup_id: Some("b".to_owned()),
        };
        let keys: Vec<_> = both.to_dbus().into_keys().collect();
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn links_are_printable_ascii_and_shown_only_escaped() {
        assert!(UntrustedLink::new("ssh://user@example.org:2222").is_ok());
        for bad in [
            String::new(),
            "ssh://a b".to_owned(),
            "ssh://\u{1b}]52;c;x".to_owned(),
            "ssh://\u{202e}gro.elpmaxe".to_owned(),
            "ssh://ex\u{200b}ample.org".to_owned(),
            "ssh://\u{430}pple.com".to_owned(),
            "ssh://a\u{2028}b".to_owned(),
            "\u{feff}ssh://a".to_owned(),
            "x".repeat(MAX_URI_LEN + 1),
        ] {
            assert_eq!(UntrustedLink::new(bad.clone()), Err(InvalidLink), "{bad:?}");
        }
    }

    #[test]
    fn links_display_as_they_are_and_nothing_else() -> Result<(), InvalidLink> {
        let link = UntrustedLink::new("vnc://h:5901")?;
        assert_eq!(link.to_string(), "vnc://h:5901");
        assert_eq!(format!("{link:?}"), "UntrustedLink(vnc://h:5901)");
        Ok(())
    }

    #[test]
    fn open_requests_are_bounded() -> Result<(), InvalidLink> {
        let link = UntrustedLink::new("ssh://h")?;
        assert!(validate_request(&Request::Open(vec![link.clone()])).is_ok());
        assert!(validate_request(&Request::Open(Vec::new())).is_err());
        assert!(validate_request(&Request::Open(vec![link.clone(); MAX_URIS])).is_ok());
        assert!(validate_request(&Request::Open(vec![link; MAX_URIS + 1])).is_err());
        Ok(())
    }

    #[test]
    fn no_action_is_allowed_yet() {
        for name in ["quick-connect", "connect", "unlock", "app.quit", ""] {
            assert_eq!(Action::from_name(name), None);
        }
    }

    #[test]
    fn errors_are_sorted_by_name_only() {
        let timeout = Duration::from_secs(1);
        let fdo = |error| zbus::Error::FDO(Box::new(error));
        let hostile = "\u{1b}[2J\u{202e}".repeat(1000);
        assert!(matches!(
            classify_forward_error(
                fdo(zbus::fdo::Error::ServiceUnknown(hostile.clone())),
                timeout
            ),
            Forward::OwnerGone
        ));
        assert!(matches!(
            classify_forward_error(
                fdo(zbus::fdo::Error::NameHasNoOwner(hostile.clone())),
                timeout
            ),
            Forward::OwnerGone
        ));
        assert!(matches!(
            classify_forward_error(
                fdo(zbus::fdo::Error::LimitsExceeded(hostile.clone())),
                timeout
            ),
            Forward::Failed(InstanceError::Busy)
        ));
        assert!(matches!(
            classify_forward_error(fdo(zbus::fdo::Error::InvalidArgs(hostile.clone())), timeout),
            Forward::Failed(InstanceError::Rejected)
        ));
        for other in [
            zbus::fdo::Error::UnknownMethod(hostile.clone()),
            zbus::fdo::Error::UnknownInterface(hostile.clone()),
            zbus::fdo::Error::UnknownObject(hostile.clone()),
            zbus::fdo::Error::AccessDenied(hostile.clone()),
        ] {
            assert!(matches!(
                classify_forward_error(fdo(other), timeout),
                Forward::Failed(InstanceError::NameHeldByOther)
            ));
        }
        assert!(matches!(
            classify_forward_error(fdo(zbus::fdo::Error::NoReply(hostile)), timeout),
            Forward::Failed(InstanceError::NotResponding { waited }) if waited == timeout
        ));
    }
}
