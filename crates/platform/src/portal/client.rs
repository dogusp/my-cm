//! The main process's side: [`PortalClient`], on a channel to a running portal helper.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use my_cm_ipc::{AsyncHelperClient, Channel, FatalKind, FatalReport, SandboxReport};
use tokio::sync::{oneshot, watch};

use crate::appearance::Appearance;
use crate::portal::MAX_CALLS;
use crate::portal::calls::Registration;
use crate::portal::protocol::{
    Answer, Call, CallId, FromHelper, MAX_BUS_ADDRESS_LEN, PROTOCOL_VERSION, ToHelper,
    WireAppearanceStart,
};
use crate::portal::values::{
    ChooserKind, ChosenFiles, FileChooserRequest, Notification, NotificationKey, OpenLinkRequest,
    PortalError, PortalFailure,
};
use crate::text;

type Wire = AsyncHelperClient<ToHelper, FromHelper>;

/// The timeouts of a portal helper's life, on the main process's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTimeouts {
    /// From the start of the helper to its answer to the handshake. Default 5 s.
    pub handshake: Duration,
    /// From the handshake to [`FromHelper::Ready`]: the helper connects to the bus, confines
    /// itself, registers with the portal and asks the Settings portal (which the bus may have to
    /// start). Default 20 s, above the helper's own worst case
    /// ([`HELPER_START_BUDGET`](crate::portal::HELPER_START_BUDGET), 15 s), so a slow desktop
    /// gets the helper's report of what was missing rather than a timeout.
    pub ready: Duration,
    /// Between liveness checks. Default 10 s.
    pub ping_interval: Duration,
    /// How long a liveness check may go unanswered before the helper counts as hung.
    /// Default 10 s.
    pub ping_timeout: Duration,
    /// How long a call that shows no dialog (a notification, withdrawing one) may take.
    /// Default 15 s.
    pub call: Duration,
    /// How long opening a link may take; the desktop may ask the user which browser to use.
    /// Default 120 s. File choosers have no limit: the user takes the time they need.
    pub open_link: Duration,
}

impl Default for ClientTimeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(5),
            ready: Duration::from_secs(20),
            ping_interval: Duration::from_secs(10),
            ping_timeout: Duration::from_secs(10),
            call: Duration::from_secs(15),
            open_link: Duration::from_secs(120),
        }
    }
}

impl ClientTimeouts {
    /// The longest any of them may be: an hour, so no deadline computed from one can overflow.
    pub const MAX: Duration = Duration::from_secs(3600);

    /// Checks that every timeout is longer than zero and at most [`Self::MAX`].
    ///
    /// # Errors
    ///
    /// [`TimeoutError`] naming the first that is not.
    pub fn check(&self) -> Result<(), TimeoutError> {
        for (which, duration) in [
            ("handshake", self.handshake),
            ("ready", self.ready),
            ("ping_interval", self.ping_interval),
            ("ping_timeout", self.ping_timeout),
            ("call", self.call),
            ("open_link", self.open_link),
        ] {
            if duration.is_zero() {
                return Err(TimeoutError::Zero { which });
            }
            if duration > Self::MAX {
                return Err(TimeoutError::TooLong { which });
            }
        }
        Ok(())
    }
}

/// Whether `address` is a session bus address the portal helper can be given: 1 to
/// [`MAX_BUS_ADDRESS_LEN`] bytes of printable ASCII (D-Bus addresses escape everything else).
/// [`PortalClient::start`] refuses any other with [`ClientStartError::BadBusAddress`].
#[must_use]
pub fn bus_address_is_passable(address: &str) -> bool {
    !address.is_empty() && text::is_printable_ascii(address, MAX_BUS_ADDRESS_LEN)
}

/// A timeout that cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TimeoutError {
    /// It is zero.
    #[error("the portal helper's timeout {which} must be longer than zero")]
    Zero {
        /// Which one.
        which: &'static str,
    },
    /// It is longer than [`ClientTimeouts::MAX`].
    #[error("the portal helper's timeout {which} must not be longer than an hour")]
    TooLong {
        /// Which one.
        which: &'static str,
    },
}

/// Why a portal helper could not be started on a channel.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientStartError {
    /// The bus address given is empty, longer than [`MAX_BUS_ADDRESS_LEN`] or not printable
    /// ASCII (D-Bus addresses escape everything else).
    #[error("the session bus address is not one my-cm can pass on")]
    BadBusAddress,
    /// A timeout is zero or longer than an hour. The helper was not spoken to.
    #[error(transparent)]
    BadTimeouts(#[from] TimeoutError),
    /// The helper cannot reach the session bus. Starting it again will not help.
    #[error("the portal helper cannot reach the D-Bus session bus, so my-cm has no portals")]
    NoBus(#[source] PortalError),
    /// The helper stopped: it could not confine itself, or failed.
    #[error("the portal helper stopped: {}", fatal_kind_text(.0.kind))]
    Fatal(HelperFatal),
    /// The helper did not answer in time.
    #[error("the portal helper did not start within {} ms", .0.as_millis())]
    TimedOut(Duration),
    /// The helper ended, or broke the protocol, before it was ready.
    #[error("the portal helper ended before it was ready")]
    Ended(#[source] my_cm_ipc::Error),
}

fn fatal_kind_text(kind: FatalKind) -> &'static str {
    match kind {
        FatalKind::SandboxSetup => "it could not confine itself",
        FatalKind::Protocol => "my-cm and it did not understand each other",
        FatalKind::Internal => "it failed",
    }
}

/// A helper's fatal report: its kind, and its detail for Show log, which the helper wrote.
#[derive(Clone, PartialEq, Eq)]
pub struct HelperFatal {
    /// The kind of failure.
    pub kind: FatalKind,
    detail: String,
}

impl HelperFatal {
    fn from_report(report: FatalReport) -> Self {
        Self {
            kind: report.kind,
            detail: report.detail.into_inner(),
        }
    }

    /// The detail, escaped for a log line or Show log: control, direction and invisible
    /// characters are written as `\u{…}`.
    #[must_use]
    pub fn detail(&self) -> String {
        text::escape(&self.detail, my_cm_ipc::MAX_FATAL_DETAIL_BYTES)
    }
}

impl fmt::Debug for HelperFatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperFatal")
            .field("kind", &self.kind)
            .field("detail", &self.detail())
            .finish()
    }
}

/// Why a call did not give its answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CallError {
    /// The portal did not do what was asked.
    #[error(transparent)]
    Portal(#[from] PortalError),
    /// The helper is gone (it ended, hung, or broke the protocol); a new one may be started.
    #[error("the portal helper is not running")]
    HelperGone,
    /// [`MAX_CALLS`] calls are already waiting for their answers.
    #[error("too many portal calls are waiting")]
    Busy,
    /// The helper did not answer in time; the call was given up.
    #[error("the portal helper did not answer in time")]
    TimedOut,
}

/// How a helper's life ended, as the channel shows it. The process's own exit is the spawner's
/// to collect.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HelperEnd {
    /// The helper closed its channel (it exited), or [`PortalClient::shutdown`] was asked.
    Closed,
    /// The helper reported a fatal error.
    Fatal(HelperFatal),
    /// The helper lost the session bus.
    NoBus(PortalError),
    /// The helper did not answer a liveness check in time.
    Unresponsive,
    /// The helper sent something the protocol does not allow; the channel was closed.
    ProtocolViolation(&'static str),
}

/// The desktop's appearance as far as my-cm knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppearanceStatus {
    /// The last known appearance: the desktop's, or [`Appearance::FALLBACK`] if it was never
    /// known. Kept when the helper ends.
    pub appearance: Appearance,
    /// Whether the portal offers `color-scheme` (Settings → Appearance says so if not).
    pub color_scheme_offered: bool,
    /// Whether the portal offers `contrast`.
    pub contrast_offered: bool,
    /// Why the appearance cannot be followed, when it cannot.
    pub unavailable: Option<PortalError>,
}

impl AppearanceStatus {
    /// What is known before any helper has answered.
    #[must_use]
    pub fn unknown() -> Self {
        Self {
            appearance: Appearance::FALLBACK,
            color_scheme_offered: false,
            contrast_offered: false,
            unavailable: None,
        }
    }
}

/// What a running helper reported when it was ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperReady {
    /// Its confinement: facts, to judge as a worker's are judged.
    pub sandbox: SandboxReport,
    /// Whether the portal knows the helper as my-cm.
    pub registration: Result<Registration, PortalError>,
}

/// Something that happened, for the application's event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PortalEvent {
    /// The desktop's appearance changed.
    AppearanceChanged(Appearance),
    /// The helper is gone; nothing follows. Start a new one (with a pause, if it ends again
    /// soon).
    Ended(HelperEnd),
}

/// The main process's client of a running portal helper.
///
/// It spawns nothing: it takes the main process's end of a channel whose other end a helper
/// process holds, and gives an async API over it. A task of its own reads everything the helper
/// sends, answers the waiting calls, keeps the appearance, and checks every few seconds that the
/// helper answers. The helper is treated as untrusted: each message is decoded with bounds and
/// checked (an answer only for a call that waits, of the kind it waits for, with paths, texts and
/// names that pass their checks); anything else ends the helper's use
/// ([`HelperEnd::ProtocolViolation`]) and every waiting call fails with
/// [`CallError::HelperGone`].
///
/// Clones share the same helper; when the last one is dropped, the helper is asked to exit
/// ([`PortalClient::shutdown`]).
#[derive(Debug, Clone)]
pub struct PortalClient {
    owner: Arc<Owner>,
    ready: HelperReady,
}

/// Shuts the helper down when the last client is dropped, so neither it nor the reader task
/// outlives every user.
#[derive(Debug)]
struct Owner {
    shared: Arc<Shared>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.shared.shutdown();
    }
}

/// The stream of [`PortalEvent`]s of a [`PortalClient`]. Appearance changes that come faster
/// than they are read are folded into the latest; the end is always delivered.
#[derive(Debug)]
pub struct PortalEvents {
    state: watch::Receiver<Snapshot>,
    seen: Appearance,
    end_reported: bool,
}

/// What the reader task publishes.
#[derive(Debug, Clone)]
struct Snapshot {
    appearance: AppearanceStatus,
    end: Option<HelperEnd>,
}

#[derive(Debug)]
struct Shared {
    /// `None` once the helper ended: the channel is closed when the last clone of it is gone.
    wire: Mutex<Option<Arc<Wire>>>,
    calls: Mutex<Pending>,
    state: watch::Sender<Snapshot>,
    timeouts: ClientTimeouts,
}

#[derive(Debug, Default)]
struct Pending {
    next_id: CallId,
    waiting: HashMap<CallId, Waiting>,
}

#[derive(Debug)]
struct Waiting {
    /// The kind of file chooser, `None` for the other calls.
    kind: Option<ChooserKind>,
    /// `None` once the caller gave up: the answer is then dropped when it comes.
    reply: Option<oneshot::Sender<Result<Answer, CallError>>>,
}

impl PortalClient {
    /// Starts using the helper at the other end of `channel`: the handshake, the bus address,
    /// then its report. Returns once it is ready, with its stream of events.
    ///
    /// `bus_address` is the session bus's D-Bus address
    /// ([`BusAddress::resolve`](crate::BusAddress::resolve)).
    ///
    /// # Errors
    ///
    /// [`ClientStartError`]. The caller ends the helper process in every case.
    pub async fn start(
        channel: Channel,
        bus_address: &str,
        timeouts: ClientTimeouts,
    ) -> Result<(Self, PortalEvents), ClientStartError> {
        timeouts.check()?;
        if !bus_address_is_passable(bus_address) {
            return Err(ClientStartError::BadBusAddress);
        }
        let address = my_cm_ipc::BoundedString::new(bus_address)
            .map_err(|_| ClientStartError::BadBusAddress)?;
        let wire = match Wire::handshake(channel, PROTOCOL_VERSION, timeouts.handshake).await {
            Ok(wire) => wire,
            Err(my_cm_ipc::Error::Timeout) => {
                return Err(ClientStartError::TimedOut(timeouts.handshake));
            }
            Err(error) => return Err(ClientStartError::Ended(error)),
        };
        wire.send(&ToHelper::Start {
            bus_address: address,
        })
        .map_err(ClientStartError::Ended)?;
        let first = match tokio::time::timeout(timeouts.ready, wire.recv()).await {
            Ok(Ok(message)) => message,
            Ok(Err(error)) => return Err(ClientStartError::Ended(error)),
            Err(_elapsed) => return Err(ClientStartError::TimedOut(timeouts.ready)),
        };
        let (sandbox, registration, appearance) = match first {
            FromHelper::Ready {
                sandbox,
                registration,
                appearance,
            } => (sandbox, registration, appearance),
            FromHelper::Unavailable { failure } => {
                return Err(match failure.check() {
                    Ok(error) => ClientStartError::NoBus(error),
                    Err(_) => ClientStartError::Ended(my_cm_ipc::Error::Unexpected {
                        expected: "Ready",
                        actual: "a malformed Unavailable",
                    }),
                });
            }
            FromHelper::Fatal { report } => {
                return Err(ClientStartError::Fatal(HelperFatal::from_report(report)));
            }
            other => {
                return Err(ClientStartError::Ended(my_cm_ipc::Error::Unexpected {
                    expected: "Ready",
                    actual: my_cm_ipc::HelperMessage::name(&other),
                }));
            }
        };
        let registration = match registration {
            Ok(registration) => Ok(registration),
            Err(failure) => Err(failure.check().map_err(|_| {
                ClientStartError::Ended(my_cm_ipc::Error::Unexpected {
                    expected: "Ready",
                    actual: "a malformed registration",
                })
            })?),
        };
        let appearance = match appearance {
            WireAppearanceStart::Known(known) => AppearanceStatus {
                appearance: known.appearance(),
                color_scheme_offered: known.color_scheme_offered,
                contrast_offered: known.contrast_offered,
                unavailable: None,
            },
            WireAppearanceStart::Unavailable(failure) => AppearanceStatus {
                unavailable: Some(failure.check().map_err(|_| {
                    ClientStartError::Ended(my_cm_ipc::Error::Unexpected {
                        expected: "Ready",
                        actual: "a malformed appearance failure",
                    })
                })?),
                ..AppearanceStatus::unknown()
            },
        };
        let wire = Arc::new(wire);
        let (state, receiver) = watch::channel(Snapshot {
            appearance: appearance.clone(),
            end: None,
        });
        let shared = Arc::new(Shared {
            wire: Mutex::new(Some(Arc::clone(&wire))),
            calls: Mutex::new(Pending::default()),
            state,
            timeouts,
        });
        tokio::spawn(read(Arc::clone(&shared), wire));
        let events = PortalEvents {
            state: receiver,
            seen: appearance.appearance,
            end_reported: false,
        };
        Ok((
            Self {
                owner: Arc::new(Owner { shared }),
                ready: HelperReady {
                    sandbox,
                    registration,
                },
            },
            events,
        ))
    }

    /// What the helper reported when it was ready.
    #[must_use]
    pub fn ready(&self) -> &HelperReady {
        &self.ready
    }

    /// The appearance now: the last known one, also after the helper ended.
    #[must_use]
    pub fn appearance(&self) -> AppearanceStatus {
        self.shared().state.borrow().appearance.clone()
    }

    /// Whether the helper is still in use (it has not ended, hung or broken the protocol).
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.shared().state.borrow().end.is_none()
    }

    /// How it ended, once it has.
    #[must_use]
    pub fn end(&self) -> Option<HelperEnd> {
        self.shared().state.borrow().end.clone()
    }

    /// Shows a file chooser and waits for the user: `Ok(None)` when they dismissed it. There is
    /// no time limit; dropping the future closes the dialog.
    ///
    /// # Errors
    ///
    /// [`CallError`].
    pub async fn choose_files(
        &self,
        request: FileChooserRequest,
    ) -> Result<Option<ChosenFiles>, CallError> {
        match self.call(Call::ChooseFiles(request), None).await? {
            Answer::Files(files) => Ok(files),
            // The reader accepts only files for a file chooser.
            Answer::Done => Err(CallError::HelperGone),
        }
    }

    /// Shows a notification, replacing one with the same key. Use it only while my-cm is not in
    /// front, and never with what a server wrote (DESIGN).
    ///
    /// # Errors
    ///
    /// [`CallError`].
    pub async fn notify(&self, notification: Notification) -> Result<(), CallError> {
        let limit = self.shared().timeouts.call;
        self.call(Call::Notify(notification), Some(limit))
            .await
            .map(|_| ())
    }

    /// Withdraws a notification; one no longer shown is no error.
    ///
    /// # Errors
    ///
    /// [`CallError`].
    pub async fn withdraw_notification(&self, key: NotificationKey) -> Result<(), CallError> {
        let limit = self.shared().timeouts.call;
        self.call(Call::Withdraw(key), Some(limit))
            .await
            .map(|_| ())
    }

    /// Opens a link in the user's browser (an OIDC sign-in page).
    ///
    /// # Errors
    ///
    /// [`CallError`]; [`PortalFailure::Cancelled`] when the user dismissed the desktop's choice
    /// of browser.
    pub async fn open_link(&self, request: OpenLinkRequest) -> Result<(), CallError> {
        let limit = self.shared().timeouts.open_link;
        self.call(Call::OpenLink(request), Some(limit))
            .await
            .map(|_| ())
    }

    /// Asks the helper to exit and stops using it; waiting calls fail with
    /// [`CallError::HelperGone`] and the events end with [`HelperEnd::Closed`].
    pub fn shutdown(&self) {
        self.owner.shared.shutdown();
    }

    fn shared(&self) -> &Shared {
        &self.owner.shared
    }

    async fn call(&self, call: Call, limit: Option<Duration>) -> Result<Answer, CallError> {
        let wire = self.shared().wire().ok_or(CallError::HelperGone)?;
        let kind = call.expects_files();
        let (reply, answer) = oneshot::channel();
        let id = {
            let mut calls = self.shared().lock_calls();
            if calls.waiting.len() >= MAX_CALLS {
                return Err(CallError::Busy);
            }
            let mut id = calls.next_id;
            while calls.waiting.contains_key(&id) {
                id = id.wrapping_add(1);
            }
            calls.next_id = id.wrapping_add(1);
            calls.waiting.insert(
                id,
                Waiting {
                    kind,
                    reply: Some(reply),
                },
            );
            id
        };
        let mut guard = GiveUpOnDrop {
            shared: self.shared(),
            id,
            armed: true,
        };
        if let Err(error) = wire.send(&ToHelper::Call {
            id,
            call: call.to_wire(),
        }) {
            guard.armed = false;
            self.shared().lock_calls().waiting.remove(&id);
            // A helper that does not read its calls is no longer of use.
            self.shared().violation_or_closed(&error);
            return Err(CallError::HelperGone);
        }
        drop(wire);
        let result = match limit {
            Some(limit) => match tokio::time::timeout(limit, answer).await {
                Ok(result) => result,
                // The guard gives the call up as it goes.
                Err(_elapsed) => return Err(CallError::TimedOut),
            },
            None => answer.await,
        };
        guard.armed = false;
        result.unwrap_or(Err(CallError::HelperGone))
    }
}

/// Gives a call up when its future is dropped before the answer came: the helper is asked to
/// close its dialog, and the answer is dropped when it comes.
struct GiveUpOnDrop<'a> {
    shared: &'a Shared,
    id: CallId,
    armed: bool,
}

impl Drop for GiveUpOnDrop<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let waiting = {
            let mut calls = self.shared.lock_calls();
            match calls.waiting.get_mut(&self.id) {
                Some(waiting) => {
                    waiting.reply = None;
                    true
                }
                None => false,
            }
        };
        if waiting && let Some(wire) = self.shared.wire() {
            let _ = wire.send(&ToHelper::Cancel { id: self.id });
        }
    }
}

impl Shared {
    fn shutdown(&self) {
        if let Some(wire) = self.wire() {
            let _ = wire.send(&ToHelper::Shutdown);
        }
        self.finish(HelperEnd::Closed);
    }

    fn wire(&self) -> Option<Arc<Wire>> {
        self.wire
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn lock_calls(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the helper's use once: the channel goes, waiting calls fail, the end is published.
    fn finish(&self, end: HelperEnd) {
        self.wire
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let waiting: Vec<Waiting> = self.lock_calls().waiting.drain().map(|(_, w)| w).collect();
        for waiting in waiting {
            if let Some(reply) = waiting.reply {
                let _ = reply.send(Err(CallError::HelperGone));
            }
        }
        self.state.send_if_modified(|snapshot| {
            if snapshot.end.is_some() {
                return false;
            }
            snapshot.end = Some(end);
            true
        });
    }

    fn violation_or_closed(&self, error: &my_cm_ipc::Error) {
        self.finish(match error {
            my_cm_ipc::Error::Closed => HelperEnd::Closed,
            my_cm_ipc::Error::PeerBacklogged => {
                HelperEnd::ProtocolViolation("the helper does not read its messages")
            }
            _ => HelperEnd::ProtocolViolation("a message could not be sent"),
        });
    }

    /// Handles one message after Ready; `Err` ends the helper's use.
    fn accept(&self, message: FromHelper, ping: &mut Option<u64>) -> Result<(), HelperEnd> {
        match message {
            FromHelper::Pong { nonce } => {
                if ping.take() != Some(nonce) {
                    return Err(HelperEnd::ProtocolViolation("a Pong for no Ping"));
                }
                Ok(())
            }
            FromHelper::Answer { id, answer } => {
                let waiting = self
                    .lock_calls()
                    .waiting
                    .remove(&id)
                    .ok_or(HelperEnd::ProtocolViolation("an answer to no call"))?;
                let checked = answer
                    .check(waiting.kind)
                    .map_err(|_| HelperEnd::ProtocolViolation("an answer that fails its checks"))?;
                if let Some(reply) = waiting.reply {
                    let _ = reply.send(checked.map_err(CallError::Portal));
                }
                Ok(())
            }
            FromHelper::AppearanceChanged { appearance } => {
                self.state.send_if_modified(|snapshot| {
                    let before = snapshot.appearance.clone();
                    snapshot.appearance = AppearanceStatus {
                        appearance: appearance.appearance(),
                        color_scheme_offered: appearance.color_scheme_offered,
                        contrast_offered: appearance.contrast_offered,
                        unavailable: None,
                    };
                    snapshot.appearance != before
                });
                Ok(())
            }
            FromHelper::Fatal { report } => Err(HelperEnd::Fatal(HelperFatal::from_report(report))),
            FromHelper::Unavailable { failure } => Err(match failure.check() {
                Ok(error) => HelperEnd::NoBus(error),
                Err(_) => HelperEnd::ProtocolViolation("a malformed Unavailable"),
            }),
            FromHelper::Ready { .. } => Err(HelperEnd::ProtocolViolation("a second Ready")),
        }
    }
}

/// The reader task: every message from the helper, and the liveness checks, until the end.
async fn read(shared: Arc<Shared>, wire: Arc<Wire>) {
    let timeouts = shared.timeouts;
    let mut ping: Option<u64> = None;
    let mut ping_sent_at = tokio::time::Instant::now();
    let mut nonce: u64 = 0;
    let mut tick = tokio::time::interval(timeouts.ping_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate; the helper just answered, so skip it.
    tick.tick().await;
    let end = loop {
        let deadline = ping.map(|_| ping_sent_at + timeouts.ping_timeout);
        tokio::select! {
            message = wire.recv() => match message {
                Ok(message) => {
                    if let Err(end) = shared.accept(message, &mut ping) {
                        break end;
                    }
                }
                Err(my_cm_ipc::Error::Closed) => break HelperEnd::Closed,
                Err(_) => break HelperEnd::ProtocolViolation("a message that does not decode"),
            },
            _ = tick.tick(), if ping.is_none() => {
                nonce = nonce.wrapping_add(1);
                if let Err(error) = wire.send(&ToHelper::Ping { nonce }) {
                    break match error {
                        my_cm_ipc::Error::Closed => HelperEnd::Closed,
                        _ => HelperEnd::Unresponsive,
                    };
                }
                ping = Some(nonce);
                ping_sent_at = tokio::time::Instant::now();
            },
            () = sleep_until(deadline) => break HelperEnd::Unresponsive,
            () = ended(&shared) => return,
        }
    };
    drop(wire);
    shared.finish(end);
}

/// Waits for `deadline`, or for ever without one.
async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Resolves once the helper's use was ended from outside the reader ([`PortalClient::shutdown`]).
async fn ended(shared: &Shared) {
    let mut state = shared.state.subscribe();
    let _ = state.wait_for(|snapshot| snapshot.end.is_some()).await;
}

impl PortalEvents {
    /// The next event; `None` after [`PortalEvent::Ended`].
    pub async fn next(&mut self) -> Option<PortalEvent> {
        loop {
            if self.end_reported {
                return None;
            }
            let (appearance, end) = {
                let snapshot = self.state.borrow_and_update();
                (snapshot.appearance.appearance, snapshot.end.clone())
            };
            if appearance != self.seen {
                self.seen = appearance;
                return Some(PortalEvent::AppearanceChanged(appearance));
            }
            if let Some(end) = end {
                self.end_reported = true;
                return Some(PortalEvent::Ended(end));
            }
            if self.state.changed().await.is_err() {
                // The client and its task are gone without an end: the helper is closed.
                self.end_reported = true;
                return Some(PortalEvent::Ended(HelperEnd::Closed));
            }
        }
    }
}

impl From<PortalFailure> for CallError {
    fn from(failure: PortalFailure) -> Self {
        Self::Portal(PortalError::new(failure))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_valid_and_outwait_the_helper() {
        let defaults = ClientTimeouts::default();
        assert_eq!(defaults.check(), Ok(()));
        assert!(defaults.ready > crate::portal::HELPER_START_BUDGET);
    }

    #[test]
    fn zero_and_overlong_timeouts_are_refused() {
        let zero = ClientTimeouts {
            ping_interval: Duration::ZERO,
            ..ClientTimeouts::default()
        };
        assert_eq!(
            zero.check(),
            Err(TimeoutError::Zero {
                which: "ping_interval"
            })
        );
        let long = ClientTimeouts {
            ping_timeout: Duration::MAX,
            ..ClientTimeouts::default()
        };
        assert_eq!(
            long.check(),
            Err(TimeoutError::TooLong {
                which: "ping_timeout"
            })
        );
        let longest = ClientTimeouts {
            open_link: ClientTimeouts::MAX,
            ..ClientTimeouts::default()
        };
        assert_eq!(longest.check(), Ok(()));
    }
}
