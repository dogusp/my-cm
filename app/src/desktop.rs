//! my-cm on the desktop, through `my_cm_platform`: one instance per session, the desktop's
//! light or dark preference, requests from later starts, and the signals that end the
//! program.
//!
//! Everything here runs on the core's Tokio runtime. What reaches the window goes through the
//! sinks [`Desktop::follow`] is given (the program queues it to the Qt thread), so this module
//! knows nothing of Qt and is tested on a private bus.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use my_cm_platform::appearance::{AppearanceWatch, Theme};
use my_cm_platform::instance::{
    self, ActivationRequest, Claim, ClaimOptions, InstanceError, InstanceEvent, Primary, Request,
    StopAccepting,
};
use my_cm_platform::{BusAddress, SessionBus};
use tokio::sync::Notify;

/// How long the first frame waits for the Settings portal before drawing with the default
/// theme (the portal may be being started by the bus).
pub const APPEARANCE_TIMEOUT: Duration = Duration::from_secs(3);

/// Where and how [`start`] looks for the desktop.
#[derive(Debug, Clone)]
pub struct StartOptions {
    /// The session bus: the user's, or a private one in tests.
    pub bus: BusAddress,
    /// How long to wait for the Settings portal.
    pub appearance_timeout: Duration,
    /// How the single-instance claim behaves.
    pub claim: ClaimOptions,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self {
            bus: BusAddress::Session,
            appearance_timeout: APPEARANCE_TIMEOUT,
            claim: ClaimOptions::default(),
        }
    }
}

/// The outcome of starting on the desktop.
#[derive(Debug)]
pub enum Start {
    /// Another my-cm runs and took this start's request: this process exits.
    Forwarded,
    /// This process is my-cm: open the window.
    Run(Desktop),
}

/// What the running my-cm keeps of the desktop.
#[derive(Debug)]
pub struct Desktop {
    /// The desktop's theme now, or the default when it could not be asked.
    pub theme: Theme,
    primary: Option<Primary>,
    watch: Option<AppearanceWatch>,
    /// Keeps the connection (and with it the single-instance name) for the whole run.
    bus: Option<SessionBus>,
}

impl Desktop {
    /// Whether this my-cm holds the single-instance name (false when it runs without a
    /// session bus).
    #[must_use]
    pub fn is_instance(&self) -> bool {
        self.primary.is_some()
    }
}

/// Connects to the session bus, settles which process is my-cm and reads the desktop's
/// theme. Without a session bus or a portal my-cm runs alone with the default look, and the
/// log says why.
///
/// # Errors
///
/// [`InstanceError`] when another my-cm runs but could not take the request (it hangs, is
/// busy, refused it, or the name belongs to another program): the user is told and this
/// start fails.
pub async fn start(
    request: &ActivationRequest,
    options: &StartOptions,
) -> Result<Start, InstanceError> {
    let bus = match SessionBus::connect(&options.bus).await {
        Ok(bus) => Some(bus),
        Err(error) => {
            tracing::warn!("{error}; running alone with the default look");
            None
        }
    };

    let mut primary = None;
    if let Some(bus) = &bus {
        match instance::claim(bus, request, &options.claim).await? {
            Claim::Forwarded => return Ok(Start::Forwarded),
            Claim::Primary(p) => primary = Some(p),
        }
    }

    let mut theme = Theme::DEFAULT;
    let mut watch = None;
    if let Some(bus) = &bus {
        match AppearanceWatch::start(bus, options.appearance_timeout).await {
            Ok(w) => {
                theme = w.current().theme();
                if !w.color_scheme_offered() {
                    tracing::info!(
                        "the desktop's Settings portal has no light or dark setting; using the default"
                    );
                }
                watch = Some(w);
            }
            // The error says what my-cm does instead.
            Err(error) => tracing::warn!("{error}"),
        }
    }

    Ok(Start::Run(Desktop {
        theme,
        primary,
        watch,
        bus,
    }))
}

/// [`start`], unless `quit` comes first (a signal asking my-cm to quit): then the start is
/// dropped where it is, nothing more is sent to a running my-cm, and the result is `None`.
///
/// # Errors
///
/// As [`start`].
pub async fn start_unless(
    request: &ActivationRequest,
    options: &StartOptions,
    quit: impl Future<Output = ()>,
) -> Result<Option<Start>, InstanceError> {
    tokio::select! {
        biased;
        () = quit => Ok(None),
        started = start(request, options) => started.map(Some),
    }
}

impl Desktop {
    /// From now on, on `runtime`: the desktop's theme changes go to `on_theme`, and later
    /// starts' requests to `on_request`. Each returns false once the window is gone, which ends
    /// its delivery. [`Following::quitter`] and [`Following::stop`] give the single-instance name
    /// up.
    pub fn follow(
        self,
        runtime: &tokio::runtime::Handle,
        mut on_theme: impl FnMut(Theme) -> bool + Send + 'static,
        on_request: impl FnMut(ActivationRequest) -> bool + Send + 'static,
    ) -> Following {
        let Self {
            primary,
            watch,
            bus,
            ..
        } = self;
        if let Some(mut watch) = watch {
            // The watch reads the portal's signals in its own task; this one only waits for
            // the latest value.
            runtime.spawn(async move {
                while let Some(appearance) = watch.next_change().await {
                    if !on_theme(appearance.theme()) {
                        break;
                    }
                }
            });
        }
        let quit = Arc::new(Notify::new());
        let stop_accepting = primary.as_ref().map(Primary::stop_accepting_handle);
        let instance = primary.map(|primary| {
            runtime.spawn(serve_instance(primary, on_request, Arc::clone(&quit), bus))
        });
        Following {
            quit,
            stop_accepting,
            instance,
        }
    }
}

/// The running desktop side, until my-cm quits.
#[derive(Debug)]
pub struct Following {
    quit: Arc<Notify>,
    stop_accepting: Option<StopAccepting>,
    instance: Option<tokio::task::JoinHandle<()>>,
}

/// Starts giving the single-instance name up; cheap to clone, callable from any thread.
#[derive(Debug, Clone)]
pub struct Quitter {
    quit: Arc<Notify>,
    stop_accepting: Option<StopAccepting>,
}

impl Quitter {
    /// my-cm is quitting: from the moment this returns, later starts are told so, wait, and
    /// become my-cm themselves instead of handing their request to a window that is closing.
    pub fn quit(&self) {
        // At once, on the caller's thread: no start may be accepted between the window's
        // close and the instance task waking up.
        if let Some(stop_accepting) = &self.stop_accepting {
            stop_accepting.stop();
        }
        // A stored permit: works whether or not the instance task is waiting right now.
        self.quit.notify_one();
    }
}

impl Following {
    /// What starts the quit from elsewhere (the window's close, a signal).
    #[must_use]
    pub fn quitter(&self) -> Quitter {
        Quitter {
            quit: Arc::clone(&self.quit),
            stop_accepting: self.stop_accepting.clone(),
        }
    }

    /// Quits (if that has not started) and waits until the name is given up.
    pub async fn stop(self) {
        self.quitter().quit();
        if let Some(instance) = self.instance {
            // A panic in the task has been reported by the runtime already.
            let _ = instance.await;
        }
    }
}

/// Serves requests from later starts until my-cm quits or the bus goes, then gives the name
/// up.
async fn serve_instance(
    mut primary: Primary,
    mut on_request: impl FnMut(ActivationRequest) -> bool + Send,
    quit: Arc<Notify>,
    bus: Option<SessionBus>,
) {
    // The connection lives as long as the instance serves requests.
    let _bus = bus;
    loop {
        tokio::select! {
            // Quitting wins over a request that is ready at the same time: that one is
            // returned by `release` as not handled.
            biased;
            () = quit.notified() => break,
            event = primary.next_event() => match event {
                Some(InstanceEvent::Request(request)) => {
                    log_request(&request.request);
                    if !on_request(request) {
                        break;
                    }
                }
                Some(InstanceEvent::NameLost) => tracing::warn!(
                    "my-cm lost its name on the session bus: a later start will open a second window"
                ),
                None => return,
            },
        }
    }
    match primary.release().await {
        // Each of these starts was told its request was handed over; the window is closing,
        // so there is nothing left to show them in. Said in the log.
        Ok(pending) if !pending.is_empty() => tracing::info!(
            count = pending.len(),
            "my-cm quit with requests from later starts it had not handled yet"
        ),
        Ok(_) => {}
        Err(error) => tracing::warn!("{error}"),
    }
}

/// What `SIGTERM` and `SIGINT` do: they ask my-cm to quit the way the window's Close button
/// does. Installed as soon as the core's runtime exists, so a signal that comes before the
/// window does is kept and acted on once the window is there (or the window is never opened).
#[derive(Clone)]
pub struct Termination {
    state: Arc<Mutex<TerminationState>>,
    requested: Arc<Notify>,
}

#[derive(Default)]
struct TerminationState {
    requested: bool,
    close: Option<Box<dyn FnMut() -> bool + Send>>,
}

impl std::fmt::Debug for Termination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Termination")
            .field("requested", &self.requested())
            .finish_non_exhaustive()
    }
}

impl Termination {
    /// Installs the handlers on `runtime`; from now on the signals no longer end the process
    /// at once.
    ///
    /// # Errors
    ///
    /// The error of installing a handler.
    pub fn install(runtime: &tokio::runtime::Handle) -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        let _context = runtime.enter();
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let termination = Self {
            state: Arc::new(Mutex::new(TerminationState::default())),
            requested: Arc::new(Notify::new()),
        };
        let handler = termination.clone();
        runtime.spawn(async move {
            loop {
                let (name, number) = tokio::select! {
                    Some(()) = terminate.recv() => ("SIGTERM", libc::SIGTERM),
                    Some(()) = interrupt.recv() => ("SIGINT", libc::SIGINT),
                    else => break,
                };
                if handler.requested() {
                    // Asked again while quitting (a quit that hangs, Ctrl+C twice): the user
                    // means it, so the process ends now, as the signal would have ended it.
                    tracing::warn!("{name} again: my-cm ends at once");
                    exit_at_once(128 + number);
                }
                tracing::info!("{name}: my-cm is quitting");
                handler.request();
            }
        });
        Ok(termination)
    }

    /// Waits until a signal asks my-cm to quit; at once if one has already.
    pub async fn wait(&self) {
        let notified = self.requested.notified();
        if self.requested() {
            return;
        }
        notified.await;
    }

    /// Whether a signal has asked my-cm to quit.
    #[must_use]
    pub fn requested(&self) -> bool {
        self.lock().requested
    }

    /// From now on a signal calls `close` (which closes the window, and returns false once
    /// the window is gone); called at once if a signal came already.
    pub fn on_close(&self, close: impl FnMut() -> bool + Send + 'static) {
        let mut state = self.lock();
        state.close = Some(Box::new(close));
        if state.requested {
            Self::run_close(&mut state);
        }
    }

    fn request(&self) {
        let mut state = self.lock();
        state.requested = true;
        Self::run_close(&mut state);
        drop(state);
        self.requested.notify_waiters();
    }

    fn run_close(state: &mut TerminationState) {
        if let Some(close) = state.close.as_mut()
            && !close()
        {
            state.close = None;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TerminationState> {
        // The state stays valid whatever panicked while holding it: two plain fields.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Ends the process now with `status`: no destructors, no atexit handlers, nothing that could
/// wait on the Qt thread, which may be the part that hangs.
fn exit_at_once(status: i32) -> ! {
    // SAFETY: `_exit` takes no pointers and never returns; it is async-signal-safe and does
    // not touch any state of this process that another thread could be using.
    unsafe { libc::_exit(status) }
}

/// What the window does for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    /// Bring the window to the front.
    pub raise: bool,
}

/// Decides what a request does. Starting my-cm again brings the window forward. Links
/// (`ssh://`, `rdp://`, `vnc://`) and actions have nothing to do until M7: they never connect
/// by themselves, and until their dialog exists they are ignored (and logged).
#[must_use]
pub fn respond(request: &Request) -> Response {
    match request {
        Request::Activate => Response { raise: true },
        Request::Open(_) | Request::Action(_) => Response { raise: false },
    }
}

/// How much of a link the log shows.
const LOGGED_LINK_CHARS: usize = 80;

/// Logs a request. Links come from outside (a browser, another program): the log gets how
/// many there were and the first one, escaped and cut short, never the request as it came.
fn log_request(request: &Request) {
    match request {
        Request::Activate => tracing::info!("a later start asked for the window"),
        Request::Open(links) => {
            let first = links
                .first()
                .map(|link| shorten(&link.to_string(), LOGGED_LINK_CHARS));
            tracing::info!(
                count = links.len(),
                first = first.as_deref().unwrap_or(""),
                "ignored links: opening links comes in a later version"
            );
        }
        Request::Action(action) => match *action {},
    }
}

/// `text` cut to at most `max` characters, with an ellipsis when it was longer.
fn shorten(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// The X11 startup notification message that ends the launch with `id` (the freedesktop
/// Startup Notification protocol: `remove: ID="…"`, with `"` and `\` escaped by a backslash).
#[must_use]
pub fn startup_remove_message(id: &str) -> String {
    let mut message = String::with_capacity(id.len() + 16);
    message.push_str("remove: ID=\"");
    for c in id.chars() {
        if c == '"' || c == '\\' {
            message.push('\\');
        }
        message.push(c);
    }
    message.push('"');
    message
}

#[cfg(test)]
mod tests {
    use my_cm_platform::instance::UntrustedLink;

    use super::*;

    #[test]
    fn activation_raises_the_window() {
        assert_eq!(respond(&Request::Activate), Response { raise: true });
    }

    #[test]
    fn links_do_nothing_yet() {
        let link = UntrustedLink::new("ssh://example.test").unwrap();
        assert_eq!(
            respond(&Request::Open(vec![link])),
            Response { raise: false }
        );
    }

    #[test]
    fn long_links_are_cut_for_the_log() {
        assert_eq!(shorten("ssh://a", 80), "ssh://a");
        let long = format!("ssh://{}", "a".repeat(200));
        let short = shorten(&long, 80);
        assert_eq!(short.chars().count(), 81);
        assert!(short.ends_with('…'));
        assert_eq!(shorten("ğüşıöç", 3), "ğüş…");
    }

    #[test]
    fn startup_message_quotes_the_id() {
        assert_eq!(
            startup_remove_message("kwin-123_TIME456"),
            "remove: ID=\"kwin-123_TIME456\""
        );
        assert_eq!(
            startup_remove_message("a\"b\\c d"),
            "remove: ID=\"a\\\"b\\\\c d\""
        );
    }
}
