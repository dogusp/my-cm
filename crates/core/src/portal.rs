//! The portal helper's keeper: starts the `portal` role of the worker executable, hands its
//! channel to a [`PortalClient`], and starts it again when it ends (ARCHITECTURE section 6).
//!
//! # Lifecycle
//!
//! [`PortalHelper::start`] spawns a task that, until the [`PortalHelper`] is dropped:
//!
//! 1. starts the helper from the pinned program ([`WorkerCommand::with_program`]): the
//!    `portal` role ([`Invocation::portal`]), no environment, the channel on [`CHANNEL_FD`],
//!    standard input, output and error on `/dev/null`;
//! 2. starts a [`PortalClient`] on the channel, which sends the bus address and waits for the
//!    helper's report; reads the report into an [`Isolation`] and checks the kernel's view of the
//!    process (seccomp filter, `no_new_privs`, no tracer), as for a session worker;
//! 3. publishes the client ([`PortalHelper::client`]) and passes its appearance changes on as
//!    [`PortalHelperEvent::AppearanceChanged`];
//! 4. when the helper ends (it exited, hung, broke the protocol, lost the bus), collects the
//!    process and reports [`PortalHelperEvent::Stopped`], then starts a new one after a pause
//!    that doubles from [`PortalHelperConfig::first_retry`] to [`PortalHelperConfig::max_retry`]
//!    and goes back to the first once a helper has run [`PortalHelperConfig::healthy_after`];
//! 5. gives up for good, with [`PortalHelperEvent::Unavailable`], when the helper cannot reach
//!    the session bus: starting it again would not help until the session changes. (A bus
//!    address that cannot be given to the helper is refused by [`PortalHelper::start`] itself.)
//!
//! # Why reduced isolation is accepted for it
//!
//! A reduced isolation is accepted for the helper whatever the user chose for sessions. Its
//! inputs are the main process, the desktop's portal, and **any program of the user on the
//! session bus**: the bus delivers to the helper's connection the method calls and unicast
//! signals any same-user peer sends it. And its bus connection is itself a capability of the
//! whole user (it could ask systemd to start a unit, or read the Secret Service), whatever walls
//! the process has. So its walls are defence in depth, not the boundary: everyone who can reach
//! it or trace it (it stays dumpable) is already an unconfined program of the same user, who
//! could do all of that directly. Flatpak applications without full session-bus access are not
//! among them: they reach the bus only through `xdg-dbus-proxy`, which does not let them talk to
//! my-cm's helper. Refusing to run without Landlock ABI 4 would only cost my-cm its file
//! choosers and the desktop's light or dark setting on older kernels.
//!
//! The rule that follows: **no secret ever passes through the portal helper**, in either
//! direction (ARCHITECTURE section 6).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use my_cm_platform::appearance::Appearance;
use my_cm_platform::portal::{
    AppearanceStatus, ClientStartError, ClientTimeouts, HelperEnd, HelperReady, PortalClient,
    PortalEvent, TimeoutError, bus_address_is_passable,
};
use my_cm_sandbox::{WorkerCommand, WorkerProgram};
use my_cm_worker::{CHANNEL_FD, Invocation};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::error::ConfigError;
use crate::exit::WorkerExit;
use crate::isolation::Isolation;
use crate::session::{Process, kernel_view};

/// How the portal helper is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalHelperConfig {
    /// The client's timeouts (handshake, ready, liveness, calls).
    pub client: ClientTimeouts,
    /// The first pause before a helper that ended is started again. Default 1 s.
    pub first_retry: Duration,
    /// The longest pause. Default 60 s.
    pub max_retry: Duration,
    /// A helper that ran this long counts as healthy: the next pause is the first again.
    /// Default 60 s.
    pub healthy_after: Duration,
    /// How long a helper asked to stop has to exit before it is killed. Default 2 s.
    pub shutdown_grace: Duration,
}

/// Why [`PortalHelper::start`] started nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PortalHelperError {
    /// A duration of the configuration is zero or longer than an hour.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// [`PortalHelperConfig::first_retry`] is longer than [`PortalHelperConfig::max_retry`].
    #[error("the portal helper's first_retry must not be longer than its max_retry")]
    RetryOrder,
    /// The session bus address cannot be given to the helper
    /// ([`my_cm_platform::portal::bus_address_is_passable`]): my-cm has no portals.
    #[error("the session bus address is not one my-cm can pass on, so my-cm has no portals")]
    BadBusAddress,
}

impl PortalHelperConfig {
    /// Checks every duration: longer than zero and at most an hour
    /// ([`ClientTimeouts::MAX`]), the client's included; and the first retry no longer than
    /// the longest.
    ///
    /// # Errors
    ///
    /// [`PortalHelperError::Config`] naming the first duration that is wrong, or
    /// [`PortalHelperError::RetryOrder`].
    pub fn check(&self) -> Result<(), PortalHelperError> {
        self.client.check().map_err(|error| match error {
            TimeoutError::Zero { which } => ConfigError::ZeroDuration { which },
            TimeoutError::TooLong { which } => ConfigError::TooLong { which },
            // A kind added later is refused as too long: never accepted unchecked.
            _ => ConfigError::TooLong {
                which: "portal helper client",
            },
        })?;
        for (which, duration) in [
            ("portal helper first_retry", self.first_retry),
            ("portal helper max_retry", self.max_retry),
            ("portal helper healthy_after", self.healthy_after),
            ("portal helper shutdown_grace", self.shutdown_grace),
        ] {
            if duration.is_zero() {
                return Err(ConfigError::ZeroDuration { which }.into());
            }
            if duration > ClientTimeouts::MAX {
                return Err(ConfigError::TooLong { which }.into());
            }
        }
        if self.first_retry > self.max_retry {
            return Err(PortalHelperError::RetryOrder);
        }
        Ok(())
    }
}

impl Default for PortalHelperConfig {
    fn default() -> Self {
        Self {
            client: ClientTimeouts::default(),
            first_retry: Duration::from_secs(1),
            max_retry: Duration::from_secs(60),
            healthy_after: Duration::from_secs(60),
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

/// What the interface hears about the portal helper.
#[derive(Debug)]
#[non_exhaustive]
pub enum PortalHelperEvent {
    /// A helper is running: [`PortalHelper::client`] gives it.
    Started {
        /// The helper's process id, for logs.
        pid: u32,
        /// The isolation it achieved.
        isolation: Isolation,
        /// Its report (registration with the portal).
        ready: HelperReady,
        /// The desktop's appearance, or why it cannot be followed.
        appearance: AppearanceStatus,
    },
    /// The desktop's appearance changed.
    AppearanceChanged(Appearance),
    /// The helper stopped, or could not be started; another is started after `retry_in`.
    Stopped {
        /// Why, as the channel showed it; `None` when it never got ready.
        end: Option<HelperEnd>,
        /// Why it could not start, when it did not.
        start_error: Option<String>,
        /// How its process ended.
        exit: WorkerExit,
        /// When the next one is started.
        retry_in: Duration,
    },
    /// The helper cannot reach the session bus, or the bus address cannot be passed on: my-cm
    /// goes on without portals (no file chooser, no notifications, no light or dark setting from
    /// the desktop). The last event.
    Unavailable {
        /// What to tell the user.
        reason: String,
    },
}

/// The running portal helper's keeper. Dropping it stops the helper.
#[derive(Debug)]
pub struct PortalHelper {
    current: watch::Receiver<Option<PortalClient>>,
    appearance: Arc<Mutex<AppearanceStatus>>,
    _stop: mpsc::Sender<()>,
}

impl PortalHelper {
    /// Starts keeping a portal helper from `worker` (the program the session manager starts too)
    /// on the session bus at `bus_address` ([`my_cm_platform::BusAddress::resolve`]). Must run
    /// inside a Tokio runtime with I/O and time enabled. Returns at once; the first
    /// [`PortalHelperEvent::Started`] follows.
    ///
    /// # Errors
    ///
    /// [`PortalHelperError`] when `config` does not pass [`PortalHelperConfig::check`] or
    /// `bus_address` cannot be given to the helper; nothing is started then.
    pub fn start(
        worker: WorkerProgram,
        bus_address: String,
        config: PortalHelperConfig,
    ) -> Result<(Self, mpsc::Receiver<PortalHelperEvent>), PortalHelperError> {
        config.check()?;
        if !bus_address_is_passable(&bus_address) {
            return Err(PortalHelperError::BadBusAddress);
        }
        let (current_tx, current) = watch::channel(None);
        let (events_tx, events) = mpsc::channel(16);
        let (stop, stop_rx) = mpsc::channel(1);
        let appearance = Arc::new(Mutex::new(AppearanceStatus::unknown()));
        let keeper = Keeper {
            worker,
            bus_address,
            config,
            current: current_tx,
            events: events_tx,
            stop: stop_rx,
            appearance: Arc::clone(&appearance),
        };
        tokio::spawn(keeper.run());
        Ok((
            Self {
                current,
                appearance,
                _stop: stop,
            },
            events,
        ))
    }

    /// The running helper's client, `None` while none runs.
    #[must_use]
    pub fn client(&self) -> Option<PortalClient> {
        self.current
            .borrow()
            .as_ref()
            .filter(|client| client.is_running())
            .cloned()
    }

    /// The desktop's appearance as last known ([`Appearance::FALLBACK`] until a helper read it),
    /// kept while no helper runs.
    #[must_use]
    pub fn appearance(&self) -> AppearanceStatus {
        self.appearance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

struct Keeper {
    worker: WorkerProgram,
    bus_address: String,
    config: PortalHelperConfig,
    current: watch::Sender<Option<PortalClient>>,
    events: mpsc::Sender<PortalHelperEvent>,
    stop: mpsc::Receiver<()>,
    appearance: Arc<Mutex<AppearanceStatus>>,
}

/// How one helper's life ended.
enum Life {
    /// The keeper was dropped.
    Stopped,
    /// The helper ended, or could not start; start another.
    Ended {
        end: Option<HelperEnd>,
        start_error: Option<String>,
        exit: WorkerExit,
        ran: Duration,
    },
    /// No bus: give up.
    NoBus(String),
}

impl Keeper {
    async fn run(mut self) {
        let mut retry = self.config.first_retry;
        loop {
            let life = self.one_life().await;
            self.current.send_replace(None);
            match life {
                Life::Stopped => return,
                Life::NoBus(reason) => {
                    warn!(%reason, "no portals: the portal helper cannot reach the session bus");
                    let _ = self
                        .events
                        .send(PortalHelperEvent::Unavailable { reason })
                        .await;
                    return;
                }
                Life::Ended {
                    end,
                    start_error,
                    exit,
                    ran,
                } => {
                    if ran >= self.config.healthy_after {
                        retry = self.config.first_retry;
                    }
                    warn!(?end, ?start_error, %exit, retry_in = ?retry, "the portal helper stopped");
                    let event = PortalHelperEvent::Stopped {
                        end,
                        start_error,
                        exit,
                        retry_in: retry,
                    };
                    if self.events.send(event).await.is_err() {
                        return;
                    }
                    tokio::select! {
                        () = tokio::time::sleep(retry) => {}
                        _ = self.stop.recv() => return,
                    }
                    retry = retry.saturating_mul(2).min(self.config.max_retry);
                }
            }
        }
    }

    /// Starts one helper and keeps it until it ends.
    async fn one_life(&mut self) -> Life {
        let started_at = Instant::now();
        let grace = self.config.shutdown_grace;
        let (mut process, channel) = match self.spawn().await {
            Ok(spawned) => spawned,
            Err(error) => {
                return Life::Ended {
                    end: None,
                    start_error: Some(error),
                    exit: WorkerExit::Unknown,
                    ran: Duration::ZERO,
                };
            }
        };
        let pid = process.pid();
        let started = tokio::select! {
            started = PortalClient::start(channel, &self.bus_address, self.config.client) => started,
            _ = self.stop.recv() => {
                process.end(None).await;
                return Life::Stopped;
            }
        };
        let (client, mut events) = match started {
            Ok(started) => started,
            Err(ClientStartError::NoBus(error)) => {
                process.end(Some(grace)).await;
                return Life::NoBus(error.to_string());
            }
            // `start` checked both; should it still happen, it is final like a missing bus: the
            // next helper would get the same address and timeouts.
            Err(error @ (ClientStartError::BadBusAddress | ClientStartError::BadTimeouts(_))) => {
                process.end(None).await;
                return Life::NoBus(error.to_string());
            }
            Err(error) => {
                let exit = process.end(Some(grace)).await;
                return Life::Ended {
                    end: None,
                    start_error: Some(error.to_string()),
                    exit,
                    ran: started_at.elapsed(),
                };
            }
        };
        // The report is the helper's word; the kernel's view of the process must agree.
        let isolation = Isolation::from_report(&client.ready().sandbox);
        let checked = match process.pidfd() {
            Ok(pidfd) => tokio::task::spawn_blocking(move || kernel_view(pid, &pidfd))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string())),
            Err(error) => Err(error.to_string()),
        };
        let refusal = match (&isolation, checked) {
            (None, _) => Some("it reported no seccomp filter".to_owned()),
            (_, Err(error)) => Some(format!("its confinement could not be checked: {error}")),
            (_, Ok(Some(what))) => Some(format!("it is not confined: {what}")),
            (Some(_), Ok(None)) => None,
        };
        let Some(isolation) = isolation.filter(|_| refusal.is_none()) else {
            client.shutdown();
            let exit = process.end(None).await;
            return Life::Ended {
                end: None,
                start_error: refusal,
                exit,
                ran: started_at.elapsed(),
            };
        };
        let appearance = client.appearance();
        *self
            .appearance
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = appearance.clone();
        debug!(pid, isolation = ?isolation.level(), "portal helper started");
        let ready = client.ready().clone();
        self.current.send_replace(Some(client.clone()));
        let event = PortalHelperEvent::Started {
            pid,
            isolation,
            ready,
            appearance,
        };
        if self.events.send(event).await.is_err() {
            client.shutdown();
            process.end(Some(grace)).await;
            return Life::Stopped;
        }
        loop {
            tokio::select! {
                event = events.next() => match event {
                    Some(PortalEvent::AppearanceChanged(appearance)) => {
                        *self.appearance.lock().unwrap_or_else(PoisonError::into_inner) =
                            client.appearance();
                        if self.events.send(PortalHelperEvent::AppearanceChanged(appearance)).await.is_err() {
                            client.shutdown();
                            process.end(Some(grace)).await;
                            return Life::Stopped;
                        }
                    }
                    Some(PortalEvent::Ended(end)) => {
                        // A helper that lost the bus says so; anything else is started again.
                        let exit = process.end(Some(grace)).await;
                        if let HelperEnd::NoBus(error) = &end {
                            return Life::NoBus(error.to_string());
                        }
                        return Life::Ended {
                            end: Some(end),
                            start_error: None,
                            exit,
                            ran: started_at.elapsed(),
                        };
                    }
                    Some(_) => {}
                    None => {
                        let exit = process.end(Some(grace)).await;
                        return Life::Ended {
                            end: Some(HelperEnd::Closed),
                            start_error: None,
                            exit,
                            ran: started_at.elapsed(),
                        };
                    }
                },
                _ = self.stop.recv() => {
                    client.shutdown();
                    process.end(Some(grace)).await;
                    return Life::Stopped;
                }
            }
        }
    }

    async fn spawn(&self) -> Result<(Process, my_cm_ipc::Channel), String> {
        let (main_end, helper_end) = my_cm_ipc::Channel::pair().map_err(|e| e.to_string())?;
        let mut command = WorkerCommand::with_program(&self.worker);
        for arg in Invocation::portal().to_args() {
            command.arg(arg);
        }
        command.fd(CHANNEL_FD, helper_end.into_fd());
        let worker = tokio::task::spawn_blocking(move || command.spawn())
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let process = Process::new(worker).map_err(|e| e.to_string())?;
        Ok((process, main_end))
    }
}
