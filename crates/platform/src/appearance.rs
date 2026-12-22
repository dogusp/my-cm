//! The desktop's light or dark and contrast preferences, from the Settings portal.
//!
//! `org.freedesktop.portal.Settings`, namespace `org.freedesktop.appearance`, keys
//! `color-scheme` (0 no preference, 1 dark, 2 light) and `contrast` (0 no preference, 1 high);
//! unknown values count as no preference, as the portal's documentation says. The portal is
//! the freedesktop way on every desktop, inside Flatpak or not; KDE Plasma, GNOME and the other
//! desktops with `xdg-desktop-portal` answer it.
//!
//! When there is no portal, it fails, or it does not offer a key, my-cm follows its own default:
//! [`Theme::DEFAULT`], dark, and normal contrast. The reason is reported in plain words
//! ([`AppearanceError`], [`AppearanceWatch::color_scheme_offered`]), never guessed from a
//! desktop's own files.

use std::sync::Arc;
use std::time::Duration;

use ashpd::desktop::settings::{APPEARANCE_NAMESPACE, COLOR_SCHEME_KEY, CONTRAST_KEY, Settings};
use futures_util::StreamExt;
use tokio::sync::watch;
use zbus::message::Sequence;

use crate::bus::{DbusFailure, SessionBus};
use crate::wire::{WireSetting, WireUint};

/// The desktop's colour-scheme preference.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum ColorScheme {
    /// The desktop has no preference (or did not say): my-cm uses [`Theme::DEFAULT`].
    #[default]
    NoPreference,
    /// The desktop prefers dark.
    Dark,
    /// The desktop prefers light.
    Light,
}

/// The desktop's contrast preference.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum Contrast {
    /// Normal contrast (no preference).
    #[default]
    Normal,
    /// The user asked for higher contrast.
    High,
}

/// The theme my-cm draws with: DESIGN.md's dark or light tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Theme {
    /// The dark tokens.
    Dark,
    /// The light tokens.
    Light,
}

impl Theme {
    /// The theme when the desktop has no preference or cannot be asked: dark. DESIGN.md draws
    /// every screen in dark and only some in light, so dark is the reference look; a
    /// connection manager is mostly terminals and remote screens, which DESIGN sets on a dark
    /// surround; and Settings -> Appearance lets the user choose otherwise.
    pub const DEFAULT: Self = Self::Dark;
}

/// The desktop's appearance preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Appearance {
    /// Light or dark.
    pub color_scheme: ColorScheme,
    /// Normal or high contrast.
    pub contrast: Contrast,
}

impl Appearance {
    /// What my-cm assumes when the desktop cannot be asked: no preference, normal contrast.
    pub const FALLBACK: Self = Self {
        color_scheme: ColorScheme::NoPreference,
        contrast: Contrast::Normal,
    };

    /// The theme for this preference: the desktop's choice, or [`Theme::DEFAULT`] without one.
    #[must_use]
    pub fn theme(&self) -> Theme {
        match self.color_scheme {
            ColorScheme::Dark => Theme::Dark,
            ColorScheme::Light => Theme::Light,
            ColorScheme::NoPreference => Theme::DEFAULT,
        }
    }
}

/// Why the desktop's appearance cannot be followed. my-cm then uses [`Appearance::FALLBACK`].
///
/// The texts are fixed; the portal's own words are in the source, escaped and cut.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AppearanceError {
    /// No `xdg-desktop-portal` runs on the session bus, or it has no Settings portal.
    #[error(
        "the desktop has no settings portal (xdg-desktop-portal), so my-cm cannot follow its \
         light or dark setting and uses its own default"
    )]
    PortalMissing {
        /// What D-Bus said.
        #[source]
        source: DbusFailure,
    },
    /// The bus tried to start the portal and could not (the `Spawn*` errors of D-Bus: the
    /// portal is installed but broken, or crashed as it started). Reported apart from a missing
    /// portal because the fix differs: the portal's own log says why.
    #[error(
        "the desktop's settings portal (xdg-desktop-portal) could not be started, so my-cm uses \
         its own default light or dark setting"
    )]
    PortalNotStarted {
        /// What D-Bus said.
        #[source]
        source: DbusFailure,
    },
    /// The portal did not answer in time.
    #[error(
        "the desktop's settings portal did not answer within {} ms, so my-cm uses its own \
         default light or dark setting",
        waited.as_millis()
    )]
    TimedOut {
        /// How long my-cm waited.
        waited: Duration,
    },
    /// The portal answered with an error.
    #[error(
        "the desktop's settings portal failed, so my-cm uses its own default light or dark \
         setting"
    )]
    Failed {
        /// What the portal said (the portal library's error, kept whole).
        #[source]
        source: DbusFailure,
    },
}

/// What is known of the appearance, with where each key's value came from.
#[derive(Debug, Clone, Copy)]
struct State<P = Sequence> {
    appearance: Appearance,
    color_scheme_offered: bool,
    contrast_offered: bool,
    /// The position on the connection of the message that set each key, so that an older
    /// answer never overwrites a newer signal.
    color_scheme_at: Option<P>,
    contrast_at: Option<P>,
}

impl<P> Default for State<P> {
    fn default() -> Self {
        Self {
            appearance: Appearance::default(),
            color_scheme_offered: false,
            contrast_offered: false,
            color_scheme_at: None,
            contrast_at: None,
        }
    }
}

impl<P: Ord + Copy> State<P> {
    /// Applies one key's value received at `at`; whether the appearance changed.
    fn apply(&mut self, key: &str, value: u32, at: P) -> bool {
        let before = self.appearance;
        match key {
            COLOR_SCHEME_KEY if self.color_scheme_at.is_none_or(|seen| at > seen) => {
                self.appearance.color_scheme = color_scheme_from(value);
                self.color_scheme_offered = true;
                self.color_scheme_at = Some(at);
            }
            CONTRAST_KEY if self.contrast_at.is_none_or(|seen| at > seen) => {
                self.appearance.contrast = contrast_from(value);
                self.contrast_offered = true;
                self.contrast_at = Some(at);
            }
            _ => {}
        }
        self.appearance != before
    }
}

/// The desktop's appearance, read once and then followed.
///
/// [`AppearanceWatch::current`] is the preference now; [`AppearanceWatch::next_change`] waits
/// for the next change. A task of its own reads the portal's change signals all the time, from
/// before the first read on, and keeps only the latest state: a signal that is not read would
/// hold up the whole D-Bus connection, so none ever waits for the application. Dropping the
/// watch stops the task.
#[derive(Debug)]
pub struct AppearanceWatch {
    state: watch::Receiver<State>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for AppearanceWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The value of one key, as the portal answered it.
enum Read {
    /// The key's value, and where its answer came on the connection.
    Value(u32, Sequence),
    /// The portal does not offer this key, or its value is not a number.
    NotOffered,
}

impl AppearanceWatch {
    /// Asks the Settings portal for the appearance and starts following it, waiting at most
    /// `timeout` for the portal. The window should not wait longer than that for its first
    /// frame; a few seconds is enough for a portal that is being started by the bus.
    ///
    /// A portal that runs but does not offer `color-scheme` or `contrast` is not an error: that
    /// preference stays at its fallback and [`AppearanceWatch::color_scheme_offered`] or
    /// [`AppearanceWatch::contrast_offered`] say so.
    ///
    /// # Errors
    ///
    /// [`AppearanceError`] when there is no portal, it cannot be started, fails or does not
    /// answer in time; my-cm then uses [`Appearance::FALLBACK`] and says why.
    pub async fn start(bus: &SessionBus, timeout: Duration) -> Result<Self, AppearanceError> {
        match tokio::time::timeout(timeout, Self::start_now(bus)).await {
            Ok(result) => result,
            Err(_elapsed) => Err(AppearanceError::TimedOut { waited: timeout }),
        }
    }

    async fn start_now(bus: &SessionBus) -> Result<Self, AppearanceError> {
        let settings = Settings::with_connection(bus.connection().clone())
            .await
            .map_err(classify)?;
        // Subscribed before the reads, and read from now on by the task, so a change between
        // the subscription and the reads is neither missed nor left waiting.
        let proxy: &zbus::Proxy<'static> = &settings;
        let mut changes = proxy
            .receive_signal_with_args("SettingChanged", &[(0, APPEARANCE_NAMESPACE)])
            .await
            .map_err(|error| classify(ashpd::Error::Zbus(error)))?;
        let (sender, state) = watch::channel(State::default());
        let sender = Arc::new(sender);
        let task_sender = Arc::clone(&sender);
        let task = tokio::spawn(async move {
            while let Some(message) = changes.next().await {
                // Changes of other keys, and malformed or non-numeric values, are skipped as
                // the portal documentation asks.
                let Ok(setting) = message.body().deserialize::<WireSetting>() else {
                    continue;
                };
                let (Some(value), true) =
                    (setting.value, setting.namespace == APPEARANCE_NAMESPACE)
                else {
                    continue;
                };
                let at = message.recv_position();
                task_sender.send_if_modified(|state| state.apply(&setting.key, value, at));
            }
            // The stream ended (the bus went away): the sender goes with the task, and
            // `next_change` returns `None`.
        });
        let mut watch = Self { state, task };

        let version = settings.version();
        for key in [COLOR_SCHEME_KEY, CONTRAST_KEY] {
            if let Read::Value(value, at) = read_key(&settings, version, key).await? {
                sender.send_if_modified(|state| state.apply(key, value, at));
            }
        }
        drop(sender);
        // What was read is the start, not a change.
        watch.state.borrow_and_update();
        Ok(watch)
    }

    /// The preference now.
    #[must_use]
    pub fn current(&self) -> Appearance {
        self.state.borrow().appearance
    }

    /// Whether the portal offers `color-scheme`. When it does not, the desktop cannot tell
    /// my-cm its light or dark choice; Settings -> Appearance says so.
    #[must_use]
    pub fn color_scheme_offered(&self) -> bool {
        self.state.borrow().color_scheme_offered
    }

    /// Whether the portal offers `contrast`.
    #[must_use]
    pub fn contrast_offered(&self) -> bool {
        self.state.borrow().contrast_offered
    }

    /// Waits for the preference to change and returns it; changes that came while nobody
    /// waited are folded into the latest. Returns `None` when no more changes can come (the
    /// session bus closed); [`AppearanceWatch::current`] stays the last known.
    pub async fn next_change(&mut self) -> Option<Appearance> {
        match self.state.changed().await {
            Ok(()) => Some(self.state.borrow_and_update().appearance),
            Err(_closed) => None,
        }
    }
}

/// Reads one key: `ReadOne` from version 2 of the portal, the older `Read` before it.
async fn read_key(settings: &Settings, version: u32, key: &str) -> Result<Read, AppearanceError> {
    let method = if version >= 2 { "ReadOne" } else { "Read" };
    let proxy: &zbus::Proxy<'static> = settings;
    match proxy
        .call_method(method, &(APPEARANCE_NAMESPACE, key))
        .await
    {
        Ok(reply) => Ok(match reply.body().deserialize::<WireUint>() {
            // A value of another type is a broken portal: treated as not offered.
            Ok(WireUint(Some(value))) => Read::Value(value, reply.recv_position()),
            Ok(WireUint(None)) | Err(_) => Read::NotOffered,
        }),
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.portal.Error.NotFound" =>
        {
            Ok(Read::NotOffered)
        }
        Err(error) => Err(classify(ashpd::Error::Zbus(error))),
    }
}

/// Sorts a failure by its kind, keeping the error whole as the source.
fn classify(error: ashpd::Error) -> AppearanceError {
    use zbus::fdo::Error as Fdo;
    enum Kind {
        Missing,
        NotStarted,
        Failed,
    }
    let kind = match &error {
        ashpd::Error::PortalNotFound(_) => Kind::Missing,
        ashpd::Error::Zbus(zbus::Error::FDO(fdo)) => match **fdo {
            Fdo::ServiceUnknown(_)
            | Fdo::NameHasNoOwner(_)
            | Fdo::UnknownInterface(_)
            | Fdo::UnknownMethod(_)
            | Fdo::UnknownObject(_) => Kind::Missing,
            Fdo::SpawnExecFailed(_)
            | Fdo::SpawnForkFailed(_)
            | Fdo::SpawnChildExited(_)
            | Fdo::SpawnChildSignaled(_)
            | Fdo::SpawnFailed(_)
            | Fdo::SpawnFailedToSetup(_)
            | Fdo::SpawnConfigInvalid(_)
            | Fdo::SpawnServiceNotValid(_)
            | Fdo::SpawnServiceNotFound(_)
            | Fdo::SpawnPermissionsInvalid(_)
            | Fdo::SpawnFileInvalid(_)
            | Fdo::SpawnNoMemory(_) => Kind::NotStarted,
            _ => Kind::Failed,
        },
        _ => Kind::Failed,
    };
    let source = DbusFailure::portal(error);
    match kind {
        Kind::Missing => AppearanceError::PortalMissing { source },
        Kind::NotStarted => AppearanceError::PortalNotStarted { source },
        Kind::Failed => AppearanceError::Failed { source },
    }
}

fn color_scheme_from(value: u32) -> ColorScheme {
    match value {
        1 => ColorScheme::Dark,
        2 => ColorScheme::Light,
        // 0, and unknown values as the portal documentation says.
        _ => ColorScheme::NoPreference,
    }
}

fn contrast_from(value: u32) -> Contrast {
    match value {
        1 => Contrast::High,
        _ => Contrast::Normal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_scheme_values_follow_the_portal_documentation() {
        assert_eq!(color_scheme_from(0), ColorScheme::NoPreference);
        assert_eq!(color_scheme_from(1), ColorScheme::Dark);
        assert_eq!(color_scheme_from(2), ColorScheme::Light);
        assert_eq!(color_scheme_from(3), ColorScheme::NoPreference);
        assert_eq!(color_scheme_from(u32::MAX), ColorScheme::NoPreference);
    }

    #[test]
    fn contrast_values_follow_the_portal_documentation() {
        assert_eq!(contrast_from(0), Contrast::Normal);
        assert_eq!(contrast_from(1), Contrast::High);
        assert_eq!(contrast_from(2), Contrast::Normal);
    }

    #[test]
    fn an_older_answer_never_overwrites_a_newer_signal() {
        // A newer signal (position 2) first, then an older read answer (position 1): refused.
        let mut state = State::<u64>::default();
        assert!(state.apply(COLOR_SCHEME_KEY, 1, 2));
        assert!(!state.apply(COLOR_SCHEME_KEY, 2, 1));
        assert_eq!(state.appearance.color_scheme, ColorScheme::Dark);
        // The same position again is not newer either.
        assert!(!state.apply(COLOR_SCHEME_KEY, 2, 2));
        assert_eq!(state.appearance.color_scheme, ColorScheme::Dark);
        // A later position is taken.
        assert!(state.apply(COLOR_SCHEME_KEY, 2, 3));
        assert_eq!(state.appearance.color_scheme, ColorScheme::Light);
        assert!(state.color_scheme_offered);
        assert!(!state.contrast_offered);

        // Each key keeps its own position: contrast at position 1 is still accepted.
        assert!(state.apply(CONTRAST_KEY, 1, 1));
        assert_eq!(state.appearance.contrast, Contrast::High);
        assert!(!state.apply(CONTRAST_KEY, 0, 0));
        assert_eq!(state.appearance.contrast, Contrast::High);
        assert!(state.contrast_offered);

        // Other keys are ignored.
        assert!(!state.apply("accent-color", 1, 9));
    }

    #[test]
    fn no_preference_falls_back_to_dark() {
        assert_eq!(Appearance::FALLBACK.theme(), Theme::Dark);
        assert_eq!(Appearance::FALLBACK, Appearance::default());
        let light = Appearance {
            color_scheme: ColorScheme::Light,
            contrast: Contrast::High,
        };
        assert_eq!(light.theme(), Theme::Light);
        let dark = Appearance {
            color_scheme: ColorScheme::Dark,
            contrast: Contrast::Normal,
        };
        assert_eq!(dark.theme(), Theme::Dark);
    }
}
