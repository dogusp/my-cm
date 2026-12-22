//! my-cm's life on the Linux desktop, through freedesktop standards and portals only
//! (ARCHITECTURE section 6): nothing here depends on KDE, GNOME or any other desktop.
//!
//! - [`SessionBus`]: the connection to the user's D-Bus session bus, shared by everything below.
//!   Without a session bus my-cm still runs: it has no single instance and follows its default
//!   look, and the reason is reported in plain words ([`BusError`]).
//! - [`instance`]: one my-cm per user session. The first start owns the bus name [`APP_ID`] and
//!   serves the standard `org.freedesktop.Application` interface; a later start checks that the
//!   owner is my-cm, hands it its request (activate, open these links) with the launcher's
//!   activation token so the window can be raised on Wayland, and exits.
//! - [`appearance`]: the light or dark and high contrast preferences of the desktop, from the
//!   Settings portal, read once and then followed as they change.
//! - [`portal`]: the portal helper, the separate process that makes the portal calls (the
//!   portal refuses the main process, which is not dumpable): its side
//!   ([`portal::run_portal_helper`]) and the main process's ([`portal::PortalClient`]): file
//!   choosers, notifications, opening links and the appearance.
//!
//! - [`secret_service`]: the freedesktop Secret Service (GNOME Keyring, KWallet, KeePassXC),
//!   where a Vault or OpenBao token is kept between runs.
//!
//! Text from other programs (links, tokens, error messages) is bounded while it is decoded and
//! reaches the application only checked or escaped.
//!
//! Everything is `async` and runs on a Tokio runtime (`zbus` is built with its `tokio` feature):
//! the calls must be made from inside one.
//!
//! # Example
//!
//! How the `my-cm` executable starts:
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use my_cm_platform::appearance::{AppearanceWatch, Theme};
//! use my_cm_platform::instance::{self, ActivationRequest, Claim, ClaimOptions, InstanceEvent};
//! use my_cm_platform::{BusAddress, SessionBus};
//!
//! # async fn start() -> Result<(), Box<dyn std::error::Error>> {
//! // What this start asks for: here, just "show the window". Read early in `main`; the
//! // application then removes XDG_ACTIVATION_TOKEN and DESKTOP_STARTUP_ID from its environment
//! // before any thread starts (see `PlatformData::from_environment`).
//! let request = ActivationRequest::activate_from_environment();
//!
//! let bus = match SessionBus::connect(&BusAddress::Session).await {
//!     Ok(bus) => Some(bus),
//!     Err(error) => {
//!         // Run alone: no single instance, default look. Say why in the log and in
//!         // Settings -> About.
//!         eprintln!("{error}");
//!         None
//!     }
//! };
//!
//! let mut primary = None;
//! if let Some(bus) = &bus {
//!     match instance::claim(bus, &request, &ClaimOptions::default()).await? {
//!         // The running my-cm has the request: this process is done.
//!         Claim::Forwarded => return Ok(()),
//!         Claim::Primary(p) => primary = Some(p),
//!     }
//! }
//!
//! // Light or dark before the first frame; the fallback when the portal is missing.
//! let mut theme = Theme::DEFAULT;
//! if let Some(bus) = &bus {
//!     match AppearanceWatch::start(bus, Duration::from_secs(3)).await {
//!         Ok(watch) => theme = watch.current().theme(),
//!         Err(error) => eprintln!("{error}"),
//!     }
//! }
//!
//! // Later, on the core's event loop: requests from later starts.
//! if let Some(primary) = &mut primary {
//!     while let Some(event) = primary.next_event().await {
//!         match event {
//!             InstanceEvent::Request(request) => { /* raise the window with request.platform_data */ }
//!             InstanceEvent::NameLost => { /* no longer the single instance; say so */ }
//!         }
//!     }
//! }
//!
//! // On quit: requests accepted but not yet read come back.
//! if let Some(primary) = primary {
//!     let _pending = primary.release().await?;
//! }
//! # let _ = theme;
//! # Ok(())
//! # }
//! ```

pub mod appearance;
mod bus;
pub mod instance;
mod peer;
pub mod portal;
pub mod secret_service;
mod text;
mod wire;

pub use bus::{
    BusAddress, BusError, DEFAULT_CONNECT_TIMEOUT, DbusFailure, MAX_FAILURE_TEXT, SessionBus,
};

/// The application ID of my-cm.
///
/// It is the D-Bus name the running instance owns, the name of the desktop entry
/// (`data/io.github.dogusp.MyCm.desktop`), the Wayland `app_id` and X11 `WM_CLASS` class of the
/// window, and later the Flatpak ID. Reverse DNS of the public repository's GitHub Pages
/// domain, as the owner's other applications are named. Every use in code and tests goes
/// through this constant; the files in `data/` carry it in their names and a test checks they
/// match.
pub const APP_ID: &str = "io.github.dogusp.MyCm";

/// The object path of the application, [`APP_ID`] with its dots turned into slashes, as the
/// Desktop Entry Specification asks for `org.freedesktop.Application`.
pub const OBJECT_PATH: &str = "/io/github/dogusp/MyCm";

#[cfg(test)]
mod tests {
    use super::{APP_ID, OBJECT_PATH};

    #[test]
    fn object_path_is_derived_from_the_app_id() {
        assert_eq!(OBJECT_PATH, format!("/{}", APP_ID.replace('.', "/")));
    }

    #[test]
    fn app_id_is_a_valid_well_known_bus_name() {
        assert!(zbus::names::WellKnownName::try_from(APP_ID).is_ok());
        assert!(zbus::ObjectPath::try_from(OBJECT_PATH).is_ok());
        // The Desktop Entry Specification: the desktop file name is a valid D-Bus name with
        // at least three elements, each not starting with a digit, with no hyphens.
        let elements: Vec<&str> = APP_ID.split('.').collect();
        assert!(elements.len() >= 3);
        for element in elements {
            assert!(!element.is_empty());
            assert!(!element.starts_with(|c: char| c.is_ascii_digit()));
            assert!(
                element
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            );
        }
    }
}
