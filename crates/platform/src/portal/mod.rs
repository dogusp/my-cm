//! The portal helper: the process that makes my-cm's portal calls (ARCHITECTURE section 6).
//!
//! # Why a helper
//!
//! `xdg-desktop-portal` tells host, Flatpak and Snap programs apart by opening
//! `/proc/<pid>/root` of the caller. The main process is not dumpable (it holds the unlocked
//! vault; ARCHITECTURE 2.1), and the kernel refuses that open to every other process of the
//! user, so every portal call from the main process fails with `AccessDenied` (`Unable to open
//! /proc/<pid>/root`). The portal helper is a separate, long-lived, dumpable process, the
//! `portal` role of `my-cm-worker`, that makes those calls instead. It holds no secret; what
//! passes through it is the desktop's light or dark setting, file chooser titles and the paths
//! chosen, notification text my-cm composed, and sign-in links.
//!
//! D-Bus calls that are not portals (the single-instance name, the Secret Service on the host,
//! logind) stay in the main process: the bus authenticates them by `SO_PEERCRED`, which needs no
//! `/proc` access.
//!
//! # The two sides
//!
//! - [`run_portal_helper`], in the helper: connects to the session bus the main process names,
//!   confines itself, and serves calls (its documentation lists the steps and the sandbox).
//! - [`PortalClient`], in the main process: takes the main process's end of the channel to a
//!   running helper (it spawns nothing; `my_cm_core` starts and restarts the process) and gives
//!   an async API and a stream of [`PortalEvent`]s. It treats the helper as untrusted and
//!   reports a helper that ended, hung or broke the protocol, so the caller can start another;
//!   the appearance stays the last one known.
//!
//! The messages between them are in `protocol` (on a typed helper channel of `my_cm_ipc`); the
//! values they carry, with their limits and checks, are in [`values`], and both sides check
//! every value through the same constructors.
//!
//! # What it offers
//!
//! | Portal | Call | Answer |
//! | --- | --- | --- |
//! | Settings | read at start, then followed | [`AppearanceStatus`], [`PortalEvent::AppearanceChanged`] |
//! | FileChooser | [`PortalClient::choose_files`] | paths ([`ChosenFiles`]); the main process opens them itself |
//! | Notification | [`PortalClient::notify`], [`PortalClient::withdraw_notification`] | done |
//! | OpenURI | [`PortalClient::open_link`] (`http` and `https` only) | done |
//!
//! Inside Flatpak the file chooser's paths are document-portal paths, which the main process
//! can open as they are.

mod calls;
mod client;
mod file_uri;
mod helper;
mod protocol;
pub mod values;

pub use calls::Registration;
pub use client::{
    AppearanceStatus, CallError, ClientStartError, ClientTimeouts, HelperEnd, HelperFatal,
    HelperReady, PortalClient, PortalEvent, PortalEvents, TimeoutError, bus_address_is_passable,
};
pub use helper::{HELPER_START_BUDGET, run_portal_helper};
pub use protocol::{
    CallId, FromHelper, MAX_BUS_ADDRESS_LEN, PROTOCOL_VERSION, ToHelper, WireAnswer,
    WireAppearance, WireAppearanceStart, WireCall, WireChooser, WireFailure, WireFilter,
    WireNotification, WireOpenLink, WirePattern, WireRegistration,
};
pub use values::{
    ActivationToken, ChooserKind, ChosenFiles, DbusErrorName, FileChooserRequest, FileFilter,
    FilterPattern, Notification, NotificationKey, NotificationPriority, OpenLinkRequest,
    ParentWindow, PortalError, PortalFailure, PortalPath, ValueError, ValueProblem, WebLink,
};

/// The most calls that may wait for their answers at once. A file chooser waits for the user,
/// so this is also the most dialogs open at once.
pub const MAX_CALLS: usize = 16;

/// The portal helper's exit statuses ([`run_portal_helper`]). A helper killed by a signal has
/// none (`SIGSYS`: its sandbox stopped it).
pub mod exit_code {
    /// The main process asked it to stop, or closed the channel.
    pub const SUCCESS: u8 = 0;
    /// Its descriptor was not a `SOCK_SEQPACKET` channel (`EX_USAGE` of `sysexits.h`).
    pub const USAGE: u8 = 64;
    /// It cannot reach the session bus, or lost it (`EX_UNAVAILABLE`). Starting it again will
    /// not help until the session changes.
    pub const NO_BUS: u8 = 69;
    /// It stopped on an error it reported, or could not report (`EX_SOFTWARE`).
    pub const FATAL: u8 = 70;
}

/// What the main process's side does with one packet from the helper: decodes it with the
/// protocol's bounds, then checks every value in it the way [`PortalClient`] does. For the fuzz
/// target (`fuzz/fuzz_targets/portal_answer.rs`); never panics, whatever the bytes.
///
/// `Err` names an invariant that broke: a decoded message that does not encode again, or an
/// accepted answer that is not what the checks promise (absolute, plain paths of the number the
/// chooser's kind allows).
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_helper_answer(bytes: &[u8]) -> Result<(), &'static str> {
    use my_cm_ipc::HelperMessage;

    use crate::portal::protocol::Answer;

    let Ok(message) = FromHelper::decode(bytes) else {
        return Ok(());
    };
    // What one side accepts, it could have sent.
    let encoded = message
        .encode()
        .map_err(|_| "a decoded message does not encode")?;
    if FromHelper::decode(&encoded).ok().as_ref() != Some(&message) {
        return Err("a decoded message does not round-trip");
    }
    match message {
        FromHelper::Answer { answer, .. } => {
            for kind in [
                None,
                Some(ChooserKind::OpenFile),
                Some(ChooserKind::OpenFiles),
                Some(ChooserKind::OpenFolder),
                Some(ChooserKind::SaveFile),
            ] {
                let Ok(Ok(Answer::Files(Some(files)))) = answer.clone().check(kind) else {
                    continue;
                };
                let paths = files.paths();
                let allowed = if kind == Some(ChooserKind::OpenFiles) {
                    values::MAX_CHOSEN_FILES
                } else {
                    1
                };
                if paths.is_empty() || paths.len() > allowed {
                    return Err("an accepted answer holds a number of paths its kind refuses");
                }
                for path in paths {
                    let text = path.as_str();
                    if !text.starts_with('/')
                        || text.len() > values::MAX_PATH_LEN
                        || text.chars().any(char::is_control)
                        || text.split('/').any(|part| part == "..")
                    {
                        return Err("an accepted path is not an absolute, plain, normal path");
                    }
                }
            }
        }
        FromHelper::Ready {
            registration,
            appearance,
            ..
        } => {
            if let Err(failure) = registration {
                let _ = failure.check();
            }
            if let WireAppearanceStart::Unavailable(failure) = appearance {
                let _ = failure.check();
            }
        }
        FromHelper::Unavailable { failure } => {
            let _ = failure.check();
        }
        FromHelper::Fatal { report } => {
            let shown = crate::text::escape(&report.detail, my_cm_ipc::MAX_FATAL_DETAIL_BYTES);
            if shown.chars().any(char::is_control) {
                return Err("an escaped fatal detail holds a control character");
            }
        }
        FromHelper::Pong { .. } | FromHelper::AppearanceChanged { .. } => {}
    }
    Ok(())
}
