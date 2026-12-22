//! `Shell`: the QML singleton of the main window. It holds a [`ShellState`], copies what the
//! window shows into properties, and turns the window's input into calls on that state.

use std::pin::Pin;
use std::sync::{Mutex, OnceLock, PoisonError};

use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::QString;
use my_cm_platform::instance::ActivationRequest;

use crate::bridge::qtglue;
use crate::desktop;
use crate::view::appearance::Theme;
use crate::view::shell::{
    PANE_STEP, ShellState, WINDOW_MIN_HEIGHT, WINDOW_MIN_WIDTH, WindowCommand,
};

/// The QObject declaration (generated into C++ and Rust by cxx-qt).
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        /// Qt's string.
        type QString = cxx_qt_lib::QString;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        /// The main window's state, for the QML side. Every property is read-only there.
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, dark, READ, NOTIFY)]
        #[qproperty(bool, framed, READ, NOTIFY)]
        #[qproperty(bool, resizable, READ, NOTIFY)]
        #[qproperty(bool, restorable, READ, NOTIFY)]
        #[qproperty(QString, maximize_label, READ, NOTIFY)]
        #[qproperty(bool, pane_visible, READ, NOTIFY)]
        #[qproperty(i32, pane_width, READ, NOTIFY)]
        #[qproperty(QString, pane_width_text, READ, NOTIFY)]
        #[qproperty(QString, sessions_label, READ, NOTIFY)]
        #[qproperty(QString, title, READ, CONSTANT)]
        #[qproperty(i32, pane_step, READ, CONSTANT)]
        #[qproperty(i32, minimum_width, READ, CONSTANT)]
        #[qproperty(i32, minimum_height, READ, CONSTANT)]
        type Shell = super::ShellRust;

        /// The window should maximise itself.
        #[qsignal]
        fn maximize_window(self: Pin<&mut Shell>);

        /// The window should return to its normal size.
        #[qsignal]
        fn restore_window(self: Pin<&mut Shell>);

        /// The pane toggle was used.
        #[qinvokable]
        fn toggle_pane(self: Pin<&mut Shell>);

        /// The pane's resize handle was dragged; `x` is the pointer's distance from the pane's
        /// left edge, in logical pixels.
        #[qinvokable]
        fn drag_pane_to(self: Pin<&mut Shell>, x: f64);

        /// Left or Right on the resize handle: a negative or positive number of steps.
        #[qinvokable]
        fn step_pane(self: Pin<&mut Shell>, steps: i32);

        /// Home on the resize handle.
        #[qinvokable]
        fn pane_to_minimum(self: Pin<&mut Shell>);

        /// End on the resize handle.
        #[qinvokable]
        fn pane_to_maximum(self: Pin<&mut Shell>);

        /// The window's width, whenever it changes.
        #[qinvokable]
        fn report_window_width(self: Pin<&mut Shell>, width: f64);

        /// The window's state, whenever the window system changes it.
        #[qinvokable]
        fn report_window_state(self: Pin<&mut Shell>, maximized: bool, full_screen: bool);

        /// The maximise button, or a double click on the title bar.
        #[qinvokable]
        fn toggle_maximized(self: Pin<&mut Shell>);

        /// Asked when the window is about to close; false keeps it open. True starts quitting:
        /// the single-instance name is given up at once.
        #[qinvokable]
        fn may_close(self: &Shell) -> bool;
    }

    impl cxx_qt::Initialize for Shell {}
    impl cxx_qt::Threading for Shell {}
}

/// What the `Shell` starts with, known before the QML engine creates it.
#[derive(Clone, Copy, Debug)]
pub struct StartupLook {
    /// The desktop's theme at start (or the default when it could not be asked).
    pub desktop: Theme,
    /// The theme `--color-scheme` forced, if any.
    pub forced: Option<Theme>,
}

/// Set once before the QML engine starts; read when it creates the `Shell`.
static STARTUP_LOOK: OnceLock<StartupLook> = OnceLock::new();

/// The `Shell` the QML engine created last, for events from the core's threads. The program
/// has one; the QML tests create one per test file, and the latest is the live one.
static SHELL_THREAD: Mutex<Option<CxxQtThread<qobject::Shell>>> = Mutex::new(None);

/// What closing the window starts in the core (giving the single-instance name up).
static QUIT_HOOK: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Records the look the `Shell` starts with. Only the first call counts: there is one start
/// per process.
pub fn set_startup_look(look: StartupLook) {
    let _ = STARTUP_LOOK.set(look);
}

/// The handle through which the core's threads reach the `Shell`, once QML has created it.
#[must_use]
pub fn shell_thread() -> Option<CxxQtThread<qobject::Shell>> {
    SHELL_THREAD
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Sets what an accepted close starts in the core. Only the first call counts.
pub fn set_quit_hook(hook: Box<dyn Fn() + Send + Sync>) {
    let _ = QUIT_HOOK.set(hook);
}

impl cxx_qt::Initialize for qobject::Shell {
    fn initialize(self: Pin<&mut Self>) {
        *SHELL_THREAD.lock().unwrap_or_else(PoisonError::into_inner) = Some(self.qt_thread());
    }
}

/// The Rust side of `Shell`: the state, and the values its properties last showed.
pub struct ShellRust {
    state: ShellState,
    dark: bool,
    framed: bool,
    resizable: bool,
    restorable: bool,
    maximize_label: QString,
    pane_visible: bool,
    pane_width: i32,
    pane_width_text: QString,
    sessions_label: QString,
    title: QString,
    pane_step: i32,
    minimum_width: i32,
    minimum_height: i32,
}

impl Default for ShellRust {
    fn default() -> Self {
        let look = STARTUP_LOOK.get().copied().unwrap_or(StartupLook {
            desktop: Theme::DEFAULT,
            forced: None,
        });
        let state = ShellState::new(look.desktop, look.forced);
        Self {
            dark: state.dark(),
            framed: state.framed(),
            resizable: state.resizable(),
            restorable: state.maximize_toggle() == WindowCommand::Restore,
            maximize_label: QString::from(state.maximize_label()),
            pane_visible: state.pane_visible(),
            pane_width: to_i32(state.pane_width()),
            pane_width_text: QString::from(state.pane_width_text().as_str()),
            sessions_label: QString::from(state.sessions_label().as_str()),
            title: QString::from(crate::DISPLAY_NAME),
            pane_step: to_i32(PANE_STEP),
            minimum_width: to_i32(WINDOW_MIN_WIDTH),
            minimum_height: to_i32(WINDOW_MIN_HEIGHT),
            state,
        }
    }
}

/// Pixel sizes are small; one past `i32::MAX` cannot happen, and would show as the maximum.
fn to_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl qobject::Shell {
    /// Copies the state into the properties, telling QML about each one that changed.
    fn sync(mut self: Pin<&mut Self>) {
        let state = self.as_ref().rust().state.clone();
        let dark = state.dark();
        let framed = state.framed();
        let resizable = state.resizable();
        let restorable = state.maximize_toggle() == WindowCommand::Restore;
        let maximize_label = QString::from(state.maximize_label());
        let pane_visible = state.pane_visible();
        let pane_width = to_i32(state.pane_width());
        let pane_width_text = QString::from(state.pane_width_text().as_str());
        let sessions_label = QString::from(state.sessions_label().as_str());

        macro_rules! update {
            ($field:ident, $value:expr, $notify:ident) => {
                if self.as_ref().rust().$field != $value {
                    self.as_mut().rust_mut().$field = $value;
                    self.as_mut().$notify();
                }
            };
        }
        update!(dark, dark, dark_changed);
        update!(framed, framed, framed_changed);
        update!(resizable, resizable, resizable_changed);
        update!(restorable, restorable, restorable_changed);
        update!(maximize_label, maximize_label, maximize_label_changed);
        update!(pane_visible, pane_visible, pane_visible_changed);
        update!(pane_width, pane_width, pane_width_changed);
        update!(pane_width_text, pane_width_text, pane_width_text_changed);
        update!(sessions_label, sessions_label, sessions_label_changed);
    }

    /// Runs `change` on the state, then updates the properties.
    fn change(mut self: Pin<&mut Self>, change: impl FnOnce(&mut ShellState)) {
        change(&mut self.as_mut().rust_mut().state);
        self.sync();
    }

    /// The desktop's light or dark preference changed.
    pub fn set_desktop_theme(self: Pin<&mut Self>, theme: Theme) {
        self.change(|state| {
            state.set_desktop_theme(theme);
        });
    }

    /// A later start, or the desktop, asked the running my-cm for something.
    pub fn handle_request(self: Pin<&mut Self>, request: &ActivationRequest) {
        let response = desktop::respond(&request.request);
        let data = &request.platform_data;
        let startup_remove = data
            .startup_id
            .as_deref()
            .map(desktop::startup_remove_message)
            .unwrap_or_default();
        if response.raise {
            let missed = qtglue::ffi::activate_main_window(
                data.activation_token.as_deref().unwrap_or_default(),
                data.startup_id.as_deref().unwrap_or_default(),
                &startup_remove,
            );
            if !missed.is_empty() {
                tracing::info!("the window was raised without the launcher's token: {missed}");
            }
        } else {
            qtglue::ffi::end_startup_notification(&startup_remove);
        }
    }

    fn toggle_pane(self: Pin<&mut Self>) {
        self.change(ShellState::toggle_pane);
    }

    fn drag_pane_to(self: Pin<&mut Self>, x: f64) {
        self.change(|state| state.drag_pane_to(x));
    }

    fn step_pane(self: Pin<&mut Self>, steps: i32) {
        self.change(|state| state.step_pane(steps));
    }

    fn pane_to_minimum(self: Pin<&mut Self>) {
        self.change(ShellState::pane_to_minimum);
    }

    fn pane_to_maximum(self: Pin<&mut Self>) {
        self.change(ShellState::pane_to_maximum);
    }

    fn report_window_width(self: Pin<&mut Self>, width: f64) {
        self.change(|state| state.set_window_width(width));
    }

    fn report_window_state(self: Pin<&mut Self>, maximized: bool, full_screen: bool) {
        self.change(|state| state.set_window_state(maximized, full_screen));
    }

    fn toggle_maximized(self: Pin<&mut Self>) {
        match self.as_ref().rust().state.maximize_toggle() {
            WindowCommand::Maximize => self.maximize_window(),
            WindowCommand::Restore => self.restore_window(),
        }
    }

    fn may_close(&self) -> bool {
        let allowed = self.rust().state.may_close();
        if allowed && let Some(quit) = QUIT_HOOK.get() {
            quit();
        }
        allowed
    }
}
