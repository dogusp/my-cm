//! The plain C++ side (`cpp/qtglue.cpp`): what the window needs from Qt that cxx-qt-lib does
//! not wrap. The one use of Qt's private API is behind it, in `cpp/qtprivate.cpp`.

/// The C++ functions. cxx declares them `pub` inside this crate-private module, which the
/// `unreachable_pub` lint flags; they are reachable from this crate only.
#[allow(unreachable_pub)]
#[cxx::bridge(namespace = "mycm")]
pub(crate) mod ffi {
    unsafe extern "C++" {
        include!("my-cm/cpp/qtglue.h");
        /// Qt's QML engine that owns the window.
        #[namespace = ""]
        type QQmlApplicationEngine = cxx_qt_lib::QQmlApplicationEngine;

        /// Chooses the platform pieces (no desktop theme, text-input-v3, an alpha channel for
        /// the rounded window) and removes the launcher's activation token and startup ID
        /// from the environment. Before the application object exists, with one thread, after
        /// the tokens were read.
        fn prepare_platform();

        /// Sets the application ID and the name people see. After the application object
        /// exists, before any window.
        fn set_identity(app_id: &str, display_name: &str);

        /// Registers the bundled fonts; returns an empty string or what failed.
        fn load_fonts() -> String;

        /// Creates the main window from the `MyCm` QML module, not yet shown; false when it
        /// did not load (Qt has printed why).
        fn load_main_window(engine: Pin<&mut QQmlApplicationEngine>) -> bool;

        /// The free width the main window must fit in, in logical pixels (available geometry:
        /// without panels and docks): its screen's, or the smallest of all screens when there
        /// are several, since the window system picks one. 0 when unknown.
        fn main_window_available_width() -> f64;

        /// The free height, found the same way; 0 when unknown.
        fn main_window_available_height() -> f64;

        /// Gives the main window its first size and shows it. On X11 the launcher's
        /// `startup_id` (empty when there is none) is set on the window before it is mapped,
        /// so the window manager can give it the focus.
        fn show_main_window(width: i32, height: i32, startup_id: &str);

        /// Brings the main window to the front with the launcher's activation token (Wayland)
        /// or startup ID (X11), and ends the startup notification with `startup_remove`. Empty
        /// strings when there is none. Returns why the token could not be used, or an empty
        /// string. On the Qt thread.
        fn activate_main_window(
            activation_token: &str,
            startup_id: &str,
            startup_remove: &str,
        ) -> String;

        /// Closes the main window the way its Close button does. On the Qt thread.
        fn close_main_window();

        /// Whether the Qt running now is the minor version `cpp/qtprivate.cpp` was written
        /// and built for (its private API is not stable across minor versions).
        fn qt_private_api_matches() -> bool;

        /// Puts `text` on the clipboard. On the Qt thread.
        fn set_clipboard_text(text: &str);

        /// Ends an X11 startup notification with `startup_remove` without raising the window.
        /// On the Qt thread.
        fn end_startup_notification(startup_remove: &str);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_private_qt_api_is_the_running_qts() {
        // The build pins Qt's minor version (build.rs, cpp/qtprivate.cpp) and the dynamic
        // linker refuses another one's private symbols; this checks the Qt actually loaded.
        assert!(super::ffi::qt_private_api_matches());
    }
}
