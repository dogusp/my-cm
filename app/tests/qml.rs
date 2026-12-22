//! The QML tests: Qt Quick Test runs every `tests/qml/tst_*.qml` against the `MyCm` module
//! compiled into this executable (keyboard, focus and accessible names of our controls and of
//! the window's regions). Headless (`offscreen`) unless `QT_QPA_PLATFORM` says otherwise.

// The library holds the QML module and the Rust side of its QObjects; nothing here calls it by
// name, so it is linked in explicitly.
extern crate my_cm;

use std::ffi::{CString, c_char, c_int};
use std::process::ExitCode;

use my_cm::view::appearance::Theme;

unsafe extern "C" {
    /// `cpp/quicktest.cpp`: `quick_test_main` on `source_dir`; returns the number of failures.
    fn my_cm_run_quick_tests(source_dir: *const c_char) -> c_int;
}

/// `TestDesktop.setDark` (cpp/quicktest.cpp): the desktop's preference changes, delivered to the
/// live `Shell` the way the program delivers the Settings portal's changes (queued to the Qt
/// thread), so a test waits for it with `tryCompare`.
#[unsafe(no_mangle)]
pub extern "C" fn my_cm_test_set_desktop_dark(dark: bool) {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    if let Some(shell) = my_cm::bridge::shell::shell_thread() {
        // A test that sees no change fails on its own; nothing to add here.
        let _ = shell.queue(move |shell| shell.set_desktop_theme(theme));
    }
}

fn main() -> ExitCode {
    let Ok(dir) = CString::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/qml")) else {
        return ExitCode::FAILURE;
    };
    // SAFETY: `dir` is a NUL-terminated string that outlives the call; the function only reads
    // it, and runs Qt on this (the main) thread as Qt requires.
    let failures = unsafe { my_cm_run_quick_tests(dir.as_ptr()) };
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
