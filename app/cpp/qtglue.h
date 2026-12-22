// SPDX-License-Identifier: GPL-3.0-or-later
//
// The few things the window needs from Qt that cxx-qt-lib does not wrap: choosing the platform
// pieces before the application exists, the application's identity, and the bundled fonts.
// Declarations only; the Rust side is `src/bridge/qtglue.rs`.
#pragma once

#include "rust/cxx.h"

class QQmlApplicationEngine;

namespace mycm {

// Before QGuiApplication exists, while the process has one thread. Also removes the launcher's
// activation token and startup ID from the environment (read them before).
void prepare_platform();

// After QGuiApplication exists, before any window: the application ID (Wayland app_id, the
// X11 WM_CLASS class, the .desktop file name) and the name people and screen readers see.
void set_identity(rust::Str app_id, rust::Str display_name);

// Registers every bundled font from the Qt resources and makes Ubuntu Sans the default.
// Returns an empty string, or what failed in words.
rust::String load_fonts();

// Creates the main window from the QML module, not shown. False when it did not load.
bool load_main_window(QQmlApplicationEngine &engine);

// The free size of the screen the main window opens on, in logical pixels; 0 when unknown.
double main_window_available_width();
double main_window_available_height();

// Gives the main window its first size and shows it; on X11 sets the launcher's startup ID
// (may be empty) on it before it is mapped.
void show_main_window(int width, int height, rust::Str startup_id);

// Brings the main window to the front for a request (this start's, or a later start's). On
// Wayland the launcher's activation token lets the compositor give it the focus; on X11 the
// startup ID does the same, and `startup_remove` (the whole "remove: ID=…" message, built by the
// core) ends the launcher's startup notification. Empty strings when there is none. Returns why
// a token could not be used, or an empty string.
rust::String activate_main_window(rust::Str activation_token, rust::Str startup_id,
                                  rust::Str startup_remove);

// Closes the main window as its Close button does.
void close_main_window();

// Whether the running Qt is the minor version cpp/qtprivate.cpp was built for.
bool qt_private_api_matches();

// Makes screen readers get the connection tree's levels (cpp/qtprivate.cpp). Once, after the
// application object exists, before the first window; load_main_window does it.
void install_accessibility();

// Puts `text` on the clipboard (the "Copy the address" of the connection menu). On the Qt thread.
void set_clipboard_text(rust::Str text);

// Ends an X11 startup notification without raising the window (a request my-cm ignores still
// stops the launcher's "starting" feedback). Does nothing outside X11.
void end_startup_notification(rust::Str startup_remove);

} // namespace mycm
