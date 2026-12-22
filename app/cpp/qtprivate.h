// SPDX-License-Identifier: GPL-3.0-or-later
//
// The one use of Qt's private API in my-cm (ARCHITECTURE section 5), kept to this pair of files
// so that a new Qt version is checked in one place. Written against Qt 6.12; build.rs refuses
// another minor version, the dynamic linker refuses another version's private symbols
// (Qt_6.12_PRIVATE_API), and tests/private_api.rs and qtglue.rs's unit test check both.
#pragma once

class QString;
class QWindow;

namespace mycm::qtprivate {

// Whether the Qt running now has the minor version this file was built against.
bool runtimeMatches();

// What became of a Wayland activation token.
enum class TokenOutcome {
    // Handed to the window's xdg-shell surface; the next requestActivate() uses it.
    Set,
    // The window has no shell surface yet (not shown), or is not a Wayland window.
    NoShellSurface,
};

// Hands `token` (from the launcher, xdg_activation_v1) to `window`'s xdg-shell surface, the way
// Qt itself would take XDG_ACTIVATION_TOKEN from the environment, but without writing the
// environment: setenv is not safe while other threads run (the core's, the render thread,
// Wayland's event thread). Only for a window of the Wayland platform, on the Qt thread.
// Qt 6.12's private QtWaylandClient::QWaylandWindow::setXdgActivationToken(const QString &).
TokenOutcome setWaylandActivationToken(QWindow *window, const QString &token);

// Makes screen readers get each connection-tree row's level (TreeRowItem::level, cpp/treerow.h)
// as the AT-SPI "level" attribute, with everything else Qt Quick reports for the row unchanged,
// and the tree's rows in the order they are shown (a list view with the QML property
// `accessibleRowsInOrder: true`, ConnectionPane.qml).
// Installs an accessibility factory (public, QAccessible::installFactory) whose interface is a
// subclass of Qt Quick's own, Qt 6.12's private QAccessibleQuickItem. Once, after the
// application object exists and before any window; later calls do nothing.
void installTreeRowAccessibility();

} // namespace mycm::qtprivate
