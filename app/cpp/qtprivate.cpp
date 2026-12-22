// SPDX-License-Identifier: GPL-3.0-or-later
//
// The one use of Qt's private API in my-cm; see qtprivate.h for why and how it is pinned.
#include "qtprivate.h"

#include <QtCore/QString>
#include <QtCore/QtGlobal>
#include <QtGui/QWindow>

#include <QtWaylandClient/private/qwaylandwindow_p.h>

// The private API below changes between minor versions of Qt without notice. Check every use
// against the new qwaylandwindow_p.h (and qwaylandxdgshell_p.h for what the surface does with
// the token) before widening this.
#if QT_VERSION < QT_VERSION_CHECK(6, 12, 0) || QT_VERSION >= QT_VERSION_CHECK(6, 13, 0)
#error "cpp/qtprivate.cpp uses Qt 6.12's private QtWaylandClient API: check it for this Qt"
#endif

namespace mycm::qtprivate {

bool runtimeMatches()
{
    const QByteArray running(qVersion());
    const QList<QByteArray> parts = running.split('.');
    if (parts.size() < 2)
        return false;
    bool majorOk = false;
    bool minorOk = false;
    const int major = parts.at(0).toInt(&majorOk);
    const int minor = parts.at(1).toInt(&minorOk);
    return majorOk && minorOk && major == QT_VERSION_MAJOR && minor == QT_VERSION_MINOR;
}

TokenOutcome setWaylandActivationToken(QWindow *window, const QString &token)
{
    if (!window || !window->handle())
        return TokenOutcome::NoShellSurface;
    // Checked, not assumed: on the Wayland platform every platform window is a QWaylandWindow,
    // but nothing here relies on the caller for that.
    auto *waylandWindow = dynamic_cast<QtWaylandClient::QWaylandWindow *>(window->handle());
    // Without a shell surface Qt 6.12 drops the token with a warning; say so instead.
    if (!waylandWindow || !waylandWindow->shellSurface())
        return TokenOutcome::NoShellSurface;
    waylandWindow->setXdgActivationToken(token);
    return TokenOutcome::Set;
}

} // namespace mycm::qtprivate
