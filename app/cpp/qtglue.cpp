// SPDX-License-Identifier: GPL-3.0-or-later
#include "qtglue.h"
#include "qtprivate.h"

#include <QtCore/QByteArray>
#include <QtCore/QPointer>
#include <QtCore/QString>
#include <QtCore/QStringList>
#include <QtGui/QClipboard>
#include <QtGui/QFont>
#include <QtGui/QFontDatabase>
#include <QtGui/QGuiApplication>
#include <QtCore/QSize>
#include <QtGui/QScreen>
#include <QtGui/QWindow>
#include <QtGui/qguiapplication_platform.h>
#include <QtGui/qtguiglobal.h>
#include <QtQml/QQmlApplicationEngine>
#include <QtQuick/QQuickWindow>

// X11 is optional in a Qt build; Wayland is not (my-cm is Wayland first). build.rs links
// libxcb only when this Qt has X11 support.
#if QT_CONFIG(xcb)
#include <xcb/xcb.h>
#endif
#if !QT_CONFIG(wayland)
#error "my-cm needs a Qt built with Wayland support"
#endif

#include <cstdlib>
#include <cstring>

namespace {

QString fromRust(rust::Str s)
{
    return QString::fromUtf8(s.data(), qsizetype(s.size()));
}

rust::String toRust(const QString &s)
{
    const QByteArray utf8 = s.toUtf8();
    return rust::String(utf8.constData(), size_t(utf8.size()));
}

// The bundled fonts (app/resources/fonts, compiled in by build.rs under this prefix) and the
// family each must register as.
struct BundledFont
{
    const char *file;
    const char *family;
};
constexpr BundledFont kFonts[] = {
    {"UbuntuSans-Regular.ttf", "Ubuntu Sans"},
    {"UbuntuSans-Medium.ttf", "Ubuntu Sans"},
    {"UbuntuSans-SemiBold.ttf", "Ubuntu Sans"},
    {"UbuntuSansMono-Regular.ttf", "Ubuntu Sans Mono"},
    {"UbuntuSansMono-Medium.ttf", "Ubuntu Sans Mono"},
};
constexpr auto kFontPrefix = ":/my-cm/resources/fonts/";

QPointer<QWindow> g_mainWindow;

bool onWayland()
{
    return qGuiApp && qGuiApp->nativeInterface<QNativeInterface::QWaylandApplication>();
}

#if QT_CONFIG(xcb)
xcb_connection_t *x11Connection()
{
    auto *x11 = qGuiApp ? qGuiApp->nativeInterface<QNativeInterface::QX11Application>() : nullptr;
    return x11 ? x11->connection() : nullptr;
}

xcb_atom_t internAtom(xcb_connection_t *connection, const char *name)
{
    const xcb_intern_atom_cookie_t cookie =
            xcb_intern_atom(connection, 0, uint16_t(qstrlen(name)), name);
    xcb_intern_atom_reply_t *reply = xcb_intern_atom_reply(connection, cookie, nullptr);
    const xcb_atom_t atom = reply ? reply->atom : xcb_atom_t(XCB_ATOM_NONE);
    free(reply);
    return atom;
}

// The freedesktop Startup Notification protocol, X11 part: the message, with its terminating
// NUL, in 20-byte ClientMessages to the root window, the first of type _NET_STARTUP_INFO_BEGIN
// and the rest _NET_STARTUP_INFO, from a window of ours that lives until the last one is sent.
void sendStartupMessage(xcb_connection_t *connection, xcb_window_t from, const QByteArray &message)
{
    const xcb_screen_t *screen = xcb_setup_roots_iterator(xcb_get_setup(connection)).data;
    if (!screen || from == XCB_WINDOW_NONE)
        return;
    const xcb_atom_t begin = internAtom(connection, "_NET_STARTUP_INFO_BEGIN");
    const xcb_atom_t more = internAtom(connection, "_NET_STARTUP_INFO");
    if (begin == XCB_ATOM_NONE || more == XCB_ATOM_NONE)
        return;
    const QByteArray data = message + '\0';
    for (qsizetype sent = 0; sent < data.size(); sent += 20) {
        xcb_client_message_event_t event{};
        event.response_type = XCB_CLIENT_MESSAGE;
        event.format = 8;
        event.window = from;
        event.type = sent == 0 ? begin : more;
        memcpy(event.data.data8, data.constData() + sent, size_t(qMin<qsizetype>(20, data.size() - sent)));
        xcb_send_event(connection, 0, screen->root, XCB_EVENT_MASK_PROPERTY_CHANGE,
                       reinterpret_cast<const char *>(&event));
    }
    xcb_flush(connection);
}

// Sets _NET_STARTUP_ID on the window, as the launcher's own process would have: its timestamp
// lets the window manager give the window the focus despite focus-stealing prevention.
void setStartupId(xcb_connection_t *connection, QWindow *window, const QByteArray &id)
{
    const xcb_atom_t property = internAtom(connection, "_NET_STARTUP_ID");
    const xcb_atom_t utf8 = internAtom(connection, "UTF8_STRING");
    if (property == XCB_ATOM_NONE || utf8 == XCB_ATOM_NONE)
        return;
    // winId() creates the platform window if needed, without mapping it.
    xcb_change_property(connection, XCB_PROP_MODE_REPLACE, xcb_window_t(window->winId()),
                        property, utf8, 8, uint32_t(id.size()), id.constData());
    xcb_flush(connection);
}
#endif

QByteArray bytes(rust::Str s)
{
    return QByteArray(s.data(), qsizetype(s.size()));
}

} // namespace

namespace mycm {

void prepare_platform()
{
    // The same product on every desktop: no desktop's platform theme in the process. A
    // desktop-settings-aware application gets the desktop's theme plugin (on Plasma,
    // KDEPlasmaPlatformTheme6 and with it 27 KDE Frameworks libraries; research/m0/toolkit/qt,
    // RESULTS.md). Not aware, and with no theme named in the environment, Qt keeps its generic
    // Unix theme, which loads no plugin. Light or dark comes from the Settings portal through
    // the core instead (ARCHITECTURE section 6).
    QGuiApplication::setDesktopSettingsAware(false);
    qunsetenv("QT_QPA_PLATFORMTHEME");
    // The launcher's tokens are for this start only (the core has read them: it raises the
    // window with them itself). Kept in the environment they would reach every process my-cm
    // starts, and Qt would use them on its own.
    qunsetenv("XDG_ACTIVATION_TOKEN");
    qunsetenv("DESKTOP_STARTUP_ID");
    // Text input on Wayland through the standard text-input-v3 on every compositor. Qt 6.12
    // prefers KDE's unofficial v2 when the compositor offers it (qwaylanddisplay.cpp,
    // checkTextInputProtocol), so KWin and GNOME would differ; this is Qt's documented switch.
    qputenv("QT_WAYLAND_TEXT_INPUT_PROTOCOL", "zwp_text_input_v3");
    // The window draws its own rounded corners (docs/DESIGN.md, "Window"), so its surface needs
    // an alpha channel. Must be set before the first window exists.
    QQuickWindow::setDefaultAlphaBuffer(true);
}

void set_identity(rust::Str app_id, rust::Str display_name)
{
    const QString id = fromRust(app_id);
    // Wayland's app_id and the .desktop file the desktop matches the window with.
    QGuiApplication::setDesktopFileName(id);
    // X11's WM_CLASS class is the application name (qxcbintegration.cpp, wmClass), so it is the
    // application ID too (ARCHITECTURE section 6).
    QCoreApplication::setApplicationName(id);
    // What a screen reader announces for the application, and the window title's suffix.
    QGuiApplication::setApplicationDisplayName(fromRust(display_name));
}

rust::String load_fonts()
{
    QStringList failures;
    for (const BundledFont &font : kFonts) {
        const QString path = QString::fromLatin1(kFontPrefix) + QString::fromLatin1(font.file);
        const int id = QFontDatabase::addApplicationFont(path);
        if (id < 0) {
            failures << QStringLiteral("%1 could not be loaded").arg(path);
            continue;
        }
        const QStringList families = QFontDatabase::applicationFontFamilies(id);
        if (!families.contains(QString::fromLatin1(font.family)))
            failures << QStringLiteral("%1 is not %2 but %3")
                            .arg(path, QString::fromLatin1(font.family),
                                 families.join(QStringLiteral(", ")));
    }
    if (failures.isEmpty()) {
        // Every text item sets its own type style from Theme; this only makes sure nothing
        // ever falls back to a system font family.
        QFont base(QStringLiteral("Ubuntu Sans"));
        QGuiApplication::setFont(base);
    }
    return toRust(failures.join(QStringLiteral("; ")));
}

bool load_main_window(QQmlApplicationEngine &engine)
{
    // Before any item exists, so every tree row's accessible carries its level.
    install_accessibility();
    engine.loadFromModule("MyCm", "Main");
    const QList<QObject *> roots = engine.rootObjects();
    if (roots.isEmpty())
        return false;
    g_mainWindow = qobject_cast<QWindow *>(roots.first());
    return !g_mainWindow.isNull();
}

// The free area the first window must fit in. The window system places a new window (Wayland
// does not even tell a client where before it is mapped), so with several screens the screen is
// unknown: the window must fit the smallest free width and height of them all.
static QSize availableArea()
{
    const QList<QScreen *> screens = QGuiApplication::screens();
    if (screens.size() <= 1) {
        const QScreen *screen = g_mainWindow ? g_mainWindow->screen() : nullptr;
        return screen ? screen->availableGeometry().size() : QSize();
    }
    QSize smallest = screens.first()->availableGeometry().size();
    for (const QScreen *screen : screens)
        smallest = smallest.boundedTo(screen->availableGeometry().size());
    return smallest;
}

double main_window_available_width()
{
    return qMax(0, availableArea().width());
}

double main_window_available_height()
{
    return qMax(0, availableArea().height());
}

void show_main_window(int width, int height, rust::Str startup_id)
{
    if (!g_mainWindow)
        return;
    g_mainWindow->resize(width, height);
#if QT_CONFIG(xcb)
    const QByteArray id = bytes(startup_id);
    if (xcb_connection_t *connection = x11Connection(); connection && !id.isEmpty())
        setStartupId(connection, g_mainWindow, id);
#else
    Q_UNUSED(startup_id);
#endif
    g_mainWindow->show();
}

rust::String activate_main_window(rust::Str activation_token, rust::Str startup_id,
                                  rust::Str startup_remove)
{
    if (!g_mainWindow)
        return toRust(QStringLiteral("there is no window"));
    QString missed;
    if (!g_mainWindow->isVisible())
        g_mainWindow->show();
    const QByteArray token = bytes(activation_token);
    if (!token.isEmpty() && onWayland()) {
        if (!qtprivate::runtimeMatches()) {
            missed = QStringLiteral("this Qt (%1) is not the one my-cm was built for")
                             .arg(QString::fromLatin1(qVersion()));
        } else if (qtprivate::setWaylandActivationToken(g_mainWindow, QString::fromUtf8(token))
                   != qtprivate::TokenOutcome::Set) {
            missed = QStringLiteral("the window has no Wayland surface yet");
        }
    }
#if QT_CONFIG(xcb)
    const QByteArray id = bytes(startup_id);
    if (xcb_connection_t *connection = x11Connection(); connection && !id.isEmpty())
        setStartupId(connection, g_mainWindow, id);
#else
    Q_UNUSED(startup_id);
#endif
    g_mainWindow->raise();
    g_mainWindow->requestActivate();
    end_startup_notification(startup_remove);
    return toRust(missed);
}

void end_startup_notification(rust::Str startup_remove)
{
#if QT_CONFIG(xcb)
    xcb_connection_t *connection = x11Connection();
    if (!connection || !g_mainWindow || startup_remove.size() == 0)
        return;
    sendStartupMessage(connection, xcb_window_t(g_mainWindow->winId()), bytes(startup_remove));
#else
    Q_UNUSED(startup_remove);
#endif
}

void close_main_window()
{
    if (g_mainWindow)
        g_mainWindow->close();
}

bool qt_private_api_matches()
{
    return qtprivate::runtimeMatches();
}

void install_accessibility()
{
    qtprivate::installTreeRowAccessibility();
}

void set_clipboard_text(rust::Str text)
{
    if (QClipboard *clipboard = QGuiApplication::clipboard())
        clipboard->setText(fromRust(text));
}

} // namespace mycm
