#include "hooks.h"

#include "my-cm-spike-qt/src/ffi.cxx.h"
#include "remotesurface.h"
#include "treerow.h"

#include <QtCore/QCoreApplication>
#include <QtCore/QDir>
#include <QtCore/QEventLoop>
#include <QtCore/QTimer>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonObject>
#include <QtCore/QPointer>
#include <QtCore/QThread>
#include <QtGui/QAccessible>
#include <QtGui/QFontDatabase>
#include <QtGui/QGuiApplication>
#include <QtGui/QImage>
#include <QtGui/QInputMethod>
#include <QtGui/QInputMethodEvent>
#include <QtGui/QKeyEvent>
#include <QtGui/QScreen>
#include <QtGui/QStyleHints>
#include <QtGui/qguiapplication_platform.h>
// The only way Qt 6.12 offers to reach a window's wl_surface is this versioned native
// interface in the QPA private header (there is no public QNativeInterface::QWaylandWindow).
#include <QtGui/qpa/qplatformwindow_p.h>
#include <QtQml/QQmlApplicationEngine>
#include <QtQuick/QQuickWindow>
#include <rhi/qrhi.h>

namespace {

QPointer<QQuickWindow> g_window;

rust::String toRust(const QString &s)
{
    const QByteArray utf8 = s.toUtf8();
    return rust::String(utf8.constData(), size_t(utf8.size()));
}

QString fromRust(rust::Str s)
{
    return QString::fromUtf8(s.data(), qsizetype(s.size()));
}

// Logs every key the window receives and every input-method event the focused item receives,
// and lets Rust decide about Right Ctrl. Installed on the application, so it sees the events
// before the window delivers them to items.
class InputLogger : public QObject
{
public:
    using QObject::QObject;

protected:
    bool eventFilter(QObject *obj, QEvent *event) override
    {
        switch (event->type()) {
        case QEvent::KeyPress:
        case QEvent::KeyRelease: {
            // The platform delivers keys to the QWindow first; the window then forwards them to
            // items, which also pass through this filter. Log the first delivery only.
            if (!obj->isWindowType())
                break;
            const auto *key = static_cast<QKeyEvent *>(event);
            QObject *focus = QGuiApplication::focusObject();
            spike::KeyInfo info{
                uint8_t(event->type() == QEvent::KeyPress ? 0 : 1),
                key->key(),
                key->nativeScanCode(),
                key->nativeVirtualKey(),
                key->nativeModifiers(),
                uint32_t(key->modifiers().toInt()),
                toRust(key->text()),
                key->isAutoRepeat(),
                toRust(focus ? QString::fromLatin1(focus->metaObject()->className()) + u':'
                                   + focus->objectName()
                             : QStringLiteral("none")),
            };
            if (spike::key_event(info))
                return true;
            break;
        }
        case QEvent::InputMethod: {
            if (obj != QGuiApplication::focusObject())
                break;
            const auto *im = static_cast<QInputMethodEvent *>(event);
            const QRectF cursor = QGuiApplication::inputMethod()->cursorRectangle();
            const QString rect = QStringLiteral("%1,%2 %3x%4")
                                     .arg(cursor.x())
                                     .arg(cursor.y())
                                     .arg(cursor.width())
                                     .arg(cursor.height());
            spike::input_method_event(toRust(im->preeditString()), toRust(im->commitString()),
                                      im->replacementStart(), im->replacementLength(),
                                      toRust(rect));
            break;
        }
        default:
            break;
        }
        return QObject::eventFilter(obj, event);
    }
};

} // namespace

namespace spike {

bool install_hooks(QQmlApplicationEngine &engine, bool verify)
{
    RemoteSurface::setVerify(verify);
    FrameNotifier::instance(); // create it on the GUI thread before the producer starts
    const auto roots = engine.rootObjects();
    if (roots.isEmpty())
        return false;
    auto *win = qobject_cast<QQuickWindow *>(roots.first());
    if (!win)
        return false;
    g_window = win;

    // Frame hook: frameSwapped is emitted on the render thread right after the swap.
    QObject::connect(
        win, &QQuickWindow::frameSwapped, win,
        [win] {
            static bool first = true;
            if (first) {
                first = false;
                if (QRhi *rhi = win->rhi()) {
                    const QByteArray backend = rhi->backendName();
                    const QByteArray device = rhi->driverInfo().deviceName;
                    render_info(rust::Str(backend.constData(), size_t(backend.size())),
                                rust::Str(device.constData(), size_t(device.size())),
                                QThread::currentThread() != qApp->thread());
                }
            }
            render_frame_swapped();
        },
        Qt::DirectConnection);

    qApp->installEventFilter(new InputLogger(qApp));

    using WaylandWindow = QNativeInterface::Private::QWaylandWindow;
    if (auto *ww = win->nativeInterface<WaylandWindow>()) {
        QObject::connect(ww, &WaylandWindow::surfaceCreated, qApp,
                         [] { native_surface_changed(true); });
        QObject::connect(ww, &WaylandWindow::surfaceDestroyed, qApp,
                         [] { native_surface_changed(false); });
    }
    return true;
}

void install_accessibility()
{
    // Before the QML loads: accessible interfaces are cached per object from the moment an
    // Accessible property first changes, which already happens while the first rows load.
    // Qt Quick's own factory is installed at library load, so ours is still asked first.
    TreeRowItem::installAccessibleFactory();
}

void notify_frame_ready()
{
    // Any thread: a queued signal to the surface's update() on the GUI thread.
    emit FrameNotifier::instance()->frameReady();
}

NativeHandles native_handles()
{
    NativeHandles h{};
    h.platform = toRust(QGuiApplication::platformName());
    if (auto *wl = qGuiApp->nativeInterface<QNativeInterface::QWaylandApplication>()) {
        h.wl_display = reinterpret_cast<size_t>(wl->display());
        h.wl_seat = reinterpret_cast<size_t>(wl->seat());
        if (g_window) {
            using WaylandWindow = QNativeInterface::Private::QWaylandWindow;
            if (auto *ww = g_window->nativeInterface<WaylandWindow>())
                h.wl_surface = reinterpret_cast<size_t>(ww->surface());
        }
    }
    if (auto *x11 = qGuiApp->nativeInterface<QNativeInterface::QX11Application>()) {
        h.xcb_connection = reinterpret_cast<size_t>(x11->connection());
        if (g_window)
            h.x11_window = uint32_t(g_window->winId());
    }
    return h;
}

rust::String load_fonts(rust::Str dir)
{
    const QDir fonts(fromRust(dir));
    QStringList families;
    const QStringList files = fonts.entryList({QStringLiteral("*.ttf")}, QDir::Files, QDir::Name);
    for (const QString &file : files) {
        const int id = QFontDatabase::addApplicationFont(fonts.filePath(file));
        if (id < 0)
            log_from_cpp("font-error", toRust(fonts.filePath(file)));
        else
            families << QFontDatabase::applicationFontFamilies(id);
    }
    families.removeDuplicates();
    QFont ui(QStringLiteral("Ubuntu Sans"));
    ui.setPixelSize(13);
    QGuiApplication::setFont(ui);
    return toRust(families.join(QStringLiteral(", ")));
}

void prepare_platform()
{
    // The same product on every desktop: no desktop's platform theme in the process. Without
    // this, Qt loads the desktop's theme (on Plasma, KDEPlasmaPlatformTheme6 and with it 27
    // KDE Frameworks libraries and 38 image format plugins), and the portal theme loads it too
    // as its base. Not desktop-settings-aware leaves the generic Unix theme as the base; the
    // portal theme on top of it gives the light/dark preference (Settings portal,
    // org.freedesktop.appearance color-scheme) and the portal file chooser.
    QGuiApplication::setDesktopSettingsAware(false);
    qputenv("QT_QPA_PLATFORMTHEME", "xdgdesktopportal");
    // Text input on Wayland through the standard protocol, text-input-v3 (wayland-protocols),
    // on every compositor. Qt 6.12 prefers KDE's unofficial text-input-v2 when the compositor
    // offers it (qwaylanddisplay.cpp, checkTextInputProtocol), so on KWin input methods would
    // go through a different protocol than on GNOME; this is Qt's documented switch.
    qputenv("QT_WAYLAND_TEXT_INPUT_PROTOCOL", "zwp_text_input_v3");
}

bool grab_window(rust::Str path)
{
    if (!g_window)
        return false;
    const QImage image = g_window->grabWindow();
    return !image.isNull() && image.save(QString::fromUtf8(path.data(), qsizetype(path.size())), "PNG");
}

rust::String focus_walk(rust::Str keys)
{
    // Sends key presses to the window as the platform would and records, after each, which
    // item has the focus: its accessible role and name, and the current tab and tree row.
    QJsonArray steps;
    if (!g_window)
        return toRust(QString());
    const QString list = QString::fromUtf8(keys.data(), qsizetype(keys.size()));
    for (const QString &name : list.split(u',', Qt::SkipEmptyParts)) {
        int key = 0;
        Qt::KeyboardModifiers mods;
        if (name == u"Tab") key = Qt::Key_Tab;
        else if (name == u"Backtab") { key = Qt::Key_Backtab; mods = Qt::ShiftModifier; }
        else if (name == u"Right") key = Qt::Key_Right;
        else if (name == u"Left") key = Qt::Key_Left;
        else if (name == u"Down") key = Qt::Key_Down;
        else if (name == u"Up") key = Qt::Key_Up;
        else if (name == u"Space") key = Qt::Key_Space;
        else continue;
        QKeyEvent press(QEvent::KeyPress, key, mods);
        QCoreApplication::sendEvent(g_window, &press);
        QKeyEvent release(QEvent::KeyRelease, key, mods);
        QCoreApplication::sendEvent(g_window, &release);
        // Let a frame happen (polish, layout) before looking, as a person's next key would.
        QEventLoop wait;
        QTimer::singleShot(60, &wait, &QEventLoop::quit);
        wait.exec();
        QJsonObject step;
        step[u"key"] = name;
        step[u"accepted"] = press.isAccepted();
        if (QQuickItem *item = g_window->activeFocusItem()) {
            step[u"class"] = QString::fromLatin1(item->metaObject()->className());
            // Accessible names of Qt Quick Controls are only filled while an assistive
            // technology is active; the control's own text says the same.
            if (const QVariant text = item->property("text"); text.isValid())
                step[u"text"] = text.toString();
            if (const QVariant row = item->property("currentRow"); row.isValid()) {
                step[u"current_row"] = row.toInt();
                step[u"rows"] = item->property("rows").toInt();
                bool expanded = false;
                if (QMetaObject::invokeMethod(item, "isExpanded", Q_RETURN_ARG(bool, expanded),
                                              Q_ARG(int, row.toInt())))
                    step[u"current_expanded"] = expanded;
            }
            if (QAccessibleInterface *iface = QAccessible::queryAccessibleInterface(item)) {
                step[u"role"] = int(iface->role());
                step[u"name"] = iface->text(QAccessible::Name);
                if (QAccessibleInterface *focus = iface->focusChild())
                    step[u"focus_child"] = focus->text(QAccessible::Name);
            }
        }
        steps.append(step);
    }
    return toRust(QString::fromUtf8(QJsonDocument(steps).toJson(QJsonDocument::Compact)));
}

rust::String window_info()
{
    QJsonObject o;
    o[u"qt_runtime"] = QString::fromLatin1(qVersion());
    o[u"platform"] = QGuiApplication::platformName();
    const Qt::ColorScheme scheme = QGuiApplication::styleHints()->colorScheme();
    o[u"color_scheme"] = scheme == Qt::ColorScheme::Dark ? QStringLiteral("dark")
            : scheme == Qt::ColorScheme::Light            ? QStringLiteral("light")
                                                          : QStringLiteral("unknown");
    if (g_window) {
        o[u"window_logical"] = QStringLiteral("%1x%2").arg(g_window->width()).arg(g_window->height());
        o[u"device_pixel_ratio"] = g_window->devicePixelRatio();
        if (QScreen *s = g_window->screen()) {
            o[u"screen"] = s->name();
            o[u"screen_logical"] = QStringLiteral("%1x%2").arg(s->size().width()).arg(s->size().height());
            o[u"refresh_hz"] = s->refreshRate();
        }
        o[u"graphics_api"] = int(g_window->rendererInterface()->graphicsApi());
    }
    return toRust(QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact)));
}

void quit_app()
{
    QMetaObject::invokeMethod(qApp, &QCoreApplication::quit, Qt::QueuedConnection);
}

} // namespace spike
