// SPDX-License-Identifier: GPL-3.0-or-later
//
// The entry of the QML tests (tests/qml.rs): Qt Quick Test runs every tests/qml/tst_*.qml
// against the `MyCm` module compiled into the test executable, with the same platform choices
// as the program. Linked into test executables only (build.rs).
//
// The tests also get `TestDesktop`, which stands in for the desktop: what the core receives
// from the Settings portal is given to it here, through hooks the test executable defines.

#include <QtCore/QByteArray>
#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QStringList>
#include <QtCore/QtGlobal>
#include <QtGui/QAccessible>
#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>
#include <QtQml/QQmlContext>
#include <QtQml/QQmlEngine>
#include <QtQuickTest/quicktest.h>

namespace mycm {
// cpp/qtglue.cpp
void prepare_platform();
void install_accessibility();
} // namespace mycm

// tests/qml.rs
extern "C" void my_cm_test_set_desktop_dark(bool dark);
extern "C" bool my_cm_test_sources_reset();
extern "C" bool my_cm_test_add_connection(int source, const char *folder, const char *name,
                                          const char *protocol, const char *host);
extern "C" bool my_cm_test_add_folder(int source, const char *parent, const char *name);
extern "C" bool my_cm_test_exists(int source, const char *path);

namespace {

// What the tests do as the desktop.
class TestDesktop : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;

    // The desktop's light or dark preference changes, as the Settings portal would report it.
    Q_INVOKABLE void setDark(bool dark) { my_cm_test_set_desktop_dark(dark); }
};

// Real sources in a temporary folder, read and watched by the library as in the program:
// "My connections" and "Team" (writable), and "Customer A", whose folder is missing (offline).
// What the tests add is written by another writer, as a colleague sharing the folder would.
class TestLibrary : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;

    // Fresh, empty folders, read by a new library attached to the live Tree.
    Q_INVOKABLE bool reset() { return my_cm_test_sources_reset(); }

    // A connection in `folder` ("" for the top) of source `source`.
    Q_INVOKABLE bool addConnection(int source, const QString &folder, const QString &name,
                                   const QString &protocol, const QString &host)
    {
        return my_cm_test_add_connection(source, folder.toUtf8().constData(),
                                         name.toUtf8().constData(),
                                         protocol.toUtf8().constData(),
                                         host.toUtf8().constData());
    }

    // A folder in `parent` ("" for the top).
    Q_INVOKABLE bool addFolder(int source, const QString &parent, const QString &name)
    {
        return my_cm_test_add_folder(source, parent.toUtf8().constData(),
                                     name.toUtf8().constData());
    }

    // Whether the file or folder `path` is in source `source` (by its path there).
    Q_INVOKABLE bool exists(int source, const QString &path)
    {
        return my_cm_test_exists(source, path.toUtf8().constData());
    }

    // What the clipboard holds.
    Q_INVOKABLE QString clipboard() const
    {
        const QClipboard *board = QGuiApplication::clipboard();
        return board ? board->text() : QString();
    }
};

// What screen readers get for an item, read through Qt's accessibility interfaces (the same
// ones the AT-SPI bridge reads).
class TestAccessibility : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;

    // The item's "level" attribute; -1 when it has none.
    Q_INVOKABLE int level(QObject *item) const
    {
        QAccessibleInterface *iface = QAccessible::queryAccessibleInterface(item);
        QAccessibleAttributesInterface *attributes = iface ? iface->attributesInterface() : nullptr;
        if (!attributes || !attributes->attributeKeys().contains(QAccessible::Attribute::Level))
            return -1;
        bool ok = false;
        const int value = attributes->attributeValue(QAccessible::Attribute::Level).toInt(&ok);
        return ok ? value : -1;
    }

    // The names of the item's accessible children, in the order screen readers get them.
    Q_INVOKABLE QStringList childNames(QObject *item) const
    {
        QStringList names;
        QAccessibleInterface *iface = QAccessible::queryAccessibleInterface(item);
        if (!iface)
            return names;
        const int count = iface->childCount();
        for (int i = 0; i < count; ++i) {
            QAccessibleInterface *child = iface->child(i);
            names.append(child ? child->text(QAccessible::Name) : QStringLiteral("?"));
            // Each child knows where it is.
            if (child && iface->indexOfChild(child) != i)
                names.append(QStringLiteral("(index %1 is wrong)").arg(i));
        }
        return names;
    }
};

class Setup : public QObject
{
    Q_OBJECT
public slots:
    void qmlEngineAvailable(QQmlEngine *engine)
    {
        engine->rootContext()->setContextProperty(QStringLiteral("TestDesktop"),
                                                  new TestDesktop(engine));
        engine->rootContext()->setContextProperty(QStringLiteral("TestLibrary"),
                                                  new TestLibrary(engine));
        engine->rootContext()->setContextProperty(QStringLiteral("TestAccessibility"),
                                                  new TestAccessibility(engine));
    }
};

} // namespace

extern "C" int my_cm_run_quick_tests(const char *source_dir)
{
    // Headless unless the caller chose a platform (QT_QPA_PLATFORM=wayland to watch them).
    if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    mycm::prepare_platform();
    // Tree rows tell screen readers their level, as in the program.
    mycm::install_accessibility();
    char name[] = "my-cm-qml-tests";
    char *argv[] = {name, nullptr};
    int argc = 1;
    Setup setup;
    return quick_test_main_with_setup(argc, argv, "my-cm", source_dir, &setup);
}

#include "quicktest.moc"
