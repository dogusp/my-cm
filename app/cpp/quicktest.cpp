// SPDX-License-Identifier: GPL-3.0-or-later
//
// The entry of the QML tests (tests/qml.rs): Qt Quick Test runs every tests/qml/tst_*.qml
// against the `MyCm` module compiled into the test executable, with the same platform choices
// as the program. Linked into test executables only (build.rs).
//
// The tests also get `TestDesktop`, which stands in for the desktop: what the core receives
// from the Settings portal is given to it here, through hooks the test executable defines.

#include <QtCore/QObject>
#include <QtCore/QtGlobal>
#include <QtQml/QQmlContext>
#include <QtQml/QQmlEngine>
#include <QtQuickTest/quicktest.h>

namespace mycm {
// cpp/qtglue.cpp
void prepare_platform();
} // namespace mycm

// tests/qml.rs
extern "C" void my_cm_test_set_desktop_dark(bool dark);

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

class Setup : public QObject
{
    Q_OBJECT
public slots:
    void qmlEngineAvailable(QQmlEngine *engine)
    {
        engine->rootContext()->setContextProperty(QStringLiteral("TestDesktop"),
                                                  new TestDesktop(engine));
    }
};

} // namespace

extern "C" int my_cm_run_quick_tests(const char *source_dir)
{
    // Headless unless the caller chose a platform (QT_QPA_PLATFORM=wayland to watch them).
    if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    mycm::prepare_platform();
    char name[] = "my-cm-qml-tests";
    char *argv[] = {name, nullptr};
    int argc = 1;
    Setup setup;
    return quick_test_main_with_setup(argc, argv, "my-cm", source_dir, &setup);
}

#include "quicktest.moc"
