import QtQuick
import MyCm

// The main window: frameless, drawn entirely by us (client-side decorations on every desktop,
// DESIGN.md principle 4), with a transparent surface for its rounded corners. It reports its
// size and state to the core and does what the core says. The program sizes and shows it
// (cpp/qtglue.cpp, show_main_window): the size comes from its screen, and on X11 the launcher's
// startup ID has to be on the window before it is mapped.
Window {
    id: window

    flags: Qt.Window | Qt.FramelessWindowHint
    color: Theme.transparent
    title: Shell.title
    minimumWidth: Shell.minimumWidth
    minimumHeight: Shell.minimumHeight
    visible: false

    onWidthChanged: Shell.reportWindowWidth(width)
    onVisibilityChanged: (visibility) => Shell.reportWindowState(
        visibility === Window.Maximized, visibility === Window.FullScreen)
    onClosing: (close) => { close.accepted = Shell.mayClose() }
    // Sources on network shares are read again when the window comes to the front
    // (ARCHITECTURE section 3.1).
    onActiveChanged: if (active) Tree.windowActivated()

    Connections {
        target: Shell
        function onMaximizeWindow() { window.showMaximized() }
        function onRestoreWindow() { window.showNormal() }
    }

    MainView {
        anchors.fill: parent
    }
}
