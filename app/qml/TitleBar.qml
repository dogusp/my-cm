import QtQuick
import MyCm

// Our title bar (DESIGN.md, principle 4): the tab strip is the title bar. Drag its empty part
// to move the window, double-click it to maximise or restore; our window buttons on the right.
// Tabs, quick connect, the lock and the menu arrive with their features (M2, M3).
Item {
    id: bar

    implicitHeight: Theme.titleBarHeight

    Accessible.role: Accessible.ToolBar
    Accessible.name: "Title bar"

    // The strip itself; the buttons above it take their own clicks. A double click is the
    // platform's (Qt's interval and distance, as everywhere in the window), hence a MouseArea;
    // a drag past the threshold hands the move to the window system.
    MouseArea {
        id: strip
        objectName: "titleStrip"
        anchors { left: parent.left; right: parent.right; top: parent.top; bottom: separator.top }
        acceptedButtons: Qt.LeftButton
        onDoubleClicked: Shell.toggleMaximized()

        DragHandler {
            target: null
            grabPermissions: PointerHandler.CanTakeOverFromAnything
            onActiveChanged: if (active) bar.Window.window.startSystemMove()
        }
    }

    IconButton {
        id: paneToggle
        objectName: "paneToggle"
        anchors { left: parent.left; leftMargin: Theme.space8; verticalCenter: strip.verticalCenter }
        iconPath: Icons.pane
        text: "Connection pane"
        // A toggle whose state is the core's: the press only asks, Shell decides.
        checkable: true
        checked: Shell.paneVisible
        onClicked: Shell.togglePane()
    }

    Row {
        id: windowButtons
        anchors { right: parent.right; rightMargin: Theme.space6; verticalCenter: strip.verticalCenter }
        spacing: Theme.space8

        IconButton {
            objectName: "minimizeButton"
            iconPath: Icons.minimize
            text: "Minimize"
            onClicked: bar.Window.window.showMinimized()
        }
        IconButton {
            objectName: "maximizeButton"
            iconPath: Shell.restorable ? Icons.restore : Icons.maximize
            text: Shell.maximizeLabel
            onClicked: Shell.toggleMaximized()
        }
        IconButton {
            objectName: "closeButton"
            iconPath: Icons.close
            text: "Close"
            onClicked: bar.Window.window.close()
        }
    }

    Separator {
        id: separator
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
    }
}
