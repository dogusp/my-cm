import QtQuick
import MyCm

// Everything inside the main window: the frame, the title bar, the connection pane, the session
// area, the in-window message and the status bar (main.png, empty-main.png, deleted.png). The
// Tab order follows the reading order: title bar, pane (filter, tree), the pane's width handle,
// the message while it is shown, the status bar.
Item {
    id: view

    // The window's shape: rounded with a 1 px border while framed, square when maximised
    // (DESIGN.md, "Window"). The title bar, pane and status bar sit on this colour and paint no
    // background of their own, so nothing covers the rounded corners.
    Rectangle {
        id: surface
        objectName: "surface"
        anchors.fill: parent
        color: Theme.win
        radius: Shell.framed ? Theme.windowRadius : 0
    }

    Item {
        id: body
        anchors.fill: parent
        anchors.margins: Shell.framed ? Theme.windowBorder : 0

        TitleBar {
            id: titleBar
            objectName: "titleBar"
            anchors { left: parent.left; right: parent.right; top: parent.top }
        }

        ConnectionPane {
            id: pane
            objectName: "pane"
            anchors { left: parent.left; top: titleBar.bottom; bottom: statusBar.top }
            width: Shell.paneWidth
            visible: Shell.paneVisible
        }

        EmptyState {
            id: content
            objectName: "content"
            anchors {
                left: Shell.paneVisible ? pane.right : parent.left
                right: parent.right
                top: titleBar.bottom
                bottom: statusBar.top
            }
        }

        // After the session area, so its edge line is drawn over it.
        SplitHandle {
            id: paneHandle
            objectName: "paneHandle"
            anchors { top: titleBar.bottom; bottom: statusBar.top }
            x: pane.width - width / 2
            visible: Shell.paneVisible
            reference: pane
            Accessible.name: "Connection pane width"
            Accessible.description: Shell.paneWidthText
            onDragged: (x) => Shell.dragPaneTo(x)
            onStepped: (steps) => Shell.stepPane(steps)
            onToMinimum: Shell.paneToMinimum()
            onToMaximum: Shell.paneToMaximum()
        }

        MessageBar {
            id: message
            objectName: "message"
            anchors { horizontalCenter: content.horizontalCenter; bottom: statusBar.top; bottomMargin: Theme.messageMargin }
            width: Math.min(implicitWidth, content.width - 2 * Theme.space16)
        }

        StatusBar {
            id: statusBar
            objectName: "statusBar"
            anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        }
    }

    // The border goes over everything, so the regions' edges never cover it.
    Rectangle {
        objectName: "windowBorder"
        anchors.fill: parent
        color: Theme.transparent
        radius: surface.radius
        border.width: Shell.framed ? Theme.windowBorder : 0
        border.color: Theme.bstrong
        Accessible.ignored: true
    }

    ResizeEdges {
        objectName: "resizeEdges"
        anchors.fill: parent
        visible: Shell.resizable
    }
}
