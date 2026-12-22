import QtQuick
import MyCm

// The in-window message (DESIGN.md principle 8, `deleted.png`): what just happened, with Undo
// when it can be undone, at the bottom of the session area. The core decides what it says and
// how long it stays; the pointer or the focus in it holds it (view/message.rs).
FocusScope {
    id: bar

    implicitWidth: content.implicitWidth + 2 * Theme.space16
    // A long message wraps (at most Theme.messageLines lines) and the bar grows with it.
    implicitHeight: Math.max(Theme.messageHeight, messageText.height + 2 * Theme.space12)
    visible: Tree.messageShown

    // Hidden, it is not there for screen readers either.
    Accessible.ignored: !visible
    Accessible.role: Accessible.AlertMessage
    Accessible.name: Tree.messageText

    // Held while the pointer is over it or the focus is in it.
    readonly property bool held: hover.hovered || bar.activeFocus
    onHeldChanged: Tree.holdMessage(held)
    onVisibleChanged: if (!visible) Tree.holdMessage(false)

    HoverHandler { id: hover }

    Rectangle {
        anchors.fill: parent
        radius: Theme.messageRadius
        color: Theme.raised
        border.width: Theme.windowBorder
        border.color: Theme.bstrong
    }

    Row {
        id: content
        anchors { left: parent.left; leftMargin: Theme.space16; verticalCenter: parent.verticalCenter }
        spacing: Theme.space8

        Label {
            id: messageText
            objectName: "messageText"
            // The message's own name says it.
            Accessible.ignored: true
            anchors.verticalCenter: parent.verticalCenter
            width: Math.min(implicitWidth, bar.parent ? bar.parent.width / 2 : implicitWidth)
            wrapMode: Text.Wrap
            maximumLineCount: Theme.messageLines
            style: Theme.body
            color: Theme.text
            text: Tree.messageText
        }
        TextButton {
            objectName: "undoButton"
            anchors.verticalCenter: parent.verticalCenter
            visible: Tree.messageUndo
            Accessible.ignored: !bar.visible || !visible
            text: "Undo"
            onClicked: Tree.undo()
        }
        KeyCap {
            anchors.verticalCenter: parent.verticalCenter
            visible: Tree.messageUndo
            text: "Ctrl Z"
        }
        IconButton {
            objectName: "dismissButton"
            anchors.verticalCenter: parent.verticalCenter
            iconPath: Icons.close
            Accessible.ignored: !bar.visible
            text: "Close the message"
            onClicked: Tree.dismissMessage()
        }
    }
}
