import QtQuick
import QtQuick.Templates as T
import MyCm

// A flat button that is a word in the accent colour ("Undo" in the in-window message). Space,
// Enter and Return press it; it takes the focus from the keyboard only, as IconButton does, and
// for the same reason is a Control: it reports presses and owns no state.
T.Control {
    id: control

    property string text
    readonly property bool down: tap.pressed || spaceHeld
    property bool spaceHeld: false

    signal clicked()

    function click() {
        if (control.enabled)
            control.clicked()
    }

    implicitWidth: label.implicitWidth + 2 * Theme.space8
    implicitHeight: Theme.controlHeight
    hoverEnabled: true
    focusPolicy: Qt.TabFocus

    Accessible.role: Accessible.Button
    Accessible.name: text
    Accessible.focusable: true
    Accessible.onPressAction: control.click()

    Keys.onPressed: (event) => {
        if (event.modifiers !== Qt.NoModifier && event.modifiers !== Qt.KeypadModifier)
            return
        if (event.key === Qt.Key_Space) {
            if (!event.isAutoRepeat)
                control.spaceHeld = true
            event.accepted = true
        } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
            control.click()
            event.accepted = true
        }
    }
    Keys.onReleased: (event) => {
        if (event.key === Qt.Key_Space && !event.isAutoRepeat && control.spaceHeld) {
            control.spaceHeld = false
            control.click()
            event.accepted = true
        }
    }
    onActiveFocusChanged: if (!activeFocus) control.spaceHeld = false

    Item {
        anchors.fill: parent
        TapHandler {
            id: tap
            acceptedButtons: Qt.LeftButton
            gesturePolicy: TapHandler.WithinBounds
            onTapped: control.click()
        }
    }

    background: Rectangle {
        radius: Theme.controlRadius
        color: control.down ? Theme.border : control.hovered ? Theme.seli : Theme.transparent
    }

    contentItem: Item {
        Label {
            id: label
            // The button's name says it.
            Accessible.ignored: true
            anchors.centerIn: parent
            text: control.text
            style: Theme.uiStrong
            // Pressed: `text`, since the accent on `border` is under 4.5:1 in light.
            color: !control.enabled ? Theme.faint : control.down ? Theme.text : Theme.accent
        }
    }

    FocusRing {
        objectName: "focusRing"
        visible: control.visualFocus
    }
}
