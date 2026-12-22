import QtQuick
import QtQuick.Templates as T
import MyCm

// A 30×30 button that shows only an icon (DESIGN.md, "Icon buttons"). `text` is its name: the
// accessible name and the tooltip. A click, Space, Enter or Return presses it. It takes the
// focus from the keyboard only, so a click does not move the focus away from where the user
// works.
//
// Built on Control, not AbstractButton: a toggle's on or off state is the core's, and
// AbstractButton would flip its own `checked` on every press and overwrite the accessible
// checked state with it when a screen reader connects. Here `checked` is only ever what the
// owner binds it to.
T.Control {
    id: control

    // Path data from Icons.
    property string iconPath
    // The button's name.
    property string text
    // A button that turns something on or off, and whether that is on now (bound to the core).
    property bool checkable: false
    property bool checked: false

    // Pressed by the pointer or by Space, for the pressed look.
    readonly property bool down: tap.pressed || spaceHeld
    property bool spaceHeld: false

    signal clicked()

    // Presses the button, as a click does.
    function click() {
        if (control.enabled)
            control.clicked()
    }

    implicitWidth: Theme.iconButtonSize
    implicitHeight: Theme.iconButtonSize
    padding: 0
    hoverEnabled: true
    focusPolicy: Qt.TabFocus

    Accessible.role: Accessible.Button
    Accessible.name: text
    Accessible.focusable: true
    Accessible.checkable: checkable
    Accessible.checked: checked
    Accessible.onPressAction: control.click()
    Accessible.onToggleAction: control.click()

    // Space presses on release, as in every toolkit; Enter and Return at once.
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

    // On an item of its own: Control, as an item, takes every press that reaches it and would
    // take the grab from a handler of its own.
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
        color: !control.enabled ? Theme.transparent
             : control.down ? Theme.border
             : control.hovered ? Theme.seli
             : Theme.transparent
    }

    contentItem: Item {
        Icon {
            anchors.centerIn: parent
            path: control.iconPath
            color: !control.enabled ? Theme.faint
                 : (control.hovered || control.down || control.visualFocus) ? Theme.text
                 : Theme.muted
        }
    }

    FocusRing {
        objectName: "focusRing"
        visible: control.visualFocus
    }

    ToolTip {
        text: control.text
        visible: control.enabled && ((control.hovered && !control.down) || control.visualFocus)
    }
}
