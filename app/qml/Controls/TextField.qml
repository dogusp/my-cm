import QtQuick
import QtQuick.Templates as T
import MyCm

// A one-line text field (DESIGN.md, "Buttons and inputs": 30 px, radius 6, padding 12). Plain
// text only: a TextInput never reads markup. Its edge is drawn in `faint`, which keeps 3:1
// against the pane in light and dark (DESIGN.md, "Inputs"); the focus ring replaces it while
// it has the focus. `iconPath` puts an icon before the text (the filter's funnel).
T.TextField {
    id: field

    property string iconPath
    // The field's name, for screen readers (the placeholder is not a name).
    property string name

    implicitWidth: Theme.paneWidth
    implicitHeight: Theme.controlHeight
    leftPadding: iconPath ? Theme.controlPadding + Theme.iconSize + Theme.space8 : Theme.controlPadding
    rightPadding: Theme.controlPadding
    verticalAlignment: TextInput.AlignVCenter

    font.family: Theme.ui.family
    font.weight: Theme.ui.weight
    font.pixelSize: Theme.ui.size
    color: Theme.text
    placeholderTextColor: Theme.muted
    selectionColor: Theme.sel
    selectedTextColor: Theme.text
    selectByMouse: true

    Accessible.role: Accessible.EditableText
    Accessible.name: name
    Accessible.description: placeholderText

    background: Rectangle {
        radius: Theme.controlRadius
        color: Theme.pane
        border.width: field.activeFocus ? 0 : Theme.inputEdge
        border.color: Theme.faint
    }

    // The placeholder, while nothing is typed (the template draws none).
    Label {
        objectName: "placeholder"
        Accessible.ignored: true
        x: field.leftPadding
        anchors.verticalCenter: parent.verticalCenter
        width: field.width - field.leftPadding - field.rightPadding
        visible: field.length === 0 && field.preeditText === ""
        text: field.placeholderText
        style: Theme.ui
        color: field.placeholderTextColor
    }

    Icon {
        visible: field.iconPath !== ""
        anchors { left: parent.left; leftMargin: Theme.controlPadding; verticalCenter: parent.verticalCenter }
        path: field.iconPath
        color: Theme.muted
    }

    // A text field shows where typing goes whatever moved the focus there.
    FocusRing {
        objectName: "focusRing"
        visible: field.activeFocus
    }
}
