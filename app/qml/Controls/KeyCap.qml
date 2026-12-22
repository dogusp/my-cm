import QtQuick
import MyCm

// The keys of a shortcut, as on a key cap ("Ctrl Z"): DESIGN.md `key` type. Decorative next to
// the control it belongs to, which names the shortcut itself.
Rectangle {
    property alias text: label.text

    implicitWidth: label.implicitWidth + 2 * Theme.keyCapPadding
    implicitHeight: Theme.keyCapHeight
    radius: Theme.keyCapRadius
    color: Theme.transparent
    border.width: Theme.inputEdge
    border.color: Theme.bstrong
    Accessible.ignored: true

    Label {
        id: label
        Accessible.ignored: true
        anchors.centerIn: parent
        style: Theme.key
        color: Theme.muted
    }
}
