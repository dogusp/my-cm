import QtQuick
import MyCm

// A connection's protocol ("SSH", "RDP", "VNC"): DESIGN.md `badge` type on `seli`, 32 px wide.
// Decorative: the row it is in says the protocol in its description.
Rectangle {
    id: badge

    property alias text: label.text

    implicitWidth: Theme.badgeWidth
    implicitHeight: Theme.badgeHeight
    radius: Theme.badgeRadius
    color: Theme.seli
    Accessible.ignored: true

    Label {
        id: label
        Accessible.ignored: true
        anchors.centerIn: parent
        style: Theme.badge
        color: Theme.soft
    }
}
