import QtQuick
import QtQuick.Shapes
import MyCmSpike

// Connection status by shape, never colour alone: filled circle connected, ring connecting,
// triangle lost or failed. 0 draws nothing (folders, idle connections).
Item {
    id: root
    property int status: 0
    readonly property color colour: status === 1 ? Theme.pos : (status === 2 ? Theme.accent : Theme.warn)
    implicitWidth: Theme.mark
    implicitHeight: Theme.mark
    Accessible.ignored: true

    Rectangle {
        anchors.fill: parent
        visible: root.status === 1 || root.status === 2
        radius: width / 2
        color: root.status === 1 ? root.colour : Theme.transparent
        border.width: root.status === 2 ? Theme.markRing : 0
        border.color: root.colour
    }

    // Drawn as geometry (the bundled fonts have no geometric-shape glyphs, and system fonts
    // are not used).
    Shape {
        anchors.fill: parent
        visible: root.status === 3
        ShapePath {
            strokeWidth: 0
            strokeColor: Theme.transparent
            fillColor: root.colour
            startX: root.width / 2; startY: 0
            PathLine { x: root.width; y: root.height }
            PathLine { x: 0; y: root.height }
            PathLine { x: root.width / 2; y: 0 }
        }
    }
}
