import QtQuick
import QtQuick.Shapes
import MyCm

// A session's state by shape, never by colour alone (DESIGN.md, principle 2): a filled circle
// when connected, a ring while connecting, a triangle when lost or failed. `mark` is the core's
// code (view::tree::Mark: 0 none, 1 connected, 2 connecting, 3 lost, 4 failed) and `name` its
// words, which screen readers get.
Item {
    id: status

    property int mark: 0
    property string name

    implicitWidth: Theme.markSize
    implicitHeight: Theme.markSize
    visible: mark !== 0

    // Where it is drawn alone; a tree row says the state in its description instead.
    Accessible.ignored: !visible
    Accessible.role: Accessible.Graphic
    Accessible.name: name

    readonly property color tint: mark === 1 ? Theme.pos
                                : mark === 2 ? Theme.accent
                                : mark === 3 ? Theme.warn
                                : Theme.neg

    // Connected: a filled circle.
    Rectangle {
        objectName: "circle"
        Accessible.ignored: true
        anchors.fill: parent
        visible: status.mark === 1
        radius: width / 2
        color: status.tint
    }
    // Connecting: a ring.
    Rectangle {
        objectName: "ring"
        Accessible.ignored: true
        anchors.fill: parent
        visible: status.mark === 2
        radius: width / 2
        color: Theme.transparent
        border.width: Theme.focusRing
        border.color: status.tint
    }
    // Lost or failed: a triangle.
    Shape {
        objectName: "triangle"
        Accessible.ignored: true
        anchors.fill: parent
        visible: status.mark === 3 || status.mark === 4
        preferredRendererType: Shape.CurveRenderer
        ShapePath {
            strokeWidth: 0
            strokeColor: Theme.transparent
            fillColor: status.tint
            startX: status.width / 2; startY: 0
            PathLine { x: status.width; y: status.height }
            PathLine { x: 0; y: status.height }
            PathLine { x: status.width / 2; y: 0 }
        }
    }
}
