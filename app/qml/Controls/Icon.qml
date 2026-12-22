import QtQuick
import QtQuick.Shapes
import MyCm

// One icon of Icons, stroked in a colour from Theme. Decorative: the control it sits in
// carries the accessible name.
Shape {
    id: icon

    // Path data from Icons (16×16 grid).
    property string path
    property color color: Theme.muted
    // Drawn size; the stroke grows with it so a large icon keeps the set's weight.
    property int size: Theme.iconSize

    implicitWidth: size
    implicitHeight: size
    preferredRendererType: Shape.CurveRenderer
    Accessible.ignored: true

    ShapePath {
        strokeColor: icon.color
        strokeWidth: Theme.iconStroke * icon.size / Theme.iconSize
        fillColor: Theme.transparent
        capStyle: ShapePath.RoundCap
        joinStyle: ShapePath.RoundJoin
        scale: Qt.size(icon.size / Theme.iconSize, icon.size / Theme.iconSize)
        PathSvg { path: icon.path }
    }
}
