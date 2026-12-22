pragma ComponentBehavior: Bound
import QtQuick
import MyCm

// Resizing from the window's edges and corners, handed to the window system
// (startSystemResize), on Wayland and X11 alike. Only while the window is framed.
Item {
    id: resizer

    component Edge: MouseArea {
        required property int sides
        acceptedButtons: Qt.LeftButton
        hoverEnabled: true
        onPressed: resizer.Window.window.startSystemResize(sides)
    }

    Edge { sides: Qt.TopEdge; cursorShape: Qt.SizeVerCursor
        anchors { left: parent.left; right: parent.right; top: parent.top; leftMargin: Theme.resizeCorner; rightMargin: Theme.resizeCorner }
        height: Theme.resizeGrip }
    Edge { sides: Qt.BottomEdge; cursorShape: Qt.SizeVerCursor
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom; leftMargin: Theme.resizeCorner; rightMargin: Theme.resizeCorner }
        height: Theme.resizeGrip }
    Edge { sides: Qt.LeftEdge; cursorShape: Qt.SizeHorCursor
        anchors { left: parent.left; top: parent.top; bottom: parent.bottom; topMargin: Theme.resizeCorner; bottomMargin: Theme.resizeCorner }
        width: Theme.resizeGrip }
    Edge { sides: Qt.RightEdge; cursorShape: Qt.SizeHorCursor
        anchors { right: parent.right; top: parent.top; bottom: parent.bottom; topMargin: Theme.resizeCorner; bottomMargin: Theme.resizeCorner }
        width: Theme.resizeGrip }
    Edge { sides: Qt.TopEdge | Qt.LeftEdge; cursorShape: Qt.SizeFDiagCursor
        anchors { left: parent.left; top: parent.top }
        width: Theme.resizeCorner; height: Theme.resizeCorner }
    Edge { sides: Qt.TopEdge | Qt.RightEdge; cursorShape: Qt.SizeBDiagCursor
        anchors { right: parent.right; top: parent.top }
        width: Theme.resizeCorner; height: Theme.resizeCorner }
    Edge { sides: Qt.BottomEdge | Qt.LeftEdge; cursorShape: Qt.SizeBDiagCursor
        anchors { left: parent.left; bottom: parent.bottom }
        width: Theme.resizeCorner; height: Theme.resizeCorner }
    Edge { sides: Qt.BottomEdge | Qt.RightEdge; cursorShape: Qt.SizeFDiagCursor
        anchors { right: parent.right; bottom: parent.bottom }
        width: Theme.resizeCorner; height: Theme.resizeCorner }
}
