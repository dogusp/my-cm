import QtQuick
import QtQuick.Templates as T
import MyCm

// The handle between two side-by-side regions (the WAI-ARIA window splitter pattern): drag it,
// or focus it with Tab and use Left and Right (one step), Home and End (the bounds). It only
// reports; the owner of the size decides and moves it.
//
// Known limit: screen readers get the size as text (Accessible.description, "264 pixels
// wide"), not as a value with a minimum and maximum. AT-SPI's Value interface comes from Qt's
// value controls (Slider and the like), which a separator is not; giving it one means a C++
// accessible of our own (QAccessibleValueInterface), which M1 does not have.
T.Control {
    id: handle

    // Where dragged() measures from (the left edge of the region being resized).
    property Item reference

    signal dragged(real x)
    signal stepped(int steps)
    signal toMinimum()
    signal toMaximum()

    implicitWidth: Theme.splitGrip
    focusPolicy: Qt.TabFocus
    hoverEnabled: true

    Accessible.role: Accessible.Separator
    Accessible.focusable: true

    Keys.onPressed: (event) => {
        if (event.modifiers !== Qt.NoModifier && event.modifiers !== Qt.KeypadModifier)
            return
        switch (event.key) {
        case Qt.Key_Left:
            handle.stepped(-1)
            break
        case Qt.Key_Right:
            handle.stepped(1)
            break
        case Qt.Key_Home:
            handle.toMinimum()
            break
        case Qt.Key_End:
            handle.toMaximum()
            break
        default:
            return
        }
        event.accepted = true
    }

    HoverHandler {
        cursorShape: Qt.SplitHCursor
    }

    DragHandler {
        id: drag
        target: null
        yAxis.enabled: false
        cursorShape: Qt.SplitHCursor
        onCentroidChanged: {
            if (active && handle.reference)
                handle.dragged(handle.mapToItem(handle.reference, centroid.position.x, 0).x)
        }
    }

    // Where the edge is while it is being moved or has the keyboard focus.
    Rectangle {
        anchors.horizontalCenter: parent.horizontalCenter
        height: parent.height
        width: Theme.focusRing
        color: drag.active || handle.visualFocus ? Theme.accent : Theme.bstrong
        visible: drag.active || handle.visualFocus || handle.hovered
    }
}
