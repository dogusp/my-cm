import QtQuick
import MyCm

// The connection pane on the left (DESIGN.md, "Connection pane"). Sources, folders,
// connections and the filter arrive with M2; until then there is nothing in it to list or
// filter, and it says so.
Item {
    id: pane

    Accessible.role: Accessible.Pane
    Accessible.name: "Connections"

    Label {
        anchors { left: parent.left; right: separator.left; top: parent.top }
        anchors { leftMargin: Theme.space12; rightMargin: Theme.space12; topMargin: Theme.space8 }
        height: Theme.rowHeight
        style: Theme.ui
        color: Theme.muted
        text: "No connections yet"
    }

    Separator {
        id: separator
        anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
    }
}
