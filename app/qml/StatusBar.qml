import QtQuick
import MyCm

// The status bar (DESIGN.md, "Status bar: 28 px"). It shows only what is true now: the
// session count. The vault, HashiCorp Vault and source states come with those features (M2).
Item {
    id: bar

    implicitHeight: Theme.statusBarHeight

    Accessible.role: Accessible.StatusBar
    Accessible.name: "Status"

    Separator {
        id: separator
        anchors { left: parent.left; right: parent.right; top: parent.top }
    }

    Label {
        objectName: "sessionsLabel"
        anchors { right: parent.right; rightMargin: Theme.space12 }
        anchors { top: separator.bottom; bottom: parent.bottom }
        style: Theme.small
        color: Theme.muted
        text: Shell.sessionsLabel
    }
}
