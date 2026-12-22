import QtQuick
import MyCm

// The session area with nothing open (empty-main.png). Its Import and New connection buttons
// and the quick-connect hint come with those features (the import screen, the editor, M3);
// until then it states what is: no connection at all, or none open (DESIGN.md, "Words").
Rectangle {
    id: area

    // As drawn in empty-main.png: the empty session area is the `border` token's colour.
    color: Theme.border

    Accessible.role: Accessible.Pane
    Accessible.name: "Sessions"

    Column {
        anchors.centerIn: parent
        spacing: Theme.space16

        Rectangle {
            anchors.horizontalCenter: parent.horizontalCenter
            width: Theme.emptyTile
            height: Theme.emptyTile
            radius: Theme.dialogRadius
            color: Theme.seli
            Accessible.ignored: true

            Icon {
                anchors.centerIn: parent
                path: Icons.terminal
                size: Theme.iconLarge
                color: Theme.soft
            }
        }

        Label {
            objectName: "emptyTitle"
            anchors.horizontalCenter: parent.horizontalCenter
            style: Theme.titleL
            color: Theme.text
            text: Tree.hasConnections ? "No session open" : "No connections yet"
        }
    }
}
