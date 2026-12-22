import QtQuick
import QtQuick.Templates as T
import MyCm

// One item of our Menu: its name on the left, its keys on the right (`shortcut`, shown only;
// the keys themselves are read where the shortcut applies). A destructive item (Delete) is
// `neg`; on the highlighted row it is `text`, since `neg` on `sel` is under 4.5:1 in dark, and
// the word says what it does anyway (DESIGN.md, "Menus").
T.MenuItem {
    id: item

    property string shortcut
    property bool destructive: false

    implicitWidth: Theme.space12 + label.implicitWidth + Theme.space32 + keys.implicitWidth + Theme.space12
    implicitHeight: Theme.menuItemHeight
    padding: 0

    Accessible.role: Accessible.MenuItem
    Accessible.name: text
    Accessible.description: shortcut

    contentItem: Item {
        Label {
            id: label
            anchors { left: parent.left; leftMargin: Theme.space12; verticalCenter: parent.verticalCenter }
            anchors.right: keys.left
            anchors.rightMargin: Theme.space16
            text: item.text
            style: Theme.ui
            color: !item.enabled ? Theme.faint
                 : item.destructive && !item.highlighted ? Theme.neg
                 : Theme.text
        }
        Label {
            id: keys
            anchors { right: parent.right; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
            text: item.shortcut
            style: Theme.small
            color: !item.enabled ? Theme.faint : item.highlighted ? Theme.soft : Theme.muted
        }
    }

    background: Rectangle {
        radius: Theme.controlRadius
        color: item.highlighted && item.enabled ? Theme.sel : Theme.transparent
    }
}
