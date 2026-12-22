import QtQuick
import QtQuick.Templates as T
import MyCm

// A line between groups of a Menu.
T.MenuSeparator {
    implicitWidth: Theme.menuWidth
    implicitHeight: Theme.windowBorder + 2 * Theme.space4
    padding: 0
    verticalPadding: Theme.space4
    contentItem: Rectangle {
        implicitHeight: Theme.windowBorder
        color: Theme.border
    }
}
