import QtQuick
import MyCm

// A 1 px line between regions, in `border` (DESIGN.md, "Colour"). Set its width or height.
Rectangle {
    implicitWidth: Theme.windowBorder
    implicitHeight: Theme.windowBorder
    color: Theme.border
    Accessible.ignored: true
}
