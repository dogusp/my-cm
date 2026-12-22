import QtQuick
import QtQuick.Templates as T
import MyCm

// Our tooltip: the name of an icon-only control, below it, after a short delay. Plain text.
T.ToolTip {
    id: tip

    x: parent ? (parent.width - width) / 2 : 0
    y: parent ? parent.height + Theme.space4 : 0
    margins: Theme.space4
    delay: Theme.toolTipDelay
    leftPadding: Theme.space8
    rightPadding: Theme.space8
    topPadding: Theme.space4
    bottomPadding: Theme.space4
    closePolicy: T.Popup.CloseOnEscape | T.Popup.CloseOnPressOutsideParent | T.Popup.CloseOnReleaseOutsideParent

    implicitWidth: implicitContentWidth + leftPadding + rightPadding
    implicitHeight: implicitContentHeight + topPadding + bottomPadding

    contentItem: Label {
        text: tip.text
        style: Theme.small
        color: Theme.text
    }

    background: Rectangle {
        color: Theme.raised
        radius: Theme.controlRadius
        border.width: Theme.windowBorder
        border.color: Theme.bstrong
    }
}
