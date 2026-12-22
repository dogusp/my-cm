import QtQuick
import QtQuick.Templates as T
import MyCm

// A context menu (DESIGN.md `context-menu.png`): `raised` with a `bstrong` edge, items 32 px
// high. Up, Down, Enter and Escape are the Menu template's; it gives the focus back to where
// it was when it closes.
T.Menu {
    id: menu

    implicitWidth: Math.max(Theme.menuWidth, contentItem.implicitWidth + leftPadding + rightPadding)
    implicitHeight: contentItem.implicitHeight + topPadding + bottomPadding
    padding: Theme.menuPadding
    margins: Theme.space8
    overlap: 0
    delegate: MenuItem { }

    contentItem: ListView {
        implicitHeight: contentHeight
        implicitWidth: {
            let widest = 0
            for (let i = 0; i < count; ++i) {
                const item = itemAtIndex(i)
                if (item)
                    widest = Math.max(widest, item.implicitWidth)
            }
            return widest
        }
        model: menu.contentModel
        interactive: false
        clip: true
        currentIndex: menu.currentIndex
    }

    background: Rectangle {
        radius: Theme.menuRadius
        color: Theme.raised
        border.width: Theme.windowBorder
        border.color: Theme.bstrong
    }
}
