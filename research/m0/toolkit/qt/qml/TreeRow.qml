import QtQuick
import QtQuick.Shapes
import MyCmSpike

// One row of the connection tree. Plain text only: names may come from a shared source.
TreeRowItem {
    id: row

    required property TreeView treeView
    required property bool isTreeNode
    required property bool expanded
    required property bool hasChildren
    required property int depth
    required property int row
    required property int column
    required property bool current
    required property bool selected
    required property string display
    required property int status
    required property string statusText

    implicitWidth: treeView.width
    implicitHeight: Theme.rowHeight
    level: depth + 1

    Accessible.role: Accessible.TreeItem
    Accessible.name: display
    Accessible.description: statusText
    Accessible.expandable: hasChildren
    Accessible.expanded: expanded
    Accessible.selectable: true
    Accessible.selected: current
    Accessible.focusable: true
    Accessible.focused: current && treeView.activeFocus
    Accessible.onPressAction: toggle()
    Accessible.onToggleAction: toggle()

    function toggle() {
        treeView.selectionModel.setCurrentIndex(treeView.index(row, column), 0x0002 /* SelectCurrent */)
        if (hasChildren)
            treeView.toggleExpanded(row)
    }

    Rectangle {
        anchors.fill: parent
        color: row.current ? Theme.sel : (hover.hovered ? Theme.seli : Theme.transparent)
    }
    // Selection is a background plus a 3 px bar, not colour alone.
    Rectangle {
        visible: row.current
        width: Theme.selectionBar
        height: parent.height
        color: Theme.accent
    }

    HoverHandler { id: hover }
    TapHandler {
        onTapped: {
            row.treeView.forceActiveFocus()
            row.toggle()
        }
    }

    // Expand chevron, drawn as geometry: pointing right when collapsed, down when expanded.
    Shape {
        id: arrow
        x: Theme.space8 + row.depth * Theme.indent
        anchors.verticalCenter: parent.verticalCenter
        width: Theme.chevron
        height: Theme.chevron
        visible: row.hasChildren
        rotation: row.expanded ? 90 : 0
        ShapePath {
            strokeWidth: 0
            strokeColor: "transparent"
            fillColor: Theme.muted
            // A right-pointing triangle inside the chevron's box.
            startX: arrow.width * 0.2; startY: 0
            PathLine { x: arrow.width * 0.9; y: arrow.height / 2 }
            PathLine { x: arrow.width * 0.2; y: arrow.height }
            PathLine { x: arrow.width * 0.2; y: 0 }
        }
    }
    StatusMark {
        id: mark
        x: arrow.x + Theme.indent
        anchors.verticalCenter: parent.verticalCenter
        status: row.status
    }
    Text {
        x: mark.x + Theme.indent
        anchors.verticalCenter: parent.verticalCenter
        width: row.width - x - Theme.space8
        elide: Text.ElideRight
        text: row.display
        textFormat: Text.PlainText
        color: Theme.text
        font.family: Theme.fontUi
        font.pixelSize: Theme.sizeUi
        font.weight: row.hasChildren ? Theme.weightStrong : Font.Normal
    }
}
