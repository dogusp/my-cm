pragma ComponentBehavior: Bound
import QtQuick
import MyCm

// One row of the connection tree (DESIGN.md `main.png`, "Tree row": 28 px, 16 px per level,
// the 32 px protocol badge). Everything it shows comes from the core's row (bridge/tree.rs); it
// draws it and reports clicks. Names are plain text, as they may come from a shared source.
//
// The root is our TreeRowItem (cpp/treerow.h), which gives screen readers the row's level.
TreeRowItem {
    id: row

    // The list it is in, for the keyboard focus and the context menu.
    readonly property ListView list: ListView.view
    required property int index
    required property string name
    required property int kind
    required property int indent
    // The level in the tree, from 1; TreeRowItem's own `level` carries it to screen readers.
    required property int treeLevel
    required property string badge
    required property bool expandable
    required property bool expanded
    required property string detail
    required property bool warning
    required property bool locked
    required property string description
    required property int mark
    required property string markName
    required property bool selected
    required property bool renaming
    required property bool menuTarget

    // view::tree::RowKind codes.
    readonly property bool isSection: kind === 0
    readonly property bool isFolder: kind === 1
    readonly property bool isConnection: kind === 2
    readonly property bool isPlaceholder: kind === 3
    // A section after another has room above it.
    readonly property int gap: isSection && index > 0 ? Theme.space8 : 0
    readonly property bool listFocused: list.activeFocus
    // Where the leading column (chevron) starts, and the icon or badge after it.
    readonly property int lead: Theme.space6 + Theme.space6 + indent * Theme.indent
    readonly property int column: lead + Theme.iconSize + Theme.space6

    // Asks the list to open the context menu for this row at (x, y) in the row.
    signal menuAsked(real x, real y)

    // Rename: the field calls these; saving or cancelling removes the field at once, so the
    // focus is moved here, by the row, which stays.
    property bool leavingRename: false
    function saveRename(text) {
        leavingRename = true
        const saved = Tree.finishRename(text)
        if (saved)
            list.forceActiveFocus(Qt.OtherFocusReason)
        leavingRename = false
    }
    function cancelRename() {
        leavingRename = true
        Tree.cancelRename()
        list.forceActiveFocus(Qt.OtherFocusReason)
        leavingRename = false
    }
    // The focus left the field some other way (a click elsewhere): the core decides what
    // happens to what is in it.
    function renameLeft(text) {
        if (leavingRename || !renaming)
            return
        leavingRename = true
        Tree.renameLeft(text)
        leavingRename = false
    }

    width: list.width
    height: Theme.rowHeight + gap
    level: treeLevel

    // A delegate the list keeps for reuse stays in the scene, visible, where it last was (Qt
    // only stops drawing it); it is hidden here, so screen readers and clicks skip it.
    property bool pooled: false
    ListView.onPooled: pooled = true
    ListView.onReused: pooled = false
    visible: !pooled
    Accessible.ignored: !visible
    Accessible.role: isPlaceholder ? Accessible.StaticText : Accessible.TreeItem
    Accessible.name: name
    Accessible.description: description
    Accessible.expandable: expandable
    Accessible.expanded: expanded
    Accessible.selectable: !isPlaceholder
    Accessible.selected: selected
    Accessible.focusable: !isPlaceholder
    Accessible.focused: selected && listFocused
    Accessible.onPressAction: Tree.select(row.index)
    Accessible.onToggleAction: Tree.toggle(row.index)

    // The row's own area, below the gap.
    Item {
        id: body
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        height: Theme.rowHeight

        // Selection: an accent bar on the leading edge and an accent background (DESIGN.md,
        // principle 3); `seli` while the list does not have the focus. The bar is a rounded
        // accent shape whose right part lies under the background's square left corners, so
        // only its 3 px and its rounded left corners show.
        Rectangle {
            id: bar
            objectName: "selectionBar"
            anchors { left: parent.left; leftMargin: Theme.space6; top: parent.top; bottom: parent.bottom }
            width: Theme.selectionBar + Theme.controlRadius
            radius: Theme.controlRadius
            color: Theme.accent
            visible: row.selected
        }
        Rectangle {
            objectName: "background"
            anchors { fill: parent; leftMargin: Theme.space6 + (row.selected ? Theme.selectionBar : 0); rightMargin: Theme.space6 }
            topLeftRadius: row.selected ? 0 : Theme.controlRadius
            bottomLeftRadius: row.selected ? 0 : Theme.controlRadius
            topRightRadius: Theme.controlRadius
            bottomRightRadius: Theme.controlRadius
            color: row.selected ? (row.listFocused ? Theme.sel : Theme.seli)
                 : hover.hovered && !row.isPlaceholder ? Theme.seli
                 : Theme.transparent
        }
        // The context menu's row, while the menu is open.
        Rectangle {
            objectName: "menuOutline"
            anchors { fill: parent; leftMargin: Theme.space6; rightMargin: Theme.space6 }
            radius: Theme.controlRadius
            color: Theme.transparent
            border.width: Theme.outline
            border.color: Theme.accent
            visible: row.menuTarget
        }
        // The keyboard focus is on this row.
        FocusRing {
            objectName: "focusRing"
            anchors { fill: parent; leftMargin: Theme.space6; rightMargin: Theme.space6 }
            visible: row.selected && row.listFocused && row.list.keyboardFocus
        }

        // The row's name, description and states say everything its parts show, so the parts
        // are not separate objects for screen readers.

        // Section: the source's name, and its kind or state on the right.
        Label {
            Accessible.ignored: true
            visible: row.isSection
            anchors { left: parent.left; leftMargin: Theme.space6 + Theme.space8; verticalCenter: parent.verticalCenter }
            anchors.right: sectionDetail.left
            anchors.rightMargin: Theme.space8
            text: row.name
            style: Theme.ui
            color: row.selected ? Theme.text : Theme.soft
        }
        Row {
            id: sectionDetail
            visible: row.isSection
            anchors { right: parent.right; rightMargin: Theme.space6 + Theme.space8; verticalCenter: parent.verticalCenter }
            spacing: Theme.space4
            Icon {
                Accessible.ignored: true
                anchors.verticalCenter: parent.verticalCenter
                visible: row.locked
                path: Icons.lock
                size: Theme.iconSize
                color: row.selected ? Theme.text : row.warning ? Theme.warn : Theme.muted
            }
            Label {
                Accessible.ignored: true
                anchors.verticalCenter: parent.verticalCenter
                text: row.detail
                style: Theme.ui
                color: row.selected ? Theme.text : row.warning ? Theme.warn : Theme.muted
            }
        }

        // Folder: chevron, folder icon, name. The chevron takes clicks on the whole lead area,
        // from the gap before it to the folder icon, and the row's full height (WCAG 2.5.8:
        // at least 24 px each way).
        Item {
            id: chevronArea
            objectName: "chevronArea"
            visible: row.isFolder && row.expandable
            x: row.lead - Theme.space6
            width: row.column - x
            height: parent.height
            Icon {
                Accessible.ignored: true
                x: row.lead - chevronArea.x
                anchors.verticalCenter: parent.verticalCenter
                path: Icons.chevron
                rotation: row.expanded ? 90 : 0
                color: row.selected ? Theme.text : Theme.muted
            }
            TapHandler {
                acceptedButtons: Qt.LeftButton
                onTapped: {
                    row.list.focusByPointer()
                    Tree.toggle(row.index)
                }
            }
        }
        Icon {
            Accessible.ignored: true
            visible: row.isFolder
            x: row.column
            anchors.verticalCenter: parent.verticalCenter
            path: Icons.folder
            color: row.selected ? Theme.text : Theme.muted
        }

        // Connection: badge, name, session mark.
        Badge {
            visible: row.isConnection
            x: row.column
            anchors.verticalCenter: parent.verticalCenter
            text: row.badge
        }

        Label {
            id: nameLabel
            Accessible.ignored: true
            visible: (row.isFolder || row.isConnection || row.isPlaceholder) && !row.renaming
            x: row.isConnection ? row.column + Theme.badgeWidth + Theme.space6
             : row.isFolder ? row.column + Theme.iconSize + Theme.space6
             : row.column
            anchors.verticalCenter: parent.verticalCenter
            width: parent.width - x - Theme.space6 - Theme.space8 - (mark.visible ? Theme.markSize + Theme.space8 : 0)
            text: row.name
            style: row.mark !== 0 ? Theme.uiStrong : Theme.ui
            color: row.isPlaceholder ? Theme.muted : Theme.text
        }

        StatusMark {
            id: mark
            Accessible.ignored: true
            anchors { right: parent.right; rightMargin: Theme.space6 + Theme.space8; verticalCenter: parent.verticalCenter }
            mark: row.isConnection ? row.mark : 0
            name: row.markName
        }

        // F2: the name becomes a field. Enter saves, Escape leaves it; leaving the field saves
        // what is in it, as file managers do.
        Loader {
            active: row.renaming
            x: nameLabel.x - Theme.space4
            anchors.verticalCenter: parent.verticalCenter
            width: parent.width - x - Theme.space6
            height: Theme.rowHeight - Theme.space4
            sourceComponent: TextField {
                id: field
                objectName: "renameField"
                name: "Name"
                text: row.name
                leftPadding: Theme.space4
                rightPadding: Theme.space4
                Component.onCompleted: {
                    forceActiveFocus(Qt.OtherFocusReason)
                    selectAll()
                }
                // The row does the rest: saving or cancelling removes this field.
                Keys.onReturnPressed: (event) => { event.accepted = true; row.saveRename(field.text) }
                Keys.onEnterPressed: (event) => { event.accepted = true; row.saveRename(field.text) }
                Keys.onEscapePressed: (event) => { event.accepted = true; row.cancelRename() }
                onActiveFocusChanged: if (!activeFocus) row.renameLeft(field.text)
            }
        }

        HoverHandler { id: hover }
        TapHandler {
            acceptedButtons: Qt.LeftButton
            enabled: !row.isPlaceholder && !row.renaming
            onTapped: {
                row.list.focusByPointer()
                Tree.select(row.index)
            }
            onDoubleTapped: Tree.activate(row.index)
        }
        TapHandler {
            acceptedButtons: Qt.RightButton
            enabled: !row.isPlaceholder && !row.renaming
            onTapped: (point) => row.menuAsked(point.position.x, point.position.y)
        }
    }
}
