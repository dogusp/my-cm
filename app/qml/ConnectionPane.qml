pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T
import MyCm

// The connection pane on the left (DESIGN.md `main.png`, `context-menu.png`, `empty-main.png`):
// the filter, then the tree of sources, folders and connections. The tree is the core's
// (bridge/tree.rs, view/tree.rs): this draws its rows and hands it every key and click.
//
// Tab order: the filter, then the tree (one stop; the arrows move inside it).
FocusScope {
    id: pane

    Accessible.role: Accessible.Pane
    Accessible.name: "Connections"

    TextField {
        id: filter
        objectName: "filter"
        anchors { left: parent.left; right: separator.left; top: parent.top }
        anchors { leftMargin: Theme.space8; rightMargin: Theme.space8; topMargin: Theme.space8 }
        iconPath: Icons.filter
        placeholderText: "Filter connections"
        name: "Filter connections"
        activeFocusOnTab: true
        // Typing, pasting, an input method and assistive technology all change the text.
        onTextChanged: if (text !== Tree.filterText) Tree.setFilter(text)

        // Down, Enter and Escape (with nothing typed) go to the tree; Escape clears first.
        Keys.onPressed: (event) => {
            if (event.modifiers !== Qt.NoModifier && event.modifiers !== Qt.KeypadModifier)
                return
            if (event.key === Qt.Key_Down || event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                tree.forceActiveFocus(Qt.TabFocusReason)
                event.accepted = true
            } else if (event.key === Qt.Key_Escape) {
                if (filter.text !== "")
                    Tree.setFilter("")
                else
                    tree.forceActiveFocus(Qt.TabFocusReason)
                event.accepted = true
            }
        }

        // The core holds the filter; the field shows it when the core changes it.
        Connections {
            target: Tree
            function onFilterTextChanged() {
                if (filter.text !== Tree.filterText)
                    filter.text = Tree.filterText
            }
        }
    }

    ListView {
        id: tree
        objectName: "tree"
        anchors { left: parent.left; right: separator.left; top: filter.bottom; bottom: parent.bottom }
        anchors.topMargin: Theme.space4
        clip: true
        model: Tree
        // The current row is the core's (Tree.currentRow); the list only scrolls to it. The
        // list's own current item stays unset: it would keep row 0's delegate alive, out of
        // view, where screen readers would find it.
        currentIndex: -1
        highlightFollowsCurrentItem: false
        keyNavigationEnabled: false
        boundsBehavior: Flickable.StopAtBounds
        activeFocusOnTab: true
        reuseItems: true

        // Whether the focus came from the keyboard, for the focus ring (a click selects and
        // shows the selection, without a ring). Item has no focus reason, so a click says so
        // before it takes the focus.
        property bool keyboardFocus: false
        property bool pointerFocus: false
        function focusByPointer() {
            pointerFocus = true
            forceActiveFocus(Qt.MouseFocusReason)
            pointerFocus = false
        }
        // How many rows the list shows, for Page Up and Page Down.
        readonly property int page: Math.max(1, Math.floor(height / Theme.rowHeight))

        Accessible.role: Accessible.Tree
        Accessible.name: "Connection tree"
        Accessible.focusable: true
        // Screen readers get the rows in the order they are shown, without the delegates kept
        // for reuse (cpp/qtprivate.cpp, AccessibleTreeList).
        readonly property bool accessibleRowsInOrder: true

        delegate: TreeRow {
            id: delegateRow
            onMenuAsked: (x, y) => {
                if (Tree.openMenu(delegateRow.index)) {
                    if (!pane.openMenu(delegateRow, x, y))
                        Tree.closeMenu()
                }
            }
        }

        T.ScrollBar.vertical: ScrollBar { Accessible.name: "Connection tree" }

        onActiveFocusChanged: {
            if (activeFocus) {
                keyboardFocus = !pointerFocus
                Tree.focusEntered()
            }
        }
        Keys.onPressed: (event) => {
            if (Tree.key(event.key, event.modifiers, event.text, event.isAutoRepeat, tree.page)) {
                tree.keyboardFocus = true
                event.accepted = true
            }
        }

        TapHandler {
            // A click on the empty part of the list gives it the focus, as a click on a row does.
            acceptedButtons: Qt.LeftButton
            onTapped: tree.focusByPointer()
        }
    }

    Connections {
        target: Tree
        function onFilterRequested() { filter.forceActiveFocus(Qt.ShortcutFocusReason) }
        function onCurrentRowChanged() {
            if (Tree.currentRow >= 0)
                tree.positionViewAtIndex(Tree.currentRow, ListView.Contain)
        }
        function onMenuRequested() {
            // The current row may be scrolled out of view: bring it in, so it has a delegate.
            tree.positionViewAtIndex(Tree.currentRow, ListView.Contain)
            tree.forceLayout()
            const item = tree.itemAtIndex(Tree.currentRow)
            if (!item || !pane.openMenu(item, Theme.space32, item.height))
                Tree.closeMenu()
        }
    }

    // Opens the menu of the row's kind at (x, y) in `item`; returns whether it opened.
    function openMenu(item, x, y) {
        const menu = Tree.menuKind === 2 ? connectionMenu : Tree.menuKind === 1 ? folderMenu : null
        if (!menu)
            return false
        menu.popup(item, x, y)
        return true
    }

    // Rename from a menu starts once the menu has closed: closing gives the focus back to the
    // list, which would take it from the field at once.
    property bool renameAfterMenu: false
    function menuClosed() {
        if (renameAfterMenu) {
            renameAfterMenu = false
            Tree.beginRename()
        }
        Tree.closeMenu()
    }

    // The connection menu (context-menu.png). What each item allows is the core's; items whose
    // feature is not built yet are shown, unavailable.
    Menu {
        id: connectionMenu
        objectName: "connectionMenu"
        onClosed: pane.menuClosed()

        MenuItem { text: "Open"; shortcut: "Enter"; enabled: Tree.canOpen }
        MenuItem { text: "Open beside"; shortcut: "Ctrl Shift D"; enabled: Tree.canOpen }
        MenuItem { text: "Connect as someone else\u2026"; enabled: Tree.canOpen }
        MenuSeparator { }
        MenuItem { text: "Edit\u2026"; shortcut: "Alt Enter"; enabled: Tree.canEdit }
        MenuItem { objectName: "duplicateItem"; text: "Duplicate"; shortcut: "Ctrl D"; enabled: Tree.canDuplicate; onTriggered: Tree.duplicateCurrent() }
        MenuItem { objectName: "renameItem"; text: "Rename"; shortcut: "F2"; enabled: Tree.canRename; onTriggered: pane.renameAfterMenu = true }
        MenuItem { objectName: "copyAddressItem"; text: "Copy the address"; enabled: Tree.canCopyAddress; onTriggered: Tree.copyAddress() }
        MenuItem { text: "Move to\u2026"; enabled: Tree.canMove }
        MenuItem { text: "Copy to another source\u2026"; enabled: Tree.canMove }
        MenuSeparator { }
        MenuItem { objectName: "deleteItem"; text: "Delete"; shortcut: "Delete"; destructive: true; enabled: Tree.canDelete; onTriggered: Tree.deleteCurrent() }
    }

    // A folder's menu (not drawn; the folder actions that exist, as the connection menu shows
    // them).
    Menu {
        id: folderMenu
        objectName: "folderMenu"
        onClosed: pane.menuClosed()

        MenuItem { objectName: "renameFolderItem"; text: "Rename"; shortcut: "F2"; enabled: Tree.canRename; onTriggered: pane.renameAfterMenu = true }
        MenuSeparator { }
        MenuItem { objectName: "deleteFolderItem"; text: "Delete"; shortcut: "Delete"; destructive: true; enabled: Tree.canDelete; onTriggered: Tree.deleteCurrent() }
    }

    Separator {
        id: separator
        anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
    }
}
