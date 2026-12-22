import QtQuick
import QtTest
import MyCm

// The connection pane against real sources (TestLibrary: temporary folders read and watched by
// the library, as in the program): sections, live changes by another writer, the keyboard, the
// filter, the context menu, rename, duplicate, delete with Undo, and what screen readers get.
// Every connection is synthetic (example.org names, 192.0.2.x addresses).
Item {
    id: root
    width: 900
    height: 700

    Component {
        id: paneComponent
        Item {
            anchors.fill: parent
            property alias pane: pane
            property alias message: message
            ConnectionPane {
                id: pane
                anchors { left: parent.left; top: parent.top; bottom: parent.bottom }
                width: Theme.paneWidth
            }
            MessageBar {
                id: message
                anchors { horizontalCenter: parent.horizontalCenter; bottom: parent.bottom; bottomMargin: Theme.messageMargin }
            }
        }
    }

    TestCase {
        name: "Tree"
        when: windowShown

        // Source indexes in TestLibrary.
        readonly property int mine: 0
        readonly property int team: 1

        property var view: null
        property var tree: null

        function init() {
            Tree.setFilter("")
            Tree.dismissMessage()
            verify(TestLibrary.reset(), "fresh sources")
            view = createTemporaryObject(paneComponent, root)
            tree = findChild(view.pane, "tree")
            verify(tree)
            // The three sections are read: two empty, one offline.
            tryVerify(() => names().join("|") === "My connections|No connections yet|Team|No connections yet|Customer A|The folder is not there.", 10000,
                      "the sources are read: " + names().join("|"))
        }

        // The list applies the model's changes when it is laid out (before the next frame); a
        // test reading its rows right after a key waits for that.
        function laidOut() {
            if (isPolishScheduled(tree))
                verify(waitForItemPolished(tree), "the list is laid out")
        }

        // What the rows say, top to bottom.
        function names() {
            laidOut()
            const result = []
            for (let i = 0; i < tree.count; ++i) {
                const item = tree.itemAtIndex(i)
                result.push(item ? item.name : "?")
            }
            return result
        }

        function rowNamed(name) {
            laidOut()
            for (let i = 0; i < tree.count; ++i) {
                const item = tree.itemAtIndex(i)
                if (item && item.name === name)
                    return item
            }
            return null
        }

        function current() {
            laidOut()
            return Tree.currentRow < 0 ? "" : tree.itemAtIndex(Tree.currentRow).name
        }

        // A source with folders and connections, as another writer saved them.
        function fillTeam() {
            verify(TestLibrary.addFolder(team, "", "Production"))
            verify(TestLibrary.addFolder(team, "production", "Web"))
            verify(TestLibrary.addConnection(team, "production/web", "web-10", "ssh", "web-10.example.org"))
            verify(TestLibrary.addConnection(team, "production/web", "web-2", "ssh", "192.0.2.12"))
            verify(TestLibrary.addConnection(team, "", "kiosk-lobby", "vnc", "192.0.2.40"))
            verify(TestLibrary.addConnection(mine, "", "personal-vps", "ssh", "vps.example.org"))
            tryVerify(() => rowNamed("personal-vps") && rowNamed("Production") && rowNamed("kiosk-lobby"), 10000,
                      "the new items show: " + names().join("|"))
        }

        function test_sections_say_what_each_source_is() {
            const section = rowNamed("My connections")
            compare(section.Accessible.role, Accessible.TreeItem)
            compare(section.level, 1)
            compare(section.detail, "Local folder")
            const offline = rowNamed("Customer A")
            compare(offline.detail, "Offline \u00b7 read-only")
            verify(offline.warning)
            verify(offline.locked)
            compare(offline.Accessible.description, "Offline, read-only")
            compare(rowNamed("The folder is not there.").Accessible.role, Accessible.StaticText)
        }

        function test_changes_by_another_writer_show_in_order() {
            fillTeam()
            // Folders first, then connections; the placeholder went away.
            compare(names().join("|"),
                    "My connections|personal-vps|Team|Production|kiosk-lobby|Customer A|The folder is not there.")
            const folder = rowNamed("Production")
            compare(folder.level, 2)
            verify(folder.Accessible.expandable)
            verify(!folder.Accessible.expanded)
            const vps = rowNamed("personal-vps")
            compare(vps.badge, "SSH")
            compare(vps.level, 2)
            compare(rowNamed("kiosk-lobby").badge, "VNC")
        }

        function test_the_keyboard_walks_and_opens_the_tree() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            compare(current(), "My connections", "the first row becomes current")
            keyClick(Qt.Key_End)
            compare(current(), "Customer A")
            keyClick(Qt.Key_Home)
            keyClick(Qt.Key_Down)
            compare(current(), "personal-vps")
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_Down)
            compare(current(), "Production")
            keyClick(Qt.Key_Right)
            verify(rowNamed("Production").expanded, "Right expands")
            verify(rowNamed("Production").Accessible.expanded)
            keyClick(Qt.Key_Right)
            compare(current(), "Web", "Right again goes in")
            keyClick(Qt.Key_Right)
            keyClick(Qt.Key_Right)
            compare(current(), "web-2", "names are ordered as people read numbers")
            compare(tree.itemAtIndex(Tree.currentRow).level, 4)
            verify(tree.itemAtIndex(Tree.currentRow).Accessible.focused)
            keyClick(Qt.Key_Down)
            compare(current(), "web-10")
            keyClick(Qt.Key_Left)
            compare(current(), "Web", "Left goes to the folder")
            keyClick(Qt.Key_Left)
            verify(!rowNamed("web-2"), "Left collapses")
            // Type-ahead.
            keyClick(Qt.Key_K)
            compare(current(), "kiosk-lobby")
            // The focus ring shows on the current row.
            verify(findChild(tree.itemAtIndex(Tree.currentRow), "focusRing").visible)
        }

        function test_the_filter_narrows_and_escape_clears_it() {
            fillTeam()
            const filter = findChild(view.pane, "filter")
            filter.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_1)
            keyClick(Qt.Key_9)
            keyClick(Qt.Key_2)
            // 192.0.2.x addresses: web-2 (inside Production/Web, shown expanded) and kiosk-lobby.
            tryCompare(Tree, "filterText", "192")
            compare(names().join("|"), "Team|Production|Web|web-2|kiosk-lobby")
            keyClick(Qt.Key_A)
            compare(names().join("|"), "No connections match \u201c192a\u201d")
            keyClick(Qt.Key_Escape)
            compare(filter.text, "")
            compare(Tree.filterText, "")
            verify(filter.activeFocus, "the first Escape only clears")
            keyClick(Qt.Key_Escape)
            verify(tree.activeFocus, "the second goes to the tree")
            keyClick(Qt.Key_F, Qt.ControlModifier)
            verify(filter.activeFocus, "Ctrl+F comes back")
        }

        function test_delete_offers_undo_and_undo_brings_it_back() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Down)
            compare(current(), "personal-vps")
            verify(TestLibrary.exists(mine, "personal-vps.toml"))
            keyClick(Qt.Key_Delete)
            tryVerify(() => !rowNamed("personal-vps"), 10000, "the row goes")
            verify(!TestLibrary.exists(mine, "personal-vps.toml"), "and its file")
            tryCompare(Tree, "messageShown", true)
            // The name is set apart for bidirectional text (U+2068 … U+2069).
            compare(Tree.messageText, "\u2068personal-vps\u2069 was deleted.")
            verify(Tree.messageUndo)
            compare(view.message.Accessible.role, Accessible.AlertMessage)
            compare(view.message.Accessible.name, "\u2068personal-vps\u2069 was deleted.")
            verify(findChild(view.message, "undoButton").visible)
            keyClick(Qt.Key_Z, Qt.ControlModifier)
            tryVerify(() => rowNamed("personal-vps"), 10000, "Undo brings it back")
            verify(TestLibrary.exists(mine, "personal-vps.toml"))
            tryCompare(Tree, "messageShown", false)
        }

        function test_rename_with_f2_saves_the_new_name() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_F2)
            const row = tree.itemAtIndex(Tree.currentRow)
            const field = findChild(row, "renameField")
            verify(field, "the name becomes a field")
            verify(field.activeFocus)
            compare(field.selectedText, "personal-vps")
            keyClick(Qt.Key_X)
            keyClick(Qt.Key_Return)
            tryVerify(() => rowNamed("x"), 10000, "renamed: " + names().join("|"))
            verify(tree.activeFocus, "the focus goes back to the tree")
            compare(current(), "x")
        }

        function test_escape_leaves_a_rename_unchanged() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_F2)
            keyClick(Qt.Key_X)
            keyClick(Qt.Key_Escape)
            compare(Tree.renamingRow, -1)
            verify(rowNamed("personal-vps"))
            verify(tree.activeFocus)
        }

        function test_duplicate_saves_a_copy() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_D, Qt.ControlModifier)
            tryVerify(() => rowNamed("personal-vps (copy)"), 10000, "the copy shows: " + names().join("|"))
            compare(current(), "personal-vps (copy)")
        }

        function test_the_context_menu_opens_from_the_keyboard() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_F10, Qt.ShiftModifier)
            const menu = findChild(view.pane, "connectionMenu")
            tryCompare(menu, "opened", true)
            verify(tree.itemAtIndex(Tree.currentRow).menuTarget, "the row is outlined")
            verify(Tree.canDelete)
            verify(Tree.canCopyAddress)
            verify(!Tree.canOpen, "sessions come in M3")
            // Copy the address: the third available item (Duplicate, Rename, Copy the address).
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_Return)
            tryCompare(menu, "visible", false)
            compare(TestLibrary.clipboard(), "vps.example.org")
            compare(Tree.messageText, "The address of \u2068personal-vps\u2069 was copied.")
            verify(tree.activeFocus, "the focus comes back to the tree")
        }

        function test_a_right_click_targets_the_row_under_the_pointer() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            compare(current(), "My connections")
            const row = rowNamed("kiosk-lobby")
            mouseClick(row, row.width / 2, row.height / 2, Qt.RightButton)
            const menu = findChild(view.pane, "connectionMenu")
            tryCompare(menu, "opened", true)
            verify(row.menuTarget)
            compare(current(), "My connections", "the selection stays")
            keyClick(Qt.Key_Escape)
            tryCompare(menu, "visible", false)
            verify(!row.menuTarget)
        }

        function test_names_are_plain_text() {
            verify(TestLibrary.addConnection(mine, "", "<b>bold</b>", "ssh", "192.0.2.5"))
            tryVerify(() => rowNamed("<b>bold</b>"), 10000)
            const row = rowNamed("<b>bold</b>")
            compare(row.Accessible.name, "<b>bold</b>")
        }

        // Moves the current row down until it is `name`.
        function downTo(name) {
            for (let i = 0; i < 20 && current() !== name; ++i)
                keyClick(Qt.Key_Down)
            compare(current(), name)
        }

        // The review's probe (2026-12-22): closing the menu gave the focus back to the list,
        // which took it from the rename field at once.
        function test_rename_from_the_menu_keeps_the_field() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            downTo("personal-vps")
            keyClick(Qt.Key_F10, Qt.ShiftModifier)
            const menu = findChild(view.pane, "connectionMenu")
            tryCompare(menu, "opened", true)
            // Rename: the second available item (Duplicate, Rename).
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_Return)
            tryCompare(menu, "visible", false)
            wait(300)
            compare(Tree.renamingRow, Tree.currentRow, "the rename field stays open")
            const field = findChild(tree.itemAtIndex(Tree.currentRow), "renameField")
            verify(field && field.activeFocus, "and has the focus")
            keyClick(Qt.Key_Y)
            keyClick(Qt.Key_Return)
            tryVerify(() => rowNamed("y"), 10000, "renamed: " + names().join("|"))
        }

        // The review's probe (2026-12-22): a second Delete before the list changed made the
        // first delete final and lost its Undo.
        function test_two_quick_deletes_keep_the_undo() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            downTo("personal-vps")
            keyClick(Qt.Key_Delete)
            keyClick(Qt.Key_Delete)
            tryVerify(() => !rowNamed("personal-vps"), 10000, "the row goes")
            wait(500)
            verify(Tree.messageUndo, "Undo is still offered; message: " + Tree.messageText)
            keyClick(Qt.Key_Z, Qt.ControlModifier)
            tryVerify(() => rowNamed("personal-vps"), 10000, "Undo brings it back")
        }

        function test_deletes_in_a_row_are_undone_together() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            downTo("personal-vps")
            keyClick(Qt.Key_Delete)
            tryVerify(() => !rowNamed("personal-vps"), 10000)
            downTo("kiosk-lobby")
            keyClick(Qt.Key_Delete)
            tryVerify(() => !rowNamed("kiosk-lobby"), 10000)
            tryCompare(Tree, "messageText", "2 items were deleted.")
            keyClick(Qt.Key_Z, Qt.ControlModifier)
            tryVerify(() => rowNamed("personal-vps") && rowNamed("kiosk-lobby"), 10000,
                      "both come back: " + names().join("|"))
            verify(TestLibrary.exists(mine, "personal-vps.toml"))
        }

        // The review's probe (2026-12-22): a folder deleted right after an item in it was
        // refused for holding "1 file my-cm does not show" (the item's own hidden name), and
        // that failure made the item's delete final. Now both go, and Undo brings both back,
        // the folder first.
        function test_a_folder_deleted_after_an_item_in_it_comes_back_with_it() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            downTo("Production")
            keyClick(Qt.Key_Right)
            keyClick(Qt.Key_Right)
            compare(current(), "Web")
            keyClick(Qt.Key_Right)
            keyClick(Qt.Key_Right)
            compare(current(), "web-2")
            keyClick(Qt.Key_Delete)
            tryVerify(() => !rowNamed("web-2"), 10000, "the item goes")
            keyClick(Qt.Key_Up)
            compare(current(), "Web")
            keyClick(Qt.Key_Delete)
            tryVerify(() => !rowNamed("Web"), 10000, "the folder goes: " + Tree.messageText)
            tryCompare(Tree, "messageText", "2 items were deleted.")
            keyClick(Qt.Key_Z, Qt.ControlModifier)
            tryVerify(() => rowNamed("Web"), 10000, "the folder comes back")
            tryVerify(() => TestLibrary.exists(team, "production/web/web-2.toml"), 10000,
                      "the item comes back in it")
            verify(TestLibrary.exists(team, "production/web/web-10.toml"))
        }

        // A message wider than half the window wraps, and the bar grows with it.
        function test_a_long_message_wraps_and_stays_whole() {
            verify(TestLibrary.addConnection(mine, "", "a-connection-with-a-rather-long-name-01", "ssh", "192.0.2.50"))
            verify(TestLibrary.addConnection(mine, "", "a-connection-with-a-rather-long-name-02", "ssh", "192.0.2.51"))
            tryVerify(() => rowNamed("a-connection-with-a-rather-long-name-02"), 10000)
            tree.forceActiveFocus(Qt.TabFocusReason)
            downTo("a-connection-with-a-rather-long-name-01")
            keyClick(Qt.Key_Delete)
            tryVerify(() => !rowNamed("a-connection-with-a-rather-long-name-01"), 10000)
            const text = findChild(view.message, "messageText")
            const one = view.message.height
            compare(one, Theme.messageHeight)
            root.width = 420
            tryVerify(() => view.message.height > Theme.messageHeight, 5000,
                      "the bar grows: " + view.message.height)
            verify(text.height <= 3 * Theme.body.line + 1, "at most three lines")
            compare(view.message.Accessible.name, Tree.messageText)
            root.width = 900
            tryCompare(view.message, "height", Theme.messageHeight)
        }

        function test_a_held_delete_deletes_nothing_more() {
            fillTeam()
            tree.forceActiveFocus(Qt.TabFocusReason)
            downTo("personal-vps")
            // What the list gets while Delete is held: the key repeating.
            verify(Tree.key(Qt.Key_Delete, Qt.NoModifier, "\u007f", true, tree.page), "taken")
            verify(Tree.key(Qt.Key_D, Qt.ControlModifier, "\u0004", true, tree.page), "taken")
            wait(500)
            verify(rowNamed("personal-vps"), "nothing deleted")
            verify(!rowNamed("personal-vps (copy)"), "nothing copied")
        }

        function test_the_chevron_takes_clicks_on_the_whole_lead() {
            fillTeam()
            const folder = rowNamed("Production")
            const area = findChild(folder, "chevronArea")
            verify(area.width >= 24 && area.height >= 24, area.width + "x" + area.height)
            // At the area's left edge, before the chevron itself.
            const at = area.mapToItem(folder, 1, area.height / 2)
            mouseClick(folder, at.x, at.y)
            tryVerify(() => rowNamed("Production").expanded, 5000, "it opens")
        }

        function test_screen_readers_get_the_rows_in_order_with_their_levels() {
            fillTeam()
            // More rows than the list shows, so delegates are reused while it scrolls.
            for (let i = 0; i < 40; ++i)
                verify(TestLibrary.addConnection(mine, "", "host-" + (i < 10 ? "0" : "") + i, "ssh", "192.0.2." + (100 + i)))
            tryVerify(() => tree.count > 40, 10000)
            tree.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_End)
            keyClick(Qt.Key_Home)
            keyClick(Qt.Key_PageDown)
            keyClick(Qt.Key_PageDown)
            laidOut()
            const expected = []
            for (let i = 0; i < tree.count; ++i) {
                const item = tree.itemAtIndex(i)
                if (item && item.visible)
                    expected.push(item.name)
            }
            verify(expected.length > 3)
            const got = TestAccessibility.childNames(tree)
            compare(got.slice(0, expected.length).join("|"), expected.join("|"))
            verify(got.length - expected.length <= 1, "then only the scroll bar: " + got.join("|"))
            // Each row's level, a section's and a connection's.
            const levels = new Set()
            for (let i = 0; i < tree.count; ++i) {
                const item = tree.itemAtIndex(i)
                if (item && item.visible && !item.isPlaceholder) {
                    compare(TestAccessibility.level(item), item.level, item.name)
                    levels.add(item.level)
                }
            }
            verify(levels.has(1) && levels.has(2), [...levels].join(","))
        }
    }
}
