import QtQuick
import QtTest
import MyCm

// Our controls, alone: keyboard, focus, accessible names and roles, plain text.
Item {
    id: root
    width: 400
    height: 200

    Component {
        id: buttonComponent
        Row {
            property alias first: first
            property alias second: second
            IconButton { id: first; text: "First"; iconPath: Icons.close }
            IconButton { id: second; text: "Second"; iconPath: Icons.minimize }
        }
    }

    Component {
        id: toggleComponent
        IconButton { text: "Toggle"; iconPath: Icons.pane; checkable: true; checked: false }
    }

    Component {
        id: labelComponent
        Label { text: "<b>bold</b> &amp; <a href=\"x\">link</a>" }
    }

    Component {
        id: handleComponent
        SplitHandle { height: 100; Accessible.name: "Width" }
    }

    Component {
        id: fieldComponent
        TextField { name: "Filter connections"; placeholderText: "Filter connections" }
    }

    Component {
        id: textButtonComponent
        TextButton { text: "Undo" }
    }

    Component {
        id: markComponent
        StatusMark { }
    }

    Component {
        id: menuComponent
        Item {
            id: holder
            property alias menu: menu
            property int opened: 0
            property int deleted: 0
            width: 400
            height: 300
            Menu {
                id: menu
                MenuItem { objectName: "openItem"; text: "Open"; shortcut: "Enter"; enabled: false }
                MenuItem { objectName: "renameItem"; text: "Rename"; shortcut: "F2"; onTriggered: holder.opened++ }
                MenuSeparator { }
                MenuItem { objectName: "deleteItem"; text: "Delete"; shortcut: "Delete"; destructive: true; onTriggered: holder.deleted++ }
            }
        }
    }

    SignalSpy { id: clicks }

    TestCase {
        name: "Controls"
        when: windowShown

        function test_iconButton_is_a_named_button() {
            const row = createTemporaryObject(buttonComponent, root)
            compare(row.first.Accessible.role, Accessible.Button)
            compare(row.first.Accessible.name, "First")
            verify(row.first.Accessible.focusable)
        }

        function test_iconButton_is_pressed_by_space_enter_and_return() {
            const row = createTemporaryObject(buttonComponent, root)
            clicks.clear()
            clicks.target = row.first
            clicks.signalName = "clicked"
            row.first.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Space)
            keyClick(Qt.Key_Return)
            keyClick(Qt.Key_Enter)
            compare(clicks.count, 3)
        }

        function test_iconButton_takes_focus_from_tab_not_from_a_click() {
            const row = createTemporaryObject(buttonComponent, root)
            row.second.forceActiveFocus(Qt.TabFocusReason)
            mouseClick(row.first)
            verify(row.second.activeFocus, "a click leaves the focus where it was")
            keyClick(Qt.Key_Backtab)
            verify(row.first.activeFocus)
            verify(row.first.visualFocus, "keyboard focus is shown")
            keyClick(Qt.Key_Tab)
            verify(row.second.activeFocus)
        }

        function test_iconButton_shows_its_focus_ring_only_for_keyboard_focus() {
            const row = createTemporaryObject(buttonComponent, root)
            const ring = findChild(row.first, "focusRing")
            verify(ring)
            row.first.forceActiveFocus(Qt.MouseFocusReason)
            verify(row.first.activeFocus)
            verify(!ring.visible)
            row.second.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Backtab)
            verify(row.first.activeFocus)
            verify(ring.visible)
        }

        function test_iconButton_is_clicked_by_the_pointer() {
            const row = createTemporaryObject(buttonComponent, root)
            clicks.clear()
            clicks.target = row.first
            clicks.signalName = "clicked"
            mouseClick(row.first)
            compare(clicks.count, 1)
        }

        function test_a_toggle_shows_its_owners_state_and_never_flips_it() {
            const toggle = createTemporaryObject(toggleComponent, root)
            verify(toggle.Accessible.checkable)
            verify(!toggle.Accessible.checked)
            clicks.clear()
            clicks.target = toggle
            clicks.signalName = "clicked"
            toggle.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Space)
            mouseClick(toggle)
            compare(clicks.count, 2)
            // Nobody changed the owner's state, so the button still shows it.
            verify(!toggle.checked)
            verify(!toggle.Accessible.checked)
            toggle.checked = true
            verify(toggle.Accessible.checked)
        }

        function test_label_never_reads_markup() {
            const label = createTemporaryObject(labelComponent, root)
            compare(label.Accessible.role, Accessible.StaticText)
            compare(label.Accessible.name, "<b>bold</b> &amp; <a href=\"x\">link</a>")
            const text = label.children[0]
            compare(text.textFormat, Text.PlainText)
            compare(text.text, label.text)
        }

        function test_splitHandle_reports_keys() {
            const handle = createTemporaryObject(handleComponent, root)
            compare(handle.Accessible.role, Accessible.Separator)
            verify(handle.Accessible.focusable)
            const steps = []
            let minimum = 0
            let maximum = 0
            handle.stepped.connect((n) => steps.push(n))
            handle.toMinimum.connect(() => minimum++)
            handle.toMaximum.connect(() => maximum++)
            handle.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Right)
            keyClick(Qt.Key_Left)
            keyClick(Qt.Key_Left)
            keyClick(Qt.Key_Home)
            keyClick(Qt.Key_End)
            keyClick(Qt.Key_Right, Qt.ControlModifier) // not ours: left to others
            compare(steps, [1, -1, -1])
            compare(minimum, 1)
            compare(maximum, 1)
        }

        // A TextInput never reads markup: what is typed or set is what is shown.
        function test_textField_is_named_editable_plain_text() {
            const field = createTemporaryObject(fieldComponent, root)
            compare(field.Accessible.role, Accessible.EditableText)
            compare(field.Accessible.name, "Filter connections")
            const placeholder = findChild(field, "placeholder")
            verify(placeholder.visible, "the placeholder shows while nothing is typed")
            compare(placeholder.text, "Filter connections")
            field.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Less)
            keyClick(Qt.Key_B)
            keyClick(Qt.Key_Greater)
            compare(field.text, "<b>")
            verify(!placeholder.visible)
            verify(findChild(field, "focusRing").visible, "the field shows its focus")
        }

        function test_textButton_is_pressed_by_space_enter_and_return() {
            const button = createTemporaryObject(textButtonComponent, root)
            compare(button.Accessible.role, Accessible.Button)
            compare(button.Accessible.name, "Undo")
            clicks.clear()
            clicks.target = button
            clicks.signalName = "clicked"
            button.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Space)
            keyClick(Qt.Key_Return)
            keyClick(Qt.Key_Enter)
            keyClick(Qt.Key_Z, Qt.ControlModifier) // not the button's
            compare(clicks.count, 3)
            verify(findChild(button, "focusRing").visible)
        }

        function test_statusMark_shows_state_by_shape_with_a_name() {
            const mark = createTemporaryObject(markComponent, root)
            verify(!mark.visible, "no session, no mark")
            mark.mark = 1
            mark.name = "Connected"
            verify(mark.visible)
            compare(mark.Accessible.role, Accessible.Graphic)
            compare(mark.Accessible.name, "Connected")
            verify(findChild(mark, "circle").visible)
            verify(!findChild(mark, "ring").visible)
            mark.mark = 2
            verify(findChild(mark, "ring").visible)
            verify(!findChild(mark, "circle").visible)
            mark.mark = 3
            verify(findChild(mark, "triangle").visible)
            mark.mark = 4
            verify(findChild(mark, "triangle").visible)
            verify(!findChild(mark, "ring").visible)
        }

        function test_menu_is_driven_by_the_keyboard_and_skips_unavailable_items() {
            const holder = createTemporaryObject(menuComponent, root)
            const menu = holder.menu
            menu.popup(holder, 0, 0)
            tryCompare(menu, "opened", true)
            const open = findChild(menu.contentItem, "openItem")
            const rename = findChild(menu.contentItem, "renameItem")
            const remove = findChild(menu.contentItem, "deleteItem")
            compare(open.Accessible.role, Accessible.MenuItem)
            compare(rename.Accessible.description, "F2")
            keyClick(Qt.Key_Down)
            verify(rename.highlighted, "Down skips the unavailable Open")
            keyClick(Qt.Key_Down)
            verify(remove.highlighted, "Down skips the separator")
            keyClick(Qt.Key_Return)
            tryCompare(menu, "visible", false)
            compare(holder.deleted, 1)
            compare(holder.opened, 0)
            menu.popup(holder, 0, 0)
            tryCompare(menu, "opened", true)
            keyClick(Qt.Key_Escape)
            tryCompare(menu, "visible", false)
            compare(holder.deleted, 1)
        }
    }
}
