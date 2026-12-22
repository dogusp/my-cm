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
    }
}
