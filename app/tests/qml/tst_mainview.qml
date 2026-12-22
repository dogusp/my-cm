import QtQuick
import QtTest
import MyCm

// The window's content as the program shows it: regions and their names, the Tab order, the
// framed and maximised looks, the theme, and the pane toggle, the resize handle and the title
// bar driving the core's state (Shell). Every test starts from the same Shell state (init).
Item {
    id: root
    width: 1280
    height: 800

    Component {
        id: viewComponent
        MainView { anchors.fill: parent }
    }

    SignalSpy { id: maximize; target: Shell; signalName: "maximizeWindow" }

    TestCase {
        name: "MainView"
        when: windowShown

        function named(view, name) {
            const item = findChild(view, name)
            verify(item, name + " exists")
            return item
        }

        // Shell is one object for the whole file: put back what a test may have changed, through
        // the same calls the window makes.
        function init() {
            TestDesktop.setDark(true)
            tryCompare(Shell, "dark", true)
            if (!Shell.paneVisible)
                Shell.togglePane()
            Shell.reportWindowState(false, false)
            Shell.reportWindowWidth(root.width)
            Shell.dragPaneTo(Theme.paneWidth)
            compare(Shell.paneWidth, Theme.paneWidth)
            maximize.clear()
        }

        function test_regions_have_names_and_roles() {
            const view = createTemporaryObject(viewComponent, root)
            compare(named(view, "titleBar").Accessible.role, Accessible.ToolBar)
            compare(named(view, "titleBar").Accessible.name, "Title bar")
            compare(named(view, "pane").Accessible.role, Accessible.Pane)
            compare(named(view, "pane").Accessible.name, "Connections")
            compare(named(view, "content").Accessible.role, Accessible.Pane)
            compare(named(view, "content").Accessible.name, "Sessions")
            compare(named(view, "statusBar").Accessible.role, Accessible.StatusBar)
            compare(named(view, "statusBar").Accessible.name, "Status")
            compare(named(view, "minimizeButton").Accessible.name, "Minimize")
            compare(named(view, "maximizeButton").Accessible.name, "Maximize")
            compare(named(view, "closeButton").Accessible.name, "Close")
            compare(named(view, "paneToggle").Accessible.name, "Connection pane")
            compare(named(view, "paneHandle").Accessible.name, "Connection pane width")
            compare(named(view, "paneHandle").Accessible.description, "264 pixels wide")
            compare(named(view, "filter").Accessible.role, Accessible.EditableText)
            compare(named(view, "filter").Accessible.name, "Filter connections")
            compare(named(view, "tree").Accessible.role, Accessible.Tree)
            compare(named(view, "tree").Accessible.name, "Connection tree")
            compare(named(view, "message").Accessible.role, Accessible.AlertMessage)
        }

        function test_tab_goes_through_the_title_bar_then_the_pane_and_wraps() {
            const view = createTemporaryObject(viewComponent, root)
            const order = ["paneToggle", "minimizeButton", "maximizeButton", "closeButton",
                           "filter", "tree", "paneHandle", "paneToggle"]
            named(view, order[0]).forceActiveFocus(Qt.TabFocusReason)
            for (let i = 1; i < order.length; ++i) {
                keyClick(Qt.Key_Tab)
                verify(named(view, order[i]).activeFocus, "Tab reaches " + order[i])
            }
            for (let i = order.length - 2; i >= 0; --i) {
                keyClick(Qt.Key_Backtab)
                verify(named(view, order[i]).activeFocus, "Shift+Tab reaches " + order[i])
            }
        }

        function test_pane_toggle_hides_and_shows_the_pane_by_keyboard() {
            const view = createTemporaryObject(viewComponent, root)
            const toggle = named(view, "paneToggle")
            const pane = named(view, "pane")
            const content = named(view, "content")
            verify(toggle.Accessible.checkable)
            verify(toggle.Accessible.checked)
            toggle.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Space)
            verify(!Shell.paneVisible)
            verify(!pane.visible)
            verify(!named(view, "paneHandle").visible)
            verify(!toggle.Accessible.checked)
            compare(content.x, 0)
            keyClick(Qt.Key_Return)
            verify(Shell.paneVisible)
            verify(pane.visible)
            verify(toggle.Accessible.checked)
            compare(content.x, pane.width)
            // The core decides; the button follows it whoever changes it.
            Shell.togglePane()
            verify(!toggle.Accessible.checked)
        }

        function test_pane_handle_resizes_through_the_core_by_keyboard() {
            const view = createTemporaryObject(viewComponent, root)
            const handle = named(view, "paneHandle")
            const pane = named(view, "pane")
            handle.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Home)
            const minimum = Shell.paneWidth
            compare(pane.width, minimum)
            keyClick(Qt.Key_Right)
            compare(Shell.paneWidth, minimum + Shell.paneStep)
            compare(pane.width, Shell.paneWidth)
            compare(handle.Accessible.description, Shell.paneWidth + " pixels wide")
            keyClick(Qt.Key_End)
            verify(Shell.paneWidth > minimum + Shell.paneStep)
        }

        function test_pane_handle_resizes_through_the_core_by_dragging() {
            const view = createTemporaryObject(viewComponent, root)
            const handle = named(view, "paneHandle")
            const pane = named(view, "pane")
            const y = handle.height / 2
            mousePress(handle, handle.width / 2, y)
            for (let dx = 10; dx <= 80; dx += 10)
                mouseMove(handle, handle.width / 2 + dx, y)
            mouseRelease(handle, handle.width / 2 + 80, y)
            verify(Shell.paneWidth > Theme.paneWidth + 40, "dragged to " + Shell.paneWidth)
            compare(pane.width, Shell.paneWidth)
            verify(!handle.activeFocus, "dragging does not take the focus")
        }

        function test_maximize_button_asks_the_window_to_maximize() {
            const view = createTemporaryObject(viewComponent, root)
            named(view, "maximizeButton").forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Space)
            compare(maximize.count, 1)
        }

        function test_double_click_on_the_title_bar_maximizes() {
            const view = createTemporaryObject(viewComponent, root)
            const strip = named(view, "titleStrip")
            mouseDoubleClickSequence(strip, strip.width / 2, strip.height / 2, Qt.LeftButton,
                                     Qt.NoModifier, 1)
            compare(maximize.count, 1)
        }

        function test_framed_and_maximized_looks() {
            const view = createTemporaryObject(viewComponent, root)
            const surface = named(view, "surface")
            const border = named(view, "windowBorder")
            const edges = named(view, "resizeEdges")
            compare(surface.radius, Theme.windowRadius)
            compare(border.border.width, Theme.windowBorder)
            verify(edges.visible)
            compare(named(view, "maximizeButton").Accessible.name, "Maximize")

            Shell.reportWindowState(true, false)
            compare(surface.radius, 0)
            compare(border.border.width, 0)
            verify(!edges.visible)
            compare(named(view, "maximizeButton").Accessible.name, "Restore")

            Shell.reportWindowState(false, true)
            compare(surface.radius, 0)
            verify(!edges.visible)
        }

        function test_status_bar_shows_the_session_count() {
            const view = createTemporaryObject(viewComponent, root)
            const label = named(view, "sessionsLabel")
            compare(label.text, "No sessions")
            compare(label.Accessible.name, "No sessions")
        }

        function test_theme_follows_the_desktop_at_run_time() {
            const view = createTemporaryObject(viewComponent, root)
            const surface = named(view, "surface")
            // No desktop was asked in this test: the default theme, dark (DESIGN.md).
            verify(Shell.dark)
            compare(surface.color, "#14171c")
            TestDesktop.setDark(false)
            tryCompare(Shell, "dark", false)
            compare(Theme.dark, false)
            compare(surface.color, "#e1e4ea")
            TestDesktop.setDark(true)
            tryCompare(Shell, "dark", true)
            compare(surface.color, "#14171c")
        }
    }
}
