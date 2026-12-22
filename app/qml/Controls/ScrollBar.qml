import QtQuick
import QtQuick.Templates as T
import MyCm

// A thin scroll bar for long lists: shown while the list moves or the pointer is over it, drawn
// in `faint` (`muted` while dragged), which keeps 3:1 against the pane in both themes (WCAG
// 1.4.11; tests/theme_tokens.rs). Dragging and clicking the track move the list; the
// keyboard moves the list itself, so the bar takes no focus.
T.ScrollBar {
    id: bar

    implicitWidth: Theme.scrollBar
    implicitHeight: Theme.scrollBar
    padding: 0
    minimumSize: orientation === Qt.Vertical ? Theme.rowHeight / Math.max(height, 1) : 0
    visible: size < 1.0
    focusPolicy: Qt.NoFocus
    Accessible.ignored: !visible

    contentItem: Rectangle {
        implicitWidth: Theme.scrollBar
        implicitHeight: Theme.scrollBar
        radius: Theme.scrollBar / 2
        color: bar.pressed ? Theme.muted : Theme.faint
        opacity: bar.policy === T.ScrollBar.AlwaysOn || bar.active || bar.hovered ? 1 : 0
    }
}
