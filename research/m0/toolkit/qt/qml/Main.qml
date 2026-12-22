import QtQuick
import QtQuick.Templates as T
import QtQml.Models
import MyCmSpike

// The bake-off program (../../SPEC.md): tree on the left, tabs and the remote screen on the
// right, a one-line text field under the tree. Every control is ours (Qt Quick items and
// QtQuick.Templates with our own visuals); no desktop style.
Window {
    id: win
    width: 1600
    height: 1000
    visible: true
    title: "my-cm spike (Qt Quick)"
    color: Theme.win

    onActiveChanged: Spike.windowActiveChanged(active)

    // Drives the core's timeline and Wayland polling; it changes nothing visible by itself.
    Timer {
        interval: 50
        running: true
        repeat: true
        onTriggered: Spike.tick()
    }

    Connections {
        target: Spike
        function onCommand(name) {
            switch (name) {
            case "expandAll":
                Spike.phase("expand-begin")
                tree.expandRecursively(-1, -1)
                Spike.phase("expand-end")
                break
            case "collapseAll":
                Spike.phase("collapse-begin")
                tree.collapseRecursively(-1)
                Spike.phase("collapse-end")
                break
            case "scroll": {
                tree.contentY = tree.originY
                const distance = Math.max(0, tree.contentHeight - tree.height)
                scrollAnim.from = tree.originY
                scrollAnim.to = tree.originY + distance
                scrollAnim.duration = distance / 5000 * 1000
                Spike.phase("scroll-begin")
                scrollAnim.start()
                break
            }
            case "showcase":
                // For screenshots: a folder and a group open, a leaf current, the field focused.
                tree.expand(0)
                tree.expand(1)
                tree.selectionModel.setCurrentIndex(tree.index(3, 0), ItemSelectionModel.SelectCurrent)
                field.forceActiveFocus(Qt.TabFocusReason)
                break
            case "focusSurface":
                surface.forceActiveFocus(Qt.OtherFocusReason)
                Spike.surfaceClicked()
                break
            case "flicks":
                tree.contentY = tree.originY + Math.max(0, tree.contentHeight - tree.height) / 2
                flickTimer.count = 0
                Spike.phase("flicks-begin")
                flickTimer.start()
                break
            }
        }
    }

    NumberAnimation {
        id: scrollAnim
        target: tree
        property: "contentY"
        easing.type: Easing.Linear
        onFinished: Spike.phase("scroll-end")
    }

    Timer {
        id: flickTimer
        property int count: 0
        interval: 1500
        repeat: true
        onTriggered: {
            if (count >= 12) {
                stop()
                Spike.phase("flicks-end")
                return
            }
            tree.flick(0, count % 2 === 0 ? -8000 : 8000)
            count++
        }
    }

    // ---- left: the connection tree and the text field ---------------------------------------

    Rectangle {
        id: leftPane
        width: Theme.paneWidth
        anchors { left: parent.left; top: parent.top; bottom: statusBar.top }
        color: Theme.pane

        TreeView {
            id: tree
            anchors { left: parent.left; right: parent.right; top: parent.top; bottom: fieldArea.top }
            clip: true
            focus: true
            activeFocusOnTab: true
            keyNavigationEnabled: true
            boundsBehavior: Flickable.StopAtBounds
            model: TreeModel {}
            selectionModel: ItemSelectionModel {}
            delegate: TreeRow {}

            Accessible.role: Accessible.Tree
            Accessible.name: "Connections"

            // TableView takes Tab for moving between cells when activeFocusOnTab is set, which
            // would trap keyboard users in the tree. A tree is one Tab stop; arrows move inside.
            Keys.onTabPressed: nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
            Keys.onBacktabPressed: nextItemInFocusChain(false).forceActiveFocus(Qt.BacktabFocusReason)

            Rectangle {
                // Focus ring, so keyboard users see where they are.
                anchors.fill: parent
                color: Theme.transparent
                border.width: tree.activeFocus ? Theme.focusRing : 0
                border.color: Theme.accent
                z: 10
            }

            // Scroll position indicator (ours; Qt Quick Controls' ScrollBar is not used).
            Rectangle {
                z: 11
                x: parent.width - width - Theme.focusRing
                width: Theme.scrollIndicator
                radius: Theme.scrollIndicator / 2
                color: Theme.bstrong
                y: tree.visibleArea.yPosition * tree.height
                height: Math.max(Theme.scrollIndicatorMin, tree.visibleArea.heightRatio * tree.height)
                visible: tree.visibleArea.heightRatio < 1
            }
        }

        Item {
            id: fieldArea
            anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
            height: fieldLabel.y + fieldLabel.height + Theme.space6 + Theme.inputHeight + Theme.space12

            Text {
                id: fieldLabel
                x: Theme.space12
                y: Theme.space8
                text: "Quick connect"
                textFormat: Text.PlainText
                Accessible.role: Accessible.StaticText
                Accessible.name: text
                color: Theme.soft
                font.family: Theme.fontUi
                font.pixelSize: Theme.sizeSmall
                font.weight: Theme.weightStrong
            }

            T.TextField {
                id: field
                anchors { left: parent.left; right: parent.right; bottom: parent.bottom; margins: Theme.space12 }
                implicitHeight: Theme.inputHeight
                leftPadding: Theme.space12
                rightPadding: Theme.space12
                color: Theme.text
                selectionColor: Theme.sel
                selectedTextColor: Theme.text
                placeholderText: "host, user@host or a name"
                placeholderTextColor: Theme.muted
                font.family: Theme.fontUi
                font.pixelSize: Theme.sizeUi
                verticalAlignment: TextInput.AlignVCenter
                activeFocusOnTab: true
                Accessible.name: fieldLabel.text
                Accessible.labelledBy: fieldLabel
                onTextEdited: Spike.textEdited(text)

                // QtQuick.Templates leaves drawing the placeholder to the style; this is ours.
                Text {
                    x: field.leftPadding
                    width: field.width - field.leftPadding - field.rightPadding
                    height: field.height
                    verticalAlignment: Text.AlignVCenter
                    visible: field.length === 0 && field.preeditText === ""
                    text: field.placeholderText
                    textFormat: Text.PlainText
                    color: field.placeholderTextColor
                    font: field.font
                    elide: Text.ElideRight
                    Accessible.ignored: true
                }

                background: Rectangle {
                    radius: Theme.radius
                    color: Theme.win
                    border.width: field.activeFocus ? Theme.focusRing : 1
                    // muted, not border/bstrong: an input's edge needs 3:1 against the pane
                    // (WCAG 1.4.11); bstrong gives 2.3 (dark) and 1.8 (light).
                    border.color: field.activeFocus ? Theme.accent : Theme.muted
                }
            }
        }
    }

    // ---- right: the tab strip and the remote screen -----------------------------------------

    T.TabBar {
        id: tabs
        anchors { left: leftPane.right; right: parent.right; top: parent.top }
        implicitHeight: Theme.stripHeight
        // One Tab stop for the whole strip, the current tab (WAI-ARIA tabs pattern); Left and
        // Right move between tabs and select them.
        focusPolicy: Qt.NoFocus
        Accessible.name: "Sessions"
        onCurrentIndexChanged: Spike.tabChanged(currentIndex)

        function moveCurrent(step) {
            setCurrentIndex((currentIndex + step + count) % count)
            itemAt(currentIndex).forceActiveFocus(Qt.TabFocusReason)
        }

        contentItem: ListView {
            model: tabs.contentModel
            currentIndex: tabs.currentIndex
            orientation: ListView.Horizontal
            spacing: Theme.space4
            leftMargin: Theme.space8
            topMargin: Theme.stripHeight - Theme.tabHeight
            boundsBehavior: Flickable.StopAtBounds
            interactive: false
            highlightMoveDuration: 0
        }
        background: Rectangle { color: Theme.win }

        Repeater {
            model: 8
            T.TabButton {
                id: tabButton
                required property int index
                text: "Session " + (index + 1)
                implicitWidth: Theme.tabWidth
                implicitHeight: Theme.tabHeight
                padding: Theme.space12
                Accessible.selected: checked
                Accessible.onPressAction: tabButton.click()
                focusPolicy: checked ? Qt.StrongFocus : Qt.ClickFocus
                Keys.onLeftPressed: tabs.moveCurrent(-1)
                Keys.onRightPressed: tabs.moveCurrent(1)
                contentItem: Text {
                    text: tabButton.text
                    textFormat: Text.PlainText
                    color: tabButton.checked ? Theme.text : Theme.soft
                    font.family: Theme.fontUi
                    font.pixelSize: Theme.sizeSmall
                    font.weight: Theme.weightStrong
                    verticalAlignment: Text.AlignVCenter
                    elide: Text.ElideRight
                }
                background: Rectangle {
                    // Rounded at the top only: the bottom corners sit under the pane below.
                    color: tabButton.checked ? Theme.pane : (tabButton.hovered ? Theme.seli : Theme.transparent)
                    radius: Theme.radius
                    border.width: tabButton.visualFocus ? Theme.focusRing : 0
                    border.color: Theme.accent
                    Rectangle {
                        visible: tabButton.checked && !tabButton.visualFocus
                        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
                        height: Theme.radius
                        color: Theme.pane
                    }
                    Rectangle {
                        visible: tabButton.checked
                        anchors { left: parent.left; right: parent.right; top: parent.top; margins: Theme.radius / 2 }
                        anchors.topMargin: 0
                        height: Theme.tabBar
                        color: Theme.accent
                    }
                }
            }
        }
    }

    Rectangle {
        id: surfaceFrame
        anchors { left: leftPane.right; right: parent.right; top: tabs.bottom; bottom: statusBar.top }
        color: Theme.screenSurround

        RemoteSurface {
            id: surface
            anchors.fill: parent
            anchors.margins: Theme.surround
            grabKeys: Spike.grabbed
            Accessible.role: Accessible.Canvas
            Accessible.name: "Remote screen of " + "Session " + (tabs.currentIndex + 1)
            Accessible.description: Spike.grabText
            Accessible.focusable: true
            onClicked: Spike.surfaceClicked()
            onActiveFocusChanged: Spike.surfaceFocusChanged(activeFocus)
        }

        Rectangle {
            anchors.fill: surface
            color: Theme.transparent
            border.width: surface.activeFocus ? Theme.focusRing : 0
            // Not colour alone: the status bar says in words whether the keyboard is grabbed.
            border.color: Spike.grabbed ? Theme.warn : Theme.accent
        }
    }

    // ---- status bar ---------------------------------------------------------------------------

    Rectangle {
        id: statusBar
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        height: Theme.statusBar
        color: Theme.win

        Rectangle {
            anchors { left: parent.left; right: parent.right; top: parent.top }
            height: 1
            color: Theme.border
        }

        Text {
            anchors { left: parent.left; leftMargin: Theme.space12; verticalCenter: parent.verticalCenter }
            text: Spike.grabText
            textFormat: Text.PlainText
            color: Theme.soft
            font.family: Theme.fontUi
            font.pixelSize: Theme.sizeSmall
        }

        // Animates during the tree test so every vsync produces a frame: a freeze then shows up
        // as a gap between presented frames.
        Rectangle {
            id: spinner
            anchors { right: parent.right; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
            width: Theme.spinner
            height: Theme.spinner
            color: Theme.accent
            visible: Spike.test === "tree" || Spike.test === "baseline"
            Accessible.ignored: true
            RotationAnimation on rotation {
                running: spinner.visible
                from: 0
                to: 360
                duration: Theme.spinnerTurn
                loops: Animation.Infinite
            }
        }
    }
}
