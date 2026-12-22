pragma Singleton
import QtQuick
import MyCmSpike

// Every colour, size, font and duration the spike draws with, from docs/DESIGN.md ("Tokens"):
// my-mail's graphite palette in dark and light, chosen by the desktop's light/dark preference
// (the Settings portal, through Qt's style hints) unless --scheme chose one. (Qt's own
// QStyleHints.setColorScheme does nothing under the portal platform theme in Qt 6.12, so the
// choice is the core's and is read here.)
QtObject {
    readonly property bool dark: Spike.scheme === 2
        || (Spike.scheme === 0 && Application.styleHints.colorScheme !== Qt.ColorScheme.Light)

    // Colour
    readonly property color win: dark ? "#14171c" : "#e1e4ea"
    readonly property color pane: dark ? "#1a1e24" : "#e9ecf0"
    readonly property color term: dark ? "#0d0f12" : "#f8f9fb"
    readonly property color border: dark ? "#2c323b" : "#c5ccd6"
    readonly property color bstrong: dark ? "#4a5361" : "#a3adba"
    readonly property color text: dark ? "#e6e9ef" : "#232831"
    readonly property color soft: dark ? "#c9cfd8" : "#3a414c"
    readonly property color muted: dark ? "#9aa3b2" : "#565d6a"
    readonly property color accent: dark ? "#62a9ef" : "#005db9"
    readonly property color on: dark ? "#0d0f12" : "#ffffff"
    readonly property color sel: dark ? "#203f5f" : "#bfd2e6"
    readonly property color seli: dark ? "#262e3a" : "#d6dce4"
    readonly property color pos: dark ? "#36c888" : "#146c43"
    readonly property color warn: dark ? "#feca6e" : "#84550b"
    readonly property color neg: dark ? "#f15e5f" : "#a11620"
    // Remote screens keep their aspect ratio on a dark surround in both schemes (DESIGN, rule 9).
    readonly property color screenSurround: "#0d0f12"
    readonly property color transparent: "transparent"

    // Type (pixel sizes; nothing smaller than 11)
    readonly property string fontUi: "Ubuntu Sans"
    readonly property int sizeBody: 14
    readonly property int sizeUi: 13
    readonly property int sizeSmall: 12
    readonly property int weightStrong: Font.Medium

    // Size and shape
    readonly property int stripHeight: 44
    readonly property int tabWidth: 176
    readonly property int tabHeight: 36
    readonly property int tabBar: 2
    readonly property int paneWidth: 264
    readonly property int rowHeight: 28
    readonly property int indent: 16
    readonly property int inputHeight: 30
    readonly property int radius: 6
    readonly property int statusBar: 28
    readonly property int selectionBar: 3
    readonly property int focusRing: 2
    readonly property int mark: 10
    readonly property int markRing: 2
    readonly property int chevron: 10
    readonly property int scrollIndicator: 6
    readonly property int scrollIndicatorMin: 24
    readonly property int spinner: 12
    readonly property int surround: 4
    readonly property int space4: 4
    readonly property int space6: 6
    readonly property int space8: 8
    readonly property int space10: 10
    readonly property int space12: 12
    readonly property int space16: 16

    // Duration
    readonly property int spinnerTurn: 1000
}
