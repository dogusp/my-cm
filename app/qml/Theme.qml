pragma Singleton
import QtQuick
import MyCm

// Every colour, type style and size the interface draws with: the tokens of docs/DESIGN.md
// ("Tokens"), with the same names and values (tests/theme_tokens.rs fails on any drift). Views
// and controls take every value from here; none is written inline.
//
// Light or dark is decided by the core (Shell.dark: the desktop's preference from the Settings
// portal, or --color-scheme) and switches at run time.
//
// Keep one token per line, in the forms below: the token test reads this file.
QtObject {
    id: theme

    readonly property bool dark: Shell.dark

    // ---- Colour (DESIGN.md, "Colour"): dark, light ---------------------------------------
    readonly property color win: dark ? "#14171c" : "#e1e4ea"
    readonly property color pane: dark ? "#1a1e24" : "#e9ecf0"
    readonly property color raised: dark ? "#232830" : "#e9ecf0"
    readonly property color term: dark ? "#0d0f12" : "#f8f9fb"
    readonly property color tfg: dark ? "#d7dce4" : "#232831"
    readonly property color border: dark ? "#2c323b" : "#c5ccd6"
    readonly property color bstrong: dark ? "#4a5361" : "#a3adba"
    readonly property color text: dark ? "#e6e9ef" : "#232831"
    readonly property color soft: dark ? "#c9cfd8" : "#3a414c"
    readonly property color muted: dark ? "#9aa3b2" : "#565d6a"
    readonly property color faint: dark ? "#6b7381" : "#7d8592"
    readonly property color accent: dark ? "#62a9ef" : "#005db9"
    readonly property color on: dark ? "#0d0f12" : "#ffffff"
    readonly property color sel: dark ? "#203f5f" : "#bfd2e6"
    readonly property color seli: dark ? "#262e3a" : "#d6dce4"
    readonly property color pos: dark ? "#36c888" : "#146c43"
    readonly property color warn: dark ? "#feca6e" : "#84550b"
    readonly property color neg: dark ? "#f15e5f" : "#a11620"
    readonly property color hl: dark ? "#5c4a14" : "#f3dfa6"
    readonly property color tint: dark ? Qt.rgba(20 / 255, 23 / 255, 28 / 255, 0.45) : Qt.rgba(225 / 255, 228 / 255, 234 / 255, 0.45)
    readonly property color scrim: dark ? Qt.rgba(0 / 255, 0 / 255, 0 / 255, 0.40) : Qt.rgba(35 / 255, 40 / 255, 49 / 255, 0.20)

    // ---- Type (DESIGN.md, "Type"): weight, pixel size / line height -----------------------
    readonly property string fontSans: "Ubuntu Sans"
    readonly property string fontMono: "Ubuntu Sans Mono"
    readonly property TypeStyle titleL: TypeStyle { family: theme.fontSans; weight: 600; size: 20; line: 26 }
    readonly property TypeStyle titleM: TypeStyle { family: theme.fontSans; weight: 600; size: 18; line: 24 }
    readonly property TypeStyle titleS: TypeStyle { family: theme.fontSans; weight: 600; size: 16; line: 20 }
    readonly property TypeStyle body: TypeStyle { family: theme.fontSans; weight: 400; size: 14; line: 20; proseLine: 21 }
    readonly property TypeStyle bodyStrong: TypeStyle { family: theme.fontSans; weight: 500; size: 14; line: 20 }
    readonly property TypeStyle ui: TypeStyle { family: theme.fontSans; weight: 400; size: 13; line: 18 }
    readonly property TypeStyle uiStrong: TypeStyle { family: theme.fontSans; weight: 500; size: 13; line: 18 }
    readonly property TypeStyle small: TypeStyle { family: theme.fontSans; weight: 400; size: 12; line: 16; proseLine: 17 }
    readonly property TypeStyle smallStrong: TypeStyle { family: theme.fontSans; weight: 500; size: 12; line: 16 }
    readonly property TypeStyle key: TypeStyle { family: theme.fontSans; weight: 500; size: 11; line: 14 }
    readonly property TypeStyle badge: TypeStyle { family: theme.fontMono; weight: 500; size: 11; line: 15 }
    readonly property TypeStyle mono: TypeStyle { family: theme.fontMono; weight: 400; size: 13; line: 18 }

    // ---- Size and shape (DESIGN.md, "Size and shape"), logical pixels ---------------------
    // Title bar / tab strip
    readonly property int titleBarHeight: 44
    // Tab
    readonly property int tabWidth: 176
    readonly property int tabHeight: 36
    readonly property int tabRadius: 6
    readonly property int tabAccentBar: 2
    // Connection pane
    readonly property int paneWidth: 264
    // Tree row
    readonly property int rowHeight: 28
    readonly property int indent: 16
    readonly property int badgeWidth: 32
    // Buttons and inputs
    readonly property int controlHeight: 30
    readonly property int controlRadius: 6
    readonly property int controlPadding: 12
    // Icon buttons
    readonly property int iconButtonSize: 30
    readonly property int iconSize: 16
    readonly property real iconStroke: 1.8
    // Dialogs and cards
    readonly property int dialogRadius: 12
    readonly property int dialogPaddingVertical: 28
    readonly property int dialogPaddingHorizontal: 32
    // Window
    readonly property int windowRadius: 8
    readonly property int windowBorder: 1
    // Spacing
    readonly property int space4: 4
    readonly property int space6: 6
    readonly property int space8: 8
    readonly property int space10: 10
    readonly property int space12: 12
    readonly property int space16: 16
    readonly property int space24: 24
    readonly property int space32: 32
    // Status bar
    readonly property int statusBarHeight: 28
    // Focus, resizing, empty state, tooltips
    readonly property int focusRing: 2
    readonly property int resizeGrip: 6
    readonly property int resizeCorner: 10
    readonly property int splitGrip: 8
    readonly property int iconLarge: 24
    readonly property int emptyTile: 56
    readonly property int toolTipDelay: 600
    // Selection, marks, badges (tree rows)
    readonly property int selectionBar: 3
    readonly property int outline: 1
    readonly property int markSize: 8
    readonly property int badgeHeight: 15
    readonly property int badgeRadius: 4
    // Inputs
    readonly property int inputEdge: 1
    // Menus
    readonly property int menuItemHeight: 32
    readonly property int menuPadding: 4
    readonly property int menuRadius: 8
    readonly property int menuWidth: 270
    // In-window message
    readonly property int messageHeight: 48
    readonly property int messageLines: 3
    readonly property int messageRadius: 8
    readonly property int messageMargin: 16
    // Key caps
    readonly property int keyCapHeight: 18
    readonly property int keyCapRadius: 4
    readonly property int keyCapPadding: 6
    // Scroll bar
    readonly property int scrollBar: 6

    // ---- Not a DESIGN token -----------------------------------------------------------------
    // Listed with its reason in the token test (tests/theme_tokens.rs).
    readonly property color transparent: "transparent"
}
