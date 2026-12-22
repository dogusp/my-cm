pragma Singleton
import QtQuick

// Our icon set: SVG path data on a 16×16 grid, drawn as strokes of Theme.iconStroke by Icon
// and tinted from Theme (DESIGN.md, "Icon buttons: icons 16 px, stroke 1.8"). Paths, not image
// files, so they stay sharp at every scale and take their colour from the scheme in force.
QtObject {
    // Show or hide the connection pane: a window with a side bar.
    readonly property string pane: "M 3 2.5 H 13 A 1.5 1.5 0 0 1 14.5 4 V 12 A 1.5 1.5 0 0 1 13 13.5 H 3 A 1.5 1.5 0 0 1 1.5 12 V 4 A 1.5 1.5 0 0 1 3 2.5 Z M 6 2.5 V 13.5"
    readonly property string minimize: "M 4 8 H 12"
    readonly property string maximize: "M 4.5 3 H 11.5 A 1.5 1.5 0 0 1 13 4.5 V 11.5 A 1.5 1.5 0 0 1 11.5 13 H 4.5 A 1.5 1.5 0 0 1 3 11.5 V 4.5 A 1.5 1.5 0 0 1 4.5 3 Z"
    readonly property string restore: "M 3 6 H 10 V 13 H 3 Z M 6 6 V 3 H 13 V 10 H 10"
    readonly property string close: "M 4 4 L 12 12 M 12 4 L 4 12"
    // A folder's expander: pointing right when collapsed; turned a quarter when expanded.
    readonly property string chevron: "M 6 4 L 10 8 L 6 12"
    readonly property string folder: "M 2 4.5 A 1 1 0 0 1 3 3.5 H 6.2 L 7.7 5 H 13 A 1 1 0 0 1 14 6 V 12 A 1 1 0 0 1 13 13 H 3 A 1 1 0 0 1 2 12 Z"
    // The filter field: a funnel.
    readonly property string filter: "M 2.5 3.5 H 13.5 L 9.5 8.5 V 13 L 6.5 11.5 V 8.5 Z"
    // A source my-cm may not write.
    readonly property string lock: "M 4.5 7.5 H 11.5 A 1 1 0 0 1 12.5 8.5 V 12.5 A 1 1 0 0 1 11.5 13.5 H 4.5 A 1 1 0 0 1 3.5 12.5 V 8.5 A 1 1 0 0 1 4.5 7.5 Z M 5.5 7.5 V 5.5 A 2.5 2.5 0 0 1 10.5 5.5 V 7.5"
    // The empty session area: a shell prompt.
    readonly property string terminal: "M 3 4.5 L 7 8 L 3 11.5 M 8.5 12 H 13"
}
