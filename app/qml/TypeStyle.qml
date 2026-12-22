import QtQuick

// One type style of docs/DESIGN.md ("Type"): font family, weight, pixel size and line height.
// Theme holds one of these per style; Label draws with it.
QtObject {
    required property string family
    required property int weight
    required property int size
    required property int line
    // Line height in running prose, where DESIGN gives one ("21 in prose"); else the line.
    property int proseLine: line
}
