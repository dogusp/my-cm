import QtQuick
import MyCm

// Our text. Always plain text: names, banners and anything from a server or a shared source
// may be written by an attacker and must never be read as markup (DESIGN.md, principle 7).
// The Text inside is not reachable from outside, so its format cannot be changed.
Item {
    id: label

    property alias text: content.text
    // A type style from Theme (Theme.ui, Theme.titleL…).
    property TypeStyle style: Theme.ui
    property alias color: content.color
    property alias elide: content.elide
    property alias wrapMode: content.wrapMode
    property alias horizontalAlignment: content.horizontalAlignment
    property alias maximumLineCount: content.maximumLineCount
    // Use the style's line height for running prose ("21 in prose").
    property bool prose: false

    implicitWidth: content.implicitWidth
    implicitHeight: content.implicitHeight

    Accessible.role: Accessible.StaticText
    Accessible.name: content.text

    Text {
        id: content
        anchors.fill: parent
        textFormat: Text.PlainText
        color: Theme.text
        elide: Text.ElideRight
        verticalAlignment: Text.AlignVCenter
        font.family: label.style.family
        font.weight: label.style.weight
        font.pixelSize: label.style.size
        lineHeightMode: Text.FixedHeight
        lineHeight: label.prose ? label.style.proseLine : label.style.line
        Accessible.ignored: true
    }
}
