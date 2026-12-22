// The root item of a connection-tree row: a plain QQuickItem that carries the row's depth, so
// the accessibility layer can report it as the AT-SPI "level" attribute.
//
// Qt Quick 6.12 has no QML way to set an accessible attribute: QAccessibleQuickItem only ever
// reports "locale". The level is added by an accessibility factory that wraps rows in a
// subclass of QAccessibleQuickItem, which is private Qt API (see RESULTS.md, test 3).
#pragma once

#include <QtQml/qqmlregistration.h>
#include <QtQuick/QQuickItem>

class TreeRowItem : public QQuickItem
{
    Q_OBJECT
    QML_ELEMENT
    // 1-based tree level, as ARIA and AT-SPI count it.
    Q_PROPERTY(int level READ level WRITE setLevel NOTIFY levelChanged)

public:
    using QQuickItem::QQuickItem;

    int level() const { return m_level; }
    void setLevel(int level);

    // Installs the accessibility factory; call once, after the QtQuick module has loaded.
    static void installAccessibleFactory();

Q_SIGNALS:
    void levelChanged();

private:
    int m_level = 1;
};
