// SPDX-License-Identifier: GPL-3.0-or-later
//
// The root item of a row of the connection tree: a plain QQuickItem that carries the row's
// level in the tree, so screen readers get it as the AT-SPI "level" attribute. Qt Quick has no
// QML way to give an item an accessible attribute (QAccessibleQuickItem only reports the
// locale); cpp/qtprivate.cpp adds it for this type (ARCHITECTURE section 5, measured in
// research/m0/toolkit, test 3).
#pragma once

#include <QtQml/qqmlregistration.h>
#include <QtQuick/QQuickItem>

class TreeRowItem : public QQuickItem
{
    Q_OBJECT
    QML_ELEMENT
    // The row's level, from 1, as ARIA and AT-SPI count it.
    Q_PROPERTY(int level READ level WRITE setLevel NOTIFY levelChanged FINAL)

public:
    using QQuickItem::QQuickItem;

    int level() const { return m_level; }
    void setLevel(int level);

Q_SIGNALS:
    void levelChanged();

private:
    int m_level = 1;
};
