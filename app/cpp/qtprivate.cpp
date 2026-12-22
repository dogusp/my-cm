// SPDX-License-Identifier: GPL-3.0-or-later
//
// The one use of Qt's private API in my-cm; see qtprivate.h for why and how it is pinned.
#include "qtprivate.h"
#include "treerow.h"

#include <QtCore/QString>
#include <QtCore/QtGlobal>
#include <QtGui/QAccessible>
#include <QtGui/QWindow>
#include <QtQuick/QQuickItem>

#include <algorithm>

#include <QtQuick/private/qaccessiblequickitem_p.h>
#include <QtWaylandClient/private/qwaylandwindow_p.h>

// The private API below changes between minor versions of Qt without notice. Check every use
// against the new qwaylandwindow_p.h (and qwaylandxdgshell_p.h for what the surface does with
// the token) and qaccessiblequickitem_p.h before widening this.
#if QT_VERSION < QT_VERSION_CHECK(6, 12, 0) || QT_VERSION >= QT_VERSION_CHECK(6, 13, 0)
#error "cpp/qtprivate.cpp uses Qt 6.12's private QtWaylandClient API: check it for this Qt"
#endif

namespace mycm::qtprivate {

bool runtimeMatches()
{
    const QByteArray running(qVersion());
    const QList<QByteArray> parts = running.split('.');
    if (parts.size() < 2)
        return false;
    bool majorOk = false;
    bool minorOk = false;
    const int major = parts.at(0).toInt(&majorOk);
    const int minor = parts.at(1).toInt(&minorOk);
    return majorOk && minorOk && major == QT_VERSION_MAJOR && minor == QT_VERSION_MINOR;
}

TokenOutcome setWaylandActivationToken(QWindow *window, const QString &token)
{
    if (!window || !window->handle())
        return TokenOutcome::NoShellSurface;
    // Checked, not assumed: on the Wayland platform every platform window is a QWaylandWindow,
    // but nothing here relies on the caller for that.
    auto *waylandWindow = dynamic_cast<QtWaylandClient::QWaylandWindow *>(window->handle());
    // Without a shell surface Qt 6.12 drops the token with a warning; say so instead.
    if (!waylandWindow || !waylandWindow->shellSurface())
        return TokenOutcome::NoShellSurface;
    waylandWindow->setXdgActivationToken(token);
    return TokenOutcome::Set;
}

namespace {

// What Qt Quick reports for a tree row, and its level.
class AccessibleTreeRow : public QAccessibleQuickItem
{
public:
    explicit AccessibleTreeRow(TreeRowItem *row) : QAccessibleQuickItem(row) { }

    QList<QAccessible::Attribute> attributeKeys() const override
    {
        QList<QAccessible::Attribute> keys = QAccessibleQuickItem::attributeKeys();
        if (!keys.contains(QAccessible::Attribute::Level))
            keys.append(QAccessible::Attribute::Level);
        return keys;
    }

    QVariant attributeValue(QAccessible::Attribute key) const override
    {
        if (key == QAccessible::Attribute::Level) {
            if (auto *row = qobject_cast<TreeRowItem *>(object()))
                return row->level();
        }
        return QAccessibleQuickItem::attributeValue(key);
    }
};

// The connection tree's list, whose rows screen readers get in the order they are shown.
// Qt Quick gives a list's children in the order of its delegates as items, which a list that
// reuses delegates scrambles (a row scrolled in takes the place of one scrolled out), and it
// counts the delegates kept for reuse, hidden. Here the rows are the shown TreeRowItems, top
// to bottom, followed by the list's other accessible children (its scroll bar).
class AccessibleTreeList : public QAccessibleQuickItem
{
public:
    explicit AccessibleTreeList(QQuickItem *list) : QAccessibleQuickItem(list) { }

    int childCount() const override { return int(rows().size()) + int(others().size()); }

    QAccessibleInterface *child(int index) const override
    {
        if (index < 0)
            return nullptr;
        const QList<QQuickItem *> shown = rows();
        if (index < shown.size())
            return QAccessible::queryAccessibleInterface(shown.at(index));
        const QList<QAccessibleInterface *> rest = others();
        index -= int(shown.size());
        return index < rest.size() ? rest.at(index) : nullptr;
    }

    int indexOfChild(const QAccessibleInterface *child) const override
    {
        if (!child)
            return -1;
        const QList<QQuickItem *> shown = rows();
        for (int i = 0; i < shown.size(); ++i) {
            if (child->object() == shown.at(i))
                return i;
        }
        const QList<QAccessibleInterface *> rest = others();
        for (int i = 0; i < rest.size(); ++i) {
            if (rest.at(i) == child)
                return int(shown.size()) + i;
        }
        return -1;
    }

private:
    // The rows shown, top to bottom.
    QList<QQuickItem *> rows() const
    {
        QList<QQuickItem *> shown;
        auto *list = qobject_cast<QQuickItem *>(object());
        auto *content = list ? list->property("contentItem").value<QQuickItem *>() : nullptr;
        if (!content)
            return shown;
        const QList<QQuickItem *> children = content->childItems();
        for (QQuickItem *child : children) {
            if (qobject_cast<TreeRowItem *>(child) && child->isVisible())
                shown.append(child);
        }
        std::stable_sort(shown.begin(), shown.end(),
                         [](const QQuickItem *a, const QQuickItem *b) { return a->y() < b->y(); });
        return shown;
    }

    // Qt Quick's children of the list that are not rows.
    QList<QAccessibleInterface *> others() const
    {
        QList<QAccessibleInterface *> rest;
        const int count = QAccessibleQuickItem::childCount();
        for (int i = 0; i < count; ++i) {
            QAccessibleInterface *child = QAccessibleQuickItem::child(i);
            if (child && !qobject_cast<TreeRowItem *>(child->object()))
                rest.append(child);
        }
        return rest;
    }
};

// The QML property that marks the connection tree's list (ConnectionPane.qml).
constexpr const char *rowsInOrderProperty = "accessibleRowsInOrder";

QAccessibleInterface *treeRowFactory(const QString &className, QObject *object)
{
    // QML types derived from TreeRowItem have their own class names; the cast decides.
    Q_UNUSED(className);
    if (auto *row = qobject_cast<TreeRowItem *>(object))
        return new AccessibleTreeRow(row);
    if (object && object->inherits("QQuickItemView")
        && object->property(rowsInOrderProperty).toBool()) {
        if (auto *list = qobject_cast<QQuickItem *>(object))
            return new AccessibleTreeList(list);
    }
    return nullptr;
}

} // namespace

void installTreeRowAccessibility()
{
    static bool installed = false;
    if (installed)
        return;
    installed = true;
    // Factories installed later are asked first (QAccessible::queryAccessibleInterface), so
    // this one answers for tree rows and leaves every other item to Qt Quick's.
    QAccessible::installFactory(treeRowFactory);
}

} // namespace mycm::qtprivate
