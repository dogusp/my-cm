#include "treerow.h"

#include <QtGui/QAccessible>
// Private: the only way to keep everything Qt Quick reports for an item and add one attribute.
#include <QtQuick/private/qaccessiblequickitem_p.h>

namespace {

class AccessibleTreeRow : public QAccessibleQuickItem
{
public:
    explicit AccessibleTreeRow(TreeRowItem *row) : QAccessibleQuickItem(row) { }

    QList<QAccessible::Attribute> attributeKeys() const override
    {
        QList<QAccessible::Attribute> keys = QAccessibleQuickItem::attributeKeys();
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

QAccessibleInterface *treeRowFactory(const QString &className, QObject *object)
{
    if (className == QLatin1StringView("TreeRowItem")) {
        if (auto *row = qobject_cast<TreeRowItem *>(object))
            return new AccessibleTreeRow(row);
    }
    return nullptr;
}

} // namespace

void TreeRowItem::setLevel(int level)
{
    if (level == m_level)
        return;
    m_level = level;
    emit levelChanged();
}

void TreeRowItem::installAccessibleFactory()
{
    // Factories installed later are asked first (QAccessible::queryAccessibleInterface), so
    // this one wins over Qt Quick's for TreeRowItem only.
    QAccessible::installFactory(treeRowFactory);
}
