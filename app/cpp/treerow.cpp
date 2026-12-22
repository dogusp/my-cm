// SPDX-License-Identifier: GPL-3.0-or-later
#include "treerow.h"

void TreeRowItem::setLevel(int level)
{
    if (level < 1 || level == m_level)
        return;
    m_level = level;
    emit levelChanged();
}
