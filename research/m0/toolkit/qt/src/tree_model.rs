//! The connection tree as a Rust `QAbstractItemModel` (cxx-qt), shown by Qt Quick's `TreeView`.
//!
//! 20 folders × 10 sub-folders × 49 leaves = 10,020 nodes (SPEC "The program"). Names are
//! made up; nothing here is a real host.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++Qt" {
        include!(<QtCore/QAbstractItemModel>);
        #[qobject]
        type QAbstractItemModel;
    }

    unsafe extern "C++" {
        include!("cxx-qt-lib/qhash.h");
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;
        include!("cxx-qt-lib/qvariant.h");
        type QVariant = cxx_qt_lib::QVariant;
        include!("cxx-qt-lib/qmodelindex.h");
        type QModelIndex = cxx_qt_lib::QModelIndex;
        include!("cxx-qt-lib/qtypes.h");
        type quintptr = cxx_qt_lib::quintptr;
    }

    extern "RustQt" {
        #[qobject]
        #[base = QAbstractItemModel]
        #[qml_element]
        #[qproperty(i32, node_count, cxx_name = "nodeCount")]
        type TreeModel = super::TreeModelRust;
    }

    unsafe extern "RustQt" {
        #[inherit]
        #[cxx_name = "createIndex"]
        fn create_index(self: &TreeModel, row: i32, column: i32, id: quintptr) -> QModelIndex;
    }

    extern "RustQt" {
        #[cxx_override]
        fn index(self: &TreeModel, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex;

        #[cxx_override]
        #[cxx_name = "parent"]
        fn parent_of(self: &TreeModel, child: &QModelIndex) -> QModelIndex;

        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &TreeModel, parent: &QModelIndex) -> i32;

        #[cxx_override]
        #[cxx_name = "columnCount"]
        fn column_count(self: &TreeModel, parent: &QModelIndex) -> i32;

        #[cxx_override]
        #[cxx_name = "hasChildren"]
        fn has_children(self: &TreeModel, parent: &QModelIndex) -> bool;

        #[cxx_override]
        fn data(self: &TreeModel, index: &QModelIndex, role: i32) -> QVariant;

        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &TreeModel) -> QHash_i32_QByteArray;
    }
}

use cxx_qt_lib::{
    QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant, quintptr,
};

/// Status of a connection, shown by shape (filled circle, ring, triangle), never colour alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    None = 0,
    Connected = 1,
    Connecting = 2,
    Lost = 3,
}

pub struct Node {
    pub name: String,
    pub status: Status,
    pub parent: Option<u32>,
    pub row: u32,
    pub children: Vec<u32>,
}

pub struct Tree {
    pub nodes: Vec<Node>,
    pub roots: Vec<u32>,
}

pub const FOLDERS: u32 = 20;
pub const SUBFOLDERS: u32 = 10;
pub const LEAVES: u32 = 49;

impl Tree {
    pub fn generate() -> Tree {
        let mut nodes =
            Vec::with_capacity((FOLDERS + FOLDERS * SUBFOLDERS * (1 + LEAVES)) as usize);
        let mut roots = Vec::with_capacity(FOLDERS as usize);
        for f in 0..FOLDERS {
            let fid = nodes.len() as u32;
            nodes.push(Node {
                name: format!("Site {:02}", f + 1),
                status: Status::None,
                parent: None,
                row: f,
                children: Vec::new(),
            });
            roots.push(fid);
            for s in 0..SUBFOLDERS {
                let sid = nodes.len() as u32;
                nodes.push(Node {
                    name: format!("Group {:02}-{:02}", f + 1, s + 1),
                    status: Status::None,
                    parent: Some(fid),
                    row: s,
                    children: Vec::new(),
                });
                nodes[fid as usize].children.push(sid);
                for l in 0..LEAVES {
                    let lid = nodes.len() as u32;
                    let status = match (f * 7 + s * 3 + l) % 11 {
                        0 => Status::Lost,
                        1 | 2 => Status::Connecting,
                        3..=5 => Status::Connected,
                        _ => Status::None,
                    };
                    nodes.push(Node {
                        name: format!("server-{:02}-{:02}-{:02}.example.test", f + 1, s + 1, l + 1),
                        status,
                        parent: Some(sid),
                        row: l,
                        children: Vec::new(),
                    });
                    nodes[sid as usize].children.push(lid);
                }
            }
        }
        Tree { nodes, roots }
    }

    fn children_of(&self, parent: Option<u32>) -> &[u32] {
        match parent {
            None => &self.roots,
            Some(id) => self.nodes.get(id as usize).map_or(&[], |n| &n.children),
        }
    }
}

pub struct TreeModelRust {
    tree: Tree,
    node_count: i32,
}

impl Default for TreeModelRust {
    fn default() -> Self {
        let tree = Tree::generate();
        let node_count = tree.nodes.len() as i32;
        Self { tree, node_count }
    }
}

const ROLE_STATUS: i32 = 0x0101;
const ROLE_FOLDER: i32 = 0x0102;
const ROLE_STATUS_TEXT: i32 = 0x0103;

impl qobject::TreeModel {
    fn node_of(&self, index: &QModelIndex) -> Option<u32> {
        if index.is_valid() {
            Some(index.internal_id() as u32)
        } else {
            None
        }
    }

    pub fn index(&self, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex {
        if column != 0 || row < 0 {
            return QModelIndex::default();
        }
        match self
            .tree
            .children_of(self.node_of(parent))
            .get(row as usize)
        {
            Some(id) => self.create_index(row, 0, quintptr::from(*id as usize)),
            None => QModelIndex::default(),
        }
    }

    pub fn parent_of(&self, child: &QModelIndex) -> QModelIndex {
        let Some(id) = self.node_of(child) else {
            return QModelIndex::default();
        };
        match self.tree.nodes.get(id as usize).and_then(|n| n.parent) {
            Some(pid) => {
                let row = self.tree.nodes[pid as usize].row as i32;
                self.create_index(row, 0, quintptr::from(pid as usize))
            }
            None => QModelIndex::default(),
        }
    }

    pub fn row_count(&self, parent: &QModelIndex) -> i32 {
        if parent.is_valid() && parent.column() != 0 {
            return 0;
        }
        self.tree.children_of(self.node_of(parent)).len() as i32
    }

    pub fn column_count(&self, _parent: &QModelIndex) -> i32 {
        1
    }

    pub fn has_children(&self, parent: &QModelIndex) -> bool {
        self.row_count(parent) > 0
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Some(node) = self
            .node_of(index)
            .and_then(|id| self.tree.nodes.get(id as usize))
        else {
            return QVariant::default();
        };
        match role {
            0 => QVariant::from(&QString::from(node.name.as_str())),
            ROLE_STATUS => QVariant::from(&(node.status as i32)),
            ROLE_FOLDER => QVariant::from(&!node.children.is_empty()),
            ROLE_STATUS_TEXT => QVariant::from(&QString::from(match node.status {
                Status::None => "",
                Status::Connected => "connected",
                Status::Connecting => "connecting",
                Status::Lost => "connection lost",
            })),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(0, QByteArray::from("display"));
        roles.insert(ROLE_STATUS, QByteArray::from("status"));
        roles.insert(ROLE_FOLDER, QByteArray::from("folder"));
        roles.insert(ROLE_STATUS_TEXT, QByteArray::from("statusText"));
        roles
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_has_the_spec_shape() {
        let t = Tree::generate();
        assert_eq!(t.nodes.len(), 10_020);
        assert_eq!(t.roots.len(), 20);
        assert!(
            t.roots
                .iter()
                .all(|r| t.nodes[*r as usize].children.len() == 10)
        );
        for n in &t.nodes {
            for (row, c) in n.children.iter().enumerate() {
                assert_eq!(t.nodes[*c as usize].row as usize, row);
            }
        }
    }
}
