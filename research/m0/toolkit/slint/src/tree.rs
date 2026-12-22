// SPDX-License-Identifier: GPL-3.0-or-later
//! The 10,020-node connection tree of the spike, flattened for a virtualised `ListView`.
//!
//! The nodes live in one `Vec`; the model exposes only the visible rows (an expanded folder's
//! descendants follow it). Expanding or collapsing one folder splices the visible list and
//! reports exactly the inserted or removed range, so Slint only re-creates what changed.
//! Expanding or collapsing everything rebuilds the list and resets the model.

use std::cell::RefCell;

use slint::{Model, ModelNotify, ModelTracker, SharedString};

use crate::TreeRow;

pub const TOP_FOLDERS: usize = 20;
pub const SUB_FOLDERS: usize = 10;
pub const LEAVES: usize = 49;

struct Node {
    name: SharedString,
    level: u8,
    parent: Option<u32>,
    /// Child node indices, in order.
    children: Vec<u32>,
    status: u8,
}

impl Node {
    fn is_folder(&self) -> bool {
        !self.children.is_empty()
    }
}

pub struct TreeModel {
    nodes: Vec<Node>,
    roots: Vec<u32>,
    expanded: RefCell<Vec<bool>>,
    visible: RefCell<Vec<u32>>,
    notify: ModelNotify,
}

impl TreeModel {
    /// Builds 20 folders × 10 sub-folders × 49 leaves, all collapsed.
    pub fn new() -> Self {
        let total = TOP_FOLDERS + TOP_FOLDERS * SUB_FOLDERS + TOP_FOLDERS * SUB_FOLDERS * LEAVES;
        let mut nodes = Vec::with_capacity(total);
        let mut roots = Vec::with_capacity(TOP_FOLDERS);
        let mut leaf_counter = 0usize;
        for f in 0..TOP_FOLDERS {
            let folder = nodes.len() as u32;
            roots.push(folder);
            nodes.push(Node {
                name: format!("Site {:02}", f + 1).into(),
                level: 0,
                parent: None,
                children: Vec::with_capacity(SUB_FOLDERS),
                status: 0,
            });
            for s in 0..SUB_FOLDERS {
                let sub = nodes.len() as u32;
                nodes[folder as usize].children.push(sub);
                nodes.push(Node {
                    name: format!("Group {:02}.{:02}", f + 1, s + 1).into(),
                    level: 1,
                    parent: Some(folder),
                    children: Vec::with_capacity(LEAVES),
                    status: 0,
                });
                for l in 0..LEAVES {
                    let leaf = nodes.len() as u32;
                    nodes[sub as usize].children.push(leaf);
                    // A deterministic mix of the three states.
                    let status = if leaf_counter % 7 == 3 {
                        2
                    } else if leaf_counter % 5 == 1 {
                        1
                    } else {
                        0
                    };
                    leaf_counter += 1;
                    nodes.push(Node {
                        name: format!("node-{:02}-{:02}-{:02}", f + 1, s + 1, l + 1).into(),
                        level: 2,
                        parent: Some(sub),
                        children: Vec::new(),
                        status,
                    });
                }
            }
        }
        debug_assert_eq!(nodes.len(), total);
        let expanded = vec![false; nodes.len()];
        let visible = roots.clone();
        Self {
            nodes,
            roots,
            expanded: RefCell::new(expanded),
            visible: RefCell::new(visible),
            notify: ModelNotify::default(),
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    fn node_at(&self, row: usize) -> Option<u32> {
        self.visible.borrow().get(row).copied()
    }

    pub fn is_folder(&self, row: usize) -> bool {
        self.node_at(row)
            .is_some_and(|n| self.nodes[n as usize].is_folder())
    }

    pub fn is_expanded(&self, row: usize) -> bool {
        self.node_at(row)
            .is_some_and(|n| self.expanded.borrow()[n as usize])
    }

    /// Row of the parent of the node at `row`, if any.
    pub fn parent_row(&self, row: usize) -> Option<usize> {
        let node = self.node_at(row)?;
        let parent = self.nodes[node as usize].parent?;
        // The parent is visible and precedes its children.
        let visible = self.visible.borrow();
        visible[..row].iter().rposition(|&n| n == parent)
    }

    /// Appends the visible subtree under `node` (not `node` itself) to `out`.
    fn push_visible_descendants(&self, node: u32, expanded: &[bool], out: &mut Vec<u32>) {
        for &child in &self.nodes[node as usize].children {
            out.push(child);
            if expanded[child as usize] {
                self.push_visible_descendants(child, expanded, out);
            }
        }
    }

    /// Number of visible rows below `row` that belong to its subtree.
    fn visible_subtree_len(&self, row: usize) -> usize {
        let visible = self.visible.borrow();
        let level = self.nodes[visible[row] as usize].level;
        visible[row + 1..]
            .iter()
            .take_while(|&&n| self.nodes[n as usize].level > level)
            .count()
    }

    /// Expands or collapses the folder at `row`. Returns false if `row` is not a folder.
    pub fn set_expanded(&self, row: usize, expand: bool) -> bool {
        let Some(node) = self.node_at(row) else {
            return false;
        };
        if !self.nodes[node as usize].is_folder() {
            return false;
        }
        if self.expanded.borrow()[node as usize] == expand {
            return true;
        }
        if expand {
            self.expanded.borrow_mut()[node as usize] = true;
            let mut inserted = Vec::new();
            self.push_visible_descendants(node, &self.expanded.borrow(), &mut inserted);
            let count = inserted.len();
            self.visible.borrow_mut().splice(row + 1..row + 1, inserted);
            self.notify.row_changed(row);
            self.notify.row_added(row + 1, count);
        } else {
            let count = self.visible_subtree_len(row);
            self.expanded.borrow_mut()[node as usize] = false;
            self.visible.borrow_mut().drain(row + 1..row + 1 + count);
            self.notify.row_changed(row);
            self.notify.row_removed(row + 1, count);
        }
        true
    }

    pub fn toggle(&self, row: usize) -> bool {
        let expand = !self.is_expanded(row);
        self.set_expanded(row, expand)
    }

    /// Expands (or collapses) every folder and resets the model.
    pub fn set_all_expanded(&self, expand: bool) {
        {
            let mut expanded = self.expanded.borrow_mut();
            for (i, node) in self.nodes.iter().enumerate() {
                expanded[i] = expand && node.is_folder();
            }
        }
        let mut visible = Vec::with_capacity(if expand {
            self.nodes.len()
        } else {
            self.roots.len()
        });
        {
            let expanded = self.expanded.borrow();
            for &root in &self.roots {
                visible.push(root);
                if expanded[root as usize] {
                    self.push_visible_descendants(root, &expanded, &mut visible);
                }
            }
        }
        *self.visible.borrow_mut() = visible;
        self.notify.reset();
    }
}

impl Model for TreeModel {
    type Data = TreeRow;

    fn row_count(&self) -> usize {
        self.visible.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<TreeRow> {
        let node = self.node_at(row)?;
        let n = &self.nodes[node as usize];
        Some(TreeRow {
            name: n.name.clone(),
            level: i32::from(n.level),
            folder: n.is_folder(),
            expanded: self.expanded.borrow()[node as usize],
            status: i32::from(n.status),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_expand_all() {
        let t = TreeModel::new();
        assert_eq!(t.node_count(), 10_020);
        assert_eq!(t.row_count(), 20);
        t.set_all_expanded(true);
        assert_eq!(t.row_count(), 10_020);
        t.set_all_expanded(false);
        assert_eq!(t.row_count(), 20);
    }

    #[test]
    fn expand_collapse_one() {
        let t = TreeModel::new();
        assert!(t.set_expanded(0, true));
        assert_eq!(t.row_count(), 30);
        assert!(t.set_expanded(1, true));
        assert_eq!(t.row_count(), 79);
        assert_eq!(t.parent_row(2), Some(1));
        assert_eq!(t.parent_row(1), Some(0));
        // Collapsing the top folder hides the expanded sub-folder too, and remembers it.
        assert!(t.set_expanded(0, false));
        assert_eq!(t.row_count(), 20);
        assert!(t.set_expanded(0, true));
        assert_eq!(t.row_count(), 79);
        assert!(!t.set_expanded(2, true), "a leaf is not a folder");
    }
}
