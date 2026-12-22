//! How a list model goes from one list of rows to another without a reset: which ranges to
//! remove, which to insert, and which rows that stayed now show something else. Qt's views keep
//! their scroll position, their current row and their delegates through such changes; a reset
//! loses all three (the `cxx-qt-bridge` skill).

use std::collections::HashMap;
use std::hash::Hash;

/// One change of a list model, in the order it is applied. Row numbers are those of the list as
/// it is at that moment (after the changes before it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelOp {
    /// Rows `first..=last` go away.
    Remove {
        /// The first row removed.
        first: usize,
        /// The last row removed.
        last: usize,
    },
    /// New rows `first..=last` come in.
    Insert {
        /// The first row inserted.
        first: usize,
        /// The last row inserted.
        last: usize,
    },
    /// Rows `first..=last` stay but show something else.
    Update {
        /// The first row changed.
        first: usize,
        /// The last row changed.
        last: usize,
    },
}

/// The changes that turn `old` into `new`. Rows are matched by `key`. The rows that stay in
/// place are the most that can (the longest increasing subsequence of their old places, in the
/// order of `new`); every other old row is removed and every other new row inserted, so a row
/// that moved is removed and inserted alone, and the rows it passed keep their delegates. A row
/// that stays is updated when `same` says its content changed. Removals and insertions come
/// first, in list order; the updates come last, numbered as in `new`. O(n log n).
pub fn diff<T, K, F, S>(old: &[T], new: &[T], key: F, same: S) -> Vec<ModelOp>
where
    K: Eq + Hash,
    F: Fn(&T) -> K,
    S: Fn(&T, &T) -> bool,
{
    let in_old: HashMap<K, usize> = old.iter().enumerate().map(|(i, r)| (key(r), i)).collect();
    // For each new row, its place in `old` when it was there.
    let from: Vec<Option<usize>> = new.iter().map(|r| in_old.get(&key(r)).copied()).collect();
    let mut kept_old = vec![false; old.len()];
    let mut kept_new = vec![false; new.len()];
    for j in longest_increasing(&from) {
        if let Some(i) = from[j] {
            kept_old[i] = true;
            kept_new[j] = true;
        }
    }

    let mut ops = Vec::new();
    let mut updated = Vec::new();
    let (mut i, mut j) = (0, 0);
    // Where the next row goes in the list as it is now.
    let mut at = 0;
    while i < old.len() || j < new.len() {
        if i < old.len() && !kept_old[i] {
            // Runs of removals at one place become one range.
            push(
                &mut ops,
                ModelOp::Remove {
                    first: at,
                    last: at,
                },
            );
            i += 1;
        } else if j < new.len() && !kept_new[j] {
            push(
                &mut ops,
                ModelOp::Insert {
                    first: at,
                    last: at,
                },
            );
            j += 1;
            at += 1;
        } else {
            // Both are kept, so they are the same row: the kept rows are in the same order on
            // both sides.
            if !same(&old[i], &new[j]) {
                updated.push(j);
            }
            i += 1;
            j += 1;
            at += 1;
        }
    }
    for row in updated {
        push(
            &mut ops,
            ModelOp::Update {
                first: row,
                last: row,
            },
        );
    }
    ops
}

/// The positions in `values` of a longest strictly increasing subsequence of its `Some`
/// values, in order (patience sorting, O(n log n)).
fn longest_increasing(values: &[Option<usize>]) -> Vec<usize> {
    // `tails[k]`: the position of the smallest last value of an increasing run of length k + 1.
    let mut tails: Vec<usize> = Vec::new();
    // For each position, the position before it in its run.
    let mut before: Vec<Option<usize>> = vec![None; values.len()];
    for (at, value) in values.iter().enumerate() {
        let Some(value) = *value else {
            continue;
        };
        let length = tails.partition_point(|&t| values[t].is_some_and(|v| v < value));
        before[at] = length.checked_sub(1).map(|k| tails[k]);
        if length == tails.len() {
            tails.push(at);
        } else {
            tails[length] = at;
        }
    }
    let mut run = Vec::with_capacity(tails.len());
    let mut next = tails.last().copied();
    while let Some(at) = next {
        run.push(at);
        next = before[at];
    }
    run.reverse();
    run
}

/// Appends `op`, joining it with the last one when they make one range.
fn push(ops: &mut Vec<ModelOp>, op: ModelOp) {
    let joined = match (ops.last_mut(), op) {
        // Each removal is at the same place: the rows after slide up.
        (Some(ModelOp::Remove { first, last }), ModelOp::Remove { first: at, .. })
            if *first == at =>
        {
            *last += 1;
            true
        }
        (Some(ModelOp::Insert { last, .. }), ModelOp::Insert { first: at, .. })
        | (Some(ModelOp::Update { last, .. }), ModelOp::Update { first: at, .. })
            if *last + 1 == at =>
        {
            *last = at;
            true
        }
        _ => false,
    };
    if !joined {
        ops.push(op);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Applies `ops` to `old` the way a list model does, taking inserted and updated rows from
    /// `new`.
    fn apply(old: &[(u32, u32)], new: &[(u32, u32)], ops: &[ModelOp]) -> Vec<(u32, u32)> {
        let mut rows: Vec<Option<(u32, u32)>> = old.iter().copied().map(Some).collect();
        for op in ops {
            match *op {
                ModelOp::Remove { first, last } => {
                    assert!(first <= last && last < rows.len(), "{op:?} on {rows:?}");
                    rows.drain(first..=last);
                }
                ModelOp::Insert { first, last } => {
                    assert!(first <= last && first <= rows.len(), "{op:?} on {rows:?}");
                    for at in first..=last {
                        rows.insert(at, None);
                    }
                }
                ModelOp::Update { first, last } => {
                    assert!(first <= last && last < rows.len(), "{op:?} on {rows:?}");
                    for row in &mut rows[first..=last] {
                        *row = None;
                    }
                }
            }
        }
        assert_eq!(rows.len(), new.len());
        rows.iter()
            .zip(new)
            .map(|(row, fresh)| row.unwrap_or(*fresh))
            .collect()
    }

    fn ops(old: &[(u32, u32)], new: &[(u32, u32)]) -> Vec<ModelOp> {
        diff(old, new, |r| r.0, |a, b| a == b)
    }

    #[test]
    fn expanding_a_folder_is_one_insertion() {
        let old = [(1, 0), (2, 0), (3, 0)];
        let new = [(1, 0), (2, 0), (20, 0), (21, 0), (3, 0)];
        assert_eq!(ops(&old, &new), [ModelOp::Insert { first: 2, last: 3 }]);
    }

    #[test]
    fn collapsing_a_folder_is_one_removal() {
        let old = [(1, 0), (2, 0), (20, 0), (21, 0), (3, 0)];
        let new = [(1, 0), (2, 0), (3, 0)];
        assert_eq!(ops(&old, &new), [ModelOp::Remove { first: 2, last: 3 }]);
    }

    #[test]
    fn a_changed_row_is_an_update_in_place() {
        let old = [(1, 0), (2, 0), (3, 0)];
        let new = [(1, 0), (2, 5), (3, 0)];
        assert_eq!(ops(&old, &new), [ModelOp::Update { first: 1, last: 1 }]);
    }

    #[test]
    fn a_row_moving_up_removes_and_inserts_only_it() {
        // The last row moves to the top: the rows it passed keep their places.
        let old: Vec<(u32, u32)> = (0..50).map(|k| (k, 0)).collect();
        let mut new = old.clone();
        new.rotate_right(1);
        let changes = ops(&old, &new);
        assert_eq!(apply(&old, &new, &changes), new);
        assert_eq!(
            changes,
            [
                ModelOp::Insert { first: 0, last: 0 },
                ModelOp::Remove {
                    first: 50,
                    last: 50
                }
            ]
        );
    }

    #[test]
    fn nothing_changed_is_no_change() {
        let rows = [(1, 0), (2, 0)];
        assert!(ops(&rows, &rows).is_empty());
    }

    #[test]
    fn a_rename_that_moves_a_row_removes_and_inserts_only_it() {
        let old = [(1, 0), (2, 0), (3, 0), (4, 0)];
        let new = [(2, 0), (3, 0), (1, 9), (4, 0)];
        let changes = ops(&old, &new);
        assert_eq!(apply(&old, &new, &changes), new);
        assert_eq!(
            changes,
            [
                ModelOp::Remove { first: 0, last: 0 },
                ModelOp::Insert { first: 2, last: 2 }
            ]
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn the_changes_turn_old_into_new(
            old in proptest::sample::subsequence((0..40u32).collect::<Vec<_>>(), 0..40)
                .prop_shuffle(),
            new in proptest::sample::subsequence((0..40u32).collect::<Vec<_>>(), 0..40)
                .prop_shuffle(),
            content in proptest::collection::vec(0..2u32, 40),
        ) {
            let old: Vec<(u32, u32)> = old.into_iter().map(|k| (k, 0)).collect();
            let new: Vec<(u32, u32)> = new
                .into_iter()
                .map(|k| (k, content[k as usize]))
                .collect();
            let changes = ops(&old, &new);
            prop_assert_eq!(apply(&old, &new, &changes), new.clone());
            // Updates are only for rows that stayed and changed.
            for op in &changes {
                if let ModelOp::Update { first, last } = *op {
                    for row in &new[first..=last] {
                        prop_assert!(row.1 != 0 && old.iter().any(|o| o.0 == row.0));
                    }
                }
            }
        }

        #[test]
        fn only_rows_outside_the_longest_kept_order_are_removed(
            old in proptest::sample::subsequence((0..40u32).collect::<Vec<_>>(), 0..40)
                .prop_shuffle(),
            new in proptest::sample::subsequence((0..40u32).collect::<Vec<_>>(), 0..40)
                .prop_shuffle(),
        ) {
            let old: Vec<(u32, u32)> = old.into_iter().map(|k| (k, 0)).collect();
            let new: Vec<(u32, u32)> = new.into_iter().map(|k| (k, 0)).collect();
            // The old places of the common rows, in the order of `new`, and the longest
            // increasing run of them, by the plain quadratic method.
            let places: Vec<usize> = new
                .iter()
                .filter_map(|n| old.iter().position(|o| o.0 == n.0))
                .collect();
            let mut best = vec![1usize; places.len()];
            for a in 0..places.len() {
                for b in 0..a {
                    if places[b] < places[a] {
                        best[a] = best[a].max(best[b] + 1);
                    }
                }
            }
            let longest = best.iter().copied().max().unwrap_or(0);
            let changes = ops(&old, &new);
            let count = |removals: bool| -> usize {
                changes
                    .iter()
                    .map(|op| match (*op, removals) {
                        (ModelOp::Remove { first, last }, true)
                        | (ModelOp::Insert { first, last }, false) => last - first + 1,
                        _ => 0,
                    })
                    .sum()
            };
            prop_assert_eq!(count(true), old.len() - longest);
            prop_assert_eq!(count(false), new.len() - longest);
        }

        #[test]
        fn rows_that_keep_their_order_are_never_removed(
            keep in proptest::sample::subsequence((0..30u32).collect::<Vec<_>>(), 0..30),
            extra in proptest::sample::subsequence((100..130u32).collect::<Vec<_>>(), 0..30),
            gone in proptest::sample::subsequence((200..230u32).collect::<Vec<_>>(), 0..30),
        ) {
            // `keep` in the same order on both sides, with other rows coming and going around.
            let mut old: Vec<(u32, u32)> = keep.iter().chain(&gone).map(|&k| (k, 0)).collect();
            old.sort_by_key(|r| r.0 % 97);
            let mut new: Vec<(u32, u32)> = keep.iter().chain(&extra).map(|&k| (k, 0)).collect();
            new.sort_by_key(|r| r.0 % 97);
            let changes = ops(&old, &new);
            prop_assert_eq!(apply(&old, &new, &changes), new.clone());
            let removed: usize = changes
                .iter()
                .map(|op| match *op {
                    ModelOp::Remove { first, last } => last - first + 1,
                    _ => 0,
                })
                .sum();
            prop_assert_eq!(removed, gone.len());
        }
    }
}
