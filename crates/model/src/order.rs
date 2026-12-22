//! The order of the tree: in each folder, folders first, then connections, each sorted by name the
//! way people read numbers ("web-2" before "web-10"), ignoring case, and by id when two names are
//! the same, so the order never depends on how a folder was read.

use std::cmp::Ordering;
use std::iter::Peekable;
use std::str::Chars;

use crate::text::Name;

/// Compares two names in natural order: runs of ASCII digits compare by their value, everything
/// else character by character, ignoring case. Names that differ only in case or in leading
/// zeros compare by their text last, so the order is total.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let mut left = a.chars().peekable();
    let mut right = b.chars().peekable();
    loop {
        match (left.peek().copied(), right.peek().copied()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let ordering = compare_numbers(&digits(&mut left), &digits(&mut right));
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            (Some(x), Some(y)) => {
                left.next();
                right.next();
                let ordering = x.to_lowercase().cmp(y.to_lowercase());
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
        }
    }
}

/// Compares two names in natural order ([`natural_cmp`]).
pub fn compare_names(a: &Name, b: &Name) -> Ordering {
    natural_cmp(a.as_str(), b.as_str())
}

fn digits(chars: &mut Peekable<Chars<'_>>) -> String {
    let mut run = String::new();
    while let Some(c) = chars.next_if(char::is_ascii_digit) {
        run.push(c);
    }
    run
}

/// Compares two runs of digits by value, without parsing (a run may be longer than any integer).
fn compare_numbers(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn numbers_sort_by_value_and_case_is_ignored() {
        let mut names = vec![
            "web-10",
            "Web-2",
            "web-1",
            "db",
            "web-02",
            "web-",
            "Alpha",
            "web-99999999999999999999999",
        ];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(
            names,
            vec![
                "Alpha",
                "db",
                "web-",
                "web-1",
                // Equal as names; their text decides, and upper case comes first in it.
                "Web-2",
                "web-02",
                "web-10",
                "web-99999999999999999999999"
            ]
        );
    }

    proptest! {
        #[test]
        fn the_order_is_total_and_consistent(a in "\\PC{0,12}", b in "\\PC{0,12}", c in "\\PC{0,12}") {
            prop_assert_eq!(natural_cmp(&a, &b), natural_cmp(&b, &a).reverse());
            prop_assert_eq!(natural_cmp(&a, &b) == Ordering::Equal, a == b);
            if natural_cmp(&a, &b) != Ordering::Greater && natural_cmp(&b, &c) != Ordering::Greater {
                prop_assert_ne!(natural_cmp(&a, &c), Ordering::Greater);
            }
        }
    }
}
