//! The program's use of Qt's private API is exactly what `cpp/qtprivate.cpp` declares, pinned
//! to the Qt minor version it was written for. A new Qt, or a new private call, fails here
//! until the file has been checked again (ARCHITECTURE section 5).
//!
//! The QML compiled ahead of time by Qt's `qmlcachegen` calls Qt's private `QQmlPrivate` API as
//! well; that is Qt's own generated code, and it pins the program to the same minor version.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "a test stops at the line that failed"
)]

use std::process::Command;

/// Qt private symbols the program may use, mangled, without their version.
const ALLOWED: &[&str] = &[
    // QtWaylandClient::QWaylandWindow::setXdgActivationToken(QString const&)
    "_ZN15QtWaylandClient14QWaylandWindow21setXdgActivationTokenERK7QString",
    // QtWaylandClient::QWaylandWindow::shellSurface() const
    "_ZNK15QtWaylandClient14QWaylandWindow12shellSurfaceEv",
    // The type information of QPlatformWindow and QtWaylandClient::QWaylandWindow, for the
    // dynamic_cast from one to the other.
    "_ZTI15QPlatformWindow",
    "_ZTIN15QtWaylandClient14QWaylandWindowE",
];

/// Qt private classes the program derives from, by their mangled name. Deriving references
/// every virtual of the class (its vtable, type information and thunks), a list Qt decides, not
/// us; so their members are allowed as a whole, and each class must be in use.
///
/// `QAccessibleQuickItem` (qaccessiblequickitem_p.h): the connection tree's rows add their
/// level for screen readers, and the tree gives its rows in the order shown (cpp/qtprivate.cpp,
/// `AccessibleTreeRow` and `AccessibleTreeList`).
const DERIVED: &[&str] = &["20QAccessibleQuickItem"];

/// Whether `symbol` is a member, the vtable, the type information or a thunk of a class in
/// `DERIVED`.
fn of_derived_class(symbol: &str) -> bool {
    DERIVED.iter().any(|class| {
        [
            format!("_ZN{class}"),
            format!("_ZNK{class}"),
            format!("_ZTV{class}"),
            format!("_ZTI{class}"),
        ]
        .iter()
        .any(|prefix| symbol.starts_with(prefix.as_str()))
            || (symbol.starts_with("_ZThn") && symbol.contains(class))
    })
}

#[test]
fn the_program_uses_only_the_pinned_private_qt_symbols() {
    let version = env!("MY_CM_QT_VERSION");
    let minor: Vec<&str> = version.split('.').take(2).collect();
    let tag = format!("Qt_{}_PRIVATE_API", minor.join("."));

    let output = Command::new("readelf")
        .args(["--dyn-syms", "--wide", env!("CARGO_BIN_EXE_my-cm")])
        .output()
        .expect("readelf (binutils)");
    assert!(output.status.success(), "readelf failed");
    let symbols = String::from_utf8_lossy(&output.stdout);

    let mut used: Vec<String> = symbols
        .lines()
        .filter_map(|line| line.split_whitespace().nth(7))
        .filter(|symbol| symbol.contains("PRIVATE_API"))
        .map(str::to_owned)
        .collect();
    used.sort();
    used.dedup();

    assert!(
        !used.is_empty(),
        "no private Qt symbol found: is readelf reading the program?"
    );
    for symbol in &used {
        assert!(
            symbol.ends_with(&format!("@{tag}")),
            "{symbol} is not from Qt {}: check cpp/qtprivate.cpp",
            minor.join(".")
        );
    }
    let mut ours: Vec<&str> = used
        .iter()
        .map(String::as_str)
        .filter(|symbol| {
            !symbol.starts_with("_ZN11QQmlPrivate") && !symbol.starts_with("_ZNK11QQmlPrivate")
        })
        .filter(|symbol| !of_derived_class(symbol))
        .collect();
    for class in DERIVED {
        assert!(
            used.iter()
                .any(|symbol| symbol.starts_with(&format!("_ZTV{class}"))),
            "{class} is no longer derived from: take it out of DERIVED"
        );
    }
    ours.sort_unstable();
    let mut expected: Vec<String> = ALLOWED.iter().map(|s| format!("{s}@{tag}")).collect();
    expected.sort();
    assert_eq!(
        ours, expected,
        "the private Qt symbols changed: check cpp/qtprivate.cpp and ARCHITECTURE section 5"
    );
}
