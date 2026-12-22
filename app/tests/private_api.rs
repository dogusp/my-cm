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
        .collect();
    ours.sort_unstable();
    let mut expected: Vec<String> = ALLOWED.iter().map(|s| format!("{s}@{tag}")).collect();
    expected.sort();
    assert_eq!(
        ours, expected,
        "the private Qt symbols changed: check cpp/qtprivate.cpp and ARCHITECTURE section 5"
    );
}
