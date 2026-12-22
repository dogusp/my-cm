//! Builds the QML module `MyCm` (the QML files, the Rust QObjects, the C++ glue and the bundled
//! fonts, all compiled into the executable) and, for the QML tests only, the Qt Quick Test entry.

use std::path::{Path, PathBuf};
use std::process::Command;

use cxx_qt_build::{CxxQtBuilder, QResource, QResources, QmlFile, QmlModule};

/// Every QML file of the module; files under `qml/Controls/` are our own controls.
const QML_FILES: &[&str] = &[
    "qml/Main.qml",
    "qml/MainView.qml",
    "qml/TitleBar.qml",
    "qml/ConnectionPane.qml",
    "qml/TreeRow.qml",
    "qml/MessageBar.qml",
    "qml/EmptyState.qml",
    "qml/StatusBar.qml",
    "qml/ResizeEdges.qml",
    "qml/TypeStyle.qml",
    "qml/Controls/Label.qml",
    "qml/Controls/Icon.qml",
    "qml/Controls/IconButton.qml",
    "qml/Controls/FocusRing.qml",
    "qml/Controls/Separator.qml",
    "qml/Controls/SplitHandle.qml",
    "qml/Controls/ToolTip.qml",
    "qml/Controls/TextField.qml",
    "qml/Controls/Menu.qml",
    "qml/Controls/MenuItem.qml",
    "qml/Controls/MenuSeparator.qml",
    "qml/Controls/Badge.qml",
    "qml/Controls/StatusMark.qml",
    "qml/Controls/TextButton.qml",
    "qml/Controls/KeyCap.qml",
    "qml/Controls/ScrollBar.qml",
];

/// QML singletons.
const QML_SINGLETONS: &[&str] = &["qml/Theme.qml", "qml/Controls/Icons.qml"];

/// The bundled fonts (`resources/fonts/README.md`), under `:/my-cm/resources/fonts/` in the
/// resources.
const FONTS: &[&str] = &[
    "UbuntuSans-Regular.ttf",
    "UbuntuSans-Medium.ttf",
    "UbuntuSans-SemiBold.ttf",
    "UbuntuSansMono-Regular.ttf",
    "UbuntuSansMono-Medium.ttf",
];

/// The Qt minor version whose private API `cpp/qtprivate.cpp` was written and checked against.
const QT_PRIVATE_API_MINOR: &str = "6.12";

fn main() {
    let headers = PathBuf::from(qmake_query("QT_INSTALL_HEADERS"));
    let version = qmake_query("QT_VERSION");
    if !version.starts_with(&format!("{QT_PRIVATE_API_MINOR}.")) {
        fail(&format!(
            "my-cm is built against Qt {QT_PRIVATE_API_MINOR}, this is Qt {version}: \
             cpp/qtprivate.cpp uses Qt's private API, check it for this version first"
        ));
    }
    // For the tests that check the pin (tests/private_api.rs).
    println!("cargo::rustc-env=MY_CM_QT_VERSION={version}");

    let module = QmlModule::new("MyCm")
        .qml_files(QML_FILES.iter().copied())
        .qml_files(
            QML_SINGLETONS
                .iter()
                .map(|file| QmlFile::from(*file).singleton(true)),
        );

    let fonts = QResource::new()
        .prefix("/my-cm")
        .files(FONTS.iter().map(|font| format!("resources/fonts/{font}")));

    let builder = CxxQtBuilder::new_qml_module(module)
        .qt_module("Gui")
        .qt_module("Qml")
        .qt_module("Quick")
        // The Wayland activation token (cpp/qtprivate.cpp).
        .qt_module("WaylandClient")
        .files([
            "src/bridge/shell.rs",
            "src/bridge/tree.rs",
            "src/bridge/qtglue.rs",
        ])
        .cpp_file("cpp/qtglue.h")
        .cpp_file("cpp/qtglue.cpp")
        // The tree row's root item, a QML type of the module (QML_ELEMENT).
        .cpp_file("cpp/treerow.h")
        .cpp_file("cpp/treerow.cpp")
        .qrc_resources(QResources::new().resource(fonts));
    // SAFETY: cxx-qt marks this unsafe because the cc::Build is its own state; only an include
    // directory is added. Qt's type registrar includes `treerow.h` by its bare name in the code it
    // generates for the QML module.
    let builder = unsafe {
        builder.cc_builder(|cc| {
            cc.include("cpp");
        })
    };
    builder.build();

    build_private_api(&headers, &version);

    // The X11 startup notification (cpp/qtglue.cpp) is sent on Qt's own XCB connection, when
    // this Qt has X11 support at all.
    if qt_gui_has_feature(&headers, "xcb") {
        println!("cargo::rustc-link-lib=xcb");
    }

    build_quick_test_entry(&headers);
}

/// Compiles `cpp/qtprivate.cpp`, the one file that uses Qt's private API, on its own: only it
/// sees Qt's private headers (QtWaylandClient's and QtQuick's, and those they include from
/// QtWaylandGlobal, QtQml, QtGui and QtCore). Linked into the library like the other C++ files.
fn build_private_api(headers: &Path, version: &str) {
    println!("cargo::rerun-if-changed=cpp/qtprivate.cpp");
    println!("cargo::rerun-if-changed=cpp/qtprivate.h");
    println!("cargo::rerun-if-changed=cpp/treerow.h");
    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++17")
        .file("cpp/qtprivate.cpp")
        .include(headers);
    // QtQml and QtQuick for QAccessibleQuickItem (the tree's levels for screen readers).
    for module in [
        "QtCore",
        "QtGui",
        "QtQml",
        "QtQuick",
        "QtWaylandGlobal",
        "QtWaylandClient",
    ] {
        let private = headers.join(module).join(version);
        if !private.join(module).join("private").is_dir() {
            fail(&format!(
                "Qt's private headers for {module} are missing ({}); install Qt's private \
                 development files (Fedora: qt6-qtbase-private-devel for QtCore's, QtGui's \
                 and QtWaylandClient's, qt6-qtdeclarative-devel for QtQml's and QtQuick's)",
                private.display()
            ));
        }
        build
            .include(headers.join(module))
            .include(private.join(module))
            .include(private);
    }
    build.compile("my_cm_qtprivate");
}

/// Whether Qt Gui was built with `feature` (its `qtgui-config.h`).
fn qt_gui_has_feature(headers: &Path, feature: &str) -> bool {
    let config = headers.join("QtGui").join("qtgui-config.h");
    println!("cargo::rerun-if-changed={}", config.display());
    std::fs::read_to_string(&config).is_ok_and(|text| {
        text.lines()
            .any(|line| line.trim() == format!("#define QT_FEATURE_{feature} 1"))
    })
}

/// The Qt Quick Test entry (`cpp/quicktest.cpp`) is linked into the test executables only, so
/// the program itself never loads Qt's test libraries.
fn build_quick_test_entry(headers: &Path) {
    println!("cargo::rerun-if-changed=cpp/quicktest.cpp");
    println!("cargo::rerun-if-env-changed=QMAKE");
    let libs = qmake_query("QT_INSTALL_LIBS");
    let Ok(out) = std::env::var("OUT_DIR") else {
        fail("Cargo did not set OUT_DIR");
    };

    // The test entry has QObjects of its own (the setup and the hooks the tests call).
    let moc = PathBuf::from(qmake_query("QT_INSTALL_LIBEXECS")).join("moc");
    let moc_output = Path::new(&out).join("quicktest.moc");
    match Command::new(&moc)
        .arg("cpp/quicktest.cpp")
        .arg("-o")
        .arg(&moc_output)
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => fail(&format!(
            "{} failed on cpp/quicktest.cpp: {status}",
            moc.display()
        )),
        Err(error) => fail(&format!("cannot run {}: {error}", moc.display())),
    }

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++17")
        .file("cpp/quicktest.cpp")
        .include(headers)
        .include(&out)
        .cargo_metadata(false);
    for module in ["QtCore", "QtGui", "QtQml", "QtQuickTest"] {
        build.include(headers.join(module));
    }
    build.compile("my_cm_quicktest");
    println!("cargo::rustc-link-arg-tests={out}/libmy_cm_quicktest.a");
    println!("cargo::rustc-link-arg-tests=-L{libs}");
    println!("cargo::rustc-link-arg-tests=-lQt6QuickTest");
}

/// Asks Qt's qmake where Qt is, as cxx-qt-build does (`QMAKE` names it when several are
/// installed).
fn qmake_query(variable: &str) -> String {
    let qmake = std::env::var("QMAKE").unwrap_or_else(|_| "qmake6".to_owned());
    match Command::new(&qmake).args(["-query", variable]).output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        Ok(output) => fail(&format!(
            "`{qmake} -query {variable}` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => fail(&format!("cannot run `{qmake}`: {error}")),
    }
}

/// Stops the build with a message Cargo shows.
fn fail(message: &str) -> ! {
    println!("cargo::error={message}");
    std::process::exit(1)
}
