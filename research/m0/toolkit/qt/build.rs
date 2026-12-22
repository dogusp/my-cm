use std::process::Command;

use cxx_qt_build::{CppFile, CxxQtBuilder, QmlFile, QmlModule};

fn qmake_query(var: &str) -> String {
    let qmake = std::env::var("QMAKE").unwrap_or_else(|_| "qmake6".into());
    let out = Command::new(&qmake)
        .args(["-query", var])
        .output()
        .expect("run qmake6 -query");
    assert!(out.status.success(), "qmake -query {var} failed");
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

fn main() {
    let headers = qmake_query("QT_INSTALL_HEADERS");
    let version = qmake_query("QT_VERSION");
    println!("cargo::rustc-env=SPIKE_QT_VERSION={version}");
    println!("cargo::rerun-if-env-changed=QMAKE");

    let builder = CxxQtBuilder::new_qml_module(
        QmlModule::new("MyCmSpike")
            .qml_files(["qml/Main.qml", "qml/TreeRow.qml", "qml/StatusMark.qml"])
            .qml_file(QmlFile::from("qml/Theme.qml").singleton(true)),
    )
    .qt_module("Gui")
    .qt_module("Quick")
    .files(["src/controller.rs", "src/tree_model.rs", "src/ffi.rs"])
    .cpp_file("cpp/remotesurface.h")
    .cpp_file("cpp/remotesurface.cpp")
    .cpp_file("cpp/treerow.h")
    .cpp_file("cpp/treerow.cpp")
    .cpp_file(CppFile::from("cpp/hooks.h").moc(false))
    .cpp_file("cpp/hooks.cpp");

    // SAFETY (cxx-qt marks this unsafe because the cc::Build is its internal state): only include
    // paths are added. `cpp/` is needed because qmltyperegistrar includes `remotesurface.h` by
    // its bare name. Private headers: QtGui's hold the only interface Qt 6.12 offers to reach a
    // window's wl_surface (RESULTS.md, test 2); QtQuick's hold QAccessibleQuickItem, needed to
    // add the tree level attribute (RESULTS.md, test 3).
    let builder = unsafe {
        builder.cc_builder(|cc| {
            cc.include("cpp");
            cc.include(format!("{headers}/QtCore/{version}"));
            cc.include(format!("{headers}/QtCore/{version}/QtCore"));
            cc.include(format!("{headers}/QtGui/{version}"));
            cc.include(format!("{headers}/QtGui/{version}/QtGui"));
            for module in ["QtQml", "QtQmlModels", "QtQmlMeta", "QtQuick"] {
                cc.include(format!("{headers}/{module}/{version}"));
                cc.include(format!("{headers}/{module}/{version}/{module}"));
            }
        })
    };
    builder.build();
}
