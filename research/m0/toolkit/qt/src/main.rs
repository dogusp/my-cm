//! my-cm M0 toolkit bake-off, the Qt Quick (cxx-qt) side. See `../SPEC.md` and `README.md`.

mod app;
mod controller;
mod ffi;
mod frames;
mod grab;
mod log;
mod metrics;
mod producer;
mod tree_model;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QUrl};

use crate::app::{App, Config};
use crate::frames::Frames;
use crate::log::emit;

/// Fonts shipped with the spike (fetched by `../tools/fetch-fonts.sh`).
const FONT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fonts");

fn main() -> std::process::ExitCode {
    // First, while the process has one thread: it sets QT_QPA_PLATFORMTHEME, which Qt reads
    // when QGuiApplication is created (cpp/hooks.cpp explains the choice).
    ffi::bridge::prepare_platform();
    log::mark_start();
    metrics::metrics().main_tid.store(
        rustix::thread::gettid().as_raw_nonzero().get(),
        Ordering::Relaxed,
    );

    let args: Vec<String> = std::env::args().collect();
    let cfg = match Config::from_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            eprintln!(
                "usage: my-cm-spike-qt [--test surface|tree|baseline|a11y|interactive] [--mode partial|scroll|full|none] [--duration S] [--warmup S] [--verify] [--grab-at-start] [--scheme system|light|dark] [--screenshot FILE.png] [--keys Tab,Right,…]"
            );
            return std::process::ExitCode::from(2);
        }
    };
    emit(
        "config",
        serde_json::json!({
            "test": cfg.test.name(),
            "mode": cfg.mode.map(|m| m.name()),
            "duration_s": cfg.duration_s,
            "warmup_s": cfg.warmup_s,
            "verify": cfg.verify,
            "scheme": (["system", "light", "dark"][usize::from(cfg.scheme)]),
            "qt_build": env!("SPIKE_QT_VERSION"),
        }),
    );

    let frames = match Frames::new() {
        Ok(f) => Arc::new(f),
        Err(e) => {
            eprintln!("error: shared frames: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    app::install_frames(Arc::clone(&frames), cfg.verify);
    let verify = cfg.verify;
    app::set_app(Some(App::new(cfg, frames)));

    let mut qapp = QGuiApplication::new();
    let families = ffi::bridge::load_fonts(FONT_DIR);
    emit(
        "fonts",
        serde_json::json!({"dir": FONT_DIR, "families": families}),
    );

    ffi::bridge::install_accessibility();
    let mut engine = QQmlApplicationEngine::new();
    if let Some(engine) = engine.as_mut() {
        engine.load(&QUrl::from("qrc:/qt/qml/MyCmSpike/qml/Main.qml"));
    }
    let hooked = engine
        .as_mut()
        .is_some_and(|e| ffi::bridge::install_hooks(e, verify));
    if !hooked {
        eprintln!("error: the QML window did not load");
        app::set_app(None);
        return std::process::ExitCode::FAILURE;
    }

    let code = qapp.as_mut().map_or(1, |a| a.exec());

    // Stop the producer and drop the Wayland/X11 objects before Qt's connection goes away.
    if let Some(mut app) = app::set_app(None) {
        app.shutdown();
    }
    drop(engine);
    drop(qapp);
    emit("exit", serde_json::json!({"code": code}));
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}
