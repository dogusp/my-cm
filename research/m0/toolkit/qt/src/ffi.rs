//! The plain C++ side (`cpp/`): the remote-screen item and the window hooks call into Rust
//! through this bridge; Rust asks them for native handles and to wake the item.

use crate::app::{
    input_method_event, key_event, log_from_cpp, native_surface_changed, render_frame_swapped,
    render_info, surface_take_frame, verify_upload,
};

#[cxx::bridge(namespace = "spike")]
pub mod bridge {
    /// One damaged rectangle, in image pixels.
    #[derive(Clone, Copy, Debug)]
    struct DamageRect {
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    }

    /// What the render thread takes from the producer at each scene-graph sync. Reused across
    /// frames so the rectangle list does not allocate every frame.
    struct FrameTake {
        fresh: bool,
        seq: u64,
        /// Address of the first byte of the slot to upload from (valid until the next take).
        base: usize,
        stride: u32,
        width: u32,
        height: u32,
        rects: Vec<DamageRect>,
    }

    struct NativeHandles {
        platform: String,
        wl_display: usize,
        wl_seat: usize,
        wl_surface: usize,
        xcb_connection: usize,
        x11_window: u32,
    }

    struct KeyInfo {
        /// 0 press, 1 release, 2 shortcut override.
        kind: u8,
        key: i32,
        native_scan_code: u32,
        native_virtual_key: u32,
        native_modifiers: u32,
        modifiers: u32,
        text: String,
        auto_repeat: bool,
        focus: String,
    }

    extern "Rust" {
        fn surface_take_frame(take: &mut FrameTake);
        fn render_frame_swapped();
        fn render_info(backend: &str, device: &str, threaded: bool);
        fn key_event(info: &KeyInfo) -> bool;
        fn input_method_event(
            preedit: &str,
            commit: &str,
            replace_from: i32,
            replace_length: i32,
            cursor: &str,
        );
        fn native_surface_changed(created: bool);
        fn verify_upload(data: &[u8], width: u32, height: u32, bgra: bool);
        fn log_from_cpp(event: &str, message: &str);
    }

    unsafe extern "C++" {
        include!("my-cm-spike-qt/cpp/hooks.h");
        #[namespace = ""]
        type QQmlApplicationEngine = cxx_qt_lib::QQmlApplicationEngine;

        /// Chooses the platform theme (no desktop's own); before QGuiApplication exists.
        fn prepare_platform();
        /// Renders the window offscreen (QQuickWindow::grabWindow) and saves it as PNG.
        fn grab_window(path: &str) -> bool;
        /// Sends the comma-separated keys to the window; returns, as JSON, where focus went.
        fn focus_walk(keys: &str) -> String;
        /// Installs the accessibility factory that adds the tree level; before the QML loads.
        fn install_accessibility();
        /// Connects the frame hook, the key/input-method filter and the Wayland surface signals
        /// to the window the engine created. False when there is no window.
        fn install_hooks(engine: Pin<&mut QQmlApplicationEngine>, verify: bool) -> bool;
        /// Any thread: wake the remote-screen item (queued to the GUI thread).
        fn notify_frame_ready();
        fn native_handles() -> NativeHandles;
        /// Adds every font file in `dir`; returns the families found, comma separated.
        fn load_fonts(dir: &str) -> String;
        fn window_info() -> String;
        fn quit_app();
    }
}
