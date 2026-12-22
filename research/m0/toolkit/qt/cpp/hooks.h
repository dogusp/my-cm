// Window hooks for the spike: frame timing, key and input-method logging, native handles.
// Declarations only; the shared structs are defined by the cxx bridge (src/ffi.rs).
#pragma once

#include "rust/cxx.h"

class QQmlApplicationEngine;

namespace spike {
struct NativeHandles;

void prepare_platform();
bool grab_window(rust::Str path);
rust::String focus_walk(rust::Str keys);
void install_accessibility();
bool install_hooks(QQmlApplicationEngine &engine, bool verify);
void notify_frame_ready();
NativeHandles native_handles();
rust::String load_fonts(rust::Str dir);
rust::String window_info();
void quit_app();
} // namespace spike
