---
name: cxx-qt-bridge
description: How my-cm connects its Rust core to Qt Quick with cxx-qt: QObjects, properties, invokables, signals, list models, threading, the build. Read before touching app/src or adding anything QML calls.
---

# The cxx-qt bridge

> Qt Quick through `cxx-qt` was approved by the owner on 2026-12-16 (CLAUDE.md). The session
> surfaces need a small C++ `QQuickItem` shim (scene graph); M0 writes its details here.

`cxx-qt` (by KDAB) generates Qt objects from Rust. Its API changes between minor versions: pin one
version in `Cargo.toml` and check every pattern below against **the book of that version**
(https://kdab.github.io/cxx-qt/book/) before using it.

## Shape of the bridge
- One `#[cxx_qt::bridge]` module per exposed object, in `app/src/bridge/`, registered with the QML
  module (`#[qml_element]`, singletons with `#[qml_singleton]`).
- QObjects (`#[qobject]`) hold what the view binds: properties (`#[qproperty(...)]`), invokables
  (`#[qinvokable]`) that turn a user action into a core **command**, and signals (`#[qsignal]`) for
  one-off notices.
- Each object has a plain-Rust **view module** next to it: what its properties show, computed from
  the core's events, and what its invokables send. The QObject only copies the view into
  properties and sends what the view returns. View modules are unit-tested without Qt.
- Lists (the connection tree, open sessions) are models: `QAbstractListModel` /
  `QAbstractItemModel`; rows change only through the begin/end pairs, never by resetting the whole
  model for a small change.
- A session's surface (a terminal grid, a remote framebuffer) is drawn by a dedicated item fed by
  the core; pixels and cells cross the bridge in bulk, never one property per cell.

## Threads
- The Qt main thread owns every QObject. The core and the sessions run on Tokio threads.
- Core **events** reach a QObject through its `qt_thread()` handle: `queue(|qobject| ...)` runs the
  closure on the Qt thread. Never touch a QObject from another thread.
- Invokables never block: they send a command over a channel and return at once.

## Build
- `build.rs` uses `cxx_qt_build::CxxQtBuilder` with a QML module. Qt is found through `qmake6`
  (`QMAKE` env var when several Qt versions exist). `cargo build` builds everything; no CMake.

## Rules
- No decisions in QML; decisions about connections, credentials and sessions live in the core,
  decisions about what the interface shows in the view modules.
- Rust strings cross as `QString`, ids as plain integers or strings, never pointers; a secret never
  crosses the bridge except into a password field the user is typing in.
- A bridge change needs the app to be run once in the build round, and the QML that uses it
  exercised.
