# my-cm M0 toolkit spike: Qt Quick through cxx-qt

The Qt Quick half of the toolkit bake-off in [`../SPEC.md`](../SPEC.md): one 1600×1000 window
with a 10,020-node connection tree, a tab strip of 8 tabs, a one-line text field and a
2560×1440 "remote screen" fed by a producer thread through shared memory. It exists to be
measured; it is not product code and nothing here is reused by `crates/`. The measured results
are in [`RESULTS.md`](RESULTS.md).

## What is where

| Part | Files | What it does |
| --- | --- | --- |
| Frame exchange | `src/frames.rs` | A `memfd` of three 2560×1440 BGRA slots, mapped once. The producer writes into a free slot and publishes it with its damage rectangles; the interface takes the newest one and holds it until the next take. Every published slot is a complete image: before writing, the producer brings its slot up to date by copying only the rectangles it missed. |
| Producer | `src/producer.rs` | The stand-in for a session worker: a thread paced at 60 Hz by `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)`, modes `partial`, `scroll` and `full`. |
| Surface | `cpp/remotesurface.{h,cpp}` | A C++ `QQuickItem` with `updatePaintNode` and a `QSGTexture` subclass whose `commitTextureOperations` uploads **only the damaged rectangles** with `QRhiResourceUpdateBatch::uploadTexture`, one `QRhiTextureSubresourceUploadDescription` per rectangle, pointing straight into the shared memory (`QByteArray::fromRawData`, `setDataStride`, `setSourceSize`, `setDestinationTopLeft`). No CPU copy of the image per frame. |
| Frame hook | `cpp/hooks.cpp` | `QQuickWindow::frameSwapped` (render thread, direct connection) stamps every presented frame with `CLOCK_MONOTONIC`. |
| Tree model | `src/tree_model.rs` | A Rust `QAbstractItemModel` through cxx-qt (`index`, `parent`, `rowCount`, `columnCount`, `hasChildren`, `data`, `roleNames`), shown by a QML `TreeView`. |
| Tree level for screen readers | `cpp/treerow.{h,cpp}` | Each row's root item carries its depth; an accessibility factory reports it as the AT-SPI `level` attribute (Qt Quick has no QML way to do that). |
| Keyboard grab | `src/grab.rs` | Wayland: `zwp_keyboard_shortcuts_inhibit_manager_v1` on the window's `wl_surface`, through a second event queue on Qt's own `wl_display`. X11: an active `XGrabKeyboard` through `x11rb` on Qt's own XCB connection. Right Ctrl lets go; a click on the surface takes the keyboard again. |
| Interface | `qml/Main.qml`, `qml/TreeRow.qml`, `qml/StatusMark.qml`, `qml/Theme.qml` | Built only on `QtQuick.Templates` (no style) and plain items. Every colour, size, font and duration comes from the `Theme` singleton, the tokens of `docs/DESIGN.md` in dark and light. |
| Application | `src/app.rs`, `src/controller.rs`, `src/main.rs`, `src/metrics.rs`, `src/log.rs`, `src/ffi.rs` | The test timelines, the measurements and the JSON lines output; the cxx bridge between Rust and the C++ parts. |
| Tools | `tools/measure.sh`, `tools/summarize.py`, `tools/run-a11y.sh`, `tools/a11y_check.py`, `tools/launch.py` | Running the measurements three times, turning the raw lines into tables, and the AT-SPI check. |

## Building

Needs, on Fedora (package names; nothing else from the system):

- Rust 1.88 or newer (edition 2024, let chains, `as_chunks`);
- `qt6-qtbase-devel`, `qt6-qtbase-private-devel` (the private QtGui header with the window's
  `wl_surface`, see RESULTS.md test 2), `qt6-qtdeclarative-devel` (Qt Quick, and its private
  header for the tree level, RESULTS.md test 3), `qt6-qtwayland`;
- `wayland-devel`, `libxcb-devel`;
- a C++17 compiler.

The build finds Qt through `qmake6` (or `QMAKE`), as cxx-qt-build does.

```bash
../tools/fetch-fonts.sh          # once: Ubuntu Sans and Ubuntu Sans Mono into ../fonts/
cargo build --release
cargo test --release             # the unit tests of the frame exchange, producer and tree
```

The program loads the fonts from `../fonts/` at start and does not use any system font.

## Running

Every run writes JSON lines on standard output (one event per line, `t_ms` since the start of
`main`) and a `summary` line at the end; standard error carries Qt's own messages.

```text
target/release/my-cm-spike-qt [--test surface|tree|baseline|a11y|interactive]
                              [--mode partial|scroll|full|none] [--duration S] [--warmup S]
                              [--verify] [--grab-at-start] [--scheme system|light|dark]
                              [--screenshot FILE.png] [--keys Tab,Right,…]
```

The program never uses the desktop's own Qt platform theme: it asks for the freedesktop portal
theme on top of Qt's generic one (`cpp/hooks.cpp`, `prepare_platform`), so on Plasma no KDE
Frameworks library is loaded for the theme; light or dark follows the portal's `color-scheme`.
`--scheme` overrides it.

### Looking at it, light and dark, keyboard only

```bash
target/release/my-cm-spike-qt --test interactive --duration 4 --scheme light --screenshot light.png
target/release/my-cm-spike-qt --test interactive --duration 4 \
    --keys Tab,Tab,Right,Right,Tab,Tab,Backtab,Down,Down,Right,Down
```

`--screenshot` opens a folder and a group, makes a leaf current and focuses the field, then has
Qt render the window into a PNG (`QQuickWindow::grabWindow`). `--keys` sends the keys to the
window one after another, a frame apart, and logs a `focus-walk` event with where the focus is
after each: the item, its role and name, the current tab, the tree's current row, its row
count and whether the current row is expanded.

### Test 1, remote screen

```bash
target/release/my-cm-spike-qt --test surface --mode partial --duration 60
```

One second to settle, `--warmup` seconds (default 2) of frames that are not counted, then
`--duration` seconds measured, then the summary: frames shown per second, intervals between
presented frames (p50, p99, max), frames dropped (published but never shown), the latency from
publishing a frame to the swap that showed it, and CPU time of the process and of its main,
render and producer threads, plus how busy the whole machine was.

`--verify` reads the texture back from the GPU every 30th upload and compares it with the
shared-memory slot, pixel by pixel; the summary says how many readbacks matched.

`--test baseline` runs the same window with no producer and only a small spinner animating: it
shows what the desktop's own frame pacing gives before any upload.

### Test 2, keyboard grab

```bash
target/release/my-cm-spike-qt --test interactive
```

Click the remote screen to grab the keyboard (the status bar says so), press Right Ctrl to let
go. Every key, the grab's state changes (`grab-event`) and the compositor's answer (`active`,
`inactive`) are logged. `--grab-at-start` grabs as soon as the window shows. Under X11
(`QT_QPA_PLATFORM=xcb`) the same program takes an active keyboard grab instead.

Keys and text are logged only in this test, never in the measuring ones.

### Test 3, screen reader

```bash
tools/run-a11y.sh
```

Starts the program in a private AT-SPI session (`../tools/a11y-session.sh`) and runs
`tools/a11y_check.py`, which finds the tree, the rows, the tab list, the field and the surface
through AT-SPI, checks their roles, names, states, relations and attributes, then expands a
folder, changes the tab and types into the field through AT-SPI actions and checks that every
change is reported. Results go to `results/raw/a11y-check-N.json`; the exit status is 0 only if
every check passed. Orca itself needs a person: see the checklist in RESULTS.md.

### Test 4, big tree

```bash
target/release/my-cm-spike-qt --test tree
```

Measures RSS after start, expands all 10,020 nodes, scrolls the whole tree at a steady
5,000 px/s, then flicks it twelve times, then collapses everything, and reports the frame
intervals of each phase and the longest gap around expand all and collapse all.

### Test 5, text input

```bash
target/release/my-cm-spike-qt --test interactive
```

Type into the field under the tree; every `input-method` event (preedit, commit, replacement,
cursor rectangle) and every text change is logged. The checklist is in RESULTS.md.

### All the measurements

```bash
tools/measure.sh                       # 3 × (surface partial, scroll, full; baseline; tree)
python3 -I tools/summarize.py          # the tables in RESULTS.md
```

`DURATION`, `RUNS`, `MAX_LOAD` and `WAIT` change the defaults (60 s, 3 runs, wait for a load
average below 12 for up to 300 s). The raw output stays in `results/raw/` (ignored by git).
