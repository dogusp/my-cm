# Results: Qt Quick through cxx-qt

Measured on 2026-12-22 against [`../SPEC.md`](../SPEC.md). How to build and run each test is in
[`README.md`](README.md). Every number below comes from a run whose raw output is in
`results/raw/` (not committed); nothing is estimated. Where a test needs a person, it says so
and gives the checklist.

## The machine, and a warning about it

| | |
| --- | --- |
| CPU | AMD Ryzen AI 9 HX 370, 12 cores / 24 threads, 61 GiB RAM |
| GPUs | AMD Radeon 890M (integrated; Mesa 26.3.2, radeonsi) and NVIDIA GeForce RTX 4070 Laptop (driver 620.85.02) |
| Renderer Qt chose | OpenGL RHI on the Radeon 890M (the default GL device), render thread separate from the main thread (`threaded` render loop) |
| Displays | four outputs, all at scale 1.5: 3840×2160 at 60 Hz, 2560×1600 at 60.24 Hz (scanned out by the NVIDIA GPU), 2560×2880 at 59.97 Hz, 3840×2400 at 60 Hz (built-in). KWin picks the output a new window opens on; each run records it (`startup.window.screen`, `refresh_hz`). |
| Desktop | KDE Plasma 6.8.4, KWin 6.8.4, Wayland |
| System | Fedora 45, kernel 7.3.9 |
| Toolchain | Rust 1.100.1, Qt 6.12.1 (Fedora packages), cxx 1.0.206, cxx-qt / cxx-qt-lib / cxx-qt-build 0.10.0 |

**The machine was heavily loaded by other work for the whole session**: virtual machines,
containers and other builds kept the 1-minute load average between about 40 and 150 on 24
threads, with almost no idle CPU, and swap was full earlier in the session. The Slint spike was measured on the same machine at
the same time; the two measuring scripts (`tools/measure.sh` on each side) wait for each other,
so none of the measurement runs in the tables below overlapped a Slint run. The short check
runs done afterwards (`--verify`, the Wayland protocol checks, between 10:34:27 and 10:35:33
local time) were not gated and **did overlap the Slint side's `screen-scroll-3` run** (10:34:27 to
10:35:30), with a cargo build in between; that Slint run should be repeated. Every result carries how busy the machine was during that run (`machine_busy_pct`,
from `/proc/stat`) and the load average. **Frame timing on a machine this busy says more about
the machine than about the toolkit.** The baseline (a window with only a spinner) is reported
next to every frame-timing result for that reason, and re-measuring on an idle machine is an
owner task.

## How it is measured

- **Release builds only** (`cargo build --release`, the default release profile).
- **Frame hook:** `QQuickWindow::frameSwapped`, connected directly on the render thread, stamped
  with `clock_gettime(CLOCK_MONOTONIC)`. A frame counts as *shown* when the swap that follows the
  scene-graph sync which took it has happened.
- **fps shown** is the number of distinct producer frames shown per second; **interval** is the
  time between consecutive shown producer frames; **dropped** is a frame the producer published
  that was replaced by a newer one before the interface took it, so it never reached the screen.
- **CPU:** `/proc/self/stat` (process user + system) and `/proc/self/task/<tid>/stat` and
  `schedstat` for the main, render and producer threads, sampled at the start and end of the
  measured window.
- **RSS:** `VmRSS` from `/proc/self/status`.
- **Runs:** `tools/measure.sh` runs every measurement three times; the tables list all three runs
  and name the median run. `tools/summarize.py` builds the tables from the raw lines.

### How the remote screen is uploaded

The producer writes into one slot of a three-slot `memfd` (2560×1440 BGRA each), mapped once,
and publishes it with its damage rectangles under a short mutex. The surface is a C++
`QQuickItem` whose `updatePaintNode` takes the newest frame during the scene-graph sync and
gives its rectangles to a `QSGTexture` subclass. That texture's `commitTextureOperations`, which
the default texture material calls on every frame it renders, uploads **only the damaged
rectangles**:

- one `QRhiTextureSubresourceUploadDescription` per rectangle, whose data is
  `QByteArray::fromRawData` pointing straight into the shared mapping (no copy), with
  `setDataStride(10240)`, `setSourceSize(w, h)` and `setDestinationTopLeft(x, y)`;
- all of them in one `QRhiResourceUpdateBatch::uploadTexture(texture, description)`.

On the OpenGL backend this becomes one `glTexSubImage2D` per rectangle with
`GL_UNPACK_ROW_LENGTH` set from the stride. Read in the Qt 6.12.1 sources: the raw-data
description does not copy, the data must stay valid until `QRhi::endFrame()` (the interface
holds the slot until its next take, which is after that), and `setSourceTopLeft` works only for
`QImage` sources, which is why the pointer is offset to the rectangle's first pixel instead. The
texture is `QRhiTexture::BGRA8`, checked with `QRhi::isTextureFormatSupported`, and the stride
support with `QRhi::isFeatureSupported(QRhi::ImageDataStride)`. **No full-image CPU copy happens
per frame**: the producer brings its slot up to date by copying only the rectangles it missed.

`--verify` proves the uploads are right: every 30th upload it reads the texture back from the
GPU (`QRhiResourceUpdateBatch::readBackTexture`) and compares it pixel by pixel with the slot.

## Test 1: remote screen — not settled on this machine

Three 60 s runs per mode, 2 s of warm-up not counted, the window wherever KWin placed it
(`DP-10` is driven by the Radeon that renders; `DP-9` is scanned out by the NVIDIA GPU, so its
frames cross from one GPU to the other).

Mode `partial`:

| run | fps shown | swaps/s | interval p50 / p99 / max ms | dropped | publish→swap p50 / p99 ms | process CPU s/s | main thread ms/s | render thread ms/s | machine busy | pass |
|---|---|---|---|---|---|---|---|---|---|---|
| surface-partial-1 | 51.8 | 52.4 | 16.8 / 41.7 / 2539.2 | 497 of 3604 (13.79 %) | 8.5 / 32.1 | 0.109 | 18.1 | 33.7 | 98.4 % | no |
| surface-partial-2 | 53.1 | 53.4 | 16.7 / 41.2 / 3804.7 | 411 of 3600 (11.42 %) | 2.6 / 19.8 | 0.096 | 16.7 | 29.5 | 96.3 % | no |
| surface-partial-3 | 59.8 | 59.8 | 16.7 / 22.0 / 76.5 | 13 of 3603 (0.36 %) | 1.0 / 21.1 | 0.085 | 14.2 | 27.1 | 53.1 % | yes |

Median run (by fps shown): `surface-partial-2`

Mode `scroll`:

| run | fps shown | swaps/s | interval p50 / p99 / max ms | dropped | publish→swap p50 / p99 ms | process CPU s/s | main thread ms/s | render thread ms/s | machine busy | pass |
|---|---|---|---|---|---|---|---|---|---|---|
| surface-scroll-1 | 59.2 | 59.6 | 16.7 / 30.5 / 125.5 | 48 of 3602 (1.33 %) | 8.8 / 23.3 | 0.170 | 21.7 | 74.4 | 99.5 % | no |
| surface-scroll-2 | 53.1 | 54.3 | 16.8 / 44.3 / 246.1 | 416 of 3603 (11.55 %) | 8.3 / 37.9 | 0.162 | 17.0 | 70.4 | 93.9 % | no |
| surface-scroll-3 | 59.8 | 59.8 | 16.7 / 22.0 / 148.2 | 13 of 3603 (0.36 %) | 1.5 / 17.1 | 0.141 | 16.5 | 59.3 | 63.5 % | yes |

Median run (by fps shown): `surface-scroll-1`

Mode `full`:

| run | fps shown | swaps/s | interval p50 / p99 / max ms | dropped | publish→swap p50 / p99 ms | process CPU s/s | main thread ms/s | render thread ms/s | machine busy | pass |
|---|---|---|---|---|---|---|---|---|---|---|
| surface-full-1 | 59.3 | 59.6 | 16.7 / 29.7 / 56.7 | 40 of 3601 (1.11 %) | 8.2 / 26.5 | 0.218 | 22.5 | 102.3 | 98.4 % | yes |
| surface-full-2 | 59.7 | 59.8 | 16.6 / 23.4 / 127.5 | 18 of 3603 (0.50 %) | 1.7 / 15.6 | 0.157 | 15.1 | 72.8 | 51.7 % | yes |
| surface-full-3 | 59.8 | 59.9 | 16.6 / 23.2 / 44.7 | 16 of 3603 (0.44 %) | 2.0 / 24.7 | 0.178 | 16.8 | 83.0 | 61.3 % | yes |

Median run (by fps shown): `surface-full-2`

Baseline, no producer, only a spinner animating:

| run | fps | interval p50 / p99 / max ms | intervals over 20 ms | machine busy |
|---|---|---|---|---|
| baseline-1 | 59.3 | 16.7 / 26.5 / 262.0 | 289 of 3562 | 90.5 % |
| baseline-2 | 61.1 | 16.6 / 27.5 / 47.2 | 164 of 3666 | 65.8 % |
| baseline-3 | 61.3 | 16.5 / 31.9 / 44.2 | 379 of 3682 | 70.0 % |

Median run (by p99): `baseline-2`

Every run used the OpenGL RHI on the Radeon 890M. Outputs: run 1 of every mode on `DP-10`
(59.97 Hz), runs 2 and 3 on `DP-9` (60.24 Hz).

| Mode | Median run | Pass criterion | Verdict |
| --- | --- | --- | --- |
| `partial` | 53.1 fps, p99 41.2 ms, 11.42 % dropped | ≥ 59 fps, p99 ≤ 25 ms, ≤ 1 % dropped | **fail** by the median; run 3 (machine 53 % busy) passed: 59.8 fps, p99 22.0 ms, 0.36 % |
| `scroll` | 59.2 fps, p99 30.5 ms, 1.33 % dropped | the same | **fail** by the median; run 3 (64 % busy) passed: 59.8 fps, p99 22.0 ms, 0.36 % |
| `full` | 59.7 fps, p99 23.4 ms, 0.50 % dropped | ≥ 55 fps | **pass** in all three runs |

What the numbers say, and what they do not:

- **The uploads are not what is slow.** The render thread spent 27–34 ms per second in
  `partial`, 59–74 ms in `scroll` and 73–102 ms in `full`, that is about 0.5, 1.1 and 1.4 ms per
  frame for 0.6 MB, 9.2 MB and 14.7 MB of damage. The main thread spent 14–23 ms per second in
  every mode: the frame data never passes through it. Process CPU: 0.085–0.109 s/s
  (`partial`), 0.141–0.170 (`scroll`), 0.157–0.218 (`full`), producer thread included.
- **The failures are stalls of the whole machine.** The worst runs are `partial`, the lightest
  mode, with single gaps of 2.5 s and 3.8 s while the machine was 96–98 % busy; the two
  `partial` and `scroll` runs with the machine about 50–65 % busy passed every criterion.
- **The baseline does not meet p99 ≤ 25 ms either** (26.5, 27.5 and 31.9 ms, with only a
  spinner animating), so on this machine in this state no toolkit can pass the interval
  criterion; the remote screen adds little on top of what the desktop gives a plain window.
- **The upload is correct.** `--verify` runs of 8 s per mode (after the measurements, same
  build): 18, 17 and 16 GPU readbacks compared pixel by pixel with the shared slot, 0
  mismatches (`results/raw/verify-*.jsonl`).
- The same program under X11 (`QT_QPA_PLATFORM=xcb`, XWayland on the same KWin), `scroll`,
  10 s, `--verify`: 60.0 fps, p99 25.7 ms, max 34.0 ms, 0.17 % dropped, 22 readbacks, 0
  mismatches (one run, a check that the X11 path works, not a measurement).

Re-measuring on an idle machine is an owner task (below). Until then test 1 is neither passed
nor failed for Qt Quick: the program and the upload path are right, the machine was not.

## Test 2: keyboard grab on Wayland — works; uses private Qt API; needs the owner

**What is implemented.** When the remote screen is clicked (or `--grab-at-start`), the core
binds `zwp_keyboard_shortcuts_inhibit_manager_v1` on a second event queue of Qt's own
`wl_display` and calls `inhibit_shortcuts(window wl_surface, wl_seat)`; Right Ctrl
(keysym `0xffe4`) destroys the inhibitor, and so does the surface losing the focus; a click
takes the keyboard again. While grabbed, Tab stays in the session (the surface accepts every
key; checked with `--keys Tab`). Under X11 the same code path takes an active
`XGrabKeyboard` on Qt's own XCB connection, released on Right Ctrl, on focus loss and when the
window is deactivated.

**Checked without a person** (`results/raw/wayland-grab.jsonl`, `wayland-debug.err`,
`x11-grab.jsonl`):

- Wayland, KWin 6.8.4: the manager is offered once (version 1) and bound;
  `inhibit_shortcuts(new id zwp_keyboard_shortcuts_inhibitor_v1, wl_surface, wl_seat)` is sent
  and KWin answers `active()` 164 ms later (seen in `WAYLAND_DEBUG` and as
  `grab-event what=active`).
- X11 under XWayland: `XGrabKeyboard` returns `Success`, the ungrab happens at shutdown.

**Qt's own support.** Qt 6.12.1 has no client side for the inhibit protocol: no such symbol in
`libQt6WaylandClient` or in the Wayland platform plugins, and no API for it.

**How the handles are reached, and the criterion.** `wl_display` and `wl_seat` come from the
public `QNativeInterface::QWaylandApplication`. The window's `wl_surface` comes from
`QNativeInterface::Private::QWaylandWindow` (`surface()` and the `surfaceCreated` /
`surfaceDestroyed` signals, which the program uses so that it never keeps a proxy of a surface
that is gone), declared in the private header `QtGui/qpa/qplatformwindow_p.h`. Qt 6.12 has
**no public or documented interface that gives a window's `wl_surface`**; the other route,
`QPlatformNativeInterface::nativeResourceForWindow("surface", …)`, is QPA too. So the SPEC's
condition "only public or documented native-interface API" is **not met**: it needs the
`qt6-qtbase-private-devel` headers and can break with any Qt minor release. Nothing in Qt is
patched.

**The owner's check (KDE Plasma, Wayland):**

1. `target/release/my-cm-spike-qt --test interactive`.
2. Click the remote screen. The status bar says the keyboard is grabbed; the log shows
   `grab-engage ok=true` and `grab-event what=active`.
3. Press Alt+Tab, then Meta: **pass** if KWin's switcher and the launcher do **not** open and
   the log shows `key` lines for `Alt`, `Tab` and `Meta` (`keysym` `0xffe9`, `0xff09`,
   `0xffeb`).
4. Press Right Ctrl: the log shows `grab-release reason=Right Ctrl`, the status bar says it is
   not grabbed.
5. Press Alt+Tab and Meta again: **pass** if they now work normally.
6. Click the remote screen again: grabbed again (`grab-event what=active`).

## Test 3: screen reader — passes except the row role; level needs private API; Orca needs the owner

`tools/run-a11y.sh` (a private AT-SPI session through `../tools/a11y-session.sh`, then
`tools/a11y_check.py`), with the final build: **16 of 17 checks pass**
(`results/raw/a11y-check-1.json`); `../tools/atspi_dump.py` gives the raw tree
(`results/raw/atspi-dump.json`).

| Check | Result | What AT-SPI shows |
| --- | --- | --- |
| tree | pass | role `tree`, name "Connections", focusable, focused |
| rows | **fail** on the role | role `table cell` (not `tree item`), name, description (the status in words), states `expandable`, `expanded` / collapsed, `selectable`, `selected`, `focused`, actions Press and Toggle |
| level | pass | attribute `level` = 1 for sites, 2 for groups after expanding |
| tab list | pass | role `page tab list`, name "Sessions", 8 children of role `page tab`, exactly one `selected` |
| text field | pass | role `text`, `editable`, name "Quick connect", relation `labelled-by` → the label |
| surface | pass | role `canvas`, name "Remote screen of Session N", focusable, description says whether the keyboard is grabbed |
| updates | pass | Press on a folder row: `expanded`, `selected`, `focused`, rows 20 → 30; Press on tab 3: "Session 3" selected and the surface renamed; text typed through `EditableText` ("ssh user@server.example.test ğüşıöç İI") read back unchanged |

Qt's mapping, read in `qspiaccessiblebridge.cpp` (Qt 6.12.1): `QAccessible::TreeItem` becomes
`ATSPI_ROLE_TABLE_CELL`; nothing maps to `ATSPI_ROLE_TREE_ITEM`, so a Qt Quick tree row can
never be a `tree item` without changing Qt. Orca reads table cells inside a tree, but the role
is not the one the SPEC asks for.

A tree level is exported only through `QAccessibleAttributesInterface`, and the
`QAccessibleQuickItem` behind every QML item reports only the locale; QML's `Accessible` has no
attribute property. The program adds it with a public mechanism, `QAccessible::installFactory`,
whose interface subclasses `QAccessibleQuickItem` from the **private** header
`QtQuick/private/qaccessiblequickitem_p.h` (`cpp/treerow.cpp`). Same caveat as test 2.

What had to be added by hand to pass: `Accessible.onPressAction` on the tab buttons
(`QtQuick.Templates` tab buttons offer AT-SPI only "Set Focus"), a name on the field's label,
and the factory above.

**The owner's check with Orca** (KDE Plasma, Wayland): start Orca (`orca`), then
`target/release/my-cm-spike-qt --test interactive`, and with the keyboard only:

1. The tree has the focus at start: Orca says "Connections, tree" (or similar) and the
   first row when Down is pressed, with "collapsed" and "level 1".
2. Right on "Site 01": Orca says "expanded"; Down: "Group 01-01", "level 2".
3. Tab: "Quick connect, edit" (or "text"); type `ğüşıöç`: Orca echoes the letters.
4. Tab: "Session 1, page tab, selected", "1 of 8"; Right: "Session 2".
5. Tab: "Remote screen of Session 2", and its description.
6. **Pass** if every step is spoken, the level and expanded state included.

## Test 4: the big tree — RSS and expand pass; scrolling p99 fails under load

All 10,020 nodes expanded (`TreeView.expandRecursively`), the window's frames counted by the
same frame hook while a small spinner keeps every vsync busy.

| run | launch→first frame ms | RSS start / expanded MiB | expand all: call / max gap ms | collapse all: call / max gap ms | steady scroll p50 / p99 / max ms | flicks p50 / p99 / max ms | machine busy |
|---|---|---|---|---|---|---|---|
| tree-1 | 1776 | 202 / 206 | 174.6 / 877.8 | 72.3 / 80.2 | 15.1 / 54.6 / 1776.4 | 15.1 / 60.7 / 404.5 | 99.7 % |
| tree-2 | 364 | 202 / 206 | 77.3 / 95.3 | 130.3 / 127.2 | 16.6 / 30.7 / 57.7 | 16.5 / 30.2 / 37.9 | 77.0 % |
| tree-3 | 793 | 202 / 205 | 23.6 / 33.4 | 61.5 / 41.7 | 16.5 / 28.7 / 37.5 | 16.5 / 29.7 / 34.5 | 84.5 % |

Median run (by steady-scroll p99): `tree-2`
Launch to first frame, median of 3: 793 ms

Medians of the three runs, metric by metric: launch to first frame **793 ms** (`tools/launch.py`
stamps CLOCK_MONOTONIC just before `exec`); RSS **202 MiB** after start, **206 MiB** with
everything expanded, 209 MiB after collapsing; expand all: call 77.3 ms, longest frame gap
**95.3 ms**; collapse all: call 72.3 ms, longest gap **80.2 ms**; steady scroll p99 **30.7 ms**;
flicks p99 **30.2 ms**.

| Criterion | Result |
| --- | --- |
| RSS < 400 MB | **pass**: 202–206 MiB in every run |
| expand all / collapse all freeze ≤ 100 ms | **pass** by the medians (95.3 and 80.2 ms); run 1 (machine 99.7 % busy) froze 878 ms on expand, run 2 127 ms on collapse; run 3: 33 and 42 ms |
| p99 ≤ 20 ms while scrolling | **fail**: 28.7–54.6 ms steady, 29.7–60.7 ms flicking; the baseline window alone has p99 26.5–31.9 ms on this machine |

All three runs were on `DP-9`, the output the NVIDIA GPU scans out, where the window got about
61 frames per second (runs 2 and 3) on a 60.24 Hz output with alternating short and long intervals (p50 15.1–
16.6 ms): frames cross from one GPU to the other there, and the interval distribution is wider
than on `DP-10`. The model is windowed (only visible rows are delegates; `TreeView` asks the
Rust model for `index`, `parent`, `rowCount` and `data` of visible rows only), and nothing in the
program runs per frame except the frame hook.

## Test 5: text input — wired to text-input-v3; needs the owner

Checked without a person (`results/raw/wayland-debug-ti3.err`): the program binds
`zwp_text_input_manager_v3` (version 2 offered by KWin), and when the field gets the focus Qt
sends `enable`, `set_content_type` and `set_cursor_rectangle(24, 937, 1, 16)`, the caret's
position, then `commit`; KWin answers `done`.

**Qt chooses text-input-v2 on KWin by default.** Qt 6.12 prefers KDE's unofficial
`zwp_text_input_v2` over the standard `zwp_text_input_v3` whenever the compositor offers both
(`qwaylanddisplay.cpp`, `checkTextInputProtocol`), so on KWin and on GNOME input methods would go
through different protocols. The program sets Qt's documented `QT_WAYLAND_TEXT_INPUT_PROTOCOL`
to `zwp_text_input_v3` before the application starts, so it is v3 everywhere (`cpp/hooks.cpp`,
`prepare_platform`).

Every input-method event the field receives (preedit, commit, replacement, cursor rectangle) is
logged as `input-method`, and every text change as `text-edited`, in `--test interactive` only.

**The owner's check** (KDE Plasma, Wayland). Before: in System Settings → Keyboard → Virtual
Keyboard choose "IBus Wayland" (on this machine KWin's input method is currently Plasma's own
virtual keyboard, which does not run IBus engines), and add the Pinyin engine in IBus
(`ibus-libpinyin` is installed). Then `target/release/my-cm-spike-qt --test interactive`, Tab
to the field, and:

1. Turkish layout: type `ğüşıöçĞÜŞİÖÇ`. **Pass** if the field shows exactly that and the log's
   `text-edited` lines agree.
2. Dead keys (a layout with dead keys, such as "English (US, intl., with dead keys)"): type
   `'` then `e`, and `` ` `` then `a`. **Pass** if `é` and `à` appear, and the log shows the
   dead key as a preedit or as a single commit.
3. Pinyin: switch to Chinese (Pinyin), type `nihao`. **Pass** if the preedit `nihao` is shown in
   place, underlined, inside the field (log: `input-method` lines with a non-empty `preedit`),
   the candidate window opens next to the caret, not in a corner of the screen, and choosing
   你好 commits it (log: `commit":"你好"`).

## The look, light and dark, keyboard only

Checked on KDE Plasma 6.8.4, Wayland, with the final build:

- **Both schemes render** with the DESIGN tokens (`results/raw/shot-dark.png`,
  `shot-light.png`, rendered by Qt with `QQuickWindow::grabWindow`, `--screenshot`, and looked
  at). The desktop's own preference arrives through the Settings portal (`color_scheme` in the
  startup line: `dark` on this desktop). `QStyleHints::setColorScheme` does nothing under the
  portal platform theme in Qt 6.12 (`QXdgDesktopPortalTheme` does not implement
  `requestColorScheme`), so `--scheme` is read by the `Theme` singleton from the core instead.
- **Contrast** (WCAG 2.2, computed from the tokens): every text pair is 4.5:1 or more in both
  schemes (lowest: placeholder `muted` on `win` in light, 5.20); every status mark and focus
  ring is 3:1 or more, on the selected row too (lowest: the lost-connection triangle on the
  selected row in light, 4.13). **DESIGN's `border` and `bstrong` tokens fail 3:1 for an input's
  edge** (`bstrong` on `win`: 2.31 dark, 1.78 light); the spike draws the field's edge in
  `muted` instead (6.58 dark, 5.59 light, against the pane). This needs a decision in DESIGN.md.
- **Keyboard only** (`--keys`, keys sent to the window a frame apart, `results/raw/focus-walk.jsonl`):
  Tab goes tree → field → the current tab → remote screen → tree, Shift+Tab the reverse; the
  tab strip is one Tab stop and Left/Right move between tabs and select them; in the tree,
  Down/Up move, Right expands (rows 20 → 30 → 79), Left collapses. Two things needed our own
  code: `TableView` takes Tab for moving between cells, which traps the keyboard in the tree
  (now one Tab stop), and every tab button was a separate Tab stop (now only the current one).
  One gap left: Left on a child row does not move to its parent as the WAI-ARIA tree pattern
  does; Qt's `TreeView` has no such behaviour, it would be ours to add.
- Under X11 (XWayland) the same window, the keyboard walk and the grab work
  (`results/raw/x11-grab.jsonl`, `shot-x11.png`).
- **GNOME was not checked**: GNOME is not installed on this machine (owner task).

## Findings outside the five tests

- **Qt loads the desktop's platform theme unless told not to.** On Plasma it loaded
  `KDEPlasmaPlatformTheme6` and with it 27 KDE Frameworks libraries; asking for the
  `xdgdesktopportal` theme alone is not enough, because that theme loads the desktop's theme as
  its base. `QGuiApplication::setDesktopSettingsAware(false)` plus the portal theme leaves the
  generic Unix theme as the base: shared objects 318 → 277, RSS at first frame 215 → 202 MiB (one run each), no
  KDE theme. Each startup line records what is loaded (`loaded`).
- **Every image-format plugin on the system is loaded** (38, including the KDE Frameworks
  `kimg_*` plugins and `libKF6Archive`) the first time a clipboard offer arrives: the text
  field asks whether it can paste, and `QInternalMimeData::formats` calls
  `QImageReader::supportedImageFormats` (backtrace taken with gdb). Not desktop-specific (they
  load wherever they are installed), but a memory cost and, for the product, parsers that a
  remote clipboard must never reach; the product needs a deliberate plugin set.
- Opening the private AT-SPI bus activates `xdg-desktop-portal`, its KDE and GTK backends, the
  document portal, the permission store and `ksecretd` on it; they outlive the session.
- `cxx` 1.0.206's generated C++ gives one `-Wmaybe-uninitialized` warning for
  `rust::Vec<DamageRect>` under GCC at `-O3` (generated code, not ours).
- KWin chooses the output a window opens on; on this machine runs landed on two different GPUs.

## Build and size

| | |
| --- | --- |
| Clean release build | 48.2 s wall, 147.3 s user, 15.2 s system (`cargo clean`, then `cargo build --release`; load average 39–44 during it) |
| Release binary | 3,942,544 bytes; 2,587,896 stripped. Links `libQt6Core`, `Gui`, `Qml`, `QmlMeta`, `QmlModels`, `QmlWorkerScript`, `Quick`, `OpenGL`, `Network`, `DBus`; at run time also the QML modules `QtQuick.Templates`, `QtQuick.Shapes`, `QtQml.Models`, the `wayland` (or `xcb`) platform plugin and the `xdgdesktopportal` theme |
| Rust crates | 53 compiled into the program, 69 with build-time crates (`cargo tree`, Linux). Licences of the 69: 45 MIT OR Apache-2.0, 10 MIT, 3 Apache-2.0, 2 Unlicense OR MIT, 2 MIT/Apache-2.0, 2 Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT, 2 Apache-2.0 OR MIT, 1 Zlib, 1 (MIT OR Apache-2.0) AND Unicode-3.0, 1 ISC. Direct: cxx, cxx-qt, cxx-qt-lib, rustix, serde_json, wayland-backend, wayland-client, wayland-protocols, x11rb; build: cxx-qt-build |
| Qt | LGPL-3.0 (or GPL) system libraries, compatible with GPL-3.0-or-later |
| Unit tests | 5, all passing (`cargo test --release`); `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean |

Lines of code (non-blank, non-comment):

| Part | Files | Lines |
| --- | --- | --- |
| Frame exchange and producer | `src/frames.rs`, `src/producer.rs` | 512 |
| Measurements, logging | `src/metrics.rs`, `src/log.rs` | 266 |
| Test timelines, configuration, callbacks | `src/app.rs`, `src/main.rs` | 806 |
| Keyboard grab | `src/grab.rs` | 328 |
| Tree model | `src/tree_model.rs` | 213 |
| Bridge declarations | `src/controller.rs`, `src/ffi.rs`, `build.rs` | 206 |
| C++: surface and upload | `cpp/remotesurface.*` | 246 |
| C++: hooks, handles, platform | `cpp/hooks.*` | 252 |
| C++: tree level for AT-SPI | `cpp/treerow.*` | 55 |
| QML | `qml/*.qml` | 483 |
| Tools | `tools/*.py`, `tools/*.sh` | 367 |
| **Total** | | **3,734** |

## Not verified, and why

- Tests 1 and 4 on an idle machine: the machine was never idle (load 40–150) during the session.
- Test 2's effect on system shortcuts, Orca's speech (test 3), and input methods (test 5): they
  need a person at the keyboard.
- GNOME, on Wayland and X11: not installed here.
- The NVIDIA GPU as the renderer, and Vulkan: not measured; Qt used OpenGL on the Radeon.

## Owner tasks

1. Re-run `tools/measure.sh` with the machine idle (no virtual machines, containers or builds)
   and the window on the main display, then `python3 -I tools/summarize.py`.
2. Test 2 checklist above (Alt+Tab and Meta while grabbed and after Right Ctrl).
3. Test 3 checklist with Orca.
4. Test 5 checklist (select "IBus Wayland" as KWin's virtual keyboard first).
5. The look and the keyboard walk on a GNOME session, Wayland and X11 (needs a GNOME install).
6. Decide the input-edge colour in DESIGN.md (`border`/`bstrong` are below 3:1).
