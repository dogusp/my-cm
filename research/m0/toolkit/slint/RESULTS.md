# Slint candidate: results

Measured on 2026-12-22. Every number below comes from a run of the release build; the raw JSON
lines are in `results/raw/` (not committed). How each test is run: `README.md`.

## Verdict

| Test | Result |
| --- | --- |
| 1. Remote screen | **Not passed** on this machine (median partial 56.8 fps, p99 35.3 ms, 5.3 % dropped; scroll 54.0 fps, p99 42.4 ms; full 55.7 fps), but every run was on a saturated machine: not a valid verdict. Damage-only upload with `glTexSubImage2D` works |
| 2. Keyboard grab on Wayland | **Implemented with public API; needs the owner.** KWin confirms the inhibitor (`active`); the key checks need a person |
| 3. Screen reader | **Fails.** No tree item role, no level, no expanded/collapsed state on Linux; the surface is not focusable while unfocused |
| 4. Big tree | Memory and freeze pass (139 MB expanded; ≤ 70 ms); scroll p99 32.6 to 35.6 ms does **not** pass the 20 ms line, on a saturated machine: not a valid verdict |
| 5. Text input | **Needs the owner.** text-input-v3 is reached (`Ime::Enabled`); IBus is not running in the session, so no Chinese test was possible |

SPEC's rule: Slint is chosen only if it passes all five. **Test 3 fails for reasons that cannot be
fixed in this program** (they need changes in Slint and in AccessKit's Linux adapter, below), so on
the SPEC's terms Qt Quick stays, whatever tests 1, 2, 4 and 5 show.

**The timing numbers are not valid for pass or fail.** The machine was saturated by other work
during every run (1-minute load average 40 to 260 on 24 hardware threads: VMs, compilers and
fuzzers of other agents, and two `xdg-desktop-portal` processes spinning at 96 % CPU each for
about 20 hours). `tools/measure.sh` waited for a quieter machine and recorded the load before
and after each run; no run started below its limit. Tests 1 and 4 must be run again on a quiet
machine, the same way for both candidates, before the numbers are compared (owner tasks).

## Machine

| | |
| --- | --- |
| CPU | AMD Ryzen AI 9 HX 370, 12 cores / 24 threads; 61 GiB RAM |
| GPU used | **AMD Radeon 890M (integrated)**, Mesa 26.3.2 radeonsi, OpenGL 4.6 core profile. The default EGL device on this laptop is the iGPU, not the NVIDIA RTX 4070 Laptop (driver 620.85.02) |
| Displays | four outputs, all at scale 1.5: DP-11 3840×2160 @ 60.00 Hz (AMD), DP-9 2560×1600 @ 60.24 Hz (connected to the NVIDIA GPU), DP-10 2560×2880 @ 59.97 Hz (AMD), eDP-1 3840×2400 @ 60.00 Hz (AMD) |
| Window | 1600×1000 logical = 2400×1500 physical at scale 1.5; KWin places it on the active output, so runs landed on DP-9 or DP-10 (each summary records its monitor) |
| Session | KDE Plasma 6.8.4, KWin 6.8.4, **Wayland**; X11 checked through Xwayland |
| Kernel | Linux 7.3.9 (Fedora 45) |
| Rust | rustc / cargo 1.100.1 |
| Slint | 1.19.1 (winit 0.30.13, skia-safe 0.157.0, glutin 0.32.3, AccessKit 0.25.2 with accesskit_unix 0.24.2 / accesskit_atspi_common 0.21.2) |

## Choices

**Backend and renderer: winit + Skia OpenGL** (`BackendSelector::new().backend_name("winit")
.renderer_name("skia-opengl").require_opengl()`). Skia is Slint's best-quality GPU renderer on
Linux and the one Slint recommends for desktop; FemtoVG is the lighter alternative and is
available behind `--features femtovg` for comparison. The software renderer and LinuxKMS are not
candidates for a desktop window. Desktop OpenGL (not GLES) is required so that BGRA can be
uploaded into an RGBA8 texture (`GL_BGRA` source format); under GLES this needs a BGRA internal
format, which Slint's borrowed-texture import (`RGBA8` for Skia) does not accept. A wgpu texture
import exists only behind Slint's `unstable-wgpu-*` features, so it was not used.

**Damage-only upload.** The producer writes into a triple-buffered `memfd` (3 × 14.7 MB, mapped
once). In `RenderingState::BeforeRendering` (Slint's rendering notifier, current GL context), the
interface takes the newest frame and calls **`glTexSubImage2D(GL_TEXTURE_2D, 0, x, y, w, h,
GL_BGRA, GL_UNSIGNED_BYTE, …)` once per damage rectangle**, reading straight from the shared
mapping with `GL_UNPACK_ROW_LENGTH = 2560`; nothing is copied on the CPU. The texture
(`glTexStorage2D`, RGBA8, 2560×1440) is shown through `BorrowedOpenGLTextureBuilder`
(public API); Skia wraps it every frame without copying. Skia caches GL state, so the
notifier saves and restores the texture binding, the unpack buffer and the four unpack
parameters it changes; 0 GL errors over all runs.

**Frame timing.** `RenderingState::AfterRendering` read with `CLOCK_MONOTONIC`. Slint calls it
before `swap_buffers`, so it marks when a frame was finished, not when it was shown. Each frame
therefore also requests `wp_presentation` feedback (the compositor's own presentation time on
the same clock); both are reported ("interval" and "presented").

**What Slint does every frame.** The Skia GL surface redraws the whole window on every frame
(no partial rendering on this path) with swap interval 1; a new remote-screen frame is a
`request_redraw` from the producer thread (`upgrade_in_event_loop`), coalesced.

## Test 1: remote screen

60 s per run after a 3 s warm-up, three runs per mode, the median run by p99 interval in bold.
"fps" counts renders that showed a new producer frame; "dropped" is produced frames never shown
(sequence gaps); "CPU iface" is the process minus the producer thread; "presented" is the
compositor's `wp_presentation` interval; "discarded" is frames the compositor never showed.

All 12 runs were on a loaded machine (1-minute load average before each run in the table; no
run started below the script's limit of 12). Two runs overlapped the Qt agent's own work, as the
lead reported: `screen-scroll-3` (Qt checks and a cargo build, 10:34:27 to 10:35:33) and
`screen-full-1` (Qt clippy and tests, 10:38:33 to 10:39:36). **`screen-scroll-3` was repeated**
afterwards (the table shows the repeat; the first run is kept as
`screen-scroll-3.superseded.jsonl.txt`). **`screen-full-1` was not repeated**: the repeat was
still waiting for a quieter machine when the lead asked to wrap up, so the table shows the
overlapped run. Raw data: `results/raw/20261222-101045/`.

| run | fps | p50 ms | p99 ms | max ms | dropped % | upload p99 ms | CPU iface ms/s | CPU main ms/s | presented p99 ms | discarded | monitor | load |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| partial-1 | 54.63 | 16.78 | 35.65 | 899.14 | 8.94 | 3.67 | 141.0 | 125.7 | 50.03 | 196 | DP-10 59.97 Hz | 63.1 |
| partial-2 | 56.57 | 16.71 | 31.65 | 606.54 | 5.72 | 3.30 | 152.3 | 135.5 | 50.02 | 330 | DP-10 59.97 Hz | 45.0 |
| **partial-3** | **56.80** | **16.68** | **35.34** | **51.64** | **5.33** | **1.77** | **151.9** | **137.5** | **39.94** | **265** | DP-9 60.24 Hz | 63.8 |
| scroll-1 | 57.21 | 16.67 | 34.86 | 56.58 | 4.66 | 9.85 | 232.1 | 210.6 | 33.80 | 733 | DP-9 60.24 Hz | 74.0 |
| **scroll-2** | **54.00** | **16.77** | **42.41** | **147.39** | **10.00** | **17.18** | **258.6** | **233.6** | **48.46** | **660** | DP-9 60.24 Hz | 44.5 |
| scroll-3 (repeated) | 46.14 | 19.25 | 51.06 | 97.83 | 23.08 | 19.42 | 206.7 | 185.5 | 66.70 | 307 | DP-10 59.97 Hz | 49.0 |
| full-1 (overlapped Qt) | 45.90 | 18.96 | 44.47 | 65.93 | 23.47 | 20.87 | 260.3 | 238.0 | 48.49 | 473 | DP-9 60.24 Hz | 25.2 |
| full-2 | 59.23 | 16.55 | 28.68 | 99.30 | 1.28 | 6.77 | 300.8 | 274.7 | 33.69 | 874 | DP-9 60.24 Hz | 36.2 |
| **full-3** | **55.65** | **16.78** | **39.09** | **58.56** | **7.22** | **12.75** | **245.5** | **223.8** | **50.03** | **159** | DP-10 59.97 Hz | 37.7 |

Other figures of the same runs: upload p50 0.23 to 0.29 ms (partial, 8.2 to 8.5 rectangles per
frame, 35 MiB/s), 1.6 to 2.5 ms (scroll, one 2560×900 rectangle, about 510 MiB/s), 2.3 to 6.0 ms
(full, 650 to 830 MiB/s); the producer thread (the stand-in session worker, not the interface)
used 20 ms/s in partial and 145 to 176 ms/s in scroll and full; 0 GL errors in every run.

**Against SPEC's pass line** (partial and scroll ≥ 59 fps, p99 ≤ 25 ms, ≤ 1 % dropped; full
≥ 55 fps): no partial or scroll run passes; the median full run passes the fps line (55.65).
The p50 of 16.7 ms (one refresh) shows Slint keeping up when it gets the CPU; the misses are
long intervals at the tail, the pattern of a starved process. Whether Slint passes on a quiet
machine is **not known** from these runs.


## Test 2: keyboard grab

**Implemented with public API only**, no Slint patch:

- **Wayland**: `slint::Window::window_handle()` (feature `raw-window-handle-06`) gives winit's
  `wl_display` and `wl_surface`; `wayland-backend`'s `Backend::from_foreign_display` wraps the
  display, and our own event queue binds `zwp_keyboard_shortcuts_inhibit_manager_v1` and calls
  `inhibit_shortcuts(surface, seat)`. winit reads the socket; we only dispatch our queue.
- **X11**: the same handle gives the Xlib `Display*`; `XGetXCBConnection` and x11rb's
  `XCBConnection::from_raw_xcb_connection` issue `GrabKeyboard` on the window.
- Focus on the surface (click or Tab) takes the grab; Right Ctrl (`Key::ControlR`) releases it;
  losing focus releases it. While grabbed, Tab stays in the surface.

Checked automatically:

- KWin 6.8.4 advertises `zwp_keyboard_shortcuts_inhibit_manager_v1` v1. With `--focus surface`:
  `requested` → `active` 21 µs later (the compositor's own confirmation); destroyed at exit.
- Xwayland (`env -u WAYLAND_DISPLAY`): the first `GrabKeyboard` came back **`NOT_VIEWABLE`**
  (focus arrived before the window was mapped), the next one on the following focus-in
  **`SUCCESS`**; released at exit. A product would retry on map.
- Slint has distinct keys `Key::Control` / `Key::ControlR` and `Key::Meta` / `Key::MetaR`
  (winit's key location). Whether KWin delivers Alt+Tab and Meta to the window **cannot be
  verified without a person**: injecting keys needs `org_kde_kwin_fake_input` (restricted to
  authorised clients) or uinput (root), and would switch windows on the owner's desktop.

**Owner's checklist** (KDE Plasma, Wayland):

1. `target/release/my-cm-spike-slint --test interactive --no-producer | tee /tmp/grab.jsonl`
2. Click the remote screen (right side). The log shows `"ev":"inhibitor","action":"active"`.
3. Press Alt+Tab: the window switcher must **not** appear; the log shows `"ev":"key"` lines with
   `"key":"Tab"` and `"alt":true`, `"inhibitor_active":true`.
4. Press and release Meta (Super): the launcher must **not** open; the log shows a key line with
   `"key":"Meta"` (left) or `"MetaR"`.
5. Press Right Ctrl: the log shows `"key":"ControlR"` then `"action":"destroyed"`. Alt+Tab and
   Meta now work normally (the switcher and the launcher open).
6. Click the remote screen again: `"action":"active"` again; repeat 3.
7. Left Ctrl must not release the grab (`"key":"Control"`).
8. X11 (in an X11 session, or with `env -u WAYLAND_DISPLAY` under Xwayland): repeat 2 to 5; the
   log shows `"ev":"x11_grab","status":"SUCCESS"` and `"released"` instead.

## Test 3: screen reader

Run with `tools/run-a11y.sh` in the shared private accessibility session; the dumps are from
`../tools/atspi_dump.py`. Results (`results/raw/a11y-20261222-093510/summary.json`):

| SPEC check | Found | Result |
| --- | --- | --- |
| Tree as role tree | `tree` "Connections", 20 children | pass |
| Tree items as tree item | **`list item`** | **fail**: Slint's `AccessibleRole` has `tree` but no tree item; `list-item` maps to AccessKit `ListBoxOption` |
| Level | **none** (only `posinset` / `setsize`) | **fail**: Slint has no level property; AccessKit has `Node::set_level`, but its AT-SPI adapter exports no `level` attribute |
| Expanded / collapsed | **no state at all** | **fail**: Slint sets AccessKit `expanded` from `accessible-expandable/expanded`, but accesskit_atspi_common 0.21.2 (latest) maps no expandable/expanded/collapsed state |
| Selected follows | after Down: row 2 `selected`, `focused`; row 1 not | pass |
| Expand updates the tree | children 20 → 30 → 40 | pass |
| Tabs as page tab list with the selected tab | `page tab list` "Sessions", 8 `page tab`; "Session 4" `selected` after `tab 3` | pass |
| Text field: editable text with its label | `entry` named "Filter", `editable`, `focusable`, `single-line`; text "hello" read through Atspi.Text after typing | pass (the label is the accessible name; there is no labelled-by relation) |
| Surface: named, focusable | `image` "Remote screen" with its description; **`focusable` only while focused** | **partial**: AccessKit adds the Focus action only for buttons, check boxes, combo boxes, list box options, text inputs, sliders, spin buttons and tabs |

Also observed: the tree is a virtualised list, so only the rows on screen exist in AT-SPI
(40 of 79 after the sub-folder expansion); `setsize` is the visible-row count of the container
(AccessKit takes it from the container), so the item position is given as "row n of all visible
rows", not "n of siblings at level k". Orca would read "list item" and no expanded state on a
folder; that is the user-facing consequence.

The fixes are upstream in two projects: a tree item role and a level property in Slint, and the
expanded/collapsed states and the level attribute in AccessKit's AT-SPI adapter.

**Owner's checklist** (Orca, after the upstream gaps; recorded for completeness):

1. Start Orca (Super+Alt+S), run `target/release/my-cm-spike-slint --test interactive --focus tree`.
2. Down / Up on the tree: Orca reads the row name, "selected", and its position.
3. Right on "Site 01": expected "expanded"; Left: "collapsed" (today: nothing).
4. Tab to the tab strip, Left / Right: Orca reads "Session N, page tab, selected".
5. Tab to the field: "Filter, entry"; type: characters echoed.
6. Tab to the remote screen: "Remote screen, image" and the description.

## Test 4: big tree

The 10,020-node tree is a flat Rust `Model` (one row per visible node, `ModelNotify` splices on
expand and collapse) shown by a virtualised `ListView` (Slint instantiates only visible rows).
Scrolling is scripted at 5,000 px/s from the frame clock (a new offset after every frame);
flicks are 10 synthetic drags through `Window::dispatch_event`. Intervals are between frames in
which the list moved (`AfterRendering`), and between their presentation times.

Three runs, all on a loaded machine (load 52.8, 29.2 and 17.6 before them); the median run
by scroll p99 is in bold. Raw data: `results/raw/20261222-101045/tree-*.jsonl`.

| run | first frame ms | RSS start MiB | RSS all expanded MiB | expand all → next frame ms | collapse all → next frame ms | scroll px/s | scroll p50 ms | scroll p99 ms | scroll max ms | flick p99 ms | flick max ms | presented scroll p99 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| tree-1 | 1132 | 137.5 | 137.9 | 69.8 | 2.0 | 4998 | 16.59 | 35.56 | 89.95 | 32.50 | 44.65 | 34.18 |
| tree-2 | 465 | 138.6 | 138.9 | 21.4 | 2.7 | 4998 | 16.54 | 32.63 | 48.77 | 36.56 | 169.53 | 33.59 |
| **tree-3** | **131** | **138.6** | **138.9** | **8.5** | **9.9** | **4998** | **16.55** | **34.36** | **300.79** | **35.77** | **149.01** | **35.23** |

"First frame" is from `main` to the first `AfterRendering` (cold caches in run 1). Expanding all
10,020 nodes costs well under 1 ms in the model handler; the window never froze for more than
70 ms on expand or collapse (SPEC limit 100 ms). RSS with everything expanded: **139 MB**
(SPEC limit 400 MB): pass. Scroll p99 32.6 to 35.6 ms against the SPEC limit of 20 ms: **not
passed on this machine**; the p50 is one refresh (16.55 ms), the tail is again the load.


## Test 5: text input

Slint's `TextInput` uses winit's input-method support, which is `text-input-v3` on Wayland.
Checked automatically with `--focus field`: winit reports `Ime::Enabled` when the field gets the
focus and `Ime::Disabled` when it loses it, and the compositor sends empty preedits; Slint's
`TextInput.preedit-text` property is logged on every change. **IBus is installed
(`ibus`, `ibus-libpinyin`) but not running** in the session and KWin has no input method set, so
no Chinese preedit could be produced; the keyboard layout is `tr`.

**Owner's checklist:**

1. In System Settings → Keyboard → Virtual Keyboard, choose **IBus Wayland**; in IBus
   preferences add **Chinese – Intelligent Pinyin**. Keep the Turkish (`tr`) layout.
2. `target/release/my-cm-spike-slint --test interactive --focus field --no-producer | tee /tmp/ime.jsonl`
3. Turkish: type `ğüşıöç`, then with Shift `ĞÜŞIÖÇ`, then `i` / `İ` (Shift+i) and `ı` / `I`.
   Each must appear as typed. Log: `"ev":"field_edited"` with the text.
4. Dead keys (`tr` layout, AltGr combinations such as AltGr+; then a vowel): the composed
   character appears.
5. Switch to Pinyin (Super+Space), type `nihao`: the preedit `nihao` (or 你好 candidates) is shown
   **in the field, at the caret**; the candidate window opens **next to the caret**. Log:
   `"ev":"winit_ime"` with `"kind":"preedit"` and `"ev":"field_preedit"`.
6. Press Space or 1: 你好 is committed. Log: `"kind":"commit"` then `field_edited`.

## Recorded, not pass or fail

| | |
| --- | --- |
| Build from clean (`cargo build --release`, empty target dir) | **3 min 14 s** wall, 757 % CPU, peak RSS 1.25 GiB, at load 51 → 70. The build **downloads a prebuilt Skia** from GitHub (`rust-skia/skia-binaries`); an offline build (Flatpak, distribution packages) must build Skia from source (Python, Ninja, Clang, much longer) or pre-fetch the archive |
| Release binary | 161 MB with line-table debug info; **28.0 MB stripped**. Links `libfreetype.so.6`, `libfontconfig.so.1`, `libharfbuzz`, `libpng16`, `libstdc++`, `libglib-2.0` and a few more; OpenGL, EGL, Wayland and X libraries are loaded at run time |
| Dependencies (`cargo tree -e normal`, Linux target) | **361** crates (FemtoVG off; 366 with it). Licences: 342 permissive (MIT, Apache-2.0, BSD, ISC, Zlib, 0BSD, Unlicense, CC0 alternatives), 25 Unicode-3.0 (ICU data), **10 Slint crates `GPL-3.0-only OR` Slint's two commercial licences**. Slint pulls in wgpu 30 (13 crates) even with only the OpenGL renderers enabled (through `i-slint-core`) |
| Licence | Slint is used under **GPL-3.0-only**, which GPL-3.0-or-later code may link; the combined program is distributed under GPL-3.0 |
| Memory | RSS 138.6 MB at start, 138.9 MB with all 10,020 nodes expanded (tree runs); 171 to 177 MB in the screen and interactive runs, which also map the 44 MB of shared frame buffers |

Lines of code (non-blank, non-comment; `cargo fmt` style):

| Part | Lines |
| --- | --- |
| Interface (`ui/app.slint`: tree, tabs, surface, field, own controls) | 372 |
| Shared start-up, notifier, keyboard, grab (`src/main.rs` lines 1–762) | ~700 |
| Test 1: producer and memfd (`src/frames.rs`, 49 of them tests), GL upload (`src/screen.rs`), summary (`main.rs`) | 379 + 164 + ~135 |
| Test 2: Wayland (`src/wayland.rs`, also presentation feedback) and X11 (`src/x11.rs`) | 255 + 81 |
| Test 3: control commands (`main.rs`) and `tools/a11y_check.py`, `tools/run-a11y.sh` | ~90 + 208 + 21 |
| Test 4: tree model (`src/tree.rs`, 29 tests) and the scripted scroll (`main.rs`) | 227 + ~300 |
| Measurement (`src/metrics.rs`, `tools/measure.sh`, `tools/summarize.py`) | 151 + 73 + 103 |

## Problems found

- **AccessKit's Linux adapter drops tree semantics**: no expandable/expanded/collapsed states,
  no level attribute (accesskit_atspi_common 0.21.2). Slint lacks a tree item role and a level
  property. Test 3 cannot pass without upstream changes in both.
- **The Skia path redraws the whole window every frame** and only has `BeforeRendering` /
  `AfterRendering` hooks; there is no damage-based partial update of the window for a GPU
  texture item.
- **Skia leaves cached GL state** that the notifier must restore by hand; undocumented in Slint.
- **Presentation output**: KWin 6.8.4 sends no `wp_presentation_feedback.sync_output`; the
  monitor is read from winit instead (`current_monitor`, through the unstable `winit_030` API).
- **Build needs**: `freetype-devel` and `fontconfig-devel` (Skia links the development names;
  `tools/link-shim.sh` works around it) and network access for Skia's prebuilt binary.
- `i-slint-core` pulls in wgpu even when no wgpu renderer is enabled.

## Not verified, and why

- Tests 1 and 4 on a quiet machine (the load above); the same output for both candidates.
- Alt+Tab and Meta reaching the window, and their normal behaviour after Right Ctrl (test 2):
  needs a person pressing keys.
- Turkish and Chinese typing (test 5): needs a person, and IBus set up as KWin's input method.
- Orca's speech (test 3): needs a person; the AT-SPI gaps above already fail the test.
- The NVIDIA GPU: by PRIME offload (`__NV_PRIME_RENDER_OFFLOAD=1
  __GLX_VENDOR_LIBRARY_NAME=nvidia __EGL_VENDOR_LIBRARY_FILENAMES=…/10_nvidia.json`) a short
  partial run gave 43 fps with 28 % dropped under the same load; not measured three times.
