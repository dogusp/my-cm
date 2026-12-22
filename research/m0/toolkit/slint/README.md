# my-cm M0 toolkit bake-off: the Slint candidate

The Slint side of `../SPEC.md`: the same small program as `../qt/`, written with Slint 1.19.1
(winit backend, Skia OpenGL renderer) and measured the same way. Research code, not product code:
it lives outside the product workspace, with its own `Cargo.lock`. Results are in `RESULTS.md`.

## Layout

| Path | What it is |
| --- | --- |
| `ui/app.slint` | The window: tree, tab strip, remote-screen surface, text field; our own controls, no std-widgets style |
| `src/main.rs` | Start-up, backend selection, the rendering notifier, the four modes (`--test`), keyboard handling, the summaries |
| `src/frames.rs` | The producer thread: a triple-buffered `memfd`, 60 Hz frames, damage rectangles |
| `src/screen.rs` | The GL texture of the remote screen and the damage upload (`glTexSubImage2D` per rectangle) |
| `src/wayland.rs` | Wayland extras on winit's `wl_display`: the keyboard-shortcuts inhibitor and `wp_presentation` feedback |
| `src/x11.rs` | The X11 keyboard grab (x11rb on winit's Xlib connection) |
| `src/tree.rs` | The 10,020-node tree as a flattened Rust `Model` |
| `src/metrics.rs` | Clocks, CPU and RSS readings, percentiles, JSON-lines output |
| `tools/measure.sh` | Tests 1 and 4: three runs of each, gated on a quiet machine; then `summarize.py` |
| `tools/summarize.py` | Tables and the median run of a `results/raw/<stamp>/` folder |
| `tools/run-a11y.sh`, `tools/a11y_check.py` | Test 3, automated part, in the shared private accessibility session |
| `tools/link-shim.sh` | Build workaround when `freetype-devel`/`fontconfig-devel` are not installed (below) |

## Build

Needs Rust 1.85 or newer (edition 2024), a C++ toolchain (Skia's bindings download a prebuilt
Skia; nothing is compiled from Skia's sources), and the fonts in `../fonts/` (see
`../README.md`).

Skia links `libfreetype.so` and `libfontconfig.so`, the development names that `freetype-devel`
and `fontconfig-devel` install. With those packages:

```bash
cargo build --release
```

Without them (as on the measuring machine), create the two symlinks first; `build.rs` adds the
folder to the linker's path. The resulting binary is the same (it records the libraries' sonames):

```bash
tools/link-shim.sh
cargo build --release
```

Slint's font discovery would also want `fontconfig-devel`; `Cargo.toml` turns on fontique's
documented `fontconfig-dlopen` feature instead, so no build step needs it.

`--features femtovg` adds Slint's FemtoVG renderer for a comparison run (`--renderer femtovg`).

Unit tests (`frames`: the consumer's view always equals a full repaint, in every mode, with forced
drops; `tree`; `metrics`):

```bash
cargo test --release
```

## Run

All output is JSON lines on stdout; every run starts with `start`, `gl`, `wayland` and
`first_frame` events and ends with a `summary` (timed tests) and `exit`.

```text
my-cm-spike-slint [--test screen|tree|interactive|control] [--mode partial|scroll|full]
                  [--seconds N] [--warmup N] [--renderer skia-opengl|femtovg] [--no-producer]
                  [--quit-after N] [--focus tree|field|surface]
```

### Test 1: remote screen

```bash
target/release/my-cm-spike-slint --test screen --mode partial --seconds 60 --warmup 3
```

Three runs of every mode, then tables and the median run:

```bash
tools/measure.sh screen          # or: tools/measure.sh all  (tests 1 and 4)
```

`measure.sh` waits (by default up to 30 min per run) until the 1-minute load average is below 6
and no other spike window (Qt or Slint) is open, and records the load and the busiest processes
before and after each run in `results/raw/<stamp>/`. A run that had to start on a busy machine
is marked `"loaded": true` in its `conditions` line.

Frame times come from Slint's rendering notifier (`RenderingState::AfterRendering`, read with
`CLOCK_MONOTONIC`); on Wayland every frame also asks for `wp_presentation` feedback, whose
presentation times (same clock) are reported next to them.

### Test 2: keyboard grab

```bash
target/release/my-cm-spike-slint --test interactive
```

Click the remote screen (or Tab to it): the program asks KWin to inhibit system shortcuts on its
`wl_surface` (`inhibitor` events: `requested`, then `active` or `inactive`). Every key the surface
receives is logged (`key`, pressed and released, with the grab and the inhibitor's state), and so are winit's raw key events
(`winit_key`, with the physical key and its location). Right Ctrl releases the inhibitor;
clicking the surface takes it again. Under X11 (`env -u WAYLAND_DISPLAY`, i.e. Xwayland) the same
is done with `GrabKeyboard` (`x11_grab` events). The owner's checklist is in `RESULTS.md`.

### Test 3: screen reader

```bash
tools/run-a11y.sh
```

Starts the program with `--test control` inside the shared private accessibility session
(`../tools/a11y-session.sh`), drives it through stdin, dumps the AT-SPI tree with
`../tools/atspi_dump.py` after every step and evaluates SPEC's checks into `summary.json` in
`results/raw/a11y-<stamp>/`. Commands of `--test control` (one per line on stdin; each answers
with `{"ev":"done",...}`): `expand N`, `collapse N`, `select N`, `tab N`,
`focus tree|field|surface`, `type TEXT`, `key down|up|left|right`, `state`, `quit`.

The Orca part needs the owner (checklist in `RESULTS.md`).

### Test 4: big tree

```bash
target/release/my-cm-spike-slint --test tree       # or: tools/measure.sh tree
```

Settles 1 s, reads RSS, expands all 10,020 nodes, settles, scrolls top to bottom at 5,000 px/s
(time-based, a new offset for every frame), makes 10 synthetic drag-flicks through
`Window::dispatch_event`, then collapses everything; prints the summary and quits.

### Test 5: text input

```bash
target/release/my-cm-spike-slint --test interactive --focus field --no-producer
```

Logs Slint's view (`field_edited`, `field_preedit`, `field_accepted`) and winit's raw
input-method events (`winit_ime`: `enabled`, `preedit`, `commit`, `disabled`). The owner's
checklist is in `RESULTS.md`.

## Licence

GPL-3.0-or-later, like my-cm. Slint is used under its `GPL-3.0-only` option, which this licence
allows; a program that links it is distributed under GPL-3.0.
