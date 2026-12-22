# Toolkit bake-off: Qt Quick (cxx-qt) against Slint

The owner's decision (2026-12-16): the interface stays on Qt Quick unless Slint passes all five
tests below. Both candidates implement the same small program, `qt/` and `slint/`, measured the
same way on the same machine. Where a test needs a person (speech from Orca, typing with an input
method), the program and a checklist are prepared and the result is marked "needs the owner".

## The program

One window, 1600×1000 logical pixels, with:

- on the left, a tree of 10,000 nodes: 20 folders, each with 10 sub-folders, each with 49 leaf
  items (20 + 200 + 9,800 = 10,020 nodes, call it 10,000); each row shows a status mark and a
  name; folders expand and collapse with the mouse and with the arrow keys;
- above the right side, a tab strip with 8 tabs;
- on the right, the "remote screen" surface: a 2560×1440 BGRA image filled by a producer thread;
- under the tree, a one-line text field.

Fonts: Ubuntu Sans for the interface and Ubuntu Sans Mono, loaded from files shipped with the
program (download them from the official Ubuntu font repository under their licence into the
project's `fonts/` folder; do not depend on system fonts).

The producer thread stands in for a session worker. It writes frames into a shared-memory buffer
(`memfd`, mapped once) at 60 Hz and hands the interface a list of damage rectangles per frame:

- **mode `partial`**: 8 rectangles of 160×120 that move each frame (like a terminal or a cursor),
  about 4 % of the image;
- **mode `scroll`**: a band of 2560×900 changes each frame (like scrolling a web page), about 60 %;
- **mode `full`**: the whole image changes each frame (like a video).

## The five tests

1. **Remote screen.** For 60 s in each mode, at 2560×1440, with the window on the owner's
   display: frames presented per second, the interval between presented frames (p50, p99, max),
   frames dropped (produced but never presented), CPU time of the interface process (user + sys,
   per second) and of its main thread. The upload must copy only the damaged rectangles to the
   GPU (say in RESULTS which API call does it) and must not copy the full image on the CPU per
   frame. **Pass:** in `partial` and `scroll`, ≥ 59 fps average, p99 interval ≤ 25 ms, ≤ 1 %
   dropped; in `full`, ≥ 55 fps average.
2. **Keyboard grab on Wayland.** While the surface has focus, the program asks the compositor to
   pass system shortcuts to it (`zwp_keyboard_shortcuts_inhibit_manager_v1` on the surface's
   `wl_surface`); pressing Right Ctrl releases the inhibitor, clicking the surface takes it again.
   The program logs every key it receives. On X11 the same is done with an active keyboard grab.
   **Pass:** it is implemented without patching the toolkit, using only public or documented
   native-interface API, and the owner's check on KDE Plasma (Wayland) shows Alt+Tab and Meta
   reaching the program while grabbed and working normally after Right Ctrl.
3. **Screen reader.** The tree is exposed through AT-SPI as a tree (role tree / tree item, level,
   expanded or collapsed, selected), the tabs as a page tab list with the selected tab, the text
   field as an editable text with its label, the surface as a named, focusable element.
   **Pass:** a script walking the AT-SPI tree (`tools/atspi_dump.py`, using the `Atspi` GObject
   introspection bindings) finds these roles, names and states, and they update when the tree is
   expanded, the tab changes and the field is typed in; then Orca reads them (needs the owner).
4. **Big tree.** With all 10,000 nodes expanded: time from start to the first frame; memory
   (RSS) after start and after expanding everything; scrolling from top to bottom at a steady
   speed (scripted, 5,000 px/s) and by flicks, measuring frame intervals as in test 1. Expanding
   and collapsing all must not freeze the window for more than 100 ms. **Pass:** p99 interval
   ≤ 20 ms while scrolling, RSS under 400 MB with everything expanded.
5. **Text input.** In the text field: the Turkish keyboard layout (ğ ü ş ı ö ç, İ and I, dotted
   and dotless i in upper and lower case, dead keys), and Chinese through IBus (`ibus-libpinyin`
   is installed) on Wayland using `text-input-v3`, showing the preedit text in place and the
   candidate window next to the caret. **Pass:** both work (needs the owner for the typing; the
   program logs the commit and preedit events it receives).

Also recorded, not pass or fail: build time from clean, release binary size, the dependency
count and licences, and how much code each test needed.

## Measuring

- Release builds only. Each program prints its measurements as JSON lines to stdout and a summary
  at exit; the raw output goes to `results/raw/` (not committed), the summary to `RESULTS.md`.
- Frame timing is taken from the toolkit's own "frame presented" or "after rendering" hook, with
  `CLOCK_MONOTONIC`; say which hook.
- Run each measurement three times and report the median run.
- Note the machine: CPU, GPU and driver, display resolution and refresh, compositor and version,
  Wayland or X11, and the toolkit versions.
