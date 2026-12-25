---
name: qml-controls
description: my-cm's own Qt Quick control set and design tokens: how to build and use controls, the Theme singleton, light/dark, accessibility, keyboard. Read before writing any QML.
---

# Our controls and the Theme

The app must look and behave the same on every Linux desktop, so it draws its own controls.

## Structure
- `app/qml/Theme.qml`: a singleton with every token of `docs/DESIGN.md` (colours for light and
  dark, the type styles, sizes, radii, spacing, and the one duration, `toolTipDelay`). Each token is one line,
  `readonly property <type> <name>: <value>`; colours are `dark ? <dark> : <light>`.
  `app/tests/theme_tokens.rs` checks every token against DESIGN.md's tables and refuses any
  other line, so a token not in DESIGN.md goes into DESIGN.md (or, until then, into that test's
  `NOT_YET_IN_DESIGN` list with its reason).
- Light or dark is decided by the core, not by Qt: `Theme.dark` is `Shell.dark`, which follows
  the desktop's preference from the Settings portal (`crates/platform`), or `--color-scheme`.
  Qt's own `Qt.styleHints.colorScheme` is not used (the app is not desktop-settings aware, so no
  desktop theme plugin loads).
- `app/qml/Controls/`: our controls, each built on a `QtQuick.Templates` type or on a plain
  `Item`, with every visual part our own. What exists: `IconButton`, `Label`, `Icon` and `Icons`,
  `FocusRing`, `Separator`, `SplitHandle`, `ToolTip`. Others come with the screens that need
  them, each with its QML test.
- A control whose state belongs to the core (a toggle, a selection) never changes that state
  itself: it reports the input and shows what it is bound to. This is why `IconButton` is a
  `T.Control`, not a `T.AbstractButton` (which flips its own `checked` and rewrites the
  accessible checked state).
- Views use only `Controls/` and `Theme`; never a raw Qt Quick Controls look, never an inline
  colour, size or duration.

## Every control
- States: normal, hover, pressed, focused (the 2 px accent `FocusRing`, shown for keyboard focus
  only), disabled, and checked/selected where it applies; each from `Theme` tokens.
- `Accessible.role`, `Accessible.name` (and `description` where it helps), `Accessible.checkable`
  and `checked` for toggles; keyboard operable (Space, Enter and Return press a button;
  `focusPolicy: Qt.TabFocus`, so a click does not move the focus).
- Pointer targets follow DESIGN.md: icon buttons are 30×30 (`Theme.iconButtonSize`); nothing
  smaller is clickable.
- Pointer handlers sit on a child item of a `T.Control`: the control, as an item, takes the grab
  from handlers of its own.
- Works in light and dark; text contrast WCAG AA or better.
- Text goes through `Label`, which is always `Text.PlainText`: connection names, banners and
  server messages are untrusted and must never be read as HTML (the `untrusted-remote` skill).

## Fonts and icons
- Fonts are bundled in `app/resources/fonts` (with their licence and checksums), compiled into
  the program's resources and registered from C++ at start (`cpp/qtglue.cpp`, `load_fonts`);
  the program does not start if they fail, so text measures the same everywhere.
- Icons are SVG path data in the `Icons` singleton (16×16 grid), drawn by `Icon` (a `Shape`
  with the curve renderer, stroked and tinted from `Theme`), so they stay sharp at every scale.

## Checking
- QML tests in `app/tests/qml/tst_*.qml` (Qt Quick Test, `MY_CM_ON_SCREEN=1 cargo test -p my-cm
  --test qml` on this computer, so their windows show on its screen; hidden only in CI): roles,
  names, keyboard, focus, and what the core decides. `TestDesktop.setDark()` stands in
  for the desktop's light or dark preference.
- In the build round the main session runs the app on this computer's screen and goes through
  the changed controls in light and dark, with mouse and with keyboard only, on Wayland and X11,
  then closes what it opened (the `testing` skill, "Running the app").
