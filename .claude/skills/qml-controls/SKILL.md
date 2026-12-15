---
name: qml-controls
description: my-cm's own Qt Quick control set and design tokens: how to build and use controls, the Theme singleton, light/dark, accessibility, keyboard. Read before writing any QML.
---

# Our controls and the Theme

The app must look and behave the same on every Linux desktop, so it draws its own controls.

## Structure
- `app/qml/Theme.qml`: a singleton with every token (colours for light and dark, type scale,
  spacing scale, radii, elevation, motion durations and easing). It follows
  `Qt.styleHints.colorScheme` unless the user chose a theme in settings.
- `app/qml/Controls/`: our controls (Button, IconButton, TextField, CheckBox, Switch, ComboBox,
  Menu, ListItem, TreeView rows, TabBar, ScrollBar, ToolTip, Dialog, Toast, SplitView handles…). They derive from Qt Quick
  Controls templates (`QtQuick.Templates`) or the Basic style and replace every visual part.
- Views use only `Controls/` and `Theme`; never a raw Qt Quick Controls look, never an inline colour,
  size or duration.

## Every control
- States: normal, hover, pressed, focused (a visible focus ring), disabled, and checked/selected
  where it applies; each from `Theme` tokens.
- `Accessible.role`, `Accessible.name` (and `description` where it helps); keyboard operable;
  minimum pointer target 32 px desktop, 44 px for touch.
- Works in light and dark; text contrast WCAG AA or better.
- Text controls default to `Text.PlainText`: connection names, banners and server messages are
  untrusted and must never be read as HTML (the `untrusted-remote` skill).
- Motion is short and calm (`Theme` durations); respect the system's reduced-motion setting.

## Fonts and icons
- Fonts are bundled in `app/resources/fonts` and loaded at start (`FontLoader`), so text measures
  the same everywhere. Icons are our own SVG set in `app/resources/icons`, tinted from `Theme`.

## Checking
Run the app; go through the changed controls in light and dark, with mouse and with keyboard only.
