//! `qml/Theme.qml` holds exactly the tokens of `docs/DESIGN.md` ("Tokens"): every colour, type
//! style and size of the design's tables, with the same values. A change on either side that
//! is not made on the other fails here.
//!
//! Theme may also hold values the screens leave open; each must be listed in
//! [`NOT_YET_IN_DESIGN`] with its reason until DESIGN.md records it, so nothing is added to
//! the Theme silently.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::collections::BTreeMap;

const DESIGN: &str = include_str!("../../docs/DESIGN.md");
const THEME: &str = include_str!("../qml/Theme.qml");

/// Theme values that DESIGN.md does not define yet, with the reason for each.
const NOT_YET_IN_DESIGN: &[(&str, &str)] = &[
    (
        "dark",
        "the theme in force, from the core (Shell.dark); not a token",
    ),
    (
        "transparent",
        "no paint at all; the absence of a colour, not a colour of the palette",
    ),
];

/// The QML property for each row of DESIGN's "Size and shape" table, in the order the row's
/// numbers appear.
const SIZE_ROWS: &[(&str, &[&str])] = &[
    ("Title bar / tab strip", &["titleBarHeight"]),
    (
        "Tab",
        &["tabWidth", "tabHeight", "tabRadius", "tabAccentBar"],
    ),
    ("Connection pane", &["paneWidth"]),
    ("Tree row", &["rowHeight", "indent", "badgeWidth"]),
    (
        "Buttons and inputs",
        &["controlHeight", "controlRadius", "controlPadding"],
    ),
    (
        "Icon buttons",
        &["iconButtonSize", "iconButtonSize", "iconSize", "iconStroke"],
    ),
    (
        "Dialogs and cards",
        &[
            "dialogRadius",
            "dialogPaddingVertical",
            "dialogPaddingHorizontal",
        ],
    ),
    ("Window", &["windowRadius", "windowBorder"]),
    (
        "Spacing",
        &[
            "space4", "space6", "space8", "space10", "space12", "space16", "space24", "space32",
        ],
    ),
    ("Status bar", &["statusBarHeight"]),
    ("Focus ring", &["focusRing"]),
    ("Window resize", &["resizeGrip", "resizeCorner"]),
    ("Pane resize handle", &["splitGrip"]),
    ("Empty state", &["emptyTile", "iconLarge"]),
    ("Tooltip", &["toolTipDelay"]),
    ("Selection", &["selectionBar", "outline"]),
    ("Status mark", &["markSize"]),
    ("Protocol badge", &["badgeHeight", "badgeRadius"]),
    ("Input edge", &["inputEdge"]),
    (
        "Menu",
        &["menuItemHeight", "menuPadding", "menuRadius", "menuWidth"],
    ),
    (
        "Message",
        &[
            "messageHeight",
            "messageLines",
            "messageRadius",
            "messageMargin",
        ],
    ),
    (
        "Key cap",
        &["keyCapHeight", "keyCapRadius", "keyCapPadding"],
    ),
    ("Scroll bar", &["scrollBar"]),
];

/// An RGBA colour, alpha in thousandths.
type Rgba = (u8, u8, u8, u16);

/// The rows of the Markdown table that follows `heading`, as trimmed cells.
fn table_after(heading: &str) -> Vec<Vec<String>> {
    let start = DESIGN
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("DESIGN.md has no {heading:?} section"));
    DESIGN[start..]
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2) // header and the --- line
        .map(|line| {
            line.trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_owned())
                .collect()
        })
        .collect()
}

/// The tokens of Theme.qml.
fn theme_properties() -> BTreeMap<String, String> {
    parse_theme(THEME).unwrap_or_else(|error| panic!("Theme.qml: {error}"))
}

/// Reads a Theme: every line is blank, a `//` comment, the file's frame (`pragma Singleton`,
/// `import …`, `QtObject {`, `id: theme`, `}`) or one whole `readonly property <type> <name>:
/// <value>`. Anything else (a writable `property`, a value over several lines, a function, a
/// name given twice) is refused, so no token can sit in Theme.qml unchecked.
fn parse_theme(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut properties = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("//")
            || line.starts_with("import ")
            || matches!(line, "pragma Singleton" | "QtObject {" | "id: theme" | "}")
        {
            continue;
        }
        let Some(rest) = line.strip_prefix("readonly property ") else {
            return Err(format!(
                "line {number} is not a one-line `readonly property`: {line:?}"
            ));
        };
        let (declaration, value) = rest
            .split_once(": ")
            .ok_or_else(|| format!("line {number} has no value on it: {line:?}"))?;
        let mut words = declaration.split_whitespace();
        let (Some(_kind), Some(name), None) = (words.next(), words.next(), words.next()) else {
            return Err(format!("line {number} is not `<type> <name>`: {line:?}"));
        };
        let value = value.trim();
        let balanced =
            |open: char, close: char| value.matches(open).count() == value.matches(close).count();
        if value.is_empty() || !balanced('{', '}') || !balanced('(', ')') {
            return Err(format!(
                "line {number} does not hold its whole value: {line:?}"
            ));
        }
        if value.contains("property ") || value.contains("function ") {
            return Err(format!(
                "line {number} declares more than one thing: {line:?}"
            ));
        }
        if properties
            .insert(name.to_owned(), value.to_owned())
            .is_some()
        {
            return Err(format!("line {number} defines {name} a second time"));
        }
    }
    Ok(properties)
}

/// `#rrggbb` or `rgba(r,g,b,.a)` as DESIGN writes it.
fn design_colour(text: &str) -> Rgba {
    let text = text.trim_matches('`');
    if let Some(hex) = text.strip_prefix('#') {
        return hex_colour(hex);
    }
    let inner = text
        .strip_prefix("rgba(")
        .and_then(|t| t.strip_suffix(')'))
        .unwrap_or_else(|| panic!("unknown colour {text:?}"));
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    assert_eq!(parts.len(), 4, "{text}");
    let channel = |p: &str| p.parse::<u8>().unwrap_or_else(|_| panic!("{text}"));
    (
        channel(parts[0]),
        channel(parts[1]),
        channel(parts[2]),
        alpha(parts[3]),
    )
}

fn hex_colour(hex: &str) -> Rgba {
    assert_eq!(hex.len(), 6, "#{hex}");
    let channel = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digits");
    (channel(0), channel(2), channel(4), 1000)
}

/// `.45`, `0.45` or `1` as thousandths.
fn alpha(text: &str) -> u16 {
    let value: f64 = text.parse().unwrap_or_else(|_| panic!("alpha {text:?}"));
    assert!((0.0..=1.0).contains(&value));
    (value * 1000.0).round() as u16
}

/// A Theme colour: `"#rrggbb"` or `Qt.rgba(r / 255, g / 255, b / 255, a)`.
fn theme_colour(text: &str) -> Rgba {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("\"#").and_then(|t| t.strip_suffix('"')) {
        return hex_colour(hex);
    }
    let inner = text
        .strip_prefix("Qt.rgba(")
        .and_then(|t| t.strip_suffix(')'))
        .unwrap_or_else(|| panic!("unknown Theme colour {text:?}"));
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    assert_eq!(parts.len(), 4, "{text}");
    let channel = |p: &str| {
        let number = p
            .strip_suffix("/ 255")
            .unwrap_or_else(|| panic!("{text}: channels are written as n / 255"))
            .trim();
        number.parse::<u8>().unwrap_or_else(|_| panic!("{text}"))
    };
    (
        channel(parts[0]),
        channel(parts[1]),
        channel(parts[2]),
        alpha(parts[3]),
    )
}

/// `dark ? <a> : <b>` split into the dark and light values.
fn dark_light(value: &str) -> (&str, &str) {
    let rest = value
        .strip_prefix("dark ? ")
        .unwrap_or_else(|| panic!("{value:?} is not `dark ? … : …`"));
    // The light value follows the last " : " outside parentheses.
    let mut depth = 0;
    let bytes = rest.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b':' if depth == 0 && i > 0 && bytes[i - 1] == b' ' => {
                return (rest[..i - 1].trim(), rest[i + 1..].trim());
            }
            _ => {}
        }
    }
    panic!("{value:?} has no light value")
}

/// `title-l` → `titleL`.
fn camel(token: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for c in token.chars() {
        if c == '-' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// The numbers in a DESIGN cell, in order (`176 px wide, 36 px high` → 176, 36; `30×30` → 30,
/// 30; `stroke 1.8` → 1.8).
fn numbers(cell: &str) -> Vec<f64> {
    let mut found = Vec::new();
    let mut current = String::new();
    for c in cell.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() || (c == '.' && !current.is_empty()) {
            current.push(c);
        } else if !current.is_empty() {
            found.push(current.trim_end_matches('.').parse().expect("a number"));
            current.clear();
        }
    }
    found
}

#[test]
fn every_design_colour_is_in_the_theme_with_its_values() {
    let theme = theme_properties();
    let rows = table_after("### Colour");
    assert!(rows.len() >= 20, "the colour table was not found whole");
    for row in rows {
        let token = row[0].trim_matches('`');
        let value = theme
            .get(token)
            .unwrap_or_else(|| panic!("Theme.qml has no colour {token}"));
        let (dark, light) = dark_light(value);
        assert_eq!(
            theme_colour(dark),
            design_colour(&row[1]),
            "{token} in dark"
        );
        assert_eq!(
            theme_colour(light),
            design_colour(&row[2]),
            "{token} in light"
        );
    }
}

#[test]
fn every_design_type_style_is_in_the_theme_with_its_values() {
    let theme = theme_properties();
    let rows = table_after("### Type");
    assert_eq!(rows.len(), 12, "the type table changed size");
    assert_eq!(theme["fontSans"], "\"Ubuntu Sans\"");
    assert_eq!(theme["fontMono"], "\"Ubuntu Sans Mono\"");
    for row in rows {
        let token = row[0].trim_matches('`');
        let name = camel(token);
        let value = theme
            .get(&name)
            .unwrap_or_else(|| panic!("Theme.qml has no type style {name} ({token})"));
        // DESIGN: "[Mono ]weight size/line[ (prose in prose)]".
        let spec = row[1].as_str();
        let (mono, spec) = match spec.strip_prefix("Mono ") {
            Some(rest) => (true, rest),
            None => (false, spec),
        };
        let expected_family = if mono {
            "theme.fontMono"
        } else {
            "theme.fontSans"
        };
        let n = numbers(spec);
        let (weight, size, line) = (n[0], n[1], n[2]);
        let prose = n.get(3).copied();

        let field = |key: &str| -> Option<String> {
            let body = value.split_once('{')?.1.trim_end_matches('}');
            body.split(';').find_map(|part| {
                let (k, v) = part.split_once(':')?;
                (k.trim() == key).then(|| v.trim().to_owned())
            })
        };
        let number = |key: &str| field(key).map(|v| v.parse::<f64>().expect("a number"));
        assert_eq!(field("family").as_deref(), Some(expected_family), "{token}");
        assert_eq!(number("weight"), Some(weight), "{token} weight");
        assert_eq!(number("size"), Some(size), "{token} size");
        assert_eq!(number("line"), Some(line), "{token} line height");
        assert_eq!(number("proseLine"), prose, "{token} line height in prose");
        assert!(size >= 11.0, "{token}: nothing is smaller than 11 px");
    }
}

#[test]
fn every_design_size_is_in_the_theme_with_its_value() {
    let theme = theme_properties();
    let rows = table_after("### Size and shape");
    assert_eq!(
        rows.len(),
        SIZE_ROWS.len(),
        "a row was added to or removed from DESIGN's size table: map it in SIZE_ROWS"
    );
    for row in rows {
        let (_, names) = SIZE_ROWS
            .iter()
            .find(|(element, _)| *element == row[0])
            .unwrap_or_else(|| panic!("DESIGN's size row {:?} is not mapped", row[0]));
        let values = numbers(&row[1]);
        assert_eq!(
            values.len(),
            names.len(),
            "{:?}: {} numbers in DESIGN, {} names here",
            row[0],
            values.len(),
            names.len()
        );
        for (name, expected) in names.iter().zip(values) {
            let value: f64 = theme
                .get(*name)
                .unwrap_or_else(|| panic!("Theme.qml has no size {name}"))
                .parse()
                .unwrap_or_else(|_| panic!("{name} is not a number"));
            assert_eq!(value, expected, "{name} ({})", row[0]);
        }
    }
}

#[test]
fn the_theme_holds_nothing_design_does_not_know_about() {
    let theme = theme_properties();
    let colours = table_after("### Colour");
    let styles = table_after("### Type");
    let mut known: Vec<String> = colours
        .iter()
        .map(|row| row[0].trim_matches('`').to_owned())
        .chain(styles.iter().map(|row| camel(row[0].trim_matches('`'))))
        .chain(
            SIZE_ROWS
                .iter()
                .flat_map(|(_, names)| names.iter().map(|n| (*n).to_owned())),
        )
        .collect();
    known.extend(["fontSans", "fontMono"].map(str::to_owned));
    known.extend(NOT_YET_IN_DESIGN.iter().map(|(name, _)| (*name).to_owned()));
    for name in theme.keys() {
        assert!(
            known.contains(name),
            "Theme.qml has {name}, which DESIGN.md does not define: add it to DESIGN.md, or to \
             NOT_YET_IN_DESIGN with its reason"
        );
    }
    for (name, _) in NOT_YET_IN_DESIGN {
        assert!(
            theme.contains_key(*name),
            "{name} is listed but not in Theme.qml"
        );
    }
}

#[test]
fn the_pane_starts_at_the_designed_width() {
    let rows = table_after("### Size and shape");
    let pane = rows
        .iter()
        .find(|row| row[0] == "Connection pane")
        .expect("a Connection pane row");
    assert_eq!(
        numbers(&pane[1]).first().copied(),
        Some(f64::from(my_cm::view::shell::PANE_DEFAULT_WIDTH))
    );
}

#[test]
fn the_theme_check_refuses_what_it_could_not_check() {
    let frame = |body: &str| {
        format!("pragma Singleton\nimport QtQuick\nQtObject {{\n    id: theme\n{body}\n}}\n")
    };
    assert!(parse_theme(&frame("    readonly property int space8: 8")).is_ok());
    for body in [
        "    property color extra: \"#ffffff\"",
        "    property int bigGap: 40",
        "    readonly property int gap:\n        40",
        "    readonly property TypeStyle body: TypeStyle {\n        size: 14 }",
        "    readonly property int space8: 8\n    readonly property int space8: 9",
        "    function gap() { return 4 }",
        "    readonly property int space8: 8; property int x: 1",
    ] {
        assert!(
            parse_theme(&frame(body)).is_err(),
            "accepted a Theme with {body:?}"
        );
    }
}

/// WCAG 2.x relative luminance of an sRGB colour.
fn luminance((r, g, b, _): Rgba) -> f64 {
    let linear = |c: u8| {
        let c = f64::from(c) / 255.0;
        if c <= 0.040_45 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
}

/// WCAG 2.x contrast ratio of two opaque colours.
fn contrast(a: Rgba, b: Rgba) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    let (light, dark) = if a > b { (a, b) } else { (b, a) };
    (light + 0.05) / (dark + 0.05)
}

/// The scroll bar's thumb is a control part that must be seen to be used: 3:1 against the pane
/// it is drawn on, in both themes, still and dragged (WCAG 1.4.11).
#[test]
fn the_scroll_bar_thumb_keeps_three_to_one_against_the_pane() {
    let scroll_bar = include_str!("../qml/Controls/ScrollBar.qml");
    assert!(
        scroll_bar.contains("color: bar.pressed ? Theme.muted : Theme.faint"),
        "the thumb's colours are the ones checked here"
    );
    let theme = theme_properties();
    let colour = |token: &str| {
        let (dark, light) = dark_light(&theme[token]);
        (theme_colour(dark), theme_colour(light))
    };
    let (pane_dark, pane_light) = colour("pane");
    for token in ["faint", "muted"] {
        let (dark, light) = colour(token);
        for (theme, thumb, pane) in [("dark", dark, pane_dark), ("light", light, pane_light)] {
            let ratio = contrast(thumb, pane);
            assert!(ratio >= 3.0, "{token} on pane in {theme}: {ratio:.2}:1");
        }
    }
}
