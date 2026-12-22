//! Terminal colours: the default foreground and background from DESIGN's `tfg` and `term` tokens,
//! the 16 ANSI colours of the two default schemes, and the xterm 256-colour table.
//!
//! # The two default schemes (decided 2026-12-22)
//!
//! The hues follow the interface tokens (`neg` red, `pos` green, `warn` yellow, `accent` blue) so
//! a terminal matches the window around it. They were chosen by WCAG 2.2 contrast against the
//! terminal background, and the tests in this module measure every one:
//!
//! - **Dark** (`term` `#0d0f12`): every colour but black (0) reaches 4.5:1, the AA level for
//!   text. Black is `#4a5361` (2.47:1): it has to stay darker than everything else to still read
//!   as black, yet it is visible when a program prints black text on the default background.
//! - **Light** (`term` `#f8f9fb`): every colour but bright white (15) reaches 4.5:1. White (7) is
//!   a mid grey (`#6b7381`, 4.54:1) rather than a near-white, as in GitHub's light terminal theme,
//!   because programs print "white" text on the default background far more often than they
//!   use it as a background. Bright white (15) is `#7d8592` (3.53:1), above the 3:1 asked of
//!   marks; it must stay lighter than white to keep the order black < bright black < white <
//!   bright white that programs assume.
//!
//! The cursor is the foreground colour. Faint text (SGR 2) is the foreground mixed 40 % towards
//! the background, so it is fainter on both themes (scaling towards black, as Alacritty does,
//! would make it darker and stronger on a light background).

use serde::{Deserialize, Serialize};

use crate::Rgb;

/// The colours a terminal draws with. The interface sends the scheme of the current theme; a
/// server may still override single colours (OSC 4, 10, 11, 12), and those overrides win.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Palette {
    /// The default foreground (`tfg`).
    pub foreground: Rgb,
    /// The default background (`term`).
    pub background: Rgb,
    /// The cursor.
    pub cursor: Rgb,
    /// ANSI colours 0 to 15: black, red, green, yellow, blue, magenta, cyan, white, then their
    /// bright forms in the same order.
    pub ansi: [Rgb; 16],
}

const fn rgb(hex: u32) -> Rgb {
    Rgb {
        r: (hex >> 16) as u8,
        g: (hex >> 8) as u8,
        b: hex as u8,
    }
}

/// How far faint text moves from its colour towards the background.
const FAINT_TOWARDS_BACKGROUND: f32 = 0.4;

/// The steps of the 6×6×6 colour cube (xterm's 256-colour table).
const CUBE_STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];

impl Palette {
    /// The dark scheme, the default (DESIGN: dark when the desktop states no preference).
    pub const DARK: Palette = Palette {
        foreground: rgb(0xd7dce4),
        background: rgb(0x0d0f12),
        cursor: rgb(0xd7dce4),
        ansi: [
            rgb(0x4a5361),
            rgb(0xf15e5f),
            rgb(0x36c888),
            rgb(0xfeca6e),
            rgb(0x62a9ef),
            rgb(0xc792ea),
            rgb(0x4fc1d6),
            rgb(0xc9cfd8),
            rgb(0x7a8394),
            rgb(0xff8080),
            rgb(0x5fe0a4),
            rgb(0xffe08a),
            rgb(0x8cc4ff),
            rgb(0xdbb2f7),
            rgb(0x7fd8e8),
            rgb(0xffffff),
        ],
    };

    /// The light scheme.
    pub const LIGHT: Palette = Palette {
        foreground: rgb(0x232831),
        background: rgb(0xf8f9fb),
        cursor: rgb(0x232831),
        ansi: [
            rgb(0x232831),
            rgb(0xa11620),
            rgb(0x146c43),
            rgb(0x84550b),
            rgb(0x005db9),
            rgb(0x8a3aa8),
            rgb(0x0b6c80),
            rgb(0x6b7381),
            rgb(0x565d6a),
            rgb(0xc0262f),
            rgb(0x0e7f4d),
            rgb(0x9a6400),
            rgb(0x1a6fd1),
            rgb(0x9c45bd),
            rgb(0x087e94),
            rgb(0x7d8592),
        ],
    };

    /// Colour `index` of the 256-colour table: the 16 ANSI colours, the 6×6×6 cube from 16 and
    /// the 24 greys from 232, as xterm defines them.
    pub fn indexed(&self, index: u8) -> Rgb {
        match index {
            0..=15 => self.ansi[usize::from(index)],
            16..=231 => {
                let i = index - 16;
                Rgb {
                    r: CUBE_STEPS[usize::from(i / 36)],
                    g: CUBE_STEPS[usize::from((i / 6) % 6)],
                    b: CUBE_STEPS[usize::from(i % 6)],
                }
            }
            232..=255 => {
                let level = 8 + (index - 232) * 10;
                Rgb {
                    r: level,
                    g: level,
                    b: level,
                }
            }
        }
    }

    /// The colour of an entry of `alacritty_terminal`'s colour table (0 to 268: the 256 colours,
    /// then foreground, background, cursor, the dim ANSI colours, bright and dim foreground).
    pub fn entry(&self, index: usize) -> Rgb {
        match index {
            0..=255 => self.indexed(index as u8),
            256 | 267 => self.foreground,
            257 => self.background,
            258 => self.cursor,
            259..=266 => self.faint(self.ansi[index - 259], self.background),
            _ => self.faint(self.foreground, self.background),
        }
    }

    /// Faint text: `colour` mixed towards `background`.
    pub fn faint(&self, colour: Rgb, background: Rgb) -> Rgb {
        mix(colour, background, FAINT_TOWARDS_BACKGROUND)
    }
}

impl Default for Palette {
    fn default() -> Self {
        Self::DARK
    }
}

/// `a` moved the fraction `t` towards `b`, per channel.
fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let channel = |x: u8, y: u8| {
        let value = f32::from(x) + (f32::from(y) - f32::from(x)) * t;
        // In 0..=255 because it lies between two values of that range.
        value.round().clamp(0.0, 255.0) as u8
    };
    Rgb {
        r: channel(a.r, b.r),
        g: channel(a.g, b.g),
        b: channel(a.b, b.b),
    }
}

/// The WCAG 2.2 contrast ratio of two colours, from 1 to 21.
pub fn contrast_ratio(a: Rgb, b: Rgb) -> f64 {
    fn linear(c: u8) -> f64 {
        let c = f64::from(c) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    fn luminance(c: Rgb) -> f64 {
        0.2126 * linear(c.r) + 0.7152 * linear(c.g) + 0.0722 * linear(c.b)
    }
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lightness(c: Rgb) -> f64 {
        contrast_ratio(c, rgb(0x000000))
    }

    #[test]
    fn default_text_passes_aa_on_both_themes() {
        for p in [Palette::DARK, Palette::LIGHT] {
            assert!(contrast_ratio(p.foreground, p.background) >= 4.5);
            assert!(contrast_ratio(p.cursor, p.background) >= 3.0);
        }
    }

    #[test]
    fn dark_ansi_colours_pass_aa_except_black() {
        let p = Palette::DARK;
        for (i, c) in p.ansi.iter().enumerate() {
            let ratio = contrast_ratio(*c, p.background);
            if i == 0 {
                assert!((2.0..4.5).contains(&ratio), "black {ratio}");
            } else {
                assert!(ratio >= 4.5, "colour {i}: {ratio}");
            }
        }
    }

    #[test]
    fn light_ansi_colours_pass_aa_except_bright_white() {
        let p = Palette::LIGHT;
        for (i, c) in p.ansi.iter().enumerate() {
            let ratio = contrast_ratio(*c, p.background);
            if i == 15 {
                assert!((3.0..4.5).contains(&ratio), "bright white {ratio}");
            } else {
                assert!(ratio >= 4.5, "colour {i}: {ratio}");
            }
        }
    }

    #[test]
    fn greys_keep_their_order_on_both_themes() {
        for p in [Palette::DARK, Palette::LIGHT] {
            let order = [p.ansi[0], p.ansi[8], p.ansi[7], p.ansi[15]];
            for pair in order.windows(2) {
                assert!(lightness(pair[0]) < lightness(pair[1]), "{pair:?}");
            }
        }
    }

    #[test]
    fn the_256_colour_table_follows_xterm() {
        let p = Palette::DARK;
        assert_eq!(p.indexed(16), rgb(0x000000));
        assert_eq!(p.indexed(21), rgb(0x0000ff));
        assert_eq!(p.indexed(196), rgb(0xff0000));
        assert_eq!(p.indexed(231), rgb(0xffffff));
        assert_eq!(p.indexed(232), rgb(0x080808));
        assert_eq!(p.indexed(255), rgb(0xeeeeee));
        assert_eq!(p.indexed(9), p.ansi[9]);
    }

    #[test]
    fn faint_moves_towards_the_background_on_both_themes() {
        for p in [Palette::DARK, Palette::LIGHT] {
            let faint = p.faint(p.foreground, p.background);
            let full = contrast_ratio(p.foreground, p.background);
            let less = contrast_ratio(faint, p.background);
            assert!(less < full && less > 1.5, "{less} vs {full}");
        }
    }

    #[test]
    fn table_entries_cover_every_alacritty_index() {
        let p = Palette::LIGHT;
        assert_eq!(p.entry(256), p.foreground);
        assert_eq!(p.entry(257), p.background);
        assert_eq!(p.entry(258), p.cursor);
        assert_eq!(p.entry(259), p.faint(p.ansi[0], p.background));
        assert_eq!(p.entry(268), p.faint(p.foreground, p.background));
        assert_eq!(p.entry(4), p.ansi[4]);
    }
}
