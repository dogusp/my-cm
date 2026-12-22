//! Key presses as the bytes a terminal program expects: xterm's encoding (its default
//! `modifyCursorKeys`/`modifyFunctionKeys` behaviour, Meta sends Escape).
//!
//! The kitty keyboard protocol is not offered (decided 2026-12-22): `alacritty_terminal` keeps
//! the protocol's mode stack but the key encoding lives in Alacritty's frontend, and an honest
//! implementation needs key releases, the base-layout key and associated text from the window,
//! which it does not report yet. The emulator is configured not to announce the protocol, so
//! programs fall back to this encoding instead of believing in one we do not speak.

use crate::wire::{Key, KeyInput, KeypadKey, Modifiers};

/// The modes key encoding depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyModes {
    /// Cursor keys in application mode (DECCKM): `ESC O A` instead of `ESC [ A`.
    pub app_cursor: bool,
    /// Keypad in application mode (DECKPAM).
    pub app_keypad: bool,
    /// Line feed/new line mode (LNM): Enter sends CR LF.
    pub newline: bool,
}

/// xterm's modifier parameter: 1 plus Shift 1, Alt 2, Control 4; `None` without modifiers.
fn modifier_param(m: Modifiers) -> Option<u8> {
    let value = u8::from(m.shift) + 2 * u8::from(m.alt) + 4 * u8::from(m.ctrl);
    (value != 0).then_some(1 + value)
}

/// `CSI 1 ; m <final>` with modifiers; otherwise `CSI <final>`, or `SS3 <final>` when `ss3`.
fn letter_key(out: &mut Vec<u8>, last: u8, m: Modifiers, ss3: bool) {
    match modifier_param(m) {
        Some(p) => {
            out.extend_from_slice(b"\x1b[1;");
            push_number(out, u32::from(p));
            out.push(last);
        }
        None if ss3 => out.extend_from_slice(&[0x1b, b'O', last]),
        None => out.extend_from_slice(&[0x1b, b'[', last]),
    }
}

/// `CSI n ~` or `CSI n ; m ~`.
fn tilde_key(out: &mut Vec<u8>, n: u8, m: Modifiers) {
    out.extend_from_slice(b"\x1b[");
    push_number(out, u32::from(n));
    if let Some(p) = modifier_param(m) {
        out.push(b';');
        push_number(out, u32::from(p));
    }
    out.push(b'~');
}

pub(crate) fn push_number(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(n.to_string().as_bytes());
}

/// The control character Ctrl gives with `c`, as xterm maps it; `None` if Ctrl changes nothing.
fn control_of(c: char) -> Option<u8> {
    Some(match c {
        'a'..='z' => c as u8 - b'a' + 1,
        'A'..='Z' => c as u8 - b'A' + 1,
        '@' | ' ' | '2' => 0x00,
        '[' | '3' => 0x1b,
        '\\' | '4' => 0x1c,
        ']' | '5' => 0x1d,
        '^' | '~' | '6' => 0x1e,
        '_' | '/' | '7' => 0x1f,
        '?' | '8' => 0x7f,
        _ => return None,
    })
}

/// The bytes for `input`, or `None` for a key that sends nothing (F21 and above, a keypad digit
/// above 9).
pub fn encode_key(input: &KeyInput, modes: KeyModes) -> Option<Vec<u8>> {
    let m = input.modifiers;
    let mut out = Vec::with_capacity(8);
    // Alt sends Escape before the key's own bytes ("metaSendsEscape"), for keys whose own
    // encoding has no modifier parameter.
    let alt_prefix = |out: &mut Vec<u8>| {
        if m.alt {
            out.push(0x1b);
        }
    };
    match input.key {
        Key::Char(c) => {
            alt_prefix(&mut out);
            match (m.ctrl, control_of(c)) {
                (true, Some(byte)) => out.push(byte),
                _ => {
                    let mut buf = [0; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
        Key::Enter => {
            alt_prefix(&mut out);
            out.extend_from_slice(if modes.newline { b"\r\n" } else { b"\r" });
        }
        Key::Tab if m.shift => {
            alt_prefix(&mut out);
            out.extend_from_slice(b"\x1b[Z");
        }
        Key::Tab => {
            alt_prefix(&mut out);
            out.push(b'\t');
        }
        Key::Backspace => {
            alt_prefix(&mut out);
            out.push(if m.ctrl { 0x08 } else { 0x7f });
        }
        Key::Escape => {
            alt_prefix(&mut out);
            out.push(0x1b);
        }
        Key::Up => letter_key(&mut out, b'A', m, modes.app_cursor),
        Key::Down => letter_key(&mut out, b'B', m, modes.app_cursor),
        Key::Right => letter_key(&mut out, b'C', m, modes.app_cursor),
        Key::Left => letter_key(&mut out, b'D', m, modes.app_cursor),
        Key::Home => letter_key(&mut out, b'H', m, modes.app_cursor),
        Key::End => letter_key(&mut out, b'F', m, modes.app_cursor),
        Key::Insert => tilde_key(&mut out, 2, m),
        Key::Delete => tilde_key(&mut out, 3, m),
        Key::PageUp => tilde_key(&mut out, 5, m),
        Key::PageDown => tilde_key(&mut out, 6, m),
        Key::Function(n) => {
            // xterm sends F13 to F20 as Shift with F1 to F8 (its default terminfo entry,
            // `kf13=\E[1;2P`), not the VT220's codes 25 to 34.
            let (n, m) = match n {
                13..=20 => (n - 12, Modifiers { shift: true, ..m }),
                _ => (n, m),
            };
            match n {
                1..=4 => letter_key(&mut out, b'P' + (n - 1), m, true),
                5..=12 => {
                    const CODES: [u8; 8] = [15, 17, 18, 19, 20, 21, 23, 24];
                    tilde_key(&mut out, CODES[usize::from(n - 5)], m);
                }
                _ => return None,
            }
        }
        Key::Keypad(key) => {
            if modes.app_keypad {
                let last = match key {
                    KeypadKey::Digit(d @ 0..=9) => b'p' + d,
                    KeypadKey::Digit(_) => return None,
                    KeypadKey::Decimal => b'n',
                    KeypadKey::Divide => b'o',
                    KeypadKey::Multiply => b'j',
                    KeypadKey::Subtract => b'm',
                    KeypadKey::Add => b'k',
                    KeypadKey::Enter => b'M',
                    KeypadKey::Equal => b'X',
                };
                letter_key(&mut out, last, m, true);
            } else {
                let c = match key {
                    KeypadKey::Digit(d @ 0..=9) => char::from(b'0' + d),
                    KeypadKey::Digit(_) => return None,
                    KeypadKey::Decimal => '.',
                    KeypadKey::Divide => '/',
                    KeypadKey::Multiply => '*',
                    KeypadKey::Subtract => '-',
                    KeypadKey::Add => '+',
                    KeypadKey::Equal => '=',
                    KeypadKey::Enter => {
                        return encode_key(
                            &KeyInput {
                                key: Key::Enter,
                                modifiers: m,
                            },
                            modes,
                        );
                    }
                };
                return encode_key(
                    &KeyInput {
                        key: Key::Char(c),
                        modifiers: Modifiers { ctrl: false, ..m },
                    },
                    modes,
                );
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Modifiers = Modifiers {
        shift: false,
        alt: false,
        ctrl: false,
    };
    const CTRL: Modifiers = Modifiers { ctrl: true, ..NONE };
    const ALT: Modifiers = Modifiers { alt: true, ..NONE };
    const SHIFT: Modifiers = Modifiers {
        shift: true,
        ..NONE
    };

    fn enc(key: Key, modifiers: Modifiers, modes: KeyModes) -> Vec<u8> {
        encode_key(&KeyInput { key, modifiers }, modes).unwrap()
    }

    fn normal(key: Key, modifiers: Modifiers) -> Vec<u8> {
        enc(key, modifiers, KeyModes::default())
    }

    #[test]
    fn characters_and_control_combinations() {
        assert_eq!(normal(Key::Char('a'), NONE), b"a");
        assert_eq!(normal(Key::Char('ş'), NONE), "ş".as_bytes());
        assert_eq!(normal(Key::Char('c'), CTRL), b"\x03");
        assert_eq!(normal(Key::Char('C'), CTRL), b"\x03");
        assert_eq!(normal(Key::Char(' '), CTRL), b"\x00");
        assert_eq!(normal(Key::Char('['), CTRL), b"\x1b");
        assert_eq!(normal(Key::Char('?'), CTRL), b"\x7f");
        assert_eq!(normal(Key::Char('1'), CTRL), b"1");
        assert_eq!(normal(Key::Char('b'), ALT), b"\x1bb");
        assert_eq!(
            normal(
                Key::Char('x'),
                Modifiers {
                    alt: true,
                    ctrl: true,
                    shift: false
                }
            ),
            b"\x1b\x18"
        );
    }

    #[test]
    fn editing_keys() {
        assert_eq!(normal(Key::Enter, NONE), b"\r");
        assert_eq!(
            enc(
                Key::Enter,
                NONE,
                KeyModes {
                    newline: true,
                    ..KeyModes::default()
                }
            ),
            b"\r\n"
        );
        assert_eq!(normal(Key::Enter, ALT), b"\x1b\r");
        assert_eq!(normal(Key::Tab, NONE), b"\t");
        assert_eq!(normal(Key::Tab, SHIFT), b"\x1b[Z");
        assert_eq!(normal(Key::Backspace, NONE), b"\x7f");
        assert_eq!(normal(Key::Backspace, CTRL), b"\x08");
        assert_eq!(normal(Key::Backspace, ALT), b"\x1b\x7f");
        assert_eq!(normal(Key::Escape, NONE), b"\x1b");
    }

    #[test]
    fn cursor_keys_follow_decckm_and_modifiers() {
        assert_eq!(normal(Key::Up, NONE), b"\x1b[A");
        let app = KeyModes {
            app_cursor: true,
            ..KeyModes::default()
        };
        assert_eq!(enc(Key::Up, NONE, app), b"\x1bOA");
        assert_eq!(enc(Key::Home, NONE, app), b"\x1bOH");
        assert_eq!(normal(Key::End, NONE), b"\x1b[F");
        // Modifiers always use the CSI form, also in application mode.
        assert_eq!(enc(Key::Left, CTRL, app), b"\x1b[1;5D");
        assert_eq!(
            normal(
                Key::Right,
                Modifiers {
                    shift: true,
                    alt: true,
                    ctrl: true
                }
            ),
            b"\x1b[1;8C"
        );
    }

    #[test]
    fn tilde_and_function_keys() {
        assert_eq!(normal(Key::Insert, NONE), b"\x1b[2~");
        assert_eq!(normal(Key::Delete, NONE), b"\x1b[3~");
        assert_eq!(normal(Key::PageUp, SHIFT), b"\x1b[5;2~");
        assert_eq!(normal(Key::PageDown, NONE), b"\x1b[6~");
        assert_eq!(normal(Key::Function(1), NONE), b"\x1bOP");
        assert_eq!(normal(Key::Function(4), CTRL), b"\x1b[1;5S");
        assert_eq!(normal(Key::Function(5), NONE), b"\x1b[15~");
        assert_eq!(normal(Key::Function(11), NONE), b"\x1b[23~");
        assert_eq!(normal(Key::Function(12), ALT), b"\x1b[24;3~");
        assert_eq!(normal(Key::Function(13), NONE), b"\x1b[1;2P");
        assert_eq!(normal(Key::Function(16), CTRL), b"\x1b[1;6S");
        assert_eq!(normal(Key::Function(17), NONE), b"\x1b[15;2~");
        assert_eq!(normal(Key::Function(20), ALT), b"\x1b[19;4~");
        assert_eq!(
            encode_key(
                &KeyInput {
                    key: Key::Function(21),
                    modifiers: NONE
                },
                KeyModes::default()
            ),
            None
        );
    }

    #[test]
    fn keypad_follows_deckpam() {
        assert_eq!(normal(Key::Keypad(KeypadKey::Digit(7)), NONE), b"7");
        assert_eq!(normal(Key::Keypad(KeypadKey::Enter), NONE), b"\r");
        let app = KeyModes {
            app_keypad: true,
            ..KeyModes::default()
        };
        assert_eq!(enc(Key::Keypad(KeypadKey::Digit(0)), NONE, app), b"\x1bOp");
        assert_eq!(enc(Key::Keypad(KeypadKey::Digit(9)), NONE, app), b"\x1bOy");
        assert_eq!(enc(Key::Keypad(KeypadKey::Enter), NONE, app), b"\x1bOM");
        assert_eq!(enc(Key::Keypad(KeypadKey::Add), NONE, app), b"\x1bOk");
        assert_eq!(
            encode_key(
                &KeyInput {
                    key: Key::Keypad(KeypadKey::Digit(10)),
                    modifiers: NONE
                },
                app
            ),
            None
        );
    }
}
