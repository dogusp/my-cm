//! Mouse reports (xterm modes 1000, 1002, 1003 with the default, UTF-8 and SGR encodings), the
//! wheel, and focus reports.

use crate::input::keys::{KeyModes, encode_key, push_number};
use crate::limits::MAX_WHEEL_STEPS;
use crate::wire::{
    CellPosition, Key, KeyInput, Modes, Modifiers, MouseAction, MouseButton, MouseEncoding,
    MouseInput, MouseTracking, WheelInput,
};

/// Lines the view scrolls per wheel step when the wheel is not reported (Alacritty's default).
pub const WHEEL_SCROLL_LINES: i32 = 3;

/// What a wheel movement does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WheelAction {
    /// Bytes for the server: mouse reports, or arrow keys on the alternate screen.
    Send(Vec<u8>),
    /// Scroll the view by this many lines (positive: up into the history).
    ScrollView(i32),
    /// Nothing.
    Nothing,
}

fn modifier_bits(m: Modifiers) -> u32 {
    4 * u32::from(m.shift) + 8 * u32::from(m.alt) + 16 * u32::from(m.ctrl)
}

fn button_code(button: MouseButton) -> u32 {
    match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::None => 3,
        MouseButton::Back => 128,
        MouseButton::Forward => 129,
    }
}

/// One report: `code` is the button code with modifiers and motion bits, `release` says which
/// final the SGR form uses (the default and UTF-8 forms carry releases in `code`).
fn report(
    out: &mut Vec<u8>,
    encoding: MouseEncoding,
    code: u32,
    position: CellPosition,
    release: bool,
) -> bool {
    let x = u32::from(position.column) + 1;
    let y = u32::from(position.line) + 1;
    match encoding {
        MouseEncoding::Sgr => {
            out.extend_from_slice(b"\x1b[<");
            push_number(out, code);
            out.push(b';');
            push_number(out, x);
            out.push(b';');
            push_number(out, y);
            out.push(if release { b'm' } else { b'M' });
            true
        }
        MouseEncoding::Default => {
            // One byte each, offset by 32: positions past 223 cannot be sent (xterm sends
            // nothing then).
            let (Ok(b), Ok(cx), Ok(cy)) = (
                u8::try_from(32 + code),
                u8::try_from(32 + x),
                u8::try_from(32 + y),
            ) else {
                return false;
            };
            out.extend_from_slice(&[0x1b, b'[', b'M', b, cx, cy]);
            true
        }
        MouseEncoding::Utf8 => {
            // Each value as one UTF-8 character, up to 2047.
            let values = [32 + code, 32 + x, 32 + y];
            if values.iter().any(|v| *v > 2047) {
                return false;
            }
            out.extend_from_slice(b"\x1b[M");
            for v in values {
                // Below 2048 and so not a surrogate: always a character.
                if let Some(c) = char::from_u32(v) {
                    let mut buf = [0; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
            true
        }
    }
}

/// The report for a mouse event, if the server asked for this kind of event and the position
/// can be encoded.
pub fn encode_mouse(input: &MouseInput, modes: &Modes) -> Option<Vec<u8>> {
    let wanted = match (modes.mouse, input.action) {
        (MouseTracking::Off, _) => false,
        (_, MouseAction::Press | MouseAction::Release) => input.button != MouseButton::None,
        (MouseTracking::Click, MouseAction::Motion) => false,
        (MouseTracking::Drag, MouseAction::Motion) => input.button != MouseButton::None,
        (MouseTracking::Motion, MouseAction::Motion) => true,
    };
    if !wanted {
        return None;
    }
    let mods = modifier_bits(input.modifiers);
    let sgr = modes.mouse_encoding == MouseEncoding::Sgr;
    let code = match input.action {
        MouseAction::Press => button_code(input.button) + mods,
        // The default and UTF-8 forms do not say which button was released.
        MouseAction::Release if !sgr => 3 + mods,
        MouseAction::Release => button_code(input.button) + mods,
        MouseAction::Motion => button_code(input.button) + mods + 32,
    };
    let mut out = Vec::with_capacity(16);
    report(
        &mut out,
        modes.mouse_encoding,
        code,
        input.position,
        input.action == MouseAction::Release,
    )
    .then_some(out)
}

/// What a wheel movement does in these modes: reported when the server tracks the mouse, arrow
/// keys on the alternate screen with alternate scroll (mode 1007, as xterm), otherwise a scroll
/// of the view.
pub fn wheel_action(input: &WheelInput, modes: &Modes) -> WheelAction {
    let steps = input
        .steps
        .clamp(-(MAX_WHEEL_STEPS as i16), MAX_WHEEL_STEPS as i16);
    if steps == 0 {
        return WheelAction::Nothing;
    }
    let count = usize::from(steps.unsigned_abs());
    let positive = steps > 0;
    if modes.mouse != MouseTracking::Off {
        let button = match (input.horizontal, positive) {
            (false, true) => 64,
            (false, false) => 65,
            (true, false) => 66,
            (true, true) => 67,
        };
        let code = button + modifier_bits(input.modifiers);
        let mut out = Vec::new();
        for _ in 0..count {
            if !report(&mut out, modes.mouse_encoding, code, input.position, false) {
                return WheelAction::Nothing;
            }
        }
        return WheelAction::Send(out);
    }
    if input.horizontal {
        return WheelAction::Nothing;
    }
    if modes.alt_screen && modes.alternate_scroll {
        let key = KeyInput {
            key: if positive { Key::Up } else { Key::Down },
            modifiers: Modifiers::default(),
        };
        let key_modes = KeyModes {
            app_cursor: modes.app_cursor,
            ..KeyModes::default()
        };
        let mut out = Vec::new();
        for _ in 0..count {
            if let Some(bytes) = encode_key(&key, key_modes) {
                out.extend_from_slice(&bytes);
            }
        }
        return WheelAction::Send(out);
    }
    WheelAction::ScrollView(i32::from(steps) * WHEEL_SCROLL_LINES)
}

/// The focus report for a server that asked for them (mode 1004).
pub fn encode_focus(focused: bool, modes: &Modes) -> Option<&'static [u8]> {
    modes
        .focus_reporting
        .then_some(if focused { b"\x1b[I" } else { b"\x1b[O" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modes(mouse: MouseTracking, mouse_encoding: MouseEncoding) -> Modes {
        Modes {
            mouse,
            mouse_encoding,
            ..Modes::default()
        }
    }

    fn at(line: u16, column: u16) -> CellPosition {
        CellPosition { line, column }
    }

    fn mouse(action: MouseAction, button: MouseButton, position: CellPosition) -> MouseInput {
        MouseInput {
            action,
            button,
            position,
            modifiers: Modifiers::default(),
        }
    }

    #[test]
    fn sgr_press_release_and_motion() {
        let m = modes(MouseTracking::Drag, MouseEncoding::Sgr);
        let p = at(4, 9);
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Press, MouseButton::Left, p), &m).unwrap(),
            b"\x1b[<0;10;5M"
        );
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Release, MouseButton::Right, p), &m).unwrap(),
            b"\x1b[<2;10;5m"
        );
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Motion, MouseButton::Left, p), &m).unwrap(),
            b"\x1b[<32;10;5M"
        );
        // Drag mode reports motion only with a button held.
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Motion, MouseButton::None, p), &m),
            None
        );
        let mut ctrl = mouse(MouseAction::Press, MouseButton::Middle, p);
        ctrl.modifiers.ctrl = true;
        assert_eq!(encode_mouse(&ctrl, &m).unwrap(), b"\x1b[<17;10;5M");
    }

    #[test]
    fn tracking_modes_gate_events() {
        let p = at(0, 0);
        let off = modes(MouseTracking::Off, MouseEncoding::Sgr);
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Press, MouseButton::Left, p), &off),
            None
        );
        let click = modes(MouseTracking::Click, MouseEncoding::Sgr);
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Motion, MouseButton::Left, p), &click),
            None
        );
        let all = modes(MouseTracking::Motion, MouseEncoding::Sgr);
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Motion, MouseButton::None, p), &all).unwrap(),
            b"\x1b[<35;1;1M"
        );
    }

    #[test]
    fn default_encoding_and_its_position_limit() {
        let m = modes(MouseTracking::Click, MouseEncoding::Default);
        assert_eq!(
            encode_mouse(&mouse(MouseAction::Press, MouseButton::Left, at(0, 0)), &m).unwrap(),
            b"\x1b[M\x20\x21\x21"
        );
        assert_eq!(
            encode_mouse(
                &mouse(MouseAction::Release, MouseButton::Left, at(1, 2)),
                &m
            )
            .unwrap(),
            b"\x1b[M\x23\x23\x22"
        );
        assert_eq!(
            encode_mouse(
                &mouse(MouseAction::Press, MouseButton::Left, at(0, 222)),
                &m
            )
            .unwrap(),
            b"\x1b[M\x20\xff\x21"
        );
        assert_eq!(
            encode_mouse(
                &mouse(MouseAction::Press, MouseButton::Left, at(0, 223)),
                &m
            ),
            None
        );
    }

    #[test]
    fn utf8_encoding_reaches_further() {
        let m = modes(MouseTracking::Click, MouseEncoding::Utf8);
        let out = encode_mouse(
            &mouse(MouseAction::Press, MouseButton::Left, at(0, 300)),
            &m,
        )
        .unwrap();
        let mut expected = b"\x1b[M ".to_vec();
        expected.extend_from_slice("\u{14d}".as_bytes());
        expected.push(b'!');
        assert_eq!(out, expected);
        assert_eq!(
            encode_mouse(
                &mouse(MouseAction::Press, MouseButton::Left, at(0, 2015)),
                &m
            ),
            None
        );
    }

    #[test]
    fn wheel_reports_keys_or_scrolls() {
        let wheel = |steps, horizontal| WheelInput {
            steps,
            horizontal,
            position: at(0, 0),
            modifiers: Modifiers::default(),
        };
        let tracked = modes(MouseTracking::Click, MouseEncoding::Sgr);
        assert_eq!(
            wheel_action(&wheel(2, false), &tracked),
            WheelAction::Send(b"\x1b[<64;1;1M\x1b[<64;1;1M".to_vec())
        );
        assert_eq!(
            wheel_action(&wheel(-1, true), &tracked),
            WheelAction::Send(b"\x1b[<66;1;1M".to_vec())
        );
        let alt = Modes {
            alt_screen: true,
            alternate_scroll: true,
            app_cursor: true,
            ..Modes::default()
        };
        assert_eq!(
            wheel_action(&wheel(-2, false), &alt),
            WheelAction::Send(b"\x1bOB\x1bOB".to_vec())
        );
        assert_eq!(
            wheel_action(&wheel(1, false), &Modes::default()),
            WheelAction::ScrollView(3)
        );
        assert_eq!(
            wheel_action(&wheel(i16::MIN, false), &Modes::default()),
            WheelAction::ScrollView(-(MAX_WHEEL_STEPS as i32) * 3)
        );
        assert_eq!(
            wheel_action(&wheel(1, true), &Modes::default()),
            WheelAction::Nothing
        );
    }

    #[test]
    fn focus_reports_only_when_asked() {
        let on = Modes {
            focus_reporting: true,
            ..Modes::default()
        };
        assert_eq!(encode_focus(true, &on), Some(&b"\x1b[I"[..]));
        assert_eq!(encode_focus(false, &on), Some(&b"\x1b[O"[..]));
        assert_eq!(encode_focus(true, &Modes::default()), None);
    }
}
