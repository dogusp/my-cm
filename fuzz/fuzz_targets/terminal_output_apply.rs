//! Hands arbitrary terminal messages to the main process's end of a terminal
//! (`TerminalSession`), the input a compromised terminal worker controls, interleaved with
//! arbitrary window commands: never a panic, and the session's state stays within its bounds
//! (grid size, waiting resizes, copied text).
//!
//! The input is a script: one byte chooses the starting size, then each step is a byte saying
//! whether a command or a message follows, and the command or message in the wire encoding
//! (postcard). The script ends at the first refused message, as the window ends the session.

#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use my_cm_terminal_wire::limits::{MAX_COPY_BYTES, MAX_PENDING_RESIZES};
use my_cm_terminal_wire::text::is_bidi_control;
use my_cm_terminal_wire::{
    SessionEvent, TerminalCommand, TerminalOutput, TerminalSession, TerminalSize,
};

fuzz_target!(|data: &[u8]| {
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let mut session = TerminalSession::new(TerminalSize {
        columns: u16::from(first & 0x0f) * 4,
        rows: u16::from(first >> 4),
        cell_width: 8,
        cell_height: 16,
    });
    let start = Instant::now();
    let mut step = 0u32;
    while let Some((&kind, tail)) = rest.split_first() {
        step += 1;
        // Time moves on, so the bell and clipboard pacing is crossed too.
        let now = start + Duration::from_millis(u64::from(step) * 300);
        if kind % 4 == 0 {
            let Ok((command, tail)) = postcard::take_from_bytes::<TerminalCommand>(tail) else {
                return;
            };
            rest = tail;
            // A refused command is one the window does not send; the session goes on.
            let _ = session.command(&command);
        } else {
            let Ok((output, tail)) = postcard::take_from_bytes::<TerminalOutput>(tail) else {
                return;
            };
            rest = tail;
            match session.receive(output, now) {
                Ok(Some(SessionEvent::Copied(copied))) => {
                    assert!(copied.text.len() <= MAX_COPY_BYTES);
                }
                Ok(Some(SessionEvent::Title(Some(title)))) => {
                    assert!(!title.chars().any(|c| c.is_control() || is_bidi_control(c)));
                }
                Ok(Some(SessionEvent::Hyperlink(info))) => {
                    if info.uri.is_none() {
                        assert!(info.segments.is_empty());
                    }
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
        let model = session.model();
        let size = model.size();
        assert!(size.is_valid());
        assert!(model.pending_resizes() <= MAX_PENDING_RESIZES);
        if let Some(end) = model.frame() {
            assert_eq!(end.size, size);
            if let Some(p) = end.cursor.position {
                assert!(p.line < size.rows && p.column < size.columns);
            }
            assert!(end.viewport.offset <= end.viewport.history);
        }
        assert!(model.cell(size.rows - 1, size.columns - 1).is_some());
    }
});
