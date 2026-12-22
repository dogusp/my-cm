// SPDX-License-Identifier: GPL-3.0-or-later
//! The keyboard grab of test 2 on X11: an active `GrabKeyboard` on our window.
//!
//! The grab must be made on the same X connection that receives the window's key events
//! (winit's), otherwise the keys would go to a different client. winit exposes its Xlib
//! `Display*` through raw-window-handle; `XGetXCBConnection` gives the XCB connection under it,
//! which x11rb wraps without taking ownership. This is the same thing winit itself does.

use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt, GrabMode, GrabStatus};
use x11rb::xcb_ffi::XCBConnection;

pub struct X11Grab {
    conn: XCBConnection,
    window: u32,
    grabbed: bool,
}

impl X11Grab {
    /// Returns `Ok(None)` when the window is not an X11 window.
    pub fn new(window: &slint::Window) -> Result<Option<X11Grab>, String> {
        let handle = window.window_handle();
        let raw_window = handle
            .window_handle()
            .map_err(|e| format!("window handle: {e}"))?
            .as_raw();
        let raw_display = handle
            .display_handle()
            .map_err(|e| format!("display handle: {e}"))?
            .as_raw();
        let window_id: u32 = match raw_window {
            RawWindowHandle::Xlib(w) => {
                u32::try_from(w.window).map_err(|_| "X window id out of range")?
            }
            RawWindowHandle::Xcb(w) => w.window.get(),
            _ => return Ok(None),
        };
        let xcb_ptr = match raw_display {
            RawDisplayHandle::Xlib(d) => {
                let display = d.display.ok_or("no Xlib display pointer")?;
                let xlib_xcb =
                    x11_dl::xlib_xcb::Xlib_xcb::open().map_err(|e| format!("libX11-xcb: {e}"))?;
                // SAFETY: winit's live Display*; the XCB connection lives as long as it does.
                unsafe { (xlib_xcb.XGetXCBConnection)(display.as_ptr().cast()) }
                    .cast::<std::ffi::c_void>()
            }
            RawDisplayHandle::Xcb(d) => d.connection.ok_or("no XCB connection pointer")?.as_ptr(),
            _ => return Ok(None),
        };
        if xcb_ptr.is_null() {
            return Err("XGetXCBConnection returned null".into());
        }
        // SAFETY: should_drop = false: winit owns the connection, which outlives this object
        // (it is dropped with the window's state on the event-loop thread).
        let conn = unsafe { XCBConnection::from_raw_xcb_connection(xcb_ptr, false) }
            .map_err(|e| format!("x11rb: {e}"))?;
        Ok(Some(X11Grab {
            conn,
            window: window_id,
            grabbed: false,
        }))
    }

    /// Grabs the keyboard; returns the server's answer.
    pub fn grab(&mut self) -> Result<GrabStatus, String> {
        let reply = self
            .conn
            .grab_keyboard(
                false,
                self.window,
                x11rb::CURRENT_TIME,
                GrabMode::ASYNC,
                GrabMode::ASYNC,
            )
            .map_err(|e| format!("GrabKeyboard: {e}"))?
            .reply()
            .map_err(|e| format!("GrabKeyboard reply: {e}"))?;
        self.grabbed = reply.status == GrabStatus::SUCCESS;
        Ok(reply.status)
    }

    pub fn release(&mut self) {
        if self.grabbed {
            let _ = self.conn.ungrab_keyboard(x11rb::CURRENT_TIME);
            let _ = self.conn.flush();
            self.grabbed = false;
        }
    }

    pub fn is_grabbed(&self) -> bool {
        self.grabbed
    }
}

impl Drop for X11Grab {
    fn drop(&mut self) {
        self.release();
    }
}
