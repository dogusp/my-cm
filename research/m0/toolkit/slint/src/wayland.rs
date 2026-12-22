// SPDX-License-Identifier: GPL-3.0-or-later
//! Wayland protocols Slint does not offer, used on Slint's own `wl_surface` through the public
//! raw-window-handle API (`slint::Window::window_handle()`, feature `raw-window-handle-06`):
//!
//! * `zwp_keyboard_shortcuts_inhibit_manager_v1`: the keyboard grab of test 2;
//! * `wp_presentation`: compositor presentation timestamps, a cross-check of the frame timing of
//!   test 1 (the SPEC's measure stays Slint's `AfterRendering` notifier).
//!
//! We wrap winit's `wl_display` with `Backend::from_foreign_display` and use our own event queue,
//! so none of winit's objects or queues are touched. We never read from the display socket after
//! the initial roundtrip: winit's event loop reads it and libwayland files our events into our
//! queue; we only dispatch what is already there.

use std::ffi::c_void;
use std::ptr::NonNull;

use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use serde_json::json;
use wayland_client::backend::{Backend, ObjectId};
use wayland_client::globals::{GlobalList, GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry, wl_seat, wl_surface};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};
use wayland_protocols::wp::keyboard_shortcuts_inhibit::zv1::client::{
    zwp_keyboard_shortcuts_inhibit_manager_v1::ZwpKeyboardShortcutsInhibitManagerV1 as InhibitManager,
    zwp_keyboard_shortcuts_inhibitor_v1::{self, ZwpKeyboardShortcutsInhibitorV1 as Inhibitor},
};
use wayland_protocols::wp::presentation_time::client::{
    wp_presentation::{self, WpPresentation},
    wp_presentation_feedback::{self, WpPresentationFeedback},
};

use crate::metrics;

/// One `wp_presentation_feedback` result.
#[derive(Debug, Clone, Copy)]
pub struct Presented {
    /// Our tag: the frame number given to `request_feedback`.
    pub tag: u64,
    /// Presentation time in the clock the compositor announced (see `clock_id`), ns; None if
    /// the content was discarded (never shown).
    pub time_ns: Option<u64>,
    pub refresh_ns: u32,
    pub flags: u32,
}

#[derive(Default)]
struct State {
    inhibitor_active: bool,
    clock_id: Option<u32>,
    presented: Vec<Presented>,
}

pub struct Wayland {
    conn: Connection,
    queue: EventQueue<State>,
    qh: QueueHandle<State>,
    state: State,
    surface: wl_surface::WlSurface,
    seat: Option<wl_seat::WlSeat>,
    inhibit_manager: Option<InhibitManager>,
    inhibitor: Option<Inhibitor>,
    presentation: Option<WpPresentation>,
    pub globals: Vec<String>,
}

impl Wayland {
    /// Returns `Ok(None)` when the window is not a Wayland window (X11).
    pub fn new(window: &slint::Window) -> Result<Option<Wayland>, String> {
        let handle = window.window_handle();
        let raw_window = handle
            .window_handle()
            .map_err(|e| format!("window handle: {e}"))?
            .as_raw();
        let raw_display = handle
            .display_handle()
            .map_err(|e| format!("display handle: {e}"))?
            .as_raw();
        let (RawWindowHandle::Wayland(w), RawDisplayHandle::Wayland(d)) = (raw_window, raw_display)
        else {
            return Ok(None);
        };
        let display: NonNull<c_void> = d.display;
        // SAFETY: the pointer is winit's live wl_display; a foreign backend never disconnects it.
        let backend = unsafe { Backend::from_foreign_display(display.as_ptr().cast()) };
        let conn = Connection::from_backend(backend);
        // SAFETY: winit's wl_surface proxy, alive as long as the window is.
        let surface_id = unsafe {
            ObjectId::from_ptr(
                wl_surface::WlSurface::interface(),
                w.surface.as_ptr().cast(),
            )
        }
        .map_err(|_| "the window's wl_surface is not a wl_surface".to_string())?;
        let surface = wl_surface::WlSurface::from_id(&conn, surface_id)
            .map_err(|_| "invalid wl_surface id".to_string())?;

        let (globals, queue): (GlobalList, EventQueue<State>) =
            registry_queue_init(&conn).map_err(|e| format!("registry: {e}"))?;
        let qh = queue.handle();
        let names: Vec<String> = globals.contents().with_list(|list| {
            list.iter()
                .map(|g| format!("{} v{}", g.interface, g.version))
                .collect()
        });
        let seat = globals.bind::<wl_seat::WlSeat, _, _>(&qh, 1..=1, ()).ok();
        let inhibit_manager = globals.bind::<InhibitManager, _, _>(&qh, 1..=1, ()).ok();
        let presentation = globals.bind::<WpPresentation, _, _>(&qh, 1..=1, ()).ok();
        // (The output a frame was presented on is not taken from sync_output: KWin 6.8 does not
        // send that event. main.rs reads the window's monitor from winit instead.)
        let mut this = Wayland {
            conn,
            queue,
            qh,
            state: State::default(),
            surface,
            seat,
            inhibit_manager,
            inhibitor: None,
            presentation,
            globals: names,
        };
        // One more roundtrip so wp_presentation.clock_id has arrived.
        this.queue
            .roundtrip(&mut this.state)
            .map_err(|e| format!("roundtrip: {e}"))?;
        Ok(Some(this))
    }

    pub fn has_inhibit_manager(&self) -> bool {
        self.inhibit_manager.is_some()
    }

    pub fn has_presentation(&self) -> bool {
        self.presentation.is_some()
    }

    pub fn presentation_clock_id(&self) -> Option<u32> {
        self.state.clock_id
    }

    /// Asks the compositor to send its shortcuts to our surface. Returns false if unsupported.
    pub fn inhibit(&mut self) -> bool {
        if self.inhibitor.is_some() {
            return true;
        }
        let (Some(manager), Some(seat)) = (&self.inhibit_manager, &self.seat) else {
            return false;
        };
        self.inhibitor = Some(manager.inhibit_shortcuts(&self.surface, seat, &self.qh, ()));
        let _ = self.conn.flush();
        metrics::emit(
            &json!({"ev": "inhibitor", "action": "requested", "t_ns": metrics::mono_ns()}),
        );
        true
    }

    pub fn release(&mut self) {
        if let Some(inhibitor) = self.inhibitor.take() {
            inhibitor.destroy();
            self.state.inhibitor_active = false;
            let _ = self.conn.flush();
            metrics::emit(
                &json!({"ev": "inhibitor", "action": "destroyed", "t_ns": metrics::mono_ns()}),
            );
        }
    }

    pub fn is_inhibiting(&self) -> bool {
        self.inhibitor.is_some()
    }

    pub fn inhibitor_active(&self) -> bool {
        self.state.inhibitor_active
    }

    /// Requests presentation feedback for the next commit of the window's surface (the buffer
    /// swap that ends the frame being rendered).
    pub fn request_feedback(&mut self, tag: u64) {
        if let Some(p) = &self.presentation {
            p.feedback(&self.surface, &self.qh, tag);
        }
    }

    /// Dispatches events already read by winit. Never reads the socket.
    pub fn dispatch(&mut self) {
        let _ = self.queue.dispatch_pending(&mut self.state);
        let _ = self.conn.flush();
    }

    pub fn take_presented(&mut self) -> Vec<Presented> {
        std::mem::take(&mut self.state.presented)
    }
}

impl Drop for Wayland {
    fn drop(&mut self) {
        self.release();
    }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for State {
    fn event(
        _: &mut Self,
        _: &wl_seat::WlSeat,
        _: wl_seat::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<InhibitManager, ()> for State {
    fn event(
        _: &mut Self,
        _: &InhibitManager,
        _: <InhibitManager as Proxy>::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<Inhibitor, ()> for State {
    fn event(
        state: &mut Self,
        _: &Inhibitor,
        event: zwp_keyboard_shortcuts_inhibitor_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let active = matches!(event, zwp_keyboard_shortcuts_inhibitor_v1::Event::Active);
        state.inhibitor_active = active;
        metrics::emit(
            &json!({"ev": "inhibitor", "action": if active { "active" } else { "inactive" }, "t_ns": metrics::mono_ns()}),
        );
    }
}

impl Dispatch<WpPresentation, ()> for State {
    fn event(
        state: &mut Self,
        _: &WpPresentation,
        event: wp_presentation::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wp_presentation::Event::ClockId { clk_id } = event {
            state.clock_id = Some(clk_id);
        }
    }
}

impl Dispatch<WpPresentationFeedback, u64> for State {
    fn event(
        state: &mut Self,
        _: &WpPresentationFeedback,
        event: wp_presentation_feedback::Event,
        tag: &u64,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wp_presentation_feedback::Event::Presented {
                tv_sec_hi,
                tv_sec_lo,
                tv_nsec,
                refresh,
                flags,
                ..
            } => {
                let secs = (u64::from(tv_sec_hi) << 32) | u64::from(tv_sec_lo);
                state.presented.push(Presented {
                    tag: *tag,
                    time_ns: Some(secs * 1_000_000_000 + u64::from(tv_nsec)),
                    refresh_ns: refresh,
                    flags: u32::from(flags),
                });
            }
            wp_presentation_feedback::Event::Discarded => {
                state.presented.push(Presented {
                    tag: *tag,
                    time_ns: None,
                    refresh_ns: 0,
                    flags: 0,
                });
            }
            _ => {}
        }
    }
}
