//! Keyboard grab for the remote-screen surface (SPEC test 2).
//!
//! Wayland: `zwp_keyboard_shortcuts_inhibit_manager_v1` bound with `wayland-client` on Qt's own
//! `wl_display` (a separate event queue, so Qt's queue is untouched), the inhibitor created on
//! the window's `wl_surface` for Qt's `wl_seat`. Qt 6.12 has no client-side support for this
//! protocol (checked: no `shortcuts_inhibit` symbol in `libQt6WaylandClient` or the `qwayland`
//! plugins), so it is done here.
//!
//! X11: an active keyboard grab (`GrabKeyboard`) on the window, through `x11rb` on Qt's own
//! `xcb_connection_t`.
//!
//! The decisions (when to grab, Right Ctrl lets go) live in `controller.rs`; this module only
//! talks to the display server and logs what it says.

use std::ffi::c_void;

use wayland_client::backend::{Backend, ObjectId};
use wayland_client::globals::{GlobalList, GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry, wl_seat::WlSeat, wl_surface::WlSurface};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};
use wayland_protocols::wp::keyboard_shortcuts_inhibit::zv1::client::{
    zwp_keyboard_shortcuts_inhibit_manager_v1::ZwpKeyboardShortcutsInhibitManagerV1 as InhibitManager,
    zwp_keyboard_shortcuts_inhibitor_v1::{self, ZwpKeyboardShortcutsInhibitorV1 as Inhibitor},
};
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{ConnectionExt as _, GrabMode, GrabStatus};
use x11rb::xcb_ffi::XCBConnection;

use crate::log::emit;

/// Raw handles Qt gives us (see `cpp/hooks.cpp`). Zero means "not available".
pub struct NativeHandles {
    pub platform: String,
    pub wl_display: usize,
    pub wl_seat: usize,
    pub wl_surface: usize,
    pub xcb_connection: usize,
    pub x11_window: u32,
}

pub enum Grab {
    Wayland(Box<WaylandGrab>),
    X11(Box<X11Grab>),
    Unsupported(String),
}

impl Grab {
    pub fn new(handles: &NativeHandles) -> Grab {
        match handles.platform.as_str() {
            "wayland" => match WaylandGrab::new(handles) {
                Ok(g) => Grab::Wayland(Box::new(g)),
                Err(e) => Grab::Unsupported(format!("wayland: {e}")),
            },
            "xcb" => match X11Grab::new(handles) {
                Ok(g) => Grab::X11(Box::new(g)),
                Err(e) => Grab::Unsupported(format!("x11: {e}")),
            },
            other => Grab::Unsupported(format!("platform {other} has no keyboard grab")),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Grab::Wayland(g) => format!(
                "wayland, inhibit manager {}",
                if g.manager.is_some() {
                    "bound"
                } else {
                    "not offered by the compositor"
                }
            ),
            Grab::X11(_) => "x11, active keyboard grab".into(),
            Grab::Unsupported(why) => format!("unsupported: {why}"),
        }
    }

    /// Ask the display server to send every key to us. Returns whether the request was made.
    pub fn engage(&mut self) -> Result<(), String> {
        match self {
            Grab::Wayland(g) => g.engage(),
            Grab::X11(g) => g.engage(),
            Grab::Unsupported(why) => Err(why.clone()),
        }
    }

    pub fn release(&mut self) -> Result<(), String> {
        match self {
            Grab::Wayland(g) => g.release(),
            Grab::X11(g) => g.release(),
            Grab::Unsupported(why) => Err(why.clone()),
        }
    }

    /// Whether the compositor says the inhibitor is active (Wayland), or the grab succeeded (X11).
    pub fn active(&self) -> bool {
        match self {
            Grab::Wayland(g) => g.state.active,
            Grab::X11(g) => g.grabbed,
            Grab::Unsupported(_) => false,
        }
    }

    /// Dispatch our own Wayland queue (events Qt's reader thread already queued for us).
    pub fn poll(&mut self) {
        if let Grab::Wayland(g) = self {
            match g.queue.dispatch_pending(&mut g.state) {
                Ok(0) => {}
                Ok(n) => emit("grab-dispatch", serde_json::json!({"events": n})),
                Err(e) => emit(
                    "grab-error",
                    serde_json::json!({"error": format!("dispatch: {e}")}),
                ),
            }
        }
    }

    /// Qt recreated the window's `wl_surface` (hide/show): drop the old inhibitor.
    pub fn surface_changed(&mut self, wl_surface: usize) {
        if let Grab::Wayland(g) = self {
            g.set_surface(wl_surface);
        }
    }
}

#[derive(Default)]
pub struct WlState {
    active: bool,
}

pub struct WaylandGrab {
    conn: Connection,
    queue: EventQueue<WlState>,
    qh: QueueHandle<WlState>,
    state: WlState,
    _globals: GlobalList,
    manager: Option<InhibitManager>,
    seat: WlSeat,
    surface: Option<WlSurface>,
    inhibitor: Option<Inhibitor>,
}

impl WaylandGrab {
    fn new(h: &NativeHandles) -> Result<Self, String> {
        if h.wl_display == 0 || h.wl_seat == 0 {
            return Err("Qt gave no wl_display or wl_seat".into());
        }
        // SAFETY: the display is Qt's live connection, which outlives this object (it is dropped
        // before the QGuiApplication, see main.rs). A foreign display is never closed by us.
        let backend =
            unsafe { Backend::from_foreign_display(h.wl_display as *mut c_void as *mut _) };
        let conn = Connection::from_backend(backend);
        let (globals, queue) =
            registry_queue_init::<WlState>(&conn).map_err(|e| format!("registry: {e}"))?;
        let qh = queue.handle();
        let manager = globals.bind::<InhibitManager, _, _>(&qh, 1..=1, ()).ok();
        let seat = foreign_proxy::<WlSeat>(&conn, h.wl_seat)?;
        emit(
            "grab-setup",
            serde_json::json!({
                "protocol": "zwp_keyboard_shortcuts_inhibit_manager_v1",
                "bound": manager.is_some(),
                "globals_offering_it": globals.contents().with_list(|l| l.iter()
                    .filter(|g| g.interface == "zwp_keyboard_shortcuts_inhibit_manager_v1")
                    .map(|g| g.version).collect::<Vec<_>>()),
            }),
        );
        let mut grab = WaylandGrab {
            conn,
            queue,
            qh,
            state: WlState::default(),
            _globals: globals,
            manager,
            seat,
            surface: None,
            inhibitor: None,
        };
        grab.set_surface(h.wl_surface);
        Ok(grab)
    }

    fn set_surface(&mut self, ptr: usize) {
        if let Some(inhibitor) = self.inhibitor.take() {
            inhibitor.destroy();
        }
        self.state.active = false;
        self.surface = if ptr == 0 {
            None
        } else {
            match foreign_proxy::<WlSurface>(&self.conn, ptr) {
                Ok(s) => Some(s),
                Err(e) => {
                    emit("grab-error", serde_json::json!({"error": e}));
                    None
                }
            }
        };
        emit(
            "grab-surface",
            serde_json::json!({"has_surface": self.surface.is_some()}),
        );
    }

    fn engage(&mut self) -> Result<(), String> {
        if self.inhibitor.is_some() {
            return Ok(());
        }
        let manager = self
            .manager
            .as_ref()
            .ok_or("compositor does not offer the inhibit protocol")?;
        let surface = self
            .surface
            .as_ref()
            .ok_or("window has no wl_surface yet")?;
        let inhibitor = manager.inhibit_shortcuts(surface, &self.seat, &self.qh, ());
        emit(
            "grab-request",
            serde_json::json!({"request": "inhibit_shortcuts", "inhibitor": inhibitor.id().protocol_id()}),
        );
        self.inhibitor = Some(inhibitor);
        self.conn.flush().map_err(|e| format!("flush: {e}"))
    }

    fn release(&mut self) -> Result<(), String> {
        if let Some(inhibitor) = self.inhibitor.take() {
            inhibitor.destroy();
            emit(
                "grab-request",
                serde_json::json!({"request": "destroy inhibitor"}),
            );
            self.state.active = false;
            self.conn.flush().map_err(|e| format!("flush: {e}"))?;
        }
        Ok(())
    }
}

impl Drop for WaylandGrab {
    fn drop(&mut self) {
        let _ = self.release();
        if let Some(m) = self.manager.take() {
            m.destroy();
        }
        let _ = self.conn.flush();
    }
}

fn foreign_proxy<I: Proxy>(conn: &Connection, ptr: usize) -> Result<I, String> {
    // SAFETY: `ptr` is a live proxy owned by Qt (its wl_seat or the window's wl_surface);
    // from_ptr checks the interface name before accepting it. The proxy outlives our use: the
    // surface is replaced on Qt's surfaceDestroyed signal and everything is dropped before Qt.
    let id = unsafe { ObjectId::from_ptr(I::interface(), ptr as *mut c_void as *mut _) }
        .map_err(|_| format!("pointer is not a {}", I::interface().name))?;
    I::from_id(conn, id).map_err(|_| format!("cannot wrap {}", I::interface().name))
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for WlState {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        // Globals added or removed later: not needed for the spike.
    }
}

impl Dispatch<InhibitManager, ()> for WlState {
    fn event(
        _: &mut Self,
        _: &InhibitManager,
        event: <InhibitManager as Proxy>::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        emit(
            "grab-event",
            serde_json::json!({"manager_event": format!("{event:?}")}),
        );
    }
}

impl Dispatch<Inhibitor, ()> for WlState {
    fn event(
        state: &mut Self,
        _: &Inhibitor,
        event: zwp_keyboard_shortcuts_inhibitor_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwp_keyboard_shortcuts_inhibitor_v1::Event::Active => {
                state.active = true;
                emit("grab-event", serde_json::json!({"what": "active"}));
            }
            zwp_keyboard_shortcuts_inhibitor_v1::Event::Inactive => {
                state.active = false;
                emit("grab-event", serde_json::json!({"what": "inactive"}));
            }
            other => emit(
                "grab-event",
                serde_json::json!({"what": format!("{other:?}")}),
            ),
        }
    }
}

impl Drop for X11Grab {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

pub struct X11Grab {
    conn: XCBConnection,
    window: u32,
    grabbed: bool,
}

impl X11Grab {
    fn new(h: &NativeHandles) -> Result<Self, String> {
        if h.xcb_connection == 0 || h.x11_window == 0 {
            return Err("Qt gave no xcb connection or window".into());
        }
        // SAFETY: Qt's xcb connection outlives this object (dropped before QGuiApplication);
        // `false`: we never disconnect it.
        let conn = unsafe {
            XCBConnection::from_raw_xcb_connection(h.xcb_connection as *mut c_void, false)
        }
        .map_err(|e| format!("xcb: {e}"))?;
        emit(
            "grab-setup",
            serde_json::json!({"x11_window": h.x11_window}),
        );
        Ok(X11Grab {
            conn,
            window: h.x11_window,
            grabbed: false,
        })
    }

    fn engage(&mut self) -> Result<(), String> {
        let reply = self
            .conn
            .grab_keyboard(
                true,
                self.window,
                x11rb::CURRENT_TIME,
                GrabMode::ASYNC,
                GrabMode::ASYNC,
            )
            .map_err(|e| format!("grab_keyboard: {e}"))?
            .reply()
            .map_err(|e| format!("grab_keyboard reply: {e}"))?;
        self.grabbed = reply.status == GrabStatus::SUCCESS;
        emit(
            "grab-event",
            serde_json::json!({"what": "x11 grab", "status": format!("{:?}", reply.status)}),
        );
        if self.grabbed {
            Ok(())
        } else {
            Err(format!("GrabKeyboard: {:?}", reply.status))
        }
    }

    fn release(&mut self) -> Result<(), String> {
        if self.grabbed {
            self.conn
                .ungrab_keyboard(x11rb::CURRENT_TIME)
                .map_err(|e| format!("ungrab: {e}"))?;
            self.conn.flush().map_err(|e| format!("flush: {e}"))?;
            self.grabbed = false;
            emit("grab-event", serde_json::json!({"what": "x11 ungrab"}));
        }
        Ok(())
    }
}
