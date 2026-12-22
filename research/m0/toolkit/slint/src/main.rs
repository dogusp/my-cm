// SPDX-License-Identifier: GPL-3.0-or-later
//! my-cm M0 toolkit spike, Slint side. See ../README.md for how to run each test and
//! ../../SPEC.md for what is measured.

mod frames;
mod metrics;
mod screen;
mod tree;
mod wayland;
mod x11;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::json;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::winit_030::{CustomApplicationHandler, EventResult, winit};
use slint::{
    ComponentHandle, LogicalPosition, Model, ModelRc, RenderingState, SharedString, Timer,
    TimerMode,
};

use frames::{Mode, Rect, Shared};
use metrics::{Cpu, emit, mono_ns};
use tree::TreeModel;

slint::include_modules!();

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Test {
    /// Test 1: the remote screen for `seconds` in one mode, then exit.
    Screen,
    /// Test 4: start-up, memory, expand/collapse all, scripted scroll and flicks, then exit.
    Tree,
    /// Tests 2 and 5: an ordinary window that logs keys, the grab and the input method.
    Interactive,
    /// Test 3: commands on stdin (see README), for the AT-SPI script.
    Control,
}

struct Args {
    test: Test,
    mode: Mode,
    seconds: u64,
    warmup: u64,
    renderer: String,
    producer: bool,
    /// Interactive: quit after this many seconds (0: run until closed).
    quit_after: u64,
    /// Interactive: give the keyboard focus to this element at start.
    focus: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        test: Test::Interactive,
        mode: Mode::Partial,
        seconds: 60,
        warmup: 3,
        renderer: "skia-opengl".into(),
        producer: true,
        quit_after: 0,
        focus: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--test" => {
                args.test = match value()?.as_str() {
                    "screen" => Test::Screen,
                    "tree" => Test::Tree,
                    "interactive" => Test::Interactive,
                    "control" => Test::Control,
                    other => return Err(format!("unknown test {other}")),
                }
            }
            "--mode" => {
                let v = value()?;
                args.mode = Mode::parse(&v).ok_or_else(|| format!("unknown mode {v}"))?;
            }
            "--seconds" => {
                args.seconds = value()?.parse().map_err(|e| format!("--seconds: {e}"))?
            }
            "--warmup" => args.warmup = value()?.parse().map_err(|e| format!("--warmup: {e}"))?,
            "--renderer" => args.renderer = value()?,
            "--no-producer" => args.producer = false,
            "--quit-after" => {
                args.quit_after = value()?.parse().map_err(|e| format!("--quit-after: {e}"))?
            }
            "--focus" => args.focus = Some(value()?),
            "--help" | "-h" => {
                println!(
                    "usage: my-cm-spike-slint [--test screen|tree|interactive|control] [--mode partial|scroll|full]\n\
                     \x20                        [--seconds N] [--warmup N] [--renderer skia-opengl|femtovg] [--no-producer]\n\
                     \x20                        [--quit-after N] [--focus tree|field|surface]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if matches!(args.test, Test::Tree | Test::Control) {
        args.producer = false;
    }
    Ok(args)
}

/// One rendered frame, as seen by Slint's rendering notifier.
#[derive(Clone, Copy, Default)]
struct FrameRec {
    t_before_ns: u64,
    t_after_ns: u64,
    /// Producer frame shown by this render (0: no new content).
    seq: u64,
    upload_ns: u64,
    rects: usize,
    bytes: u64,
    /// Tree scroll offset at the end of this frame (logical px).
    tree_y: f32,
    /// Index of this render in `Render::frames`.
    index: u64,
}

#[derive(Default)]
struct Render {
    gl: Option<screen::GlScreen>,
    shared: Option<Arc<Shared>>,
    full_upload_pending: bool,
    current: FrameRec,
    frames: Vec<FrameRec>,
    gl_errors: u64,
    presented: Vec<wayland::Presented>,
}

/// The monitor the window is on, as winit reports it (name, mode, scale).
fn monitor_info(ui: &MainWindow) -> serde_json::Value {
    use slint::winit_030::WinitWindowAccessor;
    ui.window()
        .with_winit_window(|w| {
            w.current_monitor().map(|m| {
                json!({
                    "name": m.name(),
                    "physical_size": [m.size().width, m.size().height],
                    "refresh_mhz": m.refresh_rate_millihertz(),
                    "scale_factor": m.scale_factor(),
                })
            })
        })
        .flatten()
        .unwrap_or(serde_json::Value::Null)
}

type FirstFrameHook = Rc<RefCell<Option<Box<dyn FnOnce(u64)>>>>;
type AfterHook = Rc<RefCell<Option<Box<dyn FnMut(&FrameRec)>>>>;
type Producer = Rc<RefCell<Option<(Arc<Shared>, std::thread::JoinHandle<()>)>>>;

/// Names for the key codes Slint uses for non-text keys.
fn key_name(text: &str) -> String {
    const KEYS: &[(Key, &str)] = &[
        (Key::Backspace, "Backspace"),
        (Key::Tab, "Tab"),
        (Key::Return, "Return"),
        (Key::Escape, "Escape"),
        (Key::Backtab, "Backtab"),
        (Key::Delete, "Delete"),
        (Key::Shift, "Shift(left)"),
        (Key::ShiftR, "Shift(right)"),
        (Key::Control, "Control(left)"),
        (Key::ControlR, "Control(right)"),
        (Key::Alt, "Alt"),
        (Key::AltGr, "AltGr"),
        (Key::CapsLock, "CapsLock"),
        (Key::Meta, "Meta(left)"),
        (Key::MetaR, "Meta(right)"),
        (Key::Space, "Space"),
        (Key::UpArrow, "Up"),
        (Key::DownArrow, "Down"),
        (Key::LeftArrow, "Left"),
        (Key::RightArrow, "Right"),
        (Key::Home, "Home"),
        (Key::End, "End"),
        (Key::PageUp, "PageUp"),
        (Key::PageDown, "PageDown"),
        (Key::Insert, "Insert"),
        (Key::F1, "F1"),
        (Key::F4, "F4"),
        (Key::F12, "F12"),
        (Key::Menu, "Menu"),
    ];
    for (k, name) in KEYS {
        if SharedString::from(*k).as_str() == text {
            return (*name).to_string();
        }
    }
    if text.chars().all(|c| !c.is_control()) {
        text.to_string()
    } else {
        text.chars()
            .map(|c| format!("U+{:04X}", c as u32))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn is_key(text: &str, key: Key) -> bool {
    SharedString::from(key).as_str() == text
}

/// Logs raw winit keyboard, focus and input-method events (diagnostics for tests 2 and 5;
/// Slint's own key events are logged separately from the surface's FocusScope).
struct RawLogger;

impl CustomApplicationHandler for RawLogger {
    fn window_event(
        &mut self,
        _: &winit::event_loop::ActiveEventLoop,
        _: winit::window::WindowId,
        _: Option<&winit::window::Window>,
        _: Option<&slint::Window>,
        event: &winit::event::WindowEvent,
    ) -> EventResult {
        use winit::event::{Ime, WindowEvent as W};
        match event {
            W::KeyboardInput {
                event,
                is_synthetic,
                ..
            } => emit(&json!({
                "ev": "winit_key",
                "t_ns": mono_ns(),
                "state": format!("{:?}", event.state),
                "physical": format!("{:?}", event.physical_key),
                "logical": format!("{:?}", event.logical_key),
                "location": format!("{:?}", event.location),
                "text": event.text.as_ref().map(|t| t.to_string()),
                "repeat": event.repeat,
                "synthetic": is_synthetic,
            })),
            W::ModifiersChanged(m) => emit(
                &json!({"ev": "winit_modifiers", "t_ns": mono_ns(), "state": format!("{:?}", m.state())}),
            ),
            W::Focused(f) => emit(&json!({"ev": "winit_focus", "t_ns": mono_ns(), "focused": f})),
            W::Ime(ime) => {
                let v = match ime {
                    Ime::Enabled => json!({"kind": "enabled"}),
                    Ime::Disabled => json!({"kind": "disabled"}),
                    Ime::Preedit(text, cursor) => {
                        json!({"kind": "preedit", "text": text, "cursor": format!("{cursor:?}")})
                    }
                    Ime::Commit(text) => json!({"kind": "commit", "text": text}),
                };
                emit(&json!({"ev": "winit_ime", "t_ns": mono_ns(), "ime": v}));
            }
            _ => {}
        }
        EventResult::Propagate
    }
}

/// The keyboard grab of test 2, on whichever windowing system the window uses.
#[derive(Default)]
struct Grab {
    wayland: Option<Rc<RefCell<wayland::Wayland>>>,
    x11: Option<x11::X11Grab>,
}

impl Grab {
    fn take(&mut self, ui: &MainWindow) {
        let ok = if let Some(wl) = &self.wayland {
            wl.borrow_mut().inhibit()
        } else if let Some(x) = &mut self.x11 {
            match x.grab() {
                Ok(status) => {
                    emit(
                        &json!({"ev": "x11_grab", "t_ns": mono_ns(), "status": format!("{status:?}")}),
                    );
                    x.is_grabbed()
                }
                Err(e) => {
                    emit(&json!({"ev": "x11_grab", "t_ns": mono_ns(), "error": e}));
                    false
                }
            }
        } else {
            false
        };
        ui.set_grab_active(ok);
    }

    fn release(&mut self, ui: &MainWindow) {
        if let Some(wl) = &self.wayland {
            wl.borrow_mut().release();
        }
        if let Some(x) = &mut self.x11 {
            if x.is_grabbed() {
                emit(&json!({"ev": "x11_grab", "t_ns": mono_ns(), "status": "released"}));
            }
            x.release();
        }
        ui.set_grab_active(false);
    }

    fn active(&self) -> bool {
        self.wayland
            .as_ref()
            .is_some_and(|w| w.borrow().is_inhibiting())
            || self.x11.as_ref().is_some_and(|x| x.is_grabbed())
    }
}

fn main() {
    let t_main_mono = mono_ns();
    let t_main_boot = metrics::boottime_ns();
    let start_boot = metrics::process_start_boottime_ns();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(args, t_main_mono, t_main_boot, start_boot) {
        emit(&json!({"ev": "error", "message": e}));
        std::process::exit(1);
    }
}

fn run(
    args: Args,
    t_main_mono: u64,
    t_main_boot: u64,
    start_boot: Option<u64>,
) -> Result<(), String> {
    // Skia on desktop OpenGL: GL_BGRA uploads need desktop GL (see screen.rs).
    let mut selector = slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name(args.renderer.clone())
        .require_opengl();
    if matches!(args.test, Test::Interactive) {
        selector = selector.with_winit_custom_application_handler(RawLogger);
    }
    selector.select().map_err(|e| format!("backend: {e}"))?;
    let phase = |name: &str| {
        emit(
            &json!({"ev": "phase", "name": name, "since_main_ms": (mono_ns() - t_main_mono) as f64 / 1e6}),
        )
    };
    phase("backend_selected");

    let ui = MainWindow::new().map_err(|e| format!("window: {e}"))?;
    phase("window_created");
    let model = Rc::new(TreeModel::new());
    ui.set_rows(ModelRc::from(model.clone()));
    ui.window()
        .set_size(slint::LogicalSize::new(1600.0, 1000.0));

    emit(&json!({
        "ev": "start",
        "test": format!("{:?}", args.test),
        "mode": args.mode.name(),
        "renderer": args.renderer,
        "slint": env!("SLINT_VERSION"),
        "nodes": model.node_count(),
        "main_after_exec_ms": start_boot.map(|s| (t_main_boot.saturating_sub(s)) as f64 / 1e6),
    }));

    let render = Rc::new(RefCell::new(Render::default()));
    let grab = Rc::new(RefCell::new(Grab::default()));
    let wayland: Rc<RefCell<Option<Rc<RefCell<wayland::Wayland>>>>> = Rc::new(RefCell::new(None));

    // ---------------- Tree callbacks ----------------
    {
        let model = model.clone();
        let weak = ui.as_weak();
        ui.on_toggle_row(move |row| {
            let t0 = mono_ns();
            let ok = model.toggle(row as usize);
            if let Some(ui) = weak.upgrade() {
                ui.set_current_row(row);
            }
            emit(&json!({"ev": "toggle", "row": row, "ok": ok, "expanded": model.is_expanded(row as usize), "rows": model.row_count(), "handler_ms": (mono_ns() - t0) as f64 / 1e6}));
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_select_row(move |row| {
            if let Some(ui) = weak.upgrade() {
                ui.set_current_row(row);
            }
        });
    }
    {
        let model = model.clone();
        let weak = ui.as_weak();
        ui.on_tree_key(move |text, _shift| {
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            let n = model.row_count();
            if n == 0 {
                return false;
            }
            let row = (ui.get_current_row().max(0) as usize).min(n - 1);
            let page = ((ui.get_tree_visible_height() / 24.0) as usize).max(1);
            let t = text.as_str();
            let new_row = if is_key(t, Key::DownArrow) {
                (row + 1).min(n - 1)
            } else if is_key(t, Key::UpArrow) {
                row.saturating_sub(1)
            } else if is_key(t, Key::Home) {
                0
            } else if is_key(t, Key::End) {
                n - 1
            } else if is_key(t, Key::PageDown) {
                (row + page).min(n - 1)
            } else if is_key(t, Key::PageUp) {
                row.saturating_sub(page)
            } else if is_key(t, Key::RightArrow) {
                if model.is_folder(row) && !model.is_expanded(row) {
                    model.set_expanded(row, true);
                    row
                } else if model.is_folder(row) {
                    (row + 1).min(n - 1)
                } else {
                    row
                }
            } else if is_key(t, Key::LeftArrow) {
                if model.is_folder(row) && model.is_expanded(row) {
                    model.set_expanded(row, false);
                    row
                } else {
                    model.parent_row(row).unwrap_or(row)
                }
            } else if is_key(t, Key::Return) || t == " " {
                if model.is_folder(row) {
                    model.toggle(row);
                }
                row
            } else {
                return false;
            };
            ui.set_current_row(new_row as i32);
            ui.invoke_ensure_row_visible(new_row as i32);
            true
        });
    }

    // ---------------- Tabs ----------------
    {
        let weak = ui.as_weak();
        ui.on_tab_selected(move |i| {
            if let Some(ui) = weak.upgrade() {
                ui.set_current_tab(i);
            }
            emit(&json!({"ev": "tab", "index": i}));
        });
    }

    // ---------------- Text field (test 5) ----------------
    ui.on_field_edited(|text| {
        emit(&json!({"ev": "field_edited", "t_ns": mono_ns(), "text": text.as_str()}))
    });
    ui.on_field_accepted(|text| {
        emit(&json!({"ev": "field_accepted", "t_ns": mono_ns(), "text": text.as_str()}))
    });
    ui.on_field_preedit_changed(|text| {
        emit(&json!({"ev": "field_preedit", "t_ns": mono_ns(), "text": text.as_str()}))
    });

    // ---------------- Surface keys and grab (test 2) ----------------
    {
        let weak = ui.as_weak();
        let grab = grab.clone();
        ui.on_surface_key_pressed(move |text, alt, control, shift, meta, repeat| {
            let name = key_name(&text);
            let grabbed = grab.borrow().active();
            let compositor_confirmed = grab
                .borrow()
                .wayland
                .as_ref()
                .map(|w| w.borrow().inhibitor_active());
            emit(&json!({
                "ev": "key", "t_ns": mono_ns(), "state": "pressed", "key": name,
                "alt": alt, "control": control, "shift": shift, "meta": meta, "repeat": repeat,
                "grab_requested": grabbed, "inhibitor_active": compositor_confirmed,
            }));
            if is_key(&text, Key::ControlR) {
                if let Some(ui) = weak.upgrade() {
                    grab.borrow_mut().release(&ui);
                }
                return true;
            }
            // Without the grab, Tab leaves the surface so the keyboard is never trapped.
            grabbed || !(is_key(&text, Key::Tab) || is_key(&text, Key::Backtab))
        });
    }
    ui.on_surface_key_released(move |text, alt, control, shift, meta| {
        emit(&json!({"ev": "key", "t_ns": mono_ns(), "state": "released", "key": key_name(&text), "alt": alt, "control": control, "shift": shift, "meta": meta}));
        true
    });
    {
        let weak = ui.as_weak();
        let grab = grab.clone();
        ui.on_surface_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                grab.borrow_mut().take(&ui);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let grab = grab.clone();
        ui.on_surface_focus_changed(move |focused| {
            emit(&json!({"ev": "surface_focus", "t_ns": mono_ns(), "focused": focused}));
            if let Some(ui) = weak.upgrade() {
                if focused {
                    grab.borrow_mut().take(&ui);
                } else {
                    grab.borrow_mut().release(&ui);
                }
            }
        });
    }

    // ---------------- Rendering notifier ----------------
    let first_frame_hook: FirstFrameHook = Rc::new(RefCell::new(None));
    let after_hook: AfterHook = Rc::new(RefCell::new(None));
    let measure_presentation = Rc::new(Cell::new(false));
    {
        let render = render.clone();
        let weak = ui.as_weak();
        let wayland = wayland.clone();
        let grab = grab.clone();
        let first_frame_hook = first_frame_hook.clone();
        let after_hook = after_hook.clone();
        let measure_presentation = measure_presentation.clone();
        ui.window()
            .set_rendering_notifier(move |state, api| match state {
                RenderingState::RenderingSetup => {
                    emit(&json!({"ev": "phase", "name": "rendering_setup", "since_main_ms": (mono_ns() - t_main_mono) as f64 / 1e6}));
                    match screen::GlScreen::new(api) {
                        Ok(gl) => {
                            emit(&json!({"ev": "gl", "info": gl.info}));
                            let image = gl.image();
                            render.borrow_mut().gl = Some(gl);
                            render.borrow_mut().full_upload_pending = true;
                            let weak = weak.clone();
                            Timer::single_shot(Duration::ZERO, move || {
                                if let Some(ui) = weak.upgrade() {
                                    ui.set_screen(image);
                                }
                            });
                        }
                        Err(e) => emit(&json!({"ev": "error", "message": format!("GL setup: {e}")})),
                    }
                    // The native window exists now: set up the Wayland or X11 integration.
                    let weak = weak.clone();
                    let wayland = wayland.clone();
                    let grab = grab.clone();
                    Timer::single_shot(Duration::ZERO, move || {
                        let Some(ui) = weak.upgrade() else { return };
                        match wayland::Wayland::new(ui.window()) {
                            Ok(Some(wl)) => {
                                emit(&json!({
                                    "ev": "wayland",
                                    "keyboard_shortcuts_inhibit": wl.has_inhibit_manager(),
                                    "presentation_time": wl.has_presentation(),
                                    "presentation_clock_id": wl.presentation_clock_id(),
                                    "globals": wl.globals,
                                }));
                                let wl = Rc::new(RefCell::new(wl));
                                grab.borrow_mut().wayland = Some(wl.clone());
                                *wayland.borrow_mut() = Some(wl);
                            }
                            Ok(None) => match x11::X11Grab::new(ui.window()) {
                                Ok(Some(x)) => {
                                    emit(&json!({"ev": "x11", "ready": true}));
                                    grab.borrow_mut().x11 = Some(x);
                                }
                                Ok(None) => emit(&json!({"ev": "error", "message": "neither Wayland nor X11"})),
                                Err(e) => emit(&json!({"ev": "error", "message": format!("X11: {e}")})),
                            },
                            Err(e) => emit(&json!({"ev": "error", "message": format!("Wayland: {e}")})),
                        }
                    });
                }
                RenderingState::BeforeRendering => {
                    let mut r = render.borrow_mut();
                    if r.frames.is_empty() && r.current.t_before_ns == 0 {
                        emit(&json!({"ev": "phase", "name": "first_before_rendering", "since_main_ms": (mono_ns() - t_main_mono) as f64 / 1e6}));
                    }
                    r.current = FrameRec { t_before_ns: mono_ns(), ..FrameRec::default() };
                    let taken = r.shared.as_ref().and_then(|s| s.take().map(|t| (s.clone(), t)));
                    if let (Some((shared, taken)), Some(_)) = (taken, r.gl.as_ref()) {
                        let full = std::mem::take(&mut r.full_upload_pending);
                        let damage: &[Rect] = if full { &[Rect::FULL] } else { &taken.damage };
                        let t0 = mono_ns();
                        let stats = r.gl.as_ref().map(|gl| gl.upload(&shared, taken.slot, damage));
                        let t1 = mono_ns();
                        let err = r.gl.as_ref().map_or(0, |gl| gl.gl_error());
                        if err != 0 {
                            r.gl_errors += 1;
                        }
                        r.current.seq = taken.seq;
                        r.current.upload_ns = t1 - t0;
                        if let Some(s) = stats {
                            r.current.rects = s.rects;
                            r.current.bytes = s.bytes;
                        }
                    }
                    if measure_presentation.get()
                        && let Some(wl) = wayland.borrow().as_ref()
                    {
                        // Tagged with this render's index in `frames`.
                        wl.borrow_mut().request_feedback(r.frames.len() as u64);
                    }
                    if let Some(wl) = wayland.borrow().as_ref() {
                        let mut wl = wl.borrow_mut();
                        wl.dispatch();
                        let p = wl.take_presented();
                        r.presented.extend(p);
                    }
                }
                RenderingState::AfterRendering => {
                    let t = mono_ns();
                    let rec = {
                        let mut r = render.borrow_mut();
                        r.current.t_after_ns = t;
                        r.current.index = r.frames.len() as u64;
                        if let Some(ui) = weak.upgrade() {
                            r.current.tree_y = -ui.get_tree_content_y();
                        }
                        let rec = r.current;
                        r.frames.push(rec);
                        rec
                    };
                    if let Some(hook) = first_frame_hook.borrow_mut().take() {
                        hook(t);
                    }
                    if let Some(hook) = after_hook.borrow_mut().as_mut() {
                        hook(&rec);
                    }
                }
                RenderingState::RenderingTeardown => {
                    if let Some(gl) = render.borrow_mut().gl.take() {
                        gl.destroy();
                    }
                }
                _ => {}
            })
            .map_err(|e| format!("rendering notifier: {e:?}"))?;
    }

    // ---------------- First frame: start-up numbers ----------------
    {
        let weak = ui.as_weak();
        *first_frame_hook.borrow_mut() = Some(Box::new(move |t| {
            let boot_now = metrics::boottime_ns();
            let (sf, size) = weak
                .upgrade()
                .map(|ui| (ui.window().scale_factor(), ui.window().size()))
                .unwrap_or((0.0, Default::default()));
            emit(&json!({
                "ev": "first_frame",
                "since_main_ms": (t - t_main_mono) as f64 / 1e6,
                "since_exec_ms": start_boot.map(|s| boot_now.saturating_sub(s) as f64 / 1e6),
                "rss_kib": metrics::rss_kib(),
                "scale_factor": sf,
                "physical_size": [size.width, size.height],
            }));
        }));
    }

    // ---------------- Test drivers ----------------
    let producer_handle: Producer = Rc::new(RefCell::new(None));
    if args.producer {
        let shared = Shared::new().map_err(|e| format!("memfd: {e}"))?;
        render.borrow_mut().shared = Some(shared.clone());
        let weak = ui.as_weak();
        let queued = Arc::new(AtomicBool::new(false));
        let handle = frames::spawn(shared.clone(), args.mode, move || {
            if !queued.swap(true, Ordering::AcqRel) {
                let queued = queued.clone();
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    queued.store(false, Ordering::Release);
                    ui.window().request_redraw();
                });
            }
        });
        *producer_handle.borrow_mut() = Some((shared, handle));
    }

    match args.test {
        Test::Screen => setup_screen_test(
            &ui,
            &args,
            &render,
            &after_hook,
            &measure_presentation,
            &wayland,
        ),
        Test::Tree => {
            measure_presentation.set(true);
            setup_tree_test(&ui, &model, &render, &after_hook)
        }
        Test::Control => setup_control(&ui, &model),
        Test::Interactive => {
            if args.quit_after > 0 {
                Timer::single_shot(Duration::from_secs(args.quit_after), || {
                    let _ = slint::quit_event_loop();
                });
            }
            if let Some(target) = args.focus.clone() {
                // After the native window exists (the grab needs it).
                let weak = ui.as_weak();
                Timer::single_shot(Duration::from_millis(1500), move || {
                    if let Some(ui) = weak.upgrade() {
                        match target.as_str() {
                            "tree" => ui.invoke_focus_tree(),
                            "field" => ui.invoke_focus_field(),
                            "surface" => ui.invoke_focus_surface(),
                            other => emit(
                                &json!({"ev": "error", "message": format!("unknown focus target {other}")}),
                            ),
                        }
                    }
                });
            }
        }
    }

    // Dispatch Wayland events (the inhibitor's active/inactive) even when nothing renders.
    let poll = Timer::default();
    {
        let wayland = wayland.clone();
        let render = render.clone();
        poll.start(TimerMode::Repeated, Duration::from_millis(50), move || {
            if let Some(wl) = wayland.borrow().as_ref() {
                let mut wl = wl.borrow_mut();
                wl.dispatch();
                let p = wl.take_presented();
                render.borrow_mut().presented.extend(p);
            }
        });
    }

    phase("event_loop_start");
    ui.run().map_err(|e| format!("event loop: {e}"))?;

    if let Some((shared, handle)) = producer_handle.borrow_mut().take() {
        shared.stop();
        let _ = handle.join();
    }
    grab.borrow_mut().release(&ui);
    emit(&json!({"ev": "exit", "gl_errors": render.borrow().gl_errors}));
    Ok(())
}

// =====================================================================================
// Test 1: remote screen
// =====================================================================================

fn setup_screen_test(
    ui: &MainWindow,
    args: &Args,
    render: &Rc<RefCell<Render>>,
    after_hook: &AfterHook,
    measure_presentation: &Rc<Cell<bool>>,
    wayland: &Rc<RefCell<Option<Rc<RefCell<wayland::Wayland>>>>>,
) {
    measure_presentation.set(true);
    let warmup_ns = args.warmup * 1_000_000_000;
    let window_ns = args.seconds * 1_000_000_000;
    let mode = args.mode;
    let render = render.clone();
    let weak = ui.as_weak();
    let wayland = wayland.clone();
    let mut first: Option<u64> = None;
    let mut window_start: Option<(u64, usize, Cpu, Cpu, u64, u64)> = None;
    let mut done = false;
    *after_hook.borrow_mut() = Some(Box::new(move |rec| {
        if done {
            return;
        }
        let t = rec.t_after_ns;
        let f = *first.get_or_insert(t);
        let r = render.borrow();
        let shared = r
            .shared
            .clone()
            .expect("producer running in the screen test");
        if window_start.is_none() && t >= f + warmup_ns {
            window_start = Some((
                t,
                r.frames.len() - 1,
                metrics::process_cpu_us(),
                metrics::thread_cpu_us(),
                shared.producer_cpu_us(),
                shared.dropped(),
            ));
            return;
        }
        let Some((t0, i0, proc0, main0, prod0, dropped0)) = window_start else {
            return;
        };
        if t < t0 + window_ns {
            return;
        }
        done = true;
        let proc1 = metrics::process_cpu_us();
        let main1 = metrics::thread_cpu_us();
        let prod1 = shared.producer_cpu_us();
        let dropped1 = shared.dropped();
        let frames = &r.frames[i0..];
        let secs = (t - t0) as f64 / 1e9;
        let renders = frames.len() - 1;
        let content: Vec<&FrameRec> = frames.iter().filter(|f| f.seq != 0).collect();
        let content_times: Vec<u64> = content.iter().map(|f| f.t_after_ns).collect();
        let all_times: Vec<u64> = frames.iter().map(|f| f.t_after_ns).collect();
        let presented_frames = content.len().saturating_sub(1);
        let first_seq = content.first().map_or(0, |f| f.seq);
        let last_seq = content.last().map_or(0, |f| f.seq);
        let produced_in_range = last_seq.saturating_sub(first_seq) + 1;
        let dropped = produced_in_range.saturating_sub(content.len() as u64);
        let mut upload_ms: Vec<f64> = content.iter().map(|f| f.upload_ns as f64 / 1e6).collect();
        let upload = metrics::stats_of(&mut upload_ms);
        let bytes: u64 = content.iter().map(|f| f.bytes).sum();
        let rects: usize = content.iter().map(|f| f.rects).sum();
        let proc = proc1.since(&proc0);
        let main = main1.since(&main0);
        let producer_us = prod1 - prod0;
        // Compositor presentation times of the same renders (wp_presentation), if available.
        let range = i0 as u64..r.frames.len() as u64;
        let mut pres: Vec<&wayland::Presented> = r
            .presented
            .iter()
            .filter(|p| range.contains(&p.tag))
            .collect();
        pres.sort_by_key(|p| p.tag);
        let pres_times: Vec<u64> = pres.iter().filter_map(|p| p.time_ns).collect();
        let discarded = pres.iter().filter(|p| p.time_ns.is_none()).count();
        let clock_id = wayland
            .borrow()
            .as_ref()
            .and_then(|w| w.borrow().presentation_clock_id());
        let output = weak
            .upgrade()
            .map_or(serde_json::Value::Null, |ui| monitor_info(&ui));
        let (sf, size) = weak
            .upgrade()
            .map(|ui| (ui.window().scale_factor(), ui.window().size()))
            .unwrap_or((0.0, Default::default()));
        // Per-frame raw records.
        for p in &pres {
            emit(
                &json!({"ev": "presented", "render": p.tag, "time_ns": p.time_ns, "refresh_ns": p.refresh_ns, "flags": p.flags}),
            );
        }
        for f in frames {
            emit(
                &json!({"ev": "frame", "render": f.index, "t_after_ns": f.t_after_ns, "t_before_ns": f.t_before_ns, "seq": f.seq, "upload_us": f.upload_ns / 1000, "rects": f.rects, "bytes": f.bytes}),
            );
        }
        emit(&json!({
            "ev": "summary",
            "test": "screen",
            "mode": mode.name(),
            "seconds": secs,
            "scale_factor": sf,
            "monitor": output,
            "physical_size": [size.width, size.height],
            "renders": renders,
            "renders_per_s": renders as f64 / secs,
            "presented_frames": presented_frames,
            "fps": presented_frames as f64 / secs,
            "interval_content": metrics::interval_stats(&content_times),
            "interval_all_renders": metrics::interval_stats(&all_times),
            "produced_in_range": produced_in_range,
            "dropped": dropped,
            "dropped_pct": 100.0 * dropped as f64 / produced_in_range.max(1) as f64,
            "dropped_by_exchange": dropped1 - dropped0,
            "upload_cpu_ms": upload,
            "uploaded_mib_per_s": bytes as f64 / secs / (1024.0 * 1024.0),
            "rects_per_frame": rects as f64 / content.len().max(1) as f64,
            "cpu_process_ms_per_s": {"user": proc.user_us as f64 / 1e3 / secs, "sys": proc.sys_us as f64 / 1e3 / secs, "total": proc.total() as f64 / 1e3 / secs},
            "cpu_main_thread_ms_per_s": {"user": main.user_us as f64 / 1e3 / secs, "sys": main.sys_us as f64 / 1e3 / secs, "total": main.total() as f64 / 1e3 / secs},
            "cpu_producer_ms_per_s": producer_us as f64 / 1e3 / secs,
            "cpu_interface_ms_per_s": (proc.total().saturating_sub(producer_us)) as f64 / 1e3 / secs,
            "presentation": {
                "clock_id": clock_id,
                "feedbacks": pres.len(),
                "discarded": discarded,
                "refresh_ns": pres.iter().find(|p| p.refresh_ns != 0).map(|p| p.refresh_ns),
                "interval": metrics::interval_stats(&pres_times),
            },
            "gl_errors": r.gl_errors,
        }));
        drop(r);
        Timer::single_shot(Duration::ZERO, || {
            let _ = slint::quit_event_loop();
        });
    }));
}

// =====================================================================================
// Test 4: big tree
// =====================================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TreePhase {
    Starting,
    Settle,
    ExpandAll,
    SettleExpanded,
    Scroll,
    Flicks,
    CollapseAll,
    Done,
}

struct TreeTest {
    phase: TreePhase,
    phase_t0: u64,
    command_t: u64,
    expand_handler_ms: f64,
    expand_freeze_ms: f64,
    collapse_handler_ms: f64,
    collapse_freeze_ms: f64,
    rss_start_kib: u64,
    rss_expanded_kib: u64,
    scroll_frames: Vec<FrameRec>,
    flick_frames: Vec<FrameRec>,
    flicks_done: u32,
    last_motion_t: u64,
}

const SCROLL_PX_PER_S: f64 = 5000.0;
const FLICKS: u32 = 10;

/// Intervals between consecutive renders that both moved the list (pauses between flicks,
/// when nothing moves and nothing is drawn, are not intervals).
fn motion_intervals(frames: &[FrameRec]) -> Vec<f64> {
    let mut out = Vec::new();
    for w in frames.windows(3) {
        let moved_prev = (w[1].tree_y - w[0].tree_y).abs() > 0.01;
        let moved_now = (w[2].tree_y - w[1].tree_y).abs() > 0.01;
        if moved_prev && moved_now {
            out.push((w[2].t_after_ns - w[1].t_after_ns) as f64 / 1e6);
        }
    }
    out
}

/// The same, with the compositor's presentation times (wp_presentation) of those renders.
/// Returns the intervals and the number of moving renders the compositor discarded.
fn presented_motion_intervals(
    frames: &[FrameRec],
    presented: &[wayland::Presented],
) -> (Vec<f64>, usize) {
    let by_render: std::collections::HashMap<u64, Option<u64>> =
        presented.iter().map(|p| (p.tag, p.time_ns)).collect();
    let mut out = Vec::new();
    let mut discarded = 0;
    let mut last: Option<u64> = None;
    for w in frames.windows(2) {
        let moved = (w[1].tree_y - w[0].tree_y).abs() > 0.01;
        if !moved {
            last = None;
            continue;
        }
        match by_render.get(&w[1].index) {
            Some(Some(t)) => {
                if let Some(prev) = last {
                    out.push(t.saturating_sub(prev) as f64 / 1e6);
                }
                last = Some(*t);
            }
            Some(None) => discarded += 1,
            None => {}
        }
    }
    (out, discarded)
}

fn setup_tree_test(
    ui: &MainWindow,
    model: &Rc<TreeModel>,
    render: &Rc<RefCell<Render>>,
    after_hook: &AfterHook,
) {
    let state = Rc::new(RefCell::new(TreeTest {
        phase: TreePhase::Starting,
        phase_t0: 0,
        command_t: 0,
        expand_handler_ms: 0.0,
        expand_freeze_ms: 0.0,
        collapse_handler_ms: 0.0,
        collapse_freeze_ms: 0.0,
        rss_start_kib: 0,
        rss_expanded_kib: 0,
        scroll_frames: Vec::new(),
        flick_frames: Vec::new(),
        flicks_done: 0,
        last_motion_t: 0,
    }));
    ui.invoke_focus_tree();
    let weak = ui.as_weak();
    let model = model.clone();
    let st = state.clone();
    let render = render.clone();
    *after_hook.borrow_mut() = Some(Box::new(move |rec| {
        let t = rec.t_after_ns;
        let mut s = st.borrow_mut();
        match s.phase {
            TreePhase::Starting => {
                s.phase = TreePhase::Settle;
                s.phase_t0 = t;
                // Let start-up settle for a second, then expand everything.
                let st = st.clone();
                let weak = weak.clone();
                let model = model.clone();
                Timer::single_shot(Duration::from_secs(1), move || {
                    let mut s = st.borrow_mut();
                    s.rss_start_kib = metrics::rss_kib();
                    s.phase = TreePhase::ExpandAll;
                    s.command_t = mono_ns();
                    drop(s);
                    model.set_all_expanded(true);
                    let handler = (mono_ns() - st.borrow().command_t) as f64 / 1e6;
                    st.borrow_mut().expand_handler_ms = handler;
                    if let Some(ui) = weak.upgrade() {
                        ui.window().request_redraw();
                    }
                });
            }
            TreePhase::ExpandAll => {
                s.expand_freeze_ms = (t - s.command_t) as f64 / 1e6;
                s.phase = TreePhase::SettleExpanded;
                let st = st.clone();
                let weak = weak.clone();
                Timer::single_shot(Duration::from_secs(1), move || {
                    let mut s = st.borrow_mut();
                    s.rss_expanded_kib = metrics::rss_kib();
                    s.phase = TreePhase::Scroll;
                    s.phase_t0 = mono_ns();
                    drop(s);
                    if let Some(ui) = weak.upgrade() {
                        ui.set_tree_content_y(0.0);
                        ui.window().request_redraw();
                    }
                });
            }
            TreePhase::Scroll => {
                s.scroll_frames.push(*rec);
                let Some(ui) = weak.upgrade() else { return };
                let max = (ui.get_tree_content_height() - ui.get_tree_visible_height()).max(0.0);
                let t0 = s.phase_t0;
                if rec.tree_y >= max - 0.5 {
                    // Reached the bottom: start the flicks.
                    s.phase = TreePhase::Flicks;
                    s.last_motion_t = t;
                    drop(s);
                    start_flick(&weak, &st);
                    return;
                }
                drop(s);
                Timer::single_shot(Duration::ZERO, {
                    let weak = weak.clone();
                    move || {
                        let Some(ui) = weak.upgrade() else { return };
                        let y = ((mono_ns() - t0) as f64 / 1e9 * SCROLL_PX_PER_S) as f32;
                        ui.set_tree_content_y(-(y.min(max)));
                    }
                });
            }
            TreePhase::Flicks => {
                let moved = s
                    .flick_frames
                    .last()
                    .is_none_or(|l| (l.tree_y - rec.tree_y).abs() > 0.01);
                if moved {
                    s.last_motion_t = t;
                }
                s.flick_frames.push(*rec);
            }
            TreePhase::CollapseAll => {
                s.collapse_freeze_ms = (t - s.command_t) as f64 / 1e6;
                s.phase = TreePhase::Done;
                let scroll_iv = motion_intervals(&s.scroll_frames);
                let flick_iv = motion_intervals(&s.flick_frames);
                let scroll_secs = s
                    .scroll_frames
                    .last()
                    .zip(s.scroll_frames.first())
                    .map_or(0.0, |(l, f)| (l.t_after_ns - f.t_after_ns) as f64 / 1e9);
                let scroll_dist = s.scroll_frames.last().map_or(0.0, |l| l.tree_y);
                let presented = render.borrow().presented.clone();
                let (mut scroll_pres, scroll_discarded) =
                    presented_motion_intervals(&s.scroll_frames, &presented);
                let (mut flick_pres, flick_discarded) =
                    presented_motion_intervals(&s.flick_frames, &presented);
                let refresh_ns = presented
                    .iter()
                    .find(|p| p.refresh_ns != 0)
                    .map(|p| p.refresh_ns);
                emit(&json!({
                    "ev": "summary",
                    "test": "tree",
                    "nodes": model.node_count(),
                    "monitor": weak.upgrade().map_or(serde_json::Value::Null, |ui| monitor_info(&ui)),
                    "rss_start_kib": s.rss_start_kib,
                    "rss_expanded_kib": s.rss_expanded_kib,
                    "expand_all_handler_ms": s.expand_handler_ms,
                    "expand_all_until_frame_ms": s.expand_freeze_ms,
                    "collapse_all_handler_ms": s.collapse_handler_ms,
                    "collapse_all_until_frame_ms": s.collapse_freeze_ms,
                    "scroll": {
                        "distance_px": scroll_dist,
                        "seconds": scroll_secs,
                        "px_per_s": scroll_dist as f64 / scroll_secs.max(1e-9),
                        "interval": metrics::stats_of(&mut scroll_iv.clone()),
                        "presented_interval": metrics::stats_of(&mut scroll_pres),
                        "presented_discarded": scroll_discarded,
                    },
                    "flicks": {
                        "count": s.flicks_done,
                        "interval": metrics::stats_of(&mut flick_iv.clone()),
                        "presented_interval": metrics::stats_of(&mut flick_pres),
                        "presented_discarded": flick_discarded,
                    },
                    "refresh_ns": refresh_ns,
                }));
                for f in &s.scroll_frames {
                    emit(
                        &json!({"ev": "frame", "phase": "scroll", "render": f.index, "t_after_ns": f.t_after_ns, "t_before_ns": f.t_before_ns, "y": f.tree_y}),
                    );
                }
                for f in &s.flick_frames {
                    emit(
                        &json!({"ev": "frame", "phase": "flick", "render": f.index, "t_after_ns": f.t_after_ns, "t_before_ns": f.t_before_ns, "y": f.tree_y}),
                    );
                }
                for p in &presented {
                    emit(
                        &json!({"ev": "presented", "render": p.tag, "time_ns": p.time_ns, "refresh_ns": p.refresh_ns, "flags": p.flags}),
                    );
                }
                Timer::single_shot(Duration::ZERO, || {
                    let _ = slint::quit_event_loop();
                });
            }
            TreePhase::Settle | TreePhase::SettleExpanded | TreePhase::Done => {}
        }
    }));
}

/// One synthetic flick: a mouse drag of 600 px at 5000 px/s, released while moving, through
/// Slint's public `Window::dispatch_event`. The Flickable then coasts on its own.
fn start_flick(weak: &slint::Weak<MainWindow>, st: &Rc<RefCell<TreeTest>>) {
    let weak = weak.clone();
    let st = st.clone();
    let timer = Rc::new(Timer::default());
    let step = Rc::new(Cell::new(0u32));
    let x = 180.0;
    let (y_from, y_to) = (200.0f32, 800.0f32);
    const STEPS: u32 = 15; // 15 × 8 ms = 120 ms for 600 px = 5000 px/s
    let timer2 = timer.clone();
    timer.start(TimerMode::Repeated, Duration::from_millis(8), move || {
        let Some(ui) = weak.upgrade() else { return };
        let i = step.get();
        let y = y_from + (y_to - y_from) * i as f32 / STEPS as f32;
        let position = LogicalPosition::new(x, y);
        let w = ui.window();
        if i == 0 {
            w.dispatch_event(WindowEvent::PointerMoved { position });
            w.dispatch_event(WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            });
        } else if i < STEPS {
            w.dispatch_event(WindowEvent::PointerMoved { position });
        } else {
            w.dispatch_event(WindowEvent::PointerMoved { position });
            w.dispatch_event(WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            });
            timer2.stop();
            // Wait until the list stops moving, then the next flick or the collapse.
            let weak = weak.clone();
            let st = st.clone();
            let wait = Rc::new(Timer::default());
            let wait2 = wait.clone();
            wait.start(TimerMode::Repeated, Duration::from_millis(50), move || {
                let idle_ms = (mono_ns() - st.borrow().last_motion_t) as f64 / 1e6;
                if idle_ms < 300.0 {
                    return;
                }
                wait2.stop();
                let done = {
                    let mut s = st.borrow_mut();
                    s.flicks_done += 1;
                    s.flicks_done >= FLICKS
                };
                if !done {
                    start_flick(&weak, &st);
                } else {
                    collapse_all(&weak, &st);
                }
            });
            // `wait2`, captured by its own callback, keeps the timer alive until it stops.
        }
        step.set(i + 1);
    });
    // `timer2`, captured by the callback, keeps the timer alive until it stops itself.
}

fn collapse_all(weak: &slint::Weak<MainWindow>, st: &Rc<RefCell<TreeTest>>) {
    let Some(ui) = weak.upgrade() else { return };
    let rows = ui.get_rows();
    {
        let mut s = st.borrow_mut();
        s.phase = TreePhase::CollapseAll;
        s.command_t = mono_ns();
    }
    // The model is the TreeModel behind the ModelRc.
    if let Some(model) = rows.as_any().downcast_ref::<TreeModel>() {
        model.set_all_expanded(false);
    }
    let handler = (mono_ns() - st.borrow().command_t) as f64 / 1e6;
    st.borrow_mut().collapse_handler_ms = handler;
    ui.window().request_redraw();
}

// =====================================================================================
// Test 3: commands on stdin for the AT-SPI script
// =====================================================================================

fn setup_control(ui: &MainWindow, model: &Rc<TreeModel>) {
    let _ = model;
    let weak = ui.as_weak();
    std::thread::Builder::new()
        .name("stdin".into())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            loop {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        let _ = slint::invoke_from_event_loop(|| {
                            let _ = slint::quit_event_loop();
                        });
                        return;
                    }
                    Ok(_) => {}
                }
                let cmd = line.trim().to_string();
                let _ = weak.upgrade_in_event_loop(move |ui| control_command(&ui, &cmd));
            }
        })
        .expect("spawning the stdin thread");
}

fn control_command(ui: &MainWindow, cmd: &str) {
    let (verb, arg) = cmd.split_once(' ').unwrap_or((cmd, ""));
    let rows = ui.get_rows();
    let model = rows.as_any().downcast_ref::<TreeModel>();
    let ok = match (verb, model) {
        ("expand", Some(m)) | ("collapse", Some(m)) => {
            let row: usize = arg.parse().unwrap_or(0);
            let r = m.set_expanded(row, verb == "expand");
            ui.set_current_row(row as i32);
            r
        }
        ("select", _) => {
            let row: i32 = arg.parse().unwrap_or(0);
            ui.set_current_row(row);
            ui.invoke_ensure_row_visible(row);
            true
        }
        ("tab", _) => {
            ui.set_current_tab(arg.parse().unwrap_or(0));
            true
        }
        ("focus", _) => {
            match arg {
                "tree" => ui.invoke_focus_tree(),
                "field" => ui.invoke_focus_field(),
                "surface" => ui.invoke_focus_surface(),
                _ => return emit(&json!({"ev": "done", "cmd": cmd, "ok": false})),
            }
            true
        }
        ("type", _) => {
            // Real key events through Slint's input path, into the focused element.
            for c in arg.chars() {
                let text: SharedString = c.to_string().into();
                ui.window()
                    .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
                ui.window()
                    .dispatch_event(WindowEvent::KeyReleased { text });
            }
            true
        }
        ("key", _) => {
            let key = match arg {
                "down" => Key::DownArrow,
                "up" => Key::UpArrow,
                "right" => Key::RightArrow,
                "left" => Key::LeftArrow,
                _ => return emit(&json!({"ev": "done", "cmd": cmd, "ok": false})),
            };
            let text: SharedString = key.into();
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text });
            true
        }
        ("state", Some(m)) => {
            emit(
                &json!({"ev": "state", "rows": m.row_count(), "current_row": ui.get_current_row(), "current_tab": ui.get_current_tab(), "field": ui.get_field_text().as_str()}),
            );
            true
        }
        ("quit", _) => {
            let _ = slint::quit_event_loop();
            true
        }
        _ => false,
    };
    emit(&json!({"ev": "done", "cmd": cmd, "ok": ok}));
}
