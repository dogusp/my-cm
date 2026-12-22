//! The spike's state and the scripted timeline of each test. Lives on the Qt main thread
//! (thread-local); the render thread only touches `FRAMES` and the metrics.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use crate::ffi::bridge::{self as ffi, DamageRect, FrameTake, KeyInfo};
use crate::frames::{self, Frames};
use crate::grab::{Grab, NativeHandles};
use crate::log::{emit, now_ns, start_ns};
use crate::metrics::{
    self, CpuSample, cpu_delta, cpu_sample, interval_stats, metrics, round, rss_kib,
};
use crate::producer::{Mode, Producer};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Test {
    Surface,
    Tree,
    A11y,
    Interactive,
    /// No remote screen: only the status-bar spinner animates. The presentation pacing of the
    /// window itself, to tell the toolkit's upload cost apart from the display path.
    Baseline,
}

impl Test {
    pub fn name(self) -> &'static str {
        match self {
            Test::Surface => "surface",
            Test::Tree => "tree",
            Test::A11y => "a11y",
            Test::Interactive => "interactive",
            Test::Baseline => "baseline",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub test: Test,
    pub mode: Option<Mode>,
    pub duration_s: f64,
    pub warmup_s: f64,
    pub verify: bool,
    /// Focus the remote screen and take the keyboard grab right after start, as a click would
    /// (to check the protocol objects without a person; the run should be short).
    pub grab_at_start: bool,
    /// Light or dark regardless of the desktop's preference (0 follows it, 1 light, 2 dark),
    /// to look at both schemes on one desktop.
    pub scheme: u8,
    /// Write a PNG of the window (rendered by Qt, not the compositor) once it has settled, to
    /// look at the screens in light and dark.
    pub screenshot: Option<String>,
    /// Keys sent to the window once it has settled (Tab, Backtab, arrows, Space), with the
    /// focus recorded after each: the keyboard-only check without a person.
    pub keys: Option<String>,
}

impl Config {
    pub fn from_args(args: &[String]) -> Result<Config, String> {
        let mut cfg = Config {
            test: Test::Interactive,
            mode: None,
            duration_s: 60.0,
            warmup_s: 2.0,
            verify: false,
            grab_at_start: false,
            scheme: 0,
            screenshot: None,
            keys: None,
        };
        let mut mode_set = false;
        let mut it = args.iter().skip(1);
        while let Some(a) = it.next() {
            let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
            match a.as_str() {
                "--test" => {
                    cfg.test = match value("--test")?.as_str() {
                        "surface" => Test::Surface,
                        "tree" => Test::Tree,
                        "a11y" => Test::A11y,
                        "interactive" => Test::Interactive,
                        "baseline" => Test::Baseline,
                        other => return Err(format!("unknown test {other}")),
                    }
                }
                "--mode" => {
                    let v = value("--mode")?;
                    mode_set = true;
                    cfg.mode = if v == "none" {
                        None
                    } else {
                        Some(Mode::parse(&v).ok_or(format!("unknown mode {v}"))?)
                    };
                }
                "--duration" => {
                    cfg.duration_s = value("--duration")?
                        .parse()
                        .map_err(|e| format!("--duration: {e}"))?
                }
                "--warmup" => {
                    cfg.warmup_s = value("--warmup")?
                        .parse()
                        .map_err(|e| format!("--warmup: {e}"))?
                }
                "--verify" => cfg.verify = true,
                "--grab-at-start" => cfg.grab_at_start = true,
                "--screenshot" => cfg.screenshot = Some(value("--screenshot")?),
                "--keys" => cfg.keys = Some(value("--keys")?),
                "--scheme" => {
                    cfg.scheme = match value("--scheme")?.as_str() {
                        "system" => 0,
                        "light" => 1,
                        "dark" => 2,
                        other => return Err(format!("unknown scheme {other}")),
                    }
                }
                // Qt's own arguments (-platform …) pass through.
                _ => {}
            }
        }
        if !mode_set && matches!(cfg.test, Test::Surface | Test::Interactive | Test::A11y) {
            cfg.mode = Some(Mode::Partial);
        }
        if cfg.test == Test::Surface && cfg.mode.is_none() {
            return Err("--test surface needs --mode partial|scroll|full".into());
        }
        Ok(cfg)
    }
}

static FRAMES: OnceLock<Arc<Frames>> = OnceLock::new();
static VERIFY: AtomicBool = AtomicBool::new(false);
static VERIFY_COUNT: AtomicU64 = AtomicU64::new(0);
static VERIFY_FAIL: AtomicU64 = AtomicU64::new(0);

pub fn install_frames(frames: Arc<Frames>, verify: bool) {
    let _ = FRAMES.set(frames);
    VERIFY.store(verify, Ordering::Relaxed);
}

/// Steps of the scripted timelines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    WaitFirstFrame,
    Settle,
    Warmup,
    Measure,
    Drain,
    Expand,
    Scroll,
    Flicks,
    Collapse,
    Running,
    Done,
}

pub struct App {
    pub cfg: Config,
    frames: Arc<Frames>,
    producer: Option<Producer>,
    grab: Option<Grab>,
    grab_engaged: bool,
    surface_focused: bool,
    stage: Stage,
    stage_t: u64,
    cpu_start: Option<CpuSample>,
    cpu_end: Option<CpuSample>,
    window: (u64, u64),
    results: serde_json::Map<String, serde_json::Value>,
    commands: Vec<&'static str>,
    screenshot_taken: bool,
    keys_logged: u64,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Run `f` on the app state if it exists and is not already borrowed (re-entrant callbacks are
/// skipped and reported, never a panic).
pub fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|cell| match cell.try_borrow_mut() {
        Ok(mut guard) => guard.as_mut().map(f),
        Err(_) => {
            emit(
                "error",
                serde_json::json!({"error": "re-entrant call into app state skipped"}),
            );
            None
        }
    })
}

pub fn set_app(app: Option<App>) -> Option<App> {
    APP.with(|cell| std::mem::replace(&mut *cell.borrow_mut(), app))
}

const S: u64 = 1_000_000_000;

impl App {
    pub fn new(cfg: Config, frames: Arc<Frames>) -> App {
        App {
            cfg,
            frames,
            producer: None,
            grab: None,
            grab_engaged: false,
            surface_focused: false,
            stage: Stage::WaitFirstFrame,
            stage_t: now_ns(),
            cpu_start: None,
            cpu_end: None,
            window: (0, 0),
            results: serde_json::Map::new(),
            commands: Vec::new(),
            screenshot_taken: false,
            keys_logged: 0,
        }
    }

    fn goto(&mut self, stage: Stage) {
        self.stage = stage;
        self.stage_t = now_ns();
        emit("stage", serde_json::json!({"stage": format!("{stage:?}")}));
    }

    fn since_stage(&self) -> u64 {
        now_ns().saturating_sub(self.stage_t)
    }

    fn start_producer(&mut self) {
        if let (Some(mode), None) = (self.cfg.mode, self.producer.as_ref()) {
            self.producer = Some(Producer::start(
                Arc::clone(&self.frames),
                mode,
                ffi::notify_frame_ready,
            ));
            emit("producer-started", serde_json::json!({"mode": mode.name()}));
        }
    }

    pub fn take_commands(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.commands)
    }

    /// Called every 50 ms by the QML timer.
    pub fn tick(&mut self) {
        if let Some(g) = self.grab.as_mut() {
            g.poll();
        }
        match (self.cfg.test, self.stage) {
            (_, Stage::WaitFirstFrame) => {
                if let Some(first) = metrics().first_frame_ns() {
                    self.record_startup(first);
                    self.goto(Stage::Settle);
                }
            }
            (Test::Surface, Stage::Settle) if self.since_stage() > S => {
                self.start_producer();
                self.goto(Stage::Warmup);
            }
            (Test::Surface, Stage::Warmup)
                if self.since_stage() as f64 > self.cfg.warmup_s * 1e9 =>
            {
                self.cpu_start = Some(cpu_sample());
                self.window.0 = metrics().phase("measure-begin");
                self.goto(Stage::Measure);
            }
            (Test::Surface, Stage::Measure)
                if self.since_stage() as f64 > self.cfg.duration_s * 1e9 =>
            {
                self.cpu_end = Some(cpu_sample());
                self.window.1 = metrics().phase("measure-end");
                if let Some(p) = self.producer.as_mut() {
                    p.stop();
                }
                self.goto(Stage::Drain);
            }
            // Let the frames published just before the end reach the screen before counting.
            (Test::Surface, Stage::Drain) if self.since_stage() > S / 2 => {
                if let Some(cpu_end) = self.cpu_end.take() {
                    self.surface_summary(&cpu_end);
                }
                self.finish();
            }
            (Test::Tree, Stage::Settle) if self.since_stage() > 3 * S / 2 => {
                self.results
                    .insert("rss_kib_after_start".into(), rss_kib().into());
                self.cpu_start = Some(cpu_sample());
                self.commands.push("expandAll");
                self.goto(Stage::Expand);
            }
            (Test::Tree, Stage::Expand) if self.since_stage() > 2 * S => {
                self.results
                    .insert("rss_kib_all_expanded".into(), rss_kib().into());
                self.op_summary("expand_all", "expand-begin", "expand-end");
                self.commands.push("scroll");
                self.goto(Stage::Scroll);
            }
            (Test::Tree, Stage::Scroll) => {
                if let (Some(b), Some(e)) = (
                    metrics().phase_time("scroll-begin"),
                    metrics().phase_time("scroll-end"),
                ) && now_ns() > e + S / 2
                {
                    self.scroll_summary("scroll_steady_5000px_s", b, e);
                    self.commands.push("flicks");
                    self.goto(Stage::Flicks);
                }
            }
            (Test::Tree, Stage::Flicks) => {
                if let (Some(b), Some(e)) = (
                    metrics().phase_time("flicks-begin"),
                    metrics().phase_time("flicks-end"),
                ) && now_ns() > e + S / 2
                {
                    self.scroll_summary("scroll_flicks", b, e);
                    self.commands.push("collapseAll");
                    self.goto(Stage::Collapse);
                }
            }
            (Test::Tree, Stage::Collapse) if self.since_stage() > 2 * S => {
                self.op_summary("collapse_all", "collapse-begin", "collapse-end");
                self.results
                    .insert("rss_kib_after_collapse".into(), rss_kib().into());
                if let Some(a) = self.cpu_start.as_ref() {
                    self.results
                        .insert("cpu_whole_test".into(), cpu_delta(a, &cpu_sample()));
                }
                self.results.insert("test".into(), "tree".into());
                emit(
                    "summary",
                    serde_json::Value::Object(std::mem::take(&mut self.results)),
                );
                self.finish();
            }
            (Test::Baseline, Stage::Settle)
                if self.since_stage() as f64 > self.cfg.warmup_s * 1e9 =>
            {
                self.cpu_start = Some(cpu_sample());
                self.window.0 = metrics().phase("measure-begin");
                self.goto(Stage::Measure);
            }
            (Test::Baseline, Stage::Measure)
                if self.since_stage() as f64 > self.cfg.duration_s * 1e9 =>
            {
                let cpu_end = cpu_sample();
                self.window.1 = metrics().phase("measure-end");
                let (b, e) = self.window;
                self.scroll_summary("baseline_spinner", b, e);
                if let Some(a) = self.cpu_start.as_ref() {
                    self.results.insert("cpu".into(), cpu_delta(a, &cpu_end));
                }
                self.results.insert("test".into(), "baseline".into());
                emit(
                    "summary",
                    serde_json::Value::Object(std::mem::take(&mut self.results)),
                );
                self.finish();
            }
            (Test::A11y | Test::Interactive, Stage::Settle) => {
                self.start_producer();
                if self.cfg.grab_at_start {
                    self.commands.push("focusSurface");
                }
                if self.cfg.screenshot.is_some() {
                    self.commands.push("showcase");
                }
                self.goto(Stage::Running);
            }
            (Test::A11y | Test::Interactive, Stage::Running)
                if !self.screenshot_taken && self.since_stage() > 2 * S =>
            {
                self.screenshot_taken = true;
                if let Some(keys) = self.cfg.keys.as_deref() {
                    let walk = ffi::focus_walk(keys);
                    let steps: serde_json::Value =
                        serde_json::from_str(&walk).unwrap_or(serde_json::Value::Null);
                    emit("focus-walk", serde_json::json!({"steps": steps}));
                }
                if let Some(path) = self.cfg.screenshot.as_deref() {
                    let ok = ffi::grab_window(path);
                    emit("screenshot", serde_json::json!({"path": path, "ok": ok}));
                }
            }
            (Test::A11y | Test::Interactive, Stage::Running)
                if self.cfg.duration_s > 0.0
                    && self.since_stage() as f64 > self.cfg.duration_s * 1e9 =>
            {
                self.finish();
            }
            _ => {}
        }
    }

    fn finish(&mut self) {
        if self.stage != Stage::Done {
            self.goto(Stage::Done);
            ffi::quit_app();
        }
    }

    fn record_startup(&mut self, first: u64) {
        let launch = std::env::var("SPIKE_LAUNCH_NS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok());
        let fields = serde_json::json!({
            "main_to_first_frame_ms": round((first - start_ns()) as f64 / 1e6),
            "launch_to_first_frame_ms": launch.map(|l| round(first.saturating_sub(l) as f64 / 1e6)),
            "rss_kib_at_first_frame": rss_kib(),
            "loadavg": metrics::loadavg(),
            "loaded": metrics::loaded_libraries(),
            "window": ffi::window_info(),
        });
        emit("startup", fields.clone());
        self.results.insert("startup".into(), fields);
    }

    fn surface_summary(&mut self, cpu_end: &CpuSample) {
        let (t0, t1) = self.window;
        let secs = (t1 - t0) as f64 / 1e9;
        let frames = metrics().frames_between(t0, t1);
        let stats = interval_stats(&frames);
        let publishes = metrics().publishes_between(t0, t1);
        let all = metrics().all_frames();
        let mut first_shown: HashMap<u64, u64> = HashMap::new();
        for f in &all {
            if f.seq != 0 {
                first_shown.entry(f.seq).or_insert(f.t_ns);
            }
        }
        let presented_in_window: HashSet<u64> = frames
            .iter()
            .filter(|f| f.seq != 0)
            .map(|f| f.seq)
            .collect();
        let produced = publishes.len();
        let dropped = publishes
            .iter()
            .filter(|(seq, _)| !first_shown.contains_key(seq))
            .count();
        let mut latency: Vec<f64> = publishes
            .iter()
            .filter_map(|(seq, t)| {
                first_shown
                    .get(seq)
                    .map(|s| (s.saturating_sub(*t)) as f64 / 1e6)
            })
            .collect();
        latency.sort_by(f64::total_cmp);
        let repeats = frames.iter().filter(|f| f.seq == 0).count();
        let mode = self.cfg.mode.map_or("none", Mode::name);
        let fps_presented = presented_in_window.len() as f64 / secs;
        let fps_swaps = frames.len() as f64 / secs;
        let dropped_pct = if produced > 0 {
            100.0 * dropped as f64 / produced as f64
        } else {
            f64::NAN
        };
        let pass = match self.cfg.mode {
            Some(Mode::Full) => fps_presented >= 55.0,
            _ => fps_presented >= 59.0 && stats.p99_ms <= 25.0 && dropped_pct <= 1.0,
        };
        let (_, exchange_dropped) = self.frames.counters();
        let damage_px: u64 =
            crate::producer::damage_for(self.cfg.mode.unwrap_or(Mode::Partial), 2).area();
        let summary = serde_json::json!({
            "test": "surface",
            "mode": mode,
            "window_s": round(secs),
            "fps_presented": round(fps_presented),
            "swaps_per_s": round(fps_swaps),
            "interval_ms": {"p50": round(stats.p50_ms), "p99": round(stats.p99_ms), "max": round(stats.max_ms), "mean": round(stats.mean_ms), "count": stats.count},
            "produced": produced,
            "dropped": dropped,
            "dropped_pct": round(dropped_pct),
            "exchange_dropped_total": exchange_dropped,
            "swaps_without_new_frame": repeats,
            "publish_to_swap_ms": {"p50": round(metrics::percentile(&latency, 50.0)), "p99": round(metrics::percentile(&latency, 99.0))},
            "damage_px_per_frame": damage_px,
            "damage_pct": round(100.0 * damage_px as f64 / (frames::WIDTH as f64 * frames::HEIGHT as f64)),
            "cpu": self.cpu_start.as_ref().map(|a| cpu_delta(a, cpu_end)),
            "verify": {"enabled": VERIFY.load(Ordering::Relaxed), "checked": VERIFY_COUNT.load(Ordering::Relaxed), "failed": VERIFY_FAIL.load(Ordering::Relaxed)},
            "pass": pass,
        });
        emit(
            "frame-intervals",
            serde_json::json!({"intervals_ms": stats.intervals_ms.iter().map(|v| round(*v)).collect::<Vec<_>>()}),
        );
        emit("summary", summary);
    }

    /// Expand or collapse everything: how long the GUI thread was blocked, and the longest gap
    /// between presented frames around it (a spinner animates, so any gap is a freeze).
    fn op_summary(&mut self, key: &str, begin: &str, end: &str) {
        let (Some(b), Some(e)) = (metrics().phase_time(begin), metrics().phase_time(end)) else {
            self.results
                .insert(key.into(), serde_json::json!({"error": "phase missing"}));
            return;
        };
        let frames = metrics().frames_between(b.saturating_sub(S / 2), e + 3 * S / 2);
        let stats = interval_stats(&frames);
        self.results.insert(
            key.into(),
            serde_json::json!({
                "call_ms": round((e - b) as f64 / 1e6),
                "max_frame_gap_ms": round(stats.max_ms),
                "frames_in_window": frames.len(),
                "pass_100ms": stats.max_ms <= 100.0,
            }),
        );
    }

    fn scroll_summary(&mut self, key: &str, b: u64, e: u64) {
        let frames = metrics().frames_between(b, e);
        let stats = interval_stats(&frames);
        let secs = (e - b) as f64 / 1e9;
        self.results.insert(
            key.into(),
            serde_json::json!({
                "duration_s": round(secs),
                "fps": round(frames.len() as f64 / secs),
                "interval_ms": {"p50": round(stats.p50_ms), "p99": round(stats.p99_ms), "max": round(stats.max_ms), "count": stats.count},
                "pass_p99_20ms": stats.p99_ms <= 20.0,
                "over_20ms": stats.intervals_ms.iter().filter(|v| **v > 20.0).count(),
            }),
        );
        emit(
            &format!("{key}-intervals"),
            serde_json::json!({"intervals_ms": stats.intervals_ms.iter().map(|v| round(*v)).collect::<Vec<_>>()}),
        );
    }

    // ---- keyboard grab -------------------------------------------------------------------

    fn ensure_grab(&mut self) -> &mut Grab {
        self.grab.get_or_insert_with(|| {
            let h = ffi::native_handles();
            let handles = NativeHandles {
                platform: h.platform,
                wl_display: h.wl_display,
                wl_seat: h.wl_seat,
                wl_surface: h.wl_surface,
                xcb_connection: h.xcb_connection,
                x11_window: h.x11_window,
            };
            let g = Grab::new(&handles);
            emit(
                "grab-init",
                serde_json::json!({"platform": handles.platform, "grab": g.describe()}),
            );
            g
        })
    }

    pub fn surface_clicked(&mut self) {
        let result = self.ensure_grab().engage();
        self.grab_engaged = result.is_ok();
        emit(
            "grab-engage",
            serde_json::json!({"ok": result.is_ok(), "error": result.err()}),
        );
    }

    pub fn surface_focus_changed(&mut self, focused: bool) {
        self.surface_focused = focused;
        emit("surface-focus", serde_json::json!({"focused": focused}));
        if !focused && self.grab_engaged {
            self.release_grab("surface lost focus");
        }
    }

    pub fn window_active_changed(&mut self, active: bool) {
        emit("window-active", serde_json::json!({"active": active}));
        // X11: an active grab would keep the keyboard after the user clicked another window.
        if !active && self.grab_engaged && matches!(self.grab, Some(Grab::X11(_))) {
            self.release_grab("window deactivated (x11)");
        }
    }

    fn release_grab(&mut self, why: &str) {
        if let Some(g) = self.grab.as_mut() {
            let r = g.release();
            emit(
                "grab-release",
                serde_json::json!({"reason": why, "ok": r.is_ok(), "error": r.err()}),
            );
        }
        self.grab_engaged = false;
    }

    /// Qt created or is about to destroy the window's wl_surface: never keep a proxy for a
    /// surface that is going away.
    pub fn native_surface_changed(&mut self, created: bool) {
        if let Some(g) = self.grab.as_mut() {
            let ptr = if created {
                ffi::native_handles().wl_surface
            } else {
                0
            };
            g.surface_changed(ptr);
            self.grab_engaged = false;
        }
    }

    pub fn grab_state(&self) -> (bool, bool, String) {
        let active = self.grab.as_ref().is_some_and(Grab::active);
        let text = match (self.grab_engaged, active) {
            (true, true) => {
                "Keyboard grabbed: system shortcuts go to the session. Right Ctrl releases."
            }
            (true, false) => "Keyboard grab requested; the compositor has not activated it yet.",
            (false, _) => "Keyboard not grabbed. Click the remote screen to grab it.",
        };
        (self.grab_engaged, active, text.into())
    }

    fn on_key(&mut self, info: &KeyInfo) -> bool {
        const XK_CONTROL_R: u32 = 0xffe4;
        if info.kind == 0 && info.native_virtual_key == XK_CONTROL_R && self.grab_engaged {
            self.release_grab("Right Ctrl");
        }
        false
    }

    pub fn shutdown(&mut self) {
        if let Some(mut p) = self.producer.take() {
            p.stop();
        }
        if self.grab_engaged {
            self.release_grab("shutdown");
        }
        self.grab = None;
        emit(
            "shutdown",
            serde_json::json!({"keys_logged": self.keys_logged}),
        );
    }
}

// ---- callbacks from C++ (see ffi.rs) ---------------------------------------------------------

pub fn surface_take_frame(take: &mut FrameTake) {
    take.fresh = false;
    let Some(frames) = FRAMES.get() else { return };
    frames.take(|t| {
        if let Some(t) = t {
            take.fresh = true;
            take.seq = t.seq;
            take.base = t.slot_ptr as usize;
            take.stride = frames::STRIDE;
            take.width = frames::WIDTH;
            take.height = frames::HEIGHT;
            take.rects.clear();
            take.rects
                .extend(t.damage.rects().iter().map(|r| DamageRect {
                    x: r.x,
                    y: r.y,
                    w: r.w,
                    h: r.h,
                }));
            metrics().frame_taken(t.seq);
        }
    });
}

pub fn render_frame_swapped() {
    let (_, first) = metrics().frame_swapped();
    if first {
        metrics().render_tid.store(
            rustix::thread::gettid().as_raw_nonzero().get(),
            Ordering::Relaxed,
        );
        emit("first-frame", serde_json::json!({}));
    }
}

pub fn render_info(backend: &str, device: &str, threaded: bool) {
    emit(
        "render-info",
        serde_json::json!({"rhi_backend": backend, "device": device, "render_thread_separate": threaded}),
    );
}

/// Keys and input-method text are logged only in the tests where a person types on purpose
/// (interactive). The measurement windows take the keyboard focus when they open, and
/// whatever the owner happens to type elsewhere must not end up in a log.
fn logs_input() -> bool {
    with_app(|a| matches!(a.cfg.test, Test::Interactive)).unwrap_or(false)
}

pub fn key_event(info: &KeyInfo) -> bool {
    if !logs_input() {
        return with_app(|app| app.on_key(info)).unwrap_or(false);
    }
    let kind = match info.kind {
        0 => "press",
        1 => "release",
        _ => "shortcut-override",
    };
    emit(
        "key",
        serde_json::json!({
            "kind": kind,
            "qt_key": format!("0x{:x}", info.key),
            "scan_code": info.native_scan_code,
            "keysym": format!("0x{:x}", info.native_virtual_key),
            "native_modifiers": format!("0x{:x}", info.native_modifiers),
            "modifiers": format!("0x{:x}", info.modifiers),
            "text": info.text,
            "auto_repeat": info.auto_repeat,
            "focus": info.focus,
        }),
    );
    with_app(|app| {
        app.keys_logged += 1;
        app.on_key(info)
    })
    .unwrap_or(false)
}

pub fn input_method_event(
    preedit: &str,
    commit: &str,
    replace_from: i32,
    replace_length: i32,
    cursor: &str,
) {
    if !logs_input() {
        return;
    }
    emit(
        "input-method",
        serde_json::json!({
            "preedit": preedit,
            "commit": commit,
            "replace_from": replace_from,
            "replace_length": replace_length,
            "cursor_rect": cursor,
        }),
    );
}

pub fn native_surface_changed(created: bool) {
    emit(
        "native-surface-changed",
        serde_json::json!({"created": created}),
    );
    with_app(|a| a.native_surface_changed(created));
}

/// Render thread, inside `QRhi::endFrame` of the frame that uploaded: compare the GPU texture,
/// read back, with the slot it was uploaded from. Proves only-damage uploads keep it exact.
pub fn verify_upload(data: &[u8], width: u32, height: u32, bgra: bool) {
    let Some(frames) = FRAMES.get() else { return };
    let Some(slot) = frames.consumer_slot_ptr() else {
        return;
    };
    VERIFY_COUNT.fetch_add(1, Ordering::Relaxed);
    let expected_len = (width * height * 4) as usize;
    if width != frames::WIDTH || height != frames::HEIGHT || data.len() < expected_len {
        VERIFY_FAIL.fetch_add(1, Ordering::Relaxed);
        emit(
            "verify",
            serde_json::json!({"ok": false, "error": "size", "len": data.len(), "w": width, "h": height}),
        );
        return;
    }
    // SAFETY: the consumer slot stays valid until the next take, which happens after this frame.
    let slot = unsafe { std::slice::from_raw_parts(slot, frames::SLOT_BYTES) };
    let mut mismatches = 0u64;
    let mut first: Option<(usize, usize)> = None;
    let (got_px, _) = data[..expected_len].as_chunks::<4>();
    let (want_px, _) = slot.as_chunks::<4>();
    for (i, (got, want)) in got_px.iter().zip(want_px).enumerate() {
        let same = if bgra {
            got == want
        } else {
            got[0] == want[2] && got[1] == want[1] && got[2] == want[0] && got[3] == want[3]
        };
        if !same {
            mismatches += 1;
            first.get_or_insert((i % width as usize, i / width as usize));
        }
    }
    if mismatches > 0 {
        VERIFY_FAIL.fetch_add(1, Ordering::Relaxed);
    }
    emit(
        "verify",
        serde_json::json!({"ok": mismatches == 0, "mismatched_pixels": mismatches, "first": first, "readback_bgra": bgra}),
    );
}

pub fn log_from_cpp(event: &str, message: &str) {
    emit(event, serde_json::json!({"message": message}));
}
