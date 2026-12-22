//! Frame timing, CPU time and memory, measured the same way for every test.
//!
//! Frame hook: `QQuickWindow::frameSwapped`, emitted on the render thread right after the
//! swap (`QRhi::endFrame` returned), stamped with CLOCK_MONOTONIC.

use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::log::now_ns;

#[derive(Clone, Copy)]
pub struct FrameRecord {
    pub t_ns: u64,
    /// The producer frame shown by this swap, 0 when the remote screen did not change.
    pub seq: u64,
}

pub struct Metrics {
    frames: Mutex<Vec<FrameRecord>>,
    publishes: Mutex<Vec<(u64, u64)>>,
    phases: Mutex<Vec<(String, u64)>>,
    taken_seq: AtomicU64,
    pub main_tid: AtomicI32,
    pub render_tid: AtomicI32,
    pub producer_tid: AtomicI32,
}

static METRICS: OnceLock<Metrics> = OnceLock::new();

pub fn metrics() -> &'static Metrics {
    METRICS.get_or_init(|| Metrics {
        frames: Mutex::new(Vec::with_capacity(20_000)),
        publishes: Mutex::new(Vec::with_capacity(20_000)),
        phases: Mutex::new(Vec::new()),
        taken_seq: AtomicU64::new(0),
        main_tid: AtomicI32::new(0),
        render_tid: AtomicI32::new(0),
        producer_tid: AtomicI32::new(0),
    })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Metrics {
    /// Render thread, during sync: the producer frame the next swap will show.
    pub fn frame_taken(&self, seq: u64) {
        self.taken_seq.store(seq, Ordering::Release);
    }

    /// Render thread, `frameSwapped`. Returns the record and whether it was the first frame.
    pub fn frame_swapped(&self) -> (FrameRecord, bool) {
        let t_ns = now_ns();
        let seq = self.taken_seq.swap(0, Ordering::AcqRel);
        let rec = FrameRecord { t_ns, seq };
        let mut frames = lock(&self.frames);
        frames.push(rec);
        (rec, frames.len() == 1)
    }

    pub fn published(&self, seq: u64, t_ns: u64) {
        lock(&self.publishes).push((seq, t_ns));
    }

    pub fn phase(&self, name: &str) -> u64 {
        let t = now_ns();
        lock(&self.phases).push((name.to_owned(), t));
        t
    }

    pub fn phase_time(&self, name: &str) -> Option<u64> {
        lock(&self.phases)
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, t)| *t)
    }

    pub fn first_frame_ns(&self) -> Option<u64> {
        lock(&self.frames).first().map(|f| f.t_ns)
    }

    pub fn frames_between(&self, from: u64, to: u64) -> Vec<FrameRecord> {
        lock(&self.frames)
            .iter()
            .filter(|f| f.t_ns >= from && f.t_ns <= to)
            .copied()
            .collect()
    }

    pub fn publishes_between(&self, from: u64, to: u64) -> Vec<(u64, u64)> {
        lock(&self.publishes)
            .iter()
            .filter(|p| p.1 >= from && p.1 <= to)
            .copied()
            .collect()
    }

    pub fn all_frames(&self) -> Vec<FrameRecord> {
        lock(&self.frames).clone()
    }
}

/// Nearest-rank percentile of a sorted slice.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

pub struct IntervalStats {
    pub count: usize,
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
    pub intervals_ms: Vec<f64>,
}

pub fn interval_stats(frames: &[FrameRecord]) -> IntervalStats {
    let intervals: Vec<f64> = frames
        .windows(2)
        .map(|w| (w[1].t_ns - w[0].t_ns) as f64 / 1e6)
        .collect();
    let mut sorted = intervals.clone();
    sorted.sort_by(f64::total_cmp);
    let mean = if sorted.is_empty() {
        f64::NAN
    } else {
        sorted.iter().sum::<f64>() / sorted.len() as f64
    };
    IntervalStats {
        count: sorted.len(),
        p50_ms: percentile(&sorted, 50.0),
        p99_ms: percentile(&sorted, 99.0),
        max_ms: sorted.last().copied().unwrap_or(f64::NAN),
        mean_ms: mean,
        intervals_ms: intervals,
    }
}

/// CPU time (user, system) in seconds from a `/proc/.../stat` file, or None.
fn stat_cpu(path: &str) -> Option<(f64, f64)> {
    let text = std::fs::read_to_string(path).ok()?;
    // The command name is in parentheses and may contain spaces; fields follow the last ')'.
    let rest = &text[text.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After the name: state is field 3, utime field 14, stime field 15 (1-based in proc(5)).
    let utime: f64 = fields.get(11)?.parse().ok()?;
    let stime: f64 = fields.get(12)?.parse().ok()?;
    let hz = rustix::param::clock_ticks_per_second() as f64;
    Some((utime / hz, stime / hz))
}

/// Nanoseconds a thread spent running, from `schedstat` (nanosecond resolution).
fn schedstat_ns(tid: i32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/self/task/{tid}/schedstat")).ok()?;
    text.split_whitespace().next()?.parse().ok()
}

#[derive(Clone, Copy, Default)]
pub struct CpuSample {
    pub t_ns: u64,
    /// Whole machine, from /proc/stat: (busy, total) jiffies. Other load skews frame timing,
    /// so every result carries it.
    pub system: Option<(u64, u64)>,
    pub proc_user: f64,
    pub proc_sys: f64,
    pub main: Option<(f64, f64, u64)>,
    pub render: Option<(f64, f64, u64)>,
    pub producer: Option<(f64, f64, u64)>,
}

fn thread_sample(tid: i32) -> Option<(f64, f64, u64)> {
    if tid == 0 {
        return None;
    }
    let (u, s) = stat_cpu(&format!("/proc/self/task/{tid}/stat"))?;
    Some((u, s, schedstat_ns(tid)?))
}

pub fn cpu_sample() -> CpuSample {
    let m = metrics();
    let (proc_user, proc_sys) = stat_cpu("/proc/self/stat").unwrap_or((f64::NAN, f64::NAN));
    CpuSample {
        t_ns: now_ns(),
        system: system_jiffies(),
        proc_user,
        proc_sys,
        main: thread_sample(m.main_tid.load(Ordering::Relaxed)),
        render: thread_sample(m.render_tid.load(Ordering::Relaxed)),
        producer: thread_sample(m.producer_tid.load(Ordering::Relaxed)),
    }
}

fn system_jiffies() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    // user nice system idle iowait irq softirq steal …: idle and iowait are not busy.
    let total: u64 = v.iter().take(8).sum();
    let idle = v.get(3)? + v.get(4).copied().unwrap_or(0);
    Some((total - idle, total))
}

/// What the process has mapped that is not ours to choose: the Qt platform theme plugin and any
/// desktop library (KDE Frameworks, GTK). Read from /proc/self/maps.
pub fn loaded_libraries() -> serde_json::Value {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let mut libs: Vec<&str> = maps
        .lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .filter(|p| p.contains(".so"))
        .collect();
    libs.sort_unstable();
    libs.dedup();
    let name = |p: &&str| p.rsplit('/').next().unwrap_or(p).to_owned();
    serde_json::json!({
        "shared_objects": libs.len(),
        "platform_theme": libs.iter().filter(|p| p.contains("/platformthemes/")).map(name).collect::<Vec<_>>(),
        "kf6": libs.iter().filter(|p| p.contains("libKF6")).count(),
        "gtk": libs.iter().filter(|p| p.contains("libgtk")).count(),
        "image_format_plugins": libs.iter().filter(|p| p.contains("/imageformats/")).count(),
    })
}

/// The 1, 5 and 15 minute load averages.
pub fn loadavg() -> Option<[f64; 3]> {
    let text = std::fs::read_to_string("/proc/loadavg").ok()?;
    let mut it = text.split_whitespace().map(|x| x.parse::<f64>().ok());
    Some([it.next()??, it.next()??, it.next()??])
}

fn thread_delta(
    a: Option<(f64, f64, u64)>,
    b: Option<(f64, f64, u64)>,
    secs: f64,
) -> serde_json::Value {
    match (a, b) {
        (Some(a), Some(b)) => serde_json::json!({
            "user_s_per_s": round((b.0 - a.0) / secs),
            "sys_s_per_s": round((b.1 - a.1) / secs),
            "run_ms_per_s": round((b.2 - a.2) as f64 / 1e6 / secs),
        }),
        _ => serde_json::Value::Null,
    }
}

pub fn cpu_delta(a: &CpuSample, b: &CpuSample) -> serde_json::Value {
    let secs = (b.t_ns - a.t_ns) as f64 / 1e9;
    serde_json::json!({
        "window_s": round(secs),
        "process_user_s_per_s": round((b.proc_user - a.proc_user) / secs),
        "process_sys_s_per_s": round((b.proc_sys - a.proc_sys) / secs),
        "process_total_s_per_s": round((b.proc_user + b.proc_sys - a.proc_user - a.proc_sys) / secs),
        "main_thread": thread_delta(a.main, b.main, secs),
        "render_thread": thread_delta(a.render, b.render, secs),
        "producer_thread": thread_delta(a.producer, b.producer, secs),
        "machine_busy_pct": match (a.system, b.system) {
            (Some(a), Some(b)) if b.1 > a.1 => serde_json::json!(round(100.0 * (b.0 - a.0) as f64 / (b.1 - a.1) as f64)),
            _ => serde_json::Value::Null,
        },
        "loadavg_end": loadavg(),
    })
}

/// Resident set size in KiB.
pub fn rss_kib() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = text.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

pub fn round(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}
