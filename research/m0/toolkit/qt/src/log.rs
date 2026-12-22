//! Measurements and events as JSON lines on stdout (SPEC "Measuring").

use std::io::Write;
use std::sync::OnceLock;

use rustix::time::{ClockId, clock_gettime};

static START_NS: OnceLock<u64> = OnceLock::new();

/// CLOCK_MONOTONIC in nanoseconds.
pub fn now_ns() -> u64 {
    let ts = clock_gettime(ClockId::Monotonic);
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Record the start of `main`; every line carries milliseconds since then.
pub fn mark_start() -> u64 {
    *START_NS.get_or_init(now_ns)
}

pub fn start_ns() -> u64 {
    *START_NS.get_or_init(now_ns)
}

/// Write one JSON line: `{"event": name, "t_ms": ..., ...fields}`.
pub fn emit(name: &str, fields: serde_json::Value) {
    let t_ms = (now_ns().saturating_sub(start_ns())) as f64 / 1e6;
    let mut obj = serde_json::Map::new();
    if let serde_json::Value::Object(map) = fields {
        obj.extend(map);
    } else if !fields.is_null() {
        obj.insert("value".into(), fields);
    }
    // The line's own keys win; a field with the same name is kept under another key.
    for key in ["event", "t_ms"] {
        if let Some(v) = obj.remove(key) {
            obj.insert(format!("field_{key}"), v);
        }
    }
    obj.insert("event".into(), name.into());
    obj.insert(
        "t_ms".into(),
        serde_json::json!((t_ms * 1000.0).round() / 1000.0),
    );
    let line = serde_json::Value::Object(obj).to_string();
    let mut out = std::io::stdout().lock();
    // A closed stdout (the reader went away) must not crash the measurement.
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}
