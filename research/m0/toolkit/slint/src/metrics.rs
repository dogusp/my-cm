// SPDX-License-Identifier: GPL-3.0-or-later
//! Clocks, CPU time, memory and statistics, plus the JSON-lines output.

use std::io::Write;

use rustix::thread::{ClockId, clock_nanosleep_absolute};
use rustix::time::{Timespec, clock_gettime};

fn ts_ns(ts: Timespec) -> u64 {
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// CLOCK_MONOTONIC in nanoseconds.
pub fn mono_ns() -> u64 {
    ts_ns(clock_gettime(rustix::time::ClockId::Monotonic))
}

/// CLOCK_BOOTTIME in nanoseconds (the clock /proc/<pid>/stat start times count in).
pub fn boottime_ns() -> u64 {
    ts_ns(clock_gettime(rustix::time::ClockId::Boottime))
}

pub fn sleep_until_mono_ns(deadline: u64) {
    let ts = Timespec {
        tv_sec: (deadline / 1_000_000_000) as i64,
        tv_nsec: (deadline % 1_000_000_000) as i64,
    };
    loop {
        match clock_nanosleep_absolute(ClockId::Monotonic, &ts) {
            Ok(()) => return,
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Cpu {
    pub user_us: u64,
    pub sys_us: u64,
}

impl Cpu {
    pub fn total(&self) -> u64 {
        self.user_us + self.sys_us
    }

    pub fn since(&self, earlier: &Cpu) -> Cpu {
        Cpu {
            user_us: self.user_us - earlier.user_us,
            sys_us: self.sys_us - earlier.sys_us,
        }
    }
}

fn rusage(who: libc::c_int) -> Cpu {
    // SAFETY: getrusage writes into the struct we pass.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(who, &mut ru) };
    if rc != 0 {
        return Cpu::default();
    }
    let us = |tv: libc::timeval| tv.tv_sec as u64 * 1_000_000 + tv.tv_usec as u64;
    Cpu {
        user_us: us(ru.ru_utime),
        sys_us: us(ru.ru_stime),
    }
}

/// CPU time of the whole process.
pub fn process_cpu_us() -> Cpu {
    rusage(libc::RUSAGE_SELF)
}

/// CPU time of the calling thread.
pub fn thread_cpu_us() -> Cpu {
    rusage(libc::RUSAGE_THREAD)
}

/// Resident set size in KiB, from /proc/self/status.
pub fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

/// Process start time (CLOCK_BOOTTIME ns), from field 22 of /proc/self/stat (clock ticks).
pub fn process_start_boottime_ns() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // The command name may contain spaces; fields after the closing parenthesis are plain.
    let after = &stat[stat.rfind(')')? + 2..];
    let start_ticks: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 {
        return None;
    }
    Some(start_ticks * 1_000_000_000 / hz as u64)
}

/// Percentile (nearest rank) of a sorted slice.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil().max(1.0) as usize;
    sorted[rank.min(sorted.len()) - 1]
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct IntervalStats {
    pub count: usize,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub over_20ms: usize,
    pub over_25ms: usize,
    pub over_34ms: usize,
}

/// Statistics of the intervals between consecutive timestamps (ns).
pub fn interval_stats(times_ns: &[u64]) -> IntervalStats {
    let mut iv: Vec<f64> = times_ns
        .windows(2)
        .map(|w| (w[1] - w[0]) as f64 / 1e6)
        .collect();
    stats_of(&mut iv)
}

pub fn stats_of(iv: &mut [f64]) -> IntervalStats {
    iv.sort_by(|a, b| a.total_cmp(b));
    let count = iv.len();
    let mean = if count == 0 {
        f64::NAN
    } else {
        iv.iter().sum::<f64>() / count as f64
    };
    IntervalStats {
        count,
        mean_ms: mean,
        p50_ms: percentile(iv, 50.0),
        p90_ms: percentile(iv, 90.0),
        p99_ms: percentile(iv, 99.0),
        max_ms: iv.last().copied().unwrap_or(f64::NAN),
        over_20ms: iv.iter().filter(|&&v| v > 20.0).count(),
        over_25ms: iv.iter().filter(|&&v| v > 25.0).count(),
        over_34ms: iv.iter().filter(|&&v| v > 34.0).count(),
    }
}

/// Writes one JSON object as a line on stdout.
pub fn emit(value: &serde_json::Value) {
    let mut out = std::io::stdout().lock();
    let _ = serde_json::to_writer(&mut out, value);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&v, 50.0), 50.0);
        assert_eq!(percentile(&v, 99.0), 99.0);
        assert_eq!(percentile(&v, 100.0), 100.0);
        let s = interval_stats(&[0, 16_000_000, 33_000_000, 60_000_000]);
        assert_eq!(s.count, 3);
        assert_eq!(s.over_25ms, 1);
    }

    #[test]
    fn start_time_is_in_the_past() {
        let start = process_start_boottime_ns().unwrap();
        assert!(start <= boottime_ns());
    }
}
