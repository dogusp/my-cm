//! Bytes per second through each core for each workload, single thread.
//!
//! Usage: throughput [--cores a,b] [--workloads a,b] [--mib N] [--runs N]
//!                   [--cols N] [--rows N] [--chunk BYTES]
//!
//! Every run builds a fresh core (scrollback 10,000 lines) and feeds the
//! workload in pty-read-sized chunks. Generation time is not measured.
//!
//! Speed is computed from the feeding thread's CPU time
//! (CLOCK_THREAD_CPUTIME_ID), which a busy machine disturbs far less than wall
//! time; wall-time speed is printed next to it. Where the kernel allows it
//! (perf_event_paranoid <= 2 for one's own threads), user-space instructions
//! and cycles per byte are counted too: they do not depend on how busy the
//! machine is. wezterm-term's reply writer
//! thread is idle in these workloads (they contain no queries).

use std::time::Instant;

use m0_terminal::CORE_NAMES;
use m0_terminal::cores::{DEFAULT_SCROLLBACK, make};
use m0_terminal::workloads::{WORKLOADS, by_name};

fn main() {
    let mut cores: Vec<String> = CORE_NAMES.iter().map(|s| s.to_string()).collect();
    let mut workloads: Vec<String> = WORKLOADS.iter().map(|s| s.to_string()).collect();
    let (mut mib, mut runs, mut cols, mut rows, mut chunk) =
        (64usize, 5usize, 120usize, 40usize, 65536usize);
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_else(|| panic!("{k} needs a value"));
        match k.as_str() {
            "--cores" => cores = v.split(',').map(String::from).collect(),
            "--workloads" => workloads = v.split(',').map(String::from).collect(),
            "--mib" => mib = v.parse().expect("number"),
            "--runs" => runs = v.parse().expect("number"),
            "--cols" => cols = v.parse().expect("number"),
            "--rows" => rows = v.parse().expect("number"),
            "--chunk" => chunk = v.parse().expect("number"),
            _ => panic!("unknown argument {k}"),
        }
    }
    println!(
        "# {cols}x{rows}, scrollback {DEFAULT_SCROLLBACK}, {mib} MiB per run, {runs} runs, {chunk}-byte chunks; MB/s = 10^6 bytes/s"
    );
    println!(
        "core\tworkload\tmedian_MBps_cpu\tmin_MBps_cpu\tmax_MBps_cpu\tmedian_MBps_wall\tinstructions_per_byte\tcycles_per_byte\truns_MBps_cpu"
    );
    for w in &workloads {
        let data = by_name(w, mib << 20, cols, rows).expect("known workload");
        for c in &cores {
            let mut speeds = Vec::new();
            let mut walls = Vec::new();
            let mut ipb = Vec::new();
            let mut cpb = Vec::new();
            for _ in 0..runs {
                let mut core = make(c, cols, rows, DEFAULT_SCROLLBACK).expect("known core");
                let mut sink = Vec::new();
                let t = Instant::now();
                let c0 = thread_cpu();
                let counters = Counters::start();
                for part in data.chunks(chunk) {
                    core.feed(part);
                    core.take_replies(&mut sink);
                }
                let counted = counters.map(|c| c.stop());
                let cpu = thread_cpu() - c0;
                if let Some((ins, cyc)) = counted {
                    ipb.push(ins as f64 / data.len() as f64);
                    cpb.push(cyc as f64 / data.len() as f64);
                }
                let secs = t.elapsed().as_secs_f64();
                std::hint::black_box(core.cursor());
                speeds.push(data.len() as f64 / cpu / 1e6);
                walls.push(data.len() as f64 / secs / 1e6);
            }
            let mut sorted = speeds.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            walls.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            ipb.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            cpb.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            let med = |v: &Vec<f64>| {
                if v.is_empty() {
                    "-".to_string()
                } else {
                    format!("{:.1}", v[v.len() / 2])
                }
            };
            let runs_s: Vec<String> = speeds.iter().map(|s| format!("{s:.1}")).collect();
            println!(
                "{c}\t{w}\t{:.1}\t{:.1}\t{:.1}\t{:.1}\t{}\t{}\t{}",
                sorted[sorted.len() / 2],
                sorted[0],
                sorted[sorted.len() - 1],
                walls[walls.len() / 2],
                med(&ipb),
                med(&cpb),
                runs_s.join(",")
            );
        }
    }
}

/// CPU time of the calling thread, in seconds.
fn thread_cpu() -> f64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    t.tv_sec as f64 + t.tv_nsec as f64 * 1e-9
}

/// User-space instruction and cycle counters of the calling thread, opened
/// with perf_event_open(2) directly (no perf tool needed).
struct Counters {
    ins: i32,
    cyc: i32,
}

impl Counters {
    fn open(config: u64) -> Option<i32> {
        // struct perf_event_attr, PERF_ATTR_SIZE_VER0 (64 bytes).
        #[repr(C)]
        struct Attr {
            type_: u32,
            size: u32,
            config: u64,
            sample_period: u64,
            sample_type: u64,
            read_format: u64,
            flags: u64,
            wakeup_events: u32,
            bp_type: u32,
            config1: u64,
        }
        let attr = Attr {
            type_: 0, // PERF_TYPE_HARDWARE
            size: 64,
            config,
            sample_period: 0,
            sample_type: 0,
            read_format: 0,
            // disabled (bit 0), exclude_kernel (bit 5), exclude_hv (bit 6)
            flags: 1 | (1 << 5) | (1 << 6),
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
        };
        // SAFETY: the attribute struct outlives the call; the kernel reads
        // `size` bytes of it.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr as *const Attr,
                0,
                -1,
                -1,
                8, /* PERF_FLAG_FD_CLOEXEC */
            )
        };
        if fd < 0 { None } else { Some(fd as i32) }
    }

    fn start() -> Option<Self> {
        let ins = Self::open(1)?; // PERF_COUNT_HW_INSTRUCTIONS
        let Some(cyc) = Self::open(0) else {
            // SAFETY: closing a descriptor this function opened.
            unsafe { libc::close(ins) };
            return None;
        };
        for fd in [ins, cyc] {
            // SAFETY: PERF_EVENT_IOC_RESET / ENABLE on our own descriptors.
            unsafe {
                libc::ioctl(fd, 0x2403, 0);
                libc::ioctl(fd, 0x2400, 0);
            }
        }
        Some(Self { ins, cyc })
    }

    fn stop(self) -> (u64, u64) {
        let read = |fd: i32| {
            let mut v: u64 = 0;
            // SAFETY: PERF_EVENT_IOC_DISABLE, then an 8-byte read into `v`.
            unsafe {
                libc::ioctl(fd, 0x2401, 0);
                libc::read(fd, &mut v as *mut u64 as *mut libc::c_void, 8);
                libc::close(fd);
            }
            v
        };
        (read(self.ins), read(self.cyc))
    }
}
