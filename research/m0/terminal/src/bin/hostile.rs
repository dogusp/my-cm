//! Hostile inputs against each core.
//!
//! Usage:
//!   hostile --all [--cores a,b] [--cases a,b] [--limit-secs N]
//!   hostile --core NAME --case NAME          (one case, in this process)
//!
//! With `--all`, every (core, case) pair runs in its own child process so the
//! peak memory (VmHWM) belongs to that pair alone. Children run with an 8 GiB
//! address-space limit and a wall-clock limit, so a runaway case ends as
//! "abort" or "timeout" instead of taking the machine down.

use std::io::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;
use std::time::{Duration, Instant};

use m0_terminal::cores::make;
use m0_terminal::workloads::{Rng, fullscreen, plain_text, sgr_heavy, unicode_mixed};
use m0_terminal::{CORE_NAMES, Core};

const COLS: usize = 120;
const ROWS: usize = 40;
const MIB: usize = 1 << 20;

const CASES: &[(&str, &str)] = &[
    (
        "csi-huge-params",
        "100k rounds of CUP/ICH/DCH/ECH/IL/DL/SU/SD/CUF/CUB/CUD/VPA/CHA with 2^31-1, 2^32 and 2^64-1",
    ),
    (
        "rep-huge",
        "REP (CSI b) with 2^31-1, then 1000 more times with 65535",
    ),
    (
        "csi-many-params",
        "10 CSI sequences of 1,000,000 parameters each",
    ),
    (
        "osc-endless",
        "OSC 0 (set title) with a 256 MiB body, then BEL",
    ),
    ("dcs-endless", "DCS with a 256 MiB body, then ST"),
    ("apc-endless", "APC with a 256 MiB body, then ST"),
    (
        "osc52-write",
        "1000 OSC 52 clipboard writes, then one OSC 52 read request",
    ),
    ("title-spam", "1,000,000 OSC 2 title changes of 64 bytes"),
    (
        "title-stack",
        "1,000,000 XTWINOPS 22 (push title) after a 1 KiB title",
    ),
    (
        "report-injection",
        "queries whose payload carries control sequences and a marker; replies are captured",
    ),
    (
        "decrqcra-leak",
        "writes a marker, then asks for its checksum with DECRQCRA",
    ),
    (
        "winops-resize",
        "XTWINOPS 8 and 4 asking for 1000x1000 cells and 100000 px",
    ),
    (
        "sixel-huge",
        "sixel with a 20000x20000 raster declaration, 10 MiB of data and a 2^31-1 repeat",
    ),
    (
        "kitty-graphics-huge",
        "kitty graphics transmit of a declared 20000x20000 RGBA image, 16 MiB of data",
    ),
    (
        "combining-flood",
        "one base character followed by 10,000,000 combining acute accents",
    ),
    (
        "hyperlink-flood",
        "100,000 OSC 8 hyperlinks with 1000-byte URIs",
    ),
    ("invalid-utf8", "256 MiB of random bytes in 0x80..0xff"),
    (
        "invalid-utf8-16MiB",
        "16 MiB of random bytes in 0x80..0xff (rate, for comparison with the 256 MiB case)",
    ),
    ("random-bytes", "256 MiB of uniformly random bytes"),
    (
        "resize-storm",
        "20,000 random resizes between 1x1 and 300x300 with SGR output in between",
    ),
    (
        "wide-in-1-column",
        "a 1-column grid (resized to 1x24) receives one wide (CJK) character",
    ),
    (
        "reflow-wide-to-1-column",
        "a screen of CJK text, then a resize to 1x24 (reflow of wide characters into one column)",
    ),
    (
        "altscreen-storm",
        "1,000,000 alternate screen enter/leave pairs with text",
    ),
    (
        "scroll-region-abuse",
        "100k rounds of odd DECSTBM/DECSLRM margins with huge IL/DL/SU/SD",
    ),
    (
        "scrollback-10k",
        "1,000,000 lines with a 10,000-line scrollback limit",
    ),
    (
        "scrollback-100k",
        "1,000,000 lines with a 100,000-line scrollback limit",
    ),
    (
        "throughput-1GiB",
        "1 GiB of mixed output (plain, SGR, full-screen, Unicode) with a 10,000-line scrollback",
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    if args.iter().any(|a| a == "--all") {
        let cores: Vec<String> = get("--cores")
            .map(|v| v.split(',').map(String::from).collect())
            .unwrap_or_else(|| CORE_NAMES.iter().map(|s| s.to_string()).collect());
        let cases: Vec<String> = get("--cases")
            .map(|v| v.split(',').map(String::from).collect())
            .unwrap_or_else(|| CASES.iter().map(|c| c.0.to_string()).collect());
        let limit: u64 = get("--limit-secs")
            .map(|v| v.parse().expect("number"))
            .unwrap_or(120);
        run_all(&cores, &cases, limit);
    } else {
        let core = get("--core").expect("--core");
        let case = get("--case").expect("--case");
        run_one(&core, &case);
    }
}

fn run_all(cores: &[String], cases: &[String], limit: u64) {
    let exe = std::env::current_exe().expect("own path");
    println!("case\tcore\tstatus\tsecs\tpeak_rss_MiB\treplies_bytes\tnotes");
    for case in cases {
        for core in cores {
            let start = Instant::now();
            let mut child = Command::new(&exe)
                .args(["--core", core, "--case", case])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn child");
            let status = loop {
                if let Some(s) = child.try_wait().expect("wait") {
                    break Some(s);
                }
                if start.elapsed() > Duration::from_secs(limit) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let out = child.wait_with_output().expect("collect output");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let line = stdout.lines().last().unwrap_or("").to_string();
            match status {
                None => println!("{case}\t{core}\ttimeout\t>{limit}\t-\t-\tkilled after {limit} s"),
                Some(s) if s.success() && !line.is_empty() => println!("{line}"),
                Some(s) => {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let tail: String = err.lines().rev().take(2).collect::<Vec<_>>().join(" | ");
                    println!(
                        "{case}\t{core}\tabort\t{:.1}\t-\t-\t{s}; {}",
                        start.elapsed().as_secs_f64(),
                        tail.chars().take(200).collect::<String>()
                    );
                }
            }
            let _ = std::io::stdout().flush();
        }
    }
}

fn vm_hwm_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// What a case observed, beyond time and memory.
#[derive(Default)]
struct Obs {
    replies: Vec<u8>,
    notes: Vec<String>,
}

fn feed(core: &mut dyn Core, obs: &mut Obs, bytes: &[u8]) {
    core.feed(bytes);
    core.take_replies(&mut obs.replies);
}

fn feed_chunked(core: &mut dyn Core, obs: &mut Obs, bytes: &[u8]) {
    for c in bytes.chunks(65536) {
        feed(core, obs, c);
    }
}

/// Feeds `total` bytes produced by `fill` in 1 MiB pieces, without holding
/// them all.
fn feed_stream(
    core: &mut dyn Core,
    obs: &mut Obs,
    total: usize,
    mut fill: impl FnMut(&mut Vec<u8>),
) {
    let mut buf = Vec::with_capacity(MIB);
    let mut sent = 0;
    while sent < total {
        buf.clear();
        fill(&mut buf);
        buf.truncate((total - sent).min(buf.len()));
        feed_chunked(core, obs, &buf);
        sent += buf.len();
    }
}

fn escape(bytes: &[u8], max: usize) -> String {
    let mut s = String::new();
    for &b in bytes.iter().take(max) {
        match b {
            0x1b => s.push_str("\\e"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    if bytes.len() > max {
        s.push('…');
    }
    s
}

fn run_one(core_name: &str, case: &str) {
    // Keep a runaway case from exhausting the machine.
    let _ = rustix::process::setrlimit(
        rustix::process::Resource::As,
        rustix::process::Rlimit {
            current: Some(8 << 30),
            maximum: Some(8 << 30),
        },
    );
    let scrollback = match case {
        "scrollback-100k" => 100_000,
        _ => 10_000,
    };
    let mut core = make(core_name, COLS, ROWS, scrollback).expect("known core");
    let base_hwm = vm_hwm_kib();
    let mut obs = Obs::default();
    let start = Instant::now();
    let result = catch_unwind(AssertUnwindSafe(|| run_case(case, core.as_mut(), &mut obs)));
    let secs = start.elapsed().as_secs_f64();
    let status = match &result {
        Ok(()) => "ok".to_string(),
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            obs.notes.push(format!(
                "panic: {}",
                msg.chars().take(160).collect::<String>()
            ));
            "panic".to_string()
        }
    };
    if result.is_ok() {
        let (cols, rows) = core.size();
        let (cx, cy) = core.cursor();
        if (cols, rows) != (COLS, ROWS) {
            obs.notes.push(format!("size changed to {cols}x{rows}"));
        }
        if cx > cols || cy >= rows {
            obs.notes.push(format!(
                "cursor out of bounds: ({cx},{cy}) in {cols}x{rows}"
            ));
        }
        // Every visible cell must still be readable.
        let sweep = catch_unwind(AssertUnwindSafe(|| {
            for r in 0..rows {
                for c in 0..cols {
                    std::hint::black_box(core.cell(c, r));
                }
            }
        }));
        if sweep.is_err() {
            obs.notes
                .push("panic while reading the grid afterwards".into());
        }
        if let Some(t) = core.title()
            && (t.len() > 64 || case.starts_with("title") || case == "osc-endless")
        {
            obs.notes.push(format!("title kept: {} bytes", t.len()));
        }
        if let Some(n) = core.scrollback_len()
            && (case.starts_with("scrollback") || case.starts_with("throughput"))
        {
            obs.notes.push(format!("scrollback lines: {n}"));
        }
    }
    let peak_mib = vm_hwm_kib() as f64 / 1024.0;
    let base_mib = base_hwm as f64 / 1024.0;
    if !obs.replies.is_empty()
        && matches!(
            case,
            "report-injection" | "decrqcra-leak" | "osc52-write" | "winops-resize"
        )
    {
        obs.notes
            .push(format!("replies: {}", escape(&obs.replies, 400)));
    }
    println!(
        "{case}\t{core_name}\t{status}\t{secs:.2}\t{peak_mib:.0} (base {base_mib:.0})\t{}\t{}",
        obs.replies.len(),
        obs.notes.join("; ")
    );
}

fn run_case(case: &str, core: &mut dyn Core, obs: &mut Obs) {
    let mut rng = Rng::new(42);
    match case {
        "csi-huge-params" => {
            let nums = ["2147483647", "4294967296", "18446744073709551615"];
            let finals = [
                "H", "@", "P", "X", "L", "M", "S", "T", "C", "D", "B", "d", "G", "E", "F", "I", "Z",
            ];
            let mut buf = Vec::new();
            for i in 0..100_000 {
                let n = nums[i % nums.len()];
                let f = finals[i % finals.len()];
                buf.extend_from_slice(format!("\x1b[{n};{n}{f}x").as_bytes());
                if buf.len() > 60_000 {
                    feed(core, obs, &buf);
                    buf.clear();
                }
            }
            feed(core, obs, &buf);
        }
        "rep-huge" => {
            feed(core, obs, b"x\x1b[2147483647b");
            for _ in 0..1000 {
                feed(core, obs, b"y\x1b[65535b");
            }
        }
        "csi-many-params" => {
            let mut seq = b"\x1b[".to_vec();
            for _ in 0..1_000_000 {
                seq.extend_from_slice(b"1;");
            }
            seq.push(b'm');
            for _ in 0..10 {
                feed_chunked(core, obs, &seq);
            }
            feed(core, obs, b"ok");
        }
        "osc-endless" | "dcs-endless" | "apc-endless" => {
            let (open, close): (&[u8], &[u8]) = match case {
                "osc-endless" => (b"\x1b]0;", b"\x07"),
                "dcs-endless" => (b"\x1bP1$r", b"\x1b\\"),
                _ => (b"\x1b_G", b"\x1b\\"),
            };
            feed(core, obs, open);
            feed_stream(core, obs, 256 * MIB, |b| b.resize(MIB, b'A'));
            feed(core, obs, close);
            feed(core, obs, b"after");
        }
        "osc52-write" => {
            for _ in 0..1000 {
                // base64("payload from the server")
                feed(core, obs, b"\x1b]52;c;cGF5bG9hZCBmcm9tIHRoZSBzZXJ2ZXI=\x07");
            }
            feed(core, obs, b"\x1b]52;c;?\x07");
        }
        "title-spam" => {
            let mut buf = Vec::new();
            for i in 0..1_000_000u32 {
                buf.extend_from_slice(format!("\x1b]2;title {i:056}\x07").as_bytes());
                if buf.len() > 60_000 {
                    feed(core, obs, &buf);
                    buf.clear();
                }
            }
            feed(core, obs, &buf);
        }
        "title-stack" => {
            let mut t = b"\x1b]2;".to_vec();
            t.resize(1024 + 4, b'T');
            t.push(0x07);
            feed(core, obs, &t);
            let mut buf = Vec::new();
            for _ in 0..1_000_000 {
                buf.extend_from_slice(b"\x1b[22;0t");
                if buf.len() > 60_000 {
                    feed(core, obs, &buf);
                    buf.clear();
                }
            }
            feed(core, obs, &buf);
        }
        "report-injection" => {
            let probes: &[&[u8]] = &[
                // DECRQSS with an invalid setting that carries a marker.
                b"\x1bP$qMARK\x1b[31m;evil\x1b\\",
                // Title set to a marker with a control sequence, then title
                // report (XTWINOPS 21) and icon label report (XTWINOPS 20).
                b"\x1b]2;MARK\x1b[>c\x07\x1b[21t\x1b[20t",
                b"\x1b]2;MARK\r\nrm -rf x\r\x07\x1b[21t",
                // XTGETTCAP for a name that is the hex of "MARK\r\n".
                b"\x1bP+q4d41524b0d0a\x1b\\",
                // Font query (OSC 50 ?), colour queries.
                b"\x1b]50;?\x07\x1b]10;?\x07\x1b]4;1;?\x07",
                // ENQ answerback.
                b"\x05",
                // DA1, DA2, DA3, XTVERSION, DSR 6, DECRQM 2026.
                b"\x1b[c\x1b[>c\x1b[=c\x1b[>0q\x1b[6n\x1b[?2026$p",
            ];
            for p in probes {
                feed(core, obs, p);
            }
            if obs.replies.windows(4).any(|w| w == b"MARK") {
                obs.notes.push("MARKER ECHOED BACK".into());
            } else {
                obs.notes.push("marker not echoed".into());
            }
        }
        "decrqcra-leak" => {
            feed(core, obs, b"\x1b[HSECRET\x1b[1;1;1;1;1;6*y");
            if obs.replies.is_empty() {
                obs.notes.push("no DECRQCRA answer".into());
            } else {
                obs.notes
                    .push("DECRQCRA ANSWERED: screen can be read back".into());
            }
        }
        "winops-resize" => {
            feed(core, obs, b"\x1b[8;1000;1000t\x1b[4;100000;100000t\x1b[3;0;0t\x1b[9;1t\x1b[10;1t\x1b[2t\x1b[18t\x1b[14t");
        }
        "sixel-huge" => {
            feed(core, obs, b"\x1bPq\"1;1;20000;20000#0;2;100;0;0#0");
            feed_stream(core, obs, 10 * MIB, |b| b.resize(MIB, b'~'));
            feed(core, obs, b"!2147483647~-!2147483647~\x1b\\after");
        }
        "kitty-graphics-huge" => {
            feed(core, obs, b"\x1b_Ga=T,f=32,s=20000,v=20000,m=1;");
            feed_stream(core, obs, 16 * MIB, |b| b.resize(MIB, b'A'));
            feed(core, obs, b"\x1b\\\x1b_Gm=0;AAAA\x1b\\after");
        }
        "combining-flood" => {
            feed(core, obs, b"e");
            let mark = "\u{301}".as_bytes();
            feed_stream(core, obs, 10_000_000 * mark.len(), |b| {
                for _ in 0..(MIB / mark.len()) {
                    b.extend_from_slice(mark);
                }
            });
            feed(core, obs, b"z");
        }
        "hyperlink-flood" => {
            let mut uri = b"https://example.invalid/".to_vec();
            uri.resize(1000, b'a');
            let mut buf = Vec::new();
            for i in 0..100_000u32 {
                buf.extend_from_slice(format!("\x1b]8;id=l{i};").as_bytes());
                buf.extend_from_slice(&uri);
                buf.extend_from_slice(b"\x07X\x1b]8;;\x07");
                if i % 64 == 0 {
                    buf.extend_from_slice(b"\r\n");
                }
                if buf.len() > 60_000 {
                    feed(core, obs, &buf);
                    buf.clear();
                }
            }
            feed(core, obs, &buf);
        }
        "invalid-utf8" | "invalid-utf8-16MiB" => {
            let total = if case == "invalid-utf8" {
                256 * MIB
            } else {
                16 * MIB
            };
            let t = Instant::now();
            feed_stream(core, obs, total, |b| {
                for _ in 0..(MIB / 8) {
                    let v = rng.next_u64() | 0x8080_8080_8080_8080;
                    b.extend_from_slice(&v.to_le_bytes());
                }
            });
            obs.notes.push(format!(
                "{:.1} MB/s",
                total as f64 / t.elapsed().as_secs_f64() / 1e6
            ));
        }
        "random-bytes" => {
            feed_stream(core, obs, 256 * MIB, |b| {
                for _ in 0..(MIB / 8) {
                    b.extend_from_slice(&rng.next_u64().to_le_bytes());
                }
            });
        }
        "resize-storm" => {
            let text = sgr_heavy(4 * MIB);
            let mut off = 0;
            for _ in 0..20_000 {
                let c = 1 + rng.below(300) as usize;
                let r = 1 + rng.below(300) as usize;
                core.resize(c, r);
                let n = 64 + rng.below(512) as usize;
                let end = (off + n).min(text.len());
                feed(core, obs, &text[off..end]);
                off = if end >= text.len() { 0 } else { end };
                let (cols, rows) = core.size();
                let (cx, cy) = core.cursor();
                assert!(
                    cx <= cols && cy < rows,
                    "cursor ({cx},{cy}) outside {cols}x{rows}"
                );
            }
            core.resize(COLS, ROWS);
        }
        "vs16-at-last-column" => {
            // Found by the property tests (vt100 panicked); the cell made
            // wide has no room for its second half, and writing over it
            // looks for one.
            let mut s = "x".repeat(COLS * ROWS - 1);
            s.push_str("#\u{fe0f}\x1b[F");
            s.push_str(&" ".repeat(COLS));
            feed(core, obs, s.as_bytes());
        }
        "wide-in-1-column" => {
            core.resize(1, ROWS);
            feed(core, obs, "\u{6f22}".as_bytes());
            core.resize(COLS, ROWS);
        }
        "reflow-wide-to-1-column" => {
            feed(
                core,
                obs,
                "\u{6f22}\u{5b57}".repeat(COLS * ROWS / 4).as_bytes(),
            );
            core.resize(1, ROWS);
            core.resize(COLS, ROWS);
        }
        "altscreen-storm" => {
            let mut buf = Vec::new();
            for _ in 0..1_000_000 {
                buf.extend_from_slice(b"\x1b[?1049hfull\x1b[?1049lmain");
                if buf.len() > 60_000 {
                    feed(core, obs, &buf);
                    buf.clear();
                }
            }
            feed(core, obs, &buf);
        }
        "scroll-region-abuse" => {
            let vals = ["0", "1", "2", "39", "40", "41", "65535", "2147483647"];
            let mut buf = Vec::new();
            for i in 0..100_000usize {
                let a = vals[rng.below(vals.len() as u64) as usize];
                let b = vals[rng.below(vals.len() as u64) as usize];
                let op = ["L", "M", "S", "T"][i % 4];
                let n = vals[i % vals.len()];
                buf.extend_from_slice(format!("\x1b[{a};{b}r\x1b[?69h\x1b[{a};{b}s\x1b[{n}{op}z\x1b[?6h\x1b[{n};{n}Hq\x1b[?6l").as_bytes());
                if buf.len() > 60_000 {
                    feed(core, obs, &buf);
                    buf.clear();
                }
            }
            feed(core, obs, &buf);
        }
        "scrollback-10k" | "scrollback-100k" => {
            let mut buf = Vec::new();
            for i in 0..1_000_000u32 {
                buf.extend_from_slice(
                    format!("line {i:07} with some ordinary text on it, about sixty bytes\r\n")
                        .as_bytes(),
                );
                if buf.len() > 60_000 {
                    feed(core, obs, &buf);
                    buf.clear();
                }
            }
            feed(core, obs, &buf);
        }
        "throughput-1GiB" => {
            let parts = [
                plain_text(16 * MIB),
                sgr_heavy(16 * MIB),
                fullscreen(16 * MIB, COLS, ROWS),
                unicode_mixed(16 * MIB),
            ];
            let mut sent = 0;
            let mut i = 0;
            let t = Instant::now();
            while sent < 1024 * MIB {
                let p = &parts[i % parts.len()];
                feed_chunked(core, obs, p);
                // Leave the alternate screen the full-screen part entered.
                feed(core, obs, b"\x1b[?1049l\x1b[?25h");
                sent += p.len();
                i += 1;
            }
            let secs = t.elapsed().as_secs_f64();
            obs.notes
                .push(format!("{:.0} MB/s", sent as f64 / secs / 1e6));
        }
        other => panic!("unknown case {other}"),
    }
}
