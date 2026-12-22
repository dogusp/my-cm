//! Replays one fuzzer input through the same driver as the fuzz targets and
//! prints every step to stderr, with the peak resident memory after each, so
//! a crash, hang or memory blow-up can be pinned to the bytes that caused it.
//!
//! Usage: `replay --core <name> <input-file>`, or
//! `replay --core <name> --raw <cols>x<rows> <bytes-file>` to feed a file's
//! bytes as they are, in one piece, to a core of that size.

use std::io::Write;

fn peak_rss_mib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .map_or(0, |kib| kib / 1024)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let [_, flag, core, raw, size, path] = args.as_slice()
        && flag == "--core"
        && raw == "--raw"
    {
        let (cols, rows) = size
            .split_once('x')
            .and_then(|(c, r)| Some((c.parse().ok()?, r.parse().ok()?)))
            .expect("size as <cols>x<rows>");
        let data = std::fs::read(path).expect("read the input");
        let mut c = m0_terminal::cores::make(core, cols, rows, 200).expect("known core");
        c.feed(&data);
        for r in 0..rows {
            eprintln!("{:?}", c.row_text(r));
        }
        eprintln!("cursor {:?}", c.cursor());
        return;
    }
    let (core, path) = match args.as_slice() {
        [_, flag, core, path] if flag == "--core" => (core.clone(), path.clone()),
        _ => {
            eprintln!("usage: replay --core <name> <input-file>");
            std::process::exit(2);
        }
    };
    let data = std::fs::read(&path).unwrap_or_else(|e| {
        eprintln!("cannot read {path}: {e}");
        std::process::exit(2);
    });
    let mut err = std::io::stderr().lock();
    let mut last = std::time::Instant::now();
    m0_terminal::fuzzing::drive_traced(&core, &data, &mut |step| {
        let _ = writeln!(
            err,
            "[{:>4} MiB, +{:.3}s] {}",
            peak_rss_mib(),
            last.elapsed().as_secs_f64(),
            match step {
                m0_terminal::fuzzing::Step::Start { cols, rows } => format!("start {cols}x{rows}"),
                m0_terminal::fuzzing::Step::Resized { cols, rows } =>
                    format!("resize {cols}x{rows}"),
                m0_terminal::fuzzing::Step::Fed { offset, bytes } => {
                    format!("feed @{offset} {:?}", String::from_utf8_lossy(bytes))
                }
            }
        );
        last = std::time::Instant::now();
    });
    let _ = writeln!(err, "[{:>4} MiB] done", peak_rss_mib());
}
