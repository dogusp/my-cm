//! Runs esctest2 inside a pseudo-terminal whose master side is one candidate
//! core, and summarises the results per test group.
//!
//! Usage:
//!   esctest --core NAME --esctest DIR --out DIR [--include REGEX]
//!           [--assist-cpr] [--timeout SECONDS] [--max-minutes N] [--jobs N]
//!
//! Each test runs in its own esctest process against a fresh core;
//! `--max-minutes` limits one test, `--jobs` the parallel workers.
//!
//! DIR is the `esctest` folder of an esctest2 checkout (the one holding
//! `esctest.py`). The raw esctest log goes to `OUT/raw/esctest-NAME.log`, the
//! summary to `OUT/esctest-NAME.txt` and `OUT/esctest-NAME.tsv`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use m0_terminal::cores;
use m0_terminal::intercept::Interceptor;
use m0_terminal::pty::Pty;

const COLS: u16 = 80;

const ROWS: u16 = 25;

struct Args {
    core: String,
    esctest: PathBuf,
    out: PathBuf,
    include: String,
    assist_cpr: bool,
    timeout: String,
    max_minutes: u64,
    jobs: usize,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        core: String::new(),
        esctest: PathBuf::new(),
        out: PathBuf::from("results"),
        include: ".*".into(),
        assist_cpr: false,
        timeout: "1".into(),
        max_minutes: 5,
        jobs: 8,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().ok_or_else(|| format!("{k} needs a value"));
        match k.as_str() {
            "--core" => a.core = v()?,
            "--esctest" => a.esctest = v()?.into(),
            "--out" => a.out = v()?.into(),
            "--include" => a.include = v()?,
            "--assist-cpr" => a.assist_cpr = true,
            "--timeout" => a.timeout = v()?,
            "--jobs" => a.jobs = v()?.parse().map_err(|e| format!("{e}"))?,
            "--max-minutes" => a.max_minutes = v()?.parse().map_err(|e| format!("{e}"))?,
            _ => return Err(format!("unknown argument {k}")),
        }
    }
    if a.core.is_empty() || a.esctest.as_os_str().is_empty() {
        return Err("--core and --esctest are required".into());
    }
    Ok(a)
}

#[derive(Default, Clone, Copy)]
struct Counts {
    pass: u32,
    fail: u32,
    /// Fails, and xterm is known to fail it too (esctest's `knownBug`).
    known_bug: u32,
    /// Passes although esctest lists it as a known xterm bug.
    pass_xterm_bug: u32,
    skipped: u32,
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("esctest: {e}");
            std::process::exit(2);
        }
    };
    let Some(core) = cores::make(&args.core, COLS as usize, ROWS as usize, 1000) else {
        eprintln!("esctest: unknown core {}", args.core);
        std::process::exit(2);
    };
    let raw = args.out.join("raw");
    std::fs::create_dir_all(&raw).expect("create results/raw");
    let raw = std::fs::canonicalize(&raw).expect("canonical raw dir");
    let script = std::fs::canonicalize(args.esctest.join("esctest.py")).expect("esctest.py exists");
    let core_name = core.name();
    let tag = if args.assist_cpr {
        format!("{}-cpr-assisted", args.core)
    } else {
        args.core.clone()
    };
    drop(core);

    // 1. The test list: esctest logs every non-matching method at -v 3.
    let list_log = raw.join(format!("esctest-{tag}-list.log"));
    let listing = run_one(&args, &script, &raw, "^$", &list_log, "3");
    let mut tests: Vec<String> = Vec::new();
    for line in std::fs::read_to_string(&list_log)
        .unwrap_or_default()
        .lines()
    {
        if let Some(name) = line.strip_prefix("Skipping test ")
            && name.contains(".test_")
            && !tests.iter().any(|t| t == name)
            && regex_lite_match(&args.include, name)
        {
            tests.push(name.to_string());
        }
    }
    eprintln!(
        "esctest: {} tests (listing exit {:?})",
        tests.len(),
        listing.status
    );

    // 2. Every test in its own esctest process against a fresh core, so a
    //    core's leftover state (for example a missing DECSTR) cannot fail the
    //    tests after it. Workers run in parallel.
    let start = Instant::now();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: std::sync::Mutex<Vec<(usize, String, RunStats)>> = Default::default();
    std::thread::scope(|scope| {
        for w in 0..args.jobs {
            let (tests, next, results, args, script, raw, tag) =
                (&tests, &next, &results, &args, &script, &raw, &tag);
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(test) = tests.get(i) else { break };
                    let log_path = raw.join(format!("esctest-{tag}-w{w}.log"));
                    let _ = std::fs::remove_file(&log_path);
                    let include = format!("^{}$", test.replace('.', "\\."));
                    let stats = run_one(args, script, raw, &include, &log_path, "2");
                    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
                    results.lock().expect("poisoned").push((i, log, stats));
                }
            });
        }
    });
    let elapsed = start.elapsed();
    let mut results = results.into_inner().expect("poisoned");
    results.sort_by_key(|r| r.0);
    let mut log = String::new();
    let mut answered = [0u64; 4];
    let mut bytes_in = 0u64;
    let mut abnormal = Vec::new();
    for (i, l, st) in &results {
        log.push_str(l);
        for k in 0..4 {
            answered[k] += st.answered[k];
        }
        bytes_in += st.bytes_in;
        if st.status != Some(0) || st.timed_out {
            abnormal.push(format!(
                "{}: exit {:?}, timed out {}",
                tests[*i], st.status, st.timed_out
            ));
        }
    }
    let logfile = raw.join(format!("esctest-{tag}.log"));
    std::fs::write(&logfile, &log).expect("write combined log");
    for w in 0..args.jobs {
        let _ = std::fs::remove_file(raw.join(format!("esctest-{tag}-w{w}.log")));
    }
    let status = if abnormal.is_empty() {
        "all esctest processes exited 0".to_string()
    } else {
        abnormal.join("; ")
    };
    let timed_out = results.iter().any(|r| r.2.timed_out);
    let interceptor_answered = answered;
    let (groups, failures, harness_errors) = summarise(&log);

    let mut total = Counts::default();
    let mut tsv =
        String::from("group\tpass\tfail\tknown_xterm_bug_fail\tpass_despite_xterm_bug\tskipped\n");
    for (g, c) in &groups {
        let _ = writeln!(
            tsv,
            "{g}\t{}\t{}\t{}\t{}\t{}",
            c.pass, c.fail, c.known_bug, c.pass_xterm_bug, c.skipped
        );
        total.pass += c.pass;
        total.fail += c.fail;
        total.known_bug += c.known_bug;
        total.pass_xterm_bug += c.pass_xterm_bug;
        total.skipped += c.skipped;
    }
    let _ = writeln!(
        tsv,
        "TOTAL\t{}\t{}\t{}\t{}\t{}",
        total.pass, total.fail, total.known_bug, total.pass_xterm_bug, total.skipped
    );
    let mut txt = String::new();
    let _ = writeln!(txt, "core: {} ({core_name})", args.core);
    let _ = writeln!(txt, "assist_cpr: {}", args.assist_cpr);
    let _ = writeln!(txt, "include: {}", args.include);
    let _ = writeln!(
        txt,
        "tests run: {}; jobs: {}; esctest exits: {status}; any per-test timeout: {timed_out}",
        tests.len(),
        args.jobs
    );
    let _ = writeln!(
        txt,
        "wall time: {:.1} s; bytes from esctest: {bytes_in}",
        elapsed.as_secs_f64()
    );
    let _ = writeln!(
        txt,
        "oracle answers: DECRQCRA {}, XTREPORTSGR {}, XTWINOPS-18 {}, CPR {}",
        interceptor_answered[0],
        interceptor_answered[1],
        interceptor_answered[2],
        interceptor_answered[3]
    );
    let _ = writeln!(
        txt,
        "total: pass {} fail {} known-xterm-bug-fail {} pass-despite-xterm-bug {} skipped {}",
        total.pass, total.fail, total.known_bug, total.pass_xterm_bug, total.skipped
    );
    if !harness_errors.is_empty() {
        let _ = writeln!(
            txt,
            "\nesctest-level errors:\n{}",
            harness_errors.join("\n")
        );
    }
    let _ = writeln!(txt, "\nfailing tests:");
    for f in &failures {
        let _ = writeln!(txt, "  {f}");
    }
    std::fs::write(args.out.join(format!("esctest-{tag}.tsv")), &tsv).expect("write tsv");
    std::fs::write(args.out.join(format!("esctest-{tag}.txt")), &txt).expect("write txt");
    print!("{txt}");
}

/// Reads esctest's log: per group counts, failing test names (with the
/// assertion's last line), and errors outside any test.
fn summarise(log: &str) -> (BTreeMap<String, Counts>, Vec<String>, Vec<String>) {
    let mut groups: BTreeMap<String, Counts> = BTreeMap::new();
    let mut failures = Vec::new();
    let mut errors = Vec::new();
    let mut current: Option<String> = None;
    let mut failing: Option<(String, String)> = None;
    let flush = |failing: &mut Option<(String, String)>,
                 groups: &mut BTreeMap<String, Counts>,
                 failures: &mut Vec<String>| {
        if let Some((name, why)) = failing.take() {
            let g = groups.entry(group(&name)).or_default();
            if why.contains("Should have failed") {
                g.pass_xterm_bug += 1;
            } else {
                g.fail += 1;
                failures.push(format!("{name}: {why}"));
            }
        }
    };
    for line in log.lines() {
        if let Some(name) = line.strip_prefix("Run test: ") {
            flush(&mut failing, &mut groups, &mut failures);
            current = Some(name.trim().to_string());
            continue;
        }
        if let Some((name, why)) = failing.as_mut() {
            let _ = name;
            let t = line.trim();
            if !t.is_empty() && !t.starts_with("File ") && !t.starts_with("Traceback") {
                *why = t.chars().take(160).collect();
            }
            if line.trim().is_empty() {
                flush(&mut failing, &mut groups, &mut failures);
            }
            continue;
        }
        let Some(name) = current.as_ref() else {
            if line.starts_with("Failed with traceback")
                || line.starts_with("Failed to create test class")
                || line.starts_with("RunTests failed")
            {
                errors.push(line.to_string());
            }
            continue;
        };
        if line == "Passed." {
            groups.entry(group(name)).or_default().pass += 1;
            current = None;
        } else if line.starts_with("Fails as expected") {
            groups.entry(group(name)).or_default().known_bug += 1;
            current = None;
        } else if line.starts_with("Skipped because") {
            groups.entry(group(name)).or_default().skipped += 1;
            current = None;
        } else if line.starts_with("*** TEST ") && line.ends_with("FAILED:") {
            failing = Some((name.clone(), String::new()));
            current = None;
        }
    }
    flush(&mut failing, &mut groups, &mut failures);
    (groups, failures, errors)
}

fn group(test: &str) -> String {
    test.split('.').next().unwrap_or(test).to_string()
}

struct RunStats {
    status: Option<i32>,
    timed_out: bool,
    bytes_in: u64,
    answered: [u64; 4],
}

/// Runs esctest once, with `include`, against a fresh core in a fresh pty.
fn run_one(
    args: &Args,
    script: &std::path::Path,
    cwd: &std::path::Path,
    include: &str,
    logfile: &std::path::Path,
    verbosity: &str,
) -> RunStats {
    let mut core = cores::make(&args.core, COLS as usize, ROWS as usize, 1000).expect("known core");
    let mut cmd = Command::new("/usr/bin/python3");
    // -E ignores PYTHON* variables, -s the user site; the script's own folder
    // stays on sys.path because esctest imports its modules from there.
    cmd.arg("-E")
        .arg("-s")
        .arg(script)
        .arg("--expected-terminal=xterm")
        // A current xterm: plain checksums (>= 334: a blank reads as a space),
        // the extended reverse-wrap mode (>= 383), no margin quirks.
        .arg("--xterm-checksum=334")
        .arg("--xterm-reverse-wrap=383")
        .arg("--xterm-margin-opts=0")
        .arg("--max-vt-level=5")
        .arg(format!("--timeout={}", args.timeout))
        .arg(format!("--include={include}"))
        .arg(format!("--logfile={}", logfile.display()))
        .arg(format!("--v={verbosity}"))
        .arg("--no-print-logs")
        .env_clear()
        .env("TERM", "xterm")
        .env("LANG", "C.UTF-8")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(cwd);
    let mut pty = Pty::spawn(cmd, COLS, ROWS).expect("spawn esctest in a pty");
    let mut interceptor = Interceptor::default();
    interceptor.assist_cpr = args.assist_cpr;
    let start = Instant::now();
    let limit = Duration::from_secs(args.max_minutes * 60);
    let mut buf = vec![0u8; 65536];
    let mut replies = Vec::new();
    let mut bytes_in: u64 = 0;
    let mut timed_out = false;
    loop {
        if start.elapsed() > limit {
            timed_out = true;
            let _ = pty.child.kill();
            break;
        }
        replies.clear();
        // wezterm-term delivers its replies from a writer thread of its own,
        // so replies are also collected while no input arrives.
        match pty.wait_readable(Duration::from_millis(1)) {
            Ok(true) => {
                let n = pty.read(&mut buf).expect("read pty master");
                if n == 0 {
                    break;
                }
                bytes_in += n as u64;
                interceptor.process(core.as_mut(), &buf[..n], &mut replies);
            }
            Ok(false) => {
                core.take_replies(&mut replies);
                if replies.is_empty()
                    && let Ok(Some(_)) = pty.child.try_wait()
                {
                    break;
                }
            }
            Err(e) => panic!("poll: {e}"),
        }
        if !replies.is_empty() {
            pty.write_all(&replies).expect("write replies");
        }
    }
    let status = pty.child.wait().expect("wait for esctest");
    RunStats {
        status: status.code(),
        timed_out,
        bytes_in,
        answered: interceptor.answered,
    }
}

/// The subset of regular expressions `--include` needs here: `|`
/// alternatives, each an unanchored substring.
fn regex_lite_match(pattern: &str, name: &str) -> bool {
    pattern == ".*" || pattern.split('|').any(|alt| name.contains(alt))
}
