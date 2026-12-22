//! Drives vttest's menus inside a pty whose master side is one candidate
//! core, and saves the core's screen at every "Push <RETURN>" pause.
//!
//! Usage: vttest --core NAME --vttest PATH/TO/vttest --out DIR [--menus 1,2,8]
//!
//! vttest runs with geometry 24x80.80 (no 132-column switching: my-cm does
//! not let the remote side resize the window) and LANG=C. Each pause is saved
//! as `DIR/vttest/CORE/menuM-NN.txt`: the 24 text rows, then the same rows
//! with one letter per cell for its rendition (b bold, u underline, r
//! inverse, k blink, . none; the first that applies).

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use m0_terminal::Core;
use m0_terminal::cores::make;
use m0_terminal::pty::Pty;

const COLS: u16 = 80;
const ROWS: u16 = 24;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let core_name = get("--core").expect("--core");
    let vttest = PathBuf::from(get("--vttest").expect("--vttest"));
    let out = PathBuf::from(get("--out").unwrap_or_else(|| "results".into()));
    let menus: Vec<String> = get("--menus")
        .unwrap_or_else(|| "1,2,8".into())
        .split(',')
        .map(String::from)
        .collect();
    let dir = out.join("vttest").join(&core_name);
    std::fs::create_dir_all(&dir).expect("create output dir");

    let mut core = make(&core_name, COLS as usize, ROWS as usize, 0).expect("known core");
    let mut cmd = Command::new(std::fs::canonicalize(&vttest).expect("vttest binary"));
    cmd.arg("24x80.80")
        .env_clear()
        .env("TERM", "xterm")
        .env("LANG", "C")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&dir);
    let mut pty = Pty::spawn(cmd, COLS, ROWS).expect("spawn vttest");
    let mut session = Session {
        pty: &mut pty,
        core: core.as_mut(),
        since_input: Vec::new(),
    };

    let mut summary = String::new();
    session.wait_idle(Duration::from_secs(10));
    for m in &menus {
        if !session.saw("Enter choice number") {
            session.wait_idle(Duration::from_secs(10));
        }
        assert!(
            session.saw("Enter choice number"),
            "main menu not shown before menu {m}; vttest sent: {:?}",
            String::from_utf8_lossy(&session.since_input)
        );
        session.send(format!("{m}\r").as_bytes());
        let mut n = 0;
        loop {
            session.wait_idle(Duration::from_secs(10));
            if session.saw("Push <RETURN>") {
                n += 1;
                let path = dir.join(format!("menu{m}-{n:02}.txt"));
                std::fs::write(&path, snapshot(session.core)).expect("write snapshot");
                session.send(b"\r");
            } else if session.saw("Enter choice number") {
                break;
            } else {
                let _ = writeln!(
                    summary,
                    "menu {m}: stopped after {n} screens: no prompt seen"
                );
                break;
            }
        }
        let _ = writeln!(summary, "menu {m}: {n} screens");
    }
    session.send(b"0\r");
    session.wait_idle(Duration::from_secs(2));
    let _ = pty.child.kill();
    let _ = pty.child.wait();
    std::fs::write(dir.join("summary.txt"), &summary).expect("write summary");
    print!("{core_name}: {summary}");
}

struct Session<'a> {
    pty: &'a mut Pty,
    core: &'a mut dyn Core,
    since_input: Vec<u8>,
}

impl Session<'_> {
    fn send(&mut self, bytes: &[u8]) {
        self.since_input.clear();
        self.pty.write_all(bytes).expect("write to vttest");
    }

    fn saw(&self, text: &str) -> bool {
        self.since_input
            .windows(text.len())
            .any(|w| w == text.as_bytes())
    }

    /// Reads until vttest has been quiet for 300 ms (or `limit` passes),
    /// feeding the core and writing its replies back.
    fn wait_idle(&mut self, limit: Duration) {
        let start = Instant::now();
        let mut last = Instant::now();
        let mut buf = vec![0u8; 65536];
        let mut replies = Vec::new();
        while start.elapsed() < limit {
            replies.clear();
            if self
                .pty
                .wait_readable(Duration::from_millis(5))
                .expect("poll")
            {
                let n = self.pty.read(&mut buf).expect("read");
                if n == 0 {
                    return;
                }
                self.core.feed(&buf[..n]);
                self.since_input.extend_from_slice(&buf[..n]);
                last = Instant::now();
            }
            self.core.take_replies(&mut replies);
            if !replies.is_empty() {
                self.pty.write_all(&replies).expect("write replies");
                last = Instant::now();
            }
            if last.elapsed() > Duration::from_millis(300) {
                return;
            }
        }
    }
}

fn snapshot(core: &dyn Core) -> String {
    let (cols, rows) = core.size();
    let mut s = String::new();
    for r in 0..rows {
        let _ = writeln!(s, "{}", core.row_text(r).trim_end());
    }
    let _ = writeln!(s, "--- rendition");
    for r in 0..rows {
        let mut line = String::new();
        for c in 0..cols {
            let cell = core.cell(c, r);
            if cell.width == 0 {
                continue;
            }
            let a = &cell.attrs;
            line.push(if a.bold {
                'b'
            } else if a.underline != m0_terminal::Underline::None {
                'u'
            } else if a.inverse {
                'r'
            } else if a.blink {
                'k'
            } else {
                '.'
            });
        }
        let _ = writeln!(s, "{}", line.trim_end_matches('.'));
    }
    s
}
