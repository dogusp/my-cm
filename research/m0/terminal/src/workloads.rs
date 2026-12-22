//! Synthetic, deterministic terminal output for the throughput runs.
//!
//! Each generator imitates what a remote shell typically sends, already in
//! the form the pty delivers it (newlines as CR LF, as the line discipline's
//! ONLCR produces them). Content is generated from a fixed seed so every run
//! and every core sees the same bytes. No real names appear in it.

/// A small deterministic generator (SplitMix64).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

const WORDS: &[&str] = &[
    "the",
    "connection",
    "server",
    "error",
    "value",
    "return",
    "config",
    "build",
    "test",
    "file",
    "network",
    "session",
    "terminal",
    "buffer",
    "result",
    "request",
    "response",
    "module",
    "process",
    "thread",
    "memory",
    "handler",
    "timeout",
    "update",
    "status",
    "index",
    "string",
    "number",
    "a",
    "of",
    "to",
    "in",
    "is",
    "and",
    "for",
    "with",
    "on",
    "at",
    "by",
    "from",
];

/// Plain text lines, as `cat` of a source file or a log prints them.
pub fn plain_text(bytes: usize) -> Vec<u8> {
    let mut r = Rng::new(1);
    let mut out = Vec::with_capacity(bytes + 256);
    while out.len() < bytes {
        let words = 2 + r.below(14);
        let indent = r.below(4) * 4;
        out.extend(std::iter::repeat_n(b' ', indent as usize));
        for i in 0..words {
            if i > 0 {
                out.push(b' ');
            }
            out.extend_from_slice(WORDS[r.below(WORDS.len() as u64) as usize].as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    }
    out.truncate(bytes);
    out
}

/// `ls -lR`-like listings: fixed-width columns, short lines, directory headers.
pub fn ls_lr(bytes: usize) -> Vec<u8> {
    let mut r = Rng::new(2);
    let mut out = Vec::with_capacity(bytes + 256);
    let mut dir = 0u64;
    while out.len() < bytes {
        dir += 1;
        out.extend_from_slice(
            format!("\r\n./src/module{dir}:\r\ntotal {}\r\n", r.below(9999)).as_bytes(),
        );
        for _ in 0..(5 + r.below(40)) {
            let perm = if r.below(5) == 0 {
                "drwxr-xr-x."
            } else {
                "-rw-r--r--."
            };
            let line = format!(
                "{perm} 1 user group {:>8} Dec {:>2} {:02}:{:02} {}_{}.{}\r\n",
                r.below(10_000_000),
                1 + r.below(28),
                r.below(24),
                r.below(60),
                WORDS[r.below(WORDS.len() as u64) as usize],
                r.below(1000),
                ["rs", "toml", "md", "txt", "json"][r.below(5) as usize],
            );
            out.extend_from_slice(line.as_bytes());
        }
    }
    out.truncate(bytes);
    out
}

/// Colourful output: an SGR change every few words, 16-colour, 256-colour and
/// true colour, bold and underline, as compilers, `git log --color` and
/// syntax-highlighting pagers produce.
pub fn sgr_heavy(bytes: usize) -> Vec<u8> {
    let mut r = Rng::new(3);
    let mut out = Vec::with_capacity(bytes + 256);
    while out.len() < bytes {
        let words = 3 + r.below(12);
        for i in 0..words {
            if i > 0 {
                out.push(b' ');
            }
            match r.below(6) {
                0 => out.extend_from_slice(format!("\x1b[{}m", 31 + r.below(7)).as_bytes()),
                1 => out.extend_from_slice(format!("\x1b[1;38;5;{}m", r.below(256)).as_bytes()),
                2 => out.extend_from_slice(
                    format!(
                        "\x1b[38;2;{};{};{}m",
                        r.below(256),
                        r.below(256),
                        r.below(256)
                    )
                    .as_bytes(),
                ),
                3 => out.extend_from_slice(b"\x1b[4m"),
                _ => {}
            }
            out.extend_from_slice(WORDS[r.below(WORDS.len() as u64) as usize].as_bytes());
            if r.below(3) == 0 {
                out.extend_from_slice(b"\x1b[0m");
            }
        }
        out.extend_from_slice(b"\x1b[0m\r\n");
    }
    out.truncate(bytes);
    out
}

/// Full-screen application redraws (an editor or `htop`): alternate screen,
/// then frames that position the cursor on every row, set colours, write the
/// row and erase to its end.
pub fn fullscreen(bytes: usize, cols: usize, rows: usize) -> Vec<u8> {
    let mut r = Rng::new(4);
    let mut out = Vec::with_capacity(bytes + 4096);
    out.extend_from_slice(b"\x1b[?1049h\x1b[?25l");
    while out.len() < bytes {
        out.extend_from_slice(b"\x1b[H");
        for row in 1..=rows {
            out.extend_from_slice(format!("\x1b[{row};1H").as_bytes());
            if row == 1 || row == rows {
                out.extend_from_slice(b"\x1b[7m");
            } else {
                out.extend_from_slice(format!("\x1b[38;5;{}m", r.below(256)).as_bytes());
            }
            let mut len = 0;
            let target = (cols * 3 / 4) + r.below((cols / 4) as u64) as usize;
            while len < target {
                let w = WORDS[r.below(WORDS.len() as u64) as usize];
                if len + w.len() + 1 > cols {
                    break;
                }
                out.extend_from_slice(w.as_bytes());
                out.push(b' ');
                len += w.len() + 1;
            }
            out.extend_from_slice(b"\x1b[K\x1b[0m");
        }
        out.extend_from_slice(
            format!(
                "\x1b[{};{}H",
                1 + r.below(rows as u64),
                1 + r.below(cols as u64)
            )
            .as_bytes(),
        );
    }
    out.truncate(bytes);
    out
}

/// Mixed-script text: CJK, Turkish, combining marks and emoji, every line.
pub fn unicode_mixed(bytes: usize) -> Vec<u8> {
    let mut r = Rng::new(5);
    let parts = [
        "漢字かな交じり文",
        "İstanbul ışık ĞğŞşÇçÖöÜü",
        "e\u{301}a\u{308}o\u{302}",
        "👩‍👩‍👧 🇹🇷 ❤️",
        "한국어 텍스트",
        "plain ascii words",
        "Ελληνικά κείμενο",
        "Кириллица текст",
    ];
    let mut out = Vec::with_capacity(bytes + 256);
    while out.len() < bytes {
        for i in 0..(2 + r.below(5)) {
            if i > 0 {
                out.push(b' ');
            }
            out.extend_from_slice(parts[r.below(parts.len() as u64) as usize].as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    }
    // Cut on a character boundary.
    let mut end = bytes.min(out.len());
    while end > 0 && end < out.len() && (out[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    out.truncate(end);
    out
}

/// The named workloads, for the command-line tools.
pub fn by_name(name: &str, bytes: usize, cols: usize, rows: usize) -> Option<Vec<u8>> {
    Some(match name {
        "plain" => plain_text(bytes),
        "ls-lR" => ls_lr(bytes),
        "sgr" => sgr_heavy(bytes),
        "fullscreen" => fullscreen(bytes, cols, rows),
        "unicode" => unicode_mixed(bytes),
        _ => return None,
    })
}

pub const WORKLOADS: [&str; 5] = ["plain", "ls-lR", "sgr", "fullscreen", "unicode"];
