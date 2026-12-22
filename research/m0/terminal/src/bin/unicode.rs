//! What width each core gives a set of characters and sequences.
//!
//! Each sample is written at the start of a fresh 40x3 screen followed by a
//! `|` marker; the report shows the column the marker landed in (the width the
//! core gave the sample) and the cells the sample occupies.

use m0_terminal::CORE_NAMES;
use m0_terminal::cores::make;

/// (label, sample, glibc width). The glibc width is the sum of glibc 2.44's
/// wcwidth(3) over the sample's code points in the C.UTF-8 locale, measured
/// with `tools/glibc_wcwidth.py`: it is the width a program on a typical Linux
/// server assumes when it lays out a line.
const SAMPLES: &[(&str, &str, u32)] = &[
    ("ASCII", "abc", 3),
    ("CJK ideographs", "漢字", 4),
    ("Hangul syllable", "한", 2),
    ("Hangul conjoining jamo", "\u{1100}\u{1161}\u{11A8}", 2),
    ("Turkish dotted/dotless i", "İıiI", 4),
    ("Turkish letters", "ĞğŞşÇçÖöÜü", 10),
    ("i + combining dot above", "i\u{307}", 1),
    ("e + combining acute", "e\u{301}", 1),
    ("a + 3 combining marks", "a\u{301}\u{308}\u{323}", 1),
    ("emoji (wide)", "😀", 2),
    ("emoji ZWJ family", "👩\u{200D}👩\u{200D}👧", 6),
    ("emoji skin tone", "👍🏽", 4),
    ("flag (regional indicators)", "🇹🇷", 2),
    ("heart + VS16", "\u{2764}\u{FE0F}", 1),
    ("keycap 1", "1\u{FE0F}\u{20E3}", 1),
    ("text-default + VS15", "\u{231A}\u{FE0E}", 2),
    ("zero width space", "a\u{200B}b", 2),
    ("soft hyphen", "a\u{AD}b", 3),
    ("ambiguous (Greek alpha, arrow)", "α→", 2),
    ("Devanagari conjunct", "क्षि", 3),
];

fn main() {
    println!("sample\tglibc wcwidth sum\t{}", CORE_NAMES.join("\t"));
    for (label, s, w) in SAMPLES {
        let mut row = format!("{label}\t{w}");
        for name in CORE_NAMES {
            let mut core = make(name, 40, 3, 10).expect("known core");
            core.feed(s.as_bytes());
            core.feed(b"|");
            let mut marker = None;
            let mut cells = Vec::new();
            for col in 0..40 {
                let c = core.cell(col, 0);
                if c.text == "|" {
                    marker = Some(col);
                    break;
                }
                let shown: String = c
                    .text
                    .chars()
                    .map(|ch| {
                        if ch.is_ascii_graphic() {
                            ch.to_string()
                        } else {
                            format!("U+{:04X}", ch as u32)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("+");
                cells.push(if c.width == 0 {
                    "·".to_string()
                } else {
                    format!("[{shown}]")
                });
            }
            let width = marker.map(|m| m.to_string()).unwrap_or_else(|| "?".into());
            row.push_str(&format!("\t{width} {}", cells.join("")));
        }
        println!("{row}");
    }
}
