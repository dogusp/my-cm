//! Property tests on stable Rust: structured escape-sequence soup and raw
//! random bytes through every core, with the invariants of
//! `m0_terminal::fuzzing::drive`. More cases: `PROPTEST_CASES=20000`.

use m0_terminal::CORE_NAMES;
use proptest::prelude::*;

/// Runs one input under a 4 GiB address-space limit (a core that tries to
/// allocate more aborts the test binary instead of exhausting the machine).
/// With `M0_LAST_INPUT=path` the input is written there first, so the one
/// that made the process abort can be found afterwards.
fn drive(core: &str, data: &[u8]) {
    static LIMIT: std::sync::Once = std::sync::Once::new();
    LIMIT.call_once(|| {
        rustix::process::setrlimit(
            rustix::process::Resource::As,
            rustix::process::Rlimit {
                current: Some(4 << 30),
                maximum: Some(4 << 30),
            },
        )
        .expect("set the address-space limit");
    });
    if let Some(path) = std::env::var_os("M0_LAST_INPUT") {
        std::fs::write(path, data).expect("write the last input");
    }
    m0_terminal::fuzzing::drive(core, data);
}

fn number() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        (0u32..10).prop_map(|n| n.to_string()),
        (0u32..300).prop_map(|n| n.to_string()),
        Just("65535".to_string()),
        Just("2147483647".to_string()),
        Just("18446744073709551616".to_string()),
        (0u32..300, 0u32..300).prop_map(|(a, b)| format!("{a}:{b}")),
    ]
}

fn csi() -> impl Strategy<Value = Vec<u8>> {
    let prefix = prop_oneof![Just(""), Just("?"), Just(">"), Just("="), Just("<")];
    let inter = prop_oneof![
        Just(""),
        Just("$"),
        Just("\""),
        Just(" "),
        Just("*"),
        Just("#"),
        Just("!"),
        Just("'")
    ];
    (
        prefix,
        prop::collection::vec(number(), 0..8),
        inter,
        0x40u8..0x7f,
    )
        .prop_map(|(p, params, i, f)| {
            let mut v = format!("\x1b[{p}{}{i}", params.join(";")).into_bytes();
            v.push(f);
            v
        })
}

fn osc() -> impl Strategy<Value = Vec<u8>> {
    let code = prop_oneof![
        Just("0"),
        Just("1"),
        Just("2"),
        Just("4"),
        Just("7"),
        Just("8"),
        Just("10"),
        Just("11"),
        Just("12"),
        Just("52"),
        Just("104"),
        Just("110"),
        Just("133"),
        Just("1337"),
        Just("777"),
    ];
    let term = prop_oneof![Just("\x07"), Just("\x1b\\"), Just("")];
    (code, "[ -~]{0,40}", term).prop_map(|(c, body, t)| format!("\x1b]{c};{body}{t}").into_bytes())
}

fn dcs() -> impl Strategy<Value = Vec<u8>> {
    let intro = prop_oneof![
        Just("$q"),
        Just("+q"),
        Just("q"),
        Just("1;1;1q"),
        Just("=1s"),
        Just("tmux;")
    ];
    (intro, "[ -~]{0,40}").prop_map(|(i, body)| format!("\x1bP{i}{body}\x1b\\").into_bytes())
}

fn token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => "[ -~]{1,20}".prop_map(|s| s.into_bytes()),
        2 => prop_oneof![
            Just("漢字"), Just("e\u{301}"), Just("👩\u{200D}👧"), Just("İı"), Just("\u{FE0F}"), Just("\u{200B}"),
        ].prop_map(|s| s.as_bytes().to_vec()),
        2 => prop::sample::select(vec![b"\r".to_vec(), b"\n".to_vec(), b"\x08".to_vec(), b"\t".to_vec(),
            b"\x0b".to_vec(), b"\x0c".to_vec(), b"\x0e".to_vec(), b"\x0f".to_vec(), b"\x05".to_vec(), b"\x07".to_vec()]),
        6 => csi(),
        2 => osc(),
        1 => dcs(),
        2 => (0x20u8..0x7f).prop_map(|c| vec![0x1b, c]),
        1 => (0x20u8..0x30, 0x30u8..0x7f).prop_map(|(i, c)| vec![0x1b, i, c]),
        1 => prop::collection::vec(any::<u8>(), 1..16),
    ]
}

fn soup() -> impl Strategy<Value = Vec<u8>> {
    (any::<[u8; 4]>(), prop::collection::vec(token(), 0..200)).prop_map(|(head, toks)| {
        let mut v = head.to_vec();
        for t in toks {
            v.extend(t);
        }
        v
    })
}

macro_rules! per_core {
    ($($m:ident => $name:literal),*) => {$(
        mod $m {
            use super::*;
            proptest! {
                #[test]
                fn escape_soup_keeps_invariants(data in soup()) {
                    drive($name, &data);
                }

                #[test]
                fn random_bytes_keep_invariants(data in prop::collection::vec(any::<u8>(), 4..4096)) {
                    drive($name, &data);
                }
            }
        }
    )*};
}

per_core!(alacritty => "alacritty", wezterm => "wezterm", rio => "rio", vt100 => "vt100", avt => "avt");

#[test]
fn all_cores_covered() {
    assert_eq!(CORE_NAMES, ["alacritty", "wezterm", "rio", "vt100", "avt"]);
}
