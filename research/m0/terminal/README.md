# M0: which terminal emulator core

The question: which Rust terminal emulator core turns the bytes from a remote shell into the grid
my-cm draws (and answers the remote side's queries). Only the core is chosen here; my-cm draws the
grid itself. The results and the recommendation are in [`RESULTS.md`](RESULTS.md).

Everything here is research code. None of it goes into the product.

## Layout

| Path | What |
| --- | --- |
| `src/lib.rs` | the `Core` trait every candidate is wrapped behind |
| `src/cores/` | one adapter per candidate: `alacritty_terminal`, `wezterm-term`, `rio-vt`, `vt100`, `avt` |
| `src/pty.rs` | a pseudo-terminal with a child process on its slave side |
| `src/intercept.rs` | the esctest oracle (see below) |
| `src/bin/esctest.rs` | esctest2 inside a pty whose master side is a candidate core |
| `src/bin/vttest.rs` | vttest driven through its menus, the screen saved at every pause |
| `src/bin/throughput.rs` | bytes per second per core and workload |
| `src/bin/hostile.rs` | hostile inputs, each core and case in its own process |
| `src/bin/unicode.rs` | the width each core gives CJK, combining marks, emoji, Turkish letters |
| `src/bin/features.rs` | what each core answers and exposes (modes, damage, hyperlinks, reflow) |
| `src/bin/replay.rs` | replays one fuzzer input step by step, to pin a finding to its bytes |
| `src/workloads.rs` | deterministic synthetic output (plain text, `ls -lR`, SGR-heavy, full-screen, Unicode) |
| `src/fuzzing.rs` | the driver and invariants shared by the fuzz targets and the property tests |
| `tests/oracle.rs` | pins what the esctest oracle answers |
| `tests/robustness.rs` | proptest: escape-sequence soup and random bytes through every core |
| `fuzz/` | cargo-fuzz targets, one per core, and a seed corpus |
| `tools/glibc_wcwidth.py` | the glibc reference widths for `src/bin/unicode.rs` |
| `tools/classify_esctest.py` | groups esctest results into families (`results/esctest-families.tsv`) |
| `tools/compare_vttest.py` | groups the cores per vttest screen (`results/vttest/compare.tsv`) |
| `results/` | the outputs `RESULTS.md` quotes (`results/raw/` is not kept in git) |
| `third_party/` | downloaded sources, not kept in git (see below) |

## Third-party sources

Not in git; fetch them before building. Treat them as untrusted downloaded code.

```bash
cd research/m0/terminal
mkdir -p third_party && cd third_party

# wezterm-term is not published on crates.io; it is built from this commit.
git clone https://github.com/wezterm/wezterm.git
git -C wezterm checkout d3ea91de7c80dbf1d4833c1e636ca4c9efe42630

# esctest2 (Thomas E. Dickey's maintained esctest).
git clone https://github.com/ThomasDickey/esctest2.git
git -C esctest2 checkout 82893b9fcf97cedc5c856d70dc2fbfde8a3bc6bb

# vttest 20251205, verified against Thomas E. Dickey's signing key
# 19882D92DDA4C400C22C0D56CC2AF4472167BE03 (fetched from keyserver.ubuntu.com and
# compared with the copy on invisible-island.net).
curl -O https://invisible-island.net/archives/vttest/vttest-20251205.tgz
curl -O https://invisible-island.net/archives/vttest/vttest-20251205.tgz.asc
gpg --verify vttest-20251205.tgz.asc vttest-20251205.tgz
sha256sum vttest-20251205.tgz   # cd6886f9aefe6a3f6c566fa61271a55710901a71849c630bf5376aa984bf77cc
mkdir vttest && tar -xzf vttest-20251205.tgz -C vttest --strip-components=1
cd vttest && ./configure && make && cd ..
```

What was read before running: esctest2 uses only the Python standard library; its one
shell-out (`xwininfo`) runs only with `--window-id`, which the harness never passes. It writes
only its log file. vttest is a C program that talks to its terminal over stdin/stdout; it was built
from the signed tarball with its own `configure`.

## Running

```bash
cargo build --release

# esctest: every test in its own esctest process against a fresh core.
for c in alacritty wezterm rio vt100 avt; do
  ./target/release/esctest --core $c --esctest third_party/esctest2/esctest --out results --jobs 12
  ./target/release/esctest --core $c --esctest third_party/esctest2/esctest --out results --jobs 12 --assist-cpr
done

# vttest: menus 1 (cursor movement), 2 (screen features), 8 (VT102 insert/delete).
for c in alacritty wezterm rio vt100 avt; do
  ./target/release/vttest --core $c --vttest third_party/vttest/vttest --out results --menus 1,2,8
done
python3 -I tools/compare_vttest.py results/vttest > results/vttest/compare.tsv
python3 -I tools/classify_esctest.py third_party/esctest2/esctest results/raw \
  alacritty wezterm rio vt100 avt alacritty-cpr-assisted wezterm-cpr-assisted \
  rio-cpr-assisted vt100-cpr-assisted avt-cpr-assisted > results/esctest-families.tsv

# Speed by thread CPU time, plus user-space instructions and cycles per byte
# (perf_event_open on the measuring thread; needs perf_event_paranoid <= 2).
./target/release/throughput --mib 32 --runs 5 > results/throughput.tsv

# Hostile inputs: every case and core in a child process with an 8 GiB
# address-space limit, killed after --limit-secs.
./target/release/hostile --all --limit-secs 120 > results/hostile.tsv
# Cases that hit 120 s are rerun alone with a longer limit (results/hostile-extra.tsv), e.g.
./target/release/hostile --all --cases rep-huge --cores wezterm --limit-secs 1800
./target/release/unicode > results/unicode.tsv
./target/release/features > results/features.tsv
python3 -I tools/glibc_wcwidth.py

# Oracle and property tests. vt100's escape-soup test fails on purpose: it is a
# panic in vt100 0.18.1 that proptest found, kept in tests/robustness.proptest-regressions
# (see RESULTS.md, Robustness).
cargo test --release
PROPTEST_CASES=20000 cargo test --release --test robustness

# Fuzzing (nightly and cargo-fuzz), 15 minutes per core, all five side by side;
# -fork=1 with -ignore_* keeps going after a finding so one bug does not end the run.
cd fuzz
for c in alacritty wezterm rio vt100 avt; do
  mkdir -p corpus/feed_$c artifacts/feed_$c
  cargo +nightly fuzz run -O feed_$c corpus/feed_$c seeds -- -max_total_time=900 \
    -rss_limit_mb=4096 -timeout=60 -fork=1 -ignore_crashes=1 -ignore_timeouts=1 \
    -ignore_ooms=1 -artifact_prefix=artifacts/feed_$c/ > ../results/raw/fuzz-$c.log 2>&1 &
done
wait
cd ..

# Triage a finding: every chunk, resize and the peak memory after it.
./target/release/replay --core alacritty fuzz/artifacts/feed_alacritty/<file>
```

## The esctest oracle

esctest reads the screen back through three xterm queries: DECRQCRA (a checksum, asked one cell
at a time to read characters), XTREPORTSGR (the rendition of a cell) and XTWINOPS 18 (the text
area size). These are introspection, not emulation: a product terminal should not let a remote
side read the screen back, and the window size is the embedder's to report. So the harness
answers those three itself, from the core's grid through the `Core` trait, and forwards
everything else to the core. Consequences, stated in `RESULTS.md` too:

- DECRQCRA coordinates are taken as absolute; xterm makes them relative to the origin when
  origin mode (DECOM) is on, so the few tests that read the screen while DECOM is set fail for
  every core alike.
- With `--assist-cpr` the harness also answers the cursor position report (DSR 6) from the
  core's cursor (absolute, like DECRQCRA). That run measures the grid alone, for the cores with
  no reply channel (`vt100`, `avt`); the normal run measures the core's own replies.
- Every test runs in its own esctest process against a fresh core, so a core that lacks DECSTR
  (soft reset, which esctest's per-test reset relies on) does not fail the tests after it.
