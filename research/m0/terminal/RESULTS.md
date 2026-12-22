# M0 results: the terminal emulator core

Measured 2026-12-21 and 2026-12-22. How to reproduce every number: [`README.md`](README.md).
Everything below was measured unless it says otherwise; raw outputs are in `results/`.

## Recommendation

**`alacritty_terminal` 0.26.0**, pinned, used as a library inside the session worker (only `Term`
and its `vte` parser; its `tty` and `event_loop` modules are not used), with a short list of
fixes we write and send upstream (below). Reasons, each backed by a section of this file:

1. **It answers the remote side, and only with what it should.** It has a reply channel (DA, CPR,
   DECRQM, kitty keyboard, colour queries through the embedder), but no screen read-back
   (DECRQCRA), no title report, OSC 52 under the embedder's policy (`Osc52::Disabled` here), and no
   image decoding in the core. `vt100` and `avt` have no reply channel at all, which rules them
   out for an interactive terminal.
2. **Its widths agree with the remote side.** Full-screen programs on the server place the cursor
   by glibc's `wcwidth`; alacritty_terminal matched glibc on 19 of 20 samples (soft hyphen is the
   exception). `wezterm-term` and `rio-vt` cluster graphemes, which is nicer for emoji but
   disagrees with glibc on ZWJ sequences, skin tones and Indic conjuncts; where the server's program
   counts one width and the terminal another, the cursor and the text drift apart (inferred from
   the widths; not yet seen with a real remote editor, which is M3's live test).
3. **Small, memory safe, no threads, no C.** 33 crates in its tree, all permissive (MIT/Apache-2.0
   family, Unlicense OR MIT, Unicode-3.0), no C or C++ build. `wezterm-term` pulls 218 crates (image codecs among them) and starts a thread
   per terminal; `rio-vt` compiles C++ (`simdutf`) into the path that reads server bytes.
4. **Fast enough with room to spare.** 41 to 100 MB/s per core by thread CPU time, 100 to 118
   instructions per byte; three to six times cheaper than `wezterm-term`.
5. **The most used and published.** The core of Alacritty, used by Zed through a fork, and on
   crates.io with 107 reverse dependencies (iced_term, termsnap and more); a published, versioned
   crate we can pin and audit, unlike `wezterm-term`, which is not on crates.io.
6. **It has the API we need**: per-line damage with column bounds, scrollback control,
   selection, regex search, reflow, OSC 8 hyperlinks, bracketed paste, all mouse modes, kitty
   keyboard protocol, alternate screen, synchronized output, true colour.

What it costs, plainly: **`wezterm-term` emulates xterm better** (esctest 339 against 278 of 596;
core emulation 219 against 200 of 241; left/right margins 73 against 27 of 86). alacritty_terminal
lacks left/right margins (DECSLRM), soft reset (DECSTR), the blink attribute, the cursor
save/restore part of mode 1049, and CUU/CUD stopping at the scroll margins. The first four are
missing from the Alacritty terminal itself too; the last is a VT100 behaviour, visible in vttest
2-07/2-09. How much real remote programs (tmux, vim, htop, mc) rely on them was not
measured here; that is M3's live test. The robustness findings below are also alacritty_terminal's.
The work this choice brings, to write, test with the harnesses here and send upstream:

1. A grid narrower than 2 columns panics or allocates without bound (`MIN_COLUMNS` is documented,
   not enforced). We clamp in the product; upstream, `Term::new`/`resize` should clamp.
2. An endless OSC string grows without bound: `vte` 0.15 caps the OSC buffer only without its
   `std` feature (`MAX_OSC_RAW` = 1024), and alacritty_terminal keeps a 256 MiB title (1 GiB peak).
   A cap with `std` too; the product also truncates titles.
3. Combining marks per cell are not capped (`push_zerowidth` appends to a `Vec`): 10 million marks
   on one cell took 43.8 s. Cap them (WezTerm's core does, 1.3 s).
4. CUU/CUD stopping at the scroll margins, and the cursor report in origin mode (DEC STD 070).
5. Then, by need: DECSTR, mode 1049 cursor save/restore, DECSLRM, blink.

**Product rules that follow from the measurements** (for ARCHITECTURE):

- The grid is never narrower than 2 columns (`alacritty_terminal::term::MIN_COLUMNS`, documented
  but not enforced; a 1-column grid panics or allocates without bound, see Robustness). The size
  only ever comes from our window, never from the remote side.
- OSC 52 is `Disabled` by default (a server must not read or silently set the clipboard); copy
  from the server is a per-connection opt-in that shows a notice.
- Colour queries (OSC 10/11/4) are answered from our theme; XTWINOPS size reports from our
  window. Nothing else reads back.
- The core runs in the confined session worker, so even a hang or memory blow-up in it costs one
  session, never the window; the worker also caps its own memory and the bytes it accepts per
  frame.

## Machine

| | |
| --- | --- |
| CPU | AMD Ryzen AI 9 HX 370 (12 cores, 24 threads) |
| Memory | 61 GiB |
| System | Fedora, kernel 7.3.9-300.fc45.x86_64, glibc 2.44, Python 3.15.3 |
| Rust | rustc 1.100.1 (stable) for everything; rustc 1.102.0-nightly (2026-12-14) and cargo-fuzz 0.13.2 for fuzzing only |
| Load | **heavily loaded by other work during every run** (load average 60 to 190 on 24 threads: virtual machines, compilers, browsers). See "Throughput" for how this was handled. |

## Candidates

| Crate | Version | Licence | Source | Maintenance (git history of its path) | Used by | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| `alacritty_terminal` | 0.26.0 (2026-04-06) | Apache-2.0 | crates.io | 13 commits in 12 months, 6 in the last 3 | Alacritty; 107 reverse dependencies on crates.io (iced_term, termsnap, zellij-terminal, ...); Zed uses a fork | measured, **recommended** |
| `wezterm-term` | 0.1.0, git `d3ea91de` (2026-12-21) | MIT | **not on crates.io** (git only); a fork `tattoy-wezterm-term` exists | 12 commits in 12 months, 6 in the last 3; last WezTerm release tag 20240203; 2058 open issues in the repository | WezTerm | measured |
| `rio-vt` | 0.5.32 (2026-11-15) | MIT | crates.io | 147 commits in 12 months, 53 in the last 3 | Rio; 21 reverse dependencies | measured |
| `vt100` | 0.18.1 (2026-10-19) | MIT | crates.io | active | 462 reverse dependencies, mostly test harnesses and screen scrapers | measured; no reply channel |
| `avt` | 0.21.0 (2026-11-17) | Apache-2.0 | crates.io | 109 commits in 12 months | asciinema | measured; no reply channel |
| `termwiz` | 0.23.3 | MIT | crates.io | | WezTerm | not an emulator: the parser and surface library under `wezterm-term` |
| `libghostty-vt` | 0.2.2 | MIT | crates.io | | | not measured: Rust bindings to Ghostty's Zig library; needs Zig or a prebuilt library, and is not Rust |
| `vte`, `vt-push-parser`, `vtparse`, `copa` | | | | | | parsers only, no grid |

Every licence in every candidate's tree is compatible with GPL-3.0-or-later
(`cargo metadata`, normal and build dependencies, x86_64 Linux):

| Crate | Crates in its tree | Licences found | C/C++ built |
| --- | --- | --- | --- |
| `alacritty_terminal` | 33 | MIT/Apache-2.0 family, Unlicense OR MIT, Unicode-3.0 | none |
| `wezterm-term` | 218 | the above plus BSD-2/3-Clause (image codecs `exr`, `ravif`, `avif-serialize`), Zlib, WTFPL (`terminfo`), Unicode-DFS-2016 | `psm` (stack switching, via `pest`) |
| `rio-vt` | 53 | MIT/Apache-2.0 family, Zlib, MPL-2.0 (`option-ext`) | **`simdutf` (C++ UTF-8 validation of the input)** |
| `vt100` | 15 | MIT/Apache-2.0 family | none |
| `avt` | 1 | MIT/Apache-2.0 | none |

## Method

One `Core` trait (`src/lib.rs`) wraps every candidate; adapters are in `src/cores/`. Each harness
opens a pseudo-terminal (`src/pty.rs`), runs the test program on its slave side, feeds what comes
out of the master side into the core, and writes the core's replies back. Configuration is each
crate's default except: scrollback 10,000 lines, kitty keyboard enabled where it is an option,
alacritty's OSC 52 `Disabled`.

## esctest2 (xterm conformance)

esctest2 at `82893b9f` (2026-12-01), `--expected-terminal=xterm --max-vt-level=5`, 80x25, every
one of the 640 tests in its own esctest process against a fresh core (alacritty_terminal has no
DECSTR, which esctest's reset between tests relies on; without isolation one failure cascades).
esctest reads the screen back through DECRQCRA, XTREPORTSGR and XTWINOPS 18; the harness answers
those three from the core's grid (`src/intercept.rs`, pinned by `tests/oracle.rs`, 6/6 pass), so
no core needs to offer screen read-back. All 6,400 esctest processes exited normally; none hit the
per-test time limit. alacritty_terminal and rio-vt were run again after a fix in how the harness
reads their cells (both keep a TAB character in cells a tab moved over, drawn as a blank): every
test's outcome was the same.

Totals (596 tests count; 44 tests xterm itself is known to fail are listed apart; wall time with
12 tests at once on the loaded machine):

| Core | Pass | Fail | Known xterm bug, failed | Known xterm bug, passed | Wall time |
| --- | --- | --- | --- | --- | --- |
| alacritty_terminal | 278 | 318 | 44 | 0 | 35.9 s |
| wezterm-term | **339** | 257 | 36 | 8 | 47.1 s |
| rio-vt | 273 | 323 | 44 | 0 | 29.1 s |
| vt100 | 107 | 489 | 42 | 2 | 52.1 s |
| avt | 106 | 490 | 44 | 0 | 68.1 s |

By family (`tools/classify_esctest.py`, `results/esctest-families.tsv`; known xterm bugs left out):

| Family | alacritty | wezterm | rio | vt100 | avt |
| --- | --- | --- | --- | --- | --- |
| core emulation (cursor, erase, scroll, modes, SGR) | 200/241 | **219/241** | 201/241 | 71/241 | 81/241 |
| left/right margins (DECSLRM) | 27/86 | **73/86** | 27/86 | 12/86 | 13/86 |
| reports, colours, window ops | **29/135** | 25/135 | 23/135 | 0/135 | 0/135 |
| VT420 rectangle operations | 16/83 | 16/83 | 16/83 | 8/83 | 8/83 |
| VT420 editing and protection | 6/51 | 6/51 | 6/51 | 16/51 | 4/51 |

"With CPR assisted" (the harness also answers the cursor position report from the core's cursor)
measures the grid alone for the cores without replies: core emulation then reaches vt100 168/241
and avt 214/241, and their totals 234 and 268. It does not change alacritty (278), rio (273) and
changes wezterm by 5 (334; its own CPR is relative to the origin in origin mode, as DEC specifies,
while the oracle's is absolute).

alacritty_terminal's 41 core-emulation failures: backspace/CUB reverse wrap (an xterm option),
CUU/CUD not stopping at the scroll margins, DECALN not homing the cursor, mode 1049/47/1047 cursor
save and restore (ALTBUF, OPT_ALTBUF, TiteInhibit), DECSTR, ISO protected areas (SPA/EPA), SGR
blink and double underline in reports, RIS resetting DECCOLM and title modes, LNM, DECSCL, the
CPR in origin mode (absolute instead of relative). Most per-group single failures in the full
table are the DECSLRM variant of that group's test. rio-vt fails the same set except blink (it is
a fork of alacritty_terminal). wezterm-term's 22: reverse wrap, DECSCL, DECCOLM details, DECSTR
with DECSCA, ISO protection, RIS, LNM. The DA tests fail for every core because esctest expects
the DA reply of a VT level the cores do not claim.

## vttest

vttest 2.7 (20251205), built from the release tarball whose signature verified against Thomas E.
Dickey's key `19882D92DDA4C400C22C0D56CC2AF4472167BE03`. The harness drives menus 1 (cursor
movement), 2 (screen features) and 8 (VT102 insert/delete) at 80x24 and saves the text and the
rendition of every screen at each "Push <RETURN>" (35 screens per core,
`results/vttest/<core>/`); `tools/compare_vttest.py` groups the cores per screen
(`results/vttest/compare.tsv`), and the screens that differ were read against what vttest says
they should show.

- **Identical text on all 35 screens for alacritty_terminal, wezterm-term and rio-vt, except
  2-07 and 2-09** (scrolling region in origin mode): alacritty_terminal and rio-vt let the cursor
  leave the region on CUU in origin mode, so the region's text lands on row 1. wezterm-term is
  right (the CUU/CUD margin failure esctest also found).
- Rendition: alacritty_terminal and vt100 keep no blink attribute (2-13, 2-14, 2-15).
- vt100 fails autowrap (1-03), wraparound and tabs (2-01, 2-02), insert/delete (8-03, 8-10) and
  has no DEC Special Graphics; avt does not restore the character set on DECRC (2-15) and
  misplaces the scroll region text (2-07).
- Not run: menus 3 (character sets, interactive submenus), 4 (double-size lines, which no
  candidate draws), 5 (keyboard), 6 (terminal reports), 7 (VT52), 9 to 11 (known bugs, setup,
  xterm extensions). A person has to look at a real screen for those (owner task below).

## Unicode widths

40x3, each sample followed by a `|` marker; the width is where the marker lands
(`src/bin/unicode.rs`, `results/unicode.tsv`). The reference is glibc 2.44's `wcwidth` in
`C.UTF-8`, summed per code point (`tools/glibc_wcwidth.py`), which is what a program on a Linux
server assumes.

| Sample | glibc | alacritty | wezterm | rio | vt100 | avt |
| --- | --- | --- | --- | --- | --- | --- |
| CJK ideographs, Hangul syllable and jamo | 4, 2, 2 | same | same | same | same | jamo 4 |
| Turkish `İ ı i I`, `Ğ ğ Ş ş Ç ç Ö ö Ü ü` | 4, 10 | same | same | same | same | same |
| `i` + U+0307, `e` + U+0301, `a` + 3 marks | 1, 1, 1 | same | same | same | same | 2, 2, 4 |
| emoji, flag | 2, 2 | same | same | same | same | same |
| ZWJ family (3 people) | 6 | 6 | **2** | **2** | 6 | 8 |
| thumbs up + skin tone | 4 | 4 | **2** | **2** | 4 | 4 |
| heart + VS16, keycap | 1, 1 | 1, 1 | 1, 1 | **2, 2** | **2, 2** | 2, 3 |
| watch + VS15 | 2 | 2 | 2 | **1** | 2 | 3 |
| zero width space, soft hyphen | 2, 3 | 2, **2** | 2, **2** | 2, 3 | 2, **2** | 3, 3 |
| Devanagari conjunct | 3 | 3 | **2** | **2** | 3 | 4 |
| Greek alpha + arrow (ambiguous width) | 2 | 2 | 2 | 2 | 2 | 2 |

alacritty_terminal matches glibc on 19 of 20; wezterm-term on 15; rio-vt on 14 (both cluster
graphemes by default and report mode 2027 as set; wezterm reports it as permanently set). wezterm
also drops U+200B and U+00AD from the cells.

## Throughput

Single thread, release build, 120x40, scrollback 10,000, input fed in 64 KiB chunks, 32 MiB per
run, 5 runs (`src/bin/throughput.rs`, `results/throughput.tsv`). The machine was heavily loaded
(load average 189 at the start, 63 at the end of this run), so wall-clock speed is not a fair
measure. Three measures are reported: speed by the measuring thread's own CPU time
(`CLOCK_THREAD_CPUTIME_ID`), and user-space **instructions and cycles per byte** from the CPU's
counters (`perf_event_open` on that thread), which do not depend on how busy the machine is. MB/s
is 10^6 bytes per second; median of 5.

| Workload | alacritty | wezterm | rio | vt100 | avt |
| --- | --- | --- | --- | --- | --- |
| plain text, MB/s (instr/byte) | 41.5 (118) | 12.6 (539) | 158.3 (22) | 14.1 (339) | 89.8 (57) |
| `ls -lR`-like | 50.1 (118) | 17.6 (537) | 265.3 (22) | 16.7 (345) | 88.2 (58) |
| SGR-heavy (colours on every few characters) | 46.2 (101) | 22.1 (343) | 61.4 (91) | 37.0 (195) | 85.5 (97) |
| full-screen redraws (cursor addressing) | 100.5 (103) | 18.3 (577) | 429.2 (29) | 85.3 (236) | 473.1 (37) |
| mixed Unicode (CJK, Turkish, emoji, combining) | 81.7 (102) | 15.9 (360) | 43.5 (157) | 23.9 (223) | 102.3 (104) |

Instructions per byte agree with the CPU-time ranking. What this means for my-cm: a gigabit link
carries up to 125 MB/s, so a `cat` of a large file over a fast network can arrive faster than
alacritty_terminal parses plain text on this loaded machine (41.5 MB/s). The worker then reads the
channel more slowly and SSH flow control slows the sender; the cost is time, not correctness, and
the worker draws only the latest frame while it catches up (a design point for M3). An earlier run
(64 MiB x 7, load 72 to 131, no instruction counts, overwritten by this one) moved single numbers
by up to 2.3 times (vt100 full-screen 36.4, alacritty Unicode 49.5), yet wezterm-term and vt100
were the two slowest on every workload in both runs. That spread is why the instruction counts are
the figures to compare.

## Robustness

### Hostile inputs

`src/bin/hostile.rs`: every case and core in its own child process with an 8 GiB address-space
limit and a 120 s time limit; after the case the grid is checked (size unchanged, cursor inside,
every cell readable). `results/hostile.tsv` has every row; the ones worth reading:

| Case | alacritty | wezterm | rio | vt100 | avt |
| --- | --- | --- | --- | --- | --- |
| `rep-huge`: REP with count 2^31-1, then 1000 x REP 65535 | 1.9 s | **127 s** (count taken as u32, every cell written) | 3.8 s | 8.5 s | 4.5 s |
| `osc-endless`: a 256 MiB OSC 0 (title) | **1030 MiB peak, title kept whole** | **775 MiB, kept** | 71 MiB, not kept | **773 MiB, kept** | 7 MiB, not kept |
| `apc-endless`: a 256 MiB APC | 7 MiB | 264 MiB | 71 MiB | 6 MiB | 7 MiB |
| `combining-flood`: 10 million U+0301 on one cell | **43.8 s**, 59 MiB | 1.3 s | 10.1 s | 0.5 s | 0.3 s |
| `hyperlink-flood`: 100,000 OSC 8 links with 1000-byte URIs | 1.4 s, 125 MiB | 2.6 s, 155 MiB | **47.6 s** | 1.0 s | 1.6 s |
| `invalid-utf8`: 256 MiB of bytes 0x80-0xFF | 102.9 s (2.4-2.6 MB/s)* | 45.3 s | 38.0 s | 117.6 s* | 19.2 s |
| `random-bytes`: 256 MiB | 31.2 s | 85.6 s | 27.0 s* | 36.4 s | 21.8 s |
| `resize-storm`: 20,000 resizes 1x1 to 300x300 with ASCII SGR output | 70.6 s | 41.2 s | 9.6 s | 5.0 s | 14.2 s |
| `scrollback-100k`: 1,000,000 lines into 100,000 | 285 MiB | 39 MiB | 103 MiB | 378 MiB | 203 MiB |
| `throughput-1GiB`: mixed output | 20.7 s (53 MB/s) | 115.8 s (9 MB/s)* | 39.8 s (27 MB/s) | 72.3 s (15 MB/s) | 7.0 s (158 MB/s) |
| `wide-in-1-column`: one CJK character in a 1x24 grid | **panic** (index out of bounds, `grid/mod.rs:439`) | ok | ok | ok | ok |
| `reflow-wide-to-1-column`: CJK screen resized to 1x24 | **abort**: allocates until the 8 GiB limit (29.8 s) | ok | ok | ok | ok |
| `vs16-at-last-column`: full screen ending in `#` + VS16, row above overwritten | ok | ok | ok | **panic** (`screen.rs:985`, `unwrap` on `None`) | ok |

\* first run hit the 120 s limit; rerun alone with an 1,800 s limit (`results/hostile-extra.tsv`).
Times are wall clock on the loaded machine; the memory is the child's peak resident size.

The 1-column cases are outside the remote side's reach (only our window sets the size) and follow
from `MIN_COLUMNS`; the fuzzers found them first (below). The VS16 panic in vt100 is reachable by
any server.

Every core ignored DECRQCRA, OSC 52 reads, title reports (21t) and size changes requested by the
remote side (8t); none echoed injected text back (`report-injection`). Huge parameters, a million
parameters in one sequence, endless DCS strings, sixel and kitty graphics, title stacks,
scroll-region abuse and alternate-screen storms finished on every core without a panic or a
timeout, in at most 18 s and 88 MiB; scrollbacks stayed at their limit (10,000 and 100,000
lines) where the core reports it.

### Property tests

`tests/robustness.rs` (proptest): escape-sequence soup (CSI/OSC/DCS with extreme numbers, partial
sequences, UTF-8) and random bytes through every core, in random chunk sizes with random resizes,
checking the invariants of `src/fuzzing.rs` after every chunk.

- 256 cases per test (the default): all 10 property tests pass once the 2-column minimum is
  applied.
- 20,000 cases per test (1,084 s): **9 of 10 pass; `vt100` escape soup fails**, a panic in vt100
  0.18.1 (`screen.rs:985`) when VS16 widens a character that has no room for its second half.
  Minimised by hand to the `vs16-at-last-column` case above. proptest keeps the failing seed in
  `tests/robustness.proptest-regressions`, so `cargo test` now fails on vt100 by design: that
  failure is the finding.
- Before the 2-column minimum, every core's tests failed at first: the cursor invariant was
  written as column < width, but wezterm-term and vt100 keep the pending-wrap state of DEC STD 070
  as column = width. The invariant now allows that, and alacritty_terminal's failures were the
  1-column panic and runaway allocation.

### Fuzzing

cargo-fuzz (libFuzzer with AddressSanitizer), one target per core over the same driver, seeded
with 10 hand-written files (`fuzz/seeds/`), 15 minutes per core, all five at once on the loaded
machine.

| Core | Executions | Coverage (edges) | Corpus | Crashes, timeouts, out of memory |
| --- | --- | --- | --- | --- |
| alacritty_terminal | 143,580 | 3,124 | 1,826 | 0, 0, 0 |
| wezterm-term | 20,683 | 5,550 | 1,167 | 0, 0, 0 |
| rio-vt | 216,316 | 4,866 | 2,319 | 0, 0, 0 |
| vt100 | 454,990 | 1,808 | 1,360 | 0, 0, 0 |
| avt | 541,496 | 2,320 | 1,789 | 0, 0, 0 |

That is the second run. The first (about 11 minutes, stopped to apply the 2-column minimum;
1-column grids allowed, 10 s timeout) found 4 crashes and 1 timeout in alacritty_terminal, every
one the 1-column problem above (`replay` showed each input starting at or resizing to 1 column;
the timeout is the runaway allocation), and 1 or 2 timeouts in each other core that did not
reproduce: replayed alone, each input finished in under 0.1 s, so they were the load average, not
the cores. Logs and inputs are in `results/raw/fuzz-run1/` (local only; `results/raw/` is not
kept in git).

## API fit

| Need | alacritty_terminal | wezterm-term | rio-vt | vt100 | avt |
| --- | --- | --- | --- | --- | --- |
| Replies to the remote side | events (`PtyWrite`, `ColorRequest`, `TextAreaSizeRequest`), synchronous | a writer **thread** per terminal, asynchronous | events, synchronous | none | none |
| Damage | per line with column bounds (`TermDamage`) | changed rows by sequence number | per line | none (diff as bytes) | dirty rows |
| Scrollback | configurable, `scroll_display`, history size | configurable | configurable | configurable | configurable |
| Selection | yes (`selection.rs`) | no (in WezTerm's mux, not the core) | yes | contents only | no |
| Search | regex (`term/search.rs`) | no | regex | no | no |
| Reflow on resize | yes (80 to 120 to 40: rejoined) | yes | yes | no | yes |
| OSC 8 hyperlinks | stored per cell | stored | stored | no | no |
| Bracketed paste, mouse modes (1000-1006) | yes | yes | yes | yes | paste only |
| kitty keyboard protocol | yes (option) | yes (option) | yes | no | no |
| Alternate screen | yes | yes | yes | yes | yes |
| True colour, colon SGR | yes | yes | yes | no colon form | yes |
| Synchronized output (2026) | yes | yes | yes | unknown (cannot be asked) | unknown (cannot be asked) |
| Graphics in the core | none | sixel, iTerm2 (decoded in the core with `image`), kitty optional | sixel, kitty, iTerm2 behind a feature | none | none |
| OSC 52 policy | `Disabled`, `OnlyCopy` (default), `OnlyPaste`, `CopyPaste` | embedder handles | embedder handles | callback | none |
| Screen read-back (DECRQCRA), title report | neither | both behind options, off by default | neither | neither | neither |

Measured replies (`src/bin/features.rs`, `results/features.tsv`): alacritty answers DA1 `?6c`,
DA2, CPR, DECRQM, kitty keyboard query and OSC 10 colour (from the embedder); no XTVERSION, no
DECRQSS. wezterm answers the most (XTVERSION, DECRQSS). Alternate screen restored the main screen
on every core.

## Not verified, and why

- **Real-screen checks**: what vttest's remaining menus show, colours, cursor shapes and the
  drawing of box characters on a real display. This harness compares grids; it does not draw.
  Owner task below.
- **Real programs**: vim, tmux, htop, mc, less over a real SSH session. That belongs to M3 with
  the live test servers; nothing here ran a real program other than vttest and esctest.
- **Throughput on an idle machine**: every run shared the machine with load averages of 60 to
  190. The instruction counts are load independent; the MB/s numbers are not and are likely low
  for every core alike.
- **libghostty-vt**: not measured (needs Zig, which is not installed and was not to be installed).
- **Fuzzing depth**: 15 minutes per core finds shallow bugs only; it is not evidence that deeper
  ones do not exist. M3 fuzzes the product's own wrapper continuously.
- **Why invalid UTF-8 is slow in alacritty_terminal** (2.4 MB/s against 42 MB/s for valid text):
  measured, not profiled (`perf` is not installed).

## Owner tasks

- Optional: look at vttest on a real screen, especially the menus not automated here (3 character
  sets, 6 reports, 11 xterm extensions). The build in `third_party/vttest/vttest` works; a system
  copy would be `sudo dnf install vttest`.
- Optional: rerun `throughput` on an idle machine for clean MB/s numbers.
- Optional: install Zig to evaluate `libghostty-vt` as well.
