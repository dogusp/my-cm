#!/usr/bin/env bash
# The automatic measurements of SPEC tests 1 and 4, each run RUNS times (default 3), plus the
# baseline (the window's own frame pacing with only a spinner animating). Raw JSON lines go to
# results/raw/; tools/summarize.py turns them into the tables in RESULTS.md.
#
#   tools/measure.sh                 everything, 60 s windows, 3 runs
#   DURATION=10 RUNS=1 tools/measure.sh surface     a quick look at test 1 only
#
# Frame timing means little on a busy machine, so before each run the script waits until no
# other spike (ours or the Slint one) is running, and then up to WAIT seconds (default 300)
# for the 1-minute load average to fall below MAX_LOAD (default 12, half the hardware threads
# of the measuring machine). It runs anyway after that and writes "loaded" in the console log;
# every result also carries the machine's own busy share and load average.
#
# Each run opens a 1600×1000 window on the current desktop and takes the keyboard focus while it
# runs; nothing typed is logged in these tests (src/app.rs, logs_input).
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
raw="$here/results/raw"
bin="$here/target/release/my-cm-spike-qt"
runs="${RUNS:-3}"
duration="${DURATION:-60}"
what="${1:-all}"
max_load="${MAX_LOAD:-12}"
wait_s="${WAIT:-300}"
mkdir -p "$raw"
[[ -x "$bin" ]] || { echo "build first: cargo build --release" >&2; exit 2; }

settle() {
    while pgrep -f 'target/release/my-cm-spike-(qt|slint) ' >/dev/null; do sleep 5; done
    local waited=0
    while awk -v m="$max_load" '{ exit !($1 >= m) }' /proc/loadavg && ((waited < wait_s)); do
        sleep 10
        waited=$((waited + 10))
        pgrep -f 'target/release/my-cm-spike-slint ' >/dev/null && { settle; return; }
    done
    if awk -v m="$max_load" '{ exit !($1 >= m) }' /proc/loadavg; then echo "   loaded"; fi
}

run() {
    local name="$1"
    shift
    settle
    echo "== $name ($(cut -d' ' -f1-3 /proc/loadavg))"
    # launch.py stamps CLOCK_MONOTONIC right before exec, for "launch to first frame".
    if ! timeout 600 python3 -I "$here/tools/launch.py" "$bin" "$@" >"$raw/$name.jsonl" 2>"$raw/$name.err"; then
        echo "   failed, see $raw/$name.err" >&2
    fi
    grep -h '"event":"summary"' "$raw/$name.jsonl" | cut -c1-240 || true
}

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "kernel: $(uname -r)"
    echo "cpu: $(lscpu | sed -n 's/^Model name: *//p')"
    echo "threads: $(nproc)"
    echo "kwin: $(kwin_wayland --version 2>/dev/null || echo unknown)"
    echo "qt: $(qmake6 -query QT_VERSION)"
    echo "session: ${XDG_SESSION_TYPE:-unknown} ${XDG_CURRENT_DESKTOP:-}"
    echo "loadavg: $(cat /proc/loadavg)"
    command -v nvidia-smi >/dev/null && nvidia-smi --query-gpu=name,driver_version --format=csv,noheader
    command -v kscreen-doctor >/dev/null && kscreen-doctor -o 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' \
        | grep -E '^Output|Geometry|Scale|\*!' | sed -E 's/Modes:.*([0-9]+:[0-9x@.]+\*!).*/current mode \1/'
} >"$raw/machine-$(date -u +%Y%m%dT%H%M%SZ).txt"

for n in $(seq "$runs"); do
    if [[ "$what" == all || "$what" == surface ]]; then
        for mode in partial scroll full; do
            run "surface-$mode-$n" --test surface --mode "$mode" --duration "$duration"
        done
    fi
    if [[ "$what" == all || "$what" == baseline ]]; then
        run "baseline-$n" --test baseline --duration "$duration"
    fi
    if [[ "$what" == all || "$what" == tree ]]; then
        run "tree-$n" --test tree
    fi
done
