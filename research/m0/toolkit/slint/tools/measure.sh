#!/usr/bin/env bash
# Runs the timed measurements of SPEC.md (tests 1 and 4) three times each, with the release
# build, and writes the raw JSON lines to results/raw/<stamp>/. Then prints the summaries.
#
#   tools/measure.sh [screen|tree|all] [--seconds N] [--runs N] [--max-load L] [--wait S]
#   tools/measure.sh rerun <results/raw/stamp> <run name>... [--max-load L] [--wait S]
#
# `rerun` repeats single runs (e.g. screen-scroll-3, tree-2) of an earlier series into the same
# folder; the earlier output is kept as <name>.superseded.jsonl.txt (ignored by summarize.py).
#
# Because frame timing is meaningless on a saturated machine, each run first waits until the
# 1-minute load average is below --max-load (default 6, a quarter of 24 hardware threads) for
# up to --wait seconds (default 1800), and records the load and the busiest processes before
# and after the run. A run that had to start above the limit is marked "loaded": true.
# No other my-cm spike window (this one or the Qt one) may be measuring at the same time; the
# script waits for those too.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
bin="$here/target/release/my-cm-spike-slint"
what="${1:-all}"
shift || true
rerun_dir=""
rerun_names=()
if [[ "$what" == rerun ]]; then
    rerun_dir="$(cd "${1:?rerun needs the folder}" && pwd)"
    shift
    while [[ $# -gt 0 && "$1" != --* ]]; do
        rerun_names+=("$1")
        shift
    done
fi
seconds=60
runs=3
max_load=6
wait_s=1800
while [[ $# -gt 0 ]]; do
    case "$1" in
        --seconds) seconds="$2"; shift 2 ;;
        --runs) runs="$2"; shift 2 ;;
        --max-load) max_load="$2"; shift 2 ;;
        --wait) wait_s="$2"; shift 2 ;;
        *) echo "unknown argument $1" >&2; exit 2 ;;
    esac
done

[[ -x "$bin" ]] || { echo "build first: cargo build --release" >&2; exit 1; }
if [[ -n "$rerun_dir" ]]; then
    out="$rerun_dir"
else
    out="$here/results/raw/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$out"
fi

load1() { cut -d' ' -f1 /proc/loadavg; }

other_spike_running() {
    # Any window of the Qt candidate, or another measurement of this one (our own runs are
    # sequential, so none of ours is running while we wait).
    pgrep -f 'my-cm-spike-qt|my-cm-spike-slint .*--test (screen|tree)' >/dev/null 2>&1
}

wait_quiet() {
    local waited=0
    while :; do
        if ! other_spike_running && awk -v l="$(load1)" -v m="$max_load" 'BEGIN { exit !(l < m) }'; then
            echo false
            return
        fi
        if (( waited >= wait_s )); then
            echo true
            return
        fi
        sleep 10
        waited=$((waited + 10))
    done
}

snapshot() {
    local file="$1"
    {
        echo "loadavg: $(cat /proc/loadavg)"
        ps -eo pcpu,etimes,comm --sort=-pcpu | head -12
    } >"$file"
}

run_one() {
    local name="$1"
    shift
    local loaded
    loaded="$(wait_quiet)"
    snapshot "$out/$name.before.txt"
    echo "{\"ev\":\"conditions\",\"loaded\":$loaded,\"loadavg_before\":\"$(cat /proc/loadavg)\"}" >"$out/$name.jsonl"
    "$bin" "$@" >>"$out/$name.jsonl" 2>"$out/$name.stderr" || echo "{\"ev\":\"error\",\"message\":\"exit status $?\"}" >>"$out/$name.jsonl"
    echo "{\"ev\":\"conditions\",\"loadavg_after\":\"$(cat /proc/loadavg)\"}" >>"$out/$name.jsonl"
    snapshot "$out/$name.after.txt"
    echo "$name: done (loaded=$loaded)"
}

if [[ "$what" == rerun ]]; then
    for name in "${rerun_names[@]}"; do
        [[ -f "$out/$name.jsonl" ]] && mv "$out/$name.jsonl" "$out/$name.superseded.jsonl.txt"
        case "$name" in
            screen-*-[0-9]*)
                mode="${name#screen-}"
                mode="${mode%-*}"
                run_one "$name" --test screen --mode "$mode" --seconds "$seconds" --warmup 3
                echo "{\"ev\":\"conditions\",\"repeated\":true}" >>"$out/$name.jsonl"
                ;;
            tree-[0-9]*)
                run_one "$name" --test tree
                echo "{\"ev\":\"conditions\",\"repeated\":true}" >>"$out/$name.jsonl"
                ;;
            *) echo "unknown run name $name" >&2; exit 2 ;;
        esac
    done
fi
if [[ "$what" == screen || "$what" == all ]]; then
    for mode in partial scroll full; do
        for i in $(seq "$runs"); do
            run_one "screen-$mode-$i" --test screen --mode "$mode" --seconds "$seconds" --warmup 3
        done
    done
fi
if [[ "$what" == tree || "$what" == all ]]; then
    for i in $(seq "$runs"); do
        run_one "tree-$i" --test tree
    done
fi

python3 -I "$here/tools/summarize.py" "$out"
