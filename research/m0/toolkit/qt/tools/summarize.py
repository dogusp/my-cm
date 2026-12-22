#!/usr/bin/env python3
"""Summarise results/raw/*.jsonl (written by tools/measure.sh) into Markdown tables: every run,
and the median run of each measurement (SPEC: run three times, report the median run).

    python3 -I tools/summarize.py [results/raw]
"""

from __future__ import annotations

import json
import pathlib
import re
import statistics
import sys


def summaries(raw: pathlib.Path):
    for path in sorted(raw.glob("*.jsonl")):
        for line in path.read_text().splitlines():
            if '"event":"summary"' in line:
                yield path.stem, json.loads(line)


def median_run(runs: list[tuple[str, dict]], key) -> tuple[str, dict]:
    ordered = sorted(runs, key=lambda r: key(r[1]))
    return ordered[(len(ordered) - 1) // 2]


def fmt(v, digits=1):
    if v is None:
        return "–"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def surface_table(runs):
    print("| run | fps shown | swaps/s | interval p50 / p99 / max ms | dropped | publish→swap p50 / p99 ms "
          "| process CPU s/s | main thread ms/s | render thread ms/s | machine busy | pass |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for name, s in runs:
        i, c = s["interval_ms"], s.get("cpu") or {}
        lat = s["publish_to_swap_ms"]
        main = (c.get("main_thread") or {}).get("run_ms_per_s")
        render = (c.get("render_thread") or {}).get("run_ms_per_s")
        print(f"| {name} | {fmt(s['fps_presented'])} | {fmt(s['swaps_per_s'])} | {fmt(i['p50'])} / {fmt(i['p99'])} / {fmt(i['max'])} "
              f"| {s['dropped']} of {s['produced']} ({fmt(s['dropped_pct'], 2)} %) | {fmt(lat['p50'])} / {fmt(lat['p99'])} "
              f"| {fmt(c.get('process_total_s_per_s'), 3)} | {fmt(main)} | {fmt(render)} | {fmt(c.get('machine_busy_pct'))} % | {fmt(s['pass'])} |")


def main() -> int:
    raw = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent.parent / "results" / "raw")
    groups: dict[str, list[tuple[str, dict]]] = {}
    for name, s in summaries(raw):
        group = re.sub(r"-\d+$", "", name)
        groups.setdefault(group, []).append((name, s))

    for mode in ("partial", "scroll", "full"):
        runs = groups.get(f"surface-{mode}", [])
        if not runs:
            continue
        print(f"\n### Test 1, mode `{mode}`\n")
        surface_table(runs)
        name, _ = median_run(runs, lambda s: s["fps_presented"])
        print(f"\nMedian run (by fps shown): `{name}`")

    runs = groups.get("baseline", [])
    if runs:
        print("\n### Baseline: only a spinner animates\n")
        print("| run | fps | interval p50 / p99 / max ms | intervals over 20 ms | machine busy |")
        print("|---|---|---|---|---|")
        for name, s in runs:
            b = s["baseline_spinner"]
            i = b["interval_ms"]
            print(f"| {name} | {fmt(b['fps'])} | {fmt(i['p50'])} / {fmt(i['p99'])} / {fmt(i['max'])} | {b['over_20ms']} of {i['count']} "
                  f"| {fmt((s.get('cpu') or {}).get('machine_busy_pct'))} % |")
        name, _ = median_run(runs, lambda s: s["baseline_spinner"]["interval_ms"]["p99"])
        print(f"\nMedian run (by p99): `{name}`")

    runs = groups.get("tree", [])
    if runs:
        print("\n### Test 4: the 10,020-node tree\n")
        print("| run | launch→first frame ms | RSS start / expanded MiB | expand all: call / max gap ms "
              "| collapse all: call / max gap ms | steady scroll p50 / p99 / max ms | flicks p50 / p99 / max ms | machine busy |")
        print("|---|---|---|---|---|---|---|---|")
        for name, s in runs:
            st = s["startup"]
            ex, co = s["expand_all"], s["collapse_all"]
            sc, fl = s["scroll_steady_5000px_s"]["interval_ms"], s["scroll_flicks"]["interval_ms"]
            busy = (s.get("cpu_whole_test") or {}).get("machine_busy_pct")
            print(f"| {name} | {fmt(st.get('launch_to_first_frame_ms'), 0)} | {s['rss_kib_after_start'] / 1024:.0f} / {s['rss_kib_all_expanded'] / 1024:.0f} "
                  f"| {fmt(ex['call_ms'])} / {fmt(ex['max_frame_gap_ms'])} | {fmt(co['call_ms'])} / {fmt(co['max_frame_gap_ms'])} "
                  f"| {fmt(sc['p50'])} / {fmt(sc['p99'])} / {fmt(sc['max'])} | {fmt(fl['p50'])} / {fmt(fl['p99'])} / {fmt(fl['max'])} | {fmt(busy)} % |")
        name, _ = median_run(runs, lambda s: s["scroll_steady_5000px_s"]["interval_ms"]["p99"])
        print(f"\nMedian run (by steady-scroll p99): `{name}`")
        firsts = [s["startup"].get("launch_to_first_frame_ms") for _, s in runs if s["startup"].get("launch_to_first_frame_ms")]
        if firsts:
            print(f"Launch to first frame, median of {len(firsts)}: {statistics.median(firsts):.0f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
