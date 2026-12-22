#!/usr/bin/env python3
"""Summarise a results/raw/<stamp>/ folder written by tools/measure.sh.

For each test and mode it lists every run and picks the median run (SPEC.md: "run each
measurement three times and report the median run"): for the remote screen the run with the
median p99 interval, for the tree the run with the median scroll p99 interval.
Prints Markdown tables and writes summary.json next to the raw files.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def load(path: Path) -> dict:
    runs = {"conditions": {}, "summary": None, "first_frame": None, "gl": None, "errors": []}
    for line in path.read_text().splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev = e.get("ev")
        if ev == "conditions":
            runs["conditions"].update({k: v for k, v in e.items() if k != "ev"})
        elif ev == "summary":
            runs["summary"] = e
        elif ev == "first_frame":
            runs["first_frame"] = e
        elif ev == "gl":
            runs["gl"] = e.get("info")
        elif ev == "error":
            runs["errors"].append(e.get("message"))
    return runs


def monitor(summary: dict) -> str:
    m = summary.get("monitor") or {}
    if not m:
        return "?"
    return f"{m.get('name')} {m.get('refresh_mhz', 0) / 1000:.2f} Hz"


def median_run(items: list[tuple[str, dict]], key) -> tuple[str, dict] | None:
    valid = [(n, r) for n, r in items if r["summary"]]
    if not valid:
        return None
    valid.sort(key=lambda nr: key(nr[1]["summary"]))
    return valid[len(valid) // 2]


def main() -> int:
    folder = Path(sys.argv[1])
    files = sorted(folder.glob("*.jsonl"))
    data = {f.stem: load(f) for f in files}
    report: dict = {"screen": {}, "tree": {}}
    lines: list[str] = []

    for mode in ("partial", "scroll", "full"):
        items = [(n, r) for n, r in data.items() if n.startswith(f"screen-{mode}-")]
        if not items:
            continue
        lines.append(f"\n### Remote screen, mode `{mode}`\n")
        lines.append("| run | fps | p50 ms | p99 ms | max ms | dropped % | upload p99 ms | CPU iface ms/s | CPU main ms/s | presented p99 ms | discarded | monitor | load before | loaded |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for n, r in sorted(items):
            s = r["summary"]
            c = r["conditions"]
            if not s:
                lines.append(f"| {n} | error: {r['errors']} |")
                continue
            iv = s["interval_content"]
            p = s["presentation"]
            lines.append(
                f"| {n} | {s['fps']:.2f} | {iv['p50_ms']:.2f} | {iv['p99_ms']:.2f} | {iv['max_ms']:.2f} | "
                f"{s['dropped_pct']:.2f} | {s['upload_cpu_ms']['p99_ms']:.2f} | {s['cpu_interface_ms_per_s']:.1f} | "
                f"{s['cpu_main_thread_ms_per_s']['total']:.1f} | {p['interval']['p99_ms']:.2f} | {p['discarded']} | "
                f"{monitor(s)} | {c.get('loadavg_before', '').split(' ')[0]} | {c.get('loaded')}{' (repeated)' if c.get('repeated') else ''} |"
            )
        med = median_run(items, lambda s: s["interval_content"]["p99_ms"])
        if med:
            report["screen"][mode] = {"median_run": med[0], "summary": med[1]["summary"], "conditions": med[1]["conditions"]}
            lines.append(f"\nMedian run (by p99 interval): `{med[0]}`")

    items = [(n, r) for n, r in data.items() if n.startswith("tree-")]
    if items:
        lines.append("\n### Big tree\n")
        lines.append("| run | first frame ms | RSS start MiB | RSS expanded MiB | expand-all to frame ms | collapse-all to frame ms | scroll px/s | scroll p50 | scroll p99 | scroll max | flick p99 | flick max | presented scroll p99 | monitor | load before | loaded |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for n, r in sorted(items):
            s = r["summary"]
            c = r["conditions"]
            ff = r["first_frame"] or {}
            if not s:
                lines.append(f"| {n} | error: {r['errors']} |")
                continue
            sc = s["scroll"]["interval"]
            fl = s["flicks"]["interval"]
            lines.append(
                f"| {n} | {ff.get('since_main_ms', float('nan')):.0f} | {s['rss_start_kib'] / 1024:.1f} | {s['rss_expanded_kib'] / 1024:.1f} | "
                f"{s['expand_all_until_frame_ms']:.1f} | {s['collapse_all_until_frame_ms']:.1f} | {s['scroll']['px_per_s']:.0f} | "
                f"{sc['p50_ms']:.2f} | {sc['p99_ms']:.2f} | {sc['max_ms']:.2f} | {fl['p99_ms']:.2f} | {fl['max_ms']:.2f} | "
                f"{s['scroll']['presented_interval']['p99_ms']:.2f} | {monitor(s)} | {c.get('loadavg_before', '').split(' ')[0]} | {c.get('loaded')}{' (repeated)' if c.get('repeated') else ''} |"
            )
        med = median_run(items, lambda s: s["scroll"]["interval"]["p99_ms"])
        if med:
            report["tree"] = {"median_run": med[0], "summary": med[1]["summary"], "first_frame": med[1]["first_frame"], "conditions": med[1]["conditions"]}
            lines.append(f"\nMedian run (by scroll p99 interval): `{med[0]}`")

    gl = next((r["gl"] for r in data.values() if r["gl"]), None)
    report["gl"] = gl
    print(f"GL: {gl}")
    print("\n".join(lines))
    (folder / "summary.json").write_text(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
