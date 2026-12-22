"""Compares the vttest screens the cores produced (results/vttest/<core>/).

For every screen, cores with identical text are grouped (A, B, ...), and the
same for the rendition rows; group A is the one alacritty is in. Prints a TSV.
Usage: python3 -I tools/compare_vttest.py results/vttest
"""

import pathlib
import sys

CORES = ["alacritty", "wezterm", "rio", "vt100", "avt"]


def split(path):
    text, _, rendition = path.read_text(encoding="utf-8").partition("--- rendition")
    return text, rendition


def groups(values):
    labels, out = {}, []
    for v in values:
        if v not in labels:
            labels[v] = chr(ord("A") + len(labels))
        out.append(labels[v])
    return out


def main():
    root = pathlib.Path(sys.argv[1])
    screens = sorted(p.name for p in (root / CORES[0]).glob("menu*.txt"))
    print("screen\ttext groups (" + ",".join(CORES) + ")\trendition groups")
    for name in screens:
        parts = [split(root / c / name) for c in CORES]
        text = groups([p[0] for p in parts])
        rend = groups([p[1] for p in parts])
        print(f"{name[:-4]}\t{''.join(text)}\t{''.join(rend)}")


main()
