"""Splits esctest results into feature families, per core.

Reads the esctest2 test sources (as text, without running them) to learn
which tests use left/right margins, and the combined logs written by
src/bin/esctest.rs to learn each test's outcome.

Usage: python3 -I tools/classify_esctest.py third_party/esctest2/esctest results/raw TAG...
where TAG is a log name such as `alacritty` or `vt100-cpr-assisted`.
"""

import os
import re
import sys

RECT = ("DECCRA", "DECFRA", "DECERA", "DECSERA", "DECCARA", "DECRARA")
REPORTS = (
    "DATests", "DA2Tests", "DECDSRTests", "DECRQMTests", "DECRQSSTests", "DECIDTests",
    "XtermWinopsTests", "XtermSaveTests", "ChangeColorTests", "ChangeDynamicColorTests",
    "ChangeSpecialColorTests", "ResetColorTests", "ResetSpecialColorTests", "SMTitleTests",
    "ManipulateSelectionDataTests", "S8C1TTests",
)
VT420_EDIT = ("DECSELTests", "DECSEDTests", "DECBITests", "DECFITests", "DECICTests", "DECDCTests")
MARGIN_WORDS = re.compile(r"DECSLRM|DECLRMM|set_all|lr_with_cr|LeftRight|left_margin|right_margin")


def margin_tests(src_dir):
    """Names (Class.test_x) of tests whose body mentions left/right margins."""
    found = set()
    for fn in os.listdir(os.path.join(src_dir, "tests")):
        if not fn.endswith(".py"):
            continue
        text = open(os.path.join(src_dir, "tests", fn), encoding="utf-8").read()
        cls = None
        body_name = None
        body = []
        for line in text.splitlines() + ["def _end():"]:
            m = re.match(r"class (\w+)", line)
            d = re.match(r"\s+def (test_\w+)", line) or re.match(r"\s*def (\w+)", line)
            if m or d:
                if body_name and cls and MARGIN_WORDS.search("\n".join(body)):
                    found.add(body_name)
                body_name = None
                body = []
            if m:
                cls = m.group(1)
            elif d and d.group(1).startswith("test_"):
                body_name = d.group(1)
            if body_name:
                body.append(line)
    return found


def family(test, margins):
    group, name = test.split(".", 1)
    if any(group.startswith(r) for r in RECT):
        return "VT420 rectangle operations"
    if group in REPORTS:
        return "reports, colours, window ops"
    if group in VT420_EDIT:
        return "VT420 editing and protection"
    if name in margins:
        return "left/right margins (DECSLRM)"
    return "core emulation (cursor, erase, scroll, modes, SGR)"


def outcomes(log):
    res = {}
    current = None
    for line in open(log, encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("Run test: "):
            current = line[len("Run test: "):].strip()
            res[current] = "fail?"
        elif current and line == "Passed.":
            res[current] = "pass"
        elif current and line.startswith("Fails as expected"):
            res[current] = "xterm-bug"
        elif current and line.startswith("*** TEST"):
            res[current] = "fail"
        elif current and "Should have failed" in line:
            # esctest lists it as a known xterm bug; it is left out of every
            # core's count, whatever the outcome, so the totals match.
            res[current] = "xterm-bug"
    return res


def main():
    src, raw, tags = sys.argv[1], sys.argv[2], sys.argv[3:]
    margins = margin_tests(src)
    fams = {}
    for tag in tags:
        for test, out in outcomes(os.path.join(raw, f"esctest-{tag}.log")).items():
            f = family(test, margins)
            fams.setdefault(f, {}).setdefault(tag, {"pass": 0, "total": 0})
            if out == "xterm-bug":
                continue
            fams[f][tag]["total"] += 1
            if out == "pass":
                fams[f][tag]["pass"] += 1
    print("family\t" + "\t".join(tags))
    for f in sorted(fams):
        cells = []
        for tag in tags:
            c = fams[f].get(tag, {"pass": 0, "total": 0})
            cells.append(f"{c['pass']}/{c['total']}")
        print(f + "\t" + "\t".join(cells))


main()
