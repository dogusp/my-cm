#!/usr/bin/env python3
"""Test 3 (screen reader), automated part: drive the spike and read its AT-SPI tree.

Run it through tools/run-a11y.sh, which starts it inside the private accessibility session of
the shared tools (../tools/a11y-session.sh) and cleans up after that session.

The spike runs with `--test control`: it takes commands on stdin (see README) and answers each
with a `{"ev":"done"}` line. After every step the AT-SPI tree is dumped with the shared
`tools/atspi_dump.py` and saved; then the checks of SPEC.md test 3 are evaluated against the
dumps and printed as JSON. The text field's content is read here with the Atspi Text interface,
because atspi_dump.py does not include text content.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi  # noqa: E402

HERE = Path(__file__).resolve().parent
DUMP = HERE.parent.parent / "tools" / "atspi_dump.py"


class App:
    def __init__(self, path: str) -> None:
        self.proc = subprocess.Popen(
            [path, "--test", "control"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self.log: list[dict] = []

    def wait_for(self, predicate, timeout: float = 15.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("the app exited")
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            self.log.append(event)
            if predicate(event):
                return event
        raise TimeoutError("no answer from the app")

    def command(self, cmd: str) -> dict:
        self.proc.stdin.write(cmd + "\n")
        self.proc.stdin.flush()
        return self.wait_for(lambda e: e.get("ev") == "done" and e.get("cmd") == cmd)

    def close(self) -> None:
        try:
            self.proc.stdin.write("quit\n")
            self.proc.stdin.flush()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
            self.proc.wait()


def dump(pid: int, path: Path) -> dict:
    out = subprocess.run(
        [sys.executable, "-I", str(DUMP), "--pid", str(pid), "--max-children", "400"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if out.returncode != 0:
        raise RuntimeError(f"atspi_dump failed: {out.stderr.strip()}")
    path.write_text(out.stdout)
    return json.loads(out.stdout)


def walk(node: dict, depth: int = 0):
    yield node, depth
    for child in node.get("children", []):
        yield from walk(child, depth + 1)


def find(tree: dict, role: str, name: str | None = None) -> list[dict]:
    return [n for n, _ in walk(tree) if n.get("role") == role and (name is None or n.get("name") == name)]


def field_text(pid: int, name: str) -> str | None:
    """The text of the editable text named `name`, through the Atspi Text interface."""
    desktop = Atspi.get_desktop(0)
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app is None or app.get_process_id() != pid:
            continue
        stack = [app]
        while stack:
            node = stack.pop()
            try:
                if node.get_role_name() in ("entry", "text") and node.get_name() == name:
                    text = node.get_text_iface()
                    if text is None:
                        return None
                    return Atspi.Text.get_text(text, 0, Atspi.Text.get_character_count(text))
                for j in range(node.get_child_count()):
                    child = node.get_child_at_index(j)
                    if child is not None:
                        stack.append(child)
            except gi.repository.GLib.Error:
                continue
    return None


def summarise_items(tree: dict) -> list[dict]:
    """Rows of the tree as the screen reader sees them."""
    items = []
    for t in find(tree, "tree"):
        for child, _ in walk(t):
            if child is t:
                continue
            if child.get("role") in ("tree item", "list item", "table row", "table cell"):
                items.append(
                    {
                        "role": child.get("role"),
                        "name": child.get("name"),
                        "states": child.get("states"),
                        "attributes": child.get("attributes", {}),
                    }
                )
    return items


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--app", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    app = App(args.app)
    pid = app.proc.pid
    results: dict = {"pid": pid, "checks": {}, "observed": {}}
    try:
        app.wait_for(lambda e: e.get("ev") == "first_frame")
        time.sleep(1.5)
        app.command("focus tree")
        time.sleep(0.7)
        d0 = dump(pid, out / "0-initial.json")

        app.command("expand 0")
        time.sleep(0.7)
        d1 = dump(pid, out / "1-expanded-first-folder.json")

        app.command("key down")
        time.sleep(0.7)
        d2 = dump(pid, out / "2-selection-moved-down.json")

        app.command("key right")  # expands the selected sub-folder
        time.sleep(0.7)
        d3 = dump(pid, out / "3-subfolder-expanded.json")

        app.command("tab 3")
        time.sleep(0.7)
        d4 = dump(pid, out / "4-tab-4-selected.json")

        app.command("focus field")
        app.command("type hello")
        time.sleep(0.7)
        d5 = dump(pid, out / "5-field-typed.json")
        typed = field_text(pid, "Filter")

        app.command("focus surface")
        time.sleep(0.7)
        d6 = dump(pid, out / "6-surface-focused.json")
    finally:
        app.close()
        (out / "app-log.jsonl").write_text("".join(json.dumps(e) + "\n" for e in app.log))

    roles = sorted({n.get("role") for n, _ in walk(d0)})
    results["observed"]["roles_present"] = roles
    trees = find(d0, "tree")
    results["observed"]["tree"] = [{"name": t.get("name"), "states": t.get("states"), "child_count": t.get("child_count")} for t in trees]
    items0, items1, items2, items3 = (summarise_items(d) for d in (d0, d1, d2, d3))
    results["observed"]["tree_items_initial_first3"] = items0[:3]
    results["observed"]["tree_items_after_expand_first3"] = items1[:3]
    results["observed"]["tree_items_after_key_down_first3"] = items2[:3]
    results["observed"]["tree_items_after_subfolder_expand_first4"] = items3[:4]
    results["observed"]["tree_item_counts"] = [len(items0), len(items1), len(items2), len(items3)]
    tablists = find(d4, "page tab list")
    results["observed"]["tab_list"] = [{"name": t.get("name"), "child_count": t.get("child_count")} for t in tablists]
    results["observed"]["tabs_after_select"] = [
        {"name": n.get("name"), "states": n.get("states")} for n in find(d4, "page tab")
    ]
    results["observed"]["text_fields"] = [
        {"role": n.get("role"), "name": n.get("name"), "states": n.get("states"), "attributes": n.get("attributes", {})}
        for n, _ in walk(d5)
        if n.get("role") in ("entry", "text", "password text")
    ]
    results["observed"]["field_text_via_atspi"] = typed
    surface = [n for n, _ in walk(d6) if n.get("name") == "Remote screen"]
    results["observed"]["surface"] = [{"role": n.get("role"), "states": n.get("states"), "description": n.get("description")} for n in surface]
    surface_unfocused = [n for n, _ in walk(d0) if n.get("name") == "Remote screen"]
    results["observed"]["surface_when_not_focused"] = [{"role": n.get("role"), "states": n.get("states")} for n in surface_unfocused]

    def has_state(item: dict, state: str) -> bool:
        return state in (item.get("states") or [])

    c = results["checks"]
    c["tree_role_tree"] = bool(trees)
    c["tree_items_role_tree_item"] = bool(items0) and all(i["role"] == "tree item" for i in items0)
    c["tree_items_have_level"] = bool(items0) and all("level" in i["attributes"] for i in items0)
    c["folder_collapsed_then_expanded"] = (
        bool(items0) and bool(items1) and has_state(items0[0], "collapsed") and has_state(items1[0], "expanded")
    )
    c["expand_adds_children"] = len(items1) > len(items0)
    c["selected_follows"] = (
        len(items2) > 1 and has_state(items2[1], "selected") and not has_state(items2[0], "selected")
    )
    c["tabs_page_tab_list"] = bool(tablists)
    tabs = results["observed"]["tabs_after_select"]
    c["selected_tab_is_4"] = len(tabs) == 8 and has_state(tabs[3], "selected") and not has_state(tabs[0], "selected")
    fields = results["observed"]["text_fields"]
    c["text_field_editable_with_label"] = any(f["name"] == "Filter" and has_state(f, "editable") for f in fields)
    c["text_field_content_updates"] = typed == "hello"
    surf = results["observed"]["surface"]
    c["surface_named"] = bool(surf)
    c["surface_focused_state"] = any(has_state(s, "focused") for s in surf)
    c["surface_focusable_when_not_focused"] = any(has_state(s, "focusable") for s in results["observed"]["surface_when_not_focused"])
    print(json.dumps(results, indent=1))
    (out / "summary.json").write_text(json.dumps(results, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
