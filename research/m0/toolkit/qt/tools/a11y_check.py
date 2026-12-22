#!/usr/bin/env python3
"""SPEC test 3 for the Qt spike: walk the AT-SPI tree, check the roles, names and states the
spec asks for, act through AT-SPI (expand a folder, change the tab, type into the field) and
check that the tree reports the change.

Run inside the private accessibility session (../../tools/a11y-session.sh), see README.md:

    a11y-session.sh bash -c 'SPIKE & python3 -I tools/a11y_check.py --pid $! --out DIR'

Prints one JSON object with every check and its evidence; exit status 0 when all passed.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

import warnings

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib  # noqa: E402


# Typed through AT-SPI into the text field: Turkish letters, dotted and dotless i in both cases.
TYPED = "ssh user@server.example.test ğüşıöç İI"


def find_app(pid: int, timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        desktop = Atspi.get_desktop(0)
        for i in range(desktop.get_child_count()):
            app = desktop.get_child_at_index(i)
            try:
                if app is not None and app.get_process_id() == pid:
                    return app
            except GLib.Error:
                pass
        time.sleep(0.2)
    return None


def action_name(node, i: int) -> str:
    # Qt answers GetName but not GetLocalizedName; get_action_name is the deprecated spelling
    # of the former and still works.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return Atspi.Action.get_action_name(node, i)


def info(node) -> dict:
    states = node.get_state_set().get_states()
    out = {
        "role": node.get_role_name(),
        "name": node.get_name(),
        "states": sorted(Atspi.StateType(s).value_nick for s in states),
    }
    desc = node.get_description()
    if desc:
        out["description"] = desc
    attrs = node.get_attributes() or {}
    if attrs:
        out["attributes"] = dict(attrs)
    rels = []
    for rel in node.get_relation_set() or []:
        targets = [rel.get_target(i).get_name() for i in range(rel.get_n_targets())]
        rels.append({"type": rel.get_relation_type().value_nick, "targets": targets})
    if rels:
        out["relations"] = rels
    if node.get_action_iface() is not None:
        out["actions"] = [action_name(node, i) for i in range(Atspi.Action.get_n_actions(node))]
    return out


def walk(node, depth=0, max_depth=30):
    yield node
    if depth >= max_depth:
        return
    try:
        count = node.get_child_count()
    except GLib.Error:
        return
    for i in range(count):
        child = node.get_child_at_index(i)
        if child is not None:
            yield from walk(child, depth + 1, max_depth)


def find(app, role: str, name: str | None = None):
    for node in walk(app):
        try:
            if node.get_role_name() == role and (name is None or node.get_name() == name):
                return node
        except GLib.Error:
            continue
    return None


def children(node):
    return [c for c in (node.get_child_at_index(i) for i in range(node.get_child_count())) if c]


def do_action(node, wanted: tuple[str, ...]) -> str | None:
    if node.get_action_iface() is None:
        return None
    for i in range(Atspi.Action.get_n_actions(node)):
        name = action_name(node, i)
        if name.lower() in wanted:
            Atspi.Action.do_action(node, i)
            return name
    return None


def snapshot(app) -> dict:
    tree = find(app, "tree", "Connections")
    tabs = find(app, "page tab list", "Sessions")
    field = None
    for node in walk(app):
        try:
            if node.get_name() == "Quick connect" and node.get_role_name() in ("text", "entry"):
                field = node
                break
        except GLib.Error:
            continue
    surface = None
    for node in walk(app):
        try:
            if node.get_name().startswith("Remote screen of"):
                surface = node
                break
        except GLib.Error:
            continue
    snap = {
        "tree": info(tree) if tree else None,
        "tree_rows": [info(c) for c in children(tree)][:12] if tree else [],
        "all_tree_rows": [info(c) for c in children(tree)] if tree else [],
        "tree_row_count": tree.get_child_count() if tree else 0,
        "tabs": info(tabs) if tabs else None,
        "tab_items": [info(c) for c in children(tabs)] if tabs else [],
        "field": info(field) if field else None,
        "field_text": None,
        "surface": info(surface) if surface else None,
    }
    if field is not None and field.get_text_iface() is not None:
        snap["field_text"] = Atspi.Text.get_text(field, 0, Atspi.Text.get_character_count(field))
    return snap


def check(results: list, name: str, ok: bool, evidence) -> None:
    results.append({"check": name, "pass": bool(ok), "evidence": evidence})


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args()

    app = find_app(args.pid, args.timeout)
    if app is None:
        print(json.dumps({"error": "application not found on the accessibility bus"}))
        return 1
    time.sleep(1.0)
    before = snapshot(app)
    results: list = []

    tree_rows = before["tree_rows"]
    first = tree_rows[0] if tree_rows else {}
    check(results, "tree role", before["tree"] and before["tree"]["role"] == "tree", before["tree"])
    check(results, "tree rows exist", len(tree_rows) > 0, f"{before['tree_row_count']} children")
    check(results, "row role is 'tree item'", first.get("role") == "tree item", first.get("role"))
    check(results, "row has a level attribute", "level" in first.get("attributes", {}), first.get("attributes"))
    check(results, "folder row expandable + collapsed", "expandable" in first.get("states", [])
          and "expanded" not in first.get("states", []), first.get("states"))
    check(results, "page tab list", before["tabs"] is not None, before["tabs"])
    tab_roles = {t["role"] for t in before["tab_items"]}
    check(results, "8 page tabs", len(before["tab_items"]) == 8 and tab_roles == {"page tab"}, sorted(tab_roles))
    selected = [t["name"] for t in before["tab_items"] if "selected" in t["states"]]
    check(results, "one selected tab", selected == ["Session 1"], selected)
    field = before["field"] or {}
    check(results, "text field role + editable", field.get("role") == "text" and "editable" in field.get("states", []), field)
    labelled = [r for r in field.get("relations", []) if r["type"] == "labelled-by"]
    check(results, "text field labelled-by its label", bool(labelled), field.get("relations"))
    surface = before["surface"] or {}
    check(results, "surface named + focusable", bool(surface.get("name")) and "focusable" in surface.get("states", []), surface)

    # Act through AT-SPI and look again.
    tree = find(app, "tree", "Connections")
    action_used = None
    if tree is not None and tree.get_child_count():
        action_used = do_action(children(tree)[0], ("toggle", "press"))
    tabs = find(app, "page tab list", "Sessions")
    tab_action = None
    if tabs is not None and tabs.get_child_count() >= 3:
        tab_action = do_action(children(tabs)[2], ("press", "click", "toggle"))
    field_node = None
    for node in walk(app):
        if node.get_name() == "Quick connect" and node.get_role_name() == "text":
            field_node = node
            break
    typed = False
    if field_node is not None:
        if field_node.get_editable_text_iface() is not None:
            typed = Atspi.EditableText.insert_text(field_node, 0, TYPED, len(TYPED.encode()))
    time.sleep(1.5)
    after = snapshot(app)

    first_after = after["tree_rows"][0] if after["tree_rows"] else {}
    check(results, f"expand via AT-SPI action ({action_used})", "expanded" in first_after.get("states", []), first_after.get("states"))
    check(results, "tree reports more rows after expand", after["tree_row_count"] > before["tree_row_count"],
          {"before": before["tree_row_count"], "after": after["tree_row_count"]})
    child = next((r for r in after["all_tree_rows"] if r["name"] == "Group 01-01"), {})
    check(results, "expanded child row has level 2", child.get("attributes", {}).get("level") == "2", child)
    selected_after = [t["name"] for t in after["tab_items"] if "selected" in t["states"]]
    check(results, f"tab change via AT-SPI action ({tab_action})", selected_after == ["Session 3"], selected_after)
    check(results, "surface name follows the tab", (after["surface"] or {}).get("name") == "Remote screen of Session 3",
          (after["surface"] or {}).get("name"))
    check(results, "typed text reported", typed and after["field_text"] == TYPED, after["field_text"])

    print(json.dumps({"results": results, "before": before, "after": after}, ensure_ascii=False, indent=1))
    return 0 if all(r["pass"] for r in results) else 3


if __name__ == "__main__":
    sys.exit(main())
