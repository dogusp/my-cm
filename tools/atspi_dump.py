#!/usr/bin/env python3
"""Dump the AT-SPI accessibility tree of a running application as JSON.

Shows what a screen reader such as Orca is told about my-cm: each element's role, name,
description, states and attributes. Run it inside tools/a11y-session.sh, which gives it a
private accessibility bus:

    tools/a11y-session.sh bash -c 'my-cm & sleep 3; python3 -I tools/atspi_dump.py --pid $!'
    python3 -I tools/atspi_dump.py --name io.github.dogusp.MyCm --max-children 50

First written for the toolkit measurements of M0 (research/m0/toolkit/tools/atspi_dump.py).

Only the GObject introspection bindings of at-spi2-core are needed (Atspi-2.0).
"""

from __future__ import annotations

import argparse
import json
import sys
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi  # noqa: E402  (must follow require_version)


def find_app(pid: int | None, name: str | None, timeout: float) -> Atspi.Accessible | None:
    deadline = time.monotonic() + timeout
    while True:
        desktop = Atspi.get_desktop(0)
        for i in range(desktop.get_child_count()):
            app = desktop.get_child_at_index(i)
            if app is None:
                continue
            try:
                if pid is not None and app.get_process_id() == pid:
                    return app
                if name is not None and app.get_name() == name:
                    return app
            except gi.repository.GLib.Error:
                continue
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.2)


def describe(node: Atspi.Accessible, depth: int, max_depth: int, max_children: int) -> dict:
    out: dict = {}
    try:
        out["role"] = node.get_role_name()
        out["name"] = node.get_name()
        description = node.get_description()
        if description:
            out["description"] = description
        states = node.get_state_set().get_states()
        out["states"] = sorted(Atspi.StateType(s).value_nick for s in states)
        attributes = node.get_attributes() or {}
        if attributes:
            out["attributes"] = dict(attributes)
        count = node.get_child_count()
        out["child_count"] = count
    except gi.repository.GLib.Error as error:
        out["error"] = str(error)
        return out
    if depth < max_depth and count:
        children = []
        for i in range(min(count, max_children)):
            child = node.get_child_at_index(i)
            if child is not None:
                children.append(describe(child, depth + 1, max_depth, max_children))
        out["children"] = children
        if count > max_children:
            out["children_truncated"] = count - max_children
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--pid", type=int, help="process id of the application")
    target.add_argument("--name", help="accessible name of the application")
    parser.add_argument("--max-depth", type=int, default=40)
    parser.add_argument("--max-children", type=int, default=200)
    parser.add_argument("--timeout", type=float, default=10.0, help="seconds to wait for the app")
    args = parser.parse_args()

    app = find_app(args.pid, args.name, args.timeout)
    if app is None:
        print("application not found on the accessibility bus", file=sys.stderr)
        return 1
    json.dump(describe(app, 0, args.max_depth, args.max_children), sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
