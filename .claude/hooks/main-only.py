#!/usr/bin/env python3
"""PreToolUse hook: my-cm is developed on `main` only.

Denies an Agent call that asks for worktree isolation, so every agent works in the main
checkout. (Branch and worktree commands themselves are denied by the permission rules in
.claude/settings.json.)

Reads the hook's JSON on stdin; prints the hook's JSON answer on stdout.
"""

import json
import sys


def main():
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    if not isinstance(event, dict) or event.get("tool_name") != "Agent":
        return 0
    tool_input = event.get("tool_input")
    if isinstance(tool_input, dict) and tool_input.get("isolation") == "worktree":
        json.dump(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        "my-cm is developed on main only: no worktrees, no feature branches. "
                        "Start the agent without isolation."
                    ),
                }
            },
            sys.stdout,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
