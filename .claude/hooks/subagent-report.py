#!/usr/bin/env python3
"""SubagentStop hook: an agent may not stop before it has reported back.

Agents of this project hand their final report to the main session: a
SubagentHandback call (any length: handing back is an explicit decision),
or a final text of at least MIN_REPORT_CHARS written after the agent's
last tool call. When an agent stops without either, the main session would
wait for a result that never comes, so this hook blocks the stop once with
the instruction to write the report.

It never blocks twice in a row (stop_hook_active), leaves alone the
built-in agents whose answers are legitimately short, and lets the agent
stop whenever it cannot tell, so it cannot trap an agent in a loop.

Tests: python3 -I -m unittest discover -s .claude/hooks -p 'test_*.py'
"""

import json
import os
import sys

MIN_REPORT_CHARS = 200

# Built-in agents that answer a question rather than report on work done.
SHORT_ANSWER_AGENTS = frozenset(
    {"Explore", "Plan", "claude-code-guide", "statusline-setup", "web-fetch"}
)

REASON = (
    "You are stopping without a final report, so the main session would wait "
    "for nothing. Before you stop, deliver your report now: what you changed "
    "(files), the commands you ran with their real results (failures with "
    "output), what you decided and why, and anything left undone. If you have "
    "a handback tool, send the report with it."
)


def transcript_path(data):
    """Return the agent's own transcript, or None when it cannot be found."""
    path = data.get("agent_transcript_path")
    if path and os.path.isfile(path):
        return path
    agent_id = data.get("agent_id")
    parent = data.get("transcript_path")
    if agent_id and parent:
        base = os.path.splitext(parent)[0]
        guess = os.path.join(base, "subagents", f"agent-{agent_id}.jsonl")
        if os.path.isfile(guess):
            return guess
    return None


def has_report(path):
    """True when the transcript holds a handback or a long text after the last tool call."""
    last_text = ""
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict) or entry.get("type") != "assistant":
                continue
            message = entry.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, list):
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    if block.get("name") == "SubagentHandback":
                        return True
                    # Text written before a tool call is narration, not the report.
                    last_text = ""
                elif block.get("type") == "text":
                    text = block.get("text")
                    if isinstance(text, str) and text.strip():
                        last_text = text
    return len(last_text.strip()) >= MIN_REPORT_CHARS


def main():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    if not isinstance(data, dict) or data.get("stop_hook_active"):
        return 0
    if data.get("agent_type") in SHORT_ANSWER_AGENTS:
        return 0
    path = transcript_path(data)
    if path is None:
        return 0
    try:
        if has_report(path):
            return 0
    except OSError:
        return 0
    print(json.dumps({"decision": "block", "reason": REASON}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
