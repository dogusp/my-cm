"""Tests for the PreToolUse hook (main-only.py).

Run from the repository root:
    python3 -I -m unittest discover -s .claude/hooks -p 'test_*.py'
"""

import json
import os
import subprocess
import sys
import unittest

HOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "main-only.py")


class MainOnlyTest(unittest.TestCase):
    def run_hook(self, stdin):
        """Run the hook; return (exit code, parsed output or None)."""
        if not isinstance(stdin, str):
            stdin = json.dumps(stdin)
        done = subprocess.run(
            [sys.executable, "-I", HOOK], input=stdin, capture_output=True, text=True, timeout=20
        )
        self.assertEqual(done.stderr, "", "the hook must never print a traceback")
        output = json.loads(done.stdout) if done.stdout.strip() else None
        return done.returncode, output

    def test_worktree_isolation_is_denied(self):
        code, output = self.run_hook({"tool_name": "Agent", "tool_input": {"isolation": "worktree"}})
        self.assertEqual(code, 0)
        decision = output["hookSpecificOutput"]
        self.assertEqual(decision["hookEventName"], "PreToolUse")
        self.assertEqual(decision["permissionDecision"], "deny")
        self.assertIn("main only", decision["permissionDecisionReason"])

    def test_agent_without_isolation_is_allowed(self):
        for tool_input in ({}, {"isolation": None}, {"prompt": "x"}, None):
            with self.subTest(tool_input=tool_input):
                self.assertEqual(self.run_hook({"tool_name": "Agent", "tool_input": tool_input}), (0, None))

    def test_other_isolation_is_allowed(self):
        self.assertEqual(self.run_hook({"tool_name": "Agent", "tool_input": {"isolation": "remote"}}), (0, None))

    def test_other_tools_are_ignored(self):
        self.assertEqual(self.run_hook({"tool_name": "Bash", "tool_input": {"isolation": "worktree"}}), (0, None))

    def test_bad_stdin_allows(self):
        for stdin in ("not json", "", "[]", "123", '{"tool_name": "Agent", "tool_input": "x"}'):
            with self.subTest(stdin=stdin):
                self.assertEqual(self.run_hook(stdin), (0, None))


if __name__ == "__main__":
    unittest.main()
