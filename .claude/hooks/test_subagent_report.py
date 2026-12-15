"""Tests for the SubagentStop hook (subagent-report.py).

Run from the repository root:
    python3 -I -m unittest discover -s .claude/hooks -p 'test_*.py'
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

HOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "subagent-report.py")
LONG = "x" * 250


def assistant(*blocks):
    return {"type": "assistant", "message": {"content": list(blocks)}}


def text(value):
    return {"type": "text", "text": value}


def tool(name, tool_input=None):
    return {"type": "tool_use", "name": name, "input": tool_input if tool_input is not None else {}}


class HookTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def transcript(self, *lines, name="agent.jsonl"):
        """Write transcript lines (dicts or raw strings) and return the path."""
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as out:
            for line in lines:
                out.write((line if isinstance(line, str) else json.dumps(line)) + "\n")
        return path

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

    def assert_blocks(self, stdin):
        code, output = self.run_hook(stdin)
        self.assertEqual(code, 0)
        self.assertIsNotNone(output, "expected the stop to be blocked")
        self.assertEqual(output["decision"], "block")
        self.assertIn("final report", output["reason"])

    def assert_allows(self, stdin):
        code, output = self.run_hook(stdin)
        self.assertEqual(code, 0)
        self.assertIsNone(output, "expected the stop to be allowed")

    # A report was delivered: the agent may stop.

    def test_long_handback_allows(self):
        path = self.transcript(assistant(tool("Bash")), assistant(tool("SubagentHandback", {"message": LONG})))
        self.assert_allows({"agent_transcript_path": path})

    def test_short_handback_allows(self):
        path = self.transcript(assistant(tool("SubagentHandback", {"message": "The diff is fine."})))
        self.assert_allows({"agent_transcript_path": path})

    def test_handback_with_odd_input_allows(self):
        path = self.transcript(assistant(tool("SubagentHandback", "not a dict")))
        self.assert_allows({"agent_transcript_path": path})

    def test_long_text_after_last_tool_allows(self):
        path = self.transcript(assistant(tool("Bash")), assistant(text(LONG)))
        self.assert_allows({"agent_transcript_path": path})

    # No report: the stop is blocked.

    def test_short_final_text_blocks(self):
        path = self.transcript(assistant(tool("Bash")), assistant(text("ok")))
        self.assert_blocks({"agent_transcript_path": path})

    def test_long_narration_before_tools_blocks(self):
        path = self.transcript(assistant(text(LONG)), assistant(tool("Bash")), assistant(tool("Read")))
        self.assert_blocks({"agent_transcript_path": path})

    def test_no_assistant_entries_blocks(self):
        path = self.transcript({"type": "user", "message": {"content": "hi"}})
        self.assert_blocks({"agent_transcript_path": path})

    def test_malformed_lines_are_skipped(self):
        path = self.transcript("not json", "123", '["list"]', assistant("not a block", text("ok")))
        self.assert_blocks({"agent_transcript_path": path})

    def test_fallback_path_from_parent_transcript(self):
        session = os.path.join(self.dir.name, "session")
        os.makedirs(os.path.join(session, "subagents"))
        self.transcript(assistant(text("ok")), name=os.path.join("session", "subagents", "agent-abc.jsonl"))
        self.assert_blocks({"agent_id": "abc", "transcript_path": session + ".jsonl"})

    # Guards: never trap an agent, never crash.

    def test_loop_guard_allows(self):
        path = self.transcript(assistant(text("ok")))
        self.assert_allows({"agent_transcript_path": path, "stop_hook_active": True})

    def test_short_answer_agents_allowed(self):
        path = self.transcript(assistant(text("It is in crates/core/src/db.rs:42.")))
        for agent_type in ("Explore", "Plan", "claude-code-guide", "statusline-setup", "web-fetch"):
            with self.subTest(agent_type=agent_type):
                self.assert_allows({"agent_transcript_path": path, "agent_type": agent_type})

    def test_our_agents_are_checked(self):
        path = self.transcript(assistant(text("ok")))
        self.assert_blocks({"agent_transcript_path": path, "agent_type": "code-reviewer"})

    def test_missing_transcript_allows(self):
        self.assert_allows({"agent_transcript_path": os.path.join(self.dir.name, "missing.jsonl")})
        self.assert_allows({"agent_id": "nope", "transcript_path": "/nonexistent/x.jsonl"})
        self.assert_allows({})

    def test_non_file_transcript_allows(self):
        self.assert_allows({"agent_transcript_path": self.dir.name})

    @unittest.skipIf(os.geteuid() == 0, "root can read a mode 000 file")
    def test_unreadable_transcript_allows(self):
        path = self.transcript(assistant(text("ok")))
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, stat.S_IRUSR | stat.S_IWUSR)
        self.assert_allows({"agent_transcript_path": path})

    def test_bad_stdin_allows(self):
        self.assert_allows("not json")
        self.assert_allows("[]")
        self.assert_allows("")


if __name__ == "__main__":
    unittest.main()
