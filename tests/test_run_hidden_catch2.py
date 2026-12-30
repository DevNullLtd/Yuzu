#!/usr/bin/env python3
"""Exit-code contract of run_hidden_catch2.py, against stand-in commands."""
import os
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("run_hidden_catch2.py")
VAR = "YUZU_TEST_RUN_HIDDEN_CATCH2"


def run(body, value="1", need=VAR):
    env = {k: v for k, v in os.environ.items() if k != VAR}
    if value is not None:
        env[VAR] = value
    return subprocess.run([sys.executable, str(SCRIPT), need, sys.executable, "-c", body],
                          env=env, capture_output=True, text=True)


class RunHiddenCatch2(unittest.TestCase):
    def test_unset_or_empty_never_starts_the_command(self):
        for value in (None, ""):
            r = run("print('started')", value)
            self.assertEqual(r.returncode, 77)
            self.assertIn(VAR, r.stdout)
            self.assertNotIn("started", r.stdout)

    def test_dash_needs_nothing(self):
        self.assertEqual(run("pass", None, "-").returncode, 0)
        self.assertEqual(run("raise SystemExit(4)", None, "-").returncode, 77)

    def test_exit_codes(self):
        for rc, want in ((0, 0), (4, 77), (1, 1), (2, 2), (42, 42)):
            self.assertEqual(run(f"raise SystemExit({rc})").returncode, want, rc)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_a_killed_command_fails(self):
        self.assertEqual(run("import os; os.kill(os.getpid(), 15)").returncode, 143)


if __name__ == "__main__":
    unittest.main()
