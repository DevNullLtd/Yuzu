#!/usr/bin/env python3
"""tests/run_live.py: when it skips, and that a stopped script still gets to clean up."""
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("run_live.py")
PY = [sys.executable, "-c"]
# Cleans up slowly on SIGTERM, as integration-test.sh does.
SLOW = """
import signal, sys, time, pathlib
def stop(*_):
    time.sleep(1.5); pathlib.Path(sys.argv[1]).write_text('cleaned'); sys.exit(3)
signal.signal(signal.SIGTERM, stop); print('up', flush=True); time.sleep(60)
"""


def command(*args, **env):
    clean = {k: v for k, v in os.environ.items() if k not in ("YUZU_LIVE_TESTS", "YUZU_TEST_X")}
    return dict(args=[sys.executable, str(SCRIPT), *args], env={**clean, **env}, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


class RunLive(unittest.TestCase):
    def check(self, rc, text, *args, **env):
        r = subprocess.run(**command(*args, **env))
        self.assertEqual(r.returncode, rc, r.stdout)
        self.assertIn(text, r.stdout)
        self.assertEqual("started" in r.stdout, rc != 77)

    def test_skips_unless_opted_in_and_equipped(self):
        cmd = ["--", *PY, "print('started')"]
        self.check(77, "YUZU_LIVE_TESTS", *cmd)
        self.check(77, "YUZU_LIVE_TESTS", *cmd, YUZU_LIVE_TESTS="")
        self.check(77, "YUZU_LIVE_TESTS", *cmd, YUZU_LIVE_TESTS="0")
        self.check(77, "YUZU_TEST_X", "--need-env", "YUZU_TEST_X", *cmd, YUZU_LIVE_TESTS="1")
        self.check(77, "no-such-tool", "--need-tool", "no-such-tool", *cmd, YUZU_LIVE_TESTS="1")
        self.check(0, "", "--need-env", "YUZU_TEST_X", *cmd, YUZU_LIVE_TESTS="1", YUZU_TEST_X="1")
        self.check(5, "", "--", *PY, "print('started'); raise SystemExit(5)", YUZU_LIVE_TESTS="1")

    def test_a_shared_stop_time_only_shortens(self):
        cmd = ["--", *PY, "print('started')"]
        self.check(77, "time for live tests is used up", *cmd, YUZU_LIVE_TESTS="1", YUZU_LIVE_STOP_AT="1000")
        self.check(0, "", *cmd, YUZU_LIVE_TESTS="1", YUZU_LIVE_STOP_AT=str(int(time.time()) + 600))
        slow = ["--", *PY, "import time; print('started', flush=True); time.sleep(60)"]
        self.check(1, "stopped after", "--deadline", "500", *slow, YUZU_LIVE_TESTS="1",
                   YUZU_LIVE_STOP_AT=str(int(time.time()) + 4))
        self.check(1, "stopped after 2 s", "--deadline", "2", *slow, YUZU_LIVE_TESTS="1",
                   YUZU_LIVE_STOP_AT=str(int(time.time()) + 600))

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_the_deadline_leaves_time_to_clean_up(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            r = subprocess.run(**command("--deadline", "2", "--", *PY, SLOW, f"{d}/x", YUZU_LIVE_TESTS="1"))
            self.assertEqual((r.returncode, Path(d, "x").read_text()), (1, "cleaned"), r.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_what_the_command_started_is_stopped_too(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            # The outer process ignores the stop and waits for the inner one, as bash does.
            body = ("import signal, subprocess, sys; p = subprocess.Popen([sys.executable, '-c', *sys.argv[1:]]);"
                    " signal.signal(signal.SIGTERM, lambda *_: None); p.wait()")
            r = subprocess.run(**command("--deadline", "2", "--", *PY, body, SLOW, f"{d}/x", YUZU_LIVE_TESTS="1",
                                         YUZU_LIVE_CLEANUP_SECS="10"))
            self.assertTrue(Path(d, "x").exists(), r.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_a_stop_of_an_ended_command_is_harmless(self):
        sys.path.insert(0, str(SCRIPT.parent))
        import run_live
        proc = subprocess.Popen([*PY, ""], start_new_session=True)
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)  # ended, not reaped
        run_live.signal_all(proc, "SIGTERM")
        self.assertEqual(proc.wait(), 0)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_a_script_that_ignores_the_stop_is_killed(self):
        body = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
        t0 = time.monotonic()
        r = subprocess.run(**command("--deadline", "2", "--", *PY, body, YUZU_LIVE_TESTS="1",
                                     YUZU_LIVE_CLEANUP_SECS="1"))
        self.assertEqual(r.returncode, 1)
        self.assertLess(time.monotonic() - t0, 30)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_cleanup_outlives_a_killed_wrapper(self):
        """What Meson does at its own timeout: SIGTERM, a second later SIGKILL."""
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            proc = subprocess.Popen(**command("--", *PY, SLOW, f"{d}/x", YUZU_LIVE_TESTS="1"))
            self.assertEqual(proc.stdout.readline(), "up\n")
            proc.send_signal(signal.SIGTERM)
            time.sleep(0.5)
            proc.kill()
            proc.wait()
            proc.stdout.close()
            for _ in range(100):
                if Path(d, "x").exists():
                    break
                time.sleep(0.1)
            self.assertTrue(Path(d, "x").exists())


if __name__ == "__main__":
    unittest.main()
