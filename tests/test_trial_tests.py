#!/usr/bin/env python3
"""scripts/ci/trial-tests.py: a trial that ran nothing, or only skipped, is never a pass."""
import contextlib
import importlib.util
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("trial_tests", ROOT / "scripts/ci/trial-tests.py")
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


class Trial(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "meson-logs").mkdir()
        self.log = self.dir / "meson-logs/testlog-trial.json"

    def run_trial(self, results, rc=0):
        """Run main() with a meson that logs `results`; None: it logs nothing."""
        def meson(cmd, **_):
            self.assertIn("--no-rebuild", cmd)
            self.assertEqual(cmd[-2:], ["--suite", "trial"])
            self.assertFalse(self.log.exists(), "an earlier job's log was left in place")
            if results is not None:
                self.log.write_text("".join(json.dumps(
                    {"name": f"trial - yuzu:{n}", "result": r, "duration": 1.5}) + "\n" for n, r in results))
            return mock.Mock(returncode=rc)
        out = io.StringIO()
        summary = self.dir / "summary.md"
        with mock.patch.object(trial.subprocess, "run", meson), contextlib.redirect_stdout(out), \
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
            code = trial.main(["--builddir", str(self.dir), "--label", "Linux", "--", "--suite", "trial"])
        return code, out.getvalue(), summary.read_text()

    def test_all_passed(self):
        code, out, summary = self.run_trial([("a", "OK"), ("b", "OK")])
        self.assertEqual(code, 0)
        self.assertNotIn("::warning", out)
        self.assertIn("2 of 2 passed", summary)
        self.assertIn("| a | OK | 2 |", summary)

    def test_a_skip_is_a_problem(self):
        code, out, _ = self.run_trial([("a", "OK"), ("live x", "SKIP")])
        self.assertEqual(code, 1)
        self.assertIn("::warning title=Test on trial (Linux)::live x: skipped", out)

    def test_a_failure_names_its_entry(self):
        code, out, _ = self.run_trial([("a", "TIMEOUT"), ("b", "OK")], rc=1)
        self.assertEqual(code, 1)
        self.assertIn("a: timeout", out)

    def test_nothing_ran(self):
        self.log.write_text('{"name": "trial - yuzu:old", "result": "OK", "duration": 1}\n')
        code, out, _ = self.run_trial(None)
        self.assertEqual(code, 1)
        self.assertIn("no trial test ran", out)

    def test_meson_failed_without_naming_an_entry(self):
        code, out, _ = self.run_trial([("a", "OK")], rc=2)
        self.assertEqual(code, 1)
        self.assertIn("meson exited 2", out)


class Workflows(unittest.TestCase):
    """The trial suite stays out of every step that can fail a job."""

    def test_whole_suite_runs_leave_the_trial_out(self):
        for name in ("nightly.yml", "sanitizer-tests.yml", "fork-dynamic-review.yml"):
            text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            runs = [line for line in text.splitlines()
                    if re.match(r"\s*(run: )?meson test -C ", line) and "--suite agent" not in line]
            self.assertTrue(runs, name)
            for line in runs:
                self.assertIn("--no-suite trial", line, name)

    def test_ci_trial_steps_cannot_fail_the_job_and_opt_in(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        steps = [s for s in re.split(r"(?m)^      - ", text) if "scripts/ci/trial-tests.py" in s]
        self.assertEqual(len(steps), 3)
        for step in steps:
            self.assertIn("continue-on-error: true", step)
            self.assertIn('YUZU_LIVE_TESTS: "1"', step)  # the spelling tests/run_live.py reads
            self.assertIn("github.event_name != 'pull_request'", step)
            self.assertIn("trusted_execution != 'true'", step)
            self.assertRegex(step, r"timeout-minutes: \d+")
        self.assertIn('OPT_IN = "YUZU_LIVE_TESTS"', (ROOT / "tests/run_live.py").read_text(encoding="utf-8"))
        self.assertEqual(text.count("--logbase testlog-trial"), 3)  # each leg's history import


if __name__ == "__main__":
    unittest.main()
