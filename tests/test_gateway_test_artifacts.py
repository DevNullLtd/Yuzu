#!/usr/bin/env python3
"""Tests for scripts/gateway_test_artifacts.py, the xref/dialyzer verdict and
scripts/test/meson-failures.py: a failure's detail must reach the logs."""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import gateway_test_artifacts as gta  # noqa: E402
import gateway_test_summary as gts  # noqa: E402

_spec = importlib.util.spec_from_file_location("meson_failures", ROOT / "scripts" / "test" / "meson-failures.py")
mf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mf)


class CtDetails(unittest.TestCase):
    def test_failed_case_page_is_returned_without_its_preamble(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            run = Path(d) / "ct_run.x" / "test.ct.logs" / "run.1"
            run.mkdir(parents=True)
            (run / "suite.log").write_text(
                "=case          a_SUITE:good\n=logfile       good.html\n=result        ok\n"
                "=case          a_SUITE:bad\n=logfile       bad.html\n=result        failed: {x}\n", encoding="utf-8")
            (run / "good.html").write_text("GOODPAGE", encoding="utf-8")
            (run / "bad.html").write_text(
                "<head>H</head>\n<b>config noise</b>\n=== Started at now\nct:log &lt;detail&gt;\nTest run history\nfoot\n",
                encoding="utf-8")
            text = gta.ct_failure_details(d)
        self.assertIn("a_SUITE:bad", text)
        self.assertIn("ct:log <detail>", text)
        for absent in ("GOODPAGE", "config noise", "foot"):
            self.assertNotIn(absent, text)

    def test_report_dir_is_emptied_and_siblings_survive(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            first = gta.fresh_report_dir(d, "eunit shard 1/3")
            (first / "old").touch()
            (Path(d) / "keep").touch()
            again = gta.fresh_report_dir(d, "eunit shard 1/3")
            self.assertEqual((first, []), (again, list(again.iterdir())))
            self.assertTrue((Path(d) / "keep").exists())


class AnalysisVerdict(unittest.TestCase):
    def test_green_needs_proof_the_analysis_ran(self):
        ran = {"xref": "===> Running cross reference analysis...\n",
               "dialyzer": "===> Analyzing 56 files with x_plt...\n"}
        for label, text in ran.items():
            self.assertEqual(gts.analysis_verdict(text, label, 0)[0], 0)
            self.assertEqual(gts.analysis_verdict("===> Compiling yuzu_gw\n", label, 0)[0], 1)
            self.assertEqual(gts.analysis_verdict(text, label, 3)[0], 3)


class MesonFailures(unittest.TestCase):
    def run_on(self, tests):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            os.mkdir(os.path.join(d, "meson-logs"))
            log = Path(d, "meson-logs", "testlog.json")
            log.write_text("".join(json.dumps(t) + "\n" for t in tests), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = mf.main([d])
            out = Path(d, "meson-logs", "testlog-failures.txt")
            return rc, out.read_text(encoding="utf-8") if out.exists() else ""

    def test_a_failure_inside_a_long_log_is_kept(self):
        long = ["noise"] * 5000
        long[2000] = "x.cpp:9: FAILED:"
        long[2001] = "  CHECK( a == b )"
        base = {"duration": 1.0, "returncode": 42, "command": ["t"]}
        rc, text = self.run_on([
            {"name": "good", "result": "OK", "stdout": "PASSING", **base},
            {"name": "bad", "result": "FAIL", "stdout": "\n".join(long), "stderr": "\x1b[31mred\x1b[0m", **base}])
        self.assertEqual(rc, 1)
        self.assertIn("CHECK( a == b )", text)
        self.assertIn("red", text)
        self.assertNotIn("PASSING", text)
        self.assertNotIn("\x1b", text)
        self.assertLess(len(text.splitlines()), 150)

    def test_exit_codes(self):
        self.assertEqual(self.run_on([{"name": "a", "result": "OK", "duration": 0, "returncode": 0, "command": []}])[0], 0)
        self.assertEqual(self.run_on([])[0], 2)


if __name__ == "__main__":
    unittest.main()
