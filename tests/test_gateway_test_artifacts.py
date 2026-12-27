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
import unittest.mock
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


class CaseLog(unittest.TestCase):
    """The file must be readable by the importer, so these go through its parser."""

    def write(self, suite, entry, files):
        sys.path.insert(0, str(ROOT / "scripts" / "test"))
        import ci_case_history as cch
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            report, out = Path(d, "report"), Path(d, "out")
            out.mkdir()
            for name, text in files.items():
                path = report / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            with unittest.mock.patch.dict(os.environ, {"YUZU_TEST_CASE_LOG_DIR": str(out)}):
                gta.write_case_log(report, suite, entry)
            (made,) = out.iterdir()
            return cch.parse_log(made.read_text(encoding="utf-8"))

    def test_eunit(self):
        got = self.write("eunit", "gateway eunit shard 1/3", {
            "TEST-m.xml": '<testsuite><testcase time="0.250" name="m:53 -limits_test_/0-fun-18- (a\n  b)"/>'
                          '<testcase time="0.000" name="m:0 plain_test"><failure>x</failure></testcase>'
                          '<testcase name="m:0 s_test"><skipped/></testcase></testsuite>',
            "TEST-cut.xml": "<testsuite><testc"})
        self.assertEqual(got, ("gateway_eunit", (), "gateway eunit shard 1/3", [
            ("m limits_test_ (a b)", "success", 250), ("m plain_test", "failure", 0), ("m s_test", "skipped", 0)]))

    def test_common_test(self):
        def case(name, result):
            return f"=case          {name}\n=result        {result}\n=elapsed       0.500000s\n"
        got = self.write("ct", "gateway ct", {"ct_run.x/t.logs/run.1/suite.log":
            case("a_SUITE:init_per_suite", "ok") + case("a_SUITE:good", "ok") + case("a_SUITE:bad", "failed: {x}")
            + case("a_SUITE:off", "skipped: why") + case("a_SUITE:end_per_suite", "failed: y")})
        self.assertEqual(got[2:], ("gateway ct", [
            ("a_SUITE:good", "success", 500), ("a_SUITE:bad", "failure", 500), ("a_SUITE:off", "skipped", 500),
            ("a_SUITE:end_per_suite", "failure", 500)]))

    def test_nothing_is_written_unless_asked(self):
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("YUZU_TEST_CASE_LOG_DIR", None)
            gta.write_case_log("/nonexistent", "eunit", "x")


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
