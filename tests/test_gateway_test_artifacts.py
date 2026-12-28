#!/usr/bin/env python3
"""Tests for scripts/gateway_test_artifacts.py, the xref/dialyzer verdict and
scripts/test/meson-failures.py: a failure's detail must reach the logs."""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import signal
import subprocess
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


    def test_private_keys_go_and_results_stay(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            private = Path(d, "ct_run.x", "t.logs", "run.1", "log_private")
            (private / "pki").mkdir(parents=True)
            key = "-----BEGIN {}PRIVATE KEY-----\nx\n-----END {}PRIVATE KEY-----\n"
            (private / "leaf.key").write_text(key.format("", ""))
            (private / "pki" / "both.pem").write_text("-----BEGIN CERTIFICATE-----\n" + key.format("EC ", "EC "))
            for name in ("cert.pem", "yuzu_gw_scale-1.json", "gateway.log"):
                (private / name).write_text("-----BEGIN CERTIFICATE-----\n")
            gta.drop_private_keys(d)
            self.assertEqual(sorted(p.name for p in private.rglob("*") if p.is_file()),
                             ["cert.pem", "gateway.log", "yuzu_gw_scale-1.json"])


class CaseLog(unittest.TestCase):
    """The file must be readable by the importer, so these go through its parser."""

    def write(self, suite, entry, files, **kwargs):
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
                gta.write_case_log(report, suite, entry, **kwargs)
            (made,) = out.iterdir()
            return cch.parse_log(made.read_text(encoding="utf-8"))

    def test_eunit(self):
        got = self.write("eunit", "gateway eunit shard 1/3", {
            "TEST-m.xml": '<testsuite><testcase time="0.250" name="m:53 -limits_test_/0-fun-18- (a\n  b)"/>'
                          '<testcase time="0.000" name="m:0 plain_test"><failure>x</failure></testcase>'
                          '<testcase name="m:0 s_test"><skipped/></testcase></testsuite>',
            "TEST-cut.xml": "<testsuite><testc"})
        self.assertEqual(got, ("gateway_eunit", (), "gateway eunit shard 1/3", [
            ("(unreadable report TEST-cut.xml)", "incomplete", 0),
            ("m limits_test_ (a b)", "success", 250), ("m plain_test", "failure", 0), ("m s_test", "incomplete", 0)], 0))

    def test_an_eunit_timeout_is_not_a_skip(self):
        # As eunit_surefire writes it on OTP 28.
        got = self.write("eunit", "e", {"TEST-m.xml":
            '<testsuite><testcase time="0.000" name="m:1 slow_test">\n<skipped type="timeout">\nx</skipped>'
            '</testcase></testsuite>'}, cut_short=True)
        self.assertEqual(got[3], [("m slow_test", "incomplete", 0),
                                  ("(run cut short: some tests have no result)", "incomplete", 0)])

    def test_cases_skipped_by_a_failed_init_are_recorded(self):
        got = self.write("ct", "gateway ct", {"ct_run.x/t.logs/run.1/suite.log":
            "=case          a_SUITE:init_per_suite\n=result        failed: {x}\n=elapsed       0.1s\n"
            "=case          a_SUITE:one\n=result        auto_skipped: init_per_suite failed\n"
            "=case          a_SUITE:two\n=started       now\n"})
        self.assertEqual([c[:2] for c in got[3]], [("a_SUITE:init_per_suite", "failure"),
                                                   ("a_SUITE:one", "skipped"), ("a_SUITE:two", "incomplete")])

    def test_only_what_went_wrong_itself_is_a_failure(self):
        # Each as OTP 28.4 writes it. rebar3 exits 1 for every auto_skipped case.
        got = self.write("ct", "gateway ct", {"ct_run.x/t.logs/run.1/suite.log": """\
=case          a_SUITE:init_crashed
=result        auto_skipped: {failed,
                              {a_SUITE,init_per_testcase,
                               {boom,[{a_SUITE,init_per_testcase,2,[]}]}}}
=elapsed       0.300000s
=case          a_SUITE:needs
=result        auto_skipped: {require_failed,{not_available,no_such_config}}
=elapsed       0.000000s
=case          a_SUITE:user_skip
=result        skipped: "failed reason"
=elapsed       0.000000s
=case          a_SUITE:timetrap
=result        failed: timeout, [{timer,sleep,552},
=elapsed       300000.000000s
=case          a_SUITE:after_it_in_a_sequence
=group_props   [{name,"s"}]
=result        auto_skipped: {failed,{a_SUITE,timetrap}}
=== *** Skipping test case #6 {a_SUITE,after_it_in_a_sequence} ***
=case          a_SUITE:suite_needs
=result        auto_skipped: {require_failed,{not_available,no_such_config}}
"""})
        self.assertEqual(got[3:], ([
            ("a_SUITE:init_crashed", "failure", 300), ("a_SUITE:needs", "failure", 0),
            ("a_SUITE:user_skip", "skipped", 0), ("a_SUITE:timetrap", "failure", 300_000),
            ("a_SUITE:after_it_in_a_sequence", "skipped", 0),
            ("a_SUITE:suite_needs", "failure", 0)], 0))

    @unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "POSIX")
    def test_a_stopped_integration_run_records_what_ran(self):
        script = (ROOT / "scripts" / "integration-test.sh").read_text(encoding="utf-8")
        cleanup = script[script.index("\ncleanup() {"):]
        self.assertLess(cleanup.index("write_ct_cases True"), cleanup.index("drop_ct_keys"))
        start = script.index("CT_CASES_DUE=no\nwrite_ct_cases() {")
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            run = Path(d, "ct", "ct_run.x", "t.logs", "run.1")
            run.mkdir(parents=True)
            (run / "suite.log").write_text("=case          s:one\n=result        ok\n=elapsed       0.1s\n"
                                           "=case          s:two\n")
            Path(d, "cases").mkdir()
            body = ("set -euo pipefail\nSCRIPT_DIR=$1 CT_LOG_DIR=$2\n"
                    + script[start:script.index("\n}\n", start) + 3]
                    + "trap 'write_ct_cases True' EXIT\ntrap 'exit 143' TERM\nCT_CASES_DUE=yes\necho up\n"
                      "while :; do sleep 0.1; done\n")
            proc = subprocess.Popen(["bash", "-c", body, "bash", str(ROOT / "scripts"), str(Path(d, "ct"))],
                                    stdout=subprocess.PIPE, text=True,
                                    env={**os.environ, "YUZU_TEST_CASE_LOG_DIR": str(Path(d, "cases"))})
            self.assertEqual(proc.stdout.readline(), "up\n")
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=20)
            self.assertEqual(proc.returncode, 143)
            (made,) = Path(d, "cases").iterdir()
            self.assertEqual([line.split("\t")[1::2] for line in made.read_text().splitlines()[1:]],
                             [["success", "s:one"], ["incomplete", "s:two"],
                              ["incomplete", "(run cut short: some tests have no result)"]])

    def test_common_test(self):
        def case(name, result):
            return f"=case          {name}\n=result        {result}\n=elapsed       0.500000s\n"
        got = self.write("ct", "gateway ct", {"ct_run.x/t.logs/run.1/suite.log":
            case("a_SUITE:init_per_suite", "ok") + case("a_SUITE:good", "ok") + case("a_SUITE:bad", "failed: {x}")
            + case("a_SUITE:off", "skipped: why") + case("a_SUITE:end_per_suite", "failed: y")})
        self.assertEqual(got[2:], ("gateway ct", [
            ("a_SUITE:good", "success", 500), ("a_SUITE:bad", "failure", 500), ("a_SUITE:off", "skipped", 500),
            ("a_SUITE:end_per_suite", "failure", 500)], 0))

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
            {"name": "a+b - yuzu:bad one", "result": "FAIL", "stdout": "\n".join(long), "stderr": "\x1b[31mred\x1b[0m", **base}])
        self.assertEqual(rc, 1)
        self.assertIn("CHECK( a == b )", text)
        self.assertIn("red", text)
        self.assertRegex(text, r"rerun: meson test -C \S+ 'yuzu:bad one'")
        self.assertNotIn("PASSING", text)
        self.assertNotIn("\x1b", text)
        self.assertLess(len(text.splitlines()), 150)

    def test_exit_codes(self):
        self.assertEqual(self.run_on([{"name": "a", "result": "OK", "duration": 0, "returncode": 0, "command": []}])[0], 0)
        self.assertEqual(self.run_on([])[0], 2)


if __name__ == "__main__":
    unittest.main()
