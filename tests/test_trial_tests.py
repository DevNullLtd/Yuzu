#!/usr/bin/env python3
"""scripts/ci/trial-tests.py: a trial that ran nothing, or only skipped, is never a pass. And the
workflows around it: what gates leaves the trial out, and what leaves the trial still has a gate."""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github/workflows/ci.yml"
spec = importlib.util.spec_from_file_location("trial_tests", ROOT / "scripts/ci/trial-tests.py")
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)

# Every entry that CI runs without gating. Adding a name here takes a test out of every gate: say why, and
# until when, in docs/ci-architecture.md, "Tests on trial".
ON_TRIAL = {"gateway xref", "gateway dialyzer", "agent outbox drain stress", "agent outbox drain chaos",
            "agent fs walk big directory", "agent live tools", "echo process version live capture"}


class Trial(unittest.TestCase):
    def setUp(self):
        # In CI it names the summary of the step that runs this test, as a relative path on Linux.
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("GITHUB_STEP_SUMMARY", None)
        tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for name in ("meson-logs", "meson-info", "bin"):
            (self.dir / name).mkdir()
        self.log = self.dir / "meson-logs/testlog-trial.json"
        self.summary = self.dir / "summary.md"

    def register(self, *tests):
        (self.dir / "meson-info/intro-tests.json").write_text(json.dumps(
            [{"name": name, "suite": [f"yuzu:{s}" for s in suites]} for name, *suites in tests]))

    def main(self, *suites):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(self.summary)}):
            code = trial.main(["--builddir", str(self.dir), "--label", "Linux",
                               *(a for s in suites for a in ("--suite", s)), "--", "--num-processes", "2"])
        return code, out.getvalue(), self.summary.read_text(encoding="utf-8")

    def run_trial(self, results, rc=0, raw=b""):
        """Run main() with a meson that logs `results` for the registered entries a and b."""
        self.register(("a", "trial"), ("b", "trial", "docs"), ("other", "agent"))

        def meson(cmd, _):
            self.assertEqual(cmd, ["meson", "test", "-C", str(self.dir), "--no-rebuild", "--logbase", "testlog-trial",
                                   "--print-errorlogs", "--num-processes", "2", "--suite", "trial"])
            self.assertEqual(list(self.log.parent.iterdir()), [], "an earlier job's log was left in place")
            self.log.write_bytes(raw + "".join(json.dumps(
                {"name": f"trial+docs - yuzu:{n}", "result": r, "duration": 1.5}) + "\n" for n, r in results).encode())
            return rc
        with mock.patch.object(trial, "run", meson):
            return self.main("trial")

    def test_all_passed(self):
        for ext in ("json", "txt", "junit.xml"):
            self.log.with_name(f"testlog-trial.{ext}").write_text("old")
        code, out, summary = self.run_trial([("a", "OK"), ("b", "EXPECTEDFAIL")])
        self.assertEqual(code, 0, out)
        self.assertNotIn("::warning", out)
        self.assertIn("2 of 2 passed", summary)
        self.assertIn("| a | OK | 2 |", summary)

    def test_everything_else_is_a_problem(self):
        for result in ("SKIP", "FAIL", "TIMEOUT", "ERROR", "INTERRUPT", "UNEXPECTEDPASS"):
            with self.subTest(result):
                code, out, summary = self.run_trial([("a", "OK"), ("b", result)])
                self.assertEqual(code, 1)
                self.assertEqual(out.count("::warning title=Test on trial (Linux)::b: "), 1)
                self.assertEqual(out.count("::warning"), 1)
                self.assertIn("1 of 2 passed", summary)

    def test_every_problem_is_named(self):
        code, out, summary = self.run_trial([("a", "FAIL")], rc=1)
        self.assertEqual(code, 1)
        self.assertIn("::a: fail", out)
        self.assertIn("::b: did not run", out)
        self.assertIn("- b: did not run", summary)

    def test_a_damaged_log_loses_only_the_damaged_lines(self):
        code, out, _ = self.run_trial([("a", "OK"), ("b", "OK")], raw=b'{"name": "cut\n[]\n\xff\xfe\n')
        self.assertEqual(code, 0, out)

    def test_meson_failed_without_naming_an_entry(self):
        code, out, _ = self.run_trial([("a", "OK"), ("b", "OK")], rc=2)
        self.assertEqual(code, 1)
        self.assertIn("meson exited 2", out)

    def test_a_second_run_in_a_job_keeps_the_first_log(self):
        self.register(("a", "trial"))
        self.log.write_text("first")

        def meson(cmd, _):
            self.assertIn("other", cmd)
            self.log.with_name("other.json").write_text('{"name": "trial - yuzu:a", "result": "OK", "duration": 1}')
            return 0
        with mock.patch.object(trial, "run", meson), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(trial.main(["--builddir", str(self.dir), "--label", "L", "--suite", "trial", "--logbase", "other"]), 0)
        self.assertEqual(self.log.read_text(), "first")

    def test_a_suite_without_entries_is_a_problem(self):
        self.register(("a", "trial"))
        with mock.patch.object(trial, "run", lambda *_: 0):
            code, out, _ = self.main("trial", "server-live")
        self.assertEqual(code, 1)
        self.assertIn("no entry is registered in suite server-live", out)

    def test_a_trial_that_cannot_start_still_warns(self):
        self.assertIn("the trial did not run: FileNotFoundError", self.main("trial")[1])  # no build
        self.register(("a", "trial"))
        with mock.patch.dict(os.environ, {"PATH": str(self.dir)}):
            code, out, summary = self.main("trial")
        self.assertEqual(code, 1)
        self.assertRegex(out, "::warning.*the trial did not run: FileNotFoundError")  # Windows does not name the program
        self.assertIn("the trial did not run", summary)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_out_of_time_live_tests_clean_up_and_the_rest_is_stopped(self):
        """A meson that starts a live test and then one that never ends."""
        self.register(("live", "trial"), ("hangs", "trial"))
        body = ("import signal, sys, time, pathlib\n"
                "def stop(*_):\n    time.sleep(1); pathlib.Path(sys.argv[1]).write_text('x'); sys.exit(1)\n"
                "signal.signal(signal.SIGTERM, stop); time.sleep(60)\n")
        meson = self.dir / "bin/meson"
        meson.write_text(f"#!{sys.executable}\nimport json, pathlib, subprocess, sys\n"
                         f"rc = subprocess.run([sys.executable, {str(ROOT / 'tests/run_live.py')!r}, '--', sys.executable,"
                         f" '-c', {body!r}, {str(self.dir / 'cleaned')!r}]).returncode\n"
                         f"pathlib.Path({str(self.log)!r}).write_text(json.dumps("
                         "{'name': 'trial - yuzu:live', 'result': 'FAIL' if rc else 'OK', 'duration': 1}) + '\\n')\n"
                         "import time; time.sleep(60)\n")
        meson.chmod(0o755)
        t0 = time.monotonic()
        with mock.patch.dict(os.environ, {"PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "YUZU_LIVE_TESTS": "1"}), \
                mock.patch.object(trial, "CLEANUP_SECS", 4), contextlib.redirect_stdout(io.StringIO()) as text:
            code = trial.main(["--builddir", str(self.dir), "--label", "L", "--suite", "trial", "--minutes", "0.1"])
        out = text.getvalue()
        self.assertLess(time.monotonic() - t0, 30)
        self.assertEqual(code, 1)
        self.assertTrue((self.dir / "cleaned").exists(), out)
        self.assertIn("::live: fail", out)
        self.assertIn("::hangs: did not run", out)


def uncommented(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def steps_of(text):
    """{job: [step text]} of a workflow, comments left out."""
    jobs = re.split(r"(?m)^  ([\w-]+):\n", uncommented(text).split("\njobs:\n", 1)[1])
    return {name: re.split(r"(?m)^      - ", body)[1:] for name, body in zip(jobs[1::2], jobs[2::2])}


BRANCH_ONLY = ("github.event_name != 'pull_request' && needs.preflight-gate.outputs.trusted_execution != 'true' "
               "&& vars.YUZU_TRIAL != 'off'")
LEGS = {  # job: (condition, suites, build directory)
    "linux": ("matrix.compiler == 'gcc-15' && matrix.build_type == 'debug' && " + BRANCH_ONLY, ["trial", "server-live"],
              "build-linux-${{ matrix.compiler }}-${{ matrix.build_type }}"),
    "windows": (BRANCH_ONLY, ["trial"], "build-windows-agent-${{ matrix.build_type }}"),
    "macos": (BRANCH_ONLY, ["trial"], "build-macos"),
}


def trial_step_errors(text):
    """What is wrong with the trial steps of ci.yml; empty for the committed file."""
    errors, jobs = [], steps_of(text)
    for job, steps in jobs.items():
        mine = [s for s in steps if "scripts/ci/trial-tests.py" in s]
        if len(mine) != (job in LEGS):
            errors.append(f"{job}: {len(mine)} trial steps")
        if job not in LEGS:
            continue
        condition, suites, builddir = LEGS[job]
        for step in mine:
            for line in (f"        if: {condition}", "        continue-on-error: true", '          YUZU_LIVE_TESTS: "1"',
                         "        id: trial"):
                if line not in step.splitlines():
                    errors.append(f"{job}: no line {line.strip()!r}")
            if re.findall(r"--suite (\S+)", step) != suites:
                errors.append(f"{job}: suites")
            if f"--builddir {builddir} " not in step.replace("\n", " "):
                errors.append(f"{job}: build directory")
            # The step must outlast the slot wait, the script's own time and its clean-up.
            limit = int(re.search(r"timeout-minutes: (\d+)", step)[1])
            slot = int((re.search(r'SLOT_TIMEOUT_MIN: "(\d+)"', step) or [0, 0])[1])
            if "--minutes" in step:
                errors.append(f"{job}: another time limit than the one checked here")
            if slot + trial.MINUTES + trial.CLEANUP_SECS / 60 + 2 > limit:
                errors.append(f"{job}: the step's limit can cut its clean-up")
        for step in steps:
            if step in mine:
                continue
            if re.search(r"--suite[= ](trial|server-live)\b", step):
                errors.append(f"{job}: a step that can fail the job runs the trial or a live suite")
            for line in step.splitlines():
                if "assert-suite-cover.py" not in line and "--no-suite docs" in line and "--no-suite trial" not in line:
                    errors.append(f"{job}: a whole-suite run includes the trial")
        upload = [s for s in steps if "trial-logs-" in s]
        if len(upload) != 1 or not re.search(r"^ +path: \S.*meson-logs/testlog-trial\.junit\.xml *(#.*)?$", upload[0], re.M):
            errors.append(f"{job}: must upload the JUnit report only, the other logs hold the whole environment")
        finish = "".join(s for s in steps if "ci-telemetry.py finish" in s)
        bases = re.findall(r"--logbase (\S+)", finish)
        if "testlog-trial" not in bases or (job != "linux" and "testlog" not in bases):
            errors.append(f"{job}: history import has {bases}")
    return errors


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
        for name in ("scripts/test/coverage-gate.sh", "deploy/docker/ci-entrypoint.sh"):
            self.assertRegex((ROOT / name).read_text(encoding="utf-8"), r"(?m)^[^#]*meson test .*--no-suite trial", name)

    def test_the_trial_steps_of_ci(self):
        text = CI.read_text(encoding="utf-8")
        self.assertEqual(trial_step_errors(text), [])
        self.assertIn('OPT_IN = "YUZU_LIVE_TESTS"', (ROOT / "tests/run_live.py").read_text(encoding="utf-8"))

    def test_the_check_above_sees_each_mistake(self):
        text = CI.read_text(encoding="utf-8")
        at = text.index("- name: Tests on trial")
        for old, new in (("        continue-on-error: true", "        # continue-on-error: true"),
                         ('          YUZU_LIVE_TESTS: "1"', '          YUZU_LIVE_TEST: "1"'),
                         ("        if: matrix", "        if: false && matrix"),
                         ("pull_request' &&", "pull_request' ||"),
                         ("--suite trial", "--suite gateway"),
                         (" --suite server-live", ""),
                         ("--builddir build-linux-", "--builddir build-"),
                         ("timeout-minutes: 25", "timeout-minutes: 15"),
                         ("testlog-trial.junit.xml", "testlog-trial.*"),
                         ("scripts/ci/trial-tests.py", "scripts/ci/none.py")):
            with self.subTest(new):
                self.assertIn(old, text[at:])
                self.assertTrue(trial_step_errors(text[:at] + text[at:].replace(old, new, 1)))
        for old in (" --no-suite trial", "--logbase testlog-trial", "--logbase testlog\n"):
            with self.subTest(old):
                self.assertIn(old, text)
                self.assertTrue(trial_step_errors(text.replace(old, "\n" if old.endswith("\n") else "", 1)))

    @unittest.skipUnless(os.environ.get("MESON_BUILD_ROOT"), "needs a configured build")
    def test_what_is_on_trial_and_what_needs_the_opt_in(self):
        intro = Path(os.environ["MESON_BUILD_ROOT"], "meson-info", "intro-tests.json")
        suites = {t["name"]: ({s.split(":")[-1] for s in t["suite"]}, " ".join(t["cmd"]))
                  for t in json.loads(intro.read_text(encoding="utf-8"))}
        self.assertLessEqual({n for n, (s, _) in suites.items() if "trial" in s}, ON_TRIAL)
        # Only a step that runs trial-tests.py sets YUZU_LIVE_TESTS. In any other suite such an entry would
        # skip in every job, and the job would be green. To make one gate, give it a step of its own that runs
        # trial-tests.py without continue-on-error; do not move it to `agent` or `server`.
        for name, (where, cmd) in suites.items():
            if "run_live.py" in cmd.replace("test_run_live.py", "") or "YUZU_LIVE_TESTS" in cmd:
                self.assertTrue(where <= {"trial", "server-live"}, f"{name} is in {where}, where it always skips")

    def test_no_other_entry_is_put_on_trial_on_another_platform(self):
        """The test above sees one platform's entries. This counts the places that name the suite."""
        text = "".join(uncommented((ROOT / f).read_text(encoding="utf-8")) for f in ("meson.build", "tests/meson.build"))
        self.assertEqual(text.count("'trial'"), 4)


@unittest.skipIf(os.name == "nt" or not (sys.platform == "linux" and os.environ.get("CI"))  # there they must exist
                 and not all(map(shutil.which, ("bash", "sha256sum", "jq"))), "needs bash, sha256sum, jq")
class Issue(unittest.TestCase):
    """The step of ci-missing-tests.yml that writes the issue, run with a gh that keeps it in files."""
    GH = r"""#!/usr/bin/env bash
set -eu
body() { while [[ "$1" != --body-file ]]; do shift; done; cat "$2"; }
case "$1 $2" in
  "issue list") [[ -f issue ]] && echo 7 || true ;;
  "issue view") while [[ "$1" != --jq ]]; do shift; done
    jq -n --rawfile b issue --slurpfile c <(cat comments 2>/dev/null) '{body: $b, comments: $c}' | jq -r "$2" ;;
  "issue create") body "$@" > issue; echo https://github.com/o/r/issues/7 ;;
  "issue edit") [[ "$3" == https://github.com/o/r/issues/7 && "$6" == --add-assignee && "$7" != gone ]] && echo "$7" >> assigned ;;
  "issue comment") body "$@" | jq -Rs '{author: {login: "github-actions"}, body: .}' >> comments ;;
  "label create") ;;
  *) echo "unexpected: gh $*" >&2; exit 9 ;;
esac
"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "bin").mkdir()
        (self.dir / "bin/gh").write_text(self.GH)
        (self.dir / "bin/gh").chmod(0o755)
        text = (ROOT / ".github/workflows/ci-missing-tests.yml").read_text(encoding="utf-8")
        block = text.split("- name: Write the issue\n", 1)[1].split("        run: |\n", 1)[1]
        self.script = "\n".join(line[10:] for line in block.splitlines())
        self.owners = re.search(r'OWNERS: "([^"]+)"', text)[1]

    def report(self, results="failure success success", attempt=1, **found):
        """One run of the workflow. Returns (is there an issue, number of comments)."""
        (self.dir / "reports").mkdir(exist_ok=True)
        for pool, lines in found.items():
            (self.dir / f"reports/report-{pool}-{attempt}.txt").write_text(
                f"{lines}\nDatabases read, with the date of the newest dev/main result:\n  {time.time_ns()}  r\n")
        linux, windows, macos = results.split()
        subprocess.run(["bash", "-c", self.script], cwd=self.dir, check=True, stdout=subprocess.DEVNULL, env={
            **os.environ, "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "REPO": "o/r", "RUN_URL": f"u{time.time_ns()}",
            "RESULTS": f"linux={linux} windows={windows} macos={macos}", "OWNERS": self.owners})
        comments = self.dir / "comments"
        self.comments = [json.loads(c)["body"] for c in re.split(r"(?m)^(?=\{)", comments.read_text())[1:]] \
            if comments.exists() else []
        return (self.dir / "issue").exists(), len(self.comments)

    OK = "success success success"

    def test_a_comment_only_when_the_findings_change(self):
        all_three = dict(linux="lost: a", windows="ok", macos="ok")
        self.assertEqual(self.report(self.OK, linux="ok", windows="ok", macos="ok"), (False, 0))
        self.assertEqual(self.report(**all_three), (True, 0))
        self.assertIn("lost: a", (self.dir / "issue").read_text())
        self.assertEqual(self.report(**all_three), (True, 0))  # other dates, other run: the same findings
        self.assertEqual(self.report(linux="lost: a, b"), (True, 1))
        self.assertIn("lost: a, b", self.comments[-1])
        self.assertEqual(self.report(linux="lost: a, b"), (True, 1))
        self.assertEqual(self.report(self.OK, linux="ok"), (True, 2))
        self.assertIn("not proof that every loss was repaired", self.comments[-1])
        self.assertNotIn("```", self.comments[-1])
        self.assertEqual(self.report(self.OK, linux="ok, one retired case less"), (True, 2))
        self.assertEqual(self.report(linux="lost: a, b"), (True, 3))  # back again: news

    def test_a_new_issue_is_assigned_to_every_owner(self):
        self.report(linux="lost: a")
        self.report(linux="lost: b")  # a comment: whoever a person assigned since then stays
        self.assertEqual((self.dir / "assigned").read_text().split(), self.owners.split())
        docs = (ROOT / "docs/ci-architecture.md").read_text(encoding="utf-8")
        self.assertIn("{}, {} and {} (`OWNERS`".format(*self.owners.split()), docs)

    def test_an_owner_who_left_does_not_cost_the_report(self):
        self.owners = "gone b"
        self.assertEqual(self.report(linux="lost: a"), (True, 0))
        self.assertEqual((self.dir / "assigned").read_text(), "b\n")

    def test_a_pool_without_a_result_is_not_a_clean_one(self):
        self.assertEqual(self.report("success cancelled success", linux="ok", macos="ok"), (True, 0))
        self.assertIn("### windows\n\nNo report", (self.dir / "issue").read_text())

    def test_a_rerun_of_one_pool_keeps_the_others(self):
        self.report(linux="lost: a", windows="ok w", macos="ok m")
        self.report(attempt=2, linux="lost: b")
        self.assertIn("lost: b", self.comments[-1])
        self.assertIn("ok w", self.comments[-1])
        self.assertNotIn("lost: a", self.comments[-1])

    def test_a_change_beyond_the_cut_is_still_a_change(self):
        long = "x\n" * 10000
        self.report(linux=long + "a", windows="ok", macos="ok")
        self.assertEqual(self.report(linux=long + "b"), (True, 1))
        self.assertIn("Cut short", self.comments[-1])


class DailyReport(unittest.TestCase):
    def test_each_pool_is_read_and_the_issue_waits_for_all(self):
        jobs = steps_of((ROOT / ".github/workflows/ci-missing-tests.yml").read_text(encoding="utf-8"))
        self.assertEqual(set(jobs), {"linux", "windows", "macos", "issue"})
        inventory = json.loads((ROOT / ".github/runner-inventory.json").read_text(encoding="utf-8"))
        known = {label for r in inventory["expected_runners"] for label in r["labels"]}
        text = uncommented((ROOT / ".github/workflows/ci-missing-tests.yml").read_text(encoding="utf-8"))
        for job, label in (("linux", "yuzu-bigtam-linux"), ("windows", "yuzu-weetam-windows"),
                           ("macos", "yuzu-bigmags-macos")):
            self.assertIn(label, known)
            self.assertRegex(text, rf"(?s)\n  {job}:\n.*?runs-on: \[self-hosted, [^\n]*{label}\]\n")
            steps = "".join(jobs[job])
            self.assertIn(f"ci-missing-report.py --label {label} ", steps)
            self.assertIn("|| rc=$?\n", steps)
            self.assertRegex(steps, r'(?m)^ +exit "\$rc"$')
            self.assertIn("path: ci-missing-tests\n", steps)  # never the shared checkout of ci.yml
            self.assertIn(f"REPORT: report-{job}-${{{{ github.run_attempt }}}}.txt", text)
        self.assertIn("    needs: [linux, windows, macos]\n    if: ${{ !cancelled() }}\n", text)
        self.assertIn("schedule:\n    - cron:", text)


if __name__ == "__main__":
    unittest.main()
