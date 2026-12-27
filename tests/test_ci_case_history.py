#!/usr/bin/env python3
"""Tests for scripts/test/ci_case_history.py: the per-case CI history."""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "test"))
import ci_case_history as cch  # noqa: E402

DAY = 86400
T0 = 1_800_000_000
JOB = "Linux gcc-15 debug"
TESTS = [
    {"name": "agent shard A", "cmd": ["/b/tests/yuzu_agent_tests", "~[x]", "[a]", "--durations=yes"]},
    {"name": "agent shard B", "cmd": ["C:\\b\\tests\\yuzu_agent_tests.exe", "[b]"]},
    {"name": "hidden", "cmd": ["python3", "run_hidden_catch2.py", "-", "tests/yuzu_agent_tests", "[.h]"]},
    {"name": "script", "cmd": ["python3", "tests/test_x.py"]},
]


def log(*lines, binary="yuzu_agent_tests", filters=("[b]",)):
    return "\n".join([f"#yuzu-cases\t1\t{binary}\t" + "\x1f".join(filters), *lines]) + "\n"


class Database(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.db = self.new_db("test-runs.db")
        self.run_id = 0

    def new_db(self, name):
        conn = sqlite3.connect(self.dir / name, isolation_level=None)
        self.addCleanup(conn.close)
        conn.executescript(
            "CREATE TABLE ci_runs (workflow_id, run_id, run_attempt, job_name, branch, event_name, started_at);"
            "CREATE TABLE ci_test_suites (workflow_id, run_id, run_attempt, job_name, suite_name);")
        return conn

    def job(self, when, cases, entries=(), branch="dev", event="push", db=None, name=JOB):
        db = db or self.db
        self.run_id += 1
        key = ("ci.yml", self.run_id, 1, name)
        db.execute("INSERT INTO ci_runs VALUES (?,?,?,?,?,?,?)", (*key, branch, event, when))
        db.executemany("INSERT INTO ci_test_suites VALUES (?,?,?,?,?)", [(*key, e) for e in entries])
        rows = {(entry, "bin", case): [status, 5, 1] for entry, case, status in cases}
        self.assertTrue(cch.record(db, key, rows, when))
        return key, rows

    def missing(self, renames=None, dbs=None):
        return cch.find_missing(dbs or [self.db], cch.Renames(renames or {}), 3 * DAY, 30 * DAY)


class Parsing(unittest.TestCase):
    def test_results_escapes_and_exe_suffix(self):
        got = cch.parse_log(log("S\ta\\tb\\\\n", "E\tsuccess\t12\ta\\tb\\\\n", binary="yuzu_agent_tests.exe",
                                filters=("[b]", "~[c]")))
        self.assertEqual(got, ("yuzu_agent_tests", ("[b]", "~[c]"), None, [("a\tb\\n", "success", 12)]))

    def test_a_start_without_an_end_names_the_case_that_was_running(self):
        *_, cases = cch.parse_log(log("S\tone", "E\tsuccess\t1\tone", "S\thung"))
        self.assertEqual(cases, [("one", "success", 1), ("hung", cch.INCOMPLETE, 0)])

    def test_a_line_cut_short_by_a_kill_is_dropped(self):
        *_, cases = cch.parse_log(log("S\tone") + "E\tsucc")
        self.assertEqual(cases, [("one", cch.INCOMPLETE, 0)])

    def test_other_files_are_refused(self):
        for text in ("", "hello\n", log("Z\t1"), log("E\tmaybe\t1\tx")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                cch.parse_log(text)

    def test_entry_is_found_from_binary_and_filters(self):
        self.assertEqual(cch.entry_index(TESTS), {
            ("yuzu_agent_tests", ("~[x]", "[a]")): "agent shard A",
            ("yuzu_agent_tests", ("[b]",)): "agent shard B",
            ("yuzu_agent_tests", ("[.h]",)): "hidden",
        })

    def test_collect_keeps_the_worst_result_and_skips_foreign_runs(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            d = Path(d)
            (d / "1.tsv").write_text(log("S\tx", "E\tfailure\t10\tx"))
            (d / "2.tsv").write_text(log("S\tx", "E\tsuccess\t20\tx"))  # flake-retry's second run
            (d / "3.tsv").write_text(log("E\tfailure\t1\tx", filters=("just this case",)))
            (d / "4.tsv").write_text("junk")
            warned = []
            rows, unmatched = cch.collect(d, cch.entry_index(TESTS), warned.append)
        self.assertEqual(rows, {("agent shard B", "yuzu_agent_tests", "x"): ["failure", 30, 2]})
        self.assertEqual((unmatched, len(warned)), (1, 1))


class Recording(Database):
    def test_one_running_row_per_case_and_a_row_per_failure(self):
        self.job(T0, [("s", "ok", "success"), ("s", "bad", "success")])
        self.job(T0 + DAY, [("s", "ok", "skipped"), ("s", "bad", "failure")])
        runs = self.db.execute("SELECT name, jobs, failed, skipped, last_status, first_seen, last_seen, total_ms "
                               "FROM ci_case_runs JOIN ci_case_names USING (case_id) ORDER BY name").fetchall()
        self.assertEqual(runs, [("bad", 2, 1, 0, "failure", T0, T0 + DAY, 10),
                                ("ok", 2, 0, 1, "skipped", T0, T0 + DAY, 10)])
        self.assertEqual(self.db.execute("SELECT run_id, status FROM ci_case_failures").fetchall(),
                         [(2, "failure")])

    def test_importing_a_job_twice_counts_it_once(self):
        key, rows = self.job(T0, [("s", "a", "failure")])
        self.assertFalse(cch.record(self.db, key, rows, T0 + 9))
        self.assertEqual(self.db.execute("SELECT jobs, failed, last_seen FROM ci_case_runs").fetchall(), [(1, 1, T0)])

    def test_a_job_without_its_parent_row_is_refused_whole(self):
        with self.assertRaises(LookupError):
            cch.record(self.db, ("ci.yml", 99, 1, JOB), {("s", "b", "c"): ["success", 1, 1]}, T0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM ci_case_names").fetchone(), (0,))


class Missing(Database):
    def test_a_case_that_stops_is_reported_but_a_move_is_not(self):
        self.job(T0, [("A", "gone", "success"), ("A", "moved", "success")])
        self.job(T0 + 5 * DAY, [("B", "moved", "success")])
        self.assertEqual(self.missing()[1], [(JOB, "A", "bin", "gone", T0)])

    def test_renames_and_retirements_are_not_missing(self):
        self.job(T0, [("A", "old", "success")], entries=["e0", "dead", "lost"])
        self.job(T0 + 5 * DAY, [("A", "new", "success")], entries=["e2"])
        entries, cases = self.missing({"entries": {"e0": "e1", "e1": "e2"}, "cases": {"bin": {"old": "new"}},
                                       "retired_entries": {"dead": "why"}})
        self.assertEqual((entries, cases), ([(JOB, "lost", T0)], []))

    def test_pull_requests_neither_set_nor_satisfy_the_baseline(self):
        self.job(T0, [("A", "dev only", "success")])
        self.job(T0, [("A", "pr only", "success")], branch="feature", event="pull_request")
        self.job(T0 + 5 * DAY, [("A", "x", "success")])
        self.job(T0 + 5 * DAY, [("A", "dev only", "success")], branch="feature", event="pull_request")
        self.assertEqual([c[3] for c in self.missing()[1]], ["dev only"])

    def test_an_idle_pool_reports_nothing_and_old_losses_age_out(self):
        self.job(T0, [("A", "a", "success")], entries=["e"])
        self.assertEqual(self.missing(), ([], []))
        self.job(T0 + 40 * DAY, [("A", "b", "success")], entries=["f"])
        self.assertEqual(self.missing(), ([], []))

    def test_runners_are_read_together(self):
        other = self.new_db("other.db")
        self.job(T0, [("A", "a", "success")], entries=["e"])
        self.job(T0 + 5 * DAY, [("A", "a", "success")], entries=["e"], db=other)
        self.job(T0 + 5 * DAY, [("A", "b", "success")], entries=["f"])
        self.assertEqual(self.missing(dbs=[self.db, other]), ([], []))
        self.assertNotEqual(self.missing(), ([], []))


class RenameFile(unittest.TestCase):
    def test_the_committed_file_is_valid(self):
        cch.load_renames()

    def test_bad_maps_are_refused(self):
        for data in ({"entries": {"a": "b", "b": "a"}}, {"entries": {"a": "a"}}, {"entries": {"a": ""}},
                     {"retired_entries": {"a": " "}}, {"entries": {"a": "b"}, "retired_entries": {"a": "x"}}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                cch.Renames(data)


class SchemaVersion(unittest.TestCase):
    def test_the_case_tables_do_not_raise_the_schema_version(self):
        """A database a newer checkout touched must still open in an older one."""
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            d = Path(d)
            db, logs, build = d / "t.db", d / "logs", d / "build"
            logs.mkdir()
            (build / "meson-info").mkdir(parents=True)
            (build / "meson-info" / "intro-tests.json").write_text(json.dumps(TESTS))
            (logs / "1.tsv").write_text(log("S\tx", "E\tsuccess\t1\tx"))
            env = {**os.environ, "YUZU_TEST_DB": str(db)}
            job = ["--workflow", "ci.yml", "--run-id", "1", "--job-name", JOB]

            def run(script, *args):
                p = subprocess.run([sys.executable, str(ROOT / "scripts" / "test" / script), *args],
                                   env=env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                return p.stdout

            run("test_db.py", "init")
            with closing(sqlite3.connect(db)) as conn:
                before = conn.execute("SELECT store, version FROM schema_meta").fetchall()
            run("test_db.py", "ci-record", *job, "--platform", "linux", "--runner", "r", "--event-name", "push",
                "--commit", "a" * 40, "--branch", "dev", "--started-at", str(T0), "--conclusion", "success")
            self.assertIn("1 case(s)", run("ci_case_history.py", "import", *job, "--builddir", str(build),
                                           "--log-dir", str(logs)))
            self.assertIn("already imported", run("ci_case_history.py", "import", *job, "--builddir", str(build),
                                                  "--log-dir", str(logs)))
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT store, version FROM schema_meta").fetchall(), before)
            self.assertIn("stopped running on dev/main: 0", run("ci_case_history.py", "missing"))


if __name__ == "__main__":
    unittest.main()
