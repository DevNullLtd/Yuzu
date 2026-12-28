#!/usr/bin/env python3
"""Tests for scripts/test/ci_case_history.py: the per-case CI history."""
import argparse
import contextlib
import importlib.util
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "test"))
import ci_case_history as cch  # noqa: E402

DAY = 86400
T0 = 1_780_000_000  # and 60 days on: in the past, because a future date is a finding of its own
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
            "CREATE TABLE ci_runs (workflow_id, run_id, run_attempt, job_name, branch, event_name, started_at,"
            " conclusion);"
            "CREATE TABLE schema_meta (store TEXT PRIMARY KEY, version, upgraded_at);"
            "CREATE TABLE ci_test_suites (workflow_id, run_id, run_attempt, job_name, suite_name, status);")
        return conn

    def job(self, when, cases, entries=(), branch="dev", event="push", db=None, name=JOB, conclusion="success",
            record=True):
        db = db or self.db
        self.run_id += 1
        key = ("ci.yml", self.run_id, 1, name)
        db.execute("INSERT INTO ci_runs VALUES (?,?,?,?,?,?,?,?)", (*key, branch, event, when, conclusion))
        db.executemany("INSERT INTO ci_test_suites VALUES (?,?,?,?,?,?)", [(*key, e, "success") for e in entries])
        rows = {(entry, "bin", case): [status, 5, 1] for entry, case, status in cases}
        if record:
            self.assertTrue(cch.record(db, key, rows, when))
        return key, rows

    def missing(self, renames=None, dbs=None):
        return cch.find_missing([cch.snapshot(db) for db in dbs or [self.db]], cch.Renames(renames or {}), 3 * DAY, 30 * DAY)


class Parsing(unittest.TestCase):
    def test_results_escapes_and_exe_suffix(self):
        got = cch.parse_log(log("S\ta\\tb\\\\n", "E\tsuccess\t12\ta\\tb\\\\n", binary="yuzu_agent_tests.exe",
                                filters=("[b]", "~[c]")))
        self.assertEqual(got, ("yuzu_agent_tests", ("[b]", "~[c]"), None, [("a\tb\\n", "success", 12)], 0))

    def test_a_start_without_an_end_names_the_case_that_was_running(self):
        *_, cases, _ = cch.parse_log(log("S\tone", "E\tsuccess\t1\tone", "S\thung"))
        self.assertEqual(cases, [("one", "success", 1), ("hung", cch.INCOMPLETE, 0)])

    def test_a_line_cut_short_by_a_kill_is_dropped(self):
        *_, cases, _ = cch.parse_log(log("S\tone") + "E\tsucc")
        self.assertEqual(cases, [("one", cch.INCOMPLETE, 0)])

    def test_other_files_are_refused(self):
        for text in ("", "hello\n", "#yuzu-cases\t2\tb\t\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                cch.parse_log(text)

    def test_a_damaged_line_loses_only_itself(self):
        for bad in ("Z\t1", "E\tmaybe\t1\tx", "E\tsuccess\t-1\tx", "E\tsuccess\t9999999999999\tx",
                    "E\tsuccess\t1", "S", "\0\0\0",
                    "S\tfooE\tsuccess\t5\tfoo", "E\tsuccess\t5\tfooS\tbar"):   # two lines joined
            with self.subTest(bad=bad):
                *_, cases, damaged = cch.parse_log(log("S\ta", "E\tsuccess\t1\ta", bad, "S\tb", "E\tfailure\t2\tb"))
                self.assertEqual((cases, damaged), ([("a", "success", 1), ("b", "failure", 2)], 1))

    def test_a_case_whose_end_was_damaged_is_not_called_killed(self):
        *_, cases, damaged = cch.parse_log(log("S\ta", "E\tsucce\t1\ta", "S\tb", "E\tsuccess\t1\tb"))
        self.assertEqual((cases, damaged), ([("b", "success", 1)], 1))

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
            (d / "5.tsv").write_text(log("S\ty", "E\tsuccess\t1\ty", "junk"))
            (d / "6.tsv").mkdir()
            got = cch.collect(d, cch.entry_index(TESTS))
        self.assertEqual(got.rows, {("agent shard B", "yuzu_agent_tests", "x"): ["failure", 30, 2],
                                    ("agent shard B", "yuzu_agent_tests", "y"): ["success", 1, 1]})
        self.assertEqual((got.unmatched, got.entries, len(got.problems)), (1, {"agent shard B"}, 3))

    def test_the_worst_result_wins_in_either_order(self):
        # A name that both ran and skipped (two EUnit cases can share one) did run.
        for order, want in ((("success", "failure"), "failure"), (("failure", "success"), "failure"),
                            (("success", "skipped"), "success"), (("skipped", "success"), "success"),
                            (("skipped", "failure"), "failure")):
            with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
                for i, status in enumerate(order):
                    Path(d, f"{i}.tsv").write_text(log("S\tx", f"E\t{status}\t1\tx"))
                (row,) = cch.collect(Path(d), cch.entry_index(TESTS)).rows.values()
            self.assertEqual(row[0], want)


FIXTURE = os.environ.get("YUZU_CASE_LOG_FIXTURE")


@unittest.skipUnless(FIXTURE, "Meson passes the fixture program")
class RealListener(unittest.TestCase):
    """The parser against what tests/unit/test_case_log_listener.cpp really writes."""

    def run_fixture(self, *filters, **env):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            rc = subprocess.run([FIXTURE, *filters, "--order", "decl"], capture_output=True,
                                env={**os.environ, "YUZU_TEST_CASE_LOG_DIR": d, **env}).returncode
            (made,) = Path(d).iterdir()
            return rc, cch.parse_log(made.read_text(encoding="utf-8"))

    def test_results_names_and_filters(self):
        _, (binary, filters, entry, cases, damaged) = self.run_fixture("[plain],[odd]", "~[none]")
        self.assertEqual((binary, filters, entry, damaged),
                         ("yuzu_case_log_fixture", ("[plain],[odd]", "~[none]"), None, 0))
        self.assertEqual([c[:2] for c in cases], [
            ("passes", "success"), ("fails", "failure"), ("skips", "skipped"), ("tab\there \\n \\", "success")])

    def test_skipped_means_that_no_part_of_the_case_ran(self):
        _, (*_, cases, _) = self.run_fixture("[parts]")
        self.assertEqual([c[:2] for c in cases], [
            ("first section skips", "success"), ("last section skips", "success"), ("one value skips", "success"),
            ("one section fails, one skips", "failure"), ("set-up, then skips", "skipped"),
            ("set-up, then every section skips", "skipped")])

    @unittest.skipIf(os.name == "nt", "POSIX")
    def test_a_killed_process_names_its_case(self):
        rc, (*_, cases, damaged) = self.run_fixture("[killed]")
        self.assertEqual((rc, cases, damaged), (-signal.SIGKILL, [("is killed", cch.INCOMPLETE, 0)], 0))

    @unittest.skipIf(os.name == "nt", "POSIX")
    def test_a_terminated_process_reports_a_failure(self):
        # Catch2's own handler allocates, which TSan would report and stop at.
        tsan = os.environ.get("TSAN_OPTIONS", "") + ":report_signal_unsafe=0"
        _, (*_, cases, _) = self.run_fixture("[terminated]", TSAN_OPTIONS=tsan)
        self.assertEqual([c[:2] for c in cases], [("is terminated", "failure")])

    @unittest.skipIf(os.name == "nt", "POSIX")
    def test_programs_a_test_starts_do_not_hold_the_log(self):
        _, (*_, cases, _) = self.run_fixture("[inherit]")
        self.assertEqual([c[:2] for c in cases], [("starts a program", "success")])

    @unittest.skipIf(os.name == "nt", "POSIX")
    def test_a_forked_child_records_nothing(self):
        _, (*_, cases, damaged) = self.run_fixture("[forks]")
        self.assertEqual(([c[:2] for c in cases], damaged), ([("forks", "success")], 0))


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
        self.assertEqual(self.missing().cases, [(JOB, "A", "bin", "gone", T0)])

    def test_renames_and_retirements_are_not_missing(self):
        self.job(T0, [("A", "old", "success")], entries=["e0", "dead", "lost"])
        self.job(T0 + 5 * DAY, [("A", "new", "success")], entries=["e2"])
        got = self.missing({"entries": {"e0": "e1", "e1": "e2"}, "cases": {"bin": {"old": "new"}},
                            "retired_entries": {"dead": "why"}})
        self.assertEqual((got.entries, got.cases), ([(JOB, "lost", T0)], []))

    def test_a_retired_entry_takes_its_cases_along(self):
        self.job(T0, [("dead", "c", "success")], entries=["dead"])
        self.job(T0 + 5 * DAY, [("A", "x", "success")], entries=["A"])
        self.assertTrue(self.missing().cases)
        got = self.missing({"retired_entries": {"dead": "why"}})
        self.assertFalse(got)
        self.assertEqual([c[3] for c in got.retired], ["c"])  # still shown

    def test_what_only_skips_has_stopped(self):
        self.job(T0, [("A", "c", "success"), ("A", "never", "skipped")], entries=["A", "B"])
        key, _ = self.job(T0 + 5 * DAY, [("A", "c", "skipped"), ("A", "x", "success"), ("A", "never", "skipped")],
                          entries=["A"])
        self.db.execute("INSERT INTO ci_test_suites VALUES (?,?,?,?,'B','skipped')", key)
        got = self.missing()
        self.assertEqual((got.entries, [c[3] for c in got.cases]), ([(JOB, "B", T0)], ["c"]))

    def test_a_renamed_binary_keeps_its_cases(self):
        self.job(T0, [("A", "c", "success")], entries=["A"])
        self.job(T0 + 5 * DAY, [], entries=["A"], record=False)
        cch.record(self.db, ("ci.yml", self.run_id, 1, JOB), {("A", "bin2", "c"): ["success", 1, 1]}, T0 + 5 * DAY)
        self.assertTrue(self.missing().cases)
        self.assertFalse(self.missing({"binaries": {"bin": "bin2"}}))

    def test_a_job_that_stopped_is_reported_and_a_renamed_one_is_not(self):
        self.job(T0, [("A", "a", "success"), ("A", "b", "success")], entries=["A"], name="Linux gcc-15")
        self.job(T0 + 5 * DAY, [("A", "a", "success")], entries=["A"], name="Linux gcc-16")
        self.assertEqual(self.missing().jobs, [("Linux gcc-15", T0)])
        got = self.missing({"jobs": {"Linux gcc-15": "Linux gcc-16"}})
        self.assertEqual((got.jobs, [c[3] for c in got.cases]), ([], ["b"]))

    def test_recording_that_stopped_is_not_silence(self):
        self.job(T0, [("A", "a", "success")], entries=["A"])
        self.job(T0 + 2 * DAY, [], entries=["A"], record=False)
        self.assertFalse(self.missing())
        self.job(T0 + 60 * DAY, [], entries=["A"], record=False)
        self.assertEqual(self.missing().recording, [(JOB, T0)])

    def test_recording_that_never_started_is_not_silence(self):
        self.job(T0, [], entries=["A"], record=False)
        self.assertEqual(self.missing().recording, [(JOB, None)])
        # Another job that records must not hide it, and one long gone is no news.
        self.job(T0, [("A", "a", "success")], entries=["A"], name="Windows")
        self.job(T0 - 60 * DAY, [], entries=["A"], name="old", record=False)
        self.assertEqual(self.missing().recording, [(JOB, None)])

    def test_a_pull_request_to_dev_is_no_baseline_either(self):
        self.job(T0, [("A", "pr only", "success")], entries=["pr only"], event="pull_request")
        self.job(T0 + 5 * DAY, [("A", "x", "success")], entries=["A"])
        self.assertFalse(self.missing())

    def test_pull_requests_neither_set_nor_satisfy_the_baseline(self):
        self.job(T0, [("A", "dev only", "success")])
        self.job(T0, [("A", "pr only", "success")], branch="feature", event="pull_request")
        self.job(T0 + 5 * DAY, [("A", "x", "success")])
        self.job(T0 + 5 * DAY, [("A", "dev only", "success")], branch="feature", event="pull_request")
        self.assertEqual([c[3] for c in self.missing().cases], ["dev only"])

    def test_an_idle_pool_reports_nothing_and_old_losses_age_out(self):
        self.job(T0, [("A", "a", "success")], entries=["e"])
        self.assertFalse(self.missing())
        self.job(T0 + 40 * DAY, [("A", "b", "success")], entries=["f"])
        self.assertFalse(self.missing())

    def test_runners_are_read_together(self):
        other = self.new_db("other.db")
        self.job(T0, [("A", "a", "success")], entries=["e"])
        self.job(T0 + 5 * DAY, [("A", "a", "success")], entries=["e"], db=other)
        self.job(T0 + 5 * DAY, [("A", "b", "success")], entries=["f"])
        self.assertFalse(self.missing(dbs=[self.db, other]))
        self.assertTrue(self.missing())


class Commands(Database):
    def run_command(self, *argv, **env):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                unittest.mock.patch.dict(os.environ, {"YUZU_TEST_DB": str(self.dir / "test-runs.db"), **env}):
            rc = cch.main(list(argv))
        return rc, out.getvalue()

    def test_missing_fails_only_when_asked_and_names_its_database(self):
        self.job(T0, [("A", "gone", "success")], entries=["A"])
        self.assertEqual(self.run_command("missing", "--fail")[0], 0)
        self.job(T0 + 5 * DAY, [("A", "x", "success")], entries=["A"])
        rc, text = self.run_command("missing")
        self.assertEqual(rc, 0)
        self.assertIn("gone", text)
        self.assertIn("test-runs.db", text)
        self.assertEqual(self.run_command("missing", "--fail")[0], 1)

    def test_missing_fails_when_cases_are_not_recorded(self):
        self.job(T0, [], entries=["A"], record=False)
        with unittest.mock.patch.object(cch, "CASES_EXPECTED_FROM", cch._day(int(time.time()))):
            rc, text = self.run_command("missing", "--fail")
        self.assertEqual(rc, 1)
        self.assertRegex(text, f"(?s)NOT BEING RECORDED.*never +{JOB}")
        with unittest.mock.patch.object(cch, "CASES_EXPECTED_FROM", cch._day(int(time.time()) + 2 * DAY)):
            rc, text = self.run_command("missing", "--fail")
        self.assertEqual(rc, 0)  # recording is new, and no job of any database has recorded a case yet
        self.assertIn("RECORDING HAS NOT STARTED", text)
        self.job(T0, [("A", "a", "success")], entries=["A"], name="Windows")
        rc, text = self.run_command("missing", "--fail")
        self.assertEqual(rc, 1)
        self.assertRegex(text, f"(?s)NOT BEING RECORDED.*never +{JOB}")

    def test_a_database_without_runs_is_not_a_clean_result(self):
        other = self.dir / "other.db"
        self.new_db("other.db").commit()
        self.job(T0, [("A", "a", "success")], entries=["A"])
        self.db.commit()
        rc, text = self.run_command("missing", "--fail", "--db", str(self.dir / "test-runs.db"), "--db", str(other))
        self.assertEqual((rc, text.count("NOTHING TO COMPARE")), (1, 1))
        self.assertIn(f"no dev/main test result in {other}", text)

    def test_a_silent_runner_is_named_however_old_and_every_database_is_dated(self):
        other = self.new_db("other.db")
        self.job(T0, [("A", "lost with its runner", "success")], entries=["A"], db=other)
        self.job(T0 + 35 * DAY, [("A", "a", "success")], entries=["A"])
        paths = [str(self.dir / "test-runs.db"), str(self.dir / "other.db")]
        rc, text = self.run_command("missing", "--fail", "--db", paths[0], "--db", paths[1])
        self.assertEqual(rc, 1)
        self.assertIn(f"SILENT RUNNER: nothing from dev/main since {cch._day(T0)} in {paths[1]}", text)
        paths = [f"{self.dir.name}/test-runs.db", paths[1]]
        for path, day in zip(paths, (T0 + 35 * DAY, T0)):
            self.assertIn(f"{cch._day(day)}  {path}", text)
        self.assertEqual(self.run_command("missing", "--fail", "--silent-after", "36d",
                                          "--db", str(self.dir / "test-runs.db"), "--db", paths[1])[0], 0)

    def test_recording_that_stopped_everywhere_is_reported_only_with_max_age(self):
        self.job(int(time.time()) - 8 * DAY, [("A", "a", "success")], entries=["A"])
        self.assertEqual(self.run_command("missing", "--fail")[0], 0)
        rc, text = self.run_command("missing", "--fail", "--max-age", "7d")
        self.assertEqual(rc, 1)
        self.assertIn("NOTHING IS BEING RECORDED", text)
        self.assertEqual(self.run_command("missing", "--max-age", "7d")[0], 0)
        self.assertEqual(self.run_command("missing", "--fail", "--max-age", "9d")[0], 0)
        self.job(int(time.time()) + 400 * DAY, [], entries=["A"], record=False)
        self.assertIn("NOTHING IS BEING RECORDED", self.run_command("missing", "--max-age", "7d")[1])
        # One database that still records is enough.
        self.job(int(time.time()), [("A", "a", "success")], entries=["A"], db=self.new_db("new.db"))
        text = self.run_command("missing", "--max-age", "7d", "--db", str(self.dir / "test-runs.db"),
                                "--db", str(self.dir / "new.db"))[1]
        self.assertNotIn("NOTHING IS BEING RECORDED", text)

    def test_a_job_from_the_future_hides_no_loss(self):
        now = int(time.time())
        self.job(now - 10 * DAY, [("A", "lost case", "success"), ("A", "a", "success")], entries=["A", "lost entry"])
        self.job(now + 400 * DAY, [("A", "lost case", "success"), ("A", "a", "success")], entries=["A", "lost entry"])
        self.job(now - DAY, [("A", "a", "success")], entries=["A"], db=self.new_db("other.db"))
        both = ("--db", str(self.dir / "test-runs.db"), "--db", str(self.dir / "other.db"))
        rc, text = self.run_command("missing", "--fail", *both)
        self.assertEqual(rc, 1)
        self.assertEqual(text.count("FUTURE DATE: "), 1)
        self.assertIn(f"FUTURE DATE: {JOB} was recorded on {cch._day(now + 400 * DAY)}", text)
        self.assertIn(f"{cch._day(now - 10 * DAY)}  lost entry", text)
        self.assertRegex(text, r"future date, and not since[^\n]*: 1\n[^\n]*lost case")
        self.assertNotRegex(text, r"\] a  ")  # it still runs
        text = self.run_command("missing", "--silent-after", "30d", *both)[1]
        self.assertNotIn("SILENT", text)

    def test_the_first_real_job_after_a_wrong_clock_dates_its_cases_again(self):
        now = int(time.time())
        self.job(now + 400 * DAY, [("A", "a", "success"), ("A", "b", "success")], entries=["A"])
        self.assertEqual(self.missing().undated, [])  # its job has not recorded since: nothing to compare
        self.job(now, [("A", "a", "success")], entries=["A"])
        self.assertEqual([c[3] for c in self.missing().undated], ["b"])

    def test_a_slow_clock_does_not_hide_a_loss(self):
        now = int(time.time())
        self.job(now - 400 * DAY, [("A", "lost", "success"), ("A", "a", "success")], entries=["A"])
        self.job(now - 6 * DAY, [("A", "lost", "success"), ("A", "a", "success")], entries=["A"])
        self.job(now - 50 * DAY, [("A", "lost", "success"), ("A", "a", "success")], entries=["A"])  # really: 5 days ago
        self.job(now, [("A", "a", "success")], entries=["A"])
        self.assertEqual([(c[3], c[4]) for c in self.missing().cases], [("lost", now - 6 * DAY)])

    def test_a_pull_request_moves_neither_date(self):
        self.job(T0, [("A", "a", "success")], entries=["A"], branch="topic", event="pull_request")
        self.assertEqual(self.db.execute("SELECT base_last_seen, base_max_seen FROM ci_case_runs").fetchall(), [(None, None)])
        self.job(T0 + DAY, [("A", "a", "success")], entries=["A"])
        self.job(T0 + 2 * DAY, [("A", "a", "success")], entries=["A"], branch="topic", event="pull_request")
        self.assertEqual(self.db.execute("SELECT base_last_seen, base_max_seen FROM ci_case_runs").fetchall(),
                         [(T0 + DAY, T0 + DAY)])

    def test_an_old_date_elsewhere_does_not_hide_a_case_with_a_future_date(self):
        now = int(time.time())
        for old, named in ((40, "undated"), (10, "cases"), (1, None)):
            with self.subTest(old):
                a, b = self.new_db(f"a{old}.db"), self.new_db(f"b{old}.db")
                self.job(now + 400 * DAY, [("A", "c", "success")], entries=["A"], db=a)
                self.job(now - old * DAY, [("A", "c", "success")], entries=["A"], db=b)
                self.job(now, [("A", "a", "success")], entries=["A"], db=b)
                got = self.missing(dbs=[a, b])
                self.assertEqual({k: [c[3] for c in getattr(got, k)] for k in ("undated", "cases")},
                                 {k: ["c"] if k == named else [] for k in ("undated", "cases")})

    def test_the_clean_up_after_a_wrong_clock_hides_no_later_loss(self):
        """The two UPDATEs of docs/ci-architecture.md, "Case history", then the case comes back and is lost again."""
        now = int(time.time())
        self.job(now + 100 * DAY, [("A", "c", "success")], entries=["A"])
        self.job(now, [("A", "a", "success")], entries=["A"])
        self.db.execute("UPDATE ci_case_runs SET base_max_seen = base_last_seen WHERE base_max_seen > ?", (now,))
        self.assertEqual([c[3] for c in self.missing().undated], ["c"])
        self.db.execute("UPDATE ci_case_runs SET base_last_seen = NULL, base_max_seen = NULL WHERE base_last_seen > ?", (now,))
        self.assertFalse(self.missing().undated)
        self.job(now + 90 * DAY, [("A", "c", "success")], entries=["A"])
        self.job(now + 101 * DAY, [("A", "a", "success")], entries=["A"])
        with unittest.mock.patch.object(cch.time, "time", lambda: now + 101 * DAY):
            self.assertEqual([(c[3], c[4]) for c in self.missing().cases], [("c", now + 90 * DAY)])

    def test_a_wrong_clock_on_a_big_database_is_read_in_seconds(self):
        now, names = int(time.time()), [f"c{i}" for i in range(20000)]
        fast = ([(JOB, "A", True, now + 400 * DAY)], [(JOB, "A", "bin", n, now + 400 * DAY) for n in names])
        good = ([(JOB, "A", False, now)], [(JOB, "A", "bin", n, now) for n in names])
        t0 = time.process_time()
        self.assertEqual(cch.find_missing([fast, good], cch.Renames({}), 3 * DAY, 30 * DAY).undated, [])
        self.assertLess(time.process_time() - t0, 5)  # 0.1 s; one pass over all cases per case took 20 s

    def test_a_wrong_date_alone_is_a_finding(self):
        for field in ("future", "undated"):
            got = cch.Missing()
            self.assertFalse(got)
            setattr(got, field, [("x",)])
            self.assertTrue(got, field)

    def test_a_removed_case_is_shown_and_does_not_fail(self):
        self.job(T0, [("A", "gone", "success")], entries=["A"])
        self.job(T0 + 5 * DAY, [("A", "x", "success")], entries=["A"])
        binary = self.missing().cases[0][2]
        got = self.missing({"retired_cases": {binary: {"gone": "why"}}})
        self.assertFalse(got)
        self.assertEqual([c[3] for c in got.retired], ["gone"])
        self.job(int(time.time()) + 400 * DAY, [("A", "gone", "success")], entries=["A"])
        self.assertEqual(self.missing({"retired_cases": {binary: {"gone": "why"}}}).undated, [])
        self.assertEqual(len(self.missing().undated), 1)
        self.db.execute("UPDATE ci_case_runs SET base_last_seen=?, base_max_seen=? WHERE base_max_seen > ?",
                        (T0, T0, time.time()))
        self.assertEqual(len(self.missing({"retired_cases": {"other": {"gone": "why"}}}).cases), 1)
        renames = cch.Renames({"binaries": {"old": "new"}, "retired_cases": {"old": {"c": "why"}}})
        self.assertEqual(renames.reused([], [("new", "c")]), ["case 'c' of new"])

    def test_one_bad_database_does_not_hide_the_others(self):
        self.job(T0, [("A", "gone", "success")], entries=["A"])
        self.job(T0 + 5 * DAY, [("A", "x", "success")], entries=["A"])
        bad = self.dir / "bad" / "test-runs.db"
        bad.parent.mkdir()
        for content in (b"not a database, but long enough to be read as one" * 20, None, b""):
            if content is not None:
                bad.write_bytes(content)
            else:
                bad.unlink()
            rc, text = self.run_command("missing", "--db", str(bad), "--db", str(self.dir / "test-runs.db"))
            self.assertEqual(rc, 1)
            self.assertIn("UNREADABLE DATABASE: bad/test-runs.db: ", text)
            self.assertIn("gone", text)

    def test_suite_stats_count_skips_and_leave_them_out_of_the_times(self):
        now = int(time.time())
        db = sqlite3.connect(":memory:")
        db.executescript("CREATE TABLE ci_runs (workflow_id, run_id, run_attempt, job_name, platform, runner);"
                         "CREATE TABLE ci_test_suites (workflow_id, run_id, run_attempt, job_name, suite_name, status,"
                         " duration_seconds, timeout_seconds, recorded_at);")
        for n, (status, secs) in enumerate((("success", 10), ("success", 20), ("skipped", 0))):
            db.execute("INSERT INTO ci_runs VALUES ('w',?,1,'j','linux','r')", (n,))
            db.execute("INSERT INTO ci_test_suites VALUES ('w',?,1,'j','A',?,?,60,?)", (n, status, secs, now))
        with unittest.mock.patch.object(cch.test_db, "connect", lambda: contextlib.closing(db)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cch.test_db.cmd_ci_suite_stats(argparse.Namespace(since="1d", platform=None, runner=None))
        self.assertRegex(out.getvalue(), r"A +3 +0 +0 +1 +15\.0s +20\.0s +20\.0s")

    def test_the_daily_dates_come_last(self):
        """ci-missing-tests.yml compares what stands above them with its last report."""
        self.job(T0, [("A", "a", "success")], entries=["A"])
        above, below = self.run_command("missing")[1].split(cch.DATABASES_READ)
        self.assertNotIn(cch._day(T0), above)
        self.assertEqual(below.split(), [cch._day(T0), f"{self.dir.name}/test-runs.db"])

    def pool_report(self, *names, dbs="*/test-runs.db"):
        spec = importlib.util.spec_from_file_location("pool", ROOT / "scripts/ci/ci-missing-report.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        inventory = self.dir / "inventory.json"
        inventory.write_text(json.dumps({"expected_runners": [
            *({"name": n, "labels": ["pool"]} for n in names), {"name": "elsewhere", "labels": ["other pool"]}]}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = module.main(["--label", "pool", "--glob", str(self.dir / dbs)], inventory)
        return rc, out.getvalue()

    def test_a_pool_report_needs_a_database_from_every_runner(self):
        now = int(time.time())
        for name in ("r-0", "r-1"):
            (self.dir / name).mkdir()
            db = self.new_db(f"{name}/test-runs.db")
            self.job(now, [("A", "a", "success")], entries=["A"], db=db)
            db.close()  # Windows does not delete an open file, see below
        self.assertEqual(self.pool_report("r-0", "r-1")[0], 0)
        rc, text = self.pool_report("r-0", "r-1", "r-2")
        self.assertEqual(rc, 1)
        self.assertIn("for runner r-2", text)
        self.assertEqual(self.pool_report()[0], 1)
        self.assertEqual(self.pool_report("r-3")[0], 1)
        for name in ("r-0", "r-1"):
            (self.dir / name / "test-runs.db").unlink()
        self.assertEqual(self.pool_report("r-0"), (1, "NO DATABASE: nothing for runner r-0\n"))

    def pool(self, **dbs):
        for name, jobs in dbs.items():
            (self.dir / name).mkdir()
            db = self.new_db(f"{name}/test-runs.db")
            for when, entries in jobs:
                self.job(int(time.time()) + when * DAY, [("A", "a", "success")], entries=entries, db=db)

    def test_a_pool_report_fails_on_a_lost_test(self):
        self.pool(r0=[(-5, ["A", "lost"]), (0, ["A"])], r1=[(-1, ["A"])])
        rc, text = self.pool_report("r0", "r1")
        self.assertEqual(rc, 1)
        self.assertRegex(text, r"entries that stopped[^\n]*: 1\n[^\n]* lost ")

    def test_a_pool_report_reads_both_databases_of_a_runner_that_moved(self):
        now = int(time.time())
        for old, new in (("w1", "w2"), ("w4", "w3")):
            for place, when, entries in ((old, now - 5 * DAY, ["A", "lost"]), (new, now, ["A"])):
                (self.dir / place / "r0").mkdir(parents=True)
                self.job(when, [("A", "a", "success")], entries=entries, db=self.new_db(f"{place}/r0/test-runs.db"))
            rc, text = self.pool_report("r0", dbs=f"w[{old[1]}{new[1]}]/*/test-runs.db")
            self.assertEqual(rc, 1)
            self.assertIn(f"SAME RUNNER TWICE: r0 has 2 databases, all read here, in {', '.join(sorted((old, new)))}. ", text)
            self.assertRegex(text, r"entries that stopped[^\n]*: 1\n[^\n]* lost ")

    def test_a_pool_report_fails_when_nothing_is_recorded_any_more(self):
        self.pool(r0=[(-8, ["A"])])
        self.assertEqual(self.pool_report("r0")[0], 1)

    def test_a_pool_report_reads_a_runner_that_left_the_inventory(self):
        self.pool(r0=[(0, ["A"])], gone=[(-5, ["A", "only here"])])
        rc, text = self.pool_report("r0")
        self.assertEqual(rc, 1)
        self.assertIn("UNLISTED RUNNER: gone ", text)
        self.assertIn("only here", text)
        self.assertNotIn(str(self.dir), text)  # the report becomes a public issue

    def test_failures_follow_renames(self):
        now = int(time.time())
        self.job(now, [("A", "old", "failure")], name="j1")
        self.job(now, [("B", "new", "failure")], name="j2")
        renames = cch.Renames({"jobs": {"j1": "j2"}, "entries": {"A": "B"}, "cases": {"bin": {"old": "new"}}})
        with unittest.mock.patch.object(cch, "load_renames", lambda *_: renames):
            _, text = self.run_command("failures")
        self.assertRegex(text, r"(?m)^ +2 .* j2 / B / new$")
        self.assertNotIn(" old", text)

    def test_failures_keep_pull_requests_and_cancelled_jobs_apart(self):
        now = int(time.time())
        bad = [("A", "bad\x1b[2J", "failure")]
        self.job(now, bad)
        self.job(now, bad, branch="f", event="pull_request")
        self.job(now, bad, branch="f", event="pull_request", conclusion="cancelled")
        self.job(now, bad, conclusion="cancelled")
        self.job(now, [("A", "hung", cch.INCOMPLETE), ("A", "fine", "success")])
        rc, text = self.run_command("failures")
        self.assertEqual(rc, 0)
        lines = {line.split(" / ")[-1]: line.split()[:4] for line in text.splitlines() if " / A / " in line}
        self.assertEqual(lines, {"bad\\x1b[2J": ["1", "0", "1", "2"], "hung": ["0", "1", "0", "0"]})

    def import_job(self, logs, entries):
        """Import, for a job whose Meson record says `entries` ran, the given {file: text}."""
        build, log_dir = self.dir / "build", self.dir / "logs"
        (build / "meson-info").mkdir(parents=True)
        (build / "meson-info" / "intro-tests.json").write_text(json.dumps(TESTS))
        log_dir.mkdir()
        for name, text in logs.items():
            (log_dir / name).write_text(text)
        self.job(T0, [], entries=entries, record=False)
        self.db.execute("INSERT INTO ci_test_suites VALUES ('ci.yml',?,1,?,'hidden','skipped')", (self.run_id, JOB))
        return self.run_command("import", "--workflow", "ci.yml", "--run-id", str(self.run_id), "--job-name", JOB,
                                "--builddir", str(build), "--log-dir", str(log_dir),
                                GITHUB_STEP_SUMMARY=str(self.dir / "summary"))

    def test_a_job_whose_tests_ran_unrecorded_warns(self):
        rc, text = self.import_job({}, ["agent shard A", "script"])
        self.assertEqual(rc, 0)
        self.assertRegex(text, "::warning::.*1 entr.*agent shard A")
        self.assertNotIn("ended before tests", text)

    def test_a_gateway_entry_that_recorded_nothing_warns(self):
        run = ["python3", "/w/scripts/test_gateway.py", "/w/gateway"]
        tests = [{"name": n, "cmd": run + [n]} for n in ("eunit", "ct", "xref")]
        with unittest.mock.patch.dict(globals(), TESTS=tests):
            _, text = self.import_job({}, ["eunit", "ct", "xref"])
        self.assertRegex(text, "::warning::.*2 entr.*ct")

    def test_a_log_without_cases_is_not_a_recording(self):
        _, text = self.import_job({"1.tsv": log("S\tx", "E\tsuccess\t1\tx"),
                                   "2.tsv": "#yuzu-cases\t1\tgateway_eunit\t\tagent shard A\n"},
                                  ["agent shard A", "agent shard B"])
        self.assertRegex(text, "::warning::.*1 entr.*agent shard A")
        self.assertIn("1 case(s) from 1 entr", text)

    def test_an_unwritable_summary_does_not_fail_the_import(self):
        (self.dir / "summary").mkdir()
        rc, _ = self.import_job({"1.tsv": log("S\tx", "E\tsuccess\t1\tx")}, ["agent shard B"])
        self.assertEqual(rc, 0)

    def test_a_job_that_ended_before_its_tests_does_not_warn(self):
        rc, text = self.import_job({}, [])
        self.assertEqual((rc, "::warning::" in text, "ended before tests" in text), (0, False, True))

    def test_damage_is_reported_and_the_rest_kept(self):
        rc, text = self.import_job({"1.tsv": log("S\tx", "E\tsuccess\t1\tx", "junk")}, ["agent shard B"])
        self.assertEqual(rc, 0)
        self.assertRegex(text, "::warning::.*1 damaged line")
        self.assertIn("1 case(s)", (self.dir / "summary").read_text())

    def test_a_clean_import_does_not_warn(self):
        _, text = self.import_job({"1.tsv": log("S\tx", "E\tsuccess\t1\tx")}, ["agent shard B"])
        self.assertNotIn("::warning::", text)

    def test_a_name_called_gone_that_runs_warns(self):
        renames = cch.Renames({"entries": {"agent shard B": "z"}, "cases": {"yuzu_agent_tests": {"x": "y"}},
                               "jobs": {JOB: "j"}, "binaries": {"yuzu_agent_tests": "b"}})
        with unittest.mock.patch.object(cch, "load_renames", lambda *_: renames):
            _, text = self.import_job({"1.tsv": log("S\tx", "E\tsuccess\t1\tx")}, ["agent shard B"])
        self.assertEqual(text.count("as renamed or retired, but it ran"), 4)


class RenameFile(unittest.TestCase):
    def test_the_committed_file_is_valid(self):
        cch.load_renames()

    @unittest.skipUnless(os.environ.get("MESON_BUILD_ROOT"), "needs a configured build")
    def test_no_registered_entry_is_called_gone(self):
        """Such a name would never be reported missing again."""
        intro = Path(os.environ["MESON_BUILD_ROOT"], "meson-info", "intro-tests.json")
        names = {t["name"] for t in json.loads(intro.read_text(encoding="utf-8"))}
        self.assertEqual(cch.load_renames().reused(names, ()), [])

    def test_reused_names_are_found(self):
        renames = cch.Renames({"entries": {"a": "b"}, "retired_entries": {"c": "why"}, "cases": {"bin": {"x": "y"}}})
        self.assertEqual(renames.reused({"a", "b", "c"}, {("bin", "x"), ("bin", "y"), ("other", "x")}),
                         ["entry 'a'", "entry 'c'", "case 'x' of bin"])

    def test_a_name_given_twice_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="yuzu_test_") as d:
            path = Path(d, "r.json")
            path.write_text('{"entries": {"a": "b"}, "entries": {"c": "d"}}')
            with self.assertRaises(ValueError):
                cch.load_renames(path)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cch.load_renames_or_none(path).entry("a"), "a")

    def test_bad_maps_are_refused(self):
        for data in ({"entries": {"a": "b", "b": "a"}}, {"entries": {"a": "a"}}, {"entries": {"a": ""}},
                     {"retired_entries": {"a": " "}}, {"retired_cases": {"b": {"a": ""}}}, {"job": {"a": "b"}}, {"entries": {"a": "b"}, "retired_entries": {"a": "x"}}):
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
            env.pop("GITHUB_STEP_SUMMARY", None)  # not this job's cases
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
                self.assertEqual(set(conn.execute("SELECT store, version FROM schema_meta")),
                                 {*before, (cch.SCHEMA_STORE, cch.SCHEMA_VERSION)})
            self.assertIn("stopped running on dev/main: 0", run("ci_case_history.py", "missing"))


if __name__ == "__main__":
    unittest.main()
