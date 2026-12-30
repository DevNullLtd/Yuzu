#!/usr/bin/env python3
"""ci_case_history.py - per-case test history, beside the Meson-entry history in test-runs.db.

`ci_test_suites` holds one row per Meson entry per job, so it cannot show a case that moved to
another shard, was renamed, or stopped running. This module records the cases.

    import    read the *.tsv files one CI job's tests wrote (called by ci-telemetry.py finish)
    missing   what ran on dev/main before and no longer does: Meson entries and cases
    failures  cases that failed or never finished

Who writes the files: tests/unit/test_case_log_listener.cpp (Catch2) and
scripts/gateway_test_artifacts.py (EUnit, Common Test), into $YUZU_TEST_CASE_LOG_DIR.

Size: a full job runs tens of thousands of cases, so there is no row per case per job. Each
(job name, Meson entry, case) has ONE running row; only a case that failed or never finished
also gets a row of its own per job.

Schema: the tables are additive and deliberately do NOT raise test_db.py's SCHEMA_VERSION. The
database outlives a checkout and jobs from many branches share it; an older checkout refuses a
database with a newer version and would record nothing at all.

Renames: tests/test-renames.json maps old names to new ones, so a renamed entry, case, binary
or CI job keeps its history and is not reported missing.

Limits: EUnit gives several cases one name, and the worst result counts for all of them. Of a
process that was killed only the case it was in is recorded; the ones after it are absent.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_db  # noqa: E402

RENAMES = Path(__file__).resolve().parents[2] / "tests" / "test-renames.json"
MAGIC = "#yuzu-cases"
# A case that was started and never ended (its process was killed outright), or that EUnit
# cancelled. A process stopped by a signal Catch2 handles, SIGTERM included, reports a failure.
INCOMPLETE = "incomplete"
# Worst first: one job can run a case twice (flake-retry.py re-runs a failed entry).
SEVERITY = {"failure": 3, INCOMPLETE: 2, "success": 1, "skipped": 0}
BASE_BRANCHES = ("dev", "main")
SCHEMA_STORE, SCHEMA_VERSION = "ci_cases", 1   # a row of its own in test_db.py's schema_meta
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_MS = 7 * 86400 * 1000

TABLES = """
CREATE TABLE IF NOT EXISTS ci_case_names (
    case_id INTEGER PRIMARY KEY,
    binary  TEXT NOT NULL,
    name    TEXT NOT NULL,
    UNIQUE (binary, name)
);
CREATE TABLE IF NOT EXISTS ci_case_runs (
    job_name         TEXT NOT NULL,
    entry            TEXT NOT NULL,
    case_id          INTEGER NOT NULL REFERENCES ci_case_names(case_id),
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL,
    base_last_seen   INTEGER,  -- when it last ran on dev/main, by the runner's clock
    base_max_seen    INTEGER,  -- the latest such date: differs only if the clock was ever wrong
    jobs             INTEGER NOT NULL,
    failed           INTEGER NOT NULL,
    skipped          INTEGER NOT NULL,
    last_status      TEXT NOT NULL,
    total_ms         INTEGER NOT NULL,
    max_ms           INTEGER NOT NULL,
    PRIMARY KEY (job_name, entry, case_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ci_case_failures (
    workflow_id TEXT NOT NULL,
    run_id      INTEGER NOT NULL,
    run_attempt INTEGER NOT NULL,
    job_name    TEXT NOT NULL,
    entry       TEXT NOT NULL,
    case_id     INTEGER NOT NULL REFERENCES ci_case_names(case_id),
    status      TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    runs        INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (workflow_id, run_id, run_attempt, job_name, entry, case_id)
);
CREATE INDEX IF NOT EXISTS idx_ci_case_failures_time ON ci_case_failures(recorded_at);
CREATE TABLE IF NOT EXISTS ci_case_imports (
    workflow_id TEXT NOT NULL,
    run_id      INTEGER NOT NULL,
    run_attempt INTEGER NOT NULL,
    job_name    TEXT NOT NULL,
    cases       INTEGER NOT NULL,
    failed      INTEGER NOT NULL,
    skipped     INTEGER NOT NULL,
    incomplete  INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (workflow_id, run_id, run_attempt, job_name)
);
"""


# -- renames -----------------------------------------------------------------
class Renames:
    """Old name -> current name, followed through chains (a -> b -> c)."""

    def __init__(self, data: dict):
        unknown = set(data) - {"_comment", "jobs", "entries", "binaries", "cases", "retired_entries", "retired_cases"}
        if unknown:
            raise ValueError(f"unknown key(s) {sorted(unknown)}")
        self.entries = self._flatten("entries", data.get("entries", {}))
        self.cases = {
            binary: self._flatten(f"cases/{binary}", names)
            for binary, names in data.get("cases", {}).items()
        }
        self.binaries = self._flatten("binaries", data.get("binaries", {}))
        self.jobs = self._flatten("jobs", data.get("jobs", {}))
        self.retired = data.get("retired_entries", {})
        both = set(self.entries) & set(self.retired)
        if both:
            raise ValueError(f"both renamed and retired: {sorted(both)}")
        for name, reason in self.retired.items():
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"retired_entries: {name!r} needs a reason")
        self.retired_cases = {(self.binary(b), n) for b, names in data.get("retired_cases", {}).items() for n in names}
        for names in data.get("retired_cases", {}).values():
            for name, reason in names.items():
                if not isinstance(reason, str) or not reason.strip():
                    raise ValueError(f"retired_cases: {name!r} needs a reason")

    @staticmethod
    def _flatten(where: str, names: dict) -> dict[str, str]:
        out = {}
        for old in names:
            seen, new = {old}, names[old]
            while new in names:
                if new in seen:
                    raise ValueError(f"{where}: rename cycle through {new!r}")
                seen.add(new)
                new = names[new]
            if not isinstance(new, str) or not new or new == old:
                raise ValueError(f"{where}: bad new name for {old!r}")
            out[old] = new
        return out

    def entry(self, name: str) -> str:
        return self.entries.get(name, name)

    def binary(self, name: str) -> str:
        return self.binaries.get(name, name)

    def job(self, name: str) -> str:
        return self.jobs.get(name, name)

    def case(self, binary: str, name: str) -> str:
        """`cases` may be filed under the binary's old name or its new one."""
        name = self.cases.get(binary, {}).get(name, name)
        return self.cases.get(self.binary(binary), {}).get(name, name)

    def reused(self, entries, cases, jobs=()) -> list[str]:
        """Names the file calls gone that are in use: their loss would never be reported, or would
        hide that of the name they are mapped to."""
        out = [f"job {j!r}" for j in sorted(jobs) if j in self.jobs]
        out += [f"entry {e!r}" for e in sorted(entries) if e in self.entries or e in self.retired]
        out += [f"binary {b!r}" for b in sorted({b for b, _ in cases}) if b in self.binaries]
        return out + [f"case {n!r} of {b}" for b, n in sorted(cases) if self.case(b, n) != n
                      or (self.binary(b), n) in self.retired_cases]


def _no_duplicates(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("the same name appears twice in one object")
    return out


def load_renames(path: Path = RENAMES) -> Renames:
    return Renames(json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates))


def load_renames_or_none(path: Path = RENAMES) -> Renames:
    """For reports that only merge old names: a bad file must not take them down."""
    try:
        return load_renames(path)
    except (OSError, ValueError, AttributeError) as exc:
        print(f"ci_case_history: {path.name} ignored: {exc}", file=sys.stderr)
        return Renames({})


# -- reading the case files ----------------------------------------------------
_ESCAPES = {"\\\\": "\\", "\\t": "\t", "\\n": "\n", "\\r": "\r"}


def unescape(text: str) -> str:
    return re.sub(r"\\[\\tnr]", lambda m: _ESCAPES[m.group(0)], text)


def _binary(name: str) -> str:
    return name[:-4] if name.lower().endswith(".exe") else name


def _case_line(line: str):
    """(kind, status, ms, case). ValueError for a damaged line. A name holds no raw tab, so one
    there means that a lost write joined two lines into a case that never existed."""
    kind, *rest = line.split("\t")
    if kind == "S" and len(rest) == 1 and rest[0]:
        return kind, INCOMPLETE, 0, unescape(rest[0])
    if kind == "E" and len(rest) == 3 and rest[0] in SEVERITY and rest[2]:
        if re.fullmatch(r"[0-9]{1,12}", rest[1]) and int(rest[1]) <= MAX_MS:
            return kind, rest[0], int(rest[1]), unescape(rest[2])
    raise ValueError(f"damaged line {line[:40]!r}")


def parse_log(text: str):
    """(binary, filters, entry or None, [(case, status, ms)], damaged lines). ValueError if it is
    no case log. A damaged line loses itself, never the rest of the file."""
    lines = text.split("\n")
    head = lines[0].split("\t")
    if len(head) < 4 or head[:2] != [MAGIC, "1"]:
        raise ValueError("not a case log")
    filters = tuple(unescape(f) for f in head[3].split("\x1f")) if head[3] else ()
    entry = unescape(head[4]) if len(head) > 4 and head[4] else None
    cases, running, damaged = [], None, 0
    # split() leaves "" after a complete last line, or a line a kill cut short: drop it.
    for line in lines[1:-1]:
        try:
            kind, status, ms, name = _case_line(line)
        except ValueError:
            # It may have been the running case's end, so do not call that one incomplete.
            damaged, running = damaged + 1, None
            continue
        if kind == "S":
            if running is not None:
                cases.append((running, INCOMPLETE, 0))
            running = name
        else:
            cases.append((name, status, ms))
            running = None
    if running is not None:
        cases.append((running, INCOMPLETE, 0))
    return _binary(unescape(head[2])), filters, entry, cases, damaged


def entry_index(tests: list[dict]) -> dict:
    """{(binary, filters): Meson entry}: which entry runs a binary with these filters. The
    binary need not be the command itself (tests/run_hidden_catch2.py wraps some)."""
    out = {}
    for t in tests:
        cmd = t.get("cmd") or []
        for i, arg in enumerate(cmd):
            base = _binary(PurePosixPath(arg.replace("\\", "/")).name)
            if base.startswith("yuzu_") and base.endswith("_tests"):
                filters = tuple(a for a in cmd[i + 1:] if not a.startswith("-"))
                out[(base, filters)] = t["name"]
                break
    return out


class Collected:
    """What one job's case logs held."""

    def __init__(self):
        self.rows: dict[tuple[str, str, str], list] = {}  # (entry, binary, case): [worst status, ms, runs]
        self.unmatched = 0               # files that belong to no entry
        self.problems: list[str] = []    # unreadable files and damaged lines

    @property
    def entries(self) -> set[str]:
        """Entries with a case. A log that holds none proves only that a process started."""
        return {entry for entry, _, _ in self.rows}


def collect(log_dir: Path, index: dict) -> Collected:
    """Read every case log. A file that matches no entry is a single-case rerun by flake-retry.py
    or a run some test started itself, with filters of its own; its result is not the entry's, so
    it is left out. flake-retry.py's whole-entry rerun does match: a case's times are summed."""
    got = Collected()
    for path in sorted(log_dir.glob("*.tsv")):
        try:
            if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_LOG_BYTES:
                raise ValueError("not a regular file of a sane size")
            binary, filters, entry, cases, damaged = parse_log(
                path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            got.problems.append(f"ignored {path.name}: {exc}")
            continue
        entry = entry or index.get((binary, filters))
        if entry is None:
            got.unmatched += 1
            continue
        if damaged:
            got.problems.append(f"{damaged} damaged line(s) in {path.name} ({entry})")
        for name, status, ms in cases:
            row = got.rows.setdefault((entry, binary, name), [status, 0, 0])
            if SEVERITY[status] > SEVERITY[row[0]]:
                row[0] = status
            row[1] += ms
            row[2] += 1
    return got


# -- writing --------------------------------------------------------------------
def record(conn: sqlite3.Connection, key: tuple, rows: dict, now: int) -> bool:
    """Add one job's cases. False (and no change) if this job was imported before: the running
    rows are sums, so a second import would count the job twice."""
    conn.executescript(TABLES)
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("INSERT OR IGNORE INTO schema_meta (store, version, upgraded_at) VALUES (?,?,?)",
                     (SCHEMA_STORE, SCHEMA_VERSION, now))
        have, = conn.execute("SELECT version FROM schema_meta WHERE store=?", (SCHEMA_STORE,)).fetchone()
        if have != SCHEMA_VERSION:
            raise LookupError(f"case tables are at v{have}, this checkout knows v{SCHEMA_VERSION}")
        parent = conn.execute(
            "SELECT branch, event_name FROM ci_runs "
            "WHERE workflow_id=? AND run_id=? AND run_attempt=? AND job_name=?", key).fetchone()
        if parent is None:
            raise LookupError("no ci_runs row for this job")
        count = {s: sum(r[0] == s for r in rows.values()) for s in SEVERITY}
        added = conn.execute(
            "INSERT OR IGNORE INTO ci_case_imports (workflow_id, run_id, run_attempt, job_name, cases, "
            "failed, skipped, incomplete, recorded_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (*key, len(rows), count["failure"], count["skipped"], count[INCOMPLETE], now)).rowcount
        if not added:
            conn.execute("ROLLBACK")
            return False
        # A pull request's branch may carry cases dev never gets; only these set the baseline. Nor
        # does a skipped case: one that only skips has stopped testing.
        base = now if parent[0] in BASE_BRANCHES and parent[1] != "pull_request" else None
        conn.executemany("INSERT OR IGNORE INTO ci_case_names(binary, name) VALUES (?,?)",
                         {(b, n) for _, b, n in rows})
        ids = {(b, n): i for i, b, n in conn.execute("SELECT case_id, binary, name FROM ci_case_names")}
        conn.executemany(
            """
            INSERT INTO ci_case_runs (job_name, entry, case_id, first_seen, last_seen, base_last_seen,
                base_max_seen, jobs, failed, skipped, last_status, total_ms, max_ms) VALUES (?,?,?,?,?,?6,?6,1,?,?,?,?,?)
            ON CONFLICT(job_name, entry, case_id) DO UPDATE SET
                last_seen=excluded.last_seen,
                base_last_seen=COALESCE(excluded.base_last_seen, base_last_seen),
                base_max_seen=COALESCE(MAX(base_max_seen, excluded.base_max_seen), base_max_seen, excluded.base_max_seen),
                jobs=jobs+1, failed=failed+excluded.failed, skipped=skipped+excluded.skipped,
                last_status=excluded.last_status, total_ms=total_ms+excluded.total_ms,
                max_ms=MAX(max_ms, excluded.max_ms)
            """,
            ((key[3], e, ids[(b, n)], now, now, None if s == "skipped" else base, int(SEVERITY[s] >= 2), int(s == "skipped"),
              s, ms, ms) for (e, b, n), (s, ms, _) in rows.items()))
        conn.executemany(
            "INSERT INTO ci_case_failures (workflow_id, run_id, run_attempt, job_name, entry, case_id, "
            "status, duration_ms, runs, recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ((*key, e, ids[(b, n)], s, ms, runs, now)
             for (e, b, n), (s, ms, runs) in rows.items() if SEVERITY[s] >= 2))
        conn.execute("COMMIT")
        return True
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def gateway_entries(tests: list[dict]) -> set[str]:
    """Entries whose EUnit or Common Test cases scripts/test_gateway.py records."""
    return {t["name"] for t in tests for script, suite in zip(t.get("cmd") or [], (t.get("cmd") or [])[2:])
            if PurePosixPath(script.replace("\\", "/")).name == "test_gateway.py" and suite in ("eunit", "ct")}


def unrecorded(conn, key: tuple, expected: set[str], got: Collected) -> list[str]:
    """Entries of this job that should record cases, ran by Meson's own record, and left no case."""
    ran = {n for n, in conn.execute(
        "SELECT suite_name FROM ci_test_suites WHERE workflow_id=? AND run_id=? AND run_attempt=? "
        "AND job_name=? AND status != 'skipped'", key)}
    return sorted((ran & expected) - got.entries)


def _annotate(problems: list[str], summary: str) -> None:
    """Make losses visible on the job's page; stderr of a finalizer step is read by nobody."""
    for text in problems[:10]:
        print(f"::warning::case history: {_show(text)}")
    if len(problems) > 10:
        print(f"::warning::case history: {len(problems) - 10} more problem(s)")
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(f"Case history: {summary}; {len(problems)} problem(s)\n")
        except OSError as exc:  # the cases are stored: not a failed import
            print(f"ci_case_history: no job summary: {exc}", file=sys.stderr)


def cmd_import(args) -> int:
    log_dir = Path(args.log_dir)
    intro = Path(args.builddir) / "meson-info" / "intro-tests.json"
    if not intro.is_file():
        print("ci_case_history: no configured build (job ended before tests)")
        return 0
    tests = json.loads(intro.read_text(encoding="utf-8"))
    index = entry_index(tests)
    got = collect(log_dir, index)
    key = (args.workflow, args.run_id, args.run_attempt, args.job_name)
    with test_db.connect() as conn:
        silent = unrecorded(conn, key, set(index.values()) | gateway_entries(tests), got)
        if silent:
            got.problems.append(f"{len(silent)} entr(y/ies) ran and recorded no case, e.g. {silent[0]}")
        if not got.rows:
            _annotate(got.problems, "no cases recorded")
            print(f"ci_case_history: no cases in {log_dir}"
                  + ("" if got.problems else " (job ended before tests)"))
            return 0
        added = record(conn, key, got.rows, int(time.time()))
    if not added:
        print("ci_case_history: this job's cases were already imported; nothing changed")
        return 0
    got.problems += [f"{what} is in {RENAMES.name} as renamed or retired, but it ran" for what in
                     load_renames_or_none().reused({k[0] for k in got.rows},
                                                   {k[1:] for k in got.rows}, {args.job_name})]
    bad = sum(SEVERITY[r[0]] >= 2 for r in got.rows.values())
    summary = (f"{len(got.rows)} case(s) from {len(got.entries)} entr(y/ies), {bad} failed or "
               f"incomplete, {got.unmatched} file(s) matching no entry")
    _annotate(got.problems, summary)
    print(f"ci_case_history: {summary}")
    return 0


# -- reading --------------------------------------------------------------------
CLOCK_SLACK = 86400  # a job dated further ahead than this was recorded with a wrong clock
# Until then a pool without a single recorded case is a note: recording has only just been introduced. From then
# on it is a finding, because a recorder that never worked looks the same.
CASES_EXPECTED_FROM = "2027-02-01"
DATABASES_READ = "Databases read, with the date of the newest dev/main result:"


def _show(text: str) -> str:
    """Case names are free text: no control character reaches a terminal or a workflow log."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _connect(path):
    if not Path(path).is_file():
        raise FileNotFoundError(f"no database at {path}")
    # mode=ro: a report never creates or migrates a runner's database.
    return closing(sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True))


def _open(paths):
    for path in paths or [test_db.db_path()]:
        with _connect(path) as conn:
            yield conn


def _label(path) -> str:
    """The report is public: a runner's own database is named by its runner, not by its place on the machine."""
    path = Path(path)
    return _show(f"{path.parent.name}/{path.name}") if path.name == "test-runs.db" else str(path)


def _has_cases(conn) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE name='ci_case_runs'").fetchone() is not None


def snapshot(conn):
    """What `missing` needs of one database, read whole: one that fails midway contributes nothing."""
    jobs = list(conn.execute(
        f"""SELECT s.job_name, s.suite_name, r.started_at > :future, MAX(r.started_at) FROM ci_test_suites s
              JOIN ci_runs r USING (workflow_id, run_id, run_attempt, job_name)
             WHERE r.branch IN ({",".join(f"'{b}'" for b in BASE_BRANCHES)})
               AND r.event_name != 'pull_request' AND s.status != 'skipped'
             GROUP BY 1, 2, 3""", {"future": time.time() + CLOCK_SLACK}))
    cases = list(conn.execute(
        # A clock that was behind has set base_last_seen back, a clock that was ahead has set base_max_seen
        # forward. So take the latest date, unless it is in the future.
        """SELECT r.job_name, r.entry, n.binary, n.name,
                  CASE WHEN r.base_max_seen > :future THEN r.base_last_seen ELSE r.base_max_seen END
             FROM ci_case_runs r JOIN ci_case_names n USING (case_id)
            WHERE r.base_last_seen IS NOT NULL""", {"future": time.time() + CLOCK_SLACK})) if _has_cases(conn) else []
    return jobs, cases


class Missing:
    def __init__(self):
        self.unreadable: list[tuple] = []  # (position, error)
        self.future: list[tuple] = []      # (position, job, date): recorded while the clock was wrong
        self.undated: list[tuple] = []     # (job, entry, binary, name, future date), not seen since
        self.not_started = False           # no database has a case of any job yet
        self.jobs: list[tuple] = []        # (job, last)
        self.recording: list[tuple] = []   # (job, last case or None): entries run on, cases do not
        self.entries: list[tuple] = []     # (job, name, last)
        self.cases: list[tuple] = []       # (job, entry, binary, name, last)
        self.retired: list[tuple] = []     # the same, of a retired entry: shown, not a failure
        self.empty: list[int] = []         # positions of databases without one dev/main result
        self.newest: dict[int, int] = {}   # position of each other database -> its newest such result
        self.silent: list[int] = []        # of those, the ones far behind the newest of all

    def __bool__(self):
        return bool(self.unreadable or self.future or self.undated or self.empty or self.silent or self.jobs
                    or (self.recording and not self.not_started) or self.entries or self.cases)


def find_missing(snapshots, renames: Renames, window: int, horizon: int,
                 silent_after: int = 7 * 86400) -> Missing:
    """What last ran on dev/main over `window` seconds, and at most `horizon` seconds, before the
    data's own newest run: an idle weekend reports nothing. A job is measured against the newest
    job, an entry or case against its own job, and a job's case recording against its entries. So
    a pool that is off while another works IS reported: nothing of it is being tested. What only
    skips has stopped: an entry or case that lost a tool it needs still starts in every job.
    A database more than `silent_after` behind the newest is named, however old: its runner is gone
    or no longer records, and what only it ran would otherwise age out of the report unseen.
    A job dated in the future (a runner's clock was wrong) counts for nothing here, because every real
    date would look old beside it. It also overwrote the date of each case it ran. A case that still runs
    has a real date again; one that does not is `undated`, once its job has recorded with a real date.
    `snapshots`: what snapshot() returned for each database, or the error that reading it raised."""
    out = Missing()
    future_from = time.time() + CLOCK_SLACK
    undated: dict[tuple, tuple[int, str]] = {}
    future: dict[tuple, int] = {}
    entry_last: dict[tuple, int] = {}
    entry_newest: dict[str, int] = {}
    case_last: dict[tuple, tuple[int, str]] = {}
    case_newest: dict[str, int] = {}
    db_newest: dict[int, int] = {}
    empty = []
    for i, snap in enumerate(snapshots):
        if isinstance(snap, Exception):
            out.unreadable.append((i, snap))
            continue
        for job, name, is_future, last in snap[0]:
            if is_future:
                future[(i, job)] = max(future.get((i, job), 0), last)
                continue
            db_newest[i] = max(db_newest.get(i, 0), last)
            job = renames.job(job)
            key = (job, renames.entry(name))
            entry_last[key] = max(entry_last.get(key, 0), last)
            entry_newest[job] = max(entry_newest.get(job, 0), last)
        if i not in db_newest:
            empty.append(i)
        for job, entry, binary, name, last in snap[1]:
            # Keyed without the entry: a case that moved to another shard is not missing.
            job = renames.job(job)
            key = (job, renames.binary(binary), renames.case(binary, name))
            if last > future_from:
                undated[key] = max(undated.get(key, (0, "")), (last, entry))
                continue
            case_last[key] = max(case_last.get(key, (0, "")), (last, entry))
            case_newest[job] = max(case_newest.get(job, 0), last)

    def stopped(last, newest):
        return window < newest - last <= horizon

    out.future = sorted((i, job, last) for (i, job), last in future.items())
    dated = {key for key, (last, _) in case_last.items() if case_newest[key[0]] - last <= horizon}
    out.undated = sorted((job, entry, binary, name, last) for (job, binary, name), (last, entry) in undated.items()
                         if (binary, name) not in renames.retired_cases and renames.entry(entry) not in renames.retired
                         and job in case_newest and (job, binary, name) not in dated)
    out.not_started = not case_newest and not undated and _day(time.time()) < CASES_EXPECTED_FROM
    out.empty = empty
    out.newest = db_newest
    newest = max(entry_newest.values(), default=0)
    out.silent = [i for i, last in db_newest.items() if newest - last > silent_after]
    out.jobs = sorted((j, t) for j, t in entry_newest.items() if stopped(t, newest))
    # Per job, and only of jobs that still run. One that never recorded has no cases to miss, so it
    # is listed here.
    out.recording = [(j, case_newest.get(j)) for j, t in sorted(entry_newest.items())
                     if newest - t <= window and t - case_newest.get(j, 0) > window]
    out.entries = sorted((job, name, last) for (job, name), last in entry_last.items()
                         if stopped(last, entry_newest[job]) and name not in renames.retired)
    for (job, binary, name), (last, entry) in sorted(case_last.items()):
        if stopped(last, case_newest[job]):
            retired = renames.entry(entry) in renames.retired or (binary, name) in renames.retired_cases
            (out.retired if retired else out.cases).append((job, entry, binary, name, last))
    out.cases.sort()
    return out


def _day(ts: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def _by_name(rows):
    """[(name, job, last)] -> one line per name: newest date, then the jobs it left."""
    grouped: dict[str, list] = {}
    for name, job, last in rows:
        grouped.setdefault(name, []).append((job, last))
    for name, seen in sorted(grouped.items()):
        yield f"  {_day(max(t for _, t in seen))}  {name}  ({', '.join(sorted({j for j, _ in seen}))})"


def _databases(args) -> str:
    return "Read: " + ", ".join(str(p) for p in args.db or [test_db.db_path()])


def cmd_missing(args) -> int:
    paths = args.db or [test_db.db_path()]
    snapshots = []
    for path in paths:
        try:
            with _connect(path) as conn:
                snapshots.append(snapshot(conn))
        except (OSError, sqlite3.Error) as exc:
            snapshots.append(exc)
    paths = [_label(p) for p in paths]
    got = find_missing(snapshots, load_renames(), test_db._parse_window(args.since),
                       test_db._parse_window(args.horizon), test_db._parse_window(args.silent_after))
    for i, exc in got.unreadable:
        print(f"UNREADABLE DATABASE: {paths[i]}: {_show(str(exc))}. What only it recorded is not in this report, "
              "or is listed as stopped")
    for i, job, last in got.future:
        print(f"FUTURE DATE: {_show(job)} was recorded on {_day(last)} in {paths[i]}. The clock was wrong: "
              "the job is left out")
    for i in got.empty:
        print(f"NOTHING TO COMPARE: no dev/main test result in {paths[i]}")
    for i in got.silent:
        print(f"SILENT RUNNER: nothing from dev/main since {_day(got.newest[i])} in {paths[i]}")
    # The lists below compare with the newest result, so if everything stopped they would be empty.
    stale = bool(args.max_age and got.newest and
                 time.time() - max(got.newest.values()) > test_db._parse_window(args.max_age))
    if stale:
        print(f"NOTHING IS BEING RECORDED: no dev/main result in any database for {args.max_age}")
    print(f"CI jobs that stopped running on dev/main: {len(got.jobs)}")
    for job, last in got.jobs:
        print(f"  {_day(last)}  {_show(job)}")
    if got.recording and got.not_started:
        print("CASE RECORDING HAS NOT STARTED in any of these databases, so there is no case list to compare. "
              f"From {CASES_EXPECTED_FROM} on this is an error")
    elif got.recording:
        print("CASES ARE NOT BEING RECORDED, so the case list below proves nothing for:")
        for job, last in got.recording:
            print(f"  {_day(last) if last else 'never':<10}  {_show(job)}")
    print(f"Meson entries that stopped running, or only skip, on dev/main: {len({n for _, n, _ in got.entries})}")
    for line in _by_name((name, job, last) for job, name, last in got.entries):
        print(_show(line))
    for title, cases in (("Cases that stopped running, or only skip, on dev/main", got.cases),
                         ("Retired cases, and cases of a retired entry (did any have to move?)", got.retired)):
        if cases or cases is got.cases:
            print(f"{title}: {len({(b, n) for _, _, b, n, _ in cases})}")
        for line in _by_name((f"{binary} [{entry}] {name}", job, last)
                             for job, entry, binary, name, last in cases):
            print(_show(line))
    if got.undated:
        print("Cases last recorded with a future date, and not since, so when they stopped is unknown: "
              f"{len({(b, n) for _, _, b, n, _ in got.undated})}")
        for line in _by_name((f"{binary} [{entry}] {name}", job, last) for job, entry, binary, name, last in got.undated):
            print(_show(line))
    if got:
        print(f"Renamed job, entry, binary or case, or removed entry or case? Record it in tests/{RENAMES.name}.")
    # Last, because these dates change every day: ci-missing-tests.yml compares what stands above.
    print(DATABASES_READ)
    for i, path in enumerate(paths):
        print(f"  {_day(got.newest[i]) if i in got.newest else 'none':<10}  {path}")
    return 1 if got.unreadable or ((got or stale) and args.fail) else 0


def cmd_failures(args) -> int:
    cutoff = int(time.time()) - test_db._parse_window(args.since)
    renames = load_renames_or_none()
    grouped: dict[tuple, list] = {}
    recorded = False
    print(_databases(args))
    for conn in _open(args.db):
        if not _has_cases(conn):
            continue
        recorded = True
        for job, entry, binary, name, status, when, conclusion, event in conn.execute(
            """SELECT f.job_name, f.entry, n.binary, n.name, f.status, f.recorded_at,
                      r.conclusion, r.event_name
                 FROM ci_case_failures f JOIN ci_case_names n USING (case_id)
                 LEFT JOIN ci_runs r USING (workflow_id, run_id, run_attempt, job_name)
                WHERE f.recorded_at >= ?""", (cutoff,)):
            row = grouped.setdefault((renames.job(job), renames.entry(entry), renames.case(binary, name)),
                                     [0, 0, 0, 0, 0])
            # A superseded push cancels its job, which stops healthy cases; but GitHub also calls a
            # job that hit its time limit cancelled. So they are kept, in a column of their own.
            if conclusion == "cancelled":
                row[3] += 1
            elif event == "pull_request":
                row[2] += 1
            else:
                row[int(status == INCOMPLETE)] += 1
            row[4] = max(row[4], when)
    if not recorded:
        print("No cases have ever been recorded here.")
        return 0
    if not grouped:
        print(f"(no failed or incomplete cases since {args.since})")
        return 0
    print("failed, killed: on branches. PR, cancelled: failed or killed in a pull request's job, or in "
          "a job\nthat was cancelled (superseded, or over its time limit).")
    print(f"{'failed':>6} {'killed':>6} {'PR':>4} {'cancelled':>9}  {'last':<10}  job / entry / case")
    for (job, entry, name), (failed, killed, pr, cancelled, last) in sorted(
            grouped.items(), key=lambda kv: (-sum(kv[1][:2]), -kv[1][2], -kv[1][3], kv[0])):
        print(f"{failed:>6} {killed:>6} {pr:>4} {cancelled:>9}  {_day(last):<10}  "
              + _show(f"{job} / {entry} / {name}"))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("import")
    p.add_argument("--workflow", required=True)
    p.add_argument("--run-id", type=int, required=True)
    p.add_argument("--run-attempt", type=int, default=1)
    p.add_argument("--job-name", required=True)
    p.add_argument("--builddir", required=True)
    p.add_argument("--log-dir", required=True)
    p.set_defaults(func=cmd_import)
    p = sub.add_parser("missing")
    p.add_argument("--since", default="3d",
                   help="how far behind the newest dev/main run counts as stopped (default 3d)")
    p.add_argument("--horizon", default="30d",
                   help="ignore what stopped longer ago than this (default 30d)")
    p.add_argument("--db", action="append",
                   help="database to read (repeatable: one per runner); default YUZU_TEST_DB")
    p.add_argument("--silent-after", default="7d",
                   help="name a database this far behind the newest one (default 7d)")
    p.add_argument("--max-age", help="also report when the newest result of all is older than this")
    p.add_argument("--fail", action="store_true", help="exit 1 if this report names anything that needs a person")
    p.set_defaults(func=cmd_missing)
    p = sub.add_parser("failures")
    p.add_argument("--since", default="7d")
    p.add_argument("--db", action="append",
                   help="database to read (repeatable: one per runner); default YUZU_TEST_DB")
    p.set_defaults(func=cmd_failures)
    args = ap.parse_args(argv)
    # Case names are not all in a Windows code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        return args.func(args)
    except (OSError, ValueError, LookupError, sqlite3.Error) as exc:
        print(f"ci_case_history: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
