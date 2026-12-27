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

Renames: tests/test-renames.json maps old names to new ones, so a renamed entry or case keeps
its history and is not reported missing.
"""
from __future__ import annotations

import argparse
import json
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
# A case that was started and never ended: its process was killed or crashed.
INCOMPLETE = "incomplete"
# Worst first: one job can run a case twice (flake-retry.py re-runs a failed entry).
SEVERITY = {"failure": 3, INCOMPLETE: 2, "skipped": 1, "success": 0}
BASE_BRANCHES = ("dev", "main")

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
    base_last_seen   INTEGER,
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
        self.entries = self._flatten("entries", data.get("entries", {}))
        self.cases = {
            binary: self._flatten(f"cases/{binary}", names)
            for binary, names in data.get("cases", {}).items()
        }
        self.retired = data.get("retired_entries", {})
        both = set(self.entries) & set(self.retired)
        if both:
            raise ValueError(f"both renamed and retired: {sorted(both)}")
        for name, reason in self.retired.items():
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"retired_entries: {name!r} needs a reason")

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

    def case(self, binary: str, name: str) -> str:
        return self.cases.get(binary, {}).get(name, name)


def load_renames(path: Path = RENAMES) -> Renames:
    return Renames(json.loads(path.read_text(encoding="utf-8")))


# -- reading the case files ----------------------------------------------------
_ESCAPES = {"\\\\": "\\", "\\t": "\t", "\\n": "\n", "\\r": "\r"}


def unescape(text: str) -> str:
    return re.sub(r"\\[\\tnr]", lambda m: _ESCAPES[m.group(0)], text)


def _binary(name: str) -> str:
    return name[:-4] if name.lower().endswith(".exe") else name


def parse_log(text: str):
    """(binary, filters, entry or None, [(case, status, ms)]). ValueError if it is no case log."""
    lines = text.split("\n")
    head = lines[0].split("\t")
    if len(head) < 4 or head[:2] != [MAGIC, "1"]:
        raise ValueError("not a case log")
    filters = tuple(unescape(f) for f in head[3].split("\x1f")) if head[3] else ()
    entry = unescape(head[4]) if len(head) > 4 and head[4] else None
    cases, running = [], None
    # split() leaves "" after a complete last line, or a line a kill cut short: drop it.
    for line in lines[1:-1]:
        kind, _, rest = line.partition("\t")
        if kind == "S":
            if running is not None:
                cases.append((running, INCOMPLETE, 0))
            running = unescape(rest)
        elif kind == "E":
            status, ms, name = rest.split("\t", 2)
            if status not in SEVERITY:
                raise ValueError(f"unknown status {status!r}")
            cases.append((unescape(name), status, int(ms)))
            running = None
        else:
            raise ValueError(f"unknown line {line[:40]!r}")
    if running is not None:
        cases.append((running, INCOMPLETE, 0))
    return _binary(unescape(head[2])), filters, entry, cases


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


def collect(log_dir: Path, index: dict, warn=lambda m: None):
    """({(entry, binary, case): [worst status, ms summed, runs]}, files that match no entry).

    A file that matches no entry is a run some test or flake-retry.py started itself, with
    filters of its own; its result is not the entry's, so it is left out."""
    out: dict[tuple[str, str, str], list] = {}
    unmatched = 0
    for path in sorted(log_dir.glob("*.tsv")):
        try:
            binary, filters, entry, cases = parse_log(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            warn(f"ignored case log {path.name}: {exc}")
            continue
        entry = entry or index.get((binary, filters))
        if entry is None:
            unmatched += 1
            continue
        for name, status, ms in cases:
            row = out.setdefault((entry, binary, name), [status, 0, 0])
            if SEVERITY[status] > SEVERITY[row[0]]:
                row[0] = status
            row[1] += ms
            row[2] += 1
    return out, unmatched


# -- writing --------------------------------------------------------------------
def record(conn: sqlite3.Connection, key: tuple, rows: dict, now: int) -> bool:
    """Add one job's cases. False (and no change) if this job was imported before: the running
    rows are sums, so a second import would count the job twice."""
    conn.executescript(TABLES)
    conn.execute("BEGIN IMMEDIATE")
    try:
        parent = conn.execute(
            "SELECT branch, event_name FROM ci_runs "
            "WHERE workflow_id=? AND run_id=? AND run_attempt=? AND job_name=?", key).fetchone()
        if parent is None:
            raise LookupError("no ci_runs row for this job")
        count = {s: sum(r[0] == s for r in rows.values()) for s in SEVERITY}
        added = conn.execute(
            "INSERT OR IGNORE INTO ci_case_imports VALUES (?,?,?,?,?,?,?,?,?)",
            (*key, len(rows), count["failure"], count["skipped"], count[INCOMPLETE], now)).rowcount
        if not added:
            conn.execute("ROLLBACK")
            return False
        # A pull request's branch may carry cases dev never gets; only these set the baseline.
        base = now if parent[0] in BASE_BRANCHES and parent[1] != "pull_request" else None
        conn.executemany("INSERT OR IGNORE INTO ci_case_names(binary, name) VALUES (?,?)",
                         {(b, n) for _, b, n in rows})
        ids = {(b, n): i for i, b, n in conn.execute("SELECT case_id, binary, name FROM ci_case_names")}
        conn.executemany(
            """
            INSERT INTO ci_case_runs VALUES (?,?,?,?,?,?,1,?,?,?,?,?)
            ON CONFLICT(job_name, entry, case_id) DO UPDATE SET
                last_seen=excluded.last_seen,
                base_last_seen=COALESCE(excluded.base_last_seen, base_last_seen),
                jobs=jobs+1, failed=failed+excluded.failed, skipped=skipped+excluded.skipped,
                last_status=excluded.last_status, total_ms=total_ms+excluded.total_ms,
                max_ms=MAX(max_ms, excluded.max_ms)
            """,
            ((key[3], e, ids[(b, n)], now, now, base, int(SEVERITY[s] >= 2), int(s == "skipped"),
              s, ms, ms) for (e, b, n), (s, ms, _) in rows.items()))
        conn.executemany(
            "INSERT INTO ci_case_failures VALUES (?,?,?,?,?,?,?,?,?,?)",
            ((*key, e, ids[(b, n)], s, ms, runs, now)
             for (e, b, n), (s, ms, runs) in rows.items() if SEVERITY[s] >= 2))
        conn.execute("COMMIT")
        return True
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def cmd_import(args) -> int:
    log_dir = Path(args.log_dir)
    if not log_dir.is_dir() or not any(log_dir.glob("*.tsv")):
        print(f"ci_case_history: no case logs in {log_dir} (job ended before tests)")
        return 0
    intro = Path(args.builddir) / "meson-info" / "intro-tests.json"
    index = entry_index(json.loads(intro.read_text(encoding="utf-8")))
    rows, unmatched = collect(log_dir, index, lambda m: print(f"ci_case_history: {m}", file=sys.stderr))
    key = (args.workflow, args.run_id, args.run_attempt, args.job_name)
    with test_db.connect() as conn:
        added = record(conn, key, rows, int(time.time()))
    if not added:
        print("ci_case_history: this job's cases were already imported; nothing changed")
        return 0
    bad = sum(SEVERITY[r[0]] >= 2 for r in rows.values())
    print(f"ci_case_history: {len(rows)} case(s) from {len({k[0] for k in rows})} entr(y/ies), "
          f"{bad} failed or incomplete, {unmatched} file(s) matching no entry")
    return 0


# -- reading --------------------------------------------------------------------
def _open(paths):
    for path in paths or [test_db.db_path()]:
        if not Path(path).is_file():
            raise FileNotFoundError(f"no database at {path}")
        # mode=ro: a report never creates or migrates a runner's database.
        with closing(sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)) as conn:
            yield conn


def _has_cases(conn) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE name='ci_case_runs'").fetchone() is not None


def find_missing(conns, renames: Renames, window: int, horizon: int):
    """(entries, cases) whose last dev/main run is over `window` seconds, and at most `horizon`
    seconds, older than the newest dev/main run of the same job name. Measured per job name
    against the data itself, so an idle weekend or an offline pool reports nothing.
    entries: [(job, name, last)]; cases: [(job, entry, binary, name, last)]."""
    entry_last: dict[tuple, int] = {}
    entry_newest: dict[str, int] = {}
    case_last: dict[tuple, tuple[int, str]] = {}
    case_newest: dict[str, int] = {}
    for conn in conns:
        for job, name, last in conn.execute(
            f"""SELECT s.job_name, s.suite_name, MAX(r.started_at) FROM ci_test_suites s
                  JOIN ci_runs r USING (workflow_id, run_id, run_attempt, job_name)
                 WHERE r.branch IN ({",".join("?" * len(BASE_BRANCHES))})
                   AND r.event_name != 'pull_request' GROUP BY 1, 2""", BASE_BRANCHES):
            key = (job, renames.entry(name))
            entry_last[key] = max(entry_last.get(key, 0), last)
            entry_newest[job] = max(entry_newest.get(job, 0), last)
        if not _has_cases(conn):
            continue
        for job, entry, binary, name, last in conn.execute(
            """SELECT r.job_name, r.entry, n.binary, n.name, r.base_last_seen
                 FROM ci_case_runs r JOIN ci_case_names n USING (case_id)
                WHERE r.base_last_seen IS NOT NULL"""):
            # Keyed without the entry: a case that moved to another shard is not missing.
            key = (job, binary, renames.case(binary, name))
            case_last[key] = max(case_last.get(key, (0, "")), (last, entry))
            case_newest[job] = max(case_newest.get(job, 0), last)
    entries = sorted((job, name, last) for (job, name), last in entry_last.items()
                     if window < entry_newest[job] - last <= horizon
                     and name not in renames.retired)
    cases = sorted((job, entry, binary, name, last)
                   for (job, binary, name), (last, entry) in case_last.items()
                   if window < case_newest[job] - last <= horizon)
    return entries, cases


def _day(ts: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def _by_name(rows):
    """[(name, job, last)] -> one line per name: newest date, then the jobs it left."""
    grouped: dict[str, list] = {}
    for name, job, last in rows:
        grouped.setdefault(name, []).append((job, last))
    for name, seen in sorted(grouped.items()):
        yield f"  {_day(max(t for _, t in seen))}  {name}  ({', '.join(sorted({j for j, _ in seen}))})"


def cmd_missing(args) -> int:
    entries, cases = find_missing(_open(args.db), load_renames(), test_db._parse_window(args.since),
                                  test_db._parse_window(args.horizon))
    print(f"Meson entries that stopped running on dev/main: {len({n for _, n, _ in entries})}")
    for line in _by_name((name, job, last) for job, name, last in entries):
        print(line)
    print(f"Cases that stopped running on dev/main: {len({(b, n) for _, _, b, n, _ in cases})}")
    for line in _by_name((f"{binary} [{entry}] {name}", job, last)
                    for job, entry, binary, name, last in cases):
        print(line)
    if entries or cases:
        print("Renamed or removed on purpose? Record it in tests/test-renames.json.")
    return 1 if (entries or cases) and args.fail else 0


def cmd_failures(args) -> int:
    cutoff = int(time.time()) - test_db._parse_window(args.since)
    grouped: dict[tuple, list] = {}
    for conn in _open(args.db):
        if not _has_cases(conn):
            continue
        for *key, status, when in conn.execute(
            """SELECT f.job_name, f.entry, n.name, f.status, f.recorded_at
                 FROM ci_case_failures f JOIN ci_case_names n USING (case_id)
                WHERE f.recorded_at >= ?""", (cutoff,)):
            row = grouped.setdefault(tuple(key), [0, 0, 0])
            row[0] += status == "failure"
            row[1] += status == INCOMPLETE
            row[2] = max(row[2], when)
    if not grouped:
        print(f"(no failed or incomplete cases since {args.since})")
        return 0
    print(f"{'failed':>6} {'killed':>6}  {'last':<10}  job / entry / case")
    for (job, entry, name), (failed, killed, last) in sorted(
            grouped.items(), key=lambda kv: (-sum(kv[1][:2]), kv[0])):
        print(f"{failed:>6} {killed:>6}  {_day(last):<10}  {job} / {entry} / {name}")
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
    p.add_argument("--fail", action="store_true", help="exit 1 if anything is missing")
    p.set_defaults(func=cmd_missing)
    p = sub.add_parser("failures")
    p.add_argument("--since", default="7d")
    p.add_argument("--db", action="append")
    p.set_defaults(func=cmd_failures)
    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, LookupError, sqlite3.Error) as exc:
        print(f"ci_case_history: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
