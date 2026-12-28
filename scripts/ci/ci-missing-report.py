#!/usr/bin/env python3
"""The missing-test report for one pool of self-hosted runners, run by .github/workflows/ci-missing-tests.yml.

    ci-missing-report.py --label yuzu-bigtam-linux --glob '/srv/ci/work-*/_tool/yuzu-test-runs/*/test-runs.db'

The runners of a pool share one machine and one account, so a job on any of them can read all their
databases. They are read together: a test that moved to another runner is not missing. A runner that is in
.github/runner-inventory.json without a database is reported, never left out. A database whose runner is
not in the inventory (renamed or retired) is read too, because it may be the only trace of what that runner
ran. Exit code 1: something needs a person. The report is `ci_case_history.py missing`; see docs/ci-architecture.md, "Case history".
"""
import argparse
import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "test"))
import ci_case_history  # noqa: E402


def main(argv=None, inventory=ROOT / ".github" / "runner-inventory.json"):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--label", required=True, help="the pool's runner label")
    ap.add_argument("--glob", required=True, help="matches every <runner name>/test-runs.db of the pool")
    args = ap.parse_args(argv)
    runners = json.loads(Path(inventory).read_text(encoding="utf-8"))["expected_runners"]
    names = [r["name"] for r in runners if args.label in r["labels"]]
    if not names:
        print(f"no runner in the inventory has the label {args.label}")
        return 1
    found = {}
    for path in sorted(glob.glob(args.glob)):
        found.setdefault(Path(path).parent.name, []).append(path)
    show = ci_case_history._show
    lost = [n for n in names if n not in found]
    for name in lost:
        print(f"NO DATABASE: nothing for runner {show(name)}")
    for name in sorted(set(found) - set(names)):
        print(f"UNLISTED RUNNER: {show(name)} has a database and is not in the inventory. Once nothing it alone ran is "
              "listed below, move its database away")
    for name in sorted(n for n, paths in found.items() if len(paths) > 1):
        parts = [Path(p).parts for p in found[name]]
        # Only what tells the paths apart, in the order of the dates at the end: the report is public.
        where = ", ".join("/".join(x for x in p if not all(x in q for q in parts)) for p in parts)
        print(f"SAME RUNNER TWICE: {show(name)} has {len(parts)} databases, all read here, in {show(where)}. Once "
              "nothing only the old one has is listed below, move it away")
    dbs = [arg for n in sorted(found) for path in found[n] for arg in ("--db", path)]
    if not dbs:
        return 1
    rc = ci_case_history.main(["missing", "--fail", "--since", "3d", "--max-age", "7d", *dbs])
    return 1 if lost else rc


if __name__ == "__main__":
    sys.exit(main())
