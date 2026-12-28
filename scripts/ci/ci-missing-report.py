#!/usr/bin/env python3
"""The missing-test report for one pool of self-hosted runners, run by .github/workflows/ci-missing-tests.yml.

    ci-missing-report.py --label yuzu-bigtam-linux --glob '/srv/ci/work-*/_tool/yuzu-test-runs/*/test-runs.db'

The runners of a pool share one machine and one account, so a job on any of them can read all their
databases. They are read together: a test that moved to another runner is not missing. A runner that is in
.github/runner-inventory.json without a database is reported, never left out. Exit code 1: something is
missing. The report is `ci_case_history.py missing`; see docs/ci-architecture.md, "Case history".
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
    found = {Path(p).parent.name: p for p in glob.glob(args.glob)}
    lost = [n for n in names if n not in found]
    for name in lost:
        print(f"NO DATABASE: nothing at {args.glob} for runner {name}")
    dbs = [arg for n in names if n in found for arg in ("--db", found[n])]
    if not dbs:
        return 1
    rc = ci_case_history.main(["missing", "--fail", "--since", "3d", "--max-age", "7d", *dbs])
    return 1 if lost else rc


if __name__ == "__main__":
    sys.exit(main())
