#!/usr/bin/env python3
"""Self-test for tests/test_workflow_artifact_bounds.py (#10137).

A gate that has never been seen to fail proves nothing. Each rule is run against in-memory text:
the shape it must refuse, the nearest shape it must accept, and the real cflite-pr.yml with the
line the rule protects deleted. Nothing on disk is touched. Stdlib only.
"""
from __future__ import annotations

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("workflow_artifact_bounds", os.path.join(HERE, "test_workflow_artifact_bounds.py"))
g = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = g
spec.loader.exec_module(g)

FAILURES: list[str] = []


def expect(cond: bool, what: str) -> None:
    if not cond:
        FAILURES.append(what)
        print(f"FAIL: {what}", file=sys.stderr)


def wf(step_body: str) -> str:
    return "jobs:\n  j:\n    steps:\n      - name: Upload thing\n" + step_body


UP = "        uses: actions/upload-artifact@abc # v1\n        with:\n          name: x\n          path: y\n"

# Rule 1: retention-days.
expect(len(g.check_uploads("a.yml", wf(UP))) == 1, "an upload without retention-days is refused")
expect(len(g.check_uploads("a.yml", wf(UP + "          retention-days: 15\n"))) == 1, "15 days is refused")
expect(not g.check_uploads("a.yml", wf(UP + "          retention-days: 14\n")), "14 days is accepted")
expect(not g.check_uploads("a.yml", wf(UP + "          retention-days: 1\n")), "1 day is accepted")
long_step = wf(UP + "          retention-days: 90\n")
expect(len(g.check_uploads("zz.yml", long_step)) == 1, "90 days in an unlisted file is refused")
g.LONG_RETENTION[("zz.yml", "Upload thing")] = "test"
expect(not g.check_uploads("zz.yml", long_step), "a named long-retention step is accepted")
del g.LONG_RETENTION[("zz.yml", "Upload thing")]
two = wf(UP + "          retention-days: 7\n") + "      - name: Second\n" + UP
expect(len(g.check_uploads("a.yml", two)) == 1, "the missing retention on the second step is named, the first is not")
real = open(os.path.join(g.ROOT, g.WORKFLOWS, "cflite-pr.yml"), encoding="utf-8").read()
expect(not g.check_uploads("cflite-pr.yml", real), "the real cflite-pr.yml upload step passes")
no_ret = "\n".join(l for l in real.splitlines() if "retention-days" not in l)
expect(len(g.check_uploads("cflite-pr.yml", no_ret)) == 1, "cflite-pr.yml without its retention-days line is refused")

# Rule 2: NO_CLUSTERFUZZ_DEPLOYMENT.
expect(not g.check_run_fuzzers("cflite-pr.yml", real), "the real cflite-pr.yml run_fuzzers step passes")
no_env = "\n".join(l for l in real.splitlines() if "NO_CLUSTERFUZZ_DEPLOYMENT" not in l)
expect(len(g.check_run_fuzzers("cflite-pr.yml", no_env)) == 1, "cflite-pr.yml without NO_CLUSTERFUZZ_DEPLOYMENT is refused")
false_env = real.replace("NO_CLUSTERFUZZ_DEPLOYMENT: 'true'", "NO_CLUSTERFUZZ_DEPLOYMENT: 'false'")
expect(len(g.check_run_fuzzers("cflite-pr.yml", false_env)) == 1, "NO_CLUSTERFUZZ_DEPLOYMENT set to false is refused")
expect(not g.check_run_fuzzers("cflite-batch.yml", no_env), "cflite-batch.yml is the named exception")
expect(len(g.check_run_fuzzers("other.yml", no_env)) == 1, "a new workflow that runs run_fuzzers needs the variable")

# Rule 3: artifact listings.
expect(len(g.check_listings("f", 'gh api "repos/$R/actions/artifacts?per_page=100"')) == 1, "a listing without name= is refused")
expect(len(g.check_listings("f", "gh api repos/$R/actions/artifacts --paginate")) == 1, "a bare listing is refused")
expect(len(g.check_listings("f", "gh api repos/$R/actions/runs/123/artifacts")) == 1, "a per-run listing is refused")
expect(not g.check_listings("f", 'gh api "repos/$R/actions/artifacts?name=x&per_page=1"'), "a listing with name= is accepted")
expect(not g.check_listings("f", "gh api repos/$R/actions/artifacts/123/zip"), "one artifact by id is not a listing")
expect(not g.check_listings("f", "echo hello"), "a line with no artifact path is accepted")
# The step parser: a step ends at the next step or at the next key of its job, and a second job's
# steps are read on their own.
two_jobs = ("jobs:\n  a:\n    steps:\n      - name: One\n" + UP + "          retention-days: 7\n"
            "  b:\n    steps:\n      - name: Two\n" + UP)
found = g.check_uploads("a.yml", two_jobs)
expect(len(found) == 1 and "Two" in found[0], "the second job's step is judged on its own lines")
expect(len(g.check_listings("f", "gh api repos/$R/actions/artifacts/")) == 1, "a trailing slash with no id is a listing")
expect(not g.run(), "the repository passes the gate")

if FAILURES:
    print(f"{len(FAILURES)} self-test failure(s)", file=sys.stderr)
    sys.exit(1)
print("workflow artifact bounds self-test: ok")
