#!/usr/bin/env python3
"""Workflow artifact bounds gate (#10137).

The artifact list of this repository is shared by every workflow, and one action that pages the
whole list (ClusterFuzzLite's corpus lookup does, when the artifact it names is missing) can use up
the API quota every other job depends on. Three rules keep the list short and the lookups named:

  1. every actions/upload-artifact step in .github/workflows sets retention-days explicitly, and to
     at most MAX_RETENTION_DAYS, unless the step is in LONG_RETENTION (file, step name, reason);
  2. every google/clusterfuzzlite run_fuzzers step sets NO_CLUSTERFUZZ_DEPLOYMENT: 'true' in its
     env. A file in RUN_FUZZERS_WITH_DEPLOYMENT needs the real deployment to upload, so each of its
     run_fuzzers steps must instead come after a step that runs the corpus fetch script and must
     give github-token a plain placeholder, never an expression: with a real token run_fuzzers
     pages the whole artifact list for a target that has no stored corpus;
  3. no gh api call or script under .github/workflows or scripts lists repository artifacts without
     name= (a request for one artifact by id is not a listing);
  4. every google/clusterfuzzlite build_fuzzers step sets keep-unaffected-fuzz-targets to true or
     to the coverage-age step's output: without it build_fuzzers pages the artifact list for a
     coverage report that may not be stored.

A workflow step is the text from its "- " list marker to the next marker at the same indent.
Stdlib only; run with python3 -I from the repository root.
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
WORKFLOWS = ".github/workflows"
MAX_RETENTION_DAYS = 14

# (workflow file, step name) -> reason. A step listed here may keep a longer retention.
LONG_RETENTION: dict[tuple[str, str], str] = {
    ("ci.yml", "Upload contract migration evidence"):
        "the migration contract evidence is read when a release is cut, so it keeps 30 days",
    ("pre-release.yml", "Upload logs"): "pre-release evidence is read when a release is cut",
    ("pre-release.yml", "Upload install logs"): "pre-release evidence is read when a release is cut",
    ("pre-release.yml", "Upload scan results"): "pre-release evidence is read when a release is cut",
    ("pre-release.yml", "Upload soak data"): "pre-release evidence is read when a release is cut",
    ("release.yml", "Upload the installer manifest"): "release evidence is kept for the release's lifetime",
    ("release.yml", "Upload image vulnerability gate report"):
        "the gate report of each published image is release evidence",
    ("release.yml", "Retry the image vulnerability gate report upload"):
        "the retry of the gate report upload keeps the same retention as the upload",
}

# workflow file -> reason it may run run_fuzzers without NO_CLUSTERFUZZ_DEPLOYMENT. Such a file is
# held to the fetch-first and placeholder-token rule (check_run_fuzzers).
RUN_FUZZERS_WITH_DEPLOYMENT = {
    "cflite-batch.yml": "the batch run grows and uploads the stored corpora, which needs the real deployment",
}
FETCH_SCRIPT = "cflite_fetch_corpora.py"
# The step that RUNS the script; the checkout step that only names its path does not count.
FETCH_RUN = re.compile(r"^\s*run:.*\b" + re.escape(FETCH_SCRIPT) + r"\s+--on-error\b", re.M)

UPLOAD = re.compile(r"uses:\s*actions/upload-artifact@")
RUN_FUZZERS = re.compile(r"uses:\s*google/clusterfuzzlite/actions/run_fuzzers@")
BUILD_FUZZERS = re.compile(r"uses:\s*google/clusterfuzzlite/actions/build_fuzzers@")
GITHUB_TOKEN = re.compile(r"^\s*github-token:\s*(.*?)\s*(?:#.*)?$", re.M)
KEEP_UNAFFECTED = re.compile(r"^\s*keep-unaffected-fuzz-targets:\s*(.*?)\s*(?:#.*)?$", re.M)
KEEP_ALL_VALUES = ("true", "'true'", '"true"', "${{ steps.coverage_age.outputs.force_keep_all }}")
RETENTION = re.compile(r"^\s*retention-days:\s*['\"]?(\d+)['\"]?\s*(?:#.*)?$", re.M)
NO_DEPLOYMENT = re.compile(r"^\s*NO_CLUSTERFUZZ_DEPLOYMENT:\s*['\"]true['\"]\s*(?:#.*)?$", re.M)
STEP_NAME = re.compile(r"^\s*(?:-\s+)?name:\s*(.+?)\s*$", re.M)
# A listing of repository artifacts: the REST path, followed by anything up to a space or a quote.
# /actions/artifacts/<id> and /actions/artifacts/<id>/zip name one artifact and are not a listing.
# An id may be digits or one {placeholder} of an f-string or a URL template.
LISTING = re.compile(r"actions/(?:runs/[^/\s'\"]+/)?artifacts(?!/(?:\d|\{\w+\}(?![\w{])))([^\s'\"]*)")


def steps(text: str) -> list[tuple[int, str]]:
    """Return (1-based first line, text) for every step of every job."""
    lines = text.splitlines()
    out: list[tuple[int, str]] = []
    starts: list[tuple[int, int]] = []  # (line index, indent of the "- ")
    in_steps = False
    steps_indent = -1
    for i, ln in enumerate(lines):
        m = re.match(r"^(\s*)steps:\s*$", ln)
        if m:
            in_steps, steps_indent = True, len(m.group(1))
            continue
        if in_steps:
            if ln.strip() and not ln.lstrip().startswith("#"):
                ind = len(ln) - len(ln.lstrip())
                if ind <= steps_indent and not ln.lstrip().startswith("-"):
                    in_steps = False
                    continue
                if ln.lstrip().startswith("- ") and ind == steps_indent + 2 \
                        or ln.lstrip().startswith("- ") and ind == steps_indent:
                    starts.append((i, ind))
    for k, (i, ind) in enumerate(starts):
        end = len(lines)
        for j in range(i + 1, len(lines)):
            s = lines[j]
            if s.strip() and not s.lstrip().startswith("#") and (len(s) - len(s.lstrip())) <= ind \
                    and (s.lstrip().startswith("- ") or re.match(r"^\s*\w[\w-]*:\s*", s)):
                end = j
                break
        out.append((i + 1, "\n".join(lines[i:end])))
    return out


def step_name(block: str) -> str:
    m = STEP_NAME.search(block)
    return m.group(1).strip("'\"") if m else "(unnamed step)"


def check_uploads(fname: str, text: str) -> list[str]:
    bad = []
    for line, block in steps(text):
        if not UPLOAD.search(block):
            continue
        name = step_name(block)
        if (fname, name) in LONG_RETENTION:
            continue
        m = RETENTION.search(block)
        if not m:
            bad.append(f"{fname}:{line}: upload step '{name}' has no retention-days")
        elif int(m.group(1)) > MAX_RETENTION_DAYS:
            bad.append(f"{fname}:{line}: upload step '{name}' keeps {m.group(1)} days (max {MAX_RETENTION_DAYS})")
    return bad


def check_run_fuzzers(fname: str, text: str) -> list[str]:
    with_deployment = fname in RUN_FUZZERS_WITH_DEPLOYMENT
    bad = []
    fetched = False  # a fetch-script step since the last run_fuzzers step
    for line, block in steps(text):
        if FETCH_RUN.search(block):
            fetched = True
        if not RUN_FUZZERS.search(block):
            continue
        name = step_name(block)
        if not with_deployment:
            if not NO_DEPLOYMENT.search(block):
                bad.append(f"{fname}:{line}: run_fuzzers step '{name}' lacks NO_CLUSTERFUZZ_DEPLOYMENT: 'true'")
        else:
            if not fetched:
                bad.append(f"{fname}:{line}: run_fuzzers step '{name}' has no {FETCH_SCRIPT} step before it")
            m = GITHUB_TOKEN.search(block)
            if not m or not m.group(1) or "${{" in m.group(1):
                bad.append(f"{fname}:{line}: run_fuzzers step '{name}' must give github-token a plain placeholder")
        fetched = False
    return bad


def check_build_fuzzers(fname: str, text: str) -> list[str]:
    bad = []
    for line, block in steps(text):
        if not BUILD_FUZZERS.search(block):
            continue
        m = KEEP_UNAFFECTED.search(block)
        if not m or m.group(1) not in KEEP_ALL_VALUES:
            bad.append(f"{fname}:{line}: build_fuzzers step '{step_name(block)}' must set "
                       "keep-unaffected-fuzz-targets to true or to the coverage-age output")
    return bad


def check_listings(rel: str, text: str) -> list[str]:
    bad = []
    for n, ln in enumerate(text.splitlines(), 1):
        for m in LISTING.finditer(ln):
            if "name=" not in m.group(1):
                bad.append(f"{rel}:{n}: artifact listing without name=: {ln.strip()[:100]}")
    return bad


def run(root: str = ROOT) -> list[str]:
    bad: list[str] = []
    wdir = os.path.join(root, WORKFLOWS)
    for f in sorted(os.listdir(wdir)):
        if not f.endswith((".yml", ".yaml")):
            continue
        text = open(os.path.join(wdir, f), encoding="utf-8").read()
        bad += (check_uploads(f, text) + check_run_fuzzers(f, text) + check_build_fuzzers(f, text)
                + check_listings(f"{WORKFLOWS}/{f}", text))
    sdir = os.path.join(root, "scripts")
    for d, _, files in os.walk(sdir):
        for f in files:
            if f.endswith((".sh", ".py")):
                p = os.path.join(d, f)
                bad += check_listings(os.path.relpath(p, root), open(p, encoding="utf-8", errors="replace").read())
    for key in LONG_RETENTION:
        if not any(key[1] == step_name(b) for _, b in steps(open(os.path.join(wdir, key[0]), encoding="utf-8").read())
                   if UPLOAD.search(b)):
            bad.append(f"LONG_RETENTION names a step that does not exist: {key}")
    return bad


def main() -> int:
    bad = run()
    for b in bad:
        print(f"FAIL: {b}", file=sys.stderr)
    if bad:
        print(f"{len(bad)} workflow artifact bound violation(s)", file=sys.stderr)
        return 1
    print("workflow artifact bounds: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
