#!/usr/bin/env python3
"""Mutation suite for the access row of the fleet and host topology replies (`viz_routes.cpp`):
the file-local helper that writes the success row and refuses with a 503 when it is not saved,
and the two handlers that call it on the JSON and the fragment routes.

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The source under test (`viz_routes.cpp`) and the test file that judges it
(`test_viz_routes.cpp`) are compiled with the compile commands of an existing build directory, the
runner's own main, and linked against that build's libraries; only those objects come from the
copy. The runner is given the case filter CASE_FILTER, so the baseline and every mutant run only
the cases tagged `viz_topology_audit`; the whole server test binary is never run. The real files
are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none. Its build
    (compile and link) and its run are timed and printed separately, before any mutant starts.
  * Only three files are compiled and linked: the patched `viz_routes.cpp`, the runner's main and
    `test_viz_routes.cpp`. The baseline compiles all three; a mutant recompiles only the patched
    source and reuses the other two objects. The copy of the server sources holds symlinks to the
    real files, so only the patched file is a real copy.
  * Each mutant is run against only the case it is expected to be killed by (selected by its test
    name), which must run exactly as many cases as the baseline's run of that name. A mutant
    that survives that case is rerun against every case of the suite (CASE_FILTER) before it is
    called survived.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count for
    its filter and at least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill. The test case each mutant is expected to be killed by
    is named in the list below and printed with its verdict; a mutant killed only by another case
    of the suite is still killed (the verdict says so), and the name is then the one to fix.

Every patch names an anchor that must occur exactly once in its region (a whole file, or the one
function it names), or the mutant is an ERROR.

Not covered here: the catch arm for a callback that throws, which is in `rest_audit.hpp`
(`try_persist_audit`; the throwing-callback cases of this suite run through it unmutated), and the
MCP tools `get_fleet_topology` and `get_host_topology`. Their handlers are in
`mcp_server.cpp`, which is too large to build standalone for a mutation run; their refusal is
judged by the `[viz][audit]` cases of `test_mcp_server.cpp`, which run in the server test binary.
This suite covers `viz_routes.cpp` only.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 -I <this file> --build DIR --report FILE

usage: viz_topology_audit_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                     [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test
(configured with the test files below, so that compile_commands.json names them).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
  --check-anchors   no build: resolve every patch of every mutant against the real files (an anchor
                    that is not found exactly once is an ERROR). Needs no --build.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SRC = "server/core/src"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


SIBLING = _load("outbound_request_mutants_sibling", HERE / "outbound_request_mutants.py")
Build = SIBLING.Build  # the compile and link commands of an existing build directory

SOURCES = (f"{SRC}/viz_routes.cpp",)
TESTS = ("tests/unit/test_runner_main.cpp", "tests/unit/server/test_viz_routes.cpp")
# Every case that judges the access row of the four routes.
CASE_FILTER = "[viz_topology_audit]"

VIZ_CPP = "viz_routes.cpp"

# The test cases the mutants are expected to be killed by.
T_NOT_SAVED = ("REST viz: a success row that is not saved gives 503 and no topology on all four "
               "routes")
T_SAVED = ("REST viz: a success row that is not saved gives 503 and no topology on all four "
               "routes")
T_THROWS = ("REST viz: an audit callback that throws gives 503 and no topology on all four "
            "routes")
T_SAVED = ("REST viz: a saved success row serves the topology with no failure header on all four "
           "routes")
T_NO_CALLBACK = ("REST viz: with no audit callback registered the topology is served on all four "
                 "routes")


# --- patch helpers: each returns a function text -> text that raises ValueError on a bad anchor ---
def replace_once(old, new):
    """Replace the one occurrence of `old` in the file."""
    def fn(text):
        if text.count(old) != 1:
            raise ValueError(f"anchor found {text.count(old)} times: {old[:70]!r}")
        return text.replace(old, new)
    return fn


def in_region(anchor, end, old, new):
    """Replace the one occurrence of `old` in the region that starts at the one occurrence of
    `anchor` and ends at the first `end` after it (a whole function)."""
    def fn(text):
        if text.count(anchor) != 1:
            raise ValueError(f"region anchor found {text.count(anchor)} times: {anchor[:70]!r}")
        start = text.index(anchor)
        stop = text.find(end, start)
        if stop < 0:
            raise ValueError(f"the region of {anchor[:50]!r} has no end {end!r}")
        region = text[start:stop]
        if region.count(old) != 1:
            raise ValueError(f"anchor found {region.count(old)} times in the region of "
                             f"{anchor[:50]!r}: {old[:70]!r}")
        return text[:start] + region.replace(old, new) + text[stop:]
    return fn


FN_END = "\n}\n"
HELPER = "[[nodiscard]] bool save_access_row_or_refuse("
FLEET = "void VizRoutes::handle_topology("
HOST = "void VizRoutes::handle_host_topology("

# The call that writes the success row in each handler.
FLEET_CALL = 'if (!save_access_row_or_refuse(audit_fn_, req, res, "viz.fleet_topology", '
HOST_CALL = 'if (!save_access_row_or_refuse(audit_fn_, req, res, "viz.host_topology", '
# The line the refusal arm of each handler ends in, up to the next statement.
FLEET_REFUSE_RETURN = '" offline_roster_truncated=1" : "")))\n        return;\n'
HOST_REFUSE_RETURN = 'as_fragment ? "fragment=1" : ""))\n                return;\n'

# The refusal body the helper sets; a mutant that drops it leaves whatever body the handler set.
ENVELOPE = ('    res.set_content(detail::a4_error(res, "audit subsystem unavailable; request not '
            'served",\n'
            '                                     {.retry_after_ms = kAuditRefusalRetryMs}),\n'
            '                    "application/json");\n')

OBSERVE = ('if (metrics_)\n'
           '        metrics_->histogram("yuzu_viz_topology_request_seconds").observe(0.0);\n    ')


def helper(old, new):
    return (VIZ_CPP, in_region(HELPER, FN_END, old, new))


def fleet(old, new):
    return (VIZ_CPP, in_region(FLEET, FN_END, old, new))


def host(old, new):
    return (VIZ_CPP, in_region(HOST, FN_END, old, new))


# name, test case expected to kill it, [(file under server/core/src, patch)]
MUTANTS = [
    # 1 the persisted result is ignored: a row that is not saved still serves the topology
    ("01-persisted-result-ignored", T_NOT_SAVED, [
        helper('    if (detail::emit_behavioral_audit(audit_fn, req, res, action, "success", '
               'target_type, target_id,\n'
               '                                      row_detail))\n'
               '        return true;\n',
               '    (void)detail::emit_behavioral_audit(audit_fn, req, res, action, "success", '
               'target_type, target_id,\n'
               '                                        row_detail);\n'
               '    return true;\n')]),
    # 2 the fleet body is set before the check: a refused reply still carries the topology
    ("02-fleet-body-set-before-the-check", T_NOT_SAVED, [
        helper(ENVELOPE, ""),
        fleet(FLEET_CALL, 'res.set_content(body, "application/json");\n    ' + FLEET_CALL)]),
    # 3 the host body is set before the check
    ("03-host-body-set-before-the-check", T_NOT_SAVED, [
        helper(ENVELOPE, ""),
        host(HOST_CALL, 'res.set_content(body, "application/json");\n            ' + HOST_CALL)]),
    # 4 the refusal is answered 200 instead of 503
    ("04-refusal-answered-200", T_NOT_SAVED, [
        helper("    res.status = 503;\n", "    res.status = 200;\n")]),
    # 5 the fleet handler does not take the refusal: the row is written and the data is served
    ("05-fleet-handler-skips-the-helper", T_NOT_SAVED, [
        fleet(FLEET_CALL, "if (false && !save_access_row_or_refuse(audit_fn_, req, res, "
                          '"viz.fleet_topology", ')]),
    # 6 the host handler does not take the refusal
    ("06-host-handler-skips-the-helper", T_NOT_SAVED, [
        host(HOST_CALL, "if (false && !save_access_row_or_refuse(audit_fn_, req, res, "
                        '"viz.host_topology", ')]),
    # 7 the fleet fragment arm is exempted: a refused fragment is still served
    ("07-fleet-fragment-arm-exempted", T_NOT_SAVED, [
        fleet(FLEET_REFUSE_RETURN,
              FLEET_REFUSE_RETURN.replace("        return;\n",
                                          "        if (!as_fragment)\n            return;\n"))]),
    # 8 the host fragment arm is exempted
    ("08-host-fragment-arm-exempted", T_NOT_SAVED, [
        host(HOST_REFUSE_RETURN,
             HOST_REFUSE_RETURN.replace("                return;\n",
                                        "                if (!as_fragment)\n"
                                        "                    return;\n"))]),
    # 9 the histogram is observed on a refused fleet reply
    ("09-fleet-histogram-observed-on-refusal", T_NOT_SAVED, [
        fleet(FLEET_CALL, OBSERVE + FLEET_CALL)]),
    # 10 the histogram is observed on a refused host reply
    ("10-host-histogram-observed-on-refusal", T_NOT_SAVED, [
        host(HOST_CALL, OBSERVE + HOST_CALL)]),
    # 11 the refusal carries no retry hint
    ("11-refusal-without-a-retry-hint", T_NOT_SAVED, [
        helper("{.retry_after_ms = kAuditRefusalRetryMs}", "{}")]),
    # 12 the row is written with another result word than success
    ("12-row-result-is-not-success", T_SAVED, [
        helper('res, action, "success", target_type', 'res, action, "failure", target_type')]),
    # 13 audit-off (no callback) is refused instead of served
    ("13-audit-off-refused", T_NO_CALLBACK, [
        helper("    if (detail::emit_behavioral_audit(",
               "    if (!audit_fn)\n        return false;\n"
               "    if (detail::emit_behavioral_audit(")]),
]


def hashes():
    files = [REPO / SRC / "viz_routes.cpp", REPO / SRC / "viz_routes.hpp",
             REPO / SRC / "rest_audit.hpp", Path(__file__).resolve()]
    files += [REPO / t for t in TESTS]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def resolve(name, patches):
    """{file name: [patch functions]} for a mutant, checking each patch on the real file: an anchor
    that is not found exactly once is a ValueError."""
    plan = {}
    for rel, fn in patches:
        try:
            fn((REPO / SRC / rel).read_text(encoding="utf-8"))
        except ValueError as e:
            raise ValueError(f"{name}: {e}")
        plan.setdefault(rel, []).append(fn)
    return plan


def build(build_cfg, args, work, name, plan, cache):
    """Compile and link a copy of the sources with `plan` applied; returns the executable. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    link = lambda src, dst: os.symlink(src, dst)  # noqa: E731 - the copy holds symlinks
    shutil.copytree(REPO / SRC, tree / SRC, copy_function=link)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit", copy_function=link,
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, tree / rel)
    for fname, fns in plan.items():
        path = tree / SRC / fname
        text = path.read_text(encoding="utf-8")
        path.unlink()  # a symlink: never write through it to the real file
        for fn in fns:
            text = fn(text)
        path.write_text(text, encoding="utf-8")
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        patched = rel.startswith(SRC + "/") and rel[len(SRC) + 1:] in plan
        reuse = rel in cache and plan and not patched
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build_cfg.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if not plan:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build_cfg.link(objects, exe)
    return exe


def run_cases(exe, name, case_filter):
    """(case count, failed count, skipped count) of one run of `exe` on `case_filter`."""
    run = subprocess.run([str(exe), case_filter], capture_output=True, text=True, timeout=900)
    out = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0, 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*$", out, re.M)
    if bad and run.returncode >= 0:
        line = bad.group(0)
        failed = re.search(r"(\d+) failed", line)
        skipped = re.search(r"(\d+) skipped", line)
        return (int(bad.group(1)), int(failed.group(1)) if failed else 0,
                int(skipped.group(1)) if skipped else 0)
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def case_filter_of(test_name):
    """The Catch2 filter that selects exactly the case named `test_name`."""
    if any(c in test_name for c in ",[]\\*"):
        raise ValueError(f"a test name with a filter character cannot be selected: {test_name!r}")
    return test_name


def check_anchors(selected):
    """Resolve every patch against the real files, with no build. True when every mutant's anchors
    are found exactly once in their regions and every patch changes its file."""
    ok = True
    for name, expected, patches in selected:
        try:
            plan = resolve(name, patches)
            for rel, fns in plan.items():
                before = (REPO / SRC / rel).read_text(encoding="utf-8")
                after = before
                for fn in fns:
                    after = fn(after)
                if after == before:
                    raise ValueError(f"{name}: the patch of {rel} changed nothing")
            print(f"{name}: anchors ok ({', '.join(sorted(plan))}); killed by: {expected}")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if args.check_anchors:
        return 0 if check_anchors(selected) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    before = hashes()
    if not selected:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build_cfg = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        t0 = time.monotonic()
        exe = build(build_cfg, args, work, "baseline", {}, cache)
        note(f"baseline build (compile and link, {len(SOURCES + TESTS)} files): "
             f"{time.monotonic() - t0:.1f} s")
        t0 = time.monotonic()
        cases, failed, skipped = run_cases(exe, "baseline", CASE_FILTER)
        note(f"baseline run: {cases} cases, {failed} failed, {skipped} skipped, "
             f"{time.monotonic() - t0:.1f} s")
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            note("BASELINE ONLY: no mutant was run")
            if hashes() != before:
                note("ERROR: a real source file changed during the run")
                ok = False
            if args.report:
                Path(args.report).write_text("\n".join(lines) + "\n")
            return 0 if ok else 1
        else:
            # The baseline's case count for the case each mutant is expected to be killed by.
            per_case = {}
            for expected in sorted({m[1] for m in selected}):
                n, f, k = run_cases(exe, expected, case_filter_of(expected))
                note(f"baseline of the case {expected!r}: {n} case, {f} failed, {k} skipped")
                if n != 1 or f or k:
                    ok = False
                per_case[expected] = n
            for name, expected, patches in (selected if ok else []):
                try:
                    plan = resolve(name, patches)
                    t0 = time.monotonic()
                    mexe = build(build_cfg, args, work, name, plan, cache)
                    built = time.monotonic() - t0
                    t0 = time.monotonic()
                    n, f, _ = run_cases(mexe, name, case_filter_of(expected))
                    if n != per_case[expected]:
                        raise RuntimeError(f"the case ran {n} times, the baseline ran it "
                                           f"{per_case[expected]}")
                    if f:
                        verdict = f"KILLED by the expected case: {expected}"
                    else:
                        # Survived the expected case: try every case of the suite before the call.
                        n_all, f_all, _ = run_cases(mexe, name, CASE_FILTER)
                        if n_all == cases and f_all:
                            verdict = (f"KILLED, but not by the expected case ({f_all} other "
                                       f"cases failed); expected: {expected}")
                        else:
                            verdict = (f"SURVIVED the expected case and the whole suite "
                                       f"({n_all} cases, {f_all} failed)")
                    verdict += f" [build {built:.1f} s, run {time.monotonic() - t0:.1f} s]"
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
