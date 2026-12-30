#!/usr/bin/env python3
"""Run the tests that are on trial in CI, and say loudly when one of them did not really run.

    trial-tests.py --builddir DIR --label TEXT --suite NAME [--suite NAME]... [-- <meson test arguments>]

A trial step never fails its job (`continue-on-error`), so a trial that ran nothing would look like
one that passed. Every entry the build registers in the suites must therefore have a result: one that
failed, skipped or did not run is a warning on the job's page. The exit code is 1 if anything did not
pass, a skip included, so the same command without `continue-on-error` is a gate that a skip cannot pass.

--minutes: the live tests are told to stop then (YUZU_LIVE_STOP_AT, read by tests/run_live.py), so that
they stop their servers and drop their databases before the step's own limit, which would leave both
behind. Meson itself is stopped a little later. See docs/ci-architecture.md, "Tests on trial".
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

MINUTES = 12
PASSED = ("OK", "EXPECTEDFAIL")
CLEANUP_SECS = 120  # run_live.py allows a stopped script 90


def expected(builddir, suites):
    """The entries registered in `suites`, and the suites that have none."""
    intro = json.loads((Path(builddir) / "meson-info" / "intro-tests.json").read_text(encoding="utf-8"))
    names, seen = set(), set()
    for test in intro:
        hit = {s.split(":", 1)[-1] for s in test["suite"]} & set(suites)
        if hit:
            names.add(test["name"])
            seen |= hit
    return names, sorted(set(suites) - seen)


def load(path):
    """[(name, result, seconds)] from Meson's own log; what is missing is reported as not run."""
    out = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            row = json.loads(line)
            out.append((row["name"].split(" - yuzu:", 1)[-1], row["result"], float(row["duration"])))
        except (ValueError, KeyError, TypeError):
            continue
    return sorted(out)


def problems(rows, rc, names, empty_suites):
    out = [f"no entry is registered in suite {s}" for s in empty_suites]
    out += [f"{name}: {'skipped, so it proved nothing' if result == 'SKIP' else result.lower()}"
            for name, result, _ in rows if result not in PASSED]
    out += [f"{name}: did not run" for name in sorted(names - {n for n, _, _ in rows})]
    if rc and not out:
        out.append(f"meson exited {rc} although every entry passed")
    return out


def stop(proc):
    """Ask meson to stop, so that it ends its own tests. Windows has no such request: there the whole tree is
    ended, because meson alone would leave its tests running. Meson then loses the results it had, so entries
    that had finished are reported as not run."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], stdout=subprocess.DEVNULL, check=False)
    else:
        proc.terminate()


def run(cmd, stop_at):
    """Meson's exit code. A cancelled job is not handled: the runner signals only the step's shell, and allows it
    seconds, not the minutes that a clean-up takes."""
    proc = subprocess.Popen(cmd, env={**os.environ, "YUZU_LIVE_STOP_AT": str(int(stop_at))})
    try:
        return proc.wait(max(0, stop_at - time.time()) + CLEANUP_SECS)
    except subprocess.TimeoutExpired:
        print("trial-tests: out of time, stopping meson" + ("; finished results are lost" if os.name == "nt" else ""), flush=True)
        stop(proc)
    try:
        return proc.wait(30)
    except subprocess.TimeoutExpired:
        return "nothing, it did not stop"


def report(label, rows, found):
    good = sum(r in PASSED for _, r, _ in rows)
    lines = [f"### Tests on trial: {label}", "", f"{good} of {len(rows)} passed.",
             "", "| entry | result | seconds |", "|---|---|---|"]
    lines += [f"| {name} | {result} | {secs:.0f} |" for name, result, secs in rows]
    lines += ["", *(f"- {what}" for what in found)]
    text = "\n".join(lines) + "\n"
    print(text)
    for what in found:
        print(f"::warning title=Test on trial ({label})::{what}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)


def trial(args):
    stop_at = time.time() + args.minutes * 60
    logs = Path(args.builddir) / "meson-logs"
    for ext in ("json", "txt", "junit.xml"):  # the build directory is reused: never report an earlier job's run
        (logs / f"{args.logbase}.{ext}").unlink(missing_ok=True)
    names, empty_suites = expected(args.builddir, args.suite)
    rc = run(["meson", "test", "-C", args.builddir, "--no-rebuild", "--logbase", args.logbase, "--print-errorlogs",
              *args.meson_args, *(a for s in args.suite for a in ("--suite", s))], stop_at)
    rows = load(logs / f"{args.logbase}.json")
    return rows, problems(rows, rc, names, empty_suites)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--builddir", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--suite", action="append", required=True)
    ap.add_argument("--minutes", type=float, default=MINUTES)
    ap.add_argument("--logbase", default="testlog-trial", help="another one for a second run in the same job")
    ap.add_argument("meson_args", nargs="*")
    args = ap.parse_args(argv)
    try:
        rows, found = trial(args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        rows, found = [], [f"the trial did not run: {type(exc).__name__}: {' '.join(str(exc).split())}"]
    report(args.label, rows, found)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
