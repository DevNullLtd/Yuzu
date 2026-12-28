#!/usr/bin/env python3
"""Run the tests that are on trial in CI, and say loudly when one of them did not really run.

    trial-tests.py --builddir DIR --label TEXT -- <meson test arguments that select them>

A trial step never fails its job (`continue-on-error`), so a trial that ran nothing would look like
one that passed. Every failed, skipped or missing entry is therefore a warning on the job's page.
The exit code is 1 if anything did not pass, a skip included. See docs/ci-architecture.md, "Tests on trial".
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

LOGBASE = "testlog-trial"
PASSED = ("OK", "EXPECTEDFAIL")


def load(path):
    """[(name, result, seconds)] from Meson's own log; a missing or cut-short log gives what it has."""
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


def problems(rows, rc):
    if not rows:
        return [f"no trial test ran (meson exit code {rc})"]
    out = [f"{name}: {'skipped, so it proved nothing' if result == 'SKIP' else result.lower()}"
           for name, result, _ in rows if result not in PASSED]
    if rc and not out:
        out.append(f"meson exited {rc} although every logged entry passed")
    return out


def report(label, rows, found):
    good = sum(r in PASSED for _, r, _ in rows)
    lines = [f"### Tests on trial: {label}", "", f"{good} of {len(rows)} passed. They do not affect this job's result.",
             "", "| entry | result | seconds |", "|---|---|---|"]
    lines += [f"| {name} | {result} | {secs:.0f} |" for name, result, secs in rows]
    text = "\n".join(lines) + "\n"
    print(text)
    for what in found:
        print(f"::warning title=Test on trial ({label})::{what}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--builddir", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("meson_args", nargs="+")
    args = ap.parse_args(argv)
    log = Path(args.builddir) / "meson-logs" / f"{LOGBASE}.json"
    log.unlink(missing_ok=True)  # the build directory is reused: never report an earlier job's run
    rc = subprocess.run(["meson", "test", "-C", args.builddir, "--no-rebuild", "--logbase", LOGBASE,
                         "--print-errorlogs", *args.meson_args]).returncode
    rows = load(log)
    found = problems(rows, rc)
    report(args.label, rows, found)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
