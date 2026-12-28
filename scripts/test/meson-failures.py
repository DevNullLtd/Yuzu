#!/usr/bin/env python3
"""Write the failures of the last `meson test` run to one readable file.

Meson's testlog.txt holds the full output of every test, passing ones
included (about 8 MB here), so a failure is hard to find in it. This reads the
testlog.json next to it and writes `<logbase>-failures.txt`: each test that did
not pass, with its whole output when short, otherwise every failure block in it
plus the tail. testlog.txt stays the complete record.

Usage: meson-failures.py BUILDDIR [--logbase NAME]
Exit: 0 nothing failed; 1 something failed; 2 no readable log.
"""
import argparse
import json
import re
import shlex
import sys
from pathlib import Path

WHOLE = 300          # lines: at or below this, print the whole stream
BEFORE, AFTER = 12, 40
TAIL = 40
MAX_LINES = 1500     # per stream
PASSED = {"OK", "SKIP", "EXPECTEDFAIL"}
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
FAILURE = re.compile(
    r": FAILED:\s*$|: error: |due to (?:unexpected exception|a fatal error)"   # Catch2
    r"|\*failed\*|\*timed out\*|\*{3} .*(?:failed|timed out|termination)"      # EUnit
    r"|==> .*: FAILED|full log of each failed case"                            # Common Test
    r"|^(?:FAIL|ERROR): |^Traceback |AssertionError|\[FAIL\]|^\s*FAIL\b"       # Python, shell
    r"|ERROR: (?:Address|Leak|Thread|Memory|Undefined)\w*Sanitizer|runtime error: "
    r"|DEADLINE EXCEEDED|::error::")


def excerpt(text):
    lines = ANSI.sub("", text).splitlines()
    if len(lines) <= WHOLE:
        return lines
    keep = set(range(len(lines) - TAIL, len(lines)))
    for i, line in enumerate(lines):
        if FAILURE.search(line):
            keep.update(range(max(0, i - BEFORE), min(len(lines), i + AFTER)))
    out, last = [], -1
    for i in sorted(keep):
        if len(out) >= MAX_LINES:
            out.append("... excerpt limit reached, see the full log ...")
            return out
        if i != last + 1:
            out.append(f"... {i - last - 1} lines omitted ...")
        out.append(lines[i])
        last = i
    return out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("builddir")
    ap.add_argument("--logbase", default="testlog")
    args = ap.parse_args(argv)
    logs = Path(args.builddir) / "meson-logs"
    try:
        with open(logs / f"{args.logbase}.json", encoding="utf-8", errors="replace") as f:
            tests = [json.loads(line) for line in f if line.strip()]
    except (OSError, ValueError) as exc:
        print(f"meson-failures: {exc}", file=sys.stderr)
        return 2
    if not tests:
        print("meson-failures: the log lists no tests", file=sys.stderr)
        return 2
    bad = [t for t in tests if t["result"] not in PASSED]
    doc = [f"{len(bad)} of {len(tests)} tests did not pass. Full log: {logs / (args.logbase + '.txt')}"]
    doc += [f"  {t['result']:<8} {t['duration']:7.1f}s  {t['name']}" for t in bad]
    for t in bad:
        doc += ["", "=" * 78, f"{t['result']}  {t['name']}  (exit {t['returncode']}, {t['duration']:.1f}s)",
                f"rerun: meson test -C {shlex.quote(args.builddir)} {shlex.quote(t['name'].split(' - ', 1)[-1])}"]
        for stream in ("stdout", "stderr"):
            if (t.get(stream) or "").strip():
                doc += [f"--- {stream} ---", *excerpt(t[stream])]
    target = logs / f"{args.logbase}-failures.txt"
    target.write_text("\n".join(doc) + "\n", encoding="utf-8")
    print("\n".join(doc[:len(bad) + 1]) + f"\nDetails: {target}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
