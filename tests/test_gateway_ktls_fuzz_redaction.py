#!/usr/bin/env python3
"""Behavioural check of the kTLS fuzz script's log redaction.

scripts/ci/gateway-ktls-fuzz.sh runs in a public repository's CI, so no log it
leaves may carry a crashing input (SECURITY.md). This cuts redact() and
redact_all() out of the script and runs them under bash against a synthetic
libFuzzer log, then asserts that:

  - the hex array, the escaped line after it, the Base64 line and dictionary
    entry bytes (DE: "...") are gone, and ordinary lines are kept;
  - a log that cannot be redacted (awk failing) is replaced by the placeholder,
    never left as it was;

and pins, lexically, the four things that make it apply to every run: the EXIT
trap, the workflow's KTLS_FUZZ_REDACT_INPUTS: '1', that the workflow uploads
nothing, and that the script prints no log tail when redaction is on. Uses the
host's awk (BWK awk on macOS, mawk or gawk on Linux). Stdlib only; skips (77) without bash.
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/ci/gateway-ktls-fuzz.sh"
WORKFLOW = ROOT / ".github/workflows/gateway-ktls-fuzz.yml"

SECRET = "SECRETBYTES"
LOG = "\n".join([
    "INFO: Seed: 1",
    "#6\tNEW    cov: 101 ft: 122 corp: 3/6b MS: 1 CMP- DE: \"" + SECRET + "\"-",
    "==1==ERROR: AddressSanitizer: heap-use-after-free",
    "0x53,0x45,0x43,0x52,0x45,0x54,",
    SECRET + "\\x01",
    "artifact_prefix='/w/crashes/raw-'; Test unit written to /w/crashes/raw-crash-ab",
    "Base64: U0VDUkVUQllURVM=",
    "ktls_fuzz: runs=3 steps continue=1 tx_ready=0 done=0 error=2",
    "",
])


def functions():
    text = SCRIPT.read_text()
    out = []
    for name in ("redact", "redact_all"):
        m = re.search(r"^%s\(\) \{\n.*?^\}\n" % name, text, re.S | re.M)
        if not m:
            sys.exit(f"FAIL: {name}() not found in {SCRIPT}")
        out.append(m.group(0))
    return "\n".join(out)


def run(work, path_prefix=None):
    env = dict(os.environ)
    if path_prefix:
        env["PATH"] = path_prefix + os.pathsep + env["PATH"]
    prog = "set -euo pipefail\nwork=\"$1\"\n" + functions() + "\nredact_all\n"
    return subprocess.run(["bash", "-c", prog, "x", str(work)], env=env,
                          capture_output=True, text=True, timeout=30)


def main():
    # Not on Windows: there `bash` can be the WSL stub (as in
    # test_check_release_artifacts.py); Linux CI covers it.
    if os.name == "nt" or not shutil.which("bash"):
        print("SKIP: needs a POSIX bash")
        return 77
    failures = []
    with tempfile.TemporaryDirectory(prefix="yuzu_test_ktls_redact_") as d:
        work = pathlib.Path(d)
        (work / "logs").mkdir()
        log = work / "logs" / "raw.log"

        log.write_text(LOG)
        r = run(work)
        out = log.read_text()
        if r.returncode != 0:
            failures.append(f"redact_all exited {r.returncode}: {r.stderr}")
        for leak in (SECRET, "0x53,0x45", "U0VDUkVU"):
            if leak in out:
                failures.append(f"input bytes survived redaction: {leak!r}")
        for kept in ("AddressSanitizer: heap-use-after-free", "ktls_fuzz: runs=3",
                     "Base64: [redacted]", 'DE: "[redacted]"', "[input redacted]"):
            if kept not in out:
                failures.append(f"expected line missing after redaction: {kept!r}")
        if list((work / "logs").glob("*.tmp")):
            failures.append("a .tmp file was left behind")

        # fail closed: an awk that fails must not leave the original log
        stub = work / "stub"
        stub.mkdir()
        (stub / "awk").write_text("#!/bin/sh\nexit 1\n")
        (stub / "awk").chmod(0o755)
        log.write_text(LOG)
        run(work, str(stub))
        out = log.read_text() if log.exists() else ""
        if SECRET in out:
            failures.append("a failed redaction left the unredacted log")
        if log.exists() and "[log withheld: redaction failed]" not in out:
            failures.append("a failed redaction did not write the placeholder")

    text = SCRIPT.read_text()
    if "trap redact_all EXIT" not in text:
        failures.append("the script no longer redacts from an EXIT trap")
    wf = WORKFLOW.read_text()
    if not re.search(r"^\s*KTLS_FUZZ_REDACT_INPUTS: '1'\s*$", wf, re.M):
        failures.append("the workflow no longer sets KTLS_FUZZ_REDACT_INPUTS: '1' unconditionally")
    if "ktls-fuzz/crashes" in wf:
        failures.append("the workflow references the crashes directory (crash inputs must never be uploaded)")
    if "upload-artifact" in wf:
        failures.append("the workflow uploads an artifact (a public run publishes no logs or inputs)")
    if not re.search(r'if \[ "\$\{KTLS_FUZZ_REDACT_INPUTS:-0\}" != 1 \]; then\n\s*tail -n 40', text):
        failures.append("the script's log tail is no longer gated off when redaction is on")

    for f in failures:
        print("FAIL:", f)
    if not failures:
        print("ok: kTLS fuzz log redaction")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
