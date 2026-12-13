#!/usr/bin/env python3
"""Mutation suite for server/core/src/outbound_send_classify.hpp (PR 0.2 send classifier).

Modelled on outbound_close_guard_mutants.py. Each mutant is a text patch applied to a COPY of the
classify header in a fresh temporary directory, with copies of outbound_send_outcome.hpp (unpatched)
and tests/unit/server/test_outbound_send_outcome.cpp beside it in the same relative layout. The copy
is built standalone (Catch2Main, plain-HTTP httplib from the vcpkg tree) and run. The real files are
only ever read: their SHA-256 is checked before and after the run, and the script fails if one moved.

  * The unmodified copy (baseline) must pass every case.
  * A mutant is KILLED (run) when the build succeeds and at least one case fails.
  * The classify header carries static_asserts of its own (and the build of the test pins more). A
    mutant whose ONLY build errors are static_assert failures inside outbound_send_classify.hpp is
    KILLED (compile): the production header refuses it before any test runs. For each such mutant
    the suite then builds it a second time with the header's fixed-case static_asserts stripped, to
    say whether the unit test file alone would have killed it ("tests alone" in the note). That
    second build never changes the verdict; it tells you whether the test file leans on the header.
  * "expect" is what the author predicted ("run" or "compile"); a mutant killed the other way is
    still killed, and the note says so.
  * Any other build failure, and a patch whose anchor text is not found exactly once, is an ERROR.

Not a meson test: it builds about thirty binaries, so it is run by hand, one C++ build at a time,
at nice 19:
  flock /tmp/yuzu-build.lock nice -n 19 python3 <this file> --vcpkg DIR --report FILE

usage: outbound_send_classify_mutants.py [--vcpkg DIR] [--cxx CXX] [--only SUBSTR] [--keep]
                                         [--report FILE]
  --vcpkg  vcpkg installed triplet dir (default: <repo>/vcpkg_installed/x64-linux); needs
           include/catch2, include/httplib.h, lib/libCatch2.a, lib/manual-link/libCatch2Main.a
Exit 0 only when the baseline passes and every mutant is killed.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
HEADER_REL = Path("server/core/src/outbound_send_classify.hpp")
OUTCOME_REL = Path("server/core/src/outbound_send_outcome.hpp")
TEST_REL = Path("tests/unit/server/test_outbound_send_outcome.cpp")
TAG = "[outbound_send_outcome]"
STATIC_BLOCK_START = "// A few fixed cases (A-NS7b)"
STATIC_BLOCK_END = "} // namespace yuzu::server::outbound"

# ---- shared anchors: the nine steps of classify, exactly as in the header -------------------------
STEP1_HEAD = ("    if (!f.send_ok && !f.header_writer_fired && f.status == 0 && "
              "!f.upload_progress_fired &&\n"
              "        !f.reconnect_refused && pre_write_allow_listed(f.error))\n")
STEP3 = ("    if (two_xx && !f.request_body_empty && f.body_handed && !f.ack_sampled)\n"
         "        return R::FinalAckUnsampled;\n")
STEP4 = ("    if (two_xx && !f.request_body_empty && f.ack_sampled && !f.unacked_zero_at_final)\n"
         "        return R::FinalMidBody;\n")
STEP5_COND = "    if (two_xx && (f.body_not_identity || !complete)) {\n"
STEP5 = (STEP5_COND +
         "        if (f.body_not_identity)\n"
         "            return R::SuccessBodyEncoded;\n"
         "        if (cut)\n"
         "            return R::SuccessDeadline;\n"
         "        if (f.body_over_cap)\n"
         "            return R::SuccessOverCap;\n"
         "        if (f.body_truncated)\n"
         "            return R::SuccessTruncated;\n"
         "        return R::SuccessBodyReadFailed; "
         "// body_read_failed, or any other failure after the 2xx\n"
         "    }\n")
STEP5_PRIO = ("        if (cut)\n"
              "            return R::SuccessDeadline;\n"
              "        if (f.body_over_cap)\n"
              "            return R::SuccessOverCap;\n"
              "        if (f.body_truncated)\n"
              "            return R::SuccessTruncated;\n")
STEP6 = ("    if (f.reconnect_refused)\n"
         "        return R::ReconnectRefused;\n")
STEP7 = ("    if (!complete && cut)\n"
         "        return R::DeadlineExceeded;\n")
STEP8 = ("    if (!complete)\n"
         "        return pre_write_allow_listed(f.error) ? R::ErrorAfterHeaderWriter : "
         "R::ErrorNotAllowListed;\n")

COMPLETE_SENDOK = "    return f.send_ok && f.error == httplib::Error::Success &&\n"
COMPLETE_CLOSE_DELIM = "!(f.watchdog_cut && f.body_close_delimited) && f.status >= 100 &&"


def swap(a, b, token):
    """Exchange two anchored blocks (the placeholder keeps each anchor unique while it moves)."""
    return [(a, token), (b, a), (token, b)]


# name, origin, expect ("run" | "compile"), [(old, new), ...]
MUTANTS = [
    # ---- builder A's table (A-outcome-20261213.md), rows 1-13, adapted to c6aec872be
    ("01-step1-drop-send_ok", "A row 1", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace("!f.send_ok && ", "", 1))]),
    ("02-step1-drop-status0", "A row 2", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace("f.status == 0 && ", "", 1))]),
    ("03-step1-drop-writer", "A row 3", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace("!f.header_writer_fired && ", "", 1))]),
    ("04-step1-drop-reconnect-refused", "A row 4", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace("!f.reconnect_refused && ", "", 1))]),
    ("05-swap-steps-5-7", "A row 5", "run", swap(STEP5, STEP7, "@@SWAP57@@\n")),
    ("06-swap-deadline-truncated", "A row 6", "run", [
        (STEP5_PRIO,
         "        if (f.body_truncated)\n"
         "            return R::SuccessTruncated;\n"
         "        if (f.body_over_cap)\n"
         "            return R::SuccessOverCap;\n"
         "        if (cut)\n"
         "            return R::SuccessDeadline;\n")]),
    ("07-complete-drop-A-NB1", "A row 7", "compile", [
        (COMPLETE_CLOSE_DELIM, "f.status >= 100 &&")]),
    ("08-step5-drop-body_not_identity", "A row 8", "run", [
        (STEP5_COND, "    if (two_xx && !complete) {\n")]),
    ("09-step2-drop-error-Write", "A row 9", "run", [
        ("!f.upload_progress_fired && f.error != httplib::Error::Write ? R::FinalBeforeBody",
         "!f.upload_progress_fired ? R::FinalBeforeBody")]),
    ("10-delete-step3", "A row 10", "run", [(STEP3, "")]),
    ("11-delete-step4", "A row 11", "run", [(STEP4, "")]),
    ("12-swap-steps-7-8", "A row 12", "run", swap(STEP7, STEP8, "@@SWAP78@@\n")),
    ("13-move-step6-before-5", "A row 13", "run", [(STEP6, ""), (STEP5, STEP6 + STEP5)]),
    # ---- spec amendment A-S4 (response_complete fails closed on inconsistent facts)
    ("14-complete-drop-status", "A-S4", "compile", [
        ("f.status >= 100 && !f.body_over_cap &&", "!f.body_over_cap &&")]),
    ("15-complete-drop-over_cap", "A-S4", "compile", [
        ("f.status >= 100 && !f.body_over_cap &&", "f.status >= 100 &&")]),
    ("16-complete-drop-truncated", "A-S4", "run", [
        ("!f.body_truncated && !f.body_read_failed;", "!f.body_read_failed;")]),
    ("17-complete-drop-read_failed", "A-S4", "run", [
        ("!f.body_truncated && !f.body_read_failed;", "!f.body_truncated;")]),
    # ---- decisions of classify / response_complete the table does not mutate
    ("18-step1-drop-upload_progress", "unmutated (step 1)", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace("!f.upload_progress_fired &&\n        ", "", 1))]),
    ("19-step1-drop-allow-list", "unmutated (step 1)", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace(" && pre_write_allow_listed(f.error))", ")", 1))]),
    ("20-complete-drop-send_ok", "unmutated (complete)", "run", [
        (COMPLETE_SENDOK, "    return f.error == httplib::Error::Success &&\n")]),
    ("21-complete-drop-error-Success", "unmutated (complete)", "run", [
        (COMPLETE_SENDOK, "    return f.send_ok &&\n")]),
    # ---- spec amendment A-S4 rev 2 (a status below 100 is "no status": httplib's default is -1)
    ("22-complete-status-nonzero-only", "A-S4 rev 2", "run", [
        ("f.status >= 100 && !f.body_over_cap &&", "f.status != 0 && !f.body_over_cap &&")]),
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def patched_header(src, patches, name):
    for old, new in patches:
        n = src.count(old)
        if n != 1:
            raise ValueError(f"{name}: anchor found {n} times: {old[:70]!r}")
        src = src.replace(old, new)
    return src


def strip_static_asserts(src):
    """Remove the header's fixed-case static_asserts (the block before the closing namespace)."""
    if src.count(STATIC_BLOCK_START) != 1 or src.count(STATIC_BLOCK_END) != 1:
        raise ValueError("static_assert block markers not found exactly once")
    a = src.index(STATIC_BLOCK_START)
    b = src.index(STATIC_BLOCK_END)
    return src[:a] + src[b:]


ERROR_LINE = re.compile(r"^(?P<file>[^\s:]+):\d+:\d+: error: (?P<msg>.*)$")


def header_static_assert_only(stderr):
    """True when every compiler error is a static_assert failure located in the classify header."""
    errs = [ERROR_LINE.match(ln) for ln in stderr.splitlines() if ": error:" in ln]
    if not errs or any(m is None for m in errs):
        return False
    return all(Path(m["file"]).name == HEADER_REL.name and
               re.search(r"static[ _]assert", m["msg"]) for m in errs)


def build_and_run(work, name, header_text, files, args):
    d = work / name
    for rel, text in [(HEADER_REL, header_text)] + files:
        (d / rel.parent).mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text, encoding="utf-8")
    exe = d / "t"
    v = Path(args.vcpkg)
    cmd = ["nice", "-n", "19", args.cxx, "-std=c++23", "-O1", "-Wall", "-pthread",
           "-isystem", str(v / "include"),
           str(d / TEST_REL), "-o", str(exe),
           str(v / "lib" / "manual-link" / "libCatch2Main.a"), str(v / "lib" / "libCatch2.a")]
    b = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if b.returncode != 0:
        return "build_failed", [], b.stderr
    try:
        p = subprocess.run(["nice", "-n", "19", str(exe), TAG, "--reporter", "xml"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=600)
    except subprocess.TimeoutExpired:
        return "timeout", [], ""
    failing = []
    try:
        root = ET.fromstring(p.stdout)
        for tc in root.iter("TestCase"):
            res = tc.find("OverallResult")
            if res is not None and res.get("success") != "true":
                failing.append(tc.get("name"))
    except ET.ParseError:
        return ("crashed" if p.returncode != 0 else "unparsed"), [], p.stderr[-800:]
    return ("pass" if p.returncode == 0 and not failing else "fail"), failing, ""


def short(names):
    """The case-name prefix up to the first space (T4c/d, EF-200-fit, A-S4, ...), for the table."""
    return "; ".join(n.removeprefix("outcome: ") for n in names)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vcpkg", default=str(REPO / "vcpkg_installed" / "x64-linux"))
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory")
    ap.add_argument("--report", help="also write the markdown table here")
    args = ap.parse_args()

    paths = [REPO / HEADER_REL, REPO / OUTCOME_REL, REPO / TEST_REL]
    before = [sha256(p) for p in paths]
    header = paths[0].read_text(encoding="utf-8")
    others = [(OUTCOME_REL, paths[1].read_text(encoding="utf-8")),
              (TEST_REL, paths[2].read_text(encoding="utf-8"))]
    work = Path(tempfile.mkdtemp(prefix="yuzu_test_send_classify_mutants_"))
    lines = ["| Mutant | Origin | Expect | Result | Killing cases / note | Time (s) |",
             "|---|---|---|---|---|---|"]
    ok = True
    try:
        t0 = time.monotonic()
        st, failing, err = build_and_run(work, "baseline", header, others, args)
        base_ok = st == "pass"
        ok = base_ok
        lines.append(f"| (none) | baseline | pass | {'all pass' if base_ok else st.upper()} | "
                     f"{short(failing) or ' '.join(err.split())[-300:] or '-'} | "
                     f"{time.monotonic() - t0:.0f} |")
        print(lines[-1], flush=True)
        for name, origin, expect, patches in MUTANTS:
            if args.only and args.only not in name:
                continue
            t0 = time.monotonic()
            try:
                text = patched_header(header, patches, name)
            except ValueError as e:
                ok = False
                lines.append(f"| {name} | {origin} | {expect} | **ERROR** | {e} | 0 |")
                print(lines[-1], flush=True)
                continue
            st, failing, err = build_and_run(work, name, text, others, args)
            killed = False
            if st == "build_failed" and header_static_assert_only(err):
                killed = True
                verdict = "killed (compile)"
                st2, failing2, err2 = build_and_run(work, name + "_tests_alone",
                                                    strip_static_asserts(text), others, args)
                if st2 == "fail" or st2 == "crashed" or st2 == "timeout":
                    note = "header static_assert refused it; tests alone: " + (short(failing2) or st2)
                elif st2 == "pass":
                    note = "header static_assert refused it; tests alone: **SURVIVE**"
                else:
                    note = "header static_assert refused it; tests alone: build " + st2
                if expect != "compile":
                    note += " [expected run]"
            elif st == "build_failed":
                ok = False
                verdict = "**ERROR**"
                note = "BUILD FAILED (not a static_assert kill): " + " ".join(err.split())[-300:]
            elif st in ("fail", "crashed", "timeout") and (bool(failing) or st != "fail"):
                killed = True
                if st == "timeout":
                    verdict = "killed (TIMEOUT)"
                    note = "the run did not end in 600 s: a hang counts as a kill, but look at it"
                else:
                    verdict = "killed (run)"
                    note = short(failing) or st
                if expect != "run":
                    note += " [expected compile]"
            else:
                verdict = "**SURVIVED**"
                note = st
            ok = ok and killed
            lines.append(f"| {name} | {origin} | {expect} | {verdict} | {note} | "
                         f"{time.monotonic() - t0:.0f} |")
            print(lines[-1], flush=True)
    finally:
        after = [sha256(p) for p in paths]
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    if after != before:
        print("FATAL: a real file changed during the run", file=sys.stderr)
        sys.exit(2)
    txt = "\n".join(lines) + "\n\n" + ("ALL MUTANTS KILLED, baseline passes" if ok else "**NOT OK**") + "\n"
    print(txt)
    if args.keep:
        print("kept", work)
    if args.report:
        Path(args.report).write_text(
            f"# send classifier mutation run {time.strftime('%Y-%m-%dT%H:%M:%S')}\n\n"
            "sha256 " + ", ".join(f"{p.name} {h}" for p, h in zip(paths, before)) + "\n\n" + txt,
            encoding="utf-8")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    os.umask(0o077)
    main()
