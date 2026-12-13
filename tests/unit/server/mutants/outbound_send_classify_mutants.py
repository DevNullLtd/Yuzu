#!/usr/bin/env python3
"""Mutation suite for server/core/src/outbound_send_classify.hpp (outbound transport send classifier).

Modelled on outbound_close_guard_mutants.py. Each mutant is a text patch applied to a COPY of the
classify header in a fresh temporary directory, with copies of outbound_send_outcome.hpp (unpatched)
and tests/unit/server/test_outbound_send_outcome.cpp beside it in the same relative layout. The copy
is built standalone (Catch2Main, plain-HTTP httplib from the vcpkg tree) and run. The real files are
only ever read: their SHA-256 is checked before and after the run, and the script fails if one moved.

  * The unmodified copy (baseline) must pass every case, and must run at least one. Its test-case
    count is recorded; every mutant run must report the same count, or it is an ERROR. If the
    baseline fails, no mutant is run.
  * A mutant is KILLED (run) when the build succeeds, the run ends normally with the baseline's
    case count, and at least one case fails. A timeout, a crash, unparsable output or a different
    case count is an ERROR, never a kill (these mutants are loop-free, so none can hang or crash).
  * The classify header carries static_asserts of its own. A
    mutant whose ONLY build errors are static_assert failures inside outbound_send_classify.hpp is
    KILLED (compile): the production header refuses it before any test runs. For each such mutant
    the suite then builds it a second time with the header's fixed-case static_asserts stripped, to
    say whether the unit test file alone would have killed it ("tests alone" in the note). That
    second build never changes the verdict; it tells you whether the test file leans on the header.
  * "expect" is what the author predicted ("run" or "compile"); a mutant killed the other way is
    still killed, and the note says so.
  * Any other build failure (the g++ step times out after 900 s), and a patch whose anchor text is
    not found exactly once, is an ERROR.
  * Compilers run with LC_ALL=C and no colour; "|" in a table cell is escaped; the report records the
    git commit.

Not a meson test: it builds about thirty-two binaries (the baseline, one per mutant, and a
tests-alone rebuild for each mutant the header's static_asserts refuse), so it is run by hand, one
C++ build at a time, at nice 19:
  nice -n 19 python3 <this file> --vcpkg DIR --report FILE

usage: outbound_send_classify_mutants.py [--vcpkg DIR] [--cxx CXX] [--only SUBSTR] [--keep]
                                         [--report FILE]
  --vcpkg  vcpkg installed triplet dir (default: <repo>/vcpkg_installed/x64-linux); needs
           include/catch2, include/httplib.h, lib/libCatch2.a, lib/manual-link/libCatch2Main.a
  --only   run only the mutants whose name contains SUBSTR. No match exits 2 before building; a
           filtered run prints "PARTIAL RUN", never "ALL MUTANTS KILLED".
  --report refused (exit 2) when it is one of the hashed inputs, this script, or under server/.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import hashlib
import os
import re
import shutil
import signal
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
              "        !f.reconnect_refused && !f.body_handed && !f.ack_sampled && "
              "pre_write_allow_listed(f.error))\n")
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
COMPLETE_CLOSE_DELIM = "!(f.watchdog_cut && f.body_close_delimited) && f.status >= 200 &&"


def swap(a, b, token):
    """Exchange two anchored blocks (the placeholder keeps each anchor unique while it moves)."""
    return [(a, token), (b, a), (token, b)]


# name, origin, expect ("run" | "compile"), [(old, new), ...]
MUTANTS = [
    # ---- the classifier's 13-row decision table, rows 1-13, adapted to c6aec872be.
    # Origin labels: "A row N" is row N of that 13-row decision table; "A-S4" and the other "A-..."
    # labels are the interface-spec amendments cited in outbound_send_classify.hpp's header comment.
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
        (COMPLETE_CLOSE_DELIM, "f.status >= 200 &&")]),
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
        ("f.status >= 200 && !f.body_over_cap &&", "!f.body_over_cap &&")]),
    ("15-complete-drop-over_cap", "A-S4", "compile", [
        ("f.status >= 200 && !f.body_over_cap &&", "f.status >= 200 &&")]),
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
        ("f.status >= 200 && !f.body_over_cap &&", "f.status != 0 && !f.body_over_cap &&")]),
    # ---- spec amendment A-S4 rev 3 (a final 1xx is never complete: status >= 200)
    ("23-complete-status-above-200", "A-S4 rev 3", "compile", [
        ("f.status >= 200 && !f.body_over_cap &&", "f.status > 200 && !f.body_over_cap &&")]),
    ("24-complete-status-1xx-ok", "A-S4 rev 3", "run", [
        ("f.status >= 200 && !f.body_over_cap &&", "f.status >= 100 && !f.body_over_cap &&")]),
    ("25-complete-status-from-199", "A-S4 rev 3", "run", [
        ("f.status >= 200 && !f.body_over_cap &&", "f.status >= 199 && !f.body_over_cap &&")]),
    # ---- spec amendment A-S5 (step 1 also needs no handed body and no ack sample)
    ("26-step1-drop-body_handed", "A-S5", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace("!f.body_handed && ", "", 1))]),
    ("27-step1-drop-ack_sampled", "A-S5", "run", [
        (STEP1_HEAD, STEP1_HEAD.replace("!f.ack_sampled && ", "", 1))]),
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

# English, uncoloured compiler output: ERROR_LINE and the static_assert test below parse it.
CHILD_ENV = {**os.environ, "LC_ALL": "C", "LANG": "C", "GCC_COLORS": "", "NO_COLOR": "1"}
BUILD_TIMEOUT = 900
RUN_TIMEOUT = 600


def header_static_assert_only(stderr):
    """True when every compiler error is a static_assert failure located in the classify header."""
    errs = [ERROR_LINE.match(ln) for ln in stderr.splitlines() if ": error:" in ln]
    if not errs or any(m is None for m in errs):
        return False
    return all(Path(m["file"]).name == HEADER_REL.name and
               re.search(r"static[ _]assert", m["msg"]) for m in errs)


def kill_group(p):
    """SIGKILL the child's process group; the group may already be gone."""
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_child(cmd, timeout):
    """Run cmd in its own process group. On timeout, and on any exception (Ctrl-C included), kill
    and reap the whole group. None means timed out."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         encoding="utf-8", errors="replace", env=CHILD_ENV,
                         start_new_session=True)
    try:
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            kill_group(p)
            p.communicate()
            return None
    except BaseException:
        # Ctrl-C or any other abort: the child sits in its own session, so the terminal's SIGINT
        # does not reach it. Kill the group and reap it before the exception goes on.
        kill_group(p)
        p.wait()
        raise
    return p.returncode, out, err


def build_and_run(work, name, header_text, files, args):
    """Build and run one copy. Returns (status, failing case names, note, number of test cases run).
    status: pass | fail | build_failed | build_timeout | timeout | crashed | unparsed."""
    d = work / name
    for rel, text in [(HEADER_REL, header_text)] + files:
        (d / rel.parent).mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text, encoding="utf-8")
    exe = d / "t"
    v = Path(args.vcpkg)
    cmd = ["nice", "-n", "19", args.cxx, "-std=c++23", "-O1", "-Wall", "-pthread",
           "-fdiagnostics-color=never",
           "-isystem", str(v / "include"),
           str(d / TEST_REL), "-o", str(exe),
           str(v / "lib" / "manual-link" / "libCatch2Main.a"), str(v / "lib" / "libCatch2.a")]
    b = run_child(cmd, BUILD_TIMEOUT)
    if b is None:
        return "build_timeout", [], f"compile did not end in {BUILD_TIMEOUT} s", 0
    if b[0] != 0:
        return "build_failed", [], b[2], 0
    r = run_child(["nice", "-n", "19", str(exe), TAG, "--reporter", "xml"], RUN_TIMEOUT)
    if r is None:
        return "timeout", [], f"the run did not end in {RUN_TIMEOUT} s", 0
    rc, out, err = r
    failing = []
    n = 0
    try:
        root = ET.fromstring(out)
        for tc in root.iter("TestCase"):
            n += 1
            res = tc.find("OverallResult")
            if res is None or res.get("success") != "true":
                failing.append(tc.get("name"))
    except ET.ParseError:
        return ("crashed" if rc != 0 else "unparsed"), [], f"exit code {rc}; " + err[-800:], 0
    return ("pass" if rc == 0 and not failing else "fail"), failing, f"exit code {rc}", n


def short(names):
    """The failing case names, minus the "outcome: " prefix, joined for the table."""
    return "; ".join(n.removeprefix("outcome: ") for n in names)


def judge(st, failing, note, n, base_n):
    """Score one finished run against the baseline: ("killed" | "survived" | "error", text).
    Only a normal run (exit with parsed results, same case count as the baseline) can kill or survive.
    A timeout, a crash, unparsable output or a different case count is an ERROR, never a kill."""
    if st in ("pass", "fail"):
        if n != base_n:
            return "error", f"ran {n} test cases, the baseline ran {base_n}"
        if st == "fail":
            if not failing:
                return "error", f"non-zero exit with no failing case ({note})"
            return "killed", short(failing)
        return "survived", "pass"
    return "error", f"{st}: " + " ".join(note.split())[-300:]


def cell(s):
    return str(s).replace("|", "\\|")


def row(*cells):
    return "| " + " | ".join(cell(c) for c in cells) + " |"


def git_state(paths):
    """HEAD commit and whether any of paths differs from it (for the report)."""
    try:
        head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
        st = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no",
                             "--"] + [str(p) for p in paths],
                            capture_output=True, text=True, check=True).stdout.strip()
        return head + (" (dirty: " + " ".join(ln.strip() for ln in st.splitlines()) + ")"
                       if st else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vcpkg", default=str(REPO / "vcpkg_installed" / "x64-linux"))
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory")
    ap.add_argument("--report", help="also write the markdown table here")
    args = ap.parse_args()

    paths = [REPO / HEADER_REL, REPO / OUTCOME_REL, REPO / TEST_REL]
    selected = [m for m in MUTANTS if not args.only or args.only in m[0]]
    if not selected:
        print(f"error: --only {args.only!r} matches no mutant", file=sys.stderr)
        sys.exit(2)
    if args.report:
        rp = Path(args.report).resolve()
        if rp in [p.resolve() for p in paths + [Path(__file__)]] or (REPO / "server").resolve() in rp.parents:
            print(f"error: --report {args.report} is one of the inputs or under server/", file=sys.stderr)
            sys.exit(2)
    partial = len(selected) < len(MUTANTS)

    before = [sha256(p) for p in paths]
    commit = git_state(paths + [Path(__file__)])
    header = paths[0].read_text(encoding="utf-8")
    others = [(OUTCOME_REL, paths[1].read_text(encoding="utf-8")),
              (TEST_REL, paths[2].read_text(encoding="utf-8"))]
    work = Path(tempfile.mkdtemp(prefix="yuzu_test_send_classify_mutants_"))
    lines = ["| Mutant | Origin | Expect | Result | Killing cases / note | Time (s) |",
             "|---|---|---|---|---|---|"]
    ok = True
    base_ok = False
    base_n = 0
    try:
        t0 = time.monotonic()
        st, failing, note, base_n = build_and_run(work, "baseline", header, others, args)
        base_ok = st == "pass" and base_n >= 1
        ok = base_ok
        if base_ok:
            base_note = f"all pass ({base_n} test cases)"
        elif st == "pass":
            base_note = "no test case ran"
        else:
            base_note = short(failing) or " ".join(note.split())[-300:] or "-"
        lines.append(row("(none)", "baseline", "pass", "all pass" if base_ok else st.upper(),
                         base_note, f"{time.monotonic() - t0:.0f}"))
        print(lines[-1], flush=True)
        for name, origin, expect, patches in (selected if base_ok else []):
            t0 = time.monotonic()
            try:
                text = patched_header(header, patches, name)
            except ValueError as e:
                ok = False
                lines.append(row(name, origin, expect, "**ERROR**", e, 0))
                print(lines[-1], flush=True)
                continue
            st, failing, note, n = build_and_run(work, name, text, others, args)
            killed = False
            if st == "build_failed" and header_static_assert_only(note):
                try:
                    stripped = strip_static_asserts(text)
                except ValueError as e:
                    verdict = "**ERROR**"
                    note = f"header static_assert refused it, but the tests-alone build failed: {e}"
                else:
                    killed = True
                    verdict = "killed (compile)"
                    st2, failing2, note2, n2 = build_and_run(work, name + "_tests_alone", stripped,
                                                             others, args)
                    kind2, text2 = judge(st2, failing2, note2, n2, base_n)
                    if kind2 == "killed":
                        note = "header static_assert refused it; tests alone: " + text2
                    elif kind2 == "survived":
                        note = "header static_assert refused it; tests alone: **SURVIVE**"
                    else:
                        note = "header static_assert refused it; tests alone: not judged, " + text2
                    if expect != "compile":
                        note += " [expected run]"
            elif st == "build_failed":
                verdict = "**ERROR**"
                note = "BUILD FAILED (not a static_assert kill): " + " ".join(note.split())[-300:]
            else:
                kind, note = judge(st, failing, note, n, base_n)
                if kind == "killed":
                    killed = True
                    verdict = "killed (run)"
                    if expect != "run":
                        note += " [expected compile]"
                elif kind == "survived":
                    verdict = "**SURVIVED**"
                else:
                    verdict = "**ERROR**"
            ok = ok and killed
            lines.append(row(name, origin, expect, verdict, note, f"{time.monotonic() - t0:.0f}"))
            print(lines[-1], flush=True)
    finally:
        after = [sha256(p) for p in paths]
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    if after != before:
        print("FATAL: a real file changed during the run", file=sys.stderr)
        sys.exit(2)
    if not base_ok:
        headline = "**NOT OK**: the baseline did not pass; no mutant was run"
    elif partial:
        headline = (f"PARTIAL RUN (--only {args.only}): {len(selected)} of {len(MUTANTS)} mutants run, "
                    + ("all killed" if ok else "**NOT OK**") + "; not a full result")
    else:
        headline = f"ALL MUTANTS KILLED, baseline passes ({base_n} test cases)" if ok else "**NOT OK**"
    txt = "\n".join(lines) + "\n\n" + headline + "\n"
    print(txt)
    if args.keep:
        print("kept", work)
    if args.report:
        Path(args.report).write_text(
            f"# send classifier mutation run {time.strftime('%Y-%m-%dT%H:%M:%S')}\n\n"
            f"commit {commit}\n\n"
            "sha256 " + ", ".join(f"{p.name} {h}" for p, h in zip(paths, before)) + "\n\n" + txt,
            encoding="utf-8")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    os.umask(0o077)
    main()
