#!/usr/bin/env python3
"""Mutation suite for server/core/src/outbound_close_guard.hpp (the outbound transport close guard,
spike rule S13).

Adapted from the pre-merge spike's S13 mutation suite. Each mutant is a text patch applied to a
COPY of the header in a fresh temporary directory, with a copy of
tests/unit/server/test_outbound_close_guard.cpp beside it in the same relative layout. The copy is
built standalone (Catch2Main, plain-HTTP httplib from the vcpkg tree) and run. The real header is
only ever read: its SHA-256 is checked before and after the run, and the script fails if it moved.

  * The unmodified copy (baseline) must pass every case.
  * A "run" mutant is KILLED when the build succeeds and at least one case fails.
  * A "compile" mutant (it changes the API the test pins with STATIC_REQUIRE) is KILLED when the
    build fails; any other build failure of a "run" mutant is an ERROR, not a kill.
  * A "tsan" mutant (a missing lock) is built with -fsanitize=thread and run on the A-G2 cases
    only; it is KILLED when ThreadSanitizer reports a race. A TSan baseline row is run first.
  * A patch whose anchor text is not found exactly once is an ERROR (the header drifted).

Not a meson test: it builds about 40 binaries (roughly a minute each), so it is run by hand, one C++
build at a time, at nice 19.

usage: outbound_close_guard_mutants.py [--vcpkg DIR] [--cxx CXX] [--only SUBSTR] [--keep]
                                       [--report FILE]
  --vcpkg  vcpkg installed triplet dir (default: <repo>/vcpkg_installed/x64-linux); needs
           include/catch2, include/httplib.h, lib/libCatch2.a, lib/manual-link/libCatch2Main.a
Exit 0 only when the baseline passes and every mutant is killed. `--only` that matches no mutant
exits 2 with a message (nothing is built, nothing reported as killed).
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
HEADER_REL = Path("server/core/src/outbound_close_guard.hpp")
TEST_REL = Path("tests/unit/server/test_outbound_close_guard.cpp")
TAG = "[outbound_close_guard]"

# ---- shared anchors ---------------------------------------------------------------------------
LOOP = """        for (;;) {
            const UnackedReading u = read_unacked_payload(fd_);
            ++d.wait_polls;
            if (u.settled && u.value == 0)
                break;"""
LOOP_TRACK = """        long rv_first = -2, rv_last = -2;
        for (;;) {
            const UnackedReading u = read_unacked_payload(fd_);
            ++d.wait_polls;
            if (rv_first == -2)
                rv_first = u.value;
            %s
            rv_last = u.value;
            if (u.settled && u.value == 0)
                break;"""
TIMEOUT_BREAK = """            if (Clock::now() >= deadline_)
                break;
            waited = true;"""
TIMEOUT_FLAG = """            if (Clock::now() >= deadline_) {
                timed_out = true;
                break;
            }
            waited = true;"""
WAITED = "        bool waited = false;\n"
WAITED_FLAG = "        bool waited = false;\n        bool timed_out = false;\n"
UNACKED_OK = "        const bool unacked_ok = d.at_mark.settled && d.at_mark.value == 0;\n"

# name, origin, expect ("run" | "compile"), [(old, new), ...]
MUTANTS = [
    # ---- the spike's builder five (its S13_MUTANT_* compile-time defines), as text patches
    ("uncond-fin", "spike S13_MUTANT_UNCONDITIONAL_FIN", "run", [
        ("        const long v = static_cast<long>(q) - fin_outstanding(s1);",
         "        const long v = std::max(0L, static_cast<long>(q) - 1);")]),
    ("nonraii", "spike S13_MUTANT_NONRAII", "run", [
        ("    ~CloseGuard() { release_impl(); }",
         "    ~CloseGuard() {\n        if (fd_ >= 0)\n            ::close(fd_);\n        fd_ = -1;\n    }")]),
    ("redecide", "spike S13_MUTANT_REDECIDE", "run", [
        ("                record_.at_release = read_unacked_payload(fd_); // J.7: recorded only\n",
         "                record_.at_release = read_unacked_payload(fd_); // J.7: recorded only\n"
         "                if (marked_ && !decision_.clean() && record_.at_release.settled &&\n"
         "                    record_.at_release.value == 0)\n"
         "                    decision_.reason = CleanReason::CleanImmediate;\n")]),
    ("timeout-clean", "spike S13_MUTANT_TIMEOUT_CLEAN", "run", [
        (WAITED, WAITED_FLAG),
        (TIMEOUT_BREAK, TIMEOUT_FLAG),
        (UNACKED_OK,
         "        bool unacked_ok = d.at_mark.settled && d.at_mark.value == 0;\n"
         "        if (timed_out)\n            unacked_ok = true;\n")]),
    ("skip-recvq", "spike S13_MUTANT_SKIP_RECVQ", "run", [
        ("        const bool recvq_ok = d.recvq_at_mark >= 0 && d.recvq_at_mark <= kRecvDrainCap;",
         "        const bool recvq_ok = true;")]),
    # ---- the spike's review-3 six
    ("rv-adopt-no-linger", "spike review 3", "run", [
        ("        if (replacing)\n            close_guard_detail::set_linger_abort(fd_);\n",
         "        (void)replacing;\n")]),
    ("rv-rearm-on-progress", "spike review 3", "run", [
        (LOOP, LOOP_TRACK % "if (rv_last != -2 && u.settled && u.value < rv_last)\n"
                            "                deadline_ = Clock::now() + d.budget;")]),
    ("rv-wait-10x", "spike review 3", "run", [
        (TIMEOUT_BREAK, TIMEOUT_BREAK.replace("deadline_)", "deadline_ + 9 * d.budget)"))]),
    ("rv-progress-clean", "spike review 3", "run", [
        (WAITED, WAITED_FLAG),
        (LOOP, LOOP_TRACK % ""),
        (TIMEOUT_BREAK, TIMEOUT_FLAG),
        (UNACKED_OK,
         "        bool unacked_ok = d.at_mark.settled && d.at_mark.value == 0;\n"
         "        if (timed_out && rv_last >= 0 && rv_last < rv_first)\n"
         "            unacked_ok = true;\n")]),
    ("rv-drain-redecide", "spike review 3", "run", [
        ("                if (decision_.clean()) {\n                    drain();\n                } else {",
         "                if (decision_.clean()) {\n                    drain();\n"
         "                    if (record_.drain_end != DrainEnd::PeerClosed) {\n"
         "                        close_guard_detail::set_linger_abort(fd_);\n"
         "                        record_.abortive = true;\n"
         "                    }\n                } else {")]),
    ("rv-drain-fresh", "spike review 3", "run", [
        ("        const auto dl = deadline_; // J.2-A1: the one deadline mark_clean armed",
         "        const auto dl = t0 + decision_.budget;")]),
    # ---- transport PR: behaviour 1 (starts not-CLEAN)
    ("starts-clean", "transport B1", "run", [
        ("    CleanReason reason = CleanReason::NotMarked;",
         "    CleanReason reason = CleanReason::CleanImmediate;")]),
    # ---- transport PR: behaviour 2 (latch)
    ("no-latch", "transport B2 (review 3 S2)", "run", [
        ("        if (marked_ || released_)\n            return decision_;\n        marked_ = true;",
         "        marked_ = true;")]),
    ("latch-rearm", "transport B2 (review 3 S2)", "run", [
        ("        if (marked_ || released_)\n            return decision_;\n",
         "        if (marked_ || released_) {\n"
         "            const auto now = std::chrono::steady_clock::now();\n"
         "            deadline_ = now + bounded_drain(p.d_drain, now, p.hard_end);\n"
         "            return decision_;\n        }\n")]),
    # ---- transport PR: behaviour 3 (bounds, RST_AFTER_CLEAN)
    ("no-floor", "transport B3", "run", [
        ("    return std::clamp(requested, kDrainFloor, kDrainCeiling);",
         "    return std::min(requested, kDrainCeiling);")]),
    ("no-ceiling", "transport B3", "run", [
        ("    return std::clamp(requested, kDrainFloor, kDrainCeiling);",
         "    return std::max(requested, kDrainFloor);")]),
    ("no-hard-end", "transport R-a 4", "run", [
        ("    return std::max(std::chrono::milliseconds{0}, std::min(clamp_drain(requested), left));",
         "    (void)left;\n    return clamp_drain(requested);")]),
    ("negative-budget", "transport R-a 4", "run", [
        ("    return std::max(std::chrono::milliseconds{0}, std::min(clamp_drain(requested), left));",
         "    return std::min(clamp_drain(requested), left);")]),
    ("rst-not-annotated", "transport B3 (review 3 N1)", "run", [
        ("                if (n < 0 && (errno == ECONNRESET || errno == EPIPE))\n                    rst = true;\n",
         ""),
        ("                end = (rst || close_guard_detail::pending_reset(fd_)) ? DrainEnd::RstObserved\n"
         "                                                                      : DrainEnd::PeerClosed;",
         "                end = DrainEnd::PeerClosed;")]),
    ("rst-redecides", "transport B3 (review 3 N1)", "run", [
        ("        if (end == DrainEnd::RstObserved)\n"
         "            record_.annotation = ReleaseAnnotation::RstAfterClean; // the decision stays CLEAN",
         "        if (end == DrainEnd::RstObserved) {\n"
         "            record_.annotation = ReleaseAnnotation::RstAfterClean;\n"
         "            decision_.reason = CleanReason::AbortUnsettled;\n"
         "            record_.decision = decision_;\n"
         "            record_.abortive = true;\n        }")]),
    # ---- transport PR: behaviour 4 (J.5 order)
    ("lib-close-after-dup", "transport B4 (J.5)", "run", [
        ("        record_.library_close_called = true;\n        close_library();\n        release_impl();",
         "        record_.library_close_called = true;\n        release_impl();\n        close_library();")]),
    ("lib-close-skipped", "transport B4 (J.5)", "run", [
        ("        record_.library_close_called = true;\n        close_library();\n        release_impl();",
         "        record_.library_close_called = true;\n        (void)close_library;\n        release_impl();")]),
    # ---- transport PR: behaviour 5 (no access to the outcome)
    ("outcome-access", "transport B5", "run", [
        ("\nclass CloseGuard {\n",
         "\nstruct SendFacts;\ninline void observe_outcome(const SendFacts*) noexcept {}\n\nclass CloseGuard {\n")]),
    ("mark-clean-overload", "transport B5", "compile", [
        ("    /// J.2 / J.2-A1, success path only.",
         "    CleanDecision mark_clean(const DrainParams& p, int& status) noexcept {\n"
         "        status = 0;\n        return mark_clean(p);\n    }\n"
         "    /// J.2 / J.2-A1, success path only.")]),
    # ---- R-a additions: reserved descriptor, fail-closed adopt
    ("no-reservation", "transport R-a 1", "run", [
        ('        : record_(record), fd_(::open("/dev/null", O_RDONLY | O_CLOEXEC)) {',
         "        : record_(record), fd_(-1) {")]),
    ("adopt-fail-open", "transport R-a 1", "run", [
        ("            record_.adopt_failed = true;\n            refuse(library_socket);\n",
         "            record_.adopt_failed = true;\n")]),
    ("adopt-fail-judged", "transport R-a 1", "run", [
        ("        if (adopt_failed_ || resend_refused_) {\n            d.reason = CleanReason::AbortAdoptFailed;\n"
         "            return latch(d);\n        }\n", "")]),
    # ---- review R-c-0.2a: sticky adopt failure (S2), refusal and CLOEXEC (S3, S8), counts (N4)
    ("adopt-after-fail-ok", "R-c-0.2a S2 (spec A-S2)", "run", [
        ("        if (adopt_failed_ || resend_refused_) {\n            refuse(library_socket);\n            return false;\n        }\n",
         "        if (resend_refused_) {\n            refuse(library_socket);\n            return false;\n        }\n")]),
    ("dup-inheritable", "R-c-0.2a S8", "run", [
        ("                rc = ::dup3(library_socket, fd_, O_CLOEXEC);",
         "                rc = ::dup3(library_socket, fd_, 0);")]),
    ("refusal-inheritable", "R-c-0.2a S8", "run", [
        ("        rc = ::dup3(refusal_socket, library_socket, O_CLOEXEC);",
         "        rc = ::dup3(refusal_socket, library_socket, 0);")]),
    ("replaced-counted-early", "R-c-0.2a N4", "run", [
        ("        if (replacing)\n            close_guard_detail::set_linger_abort(fd_);\n",
         "        if (replacing) {\n            close_guard_detail::set_linger_abort(fd_);\n"
         "            ++record_.replaced_abortive;\n        }\n"),
        ("        if (replacing)\n            ++record_.replaced_abortive;\n", "")]),
    # ---- review R-c-0.2a S5: decisions the spec names that had no mutant
    ("send-failed-unchecked", "R-c-0.2a S5 (J.2)", "run", [
        ("        if (!p.send_ok) {\n            d.reason = CleanReason::AbortSendFailed;\n"
         "            return latch(d);\n        }\n", "")]),
    ("body-not-handed-unchecked", "R-c-0.2a S5 (J.2)", "run", [
        ("        if (!p.body_handed) {\n            d.reason = CleanReason::AbortBodyNotHanded;\n"
         "            return latch(d);\n        }\n", "")]),
    # "unsettled-clean" (unacked_ok = value <= 0) was removed with A-G1: its only killer was the
    # never-adopted unreserved child, which now stops at ABORT_NOT_ADOPTED before any reading. For an
    # adopted socket an unsettled reading comes with a failing SIOCINQ (recvq_ok false), which gives
    # the same ABORT_UNSETTLED, so the mutant is equivalent on inputs a test can reach.
    ("unsettled-reads-zero", "R-c-0.2a S5 (J.3)", "run", [
        ("    u.value = -1;\n    u.settled = false;\n    return u;",
         "    u.value = 0;\n    u.settled = true;\n    return u;")]),
    ("recvq-failure-reads-zero", "R-c-0.2a S5 (J.3)", "run", [
        ("    return ::ioctl(fd, SIOCINQ, &v) == 0 ? v : -1;",
         "    return ::ioctl(fd, SIOCINQ, &v) == 0 ? v : 0;")]),
    ("mark-after-release", "R-c-0.2a S5 (B2)", "run", [
        ("        if (marked_ || released_)\n            return decision_;\n        marked_ = true;",
         "        if (marked_)\n            return decision_;\n        marked_ = true;")]),
    # ---- the maintainer's rulings A-G1..A-G3 (spec amendments, 2026-12-13)
    ("not-adopted-clean", "A-G1", "run", [
        ("        if (!adopted_) {\n            // A-G1: nothing was adopted (the library's socket never reached `adopt`), so no reading\n"
         "            // of ours describes the connection. A release reason like the others, never a CLEAN.\n"
         "            d.reason = CleanReason::AbortNotAdopted;\n            return latch(d);\n        }\n", "")]),
    # A-G3: the refusal socket is made in the constructor and a failure there is reported (the
    # shutdown fallback A-G3 removed came back as a last resort in A-G7, below).
    ("construction-failure-ignored", "A-G3", "run", [
        ("            if (refusal_fd_ < 0) { // not ready: hold nothing (A-G3)\n                ::close(fd_);\n"
         "                fd_ = -1;\n            }\n", "")]),
    ("refusal-needs-new-fd", "A-G3", "run", [
        ("    if (refusal_socket < 0)\n        return {};\n",
         "    refusal_socket = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0); // a new descriptor each time\n"
         "    if (refusal_socket < 0)\n        return {};\n")]),
    # A-G7: the refusal's last resort. A failed dup3 falls back to shutdown(library, SHUT_RDWR) and
    # is recorded (flag and errno).
    ("refusal-fallback-removed", "A-G7", "run", [
        ("    (void)::shutdown(library_socket, SHUT_RDWR);\n", "")]),
    ("refusal-fallback-wrong-how", "A-G7", "run", [
        ("    (void)::shutdown(library_socket, SHUT_RDWR);\n",
         "    (void)::shutdown(library_socket, SHUT_RD);\n")]),
    ("refusal-flag-not-set", "A-G7", "run", [
        ("            record_.refusal_failed = true;\n", "")]),
    ("refusal-errno-not-recorded", "A-G7", "run", [
        ("            record_.refusal_errno = r.error();\n", "")]),
    ("refusal-flag-always", "A-G7", "run", [
        ("        if (!r) { // dup3 failed, the shutdown fallback ran (A-G7)\n",
         "        if (true) {\n"),
        ("            record_.refusal_errno = r.error();\n",
         "            record_.refusal_errno = r ? 0 : r.error();\n")]),
    ("refusal-failed-on-unready", "A-G7", "run", [
        ("    if (refusal_socket < 0)\n        return {};\n",
         "    if (refusal_socket < 0)\n        return std::unexpected(EBADF);\n")]),
    ("refusal-dup3-unchecked", "A-G7", "run", [
        ("    if (rc >= 0)\n        return {};\n", "    if (true)\n        return {};\n")]),
    ("cut-no-adopt-check", "A-G2", "run", [
        ("        if (!adopted_ || fd_ < 0)\n            return false;\n        (void)::shutdown(fd_, SHUT_RDWR);",
         "        if (fd_ < 0)\n            return false;\n        (void)::shutdown(fd_, SHUT_RDWR);")]),
    ("cut-after-close", "A-G2", "run", [
        ("        if (!adopted_ || fd_ < 0)\n            return false;\n        (void)::shutdown(fd_, SHUT_RDWR);",
         "        if (!adopted_)\n            return false;\n        (void)::shutdown(fd_, SHUT_RDWR);")]),
    # ---- review of #10328: A-G4 (resend refusal), A-G6 (a CLEAN close needs a complete response)
    ("resend-check-removed", "A-G4", "run", [
        ("        if (request_written_ || (replacing && !earlier_never_connected())) {",
         "        if (request_written_) {")]),
    ("resend-any-getpeername-failure-ok", "A-G4", "run", [
        ("        return rc != 0 && errno == ENOTCONN;", "        return rc != 0;")]),
    ("resend-not-recorded", "A-G4", "run", [
        ("            record_.resend_refused = true;\n", "")]),
    ("resend-not-sticky", "A-G4", "run", [
        ("        if (adopt_failed_ || resend_refused_) {\n            refuse(library_socket);",
         "        if (adopt_failed_) {\n            refuse(library_socket);")]),
    ("resend-sets-adopt-failed", "A-G4", "run", [
        ("            record_.resend_refused = true;\n",
         "            record_.resend_refused = true;\n            record_.adopt_failed = true;\n")]),
    ("resend-socket-left-open", "A-G4", "run", [
        ("            record_.resend_refused = true;\n            refuse(library_socket);\n",
         "            record_.resend_refused = true;\n")]),
    ("resend-decision-not-abort", "A-G4", "run", [
        ("        if (adopt_failed_ || resend_refused_) {\n            d.reason = CleanReason::AbortAdoptFailed;",
         "        if (adopt_failed_) {\n            d.reason = CleanReason::AbortAdoptFailed;")]),
    ("mark-written-noop", "A-G4", "run", [
        ("        request_written_ = true;\n    }", "    }")]),
    ("mark-written-first-adopt-ok", "A-G4", "run", [
        ("        if (request_written_ || (replacing && !earlier_never_connected())) {",
         "        if (replacing && (request_written_ || !earlier_never_connected())) {")]),
    ("mark-written-not-noexcept", "A-G4", "compile", [
        ("    void mark_request_written() noexcept {", "    void mark_request_written() {")]),
    ("response-incomplete-unchecked", "A-G6", "run", [
        ("        if (!p.response_complete) { // A-G6: a CLEAN close needs a complete response\n"
         "            d.reason = CleanReason::AbortResponseIncomplete;\n            return latch(d);\n        }\n",
         "")]),
    ("response-default-true", "A-G6", "run", [
        ("    bool response_complete = false;", "    bool response_complete = true;")]),
    ("response-checked-after-body", "A-G6", "run", [
        ("        if (!p.response_complete) { // A-G6: a CLEAN close needs a complete response\n"
         "            d.reason = CleanReason::AbortResponseIncomplete;\n            return latch(d);\n        }\n",
         ""),
        ("        if (!p.body_handed) {\n            d.reason = CleanReason::AbortBodyNotHanded;\n"
         "            return latch(d);\n        }\n",
         "        if (!p.body_handed) {\n            d.reason = CleanReason::AbortBodyNotHanded;\n"
         "            return latch(d);\n        }\n"
         "        if (!p.response_complete) {\n            d.reason = CleanReason::AbortResponseIncomplete;\n"
         "            return latch(d);\n        }\n")]),
    ("response-checked-before-send-ok", "A-G6", "run", [
        ("        if (!p.response_complete) { // A-G6: a CLEAN close needs a complete response\n"
         "            d.reason = CleanReason::AbortResponseIncomplete;\n            return latch(d);\n        }\n",
         ""),
        ("        if (!p.send_ok) {\n",
         "        if (!p.response_complete) {\n            d.reason = CleanReason::AbortResponseIncomplete;\n"
         "            return latch(d);\n        }\n        if (!p.send_ok) {\n")]),
    ("response-wrong-reason", "A-G6", "run", [
        ("            d.reason = CleanReason::AbortResponseIncomplete;\n",
         "            d.reason = CleanReason::AbortBodyNotHanded;\n")]),
    # The concurrent cut() case must exercise the race: with no cut ever reaching the socket it
    # fails on its own assertion, not only through the single-thread A-G2 cases.
    ("cut-never-lands", "A-G2 (test strength)", "run", [
        ("        (void)::shutdown(fd_, SHUT_RDWR);\n        return true;", "        return false;")]),
    # Needs ThreadSanitizer (a missing lock is a data race, not a wrong answer): built with
    # -fsanitize=thread and run on the A-G2 cases only; killed when TSan reports a race.
    ("cut-no-lock", "A-G2", "tsan", [
        ("        const std::lock_guard<std::mutex> lock(mu_);\n        if (!adopted_ || fd_ < 0)",
         "        if (!adopted_ || fd_ < 0)")]),
    ("close-no-lock", "A-G2", "tsan", [
        ("            const std::lock_guard<std::mutex> lock(mu_); // against cut(): no cut after the close\n",
         "")]),
]
TSAN_CASES = "close guard A-G2*"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def patched_header(src, patches, name):
    for old, new in patches:
        n = src.count(old)
        if n != 1:
            raise ValueError(f"{name}: anchor found {n} times: {old[:70]!r}")
        src = src.replace(old, new)
    return src


def build_and_run(work, name, header_text, test_text, args, tsan=False):
    d = work / name
    (d / HEADER_REL.parent).mkdir(parents=True)
    (d / TEST_REL.parent).mkdir(parents=True)
    (d / HEADER_REL).write_text(header_text, encoding="utf-8")
    (d / TEST_REL).write_text(test_text, encoding="utf-8")
    exe = d / "t"
    v = Path(args.vcpkg)
    src_dir = (d / HEADER_REL.parent).as_posix()
    cmd = ["nice", "-n", "19", args.cxx, "-std=c++23", "-O1", "-Wall", "-pthread",
           *(["-fsanitize=thread", "-g"] if tsan else []),
           "-isystem", str(v / "include"), f'-DYUZU_SERVER_SRC_DIR="{src_dir}"',
           str(d / TEST_REL), "-o", str(exe),
           str(v / "lib" / "manual-link" / "libCatch2Main.a"), str(v / "lib" / "libCatch2.a")]
    b = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if b.returncode != 0:
        return "build_failed", [], b.stderr[-1500:]
    try:
        p = subprocess.run(["nice", "-n", "19", str(exe), TSAN_CASES if tsan else TAG,
                            "--reporter", "xml"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=600)
    except subprocess.TimeoutExpired:
        return "timeout", [], ""
    failing = []
    if tsan:
        # TSan prints its report on stderr and exits non-zero (66); the cases themselves pass.
        if "ThreadSanitizer" in p.stderr:
            return "fail", ["ThreadSanitizer: data race"], ""
        return ("pass" if p.returncode == 0 else "crashed"), [], p.stderr[-800:]
    try:
        root = ET.fromstring(p.stdout)
        for tc in root.iter("TestCase"):
            res = tc.find("OverallResult")
            if res is not None and res.get("success") != "true":
                failing.append(tc.get("name"))
    except ET.ParseError:
        return ("crashed" if p.returncode != 0 else "unparsed"), [], p.stderr[-800:]
    return ("pass" if p.returncode == 0 and not failing else "fail"), failing, ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vcpkg", default=str(REPO / "vcpkg_installed" / "x64-linux"))
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory")
    ap.add_argument("--report", help="also write the markdown table here")
    args = ap.parse_args()

    if args.only and not any(args.only in m[0] for m in MUTANTS):
        print(f"error: --only {args.only!r} matches no mutant; names are: "
              + ", ".join(m[0] for m in MUTANTS), file=sys.stderr)
        sys.exit(2)

    header_path = REPO / HEADER_REL
    test_path = REPO / TEST_REL
    before = sha256(header_path)
    header = header_path.read_text(encoding="utf-8")
    test = test_path.read_text(encoding="utf-8")
    work = Path(tempfile.mkdtemp(prefix="yuzu_test_close_guard_mutants_"))
    lines = ["| Mutant | Origin | Expect | Result | Failing cases / note |", "|---|---|---|---|---|"]
    ok = True
    try:
        st, failing, err = build_and_run(work, "baseline", header, test, args)
        base_ok = st == "pass"
        ok = base_ok
        lines.append(f"| (none) | baseline | pass | {'all pass' if base_ok else st.upper()} | "
                     f"{', '.join(failing) or ' '.join(err.split())[-300:] or '-'} |")
        if any(m[2] == "tsan" and (not args.only or args.only in m[0]) for m in MUTANTS):
            tst, tfail, terr = build_and_run(work, "baseline_tsan", header, test, args, tsan=True)
            tsan_ok = tst == "pass"
            ok = ok and tsan_ok
            lines.append(f"| (none) | baseline, ThreadSanitizer, {TSAN_CASES} | pass | "
                         f"{'all pass' if tsan_ok else tst.upper()} | "
                         f"{', '.join(tfail) or ' '.join(terr.split())[-300:] or '-'} |")
            print(lines[-1], flush=True)
        for name, origin, expect, patches in MUTANTS:
            if args.only and args.only not in name:
                continue
            try:
                text = patched_header(header, patches, name)
            except ValueError as e:
                ok = False
                lines.append(f"| {name} | {origin} | {expect} | **ERROR** | {e} |")
                continue
            st, failing, err = build_and_run(work, name, text, test, args, tsan=(expect == "tsan"))
            if expect == "compile":
                killed = st == "build_failed"
                note = "build refused (STATIC_REQUIRE / API pin)" if killed else ", ".join(failing) or st
            else:
                killed = st in ("fail", "crashed", "timeout") and (bool(failing) or st != "fail")
                note = ", ".join(failing) or st
                if st == "build_failed":
                    note = "BUILD FAILED (not a kill): " + " ".join(err.split())[-300:]
            ok = ok and killed
            if killed and st == "timeout":
                verdict = "killed (TIMEOUT)"
                note = "the run did not end in 600 s: a hang counts as a kill, but look at it"
            else:
                verdict = "killed" if killed else "**SURVIVED**"
            lines.append(f"| {name} | {origin} | {expect} | {verdict} | {note} |")
            print(lines[-1], flush=True)
    finally:
        after = sha256(header_path)
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    if after != before:
        print("FATAL: the real header changed during the run", file=sys.stderr)
        sys.exit(2)
    txt = "\n".join(lines) + "\n\n" + ("ALL MUTANTS KILLED, baseline passes" if ok else "**NOT OK**") + "\n"
    print(txt)
    if args.keep:
        print("kept", work)
    if args.report:
        Path(args.report).write_text(f"# close guard mutation run {time.strftime('%Y-%m-%dT%H:%M:%S')}\n\n"
                                     f"header sha256 {before}\n\n" + txt, encoding="utf-8")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    os.umask(0o077)
    main()
