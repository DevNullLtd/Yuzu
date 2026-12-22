#!/usr/bin/env python3
"""Mutation suite for the outbound quota engine (server/core/src/outbound_quota_groups.{hpp,cpp}).

Each mutant is one set of text patches applied to a COPY of the engine in a fresh temporary
directory. The copy and tests/unit/server/test_outbound_quota_groups.cpp are built standalone (the
rest of the headers come from the tree, plus Catch2Main from the vcpkg tree) and run. The real files
are only ever read: their SHA-256 is checked before and after the run.

  * The unmodified copy (baseline) must pass, and must run at least one case.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --vcpkg DIR --report FILE
  python3 <this file> --list        (checks every anchor against the engine; builds nothing)

usage: outbound_quota_mutants.py --vcpkg DIR [--cxx CXX] [--only SUBSTR] [--report FILE] [--list]
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = REPO / "server/core/src"
TEST = REPO / "tests/unit/server/test_outbound_quota_groups.cpp"
HPP = "outbound_quota_groups.hpp"
CPP = "outbound_quota_groups.cpp"

# name, [(file, old, new)]; every `old` must occur exactly once in its file.
MUTANTS = [
    ("01-hold-is-replaced-not-extended", [
        (CPP, "if (until > found->second)\n", "if (true)\n")]),
    ("02-hold-cap-removed", [
        (CPP, "    duration = std::min(duration, kRetryAfterHorizonCap);\n", "")]),
    ("03-hold-ends-one-instant-late", [
        (CPP, "if (held->second > now) {", "if (held->second >= now) {")]),
    ("04-ambiguous-send-refunded", [
        (CPP, "/*refund=*/ticket.state_ == QuotaTicket::State::Reserved,", "/*refund=*/true,")]),
    ("05-ambiguous-send-not-kept", [
        (CPP, "    if (keep) {", "    if (false) {")]),
    ("06-not-sent-send-not-refunded", [
        (CPP, "retire_locked(bucket, ticket, /*refund=*/true, /*keep=*/false);\n        return;",
         "retire_locked(bucket, ticket, /*refund=*/false, /*keep=*/false);\n        return;")]),
    ("07-answer-applied-when-not-reached", [
        (CPP, "    if (!reached_vendor) {", "    if (false) {")]),
    ("08-one-send-too-many-allowed", [
        (CPP, "if (bucket.avail < 1) {", "if (bucket.avail < 0) {")]),
    ("09-one-send-too-few-allowed", [
        (CPP, "if (bucket.avail < 1) {", "if (bucket.avail < 2) {")]),
    ("10-unit-not-taken", [
        (CPP, "        --bucket.avail;\n        ++bucket.sent;", "        ++bucket.sent;")]),
    ("11-learning-allows-two-in-flight", [
        (CPP, "bucket.state == BucketState::Unknown && bucket.outstanding > 0",
         "bucket.state == BucketState::Unknown && bucket.outstanding > 1")]),
    ("12-older-answer-applied", [
        (CPP, " || ticket.seq_ <= bucket.applied_seq)", ")")]),
    ("13-answer-of-an-ended-window-applied", [
        (CPP, "if (ticket.generation_ != bucket.generation || ticket.seq_ <= bucket.applied_seq)",
         "if (ticket.seq_ <= bucket.applied_seq)")]),
    ("14-window-never-rolls-over", [
        (CPP, "bucket.state == BucketState::Budgeted && now >= bucket.reset_at",
         "false && bucket.state == BucketState::Budgeted && now >= bucket.reset_at")]),
    ("15-table-full-branch-removed", [
        (CPP, "if (!bucket_room_locked(now))\n            return;",
         "if (false && !bucket_room_locked(now))\n            return;")]),
    ("16-scope-ignored-when-finding-the-bucket", [
        (CPP, "auto found = buckets_.find(Key{std::string{group}, std::string{scope}});",
         "auto found = buckets_.find(Key{std::string{group}, std::string{}});"),
        (CPP, "found = buckets_.emplace(Key{std::string{group}, std::string{scope}}, Bucket{}).first;",
         "found = buckets_.emplace(Key{std::string{group}, std::string{}}, Bucket{}).first;")]),
    ("17-in-flight-count-not-released", [
        (CPP, "    if (bucket.outstanding > 0)\n        --bucket.outstanding;",
         "    if (false)\n        --bucket.outstanding;")]),
    ("18-budget-wait-has-no-floor", [
        (CPP, "out.wait = std::max(\n                kMinWait, std::chrono::ceil<std::chrono::milliseconds>(bucket.reset_at - now));",
         "out.wait = std::chrono::ceil<std::chrono::milliseconds>(bucket.reset_at - now);")]),
    ("19-in-flight-sends-not-taken-off-remaining", [
        (CPP, "const std::int64_t unsettled = others + (covered ? 0 : bucket.kept);",
         "const std::int64_t unsettled = 0;")]),
    ("20-limit-count-ignores-own-sends", [
        (CPP, "std::max<std::int64_t>(0, *reading->limit - bucket.sent)",
         "std::max<std::int64_t>(0, *reading->limit)")]),
    ("21-held-query-ignores-the-end-of-the-hold", [
        (CPP, "return found != holds_.end() && found->second > now;",
         "return found != holds_.end();")]),
    ("22-window-end-not-held-at-the-cap", [
        (CPP, "bucket.reset_at = now + std::min(*reading->reset_in, kRetryAfterHorizonCap);",
         "bucket.reset_at = now + *reading->reset_in;")]),
]


def real_files():
    return [SRC / HPP, SRC / CPP, TEST]


def hashes():
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in real_files()}


def patch(texts, patches, name):
    """Apply the patches to `texts` ({file name: text}); every anchor must occur exactly once."""
    out = dict(texts)
    for fname, old, new in patches:
        if out[fname].count(old) != 1:
            raise ValueError(f"{name}: anchor found {out[fname].count(old)} times in {fname}: "
                             f"{old[:60]!r}")
        out[fname] = out[fname].replace(old, new)
    return out


def compile_unit(args, work, unit, out):
    cmd = [args.cxx, "-std=c++23", "-O0", "-pthread", "-c",
           "-I", str(work), "-I", str(SRC), "-I", str(REPO / "tests/unit"),
           "-I", str(REPO / "tests/unit/server"), "-I", str(REPO / "sdk/include"),
           "-I", str(REPO / "common/include"), "-isystem", str(Path(args.vcpkg) / "include"),
           str(unit), "-o", str(out)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if done.returncode != 0:
        raise RuntimeError(f"compile of {unit.name} failed:\n{done.stderr[:3000]}")


def link_and_run(args, name, objects, out):
    vcpkg = Path(args.vcpkg)
    cmd = [args.cxx, "-pthread", *map(str, objects), str(vcpkg / "lib/manual-link/libCatch2Main.a"),
           str(vcpkg / "lib/libCatch2.a"), "-o", str(out)]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if done.returncode != 0:
        raise RuntimeError(f"{name}: link failed:\n{done.stderr[:3000]}")
    run = subprocess.run([str(out)], capture_output=True, text=True, timeout=900)
    text = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", text, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*?(\d+) failed", text, re.M)
    if bad and run.returncode > 0:
        return int(bad.group(1)), int(bad.group(2))
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{text[-2000:]}")


def run_one(args, work, texts, test_obj, name):
    """Build the (patched) engine in `work`, reusing `test_obj` when the header is unchanged."""
    for fname, text in texts.items():
        (work / fname).write_text(text)
    objs = []
    cpp_obj = work / "engine.o"
    compile_unit(args, work, work / CPP, cpp_obj)
    objs.append(cpp_obj)
    if test_obj is None:
        test_obj = work / "test.o"
        compile_unit(args, work, TEST, test_obj)
    objs.append(test_obj)
    return link_and_run(args, name, objs, work / "t"), test_obj


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vcpkg")
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only", default="")
    ap.add_argument("--report")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()
    texts = {HPP: (SRC / HPP).read_text(), CPP: (SRC / CPP).read_text()}
    selected = [m for m in MUTANTS if args.only in m[0]]
    if not selected:
        print("no mutant matches --only")
        return 2
    if args.list:
        bad = 0
        for name, patches in selected:
            try:
                changed = patch(texts, patches, name) != texts
                print(f"{name}: anchors ok" if changed else f"{name}: patch changes nothing")
                bad += 0 if changed else 1
            except ValueError as e:
                print(f"{name}: ERROR: {e}")
                bad += 1
        return 1 if bad else 0
    if not args.vcpkg:
        print("--vcpkg is required")
        return 2
    before = hashes()
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work = Path(td)
        (cases, failed), test_obj = run_one(args, work, texts, None, "baseline")
        note(f"baseline: {cases} cases, {failed} failed")
        if failed or not cases:
            ok = False
        else:
            for name, patches in selected:
                try:
                    patched = patch(texts, patches, name)
                    header_changed = patched[HPP] != texts[HPP]
                    (n, f), _ = run_one(args, work, patched, None if header_changed else test_obj,
                                        name)
                    verdict = "KILLED (run)" if n == cases and f else f"SURVIVED ({n} cases, {f} failed)"
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
    if hashes() != before:
        note("ERROR: a real file changed during the run")
        ok = False
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
