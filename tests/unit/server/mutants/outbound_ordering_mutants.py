#!/usr/bin/env python3
"""Mutation suite for the ordering key of the outbound request store (PR 2.3): the claim predicate
and its scope, the list of states that hold a key, the retention expressions that keep a keyed
`dead` request, the operator's cancel of a keyed `dead` request, the key in the payload digest, the
key's syntax, the sequence's cache size, the sequence's owner, its move forward at start, the
refusal to start at the largest ordering number, the cap statement's per-submitter figure, and the
guard that keeps a keyed position above every stored one while the server serves, and the
claim's wait for a retry_wait request that still owes its earlier attempt's outcome audit row.

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The sources under test (the request types, the request store, the enqueue
service and the retention) and the test files that judge them (the request types, the enqueue
service, the request store, the ordering store cases, the ordering property test and the retention
cases) are compiled with the compile commands of an existing build directory, the runner's own
main, and linked against that build's libraries; only those objects come from the copy. The real
files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill. The test case each mutant is expected to be killed by
    is named in the list below and printed with its verdict; a mutant killed by another case is
    still killed, and the name is then the one to fix.

Every patch names an anchor that must occur exactly once in its region (a whole file, or the one
function or constant it names), or the mutant is an ERROR.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7). The property test runs 200 schedules in the baseline and
in every mutant, and fails fast on a mutant of the claim rule.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_ordering_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                    [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test
(configured with the test files below, so that compile_commands.json names them).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run:
                      YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 \
                        tests/unit/server/mutants/outbound_ordering_mutants.py \
                        --build DIR --baseline-only --report FILE
  --check-anchors   no build and no database: resolve every patch of every mutant against the real
                    files (an anchor that is not found exactly once is an ERROR). Needs no --build.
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

SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_request", "outbound_request_store",
                                           "outbound_enqueue_service",
                                           "outbound_request_retention"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(
    f"tests/unit/server/{n}.cpp" for n in ("test_outbound_request", "test_outbound_enqueue_service",
                                           "test_outbound_request_store",
                                           "test_outbound_request_store_ordering",
                                           "test_outbound_ordering_property",
                                           "test_outbound_request_retention"))

REQ_HPP, REQ_CPP = "outbound_request.hpp", "outbound_request.cpp"
STORE_HPP, STORE_CPP = "outbound_request_store.hpp", "outbound_request_store.cpp"

# The test cases the mutants are expected to be killed by (the first words of each name; the
# runner prints them with the verdict).
T_HOLDS = "request store[pg]: a keyed request waits while an earlier request of its key holds it"
T_SCOPE = "request store[pg]: a key is held by the earlier request of its own connection, " \
          "submitter and key only"
T_DEAD_HOLDS = "request store[pg]: a dead keyed request holds its key and no one else's request"
T_RELEASE_HEAD = "request store[pg]: cancelling a keyed dead head ends it, keeps its outcome " \
                 "and unblocks the next request"
T_RELEASE = "request store[pg]: a cancel releases a keyed dead request and nothing else that " \
            "holds a key"
T_PROPERTY = "ordering property[pg]: no keyed request is claimed before the earlier requests of " \
             "its key have ended"
T_PRUNE = "request retention[pg]: a dead head that holds its ordering key is never pruned until " \
          "it is released"
T_PAYLOAD = "payload retention[pg]: a dead head that holds its ordering key keeps its payload at " \
            "any age"
T_DIGEST = "payload digest: an ordering key is bound, an absent one changes nothing"
T_SYNTAX = "ordering key syntax: the same rule as a caller key"
T_DAMAGED = "request store[pg]: a store whose ordering objects are damaged does not open"
T_SCHEMA = "request store[pg]: migration v5 adds the ordering key, its position and their checks"
T_SEQ_MOVES = "request store[pg]: starting the store moves a sequence that is behind the stored " \
              "positions past them"
T_GUARD = "request store[pg]: a keyed enqueue while serving takes a position above every stored " \
          "one, however the sequence was left behind, and moves the sequence forward"
T_BOOT_WAIT = "request store[pg]: starting the store waits for the enqueue lock longer than an " \
              "enqueue does"
T_LARGEST = "request store[pg]: starting the store refuses a sequence or a stored position at the " \
            "largest number, and opens once it is moved off it"
T_OWED_HEAD = "request store[pg]: a keyed retry_wait head that owes its outcome row holds its key, " \
              "and is not claimed itself, until the flag is cleared"
T_SUBMITTER_FIGURE = "request store[pg]: the per-submitter figure counts that submitter's own held " \
                     "rows only, and the global figure counts queued rows only"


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
    `anchor` and ends at the first `end` after it (a whole function, or one constant)."""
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


CLAIM = "OutboundRequestStore::claim_next(const LeaderFence& fence, std::chrono::seconds ttl,"
CANCEL = "OutboundRequestStore::cancel(std::string_view id, RequestState from,"
ENQUEUE = "OutboundRequestStore::Result<EnqueueOutcome> OutboundRequestStore::enqueue("
FN_END = "\n}\n"
SEQ_FN = "bool bring_ordering_sequence_forward("
BLOCKING = "'pending','sending','retry_wait','needs_resolution','dead'"

# name, test case expected to kill it, [(file under server/core/src, patch)]
MUTANTS = [
    # 1 the ordering predicate is dropped from the claim: a later request is claimed before an
    # earlier one has ended
    ("01-claim-without-the-ordering-predicate", T_HOLDS, [
        (STORE_CPP, in_region(CLAIM, FN_END, "r.ordering_key IS NULL OR NOT EXISTS",
                              "true OR NOT EXISTS"))]),
    # 2 the position is compared with <= : a request waits for itself and is never claimed
    ("02-claim-position-less-or-equal", T_HOLDS, [
        (STORE_CPP, in_region(CLAIM, FN_END, "h.ordering_seq < r.ordering_seq",
                              "h.ordering_seq <= r.ordering_seq"))]),
    # 3, 4, 5 a state that holds the key is not in the list
    ("03-dead-does-not-hold-the-key", T_DEAD_HOLDS, [
        (STORE_HPP, replace_once(f'"{BLOCKING}"',
                                 '"\'pending\',\'sending\',\'retry_wait\',\'needs_resolution\'"'))]),
    ("04-needs-resolution-does-not-hold-the-key", T_HOLDS, [
        (STORE_HPP, replace_once(f'"{BLOCKING}"',
                                 '"\'pending\',\'sending\',\'retry_wait\',\'dead\'"'))]),
    ("05-retry-wait-does-not-hold-the-key", T_HOLDS, [
        (STORE_HPP, replace_once(f'"{BLOCKING}"',
                                 '"\'pending\',\'sending\',\'needs_resolution\',\'dead\'"'))]),
    # 6 the scope of a key leaves out the submitter (6b: the connection): another principal's, or
    # another connection's, earlier request holds the key
    ("06-scope-without-the-submitter", T_SCOPE, [
        (STORE_CPP, in_region(CLAIM, FN_END, "h.submitter = r.submitter AND ", ""))]),
    ("06b-scope-without-the-connection", T_SCOPE, [
        (STORE_CPP, in_region(CLAIM, FN_END, "h.connection_id = r.connection_id AND ", ""))]),
    # 7 the prune expression selects a keyed dead request (7b: the payload-drop expression)
    ("07-prune-selects-a-keyed-dead-request", T_PRUNE, [
        (STORE_HPP, in_region("inline constexpr const char* kPrunableAtSql =", ";",
                              "OR (state = 'dead' AND ordering_key IS NULL)) ",
                              "OR state = 'dead') "))]),
    ("07b-payload-drop-selects-a-keyed-dead-request", T_PAYLOAD, [
        (STORE_HPP, in_region("inline constexpr const char* kPayloadDroppableAtSql =", ";",
                              "OR (state = 'dead' AND ordering_key IS NULL)) ",
                              "OR state = 'dead') "))]),
    # 8 the operator's cancel also takes a dead request that holds no key
    ("08-cancel-takes-an-unkeyed-dead-request", T_RELEASE, [
        (STORE_CPP, in_region(CANCEL, FN_END, "(state = 'dead' AND ordering_key IS NOT NULL))",
                              "state = 'dead')"))]),
    # 8b the operator's cancel also takes a request that still owes the sender's outcome row
    ("08b-cancel-takes-a-request-that-owes-its-row", T_RELEASE_HEAD, [
        (STORE_CPP, in_region(CANCEL, FN_END, "AND NOT audit_owed AND ", "AND "))]),
    # 9 the payload digest ignores the ordering key
    ("09-digest-ignores-the-ordering-key", T_DIGEST, [
        (REQ_CPP, replace_once('    if (ordering_key) {\n        fields.emplace_back("ordering_key");',
                               '    if (false && ordering_key) {\n        fields.emplace_back("ordering_key");'))]),
    # 10 the validator accepts an empty ordering key
    ("10-validator-accepts-an-empty-key", T_SYNTAX, [
        (REQ_HPP, in_region("valid_ordering_key(std::string_view key) noexcept {", FN_END,
                            "if (key.empty() || key.size() > kMaxOrderingKeyBytes)",
                            "if (key.size() > kMaxOrderingKeyBytes)"))]),
    # 11 the ordering sequence caches a block of numbers per session: the store refuses to open,
    # so the schema case fails (11b: the probe no longer checks the cache, so a store whose
    # sequence was changed to cache numbers opens)
    ("11-sequence-created-with-a-cache", T_SCHEMA, [
        (STORE_CPP, replace_once("CREATE SEQUENCE request_ordering_seq CACHE 1;",
                                 "CREATE SEQUENCE request_ordering_seq CACHE 20;"))]),
    ("11b-schema-check-does-not-read-the-cache", T_DAMAGED, [
        (STORE_CPP, replace_once("AND s.seqcache = 1", "AND s.seqcache > 0"))]),
    # 12 the sequence belongs to no column (12b: it is not moved forward at start; 12c: it is not
    # moved when its next number equals the highest stored one, which the next submit would take)
    ("12-sequence-not-owned-by-the-column", T_SCHEMA, [
        (STORE_CPP, replace_once('"ALTER SEQUENCE request_ordering_seq OWNED BY request.ordering_seq;"',
                                 '""'))]),
    ("12b-sequence-not-moved-forward-at-start", T_SEQ_MOVES, [
        (STORE_CPP, in_region("bool bring_ordering_sequence_forward(", FN_END,
                              "if (next > *highest)", "if (true)"))]),
    ("12c-sequence-next-equal-to-highest-not-moved", T_SEQ_MOVES, [
        (STORE_CPP, in_region("bool bring_ordering_sequence_forward(", FN_END,
                              "if (next > *highest)", "if (next >= *highest)"))]),
    # 13 a keyed enqueue while serving takes the sequence's next number alone, with no guard
    # against the highest stored position (13b: the guard raises the position but the sequence is
    # not moved forward)
    # 12d, 12e the two largest-number guards at start are dropped (the sum each guards is written
    # as an unsigned add, so the mutant wraps instead of overflowing: no undefined behaviour)
    ("12d-sequence-at-the-largest-number-not-refused", T_LARGEST, [
        (STORE_CPP, in_region(SEQ_FN, FN_END,
                              "if (*called != 0 && *last == std::numeric_limits<std::int64_t>::max()) {",
                              "if (false) {")),
        (STORE_CPP, in_region(SEQ_FN, FN_END, "const std::int64_t next = *called != 0 ? *last + 1 : *last;",
                              "const std::int64_t next = *called != 0 ? static_cast<std::int64_t>("
                              "static_cast<std::uint64_t>(*last) + 1) : *last;"))]),
    ("12e-stored-position-at-the-largest-number-not-refused", T_LARGEST, [
        (STORE_CPP, in_region(SEQ_FN, FN_END,
                              "if (*highest == std::numeric_limits<std::int64_t>::max()) {",
                              "if (false) {")),
        (STORE_CPP, in_region(SEQ_FN, FN_END, "next_after = *highest + 1;",
                              "next_after = static_cast<std::int64_t>("
                              "static_cast<std::uint64_t>(*highest) + 1);"))]),
    # 12f the per-submitter figure of the cap statement counts every submitter's held rows
    ("12f-cap-figure-not-restricted-to-the-submitter", T_SUBMITTER_FIGURE, [
        (STORE_CPP, in_region("const std::string& cap_sql() {", FN_END, "WHERE submitter = $1 ",
                              "WHERE $1::text = $1::text "))]),
    # 12g the claim takes a retry_wait request that still owes its earlier attempt's outcome row
    # (the pick and its re-check): a keyed head so held is claimed, and the property test's claim
    # of an owed request is refused
    ("12g-claim-takes-an-owed-retry-wait-request", T_OWED_HEAD, [
        (STORE_CPP, in_region(CLAIM, FN_END, "\"now() AND NOT (r.audit_owed AND r.state = 'retry_wait')\";",
                              '"now()";')),
        (STORE_CPP, in_region(CLAIM, FN_END,
                              "(state IN ('pending','retry_wait') AND NOT (audit_owed AND state = "
                              "'retry_wait')) ", "(state IN ('pending','retry_wait')) "))]),
    ("13-keyed-position-not-guarded-by-the-highest-stored-one", T_GUARD, [
        (STORE_CPP, in_region(ENQUEUE, FN_END,
                              '"(SELECT COALESCE(max(ordering_seq), 0) + 1 FROM '
                              'outbound_request_store.request)) "', '"0) "'))]),
    ("13b-raised-position-does-not-move-the-sequence", T_GUARD, [
        (STORE_CPP, in_region(ENQUEUE, FN_END, "if (*position != *handed_out) {",
                              "if (false) {"))]),
    # 14 the start waits no longer for the enqueue lock than an enqueue does (14b: its statement
    # bound, which also counts the lock wait, is the enqueue's)
    ("14-start-lock-wait-as-short-as-an-enqueues", T_BOOT_WAIT, [
        (STORE_CPP, replace_once("constexpr std::chrono::milliseconds kBootLockWait{15000};",
                                 "constexpr std::chrono::milliseconds kBootLockWait{2000};"))]),
    ("14b-start-statement-bound-as-short-as-an-enqueues", T_BOOT_WAIT, [
        (STORE_CPP, replace_once("constexpr std::chrono::milliseconds kBootStatement{20000};",
                                 "constexpr std::chrono::milliseconds kBootStatement{5000};"))]),
]


def hashes():
    files = sorted((REPO / SRC).glob("outbound_*")) + [REPO / t for t in TESTS]
    files += [REPO / "tests/test_outbound_ordering_lexical.py", Path(__file__).resolve()]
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


def build_and_run(build, args, work, name, plan, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach (none when a header
    is patched)."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit", ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    for fname, fns in plan.items():
        path = tree / SRC / fname
        text = path.read_text(encoding="utf-8")
        for fn in fns:
            text = fn(text)
        path.write_text(text, encoding="utf-8")
    header_touched = any(f.endswith(".hpp") for f in plan)
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        patched = rel.startswith(SRC + "/") and rel[len(SRC) + 1:] in plan
        reuse = rel in cache and plan and not header_touched and not patched
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if not plan:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=3600)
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


def check_anchors(selected):
    """Resolve every patch against the real files, with no build and no database. True when every
    mutant's anchors are found exactly once in their regions and every patch changes its file."""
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
                    help="resolve every patch on the real files; no build, no database")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if args.check_anchors:
        return 0 if check_anchors(selected) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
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

    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", {}, cache)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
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
            for name, expected, patches in selected:
                try:
                    plan = resolve(name, patches)
                    n, f, _ = build_and_run(build, args, work, name, plan, cache)
                    verdict = (f"KILLED (run, {f} cases failed; expected: {expected})"
                               if n == cases and f else f"SURVIVED ({n} cases, {f} failed)")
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
