#!/usr/bin/env python3
"""Mutation suite for the replay of a `dead` outbound request and its preview (PR 2.4): the
store's guarded replay (`replay_dead`: the state, attempt and payload guards, the queue caps, the
new generation, the fresh lifetime and the kept ordering position), the service's replay checks
(the order of the refusals, the effect check, the preview token, the token of `send_again`, the
`queue_full` answer) and the preview itself (the paused connection, the masking, the credential
header, the token's inputs and the next generation).

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The sources under test (the preview, the resolution service and the request
store) and the test files that judge them (the preview cases, the service cases and the store
cases) are compiled with the compile commands of an existing build directory, the runner's own
main, and linked against that build's libraries; only those objects come from the copy. The runner
is given the case filter CASE_FILTER, so the baseline and every mutant run only the cases tagged
`outbound_replay`; the whole server test binary is never run. The real files are only ever read:
their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill. The test case each mutant is expected to be killed by
    is named in the list below and printed with its verdict; a mutant killed by another case is
    still killed, and the name is then the one to fix.

Every patch names an anchor that must occur exactly once in its region (a whole file, or the one
function it names), or the mutant is an ERROR.

The store cases (the first eight mutants, and 20, 21, 25 and 28) need Postgres: YUZU_TEST_POSTGRES_DSN must
be set (docs/postgres-store-playbook.md step 7). The preview and service cases need no database.

Not a meson test: it is run by hand, one C++ build at a time:
  YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_replay_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                  [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test
(configured with the test files below, so that compile_commands.json names them).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
                    With the database (the cases of the store included):
                      YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 \\
                        tests/unit/server/mutants/outbound_replay_mutants.py \\
                        --build build-linux --baseline-only --report FILE
                    Without it, the baseline runs the cases that need no database only (the
                    Postgres cases are left out of the filter, and the report says so):
                      nice -n 19 python3 -I tests/unit/server/mutants/outbound_replay_mutants.py \\
                        --build build-linux --baseline-only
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

SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_replay_preview", "outbound_resolution_service",
                                           "outbound_request_store"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(
    f"tests/unit/server/{n}.cpp" for n in ("test_outbound_replay_preview",
                                           "test_outbound_resolution_service",
                                           "test_outbound_request_store_resolution"))
# Every case the replay and the preview have, in the three test files above.
CASE_FILTER = "[outbound_replay]"
# The same without the Postgres cases, for a baseline run on a machine with no database.
CASE_FILTER_NO_PG = "[outbound_replay]~[pg]"

PREVIEW_CPP = "outbound_replay_preview.cpp"
SERVICE_CPP = "outbound_resolution_service.cpp"
STORE_CPP = "outbound_request_store.cpp"

# The test cases the mutants are expected to be killed by.
T_STORE_PAYLOAD = ("request store[pg]: a dead request whose payload was dropped is not replayed "
                   "and is left as it was")
T_STORE_GUARDS = ("request store[pg]: replay works only on a dead request with the attempt "
                  "number the caller saw")
T_STORE_BUMP = ("request store[pg]: replay of a dead request bumps the generation, resets the "
                "lifetime and keeps the ordering position")
T_STORE_GLOBAL = "request store[pg]: replay obeys the global request cap, for a keyed and an " \
                 "unkeyed request"
T_STORE_SUBMITTER = ("request store[pg]: replay obeys the per-submitter cap and counts a keyed "
                     "request once")
T_STORE_ORDER = ("request store[pg]: a replayed keyed head is claimed before the request waiting "
                 "behind it")
T_SVC_STALE = ("resolution service: a replay with a token that does not match the request is "
               "preview_stale and writes nothing")
T_SVC_EFFECT = ("resolution service: a replay is refused effect_unknown when the latest attempt "
                "may have had an effect")
T_SVC_PAYLOAD = ("resolution service: a replay after the payload was dropped is payload_expired, "
                 "before the attempts are looked at")
T_SVC_SEND_AGAIN = "resolution service: send_again checks the preview token when it is given"
T_SVC_QUEUE = ("resolution service: a replay over a queue cap is queue_full, with the submit's "
               "hint")
T_STORE_CANCEL_READ = ("request store[pg]: cancel ends a request only in the state and attempt "
                       "the caller read")
T_SVC_CANCEL_REPLAYED = ("resolution service: a cancel does not end a dead request replayed since "
                         "the read")
T_SVC_SEND_AGAIN_STATE = ("resolution service: send_again with a token of a request in another "
                          "state or attempt is refused as without a token")
T_SVC_IN_FLIGHT = "resolution service: cancel of a request that is being sent is in_flight"
T_STORE_OWED = ("request store[pg]: a dead request that still owes the sender's outcome row is not "
                "replayed until the flag is cleared")
T_SVC_GENERATION = ("resolution service: a miss on a request whose generation is not the one first "
                    "read is refused, with one change and no owed row")
T_SVC_REPLAY_OWED = ("resolution service: a replay whose first change misses because the request "
                     "became owed is made again after the owed row is written")
T_SVC_NO_MATCH = ("resolution service: a miss on a request that is not owed and no longer matches "
                  "the action is refused from the fresh read, with one change")
T_STORE_LOST_COMMIT = ("request store[pg]: a commit that fails after a replay matched is "
                       "outcome_unknown and leaves the row as it was")
T_PV_PAUSED = "preview: a paused connection is shown, not refused"
T_PV_MASK = "preview: personal values are masked by their type"
T_PV_CREDENTIAL = "preview: the credential header is listed by name and never has a value"
T_PV_TOKEN = "preview token: changes with each input it names"
T_PV_NEXT = "preview: a dead request previews as the next generation's send"
T_PV_STORED_CHAIN = ("preview: a stored client chain that the write policy refuses is not a "
                     "refusal, and another broken field still is")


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
REPLAY = "OutboundRequestStore::replay_dead(std::string_view id, std::int32_t attempt_no,"
PRECHECK = "ResolutionService::precheck(const Plan& plan,"
CANCEL = "OutboundRequestStore::cancel(std::string_view id, RequestState from,"
EFFECT_FN = "bool effect_unknown(const std::vector<AttemptEvidence>& attempts,"
BUILD_PREVIEW = "std::expected<ReplayPreview, PreviewRefusal> build_preview(const PreviewInput& in) {"
TOKEN_FN = "std::string preview_token(const RequestRecord& record, const Connection& connection,"

# The pre-check of the store: the state, the attempt number, the payload and the owed row.
PRECHECK_LINE = ("if (*state != RequestState::Dead || *attempt != attempt_no || dropped || "
                 "owed || duplicate)")
UPDATE_ATTEMPT = ('"AND attempt_no = $2::integer AND payload_dropped_at IS NULL AND NOT audit_owed "')


def store(old, new):
    return (STORE_CPP, in_region(REPLAY, FN_END, old, new))


# name, test case expected to kill it, [(file under server/core/src, patch)]
MUTANTS = [
    # 1 the payload predicate is dropped, in the read and in the UPDATE: a request whose payload
    # was dropped is moved to pending
    ("01-replay-ignores-the-dropped-payload", T_STORE_PAYLOAD, [
        store(PRECHECK_LINE,
              "if (*state != RequestState::Dead || *attempt != attempt_no || owed || duplicate)"),
        store(UPDATE_ATTEMPT, '"AND attempt_no = $2::integer AND NOT audit_owed "')]),
    # 2 the state guard is dropped, in the read and in the UPDATE: any state is moved to pending
    ("02-replay-ignores-the-state", T_STORE_GUARDS, [
        store(PRECHECK_LINE, "if (*attempt != attempt_no || dropped || owed || duplicate)"),
        store("updated_at = now() WHERE id = $1::uuid AND state = 'dead' \"",
              "updated_at = now() WHERE id = $1::uuid AND true \"")]),
    # 3 the attempt guard is dropped, in the read and in the UPDATE: a stale screen replays
    ("03-replay-ignores-the-attempt-number", T_STORE_GUARDS, [
        store(PRECHECK_LINE, "if (*state != RequestState::Dead || dropped || owed || duplicate)"),
        store(UPDATE_ATTEMPT,
              '"AND $2::integer = $2::integer AND payload_dropped_at IS NULL AND NOT audit_owed "')]),
    # 4 a keyed request is counted twice against its submitter's cap: the replay of the head that
    # fills the cap exactly is refused
    ("04-keyed-row-counted-twice-in-the-submitter-cap", T_STORE_SUBMITTER, [
        store("const std::int64_t mine_without_row = *queued_mine - (keyed ? 1 : 0);",
              "const std::int64_t mine_without_row = *queued_mine;")]),
    # 5 the global request cap is not checked
    ("05-global-cap-not-checked", T_STORE_GLOBAL, [
        store("if (*queued >= kMaxQueuedRequests || *queued_bytes + *body_bytes > kMaxQueuedBytes ||",
              "if (*queued_bytes + *body_bytes > kMaxQueuedBytes ||")]),
    # 6 the generation is kept: the vendor sees the old idempotency key again
    ("06-generation-kept", T_STORE_BUMP, [
        store('"generation = generation + 1, attempt_token = NULL, claim_expires_at = NULL, "',
              '"generation = generation, attempt_token = NULL, claim_expires_at = NULL, "')]),
    # 7 the lifetime is not reset
    ("07-lifetime-not-reset", T_STORE_BUMP, [
        store('"next_attempt_at = now(), expires_at = now() + make_interval(secs => "',
              '"next_attempt_at = now(), expires_at = expires_at - make_interval(secs => "')]),
    # 8 the replay moves the request's place in the order of its key: the request that waited
    # behind it is claimed first
    ("08-ordering-position-moved", T_STORE_ORDER, [
        store('"UPDATE outbound_request_store.request SET state = \'pending\', outcome_reason = $3, "',
              '"UPDATE outbound_request_store.request SET state = \'pending\', outcome_reason = $3, '
              'ordering_seq = ordering_seq + 1000000000, "')]),
    # 9 the token compare is skipped: a stale screen replays
    ("09-token-not-compared", T_SVC_STALE, [
        (SERVICE_CPP, in_region(PRECHECK, FN_END, "if (!tokens_equal(built->token, plan.token))",
                                "if (false && !tokens_equal(built->token, plan.token))"))]),
    # 10 the check of the latest attempt is removed: a request an earlier attempt of which may have
    # reached the vendor is replayed
    ("10-effect-unknown-not-checked", T_SVC_EFFECT, [
        (SERVICE_CPP, in_region(PRECHECK, FN_END, "if (effect_unknown(*attempts, head.attempt_no))",
                                "if (false && effect_unknown(*attempts, head.attempt_no))"))]),
    # 11 the payload check is removed from its place before the attempt check: the refusals are
    # no longer given in the documented order
    ("11-payload-check-after-the-attempt-check", T_SVC_PAYLOAD, [
        (SERVICE_CPP, in_region(
            PRECHECK, FN_END,
            "        if (*dropped)\n"
            "            return ResolutionFailure{ResolutionError::PayloadExpired, head.state, "
            "std::nullopt};\n"
            "        const auto attempts", "        const auto attempts"))]),
    # 12 send_again no longer checks the token it was given
    ("12-send-again-token-ignored", T_SVC_SEND_AGAIN, [
        (SERVICE_CPP, replace_once(
            "if (plan.kind == Kind::Replay || (plan.kind == Kind::SendAgain && "
            "!plan.token.empty())) {",
            "if (plan.kind == Kind::Replay) {"))]),
    # 13 a full queue is answered as an unavailable store
    ("13-queue-full-answered-as-unavailable", T_SVC_QUEUE, [
        (SERVICE_CPP, replace_once(
            'return fail(ResolutionError::QueueFull, std::nullopt, "refused");',
            'return fail(ResolutionError::Unavailable, std::nullopt, "failed");'))]),
    # 14 a paused connection is refused instead of shown
    ("14-paused-connection-refused", T_PV_PAUSED, [
        (PREVIEW_CPP, in_region(
            BUILD_PREVIEW, FN_END, "    out.paused = snapshot.paused;",
            "    if (snapshot.paused)\n"
            "        return std::unexpected(Refusal::ConnectionPaused);\n"
            "    out.paused = snapshot.paused;"))]),
    # 15 no personal value is replaced by its stand-in
    ("15-personal-values-not-masked", T_PV_MASK, [
        (PREVIEW_CPP, in_region(
            BUILD_PREVIEW, FN_END,
            "        if (spec.data_class != DataClass::Personal)\n            continue;",
            "        if (spec.data_class != DataClass::Personal || true)\n            continue;"))]),
    # 16 the credential header carries a value other than the fixed text
    ("16-credential-header-shows-a-value", T_PV_CREDENTIAL, [
        (PREVIEW_CPP, in_region(
            BUILD_PREVIEW, FN_END,
            "PreviewHeader{std::move(header), std::string{kCredentialPlaceholder}, true}",
            'PreviewHeader{std::move(header), std::string{kCredentialPlaceholder} + "x", true}'))]),
    # 17 the token ignores the connection's revision: an edited connection keeps the old token
    ("17-token-ignores-the-connection-revision", T_PV_TOKEN, [
        (PREVIEW_CPP, in_region(TOKEN_FN, FN_END,
                                "const std::string revision = std::to_string(connection.revision);",
                                'const std::string revision = "0";'))]),
    # 18 the preview shows the generation the request has, not the next one
    ("18-preview-keeps-the-generation", T_PV_NEXT, [
        (PREVIEW_CPP, in_region(BUILD_PREVIEW, FN_END,
                                "const std::int32_t next_generation = rec.generation + 1;",
                                "const std::int32_t next_generation = rec.generation;"))]),
    # 19 an attempt row of an earlier claim counts: a request whose latest claim was refused before
    # the send (so it has no row of its own) is refused effect_unknown for an earlier ambiguous row
    ("19-effect-check-ignores-the-claim", T_SVC_EFFECT, [
        (SERVICE_CPP, in_region(EFFECT_FN, FN_END,
                                "if (latest == nullptr || latest->attempt_no != current_attempt_no)",
                                "if (latest == nullptr)"))]),
    # 20 the cancel does not name the state it read: a head that another operator replayed
    # (pending again) is cancelled
    ("20-cancel-ignores-the-state-read", T_STORE_CANCEL_READ, [
        (STORE_CPP, in_region(CANCEL, FN_END, "AND state = $3 AND attempt_no = $4::integer",
                              "AND $3::text = $3::text AND attempt_no = $4::integer"))]),
    # 21 the cancel does not name the attempt number it read
    ("21-cancel-ignores-the-attempt-read", T_STORE_CANCEL_READ, [
        (STORE_CPP, in_region(CANCEL, FN_END, "attempt_no = $4::integer RETURNING",
                              "$4::integer = $4::integer RETURNING"))]),
    # 22 the generation of the fresh read is not compared, for any kind of action: a request that
    # another operator replayed (pending again, or sent, dead and replayed) is cancelled by the
    # second change, and a request at another generation than the one read is replayed or resolved
    ("22-retry-ignores-the-generation", T_SVC_CANCEL_REPLAYED, [
        (SERVICE_CPP, replace_once("        if (now.generation != head->generation)\n"
                                   "            return Step::Refuse;\n", ""))]),
    # 23 the fresh state is not tested against what the action takes: a request that moved to a
    # state or attempt the action does not take is made a second change
    ("23-retry-into-a-state-the-action-does-not-take", T_SVC_NO_MATCH, [
        (SERVICE_CPP, replace_once("        if (guard_may_match(now))\n            return Step::Retry;",
                                   "        if (true)\n            return Step::Retry;"))]),
    # 24 a send_again that carries a token and finds the request in another state or attempt is
    # left to the guarded change again: a request that settles after the read is changed with the
    # token unchecked
    ("24-send-again-token-unchecked-in-another-state", T_SVC_SEND_AGAIN_STATE, [
        (SERVICE_CPP, in_region(PRECHECK, FN_END,
                                "    if (head.state != required)\n"
                                "        return ResolutionFailure{ResolutionError::WrongState, "
                                "head.state, std::nullopt};\n",
                                "    if (!replay && head.state != required)\n"
                                "        return std::nullopt;\n"
                                "    if (head.state != required)\n"
                                "        return ResolutionFailure{ResolutionError::WrongState, "
                                "head.state, std::nullopt};\n"))]),
    # 25 the replay takes a request that still owes the sender's outcome row, in the read and in
    # the UPDATE (either alone leaves the other guard standing)
    ("25-replay-takes-a-request-that-owes-its-row", T_STORE_OWED, [
        store("|| dropped || owed ||", "|| dropped ||"),
        store(" AND NOT audit_owed \"", " \"")]),
    # 26 the generation refusal is kept for a cancel only: a replay or a resolve of a request at
    # another generation than the one read is made a second change
    ("26-generation-refusal-for-a-cancel-only", T_SVC_GENERATION, [
        (SERVICE_CPP, replace_once("        if (now.generation != head->generation)\n",
                                   "        if (plan.kind == Kind::Cancel && "
                                   "now.generation != head->generation)\n"))]),
    # 27 a replay is not made again after its owed row is stored
    ("27-replay-not-made-again-after-the-owed-row", T_SVC_REPLAY_OWED, [
        (SERVICE_CPP, replace_once("        if (step == Step::Refuse)\n            return deny(\n                now->state, now->attempt_no,",
                                   "        if (step == Step::Refuse || plan.kind == Kind::Replay)\n"
                                   "            return deny(\n                now->state, now->attempt_no,"))]),
    # 28 the replay does not mark its change as one whose commit is unconfirmed: a commit that
    # fails after the statement matched is answered as a plain failure (the service then says
    # nothing was changed)
    ("28-replay-lost-commit-answered-as-a-failure", T_STORE_LOST_COMMIT, [
        store('whether the replay was made: say so, never\n        // "failed".\n'
              '        fault = Error::OutcomeUnknown;\n',
              'whether the replay was made: say so, never\n        // "failed".\n'
              '        (void)0;\n')]),
    # 29 the preview judges the connection by the policy of a write: a stored client chain that the
    # policy refuses ends the replay as connection_invalid
    ("29-preview-judges-a-stored-chain-by-the-write-policy", T_PV_STORED_CHAIN, [
        (PREVIEW_CPP, in_region(BUILD_PREVIEW, FN_END, "validate_stored_connection(",
                                "validate_connection("))]),
]



def hashes():
    files = sorted((REPO / SRC).glob("outbound_*")) + [REPO / t for t in TESTS]
    files += [REPO / "tests/test_outbound_replay_lexical.py", Path(__file__).resolve()]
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


def build_and_run(build, args, work, name, plan, cache, case_filter):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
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
    run = subprocess.run([str(exe), case_filter], capture_output=True, text=True, timeout=3600)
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
    have_pg = bool(os.environ.get("YUZU_TEST_POSTGRES_DSN"))
    if not have_pg and not args.baseline_only:
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    case_filter = CASE_FILTER if have_pg else CASE_FILTER_NO_PG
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

    if not have_pg:
        note("no YUZU_TEST_POSTGRES_DSN: the Postgres cases are NOT in this run "
             f"(filter {case_filter})")
    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", {}, cache,
                                               case_filter)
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
                    n, f, _ = build_and_run(build, args, work, name, plan, cache, case_filter)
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
